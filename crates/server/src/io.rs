//! The client side of a connection: plain TCP, TLS, an HTTP/2 stream, or
//! an HTTP/3 stream, or the in-memory pipe a subrequest is served through.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_openssl::SslStream;

pub(crate) struct Stream {
    pub io: Io,
    /// A read or write of the client timed out (nginx c->timedout), or the
    /// request asked to close without a response (444).
    pub timed_out: bool,
    /// The response is written here instead, for image_filter, which
    /// needs all of it before anything goes out.
    pub capture: Option<Capture>,
    /// An HTTP/0.9 answer: the head is dropped and the body alone goes out.
    /// The number of bytes of the head's ending "\r\n\r\n" seen so far;
    /// 4 passes everything.
    pub strip_head: Option<u8>,
    /// The response head written to the client is copied here, final
    /// head only, for `$sent_http_*`; `None` when no template reads them.
    pub head_tap: Option<Vec<u8>>,
    /// The head in `head_tap` is complete.
    pub tap_done: bool,
    /// A write to the client failed.
    pub failed: bool,
}

/// A response held back whole, up to `limit` bytes; a write past it fails.
pub(crate) struct Capture {
    pub data: Vec<u8>,
    pub limit: usize,
    pub over: bool,
}

pub(crate) enum Io {
    Tcp(TcpStream),
    Tls(Box<SslStream<TcpStream>>),
    /// One HTTP/2 stream, read and written as an HTTP/1.1 exchange.
    H2(Box<crate::h2::H2Io>),
    /// One HTTP/3 stream, read and written as an HTTP/1.1 exchange.
    H3(Box<crate::h3::H3Io>),
    /// An in-memory pipe: a subrequest.
    Pipe(DuplexStream),
    /// One QUIC stream of hq-interop, which carries HTTP/1.x as it is.
    Quic(Box<(quinn::SendStream, quinn::RecvStream)>),
}

impl Stream {
    pub fn tcp(s: TcpStream) -> Self {
        Self::new(Io::Tcp(s))
    }

    pub fn tls(s: SslStream<TcpStream>) -> Self {
        Self::new(Io::Tls(Box::new(s)))
    }

    pub fn h2(s: crate::h2::H2Io) -> Self {
        Self::new(Io::H2(Box::new(s)))
    }

    pub fn h3(s: crate::h3::H3Io) -> Self {
        Self::new(Io::H3(Box::new(s)))
    }

    pub fn pipe(s: DuplexStream) -> Self {
        Self::new(Io::Pipe(s))
    }

    pub fn quic(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self::new(Io::Quic(Box::new((send, recv))))
    }

    fn new(io: Io) -> Self {
        Self {
            io,
            timed_out: false,
            capture: None,
            strip_head: None,
            head_tap: None,
            tap_done: false,
            failed: false,
        }
    }

    /// Starts copying the next response head when a template reads
    /// `$sent_http_*`, reusing the buffer.
    pub fn tap_head(&mut self) {
        if proxelo_snapshot::uses_sent_headers() {
            let mut v = self.head_tap.take().unwrap_or_default();
            v.clear();
            self.head_tap = Some(v);
            self.tap_done = false;
        }
    }

    /// Copies what went out of the head being sent: up to the blank line
    /// that ends it. An interim (1xx other than 101) head starts over.
    fn tap(&mut self, written: &[u8]) {
        let Some(head) = &mut self.head_tap else {
            return;
        };
        let mut rest = written;
        while !self.tap_done && !rest.is_empty() {
            let from = head.len().saturating_sub(3);
            head.extend_from_slice(rest);
            let Some(end) = head[from..].windows(4).position(|w| w == b"\r\n\r\n") else {
                return;
            };
            let end = from + end + 4;
            rest = &rest[rest.len() - (head.len() - end)..];
            head.truncate(end);
            let interim = head.get(9) == Some(&b'1') && !head[9..].starts_with(b"101");
            if interim {
                head.clear();
            } else {
                self.tap_done = true;
            }
        }
    }

    /// The socket under the connection; `None` for an HTTP/2 stream.
    pub fn tcp_ref(&self) -> Option<&TcpStream> {
        match &self.io {
            Io::Tcp(s) => Some(s),
            Io::Tls(s) => Some(s.get_ref()),
            Io::H2(_) | Io::H3(_) | Io::Pipe(_) | Io::Quic(_) => None,
        }
    }

    /// [`write_timeout`] to the client, noting a timeout.
    pub async fn send(&mut self, data: &[u8], t: Duration) -> io::Result<()> {
        let r = write_timeout(self, data, t).await;
        if matches!(&r, Err(e) if e.kind() == io::ErrorKind::TimedOut) {
            self.timed_out = true;
        }
        r
    }

    /// Whether [`Stream::send_file`] can write to this client: plain TCP
    /// whose bytes go out unchanged.
    #[cfg(target_os = "linux")]
    pub fn can_send_file(&self) -> bool {
        matches!(self.io, Io::Tcp(_)) && self.capture.is_none() && self.strip_head.is_none()
    }

    /// Sends `head`, then bytes `at..end` of `file` with sendfile(2), as
    /// nginx's sendfile and tcp_nopush do: the head is held back to share a
    /// segment with the file. Each write may stall for `t`. Returns where
    /// the file was left when the file system cannot sendfile, for a
    /// copying write to go on from; `head` is out by then.
    #[cfg(target_os = "linux")]
    pub async fn send_file(
        &mut self,
        mut head: &[u8],
        file: &std::fs::File,
        mut at: u64,
        end: u64,
        t: Duration,
    ) -> io::Result<Option<u64>> {
        use rustix::net::{SendFlags, send};
        use tokio::io::Interest;
        // nginx's sendfile_max_chunk: one connection does not hold the
        // worker for a whole large file.
        const MAX_CHUNK: u64 = 2 * 1024 * 1024;
        if !self.tap_done && self.capture.is_none() {
            self.tap(head);
        }
        let Io::Tcp(s) = &self.io else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        while !head.is_empty() || at < end {
            let of_head = !head.is_empty();
            let step = s.async_io(Interest::WRITABLE, || {
                if of_head {
                    let flags = if at < end {
                        SendFlags::MORE
                    } else {
                        SendFlags::empty()
                    };
                    Ok(send(s, head, flags)?)
                } else {
                    let mut off = at;
                    let n = (end - at).min(MAX_CHUNK) as usize;
                    Ok(rustix::fs::sendfile(s, file, Some(&mut off), n)?)
                }
            });
            let n = match timed(t, step).await {
                Ok(Ok(n)) => n,
                Ok(Err(e))
                    if !of_head
                        && matches!(
                            rustix::io::Errno::from_io_error(&e),
                            Some(rustix::io::Errno::INVAL | rustix::io::Errno::NOSYS)
                        ) =>
                {
                    return Ok(Some(at));
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    self.timed_out = true;
                    return Err(io::ErrorKind::TimedOut.into());
                }
            };
            // A file that shrank after its length was sent.
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            if of_head {
                head = &head[n..];
            } else {
                at += n as u64;
            }
        }
        Ok(None)
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.get_mut().io {
            Io::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Io::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
            Io::H2(s) => Pin::new(&mut **s).poll_read(cx, buf),
            Io::H3(s) => Pin::new(&mut **s).poll_read(cx, buf),
            Io::Pipe(s) => Pin::new(s).poll_read(cx, buf),
            Io::Quic(s) => Pin::new(&mut s.1).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let r = this.write_out(cx, buf);
        match &r {
            // A response held back is sent again later, as it is or
            // filtered; that later write is the one tapped.
            Poll::Ready(Ok(n))
                if this.head_tap.is_some() && !this.tap_done && this.capture.is_none() =>
            {
                this.tap(&buf[..*n]);
            }
            Poll::Ready(Err(_)) => this.failed = true,
            _ => {}
        }
        r
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.capture.is_some() {
            return Poll::Ready(Ok(()));
        }
        match &mut this.io {
            Io::Tcp(s) => Pin::new(s).poll_flush(cx),
            Io::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
            Io::H2(s) => Pin::new(&mut **s).poll_flush(cx),
            Io::H3(s) => Pin::new(&mut **s).poll_flush(cx),
            Io::Pipe(s) => Pin::new(s).poll_flush(cx),
            Io::Quic(s) => Pin::new(&mut s.0).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().io {
            Io::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Io::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
            Io::H2(s) => Pin::new(&mut **s).poll_shutdown(cx),
            Io::H3(s) => Pin::new(&mut **s).poll_shutdown(cx),
            Io::Pipe(s) => Pin::new(s).poll_shutdown(cx),
            Io::Quic(s) => Pin::new(&mut s.0).poll_shutdown(cx),
        }
    }
}

impl Stream {
    fn write_out(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self;
        if let Some(c) = &mut this.capture {
            let room = c.limit - c.data.len();
            if room == 0 && !buf.is_empty() {
                c.over = true;
                return Poll::Ready(Err(io::Error::other("response held back too long")));
            }
            let n = buf.len().min(room);
            c.data.extend_from_slice(&buf[..n]);
            return Poll::Ready(Ok(n));
        }
        if let Some(seen) = &mut this.strip_head
            && *seen < 4
        {
            for (i, &c) in buf.iter().enumerate() {
                *seen = match (*seen, c) {
                    (0 | 2, b'\r') => *seen + 1,
                    (1 | 3, b'\n') => *seen + 1,
                    (_, b'\r') => 1,
                    _ => 0,
                };
                if *seen == 4 {
                    // The rest of this write is body; the head counts as
                    // written.
                    return match this.write_out(cx, &buf[i + 1..]) {
                        Poll::Ready(Ok(n)) => Poll::Ready(Ok(i + 1 + n)),
                        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                        Poll::Pending => Poll::Ready(Ok(i + 1)),
                    };
                }
            }
            return Poll::Ready(Ok(buf.len()));
        }
        match &mut this.io {
            Io::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Io::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
            Io::H2(s) => Pin::new(&mut **s).poll_write(cx, buf),
            Io::H3(s) => Pin::new(&mut **s).poll_write(cx, buf),
            Io::Pipe(s) => Pin::new(s).poll_write(cx, buf),
            Io::Quic(s) => Pin::new(&mut s.0)
                .poll_write(cx, buf)
                .map_err(io::Error::from),
        }
    }
}

/// A stream that first yields `prefix`, for the HTTP/2 connection: TLS early
/// data read with the handshake, or what was read to tell HTTP/2 from
/// HTTP/1.1 on a plain connection.
pub(crate) struct Prefixed<S> {
    prefix: Vec<u8>,
    at: usize,
    inner: S,
}

impl<S> Prefixed<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            at: 0,
            inner,
        }
    }
}

impl<S> Prefixed<S> {
    pub(crate) fn inner_ref(&self) -> &S {
        &self.inner
    }

    pub(crate) fn prefix(&self) -> &[u8] {
        &self.prefix
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.at < me.prefix.len() {
            let n = buf.remaining().min(me.prefix.len() - me.at);
            buf.put_slice(&me.prefix[me.at..me.at + n]);
            me.at += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut me.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Writes all of `data` unless a single write stalls for `t`.
pub(crate) async fn write_timeout<S: AsyncWrite + Unpin>(
    s: &mut S,
    data: &[u8],
    t: Duration,
) -> io::Result<()> {
    match timed(t, s.write_all(data)).await {
        Ok(r) => r,
        Err(_) => Err(io::ErrorKind::TimedOut.into()),
    }
}

/// [`tokio::time::timeout`] that arms its timer only when `f` is not ready
/// at once. A write the socket buffer takes or a read of data already
/// received then costs no clock read and no timer wheel entry.
pub(crate) async fn timed<F: std::future::Future>(
    t: Duration,
    f: F,
) -> Result<F::Output, tokio::time::error::Elapsed> {
    let mut f = std::pin::pin!(f);
    if let Some(v) = std::future::poll_fn(|cx| match f.as_mut().poll(cx) {
        Poll::Ready(v) => Poll::Ready(Some(v)),
        Poll::Pending => Poll::Ready(None),
    })
    .await
    {
        return Ok(v);
    }
    timeout(t, f).await
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::timed;

    #[tokio::test]
    async fn timed_answers_ready_futures_without_a_timer() {
        // A zero timeout would elapse at once if a timer were armed first.
        assert_eq!(timed(Duration::ZERO, async { 7 }).await, Ok(7));
    }

    #[tokio::test]
    async fn timed_times_out_pending_futures() {
        let never = std::future::pending::<()>();
        assert!(timed(Duration::from_millis(20), never).await.is_err());
    }

    #[tokio::test]
    async fn timed_waits_for_late_futures() {
        let late = async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            3
        };
        assert_eq!(timed(Duration::from_secs(5), late).await, Ok(3));
    }
}
