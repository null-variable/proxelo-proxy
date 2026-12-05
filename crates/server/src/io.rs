//! The client side of a connection: plain TCP, TLS, or the in-memory pipe an
//! HTTP/2 stream is served through.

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
    /// One HTTP/2 stream, bridged as an HTTP/1.1 exchange (see `h2`).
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
        }
    }

    /// The socket under the connection; `None` for an HTTP/2 stream.
    pub fn tcp_ref(&self) -> Option<&TcpStream> {
        match &self.io {
            Io::Tcp(s) => Some(s),
            Io::Tls(s) => Some(s.get_ref()),
            Io::Pipe(_) | Io::Quic(_) => None,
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
                    return match Pin::new(&mut *this).poll_write(cx, &buf[i + 1..]) {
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
            Io::Pipe(s) => Pin::new(s).poll_write(cx, buf),
            Io::Quic(s) => Pin::new(&mut s.0)
                .poll_write(cx, buf)
                .map_err(io::Error::from),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.capture.is_some() {
            return Poll::Ready(Ok(()));
        }
        match &mut this.io {
            Io::Tcp(s) => Pin::new(s).poll_flush(cx),
            Io::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
            Io::Pipe(s) => Pin::new(s).poll_flush(cx),
            Io::Quic(s) => Pin::new(&mut s.0).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().io {
            Io::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Io::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
            Io::Pipe(s) => Pin::new(s).poll_shutdown(cx),
            Io::Quic(s) => Pin::new(&mut s.0).poll_shutdown(cx),
        }
    }
}

/// A stream that first yields `prefix`: TLS early data read with the
/// handshake, for the HTTP/2 connection.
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
    match timeout(t, s.write_all(data)).await {
        Ok(r) => r,
        Err(_) => Err(io::ErrorKind::TimedOut.into()),
    }
}
