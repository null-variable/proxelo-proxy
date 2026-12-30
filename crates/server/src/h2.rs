//! HTTP/2 with the `h2` crate: on TLS listeners by ALPN, and on plain ones
//! for clients that open with the HTTP/2 preface (h2c prior knowledge, as
//! gRPC clients do).
//!
//! Each stream is served by the same request code as HTTP/1.1: a [`Conn`]
//! reads the stream as an HTTP/1.1 request and writes an HTTP/1.1 response,
//! which [`H2Io`] sends on as HTTP/2 frames while it is written. The phases,
//! error pages, proxying, logs and metrics are therefore identical across
//! versions; only framing differs.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use h2::server::SendResponse;
use h2::{RecvStream, SendStream};
use http::{HeaderName, HeaderValue, Request, Response, StatusCode};
use proxelo_http1::{Body, ChunkedDecoder, Response as Head, parse_response};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_openssl::SslStream;

use crate::conn::Conn;
use crate::io::Stream;
use crate::tls::TlsInfo;
use crate::{Active, Server, drain};
use proxelo_snapshot::{Http, LingeringClose};

const PIPE: usize = 64 * 1024;
/// The largest TLS record's payload (nginx ssl_buffer_size default).
const TLS_RECORD: usize = 16 * 1024;
/// The response head of a stream must fit, as for upstream heads.
const MAX_HEAD: usize = 64 * 1024;

/// The connection HTTP/2 runs on: TLS, or plain TCP.
pub(crate) trait Transport: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    fn tcp(&self) -> &TcpStream;

    /// The TLS early data the connection starts with.
    fn early(&self) -> &[u8] {
        b""
    }
}

impl Transport for crate::io::Prefixed<SslStream<TcpStream>> {
    fn tcp(&self) -> &TcpStream {
        self.inner_ref().get_ref()
    }

    fn early(&self) -> &[u8] {
        self.prefix()
    }
}

impl Transport for crate::io::Prefixed<TcpStream> {
    fn tcp(&self) -> &TcpStream {
        self.inner_ref()
    }
}

/// Serves an HTTP/2 connection until the client or the server ends it.
/// `info` is None on a plain connection.
pub(crate) async fn serve<T: Transport>(
    server: Arc<Server>,
    listener: SocketAddr,
    tls: T,
    local: SocketAddr,
    peer: SocketAddr,
    info: Option<Arc<TlsInfo>>,
    proxy: Option<crate::pp::Header>,
) {
    // nginx http2_max_concurrent_streams, and keepalive_requests, which
    // bounds the streams of a connection: the server the handshake's name
    // chose sets it, as in nginx.
    let (max_streams, http, head_size, set) = {
        let active = server.active();
        let rt = &active.rt;
        let l = rt.listener(listener);
        let name = info
            .as_ref()
            .and_then(|i| (!i.server_name.is_empty()).then_some(&*i.server_name));
        let http = l
            .and_then(|l| l.site(name).ok().flatten())
            .map(|s| Arc::clone(&rt.sites[s as usize].http));
        let to = proxy.as_ref().map(|h| (h.dst, h.source_namespace()));
        // Each stream's own limits apply once its head is written out.
        let own = l.map(|l| rt.head(l, to));
        let head = own.map_or(0, |h| h.max_size).max(32 * 1024);
        let set = own.map(|h| h.http2).unwrap_or_default();
        let streams = set.max_streams.or(l.map(|l| l.h2_streams));
        (streams.unwrap_or(128), http, head, set)
    };
    let keepalive = Keepalive::new(http.as_deref());
    // The socket again, for the lingering close once h2 is done with it.
    let linger = http
        .filter(|h| h.lingering_close != LingeringClose::Off)
        .and_then(|h| {
            let s = socket2::SockRef::from(tls.tcp()).try_clone().ok()?;
            Some((h, std::net::TcpStream::from(s)))
        });
    let mut builder = h2::server::Builder::new();
    // RFC 8441: WebSocket over HTTP/2 opens with an extended CONNECT.
    builder
        .enable_connect_protocol()
        .max_concurrent_streams(max_streams)
        .max_header_list_size(u32::try_from(head_size).unwrap_or(u32::MAX))
        .max_send_buffer_size(PIPE);
    if let Some(w) = set.stream_window {
        builder.initial_window_size(w);
    }
    if let Some(w) = set.connection_window {
        builder.initial_connection_window_size(w);
    }
    let early = crate::h2_early::last_early_stream(tls.early());
    // h2 writes each frame head and payload separately; buffered, the frames
    // h2 has ready go out as one TLS record and one send until it flushes,
    // as nginx's ssl_buffer_size does.
    let tcp = proxelo_snapshot::uses_tcpinfo()
        .then(|| socket2::SockRef::from(tls.tcp()).try_clone().ok())
        .flatten()
        .map(|s| Arc::new(std::net::TcpStream::from(s)));
    let hold = Arc::new(Hold::default());
    let tls = Batched {
        inner: tokio::io::BufWriter::with_capacity(TLS_RECORD, tls),
        hold: hold.clone(),
    };
    let Ok(mut conn) = builder.handshake::<_, Bytes>(tls).await else {
        return;
    };
    accept(
        &mut conn,
        &server,
        &info,
        (listener, local, peer),
        (proxy, tcp),
        max_streams,
        keepalive,
        early,
        hold,
        set.ping,
    )
    .await;
    // nginx lingers after the GOAWAY of an HTTP/2 connection too: closed
    // with frames of the client unread, the socket would answer them with a
    // reset that can destroy the close_notify and the last responses before
    // the client read them.
    drop(conn);
    if let Some((h, s)) = linger {
        linger_close(s, &h).await;
    }
}

type H2Conn<T> = h2::server::Connection<Batched<T>, Bytes>;

/// Whether flushes of a [`Batched`] wait. Only the connection's task uses
/// it; atomics make it shareable with the transport h2 owns.
#[derive(Default)]
struct Hold {
    on: AtomicBool,
    /// A flush was held back.
    due: AtomicBool,
}

/// The transport under h2. h2 flushes after every DATA frame it does not
/// copy into its own buffer, which would send each response by itself; while
/// held, flushes wait and the frames gather in the buffer.
struct Batched<T> {
    inner: tokio::io::BufWriter<T>,
    hold: Arc<Hold>,
}

impl<T: Transport> AsyncRead for Batched<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: Transport> AsyncWrite for Batched<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.hold.on.load(Ordering::Relaxed) {
            self.hold.due.store(true, Ordering::Relaxed);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    // Writes out what is buffered first, held or not.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// How long a connection lasts, as in nginx.
struct Keepalive {
    started: tokio::time::Instant,
    /// keepalive_timeout: without a stream for this long it closes.
    idle: Duration,
    /// keepalive_time: the first stream after it is the last.
    time: Duration,
    /// keepalive_requests: this many streams at most.
    requests: u64,
}

impl Keepalive {
    fn new(http: Option<&Http>) -> Self {
        let default = Http::default();
        let h = http.unwrap_or(&default);
        Self {
            started: tokio::time::Instant::now(),
            idle: h.keepalive_timeout.unwrap_or(Duration::from_secs(75)),
            time: h.keepalive_time,
            // keepalive_timeout 0 ends it with the first.
            requests: h.keepalive_timeout.map_or(1, |_| h.keepalive_requests),
        }
    }
}

/// Sends PINGs until one is not answered in time; without any, never ends.
async fn keep_pinging(ping: Option<(h2::PingPong, (Duration, Duration))>) {
    let Some((mut pp, (every, wait))) = ping else {
        return std::future::pending().await;
    };
    loop {
        tokio::time::sleep(every).await;
        let pong = pp.ping(h2::Ping::opaque());
        if !matches!(tokio::time::timeout(wait, pong).await, Ok(Ok(_))) {
            return;
        }
    }
}

/// Takes the streams of `conn` until it ends; `addrs` is the listener,
/// local and peer address.
#[allow(clippy::too_many_arguments)]
async fn accept<T: Transport>(
    conn: &mut H2Conn<T>,
    server: &Arc<Server>,
    info: &Option<Arc<TlsInfo>>,
    addrs: (SocketAddr, SocketAddr, SocketAddr),
    // The PROXY protocol header and the socket, for `$tcpinfo_*`.
    (proxy, tcp): (Option<crate::pp::Header>, Option<Arc<std::net::TcpStream>>),
    max_streams: u32,
    keepalive: Keepalive,
    // The last stream that came in TLS early data.
    last_early: u32,
    hold: Arc<Hold>,
    ping: Option<(Duration, Duration)>,
) {
    let (listener, local, peer) = addrs;
    // Rapid reset (CVE-2023-44487): a stream the client resets no longer
    // counts against max_concurrent_streams, but its request may still be
    // running. Streams in flight here are counted until their task ends, so
    // resets cannot pile up work beyond the stream limit.
    let in_flight = Arc::new(AtomicU32::new(0));
    let idle_since = Arc::new(Mutex::new(keepalive.started));
    let idle = tokio::time::sleep_until(keepalive.started + keepalive.idle);
    tokio::pin!(idle);
    let mut accepted = 0u64;
    let mut refused = 0u32;
    let mut closing = false;
    let pings = keep_pinging(ping.and_then(|p| Some((conn.ping_pong()?, p))));
    tokio::pin!(pings);
    let mut turn = Turn {
        waiting: false,
        hold,
    };
    loop {
        let next = if closing {
            tokio::select! {
                next = turn.accept(conn, &in_flight) => next,
                () = &mut pings => return,
            }
        } else {
            tokio::select! {
                next = turn.accept(conn, &in_flight) => next,
                // The client is gone.
                () = &mut pings => return,
                () = drain::started() => {
                    // GOAWAY; streams already open finish.
                    conn.graceful_shutdown();
                    closing = true;
                    continue;
                }
                () = &mut idle => {
                    let now = tokio::time::Instant::now();
                    let end = if in_flight.load(Ordering::Acquire) > 0 {
                        now + keepalive.idle
                    } else {
                        *idle_since.lock().unwrap() + keepalive.idle
                    };
                    if end > now {
                        idle.as_mut().reset(end);
                    } else {
                        // Without waiting for the client, which may be gone.
                        conn.abrupt_shutdown(h2::Reason::NO_ERROR);
                        closing = true;
                    }
                    continue;
                }
            }
        };
        let Some(next) = next else {
            return;
        };
        let Ok((req, mut respond)) = next else {
            return;
        };
        accepted += 1;
        if !closing
            && (accepted >= keepalive.requests || keepalive.started.elapsed() > keepalive.time)
        {
            // GOAWAY, then finish open streams.
            conn.graceful_shutdown();
            closing = true;
        }
        if in_flight.load(Ordering::Relaxed) >= max_streams {
            respond.send_reset(h2::Reason::REFUSED_STREAM);
            refused += 1;
            if refused > max_streams {
                conn.abrupt_shutdown(h2::Reason::ENHANCE_YOUR_CALM);
            }
            continue;
        }
        // Only refusals in a row count: a client that waits for its streams
        // to finish is not pushing.
        refused = 0;
        in_flight.fetch_add(1, Ordering::Relaxed);
        let done = InFlight(in_flight.clone(), idle_since.clone());
        let server = server.clone();
        let info = info.clone();
        let tcp = tcp.clone();
        let proxy = proxy.clone();
        let early = respond.stream_id().as_u32() <= last_early;
        tokio::spawn(async move {
            let from = From {
                listener,
                local,
                peer,
                info,
                proxy,
                tcp,
                early,
            };
            // Boxed: the task then stays small, and tokio's moves of it on
            // spawn and completion do not copy the stream's whole state.
            crate::boxed(|| stream(server, from, req, respond)).await;
            drop(done);
        });
    }
}

/// When the connection's task takes its turn. A stream that writes wakes it,
/// and tokio runs a task just woken before those already queued: the
/// connection would send each response by itself. Woken with several streams
/// in flight, it goes behind the queued tasks once, so what they write goes
/// out in one send.
struct Turn {
    /// The last poll left the connection waiting to be woken.
    waiting: bool,
    hold: Arc<Hold>,
}

impl Turn {
    async fn accept<T: Transport>(
        &mut self,
        conn: &mut H2Conn<T>,
        in_flight: &AtomicU32,
    ) -> Option<Result<(Request<RecvStream>, SendResponse<Bytes>), h2::Error>> {
        std::future::poll_fn(|cx| {
            if std::mem::take(&mut self.waiting) && in_flight.load(Ordering::Relaxed) > 1 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.hold.on.store(true, Ordering::Relaxed);
            let mut next = conn.poll_accept(cx);
            self.hold.on.store(false, Ordering::Relaxed);
            // Nothing more to write now: h2 flushes when polled again.
            if next.is_pending() && self.hold.due.swap(false, Ordering::Relaxed) {
                next = conn.poll_accept(cx);
            }
            self.waiting = next.is_pending();
            next
        })
        .await
    }
}

/// nginx lingering close of an HTTP/2 connection (ngx_http_v2_lingering_close),
/// with lingering_close on or always: frames the client sent before it saw
/// the GOAWAY may still be on the way. Reads and drops what arrives until the
/// client closes, is quiet for lingering_timeout or lingering_time passed.
async fn linger_close(s: std::net::TcpStream, h: &Http) {
    use tokio::io::AsyncReadExt;
    if s.set_nonblocking(true).is_err() {
        return;
    }
    // h2 shut the sending side after its close_notify; an error path may
    // not have, and the client would wait for it.
    let _ = s.shutdown(std::net::Shutdown::Write);
    let Ok(mut s) = TcpStream::from_std(s) else {
        return;
    };
    let end = std::time::Instant::now() + h.lingering_time;
    let mut b = vec![0u8; 4096];
    loop {
        let left = end.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return;
        }
        match tokio::time::timeout(left.min(h.lingering_timeout), s.read(&mut b)).await {
            Ok(Ok(n)) if n > 0 => {}
            _ => return,
        }
    }
}

/// Counts a stream as in flight until dropped.
struct InFlight(Arc<AtomicU32>, Arc<Mutex<tokio::time::Instant>>);

impl Drop for InFlight {
    fn drop(&mut self) {
        // Set first: whoever sees no stream left sees since when.
        *self.1.lock().unwrap() = tokio::time::Instant::now();
        self.0.fetch_sub(1, Ordering::Release);
    }
}

/// A WebSocket opened by extended CONNECT (RFC 8441).
fn is_websocket(req: &Request<RecvStream>) -> bool {
    req.method() == http::Method::CONNECT
        && req
            .extensions()
            .get::<h2::ext::Protocol>()
            .is_some_and(|p| p.as_str().eq_ignore_ascii_case("websocket"))
}

/// Writes the request head an HTTP/1.1 client would send for `req`. A
/// WebSocket (`tunnel`) becomes the HTTP/1.1 opening handshake: GET with
/// Upgrade and a fresh Sec-WebSocket-Key, so upstreams see what an
/// HTTP/1.1 browser sends.
fn head(req: &Request<RecvStream>, out: &mut Vec<u8>, tunnel: bool) -> bool {
    let target = req.uri().path_and_query().map_or("/", |p| p.as_str());
    out.extend_from_slice(if tunnel {
        b"GET"
    } else {
        req.method().as_str().as_bytes()
    });
    out.push(b' ');
    out.extend_from_slice(target.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");
    // :authority stands in for Host.
    let has_host = req.headers().contains_key(http::header::HOST);
    if !has_host && let Some(a) = req.uri().authority() {
        out.extend_from_slice(b"Host: ");
        out.extend_from_slice(a.as_str().as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    let mut has_length = false;
    for (name, value) in req.headers() {
        // Connection-specific headers are not allowed in HTTP/2; h2 rejects
        // them already. Cookies split into several fields join again with
        // "; " (RFC 9113 §8.2.3) simply by being repeated.
        if tunnel && name == http::header::SEC_WEBSOCKET_KEY {
            continue;
        }
        has_length |= name == http::header::CONTENT_LENGTH;
        out.extend_from_slice(name.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if tunnel {
        // The stream's DATA is the WebSocket itself, not a request body.
        let mut key = [0u8; 16];
        let _ = aws_lc_rs::rand::fill(&mut key);
        out.extend_from_slice(b"Upgrade: websocket\r\nSec-WebSocket-Key: ");
        out.extend_from_slice(STANDARD.encode(key).as_bytes());
        // One request per pipe here too, should it not switch.
        out.extend_from_slice(b"\r\nConnection: Upgrade, close\r\n\r\n");
        return false;
    }
    let chunked = !req.body().is_end_stream() && !has_length;
    if chunked {
        out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    }
    // One request per pipe.
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    chunked
}

/// The connection a stream arrived on.
struct From {
    listener: SocketAddr,
    local: SocketAddr,
    peer: SocketAddr,
    info: Option<Arc<TlsInfo>>,
    proxy: Option<crate::pp::Header>,
    /// The connection's socket, for `$tcpinfo_*`.
    tcp: Option<Arc<std::net::TcpStream>>,
    /// The request came in TLS early data.
    early: bool,
}

async fn stream(
    server: Arc<Server>,
    from: From,
    req: Request<RecvStream>,
    respond: SendResponse<Bytes>,
) {
    let is_head = req.method() == http::Method::HEAD;
    let tunnel = is_websocket(&req);
    let mut first = Vec::with_capacity(512);
    let chunked = head(&req, &mut first, tunnel);
    let mut io = H2Io::new(first, req.into_body(), chunked, respond, is_head);
    io.tunnel = tunnel;
    let mut c = Conn::new(Stream::h2(io), from.listener, from.local, from.peer);
    // A stream is a whole connection's worth of buffers for one request:
    // those of the worker's last stream are taken over instead of grown
    // anew, and given back when this one ends.
    lend_buffers(&mut c);
    c.buf.set_all_early(from.early);
    c.x.tls = from.info;
    c.x.proxy = from.proxy;
    c.x.tcp_sock = from.tcp;
    c.x.h2 = true;
    // Each stream is a new connection: room for a typical head and small
    // body at once, rather than regrowing per stream.
    c.out.reserve(2048);
    c.serve(move || -> Arc<Active> { server.active() }).await;
    keep_buffers(&mut c);
}

/// Gives a new stream's connection the buffers of one that ended.
pub(crate) fn lend_buffers(c: &mut Conn) {
    SPARE.with_borrow_mut(|s| s.lend(c));
}

/// Keeps the buffers of a stream's connection for the next one.
pub(crate) fn keep_buffers(c: &mut Conn) {
    SPARE.with_borrow_mut(|s| s.keep(c));
}

thread_local! {
    static SPARE: std::cell::RefCell<Spare> = const { std::cell::RefCell::new(Spare::EMPTY) };
}

/// Buffers of finished streams, kept for the next stream on the worker.
/// Few are kept: a stream takes one set while it runs.
struct Spare {
    sets: Vec<Buffers>,
}

/// The buffers of a stream's [`Conn`] that every request fills.
struct Buffers {
    read: Vec<u8>,
    out: Vec<u8>,
    head: Vec<u8>,
    path: Vec<u8>,
    scratch: Vec<u8>,
    doc_root: Vec<u8>,
    server_name: Vec<u8>,
    host: Vec<u8>,
    args: Vec<u8>,
    fields: proxelo_http1::Headers,
}

/// Larger buffers are dropped rather than kept for the next stream.
const SPARE_MAX: usize = 64 * 1024;
const SPARE_SETS: usize = 8;

impl Spare {
    const EMPTY: Self = Self { sets: Vec::new() };

    fn lend(&mut self, c: &mut Conn) {
        let Some(b) = self.sets.pop() else {
            return;
        };
        c.buf.data = b.read;
        c.out = b.out;
        c.x.head = b.head;
        c.x.path = b.path;
        c.x.scratch = b.scratch;
        c.x.doc_root = b.doc_root;
        c.x.server_name = b.server_name;
        c.x.host = b.host;
        c.x.args = b.args;
        c.x.req.headers = b.fields;
    }

    fn keep(&mut self, c: &mut Conn) {
        if self.sets.len() == SPARE_SETS {
            return;
        }
        let take = |v: &mut Vec<u8>, zero: bool| {
            let mut v = std::mem::take(v);
            if v.capacity() > SPARE_MAX {
                return Vec::new();
            }
            v.clear();
            // The read buffer is used by length, filled from the stream.
            if zero {
                v.resize(v.capacity(), 0);
            }
            v
        };
        self.sets.push(Buffers {
            read: take(&mut c.buf.data, true),
            out: take(&mut c.out, false),
            head: take(&mut c.x.head, false),
            path: take(&mut c.x.path, false),
            scratch: take(&mut c.x.scratch, false),
            doc_root: take(&mut c.x.doc_root, false),
            server_name: take(&mut c.x.server_name, false),
            host: take(&mut c.x.host, false),
            args: take(&mut c.x.args, false),
            fields: {
                let mut f = std::mem::take(&mut c.x.req.headers);
                f.clear();
                f
            },
        });
    }
}

/// One HTTP/2 stream as the byte stream of an HTTP/1.1 exchange: reads
/// yield the request as HTTP/1.1, and the HTTP/1.1 response written is sent
/// as HTTP/2 frames as it arrives. A response not finished when this is
/// dropped resets the stream, so the client sees it was cut short.
pub(crate) struct H2Io {
    /// Request bytes ready to read: the head, then body pieces.
    rd: VecDeque<Bytes>,
    /// The request body still to come; `None` once it ended.
    body: Option<RecvStream>,
    /// The body goes to the request code chunked (it has no length).
    chunked: bool,
    respond: SendResponse<Bytes>,
    head: HeadIn,
    /// Set once the response head went out with a body to follow.
    send: Option<SendStream<Bytes>>,
    /// Body bytes still due for a body of known length.
    left: u64,
    dec: ChunkedDecoder,
    /// A chunked response's trailer section, sent as HTTP/2 trailers.
    trailer: Vec<u8>,
    /// The response is complete; anything written after it is dropped.
    done: bool,
    /// A WebSocket: a 101 opens the stream as a tunnel (RFC 8441).
    tunnel: bool,
}

impl H2Io {
    fn new(
        head: Vec<u8>,
        body: RecvStream,
        chunked: bool,
        respond: SendResponse<Bytes>,
        is_head: bool,
    ) -> Self {
        let mut rd = VecDeque::with_capacity(4);
        rd.push_back(Bytes::from(head));
        let ended = body.is_end_stream();
        Self {
            rd,
            body: (!ended).then_some(body),
            chunked,
            respond,
            head: HeadIn::new(is_head),
            send: None,
            left: 0,
            dec: ChunkedDecoder::new(),
            trailer: Vec::new(),
            done: false,
            tunnel: false,
        }
    }

    /// Takes the response head in `buf`; returns how many bytes of `buf`
    /// belong to it (all of them while it is incomplete).
    fn write_head(&mut self, buf: &[u8]) -> io::Result<usize> {
        let (taken, head) = self.head.take(buf)?;
        if let Some((status, map)) = head {
            self.start(status, map)?;
        }
        Ok(taken)
    }

    /// Sends the response head of `status` with the fields `map`.
    fn start(&mut self, status: u16, mut map: http::HeaderMap) -> io::Result<()> {
        if status == 101 && self.tunnel {
            // Switched: a 200 opens the tunnel, whose bytes then go both
            // ways as DATA until either side ends the stream. The accept
            // value answered a key the client never sent.
            map.remove(http::header::SEC_WEBSOCKET_ACCEPT);
            self.head.resp.body = Body::Close;
            return self.send_head(200, map);
        }
        if self.tunnel && (200..300).contains(&status) {
            // Any other success would read as an open tunnel.
            self.respond.send_reset(h2::Reason::CONNECT_ERROR);
            self.done = true;
            return Ok(());
        }
        if status < 200 {
            // 103 Early Hints goes on (nginx early_hints, which the request
            // code decided); 100 Continue is not needed by HTTP/2 clients.
            if status == 103 {
                let mut r = Response::new(());
                *r.status_mut() = StatusCode::EARLY_HINTS;
                *r.headers_mut() = map;
                let _ = self.respond.send_informational(r);
            }
            return Ok(());
        }
        self.send_head(status, map)
    }

    /// Sends a final response head of `status` with the fields `map`.
    fn send_head(&mut self, status: u16, map: http::HeaderMap) -> io::Result<()> {
        let mut r = Response::new(());
        *r.status_mut() = StatusCode::from_u16(status).map_err(|_| bad("bad status"))?;
        *r.headers_mut() = map;
        let end = matches!(self.head.resp.body, Body::None | Body::Length(0));
        let send = self
            .respond
            .send_response(r, end)
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        if end {
            self.done = true;
        } else {
            if let Body::Length(n) = self.head.resp.body {
                self.left = n;
            }
            self.send = Some(send);
        }
        Ok(())
    }

    /// Sends body bytes of `buf`, as many as the stream's flow control
    /// window takes now.
    fn poll_body(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let send = self.send.as_mut().expect("the head went out");
        // Room in the stream's window: the request code waits for the
        // client as it would for a slow socket.
        send.reserve_capacity(buf.len());
        let mut room = send.capacity();
        if room == 0 {
            room = match send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(_))) => send.capacity(),
                Poll::Ready(_) => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            };
            if room == 0 {
                return Poll::Pending;
            }
        }
        let buf = &buf[..buf.len().min(room)];
        let broken = |_| io::Error::from(io::ErrorKind::BrokenPipe);
        let taken = match self.head.resp.body {
            Body::Length(_) => {
                let n = (self.left.min(buf.len() as u64)) as usize;
                self.left -= n as u64;
                let end = self.left == 0;
                send.send_data(Bytes::copy_from_slice(&buf[..n]), end)
                    .map_err(broken)?;
                self.done = end;
                n
            }
            Body::Chunked => {
                let mut data = Vec::with_capacity(buf.len());
                let trailer = &mut self.trailer;
                let n = self
                    .dec
                    .advance_full(
                        buf,
                        |r| data.extend_from_slice(&buf[r]),
                        |c| trailer.push(c),
                    )
                    .map_err(|_| bad("malformed chunked body"))?;
                let end = self.dec.is_done();
                let trailers = end && !self.trailer.is_empty();
                if !data.is_empty() || (end && !trailers) {
                    send.send_data(Bytes::from(data), end && !trailers)
                        .map_err(broken)?;
                }
                if trailers {
                    send.send_trailers(trailer_map(&self.trailer))
                        .map_err(broken)?;
                }
                self.done = end;
                n
            }
            _ => {
                send.send_data(Bytes::copy_from_slice(buf), false)
                    .map_err(broken)?;
                buf.len()
            }
        };
        Poll::Ready(Ok(taken))
    }
}

/// The head of an HTTP/1.1 response that comes in pieces.
pub(crate) struct HeadIn {
    is_head: bool,
    /// Bytes of earlier writes, while the head is incomplete.
    held: Vec<u8>,
    pub resp: Head,
}

impl HeadIn {
    /// `is_head`: the response is to a HEAD request.
    pub fn new(is_head: bool) -> Self {
        Self {
            is_head,
            held: Vec::new(),
            resp: Head::default(),
        }
    }

    /// Takes the head in `buf`: how many bytes of `buf` belong to it, all of
    /// them while it is incomplete, and once it is complete its status and
    /// end-to-end fields. After an interim response the next head follows.
    pub fn take(&mut self, buf: &[u8]) -> io::Result<(usize, Option<(u16, http::HeaderMap)>)> {
        let before = self.held.len();
        if before == 0
            && let Some((status, body, len, map)) = quick_head(buf, self.is_head)
        {
            self.resp.status = status;
            self.resp.body = body;
            self.resp.head_len = len;
            return Ok((len, Some((status, map))));
        }
        if before > 0 {
            self.held.extend_from_slice(buf);
        }
        let raw = if before > 0 { &self.held } else { buf };
        if !parse_response(raw, self.is_head, &mut self.resp)
            .map_err(|_| bad("malformed response head"))?
        {
            if before == 0 {
                self.held.extend_from_slice(buf);
            }
            if self.held.len() >= MAX_HEAD {
                return Err(bad("response head too large"));
            }
            return Ok((buf.len(), None));
        }
        let len = self.resp.head_len;
        let mut map = http::HeaderMap::new();
        fill_headers(&mut map, &self.resp, &raw[..len]);
        self.held.clear();
        Ok((len - before, Some((self.resp.status, map))))
    }
}

/// The common response head in one pass: the request code writes
/// `HTTP/1.1 NNN reason` and `Name: value` lines, a final status, and a
/// body that is empty, of a known length or chunked. Returns the status,
/// body, head length and end-to-end fields, or `None` for anything else
/// (an incomplete or unusual head), which goes through the full parser.
fn quick_head(buf: &[u8], is_head: bool) -> Option<(u16, Body, usize, http::HeaderMap)> {
    let end = memchr::memmem::find(buf, b"\r\n\r\n")? + 4;
    let raw = &buf[..end];
    let line_end = memchr::memchr(b'\n', raw)?;
    let line = raw[..line_end].strip_suffix(b"\r")?;
    let rest = line.strip_prefix(b"HTTP/1.1 ")?;
    let code = rest.get(..3)?;
    if !code.iter().all(u8::is_ascii_digit) || rest.get(3).is_some_and(|&c| c != b' ') {
        return None;
    }
    let status = code.iter().fold(0u16, |n, &d| n * 10 + u16::from(d - b'0'));
    if !(200..=999).contains(&status) {
        return None;
    }
    let shared = Bytes::copy_from_slice(raw);
    let mut map = http::HeaderMap::with_capacity(12);
    let mut length = None;
    let mut chunked = false;
    let mut at = line_end + 1;
    while at < end - 2 {
        let lf = at + memchr::memchr(b'\n', &raw[at..])?;
        let line = raw[at..lf].strip_suffix(b"\r")?;
        let colon = memchr::memchr(b':', line)?;
        let name = &line[..colon];
        let value = line[colon + 1..].strip_prefix(b" ")?;
        let (vs, ve) = (at + colon + 2, at + colon + 2 + value.len());
        at = lf + 1;
        // Exactly one space before the value and none after it, so the
        // value needs no trimming; anything else takes the full parser.
        if name.is_empty()
            || value.first().is_some_and(|&c| c == b' ' || c == b'\t')
            || value.last().is_some_and(|&c| c == b' ' || c == b'\t')
        {
            return None;
        }
        // Hop-by-hop fields stay with HTTP/1.1; the framing ones decide
        // how the body is delimited.
        match name.len() {
            14 if name.eq_ignore_ascii_case(b"content-length") => {
                if length.is_some() || value.is_empty() || value.len() > 18 {
                    return None;
                }
                if !value.iter().all(u8::is_ascii_digit) {
                    return None;
                }
                length = Some(
                    value
                        .iter()
                        .fold(0u64, |n, &d| n * 10 + u64::from(d - b'0')),
                );
            }
            17 if name.eq_ignore_ascii_case(b"transfer-encoding") => {
                if chunked || !value.eq_ignore_ascii_case(b"chunked") {
                    return None;
                }
                chunked = true;
                continue;
            }
            10 if name.eq_ignore_ascii_case(b"connection")
                || name.eq_ignore_ascii_case(b"keep-alive") =>
            {
                continue;
            }
            2 if name.eq_ignore_ascii_case(b"te") => continue,
            7 if name.eq_ignore_ascii_case(b"upgrade") || name.eq_ignore_ascii_case(b"trailer") => {
                continue;
            }
            16 if name.eq_ignore_ascii_case(b"proxy-connection") => continue,
            _ => {}
        }
        let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name),
            HeaderValue::from_maybe_shared(shared.slice(vs..ve)),
        ) else {
            return None;
        };
        map.append(name, value);
    }
    if chunked && length.is_some() {
        return None;
    }
    let body = if is_head || status == 204 || status == 304 {
        Body::None
    } else if chunked {
        Body::Chunked
    } else {
        match length {
            Some(0) => Body::None,
            Some(n) => Body::Length(n),
            // Ends with the connection: rare, left to the full parser.
            None => return None,
        }
    };
    Some((status, body, end, map))
}

pub(crate) fn bad(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// Copies the end-to-end fields of the parsed head `raw` into `map`. The
/// values share one copy of the head rather than one allocation each.
fn fill_headers(map: &mut http::HeaderMap, resp: &Head, raw: &[u8]) {
    map.reserve(resp.headers.len());
    let raw = Bytes::copy_from_slice(raw);
    for h in resp.headers.iter() {
        if h.kind.is_hop_by_hop() {
            continue;
        }
        let value = raw.slice(h.value.start as usize..h.value.end as usize);
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(h.name.get(&raw)),
            HeaderValue::from_maybe_shared(value),
        ) {
            map.append(name, value);
        }
    }
}

impl AsyncRead for H2Io {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        loop {
            if let Some(front) = me.rd.front_mut() {
                let n = front.len().min(out.remaining());
                out.put_slice(&front[..n]);
                if n == front.len() {
                    me.rd.pop_front();
                } else {
                    bytes::Buf::advance(front, n);
                }
                return Poll::Ready(Ok(()));
            }
            let Some(body) = &mut me.body else {
                return Poll::Ready(Ok(()));
            };
            match body.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    me.body = None;
                    if me.chunked {
                        me.rd.push_back(Bytes::from_static(b"0\r\n\r\n"));
                    }
                }
                Poll::Ready(Some(Ok(data))) => {
                    let n = data.len();
                    let _ = body.flow_control().release_capacity(n);
                    if n == 0 {
                        continue;
                    }
                    if me.chunked {
                        me.rd.push_back(Bytes::from(format!("{n:x}\r\n")));
                        me.rd.push_back(data);
                        me.rd.push_back(Bytes::from_static(b"\r\n"));
                    } else {
                        me.rd.push_back(data);
                    }
                }
                // The client stopped sending the body or reset the stream.
                Poll::Ready(Some(Err(e))) => {
                    me.body = None;
                    return Poll::Ready(Err(io::Error::other(e)));
                }
            }
        }
    }
}

impl AsyncWrite for H2Io {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if me.done || buf.is_empty() {
            return Poll::Ready(Ok(buf.len()));
        }
        if me.send.is_none() {
            return Poll::Ready(me.write_head(buf));
        }
        me.poll_body(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Frames go out with the connection's next write.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Drop for H2Io {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        match &mut self.send {
            // A body that ends with the connection ends with the stream.
            Some(send) if matches!(self.head.resp.body, Body::Close) => {
                let _ = send.send_data(Bytes::new(), true);
            }
            // Truncated: reset so the client sees it.
            Some(send) => send.send_reset(h2::Reason::INTERNAL_ERROR),
            // 444 or a failed response: no response.
            None => self.respond.send_reset(h2::Reason::INTERNAL_ERROR),
        }
    }
}

/// The fields of a chunked trailer section.
pub(crate) fn trailer_map(raw: &[u8]) -> http::HeaderMap {
    let mut map = http::HeaderMap::new();
    for line in raw.split(|&c| c == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(colon) = line.iter().position(|&c| c == b':') else {
            continue;
        };
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(&line[..colon]),
            HeaderValue::from_bytes(line[colon + 1..].trim_ascii()),
        ) {
            map.append(n, v);
        }
    }
    map
}

/// Sends `bytes` within the stream's flow control window.
pub(crate) async fn data(
    send: &mut SendStream<Bytes>,
    mut bytes: Bytes,
    end: bool,
) -> Result<(), ()> {
    if bytes.is_empty() {
        return send.send_data(bytes, end).map_err(|_| ());
    }
    while !bytes.is_empty() {
        send.reserve_capacity(bytes.len());
        let cap = std::future::poll_fn(|cx| send.poll_capacity(cx))
            .await
            .ok_or(())?
            .map_err(|_| ())?;
        let part = bytes.split_to(cap.min(bytes.len()));
        send.send_data(part, end && bytes.is_empty())
            .map_err(|_| ())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The full parser's view of `raw`: status, body and the end-to-end
    /// fields as the head would be sent.
    fn full(raw: &[u8], is_head: bool) -> (u16, Body, usize, http::HeaderMap) {
        let mut resp = Head::default();
        assert!(parse_response(raw, is_head, &mut resp).unwrap());
        let mut map = http::HeaderMap::new();
        fill_headers(&mut map, &resp, &raw[..resp.head_len]);
        (resp.status, resp.body, resp.head_len, map)
    }

    #[test]
    fn quick_head_agrees_with_the_full_parser() {
        let heads: &[&[u8]] = &[
            b"HTTP/1.1 200 OK\r\nServer: proxelo\r\nContent-Type: text/html\r\nContent-Length: 1024\r\nConnection: keep-alive\r\nETag: \"x\"\r\n\r\nbody",
            b"HTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\nKeep-Alive: timeout=5\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n",
            b"HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nX-Empty: \r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTE: trailers\r\nUpgrade: h2c\r\nTrailer: x\r\nProxy-Connection: x\r\n\r\n",
        ];
        for raw in heads {
            for is_head in [false, true] {
                let (status, body, len, map) = quick_head(raw, is_head).expect("quick");
                let want = full(raw, is_head);
                assert_eq!((status, body, len), (want.0, want.1, want.2), "{raw:?}");
                assert_eq!(map, want.3, "{raw:?}");
            }
        }
    }

    #[test]
    fn quick_head_leaves_unusual_heads_to_the_full_parser() {
        let heads: &[&[u8]] = &[
            // Incomplete.
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n",
            // Interim.
            b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n",
            // Body to the close.
            b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n",
            // HTTP/1.0, spacing, framing the full parser decides.
            b"HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length:1\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nX-Empty:\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX-A: v \r\nContent-Length: 1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n",
            b"HTTP/1.1 200 OK\nContent-Length: 1\r\n\r\n",
        ];
        for raw in heads {
            assert!(quick_head(raw, false).is_none(), "{raw:?}");
        }
    }
}
