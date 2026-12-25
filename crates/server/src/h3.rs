//! HTTP/3 over QUIC on TLS listeners that ask for it, with `quinn` and `h3`.
//!
//! As with HTTP/2, each request stream is read and written as an HTTP/1.1
//! exchange by a [`Conn`], so phases, proxying, logs and metrics are those
//! of HTTP/1.1. The TLS handshake is OpenSSL's,
//! with the listener's settings ([`crate::quic_tls`]).

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::task::{Context, Poll, ready};

use bytes::{Buf as _, Bytes};
use h3::server::RequestStream;
use http::{HeaderMap, Request, Response, StatusCode};
use proxelo_http1::{Body, ChunkedDecoder};
use proxelo_snapshot::Runtime;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::conn::Conn;
use crate::h2::HeadIn;
use crate::io::{Io, Stream};
use crate::quic_tls::{Config, Handshake, Identity};
use crate::tls::TlsInfo;
use crate::{Active, Server, drain};

/// nginx http3_max_concurrent_streams.
const MAX_STREAMS: u32 = 128;
/// nginx NGX_HTTP_V3_MAX_UNI_STREAMS: control and the two QPACK streams.
const MAX_UNI_STREAMS: u32 = 3;
/// nginx's hq-interop ALPN protocol.
pub(crate) const HQ: &[u8] = b"hq-interop";
/// The largest DATA frame sent.
const MAX_DATA: usize = 64 * 1024;
/// nginx quic idle timeout (keepalive_timeout).
const IDLE: std::time::Duration = std::time::Duration::from_secs(75);

/// The QUIC server settings of a listener: TLS 1.3 with its sites'
/// certificates, ALPN "h3" and with http3_hq "hq-interop", and nginx's
/// transport parameters: per-stream credit of http3_stream_buffer_size and
/// that times the streams for the connection.
pub(crate) fn config(rt: &Arc<Runtime>, li: usize) -> Result<quinn::ServerConfig, String> {
    let q = &rt.listeners[li].quic;
    let err = |e: &dyn std::fmt::Display| format!("listeners[{li}].http3: {e}");
    let quic = Config {
        acceptor: crate::tls::quic(rt, li, q.hq)?,
        early_data: rt.listeners[li].tls.as_ref().is_some_and(|t| t.early_data),
        client_auth: rt.listeners[li]
            .tls
            .as_ref()
            .and_then(|t| Some(t.client_auth.as_ref()?.mode)),
    };
    let mut cfg = quinn::ServerConfig::new(Arc::new(quic), Arc::new(token_key(&q.host_key)));
    let window = |n: u64| quinn::VarInt::from_u64(n).map_err(|e| err(&e));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(MAX_STREAMS.into())
        .max_concurrent_uni_streams(MAX_UNI_STREAMS.into())
        .stream_receive_window(window(q.stream_buffer)?)
        .receive_window(window(
            q.stream_buffer
                .saturating_mul(u64::from(MAX_STREAMS + MAX_UNI_STREAMS)),
        )?)
        .enable_segmentation_offload(q.gso)
        .max_idle_timeout(Some(IDLE.try_into().map_err(|e| err(&e))?));
    cfg.transport_config(Arc::new(transport));
    Ok(cfg)
}

/// The key address validation tokens (Retry and NEW_TOKEN) are sealed
/// with: nginx's av_token_key derived from quic_host_key, or random
/// without one.
fn token_key(host_key: &[u8]) -> aws_lc_rs::hkdf::Prk {
    let key = if host_key.is_empty() {
        rand_key()
    } else {
        derive_key("av_token_key", host_key)
    };
    aws_lc_rs::hkdf::Prk::new_less_safe(aws_lc_rs::hkdf::HKDF_SHA256, &key)
}

/// The endpoint's settings: the stateless reset key, nginx's sr_token_key
/// derived from quic_host_key, so a reset made after a restart still ends
/// the client's connection.
pub(crate) fn endpoint_config(host_key: &[u8]) -> quinn::EndpointConfig {
    if host_key.is_empty() {
        return quinn::EndpointConfig::default();
    }
    let key = derive_key("sr_token_key", host_key);
    quinn::EndpointConfig::new(Arc::new(aws_lc_rs::hmac::Key::new(
        aws_lc_rs::hmac::HMAC_SHA256,
        &key,
    )))
}

/// A 32-byte key derived from quic_host_key as nginx's ngx_quic_derive_key
/// derives it: HKDF-SHA256 with the salt "ngx_quic" and the info
/// `0, 32, len(label), label, 0`.
fn derive_key(label: &str, host_key: &[u8]) -> [u8; 32] {
    let mut info = vec![0, 32, label.len() as u8];
    info.extend_from_slice(label.as_bytes());
    info.push(0);
    let mut key = [0u8; 32];
    aws_lc_rs::hkdf::Salt::new(aws_lc_rs::hkdf::HKDF_SHA256, b"ngx_quic")
        .extract(host_key)
        .expand(&[&info], Len(32))
        .and_then(|okm| okm.fill(&mut key))
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    key
}

pub(crate) struct Len(pub usize);

impl aws_lc_rs::hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn rand_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    aws_lc_rs::rand::fill(&mut k).expect("the system random source works");
    k
}

impl Server {
    /// Serves HTTP/3 on `socket` until the task is aborted. The QUIC
    /// settings follow the active snapshot's listener for `addr`.
    pub(crate) async fn serve_quic(
        self: Arc<Self>,
        addr: SocketAddr,
        socket: std::net::UdpSocket,
    ) -> std::io::Result<()> {
        let active = self.active();
        let Some(cfg) = active.quic_config(addr) else {
            return Ok(());
        };
        // The reset key stays the socket's for its life, as nginx's does
        // until the listen socket is opened anew.
        let host_key = active.quic_listener(addr).map(|l| &*l.quic.host_key);
        let endpoint_cfg = endpoint_config(host_key.unwrap_or_default());
        drop(active);
        let mut current = Arc::new(cfg.clone());
        let endpoint =
            quinn::Endpoint::new(endpoint_cfg, Some(cfg), socket, Arc::new(Turns::default()))?;
        let guard = EndpointGuard(endpoint.clone());
        let mut generation = self.active().quic_generation();
        loop {
            tokio::select! {
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else { break };
                    // A snapshot swap changes certificates: new handshakes use
                    // the active snapshot's settings. `incoming` has those the
                    // endpoint had when it came, so it is told.
                    let active = self.active();
                    if active.quic_generation() != generation {
                        generation = active.quic_generation();
                        if let Some(cfg) = active.quic_config(addr) {
                            current = Arc::new(cfg.clone());
                            endpoint.set_server_config(Some(cfg));
                        }
                    }
                    // quic_retry: an address not validated yet gets a
                    // Retry packet; the client comes back with its token.
                    let retry = active.quic_listener(addr).is_some_and(|l| l.quic.retry);
                    drop(active);
                    if retry && !incoming.remote_address_validated() {
                        let _ = incoming.retry();
                        continue;
                    }
                    tokio::spawn(self.clone().quic_connection(addr, incoming, current.clone()));
                }
                () = drain::started() => {
                    // No new connections; open ones finish their requests.
                    endpoint.set_server_config(None);
                }
            }
        }
        drop(guard);
        Ok(())
    }

    async fn quic_connection(
        self: Arc<Self>,
        addr: SocketAddr,
        incoming: quinn::Incoming,
        config: Arc<quinn::ServerConfig>,
    ) {
        let peer = incoming.remote_address();
        // With 0-RTT accepted, requests are served while the handshake goes
        // on; quinn ends the connection when it fails.
        let handshake = async {
            let mut connecting = incoming.accept_with(config).ok()?;
            let hs = connecting.handshake_data().await.ok()?;
            let hs = *hs.downcast::<Handshake>().ok()?;
            let conn = if hs.early {
                connecting.into_0rtt().ok()?.0
            } else {
                connecting.await.ok()?
            };
            Some((conn, hs))
        };
        let Ok(Some((conn, hs))) = tokio::time::timeout(crate::HANDSHAKE_TIMEOUT, handshake).await
        else {
            crate::metrics::tls_handshake_error();
            return;
        };
        crate::metrics::connection_opened();
        let _closed = crate::scopeguard(crate::metrics::connection_closed);
        let mut info = hs.info;
        // The client's certificate came after the hello `info` is from.
        let identity = conn.peer_identity().and_then(|i| i.downcast().ok());
        if let Some(i) = identity.map(|i: Box<Identity>| *i) {
            info = i.info;
            info.check_ocsp(i.ocsp).await;
        }
        let info = Arc::new(info);
        let done = hs.done;
        let hq = *hs.alpn == *HQ;
        let local = conn
            .local_ip()
            .map_or(addr, |ip| SocketAddr::new(ip, addr.port()));
        if hq {
            self.hq_connection(addr, local, peer, (info, done), conn)
                .await;
            return;
        }
        let Ok(mut h3) = h3::server::builder()
            .max_field_section_size(32 * 1024)
            .build::<_, Bytes>(h3_quinn::Connection::new(conn))
            .await
        else {
            return;
        };
        let in_flight = Arc::new(AtomicU32::new(0));
        let mut closing = false;
        loop {
            let next = if closing {
                h3.accept().await
            } else {
                tokio::select! {
                    next = h3.accept() => next,
                    () = drain::started() => {
                        // GOAWAY; requests already open finish.
                        let _ = h3.shutdown(0).await;
                        closing = true;
                        continue;
                    }
                }
            };
            let Ok(Some(resolver)) = next else {
                return;
            };
            if in_flight.load(Ordering::Relaxed) >= MAX_STREAMS {
                continue;
            }
            in_flight.fetch_add(1, Ordering::Relaxed);
            let counted = InFlight(in_flight.clone());
            let server = self.clone();
            let info = info.clone();
            let early = !done.load(Ordering::Relaxed);
            tokio::spawn(async move {
                // Boxed as for HTTP/2: spawning does not copy the state.
                crate::boxed(|| async move {
                    if let Ok((req, stream)) = resolver.resolve_request().await {
                        request(server, addr, local, peer, (info, early), req, stream).await;
                    }
                })
                .await;
                drop(counted);
            });
        }
    }
}

impl Server {
    /// hq-interop (http3_hq): each bidirectional stream carries one HTTP/1.x
    /// or HTTP/0.9 exchange as it would on TCP, served by a [`Conn`] on the
    /// stream itself; the answer ends with the stream. As for HTTP/3, at
    /// most MAX_STREAMS are open at once.
    async fn hq_connection(
        self: Arc<Self>,
        addr: SocketAddr,
        local: SocketAddr,
        peer: SocketAddr,
        (info, done): (Arc<TlsInfo>, Arc<AtomicBool>),
        conn: quinn::Connection,
    ) {
        loop {
            let next = tokio::select! {
                s = conn.accept_bi() => s,
                () = drain::started() => {
                    // Open streams finish; no new ones.
                    conn.close(0u32.into(), b"");
                    return;
                }
            };
            let Ok((send, recv)) = next else {
                return;
            };
            let server = self.clone();
            let info = info.clone();
            let early = !done.load(Ordering::Relaxed);
            tokio::spawn(async move {
                let mut c = Conn::new(Stream::quic(send, recv), addr, local, peer);
                c.buf.set_all_early(early);
                c.x.tls = Some(info);
                c.x.h3 = true;
                c.x.hq = true;
                c.serve(move || server.active()).await;
            });
        }
    }
}

impl Active {
    /// The QUIC settings of the HTTP/3 listener bound to `addr`.
    fn quic_config(&self, addr: SocketAddr) -> Option<quinn::ServerConfig> {
        let i = self.quic_index(addr)?;
        self.quic.get(i)?.clone()
    }

    /// The HTTP/3 listener bound to `addr`.
    fn quic_listener(&self, addr: SocketAddr) -> Option<&proxelo_snapshot::Listener> {
        Some(&self.rt.listeners[self.quic_index(addr)?])
    }

    fn quic_index(&self, addr: SocketAddr) -> Option<usize> {
        self.rt
            .listeners
            .iter()
            .position(|l| l.http3 && l.addrs.contains(&addr))
    }

    /// Distinguishes snapshots, so endpoints pick up new certificates.
    fn quic_generation(&self) -> usize {
        Arc::as_ptr(&self.rt) as usize
    }
}

/// Tokio for quinn, with the connections' tasks taking their [`Turn`].
#[derive(Debug, Default)]
struct Turns {
    /// The endpoint's own task was spawned; it is the first.
    endpoint: AtomicBool,
}

impl quinn::Runtime for Turns {
    fn new_timer(&self, i: std::time::Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        quinn::TokioRuntime.new_timer(i)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        if self.endpoint.swap(true, Ordering::Relaxed) {
            tokio::spawn(Turn {
                future,
                waited: false,
            });
        } else {
            tokio::spawn(future);
        }
    }

    fn wrap_udp_socket(
        &self,
        s: std::net::UdpSocket,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        quinn::TokioRuntime.wrap_udp_socket(s)
    }

    fn now(&self) -> std::time::Instant {
        quinn::TokioRuntime.now()
    }
}

/// A connection's task. A stream that writes wakes it, and tokio runs a task
/// just woken before those already queued: each response would go out by
/// itself. Woken, it goes behind the queued tasks once, so what they write
/// shares packets and sends, as for HTTP/2.
struct Turn {
    future: Pin<Box<dyn Future<Output = ()> + Send>>,
    waited: bool,
}

impl Future for Turn {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.waited = !self.waited;
        if self.waited {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.future.as_mut().poll(cx)
    }
}

/// Closes the endpoint when the serving task ends or is aborted.
struct EndpointGuard(quinn::Endpoint);

impl Drop for EndpointGuard {
    fn drop(&mut self) {
        self.0.close(0u32.into(), b"");
    }
}

/// Counts a stream as in flight until dropped.
struct InFlight(Arc<AtomicU32>);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Writes the request head an HTTP/1.1 client would send for `req`.
fn head(req: &Request<()>, out: &mut Vec<u8>) {
    let target = req.uri().path_and_query().map_or("/", |p| p.as_str());
    out.extend_from_slice(req.method().as_str().as_bytes());
    out.push(b' ');
    out.extend_from_slice(target.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");
    if !req.headers().contains_key(http::header::HOST)
        && let Some(a) = req.uri().authority()
    {
        out.extend_from_slice(b"Host: ");
        out.extend_from_slice(a.as_str().as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    for (name, value) in req.headers() {
        // The body is always re-framed as chunked below.
        if name == http::header::CONTENT_LENGTH || name == http::header::TRANSFER_ENCODING {
            continue;
        }
        out.extend_from_slice(name.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
}

type Stream3 = RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

async fn request(
    server: Arc<Server>,
    listener: SocketAddr,
    local: SocketAddr,
    peer: SocketAddr,
    // Whether it came before the handshake ended, too.
    (info, early): (Arc<TlsInfo>, bool),
    req: Request<()>,
    stream: Stream3,
) {
    let is_head = req.method() == http::Method::HEAD;
    let (send, mut recv) = stream.split();
    // The first DATA frame tells whether there is a body, before the head
    // is written: HTTP/3 has no Content-Length obligation.
    let first = match recv.recv_data().await {
        Ok(d) => d.map(|mut b| b.copy_to_bytes(b.remaining())),
        Err(_) => return,
    };
    let mut start = Vec::with_capacity(512);
    head(&req, &mut start);
    if first.is_some() {
        start.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    }
    // One request per stream.
    start.extend_from_slice(b"Connection: close\r\n\r\n");
    let io = H3Io::new(start, first, recv, send, is_head);
    let mut c = Conn::new(Stream::h3(io), listener, local, peer);
    crate::h2::lend_buffers(&mut c);
    c.buf.set_all_early(early);
    c.x.tls = Some(info);
    c.x.h3 = true;
    c.out.reserve(2048);
    c.serve(move || -> Arc<Active> { server.active() }).await;
    if let Io::H3(s) = &mut c.client.io {
        s.end().await;
    }
    crate::h2::keep_buffers(&mut c);
}

type Recv = RequestStream<h3_quinn::RecvStream, Bytes>;

/// The sending side of a request stream. Dropped before the response is
/// complete it resets the stream: quinn would end it as if it were.
struct Out {
    send: RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    done: bool,
}

impl Drop for Out {
    fn drop(&mut self) {
        if !self.done {
            self.send.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
        }
    }
}

/// What one write to the stream sends, in this order.
#[derive(Default)]
struct Part {
    head: Option<Response<()>>,
    data: Bytes,
    trailers: Option<HeaderMap>,
    /// The response ends here.
    end: bool,
}

impl Out {
    async fn put(mut self, p: Part) -> io::Result<Self> {
        let gone = |_| io::Error::from(io::ErrorKind::BrokenPipe);
        if let Some(r) = p.head {
            self.send.send_response(r).await.map_err(gone)?;
        }
        if !p.data.is_empty() {
            self.send.send_data(p.data).await.map_err(gone)?;
        }
        if let Some(t) = p.trailers {
            self.send.send_trailers(t).await.map_err(gone)?;
        }
        if p.end {
            self.send.finish().await.map_err(gone)?;
            self.done = true;
        }
        Ok(self)
    }
}

/// A write waiting for the client's flow control, and the bytes it took.
type Busy = (Pin<Box<dyn Future<Output = io::Result<Out>> + Send>>, usize);

/// One HTTP/3 stream as the byte stream of an HTTP/1.1 exchange: reads yield
/// the request as HTTP/1.1, and the HTTP/1.1 response written is sent as
/// HTTP/3 frames as it arrives.
pub(crate) struct H3Io {
    /// Request bytes ready to read: the head, then body pieces.
    rd: VecDeque<Bytes>,
    /// The request body still to come; `None` once it ended.
    body: Option<Recv>,
    /// `None` while a write is under way, and once one failed.
    out: Option<Out>,
    busy: Option<Busy>,
    head: HeadIn,
    /// The final response head was taken.
    headed: bool,
    /// Body bytes still due for a body of known length.
    left: u64,
    dec: ChunkedDecoder,
    /// A chunked response's trailer section, sent as HTTP/3 trailers.
    trailer: Vec<u8>,
    /// The response is complete; anything written after it is dropped.
    done: bool,
}

impl H3Io {
    /// `first` is the first piece of the body, `None` without a body.
    fn new(
        head: Vec<u8>,
        first: Option<Bytes>,
        recv: Recv,
        send: RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
        is_head: bool,
    ) -> Self {
        let mut rd = VecDeque::with_capacity(4);
        rd.push_back(Bytes::from(head));
        let body = first.is_some().then_some(recv);
        if let Some(data) = first {
            push_chunk(&mut rd, data);
        }
        Self {
            rd,
            body,
            out: Some(Out { send, done: false }),
            busy: None,
            head: HeadIn::new(is_head),
            headed: false,
            left: 0,
            dec: ChunkedDecoder::new(),
            trailer: Vec::new(),
            done: false,
        }
    }

    /// Ends a response whose body ends with the connection. Any other one
    /// that is not complete is reset when this is dropped.
    async fn end(&mut self) {
        if self.headed
            && !self.done
            && matches!(self.head.resp.body, Body::Close)
            && let Some(out) = self.out.take()
        {
            let end = Part {
                end: true,
                ..Part::default()
            };
            _ = out.put(end).await;
        }
    }

    /// Takes response bytes of `buf`, returning what they send and how many
    /// they are.
    fn take(&mut self, buf: &[u8]) -> io::Result<(Part, usize)> {
        let mut part = Part::default();
        let mut at = 0;
        if !self.headed {
            let (n, head) = self.head.take(buf)?;
            at = n;
            let Some((status, map)) = head else {
                return Ok((part, at));
            };
            // 103 Early Hints goes on (nginx early_hints, which the request
            // code decided); other interim responses do not.
            if status < 200 && status != 103 {
                return Ok((part, at));
            }
            let mut r = Response::new(());
            *r.status_mut() =
                StatusCode::from_u16(status).map_err(|_| crate::h2::bad("bad status"))?;
            *r.headers_mut() = map;
            part.head = Some(r);
            if status == 103 {
                return Ok((part, at));
            }
            self.headed = true;
            match self.head.resp.body {
                Body::None | Body::Length(0) => {
                    self.done = true;
                    part.end = true;
                    return Ok((part, at));
                }
                Body::Length(n) => self.left = n,
                _ => {}
            }
        }
        let buf = &buf[at..];
        let buf = &buf[..buf.len().min(MAX_DATA)];
        if buf.is_empty() {
            return Ok((part, at));
        }
        at += match self.head.resp.body {
            Body::Length(_) => {
                let n = self.left.min(buf.len() as u64) as usize;
                self.left -= n as u64;
                self.done = self.left == 0;
                part.data = Bytes::copy_from_slice(&buf[..n]);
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
                    .map_err(|_| crate::h2::bad("malformed chunked body"))?;
                self.done = self.dec.is_done();
                part.data = Bytes::from(data);
                if self.done && !self.trailer.is_empty() {
                    part.trailers = Some(crate::h2::trailer_map(&self.trailer));
                }
                n
            }
            _ => {
                part.data = Bytes::copy_from_slice(buf);
                buf.len()
            }
        };
        part.end = self.done;
        Ok((part, at))
    }
}

/// Queues `data` as a chunk of the request body.
fn push_chunk(rd: &mut VecDeque<Bytes>, data: Bytes) {
    if !data.is_empty() {
        rd.push_back(Bytes::from(format!("{:x}\r\n", data.len())));
        rd.push_back(data);
        rd.push_back(Bytes::from_static(b"\r\n"));
    }
}

impl AsyncRead for H3Io {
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
                    front.advance(n);
                }
                return Poll::Ready(Ok(()));
            }
            let Some(body) = &mut me.body else {
                return Poll::Ready(Ok(()));
            };
            match ready!(body.poll_recv_data(cx)) {
                Ok(Some(mut data)) => {
                    let data = data.copy_to_bytes(data.remaining());
                    push_chunk(&mut me.rd, data);
                }
                Ok(None) => {
                    me.body = None;
                    me.rd.push_back(Bytes::from_static(b"0\r\n\r\n"));
                }
                // The client reset the stream.
                Err(e) => {
                    me.body = None;
                    return Poll::Ready(Err(io::Error::other(e)));
                }
            }
        }
    }
}

impl AsyncWrite for H3Io {
    /// Pending while the client's flow control holds the bytes back, so the
    /// request code waits for the client as it would for a slow socket.
    /// They are taken by then: a pending write must be polled to its end or
    /// be the last.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if me.busy.is_none() {
            if me.done || buf.is_empty() {
                return Poll::Ready(Ok(buf.len()));
            }
            let (part, taken) = me.take(buf)?;
            if part.head.is_none() && part.data.is_empty() && !part.end {
                return Poll::Ready(Ok(taken));
            }
            let out = me.out.take().ok_or(io::ErrorKind::BrokenPipe)?;
            me.busy = Some((Box::pin(out.put(part)), taken));
        }
        let (put, taken) = me.busy.as_mut().expect("set above");
        let taken = *taken;
        let r = ready!(put.as_mut().poll(cx));
        me.busy = None;
        me.out = Some(r?);
        Poll::Ready(Ok(taken))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Frames go out with the connection's next packets.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn host_key_derivation_matches_nginx() {
        // OpenSSL's HKDF over the same inputs: salt "ngx_quic", key 32 x
        // 0x01, info 00 20 0c "sr_token_key" 00.
        let k = super::derive_key("sr_token_key", &[1u8; 32]);
        assert_eq!(hex(&k), SR);
        let k = super::derive_key("av_token_key", &[1u8; 32]);
        assert_eq!(hex(&k), AV);
        assert_ne!(
            super::derive_key("sr_token_key", &[2u8; 32]),
            super::derive_key("sr_token_key", &[1u8; 32])
        );
    }

    const SR: &str = "41513f0b97215760adf9f16759e2075f8f2e66b660f0ef494086aeb913571ffb";
    const AV: &str = "79e804abd32bf640eb447c78c322716b65a00ac0ac4df02a4aa3fd5f6ce84264";

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
