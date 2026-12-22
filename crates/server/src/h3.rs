//! HTTP/3 over QUIC on TLS listeners that ask for it, with `quinn` and `h3`.
//!
//! As with HTTP/2, each request stream is written as an HTTP/1.1 message
//! into an in-memory pipe and served by a [`Conn`], so phases, proxying,
//! logs and metrics are those of HTTP/1.1. QUIC carries its own TLS 1.3
//! (rustls); the certificate is chosen by SNI the way the OpenSSL
//! listeners choose it.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use bytes::{Buf as _, Bytes};
use h3::server::RequestStream;
use http::{HeaderName, HeaderValue, Request, Response, StatusCode};
use proxelo_http1::{Body, ChunkedDecoder, Response as Head, parse_response};
use proxelo_snapshot::Runtime;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::buf::Buf;
use crate::conn::Conn;
use crate::io::Stream;
use crate::tls::TlsInfo;
use crate::{Active, Server, drain};

/// nginx http3_max_concurrent_streams.
const MAX_STREAMS: u32 = 128;
/// nginx NGX_HTTP_V3_MAX_UNI_STREAMS: control and the two QPACK streams.
const MAX_UNI_STREAMS: u32 = 3;
/// nginx's hq-interop ALPN protocol.
const HQ: &[u8] = b"hq-interop";
const PIPE: usize = 64 * 1024;
const MAX_HEAD: usize = 64 * 1024;
/// nginx quic idle timeout (keepalive_timeout).
const IDLE: std::time::Duration = std::time::Duration::from_secs(75);

/// The QUIC server settings of a listener: TLS 1.3 with its sites'
/// certificates, ALPN "h3" and with http3_hq "hq-interop", and nginx's
/// transport parameters: per-stream credit of http3_stream_buffer_size and
/// that times the streams for the connection.
pub(crate) fn config(rt: &Arc<Runtime>, li: usize) -> Result<quinn::ServerConfig, String> {
    let q = &rt.listeners[li].quic;
    let err = |e: &dyn std::fmt::Display| format!("listeners[{li}].http3: {e}");
    let mut keys: Vec<Option<Arc<CertifiedKey>>> = Vec::with_capacity(rt.certificates.len());
    for c in rt.certificates.iter() {
        keys.push(Some(certified(c).map_err(|e| err(&e))?));
    }
    let default = rt.listeners[li]
        .tls
        .as_ref()
        .and_then(|t| t.default_certificate)
        .and_then(|c| keys[c as usize].clone());
    let resolver = Resolver {
        rt: Arc::clone(rt),
        listener: li,
        keys,
        default,
    };
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if let Some(t) = &rt.listeners[li].tls
        && !t.groups.is_empty()
    {
        provider.kx_groups = kx_groups(&t.groups).map_err(|e| err(&e))?;
    }
    let provider = Arc::new(provider);
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| err(&e))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    tls.alpn_protocols = vec![b"h3".to_vec()];
    if q.hq {
        tls.alpn_protocols.push(HQ.to_vec());
    }
    tls.max_early_data_size = 0;
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(|e| err(&e))?;
    let quic = SuiteConfig(Arc::new(quic));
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

/// The listener's key exchange groups (ssl_ecdh_curve, OpenSSL names,
/// colon separated) as rustls groups, in order. The list also serves TCP,
/// where OpenSSL has groups QUIC's provider lacks (secp521r1,
/// SecP384r1MLKEM1024, ffdhe*); HTTP/3 leaves those out, and only a list
/// with none it has is an error. Without groups the provider's defaults
/// apply, X25519MLKEM768 first.
fn kx_groups(list: &str) -> Result<Vec<&'static dyn rustls::crypto::SupportedKxGroup>, String> {
    use rustls::crypto::aws_lc_rs::kx_group;
    let groups: Vec<_> = list
        .split(':')
        .filter_map(|n| {
            Some(match n.to_ascii_lowercase().as_str() {
                "x25519mlkem768" => kx_group::X25519MLKEM768,
                "secp256r1mlkem768" => kx_group::SECP256R1MLKEM768,
                "mlkem768" => kx_group::MLKEM768,
                "mlkem1024" => kx_group::MLKEM1024,
                "x25519" => kx_group::X25519,
                "prime256v1" | "secp256r1" | "p-256" => kx_group::SECP256R1,
                "secp384r1" | "p-384" => kx_group::SECP384R1,
                _ => return None,
            })
        })
        .collect();
    if groups.is_empty() && list.split(':').any(|n| !n.is_empty()) {
        return Err(format!(
            "none of the key exchange groups {list:?} is available for HTTP/3"
        ));
    }
    Ok(groups)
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

struct Len(usize);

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

/// A certificate in rustls form.
fn certified(c: &proxelo_snapshot::Certificate) -> Result<Arc<CertifiedKey>, String> {
    let chain = c
        .chain
        .iter()
        .map(|x| x.to_der().map(CertificateDer::from))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    let der = c.key.private_key_to_pkcs8().map_err(|e| e.to_string())?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der));
    let signer =
        rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).map_err(|e| e.to_string())?;
    Ok(Arc::new(CertifiedKey::new(chain, signer)))
}

/// Picks the certificate of the site the SNI name selects, as the OpenSSL
/// servername callback does.
#[derive(Debug)]
struct Resolver {
    rt: Arc<Runtime>,
    listener: usize,
    keys: Vec<Option<Arc<CertifiedKey>>>,
    default: Option<Arc<CertifiedKey>>,
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let Some(name) = hello.server_name() else {
            return self.default.clone();
        };
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let site = match self.rt.listeners[self.listener].site(Some(name.as_bytes())) {
            Ok(Some(s)) => Some(s),
            _ => None,
        };
        site.and_then(|s| self.rt.sites[s as usize].certificates.first())
            .and_then(|&c| self.keys[c as usize].clone())
            .or_else(|| self.default.clone())
    }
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
        let endpoint = quinn::Endpoint::new(
            endpoint_cfg,
            Some(cfg),
            socket,
            Arc::new(quinn::TokioRuntime),
        )?;
        let guard = EndpointGuard(endpoint.clone());
        let mut generation = self.active().quic_generation();
        loop {
            tokio::select! {
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else { break };
                    // A snapshot swap changes certificates: new handshakes use
                    // the active snapshot's settings.
                    let active = self.active();
                    if active.quic_generation() != generation {
                        generation = active.quic_generation();
                        if let Some(cfg) = active.quic_config(addr) {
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
                    tokio::spawn(self.clone().quic_connection(addr, incoming));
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

    async fn quic_connection(self: Arc<Self>, addr: SocketAddr, incoming: quinn::Incoming) {
        let peer = incoming.remote_address();
        let Ok(Ok(conn)) = tokio::time::timeout(crate::HANDSHAKE_TIMEOUT, incoming).await else {
            crate::metrics::tls_handshake_error();
            return;
        };
        crate::metrics::connection_opened();
        let _closed = crate::scopeguard(crate::metrics::connection_closed);
        let hs = conn
            .handshake_data()
            .and_then(|d| d.downcast::<Handshake>().ok());
        let cipher = hs.as_ref().map_or("", |d| suite_name(d.suite));
        // QUIC asks for no client certificate: a listener that requires one
        // refuses these requests as it does any without one.
        let client_auth = self
            .active()
            .quic_listener(addr)
            .and_then(|l| l.tls.as_ref()?.client_auth.as_ref())
            .map(|c| c.mode);
        let mut info = TlsInfo {
            protocol: "TLSv1.3",
            cipher,
            client_auth,
            ..TlsInfo::default()
        };
        if let Some(h) = &hs
            && proxelo_snapshot::uses_tls_details()
        {
            h.details(&mut info);
        }
        let hs = hs.map(|d| d.data);
        let hq = hs.as_ref().and_then(|d| d.protocol.as_deref()) == Some(HQ);
        info.server_name = hs
            .and_then(|d| d.server_name)
            .map(|n| n.to_ascii_lowercase().into_bytes().into())
            .unwrap_or_default();
        let local = conn
            .local_ip()
            .map_or(addr, |ip| SocketAddr::new(ip, addr.port()));
        if hq {
            self.hq_connection(addr, local, peer, info, conn).await;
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
            let done = InFlight(in_flight.clone());
            let server = self.clone();
            let info = info.clone();
            tokio::spawn(async move {
                if let Ok((req, stream)) = resolver.resolve_request().await {
                    request(server, addr, local, peer, info, req, stream).await;
                }
                drop(done);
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
        info: TlsInfo,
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
            tokio::spawn(async move {
                let mut c = Conn::new(Stream::quic(send, recv), addr, local, peer);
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
    info: TlsInfo,
    req: Request<()>,
    stream: Stream3,
) {
    let is_head = req.method() == http::Method::HEAD;
    let (send, mut recv) = stream.split();
    // The request body, if any, is read before the head is written: HTTP/3
    // has no Content-Length obligation, and the first DATA frame tells
    // whether there is a body.
    let first = match recv.recv_data().await {
        Ok(d) => d.map(|mut b| b.copy_to_bytes(b.remaining())),
        Err(_) => return,
    };
    let (mut ours, theirs) = tokio::io::duplex(PIPE);
    let mut c = Conn::new(Stream::pipe(theirs), listener, local, peer);
    c.x.tls = Some(info);
    c.x.h3 = true;
    let active = move || -> Arc<Active> { server.active() };
    let served = tokio::spawn(async move { c.serve(active).await });

    let mut start = Vec::with_capacity(512);
    head(&req, &mut start);
    let chunked = first.is_some();
    if chunked {
        start.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    }
    start.extend_from_slice(b"Connection: close\r\n\r\n");
    let (mut rd, mut wr) = tokio::io::split(&mut ours);
    let body = async {
        wr.write_all(&start).await?;
        let mut next = first;
        while let Some(data) = next {
            if !data.is_empty() {
                wr.write_all(format!("{:x}\r\n", data.len()).as_bytes())
                    .await?;
                wr.write_all(&data).await?;
                wr.write_all(b"\r\n").await?;
            }
            next = recv
                .recv_data()
                .await
                .map_err(std::io::Error::other)?
                .map(|mut b| b.copy_to_bytes(b.remaining()));
        }
        if chunked {
            wr.write_all(b"0\r\n\r\n").await?;
        }
        Ok::<_, std::io::Error>(())
    };
    let mut send = send;
    let out = relay(&mut rd, &mut send, is_head);
    let (_, sent) = tokio::join!(body, out);
    if sent.is_err() {
        send.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
    }
    drop(ours);
    let _ = served.await;
}

/// Reads the HTTP/1.1 response from the pipe and sends it as HTTP/3.
async fn relay<R: tokio::io::AsyncRead + Unpin>(
    rd: &mut R,
    send: &mut RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    is_head: bool,
) -> Result<(), ()> {
    let mut buf = Buf::new();
    let mut resp = Head::default();
    loop {
        if buf.end > 0 && parse_response(buf.filled(), is_head, &mut resp).map_err(|_| ())? {
            if resp.status >= 200 {
                break;
            }
            // 103 Early Hints goes on (nginx early_hints, which the request
            // code decided); an HTTP/3 response may follow interim ones.
            if resp.status == 103 {
                let mut r = Response::builder().status(StatusCode::EARLY_HINTS);
                for h in resp.headers.iter() {
                    if let (Ok(name), Ok(value)) = (
                        HeaderName::from_bytes(h.name.get(&buf.data)),
                        HeaderValue::from_bytes(h.value.get(&buf.data)),
                    ) {
                        r = r.header(name, value);
                    }
                }
                if let Ok(r) = r.body(()) {
                    send.send_response(r).await.map_err(|_| ())?;
                }
            }
            buf.consume(resp.head_len);
            continue;
        }
        if buf.end >= MAX_HEAD || buf.fill(rd, 4096, MAX_HEAD).await.map_err(|_| ())? == 0 {
            return Err(());
        }
    }
    let mut r = Response::builder().status(StatusCode::from_u16(resp.status).map_err(|_| ())?);
    for h in resp.headers.iter() {
        if h.kind.is_hop_by_hop() {
            continue;
        }
        let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(h.name.get(&buf.data)),
            HeaderValue::from_bytes(h.value.get(&buf.data)),
        ) else {
            continue;
        };
        r = r.header(name, value);
    }
    send.send_response(r.body(()).map_err(|_| ())?)
        .await
        .map_err(|_| ())?;
    buf.consume(resp.head_len);
    if matches!(resp.body, Body::None) {
        return send.finish().await.map_err(|_| ());
    }
    let mut left = match resp.body {
        Body::Length(n) => n,
        _ => 0,
    };
    let mut dec = ChunkedDecoder::new();
    let mut chunk = Vec::new();
    let mut trailer = Vec::new();
    loop {
        chunk.clear();
        let done = match resp.body {
            Body::Length(_) => {
                let take = left.min(buf.end as u64) as usize;
                chunk.extend_from_slice(&buf.data[..take]);
                buf.consume(take);
                left -= take as u64;
                left == 0
            }
            Body::Chunked => {
                let data = &buf.data[..buf.end];
                let take = dec
                    .advance_full(
                        data,
                        |r| chunk.extend_from_slice(&data[r]),
                        |c| trailer.push(c),
                    )
                    .map_err(|_| ())?;
                buf.consume(take);
                dec.is_done()
            }
            _ => {
                chunk.extend_from_slice(buf.filled());
                buf.end = 0;
                false
            }
        };
        if !chunk.is_empty() {
            send.send_data(Bytes::copy_from_slice(&chunk))
                .await
                .map_err(|_| ())?;
        }
        if done {
            if !trailer.is_empty() {
                send.send_trailers(crate::h2::trailer_map(&trailer))
                    .await
                    .map_err(|_| ())?;
            }
            return send.finish().await.map_err(|_| ());
        }
        let mut tmp = [0u8; 16 * 1024];
        let n = rd.read(&mut tmp).await.map_err(|_| ())?;
        if n == 0 {
            return if matches!(resp.body, Body::Close) {
                send.finish().await.map_err(|_| ())
            } else {
                Err(())
            };
        }
        if buf.data.len() < buf.end + n {
            buf.data.resize(buf.end + n, 0);
        }
        buf.data[buf.end..buf.end + n].copy_from_slice(&tmp[..n]);
        buf.end += n;
    }
}

#[cfg(test)]
mod kx_tests {
    use rustls::NamedGroup;

    use super::kx_groups;

    fn names(list: &str) -> Result<Vec<NamedGroup>, String> {
        kx_groups(list).map(|g| g.iter().map(|g| g.name()).collect())
    }

    #[test]
    fn openssl_names_map_in_order() {
        assert_eq!(
            names("X25519MLKEM768:x25519:prime256v1:P-384").unwrap(),
            [
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1
            ]
        );
        assert_eq!(names("secp256r1").unwrap(), [NamedGroup::secp256r1]);
    }

    #[test]
    fn groups_quic_lacks_are_left_out() {
        assert_eq!(
            names("X25519MLKEM768:SecP384r1MLKEM1024:secp521r1:prime256v1").unwrap(),
            [NamedGroup::X25519MLKEM768, NamedGroup::secp256r1]
        );
        let e = names("secp521r1:ffdhe2048").unwrap_err();
        assert!(e.contains("ffdhe2048"), "{e}");
        assert!(names("").unwrap().is_empty());
    }

    #[test]
    fn the_default_provider_prefers_x25519mlkem768() {
        let p = rustls::crypto::aws_lc_rs::default_provider();
        assert_eq!(p.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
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

/// quinn's rustls server crypto, with the cipher suite of each connection
/// read from its ServerHello: quinn does not tell it.
struct SuiteConfig(Arc<quinn::crypto::rustls::QuicServerConfig>);

impl quinn::crypto::ServerConfig for SuiteConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &quinn::ConnectionId,
    ) -> Result<quinn::crypto::Keys, quinn::crypto::UnsupportedVersion> {
        self.0.initial_keys(version, dst_cid)
    }

    fn retry_tag(
        &self,
        version: u32,
        orig_dst_cid: &quinn::ConnectionId,
        packet: &[u8],
    ) -> [u8; 16] {
        self.0.retry_tag(version, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &quinn_proto::transport_parameters::TransportParameters,
    ) -> Box<dyn quinn::crypto::Session> {
        Box::new(SuiteSession {
            inner: Arc::clone(&self.0).start_session(version, params),
            suite: 0,
            group: 0,
            hello: None,
            hello_part: Vec::new(),
        })
    }
}

/// A connection's handshake data with its cipher suite, key exchange
/// group and what the client offered.
struct Handshake {
    data: Box<quinn::crypto::rustls::HandshakeData>,
    suite: u16,
    group: u16,
    hello: Option<Arc<Offered>>,
}

/// The cipher suites and groups of a ClientHello, as TLS IDs.
#[derive(Debug, Default, PartialEq, Eq)]
struct Offered {
    suites: Vec<u16>,
    groups: Vec<u16>,
}

struct SuiteSession {
    inner: Box<dyn quinn::crypto::Session>,
    /// The ServerHello's cipher suite and key share group; 0 before it is
    /// written.
    suite: u16,
    group: u16,
    /// What the ClientHello offered, kept when a template reads it.
    hello: Option<Arc<Offered>>,
    /// The ClientHello received so far, until it is whole.
    hello_part: Vec<u8>,
}

/// The most of a ClientHello kept to read it; real ones take 2 KiB or so.
const MAX_HELLO: usize = 16 << 10;

/// The cipher suites and supported groups of a ClientHello at the start of
/// `hs`: type 1, a 3-byte length, the legacy version, 32 bytes of random,
/// the session ID, the suites, compression methods and extensions.
fn client_hello_offers(hs: &[u8]) -> Option<Offered> {
    let u16_at = |b: &[u8], i: usize| Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]));
    if *hs.first()? != 1 {
        return None;
    }
    let mut at = 38;
    at += 1 + usize::from(*hs.get(at)?);
    let n = usize::from(u16_at(hs, at)?);
    let suites = hs.get(at + 2..at + 2 + n)?;
    at += 2 + n;
    at += 1 + usize::from(*hs.get(at)?);
    let ext_len = usize::from(u16_at(hs, at)?);
    let mut ext = hs.get(at + 2..at + 2 + ext_len)?;
    let mut offered = Offered {
        suites: suites
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect(),
        groups: Vec::new(),
    };
    while ext.len() >= 4 {
        let kind = u16_at(ext, 0)?;
        let len = usize::from(u16_at(ext, 2)?);
        let data = ext.get(4..4 + len)?;
        // supported_groups: a 2-byte length, then the groups.
        if kind == 10 {
            let n = usize::from(u16_at(data, 0)?);
            offered.groups = data
                .get(2..2 + n)?
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_be_bytes(c))
                .collect();
        }
        ext = &ext[4 + len..];
    }
    Some(offered)
}

/// The key share group of a ServerHello at the start of `hs`: its
/// key_share extension (51) holds the group first.
fn server_hello_group(hs: &[u8]) -> Option<u16> {
    let u16_at = |i: usize| Some(u16::from_be_bytes([*hs.get(i)?, *hs.get(i + 1)?]));
    if *hs.first()? != 2 {
        return None;
    }
    let mut at = 38;
    at += 1 + usize::from(*hs.get(at)?);
    // The suite and the compression method.
    at += 3;
    let end = at + 2 + usize::from(u16_at(at)?);
    at += 2;
    while at + 4 <= end {
        let kind = u16_at(at)?;
        let len = usize::from(u16_at(at + 2)?);
        if kind == 51 {
            return u16_at(at + 4);
        }
        at += 4 + len;
    }
    None
}

/// The OpenSSL name of a TLS group, as $ssl_curve and $ssl_curves give
/// them for TCP connections; others in hex.
fn push_group_name(out: &mut Vec<u8>, id: u16) {
    let name: &[u8] = match id {
        0x0017 => b"prime256v1",
        0x0018 => b"secp384r1",
        0x0019 => b"secp521r1",
        0x001d => b"X25519",
        0x001e => b"X448",
        0x0100 => b"ffdhe2048",
        0x0101 => b"ffdhe3072",
        0x0102 => b"ffdhe4096",
        0x0103 => b"ffdhe6144",
        0x0104 => b"ffdhe8192",
        0x0200 => b"MLKEM512",
        0x0201 => b"MLKEM768",
        0x0202 => b"MLKEM1024",
        0x11eb => b"SecP256r1MLKEM768",
        0x11ec => b"X25519MLKEM768",
        0x11ed => b"SecP384r1MLKEM1024",
        _ => {
            _ = std::io::Write::write_fmt(out, format_args!("0x{id:04x}"));
            return;
        }
    };
    out.extend_from_slice(name);
}

/// The OpenSSL name of a cipher suite a QUIC client may offer; others in
/// hex, as $ssl_ciphers gives suites OpenSSL does not know.
fn push_suite_name(out: &mut Vec<u8>, id: u16) {
    match suite_name(id) {
        "" => _ = std::io::Write::write_fmt(out, format_args!("0x{id:04x}")),
        n => out.extend_from_slice(n.as_bytes()),
    }
}

impl Handshake {
    /// Fills what a template may read of the handshake into `info`.
    fn details(&self, info: &mut TlsInfo) {
        let mut g = Vec::new();
        if self.group != 0 {
            push_group_name(&mut g, self.group);
        }
        info.group = g.into();
        info.alpn = self.data.protocol.clone().unwrap_or_default().into();
        if let Some(h) = &self.hello {
            let list = |ids: &[u16], push: fn(&mut Vec<u8>, u16)| -> Box<[u8]> {
                let mut out = Vec::new();
                for (i, &id) in ids.iter().enumerate() {
                    if i > 0 {
                        out.push(b':');
                    }
                    push(&mut out, id);
                }
                out.into()
            };
            info.peer_groups = list(&h.groups, push_group_name);
            info.peer_ciphers = list(&h.suites, push_suite_name);
        }
    }
}

/// The cipher suite of a ServerHello at the start of `hs`: type 2, a
/// 3-byte length, the legacy version, 32 bytes of random and the session
/// ID, then the suite.
fn server_hello_suite(hs: &[u8]) -> Option<u16> {
    if *hs.first()? != 2 {
        return None;
    }
    let sid = usize::from(*hs.get(38)?);
    let at = 39 + sid;
    Some(u16::from_be_bytes([*hs.get(at)?, *hs.get(at + 1)?]))
}

/// The OpenSSL name of a TLS 1.3 cipher suite, as $ssl_cipher has it for
/// TCP connections.
fn suite_name(suite: u16) -> &'static str {
    match suite {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        _ => "",
    }
}

impl quinn::crypto::Session for SuiteSession {
    fn initial_keys(
        &self,
        dst_cid: &quinn::ConnectionId,
        side: quinn::Side,
    ) -> quinn::crypto::Keys {
        self.inner.initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn std::any::Any>> {
        let data = self.inner.handshake_data()?.downcast().ok()?;
        Some(Box::new(Handshake {
            data,
            suite: self.suite,
            group: self.group,
            hello: self.hello.clone(),
        }))
    }

    fn peer_identity(&self) -> Option<Box<dyn std::any::Any>> {
        self.inner.peer_identity()
    }

    fn early_crypto(
        &self,
    ) -> Option<(
        Box<dyn quinn::crypto::HeaderKey>,
        Box<dyn quinn::crypto::PacketKey>,
    )> {
        self.inner.early_crypto()
    }

    fn early_data_accepted(&self) -> Option<bool> {
        self.inner.early_data_accepted()
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, quinn_proto::TransportError> {
        // The ClientHello is the first handshake data. With a post-quantum
        // key share it spans several packets, and quinn hands over the part
        // each one brings.
        if self.hello.is_none() && self.suite == 0 && proxelo_snapshot::uses_tls_details() {
            if self.hello_part.len() + buf.len() <= MAX_HELLO {
                self.hello_part.extend_from_slice(buf);
            }
            if let Some(o) = client_hello_offers(&self.hello_part) {
                self.hello = Some(Arc::new(o));
                self.hello_part = Vec::new();
            }
        }
        self.inner.read_handshake(buf)
    }

    fn transport_parameters(
        &self,
    ) -> Result<
        Option<quinn_proto::transport_parameters::TransportParameters>,
        quinn_proto::TransportError,
    > {
        self.inner.transport_parameters()
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<quinn::crypto::Keys> {
        let from = buf.len();
        let keys = self.inner.write_handshake(buf);
        if self.suite == 0
            && let Some(s) = server_hello_suite(&buf[from..])
        {
            self.suite = s;
            self.group = server_hello_group(&buf[from..]).unwrap_or(0);
        }
        keys
    }

    fn next_1rtt_keys(
        &mut self,
    ) -> Option<quinn::crypto::KeyPair<Box<dyn quinn::crypto::PacketKey>>> {
        self.inner.next_1rtt_keys()
    }

    fn is_valid_retry(
        &self,
        orig_dst_cid: &quinn::ConnectionId,
        header: &[u8],
        payload: &[u8],
    ) -> bool {
        self.inner.is_valid_retry(orig_dst_cid, header, payload)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), quinn::crypto::ExportKeyingMaterialError> {
        self.inner.export_keying_material(output, label, context)
    }
}

#[cfg(test)]
mod suite_tests {
    use super::*;

    /// A ClientHello offering two suites and two groups, then ALPN.
    #[test]
    fn client_hello_offers_reads_suites_and_groups() {
        let mut hs = vec![1, 0, 0, 0, 3, 3];
        hs.extend_from_slice(&[0; 32]);
        hs.push(0);
        hs.extend_from_slice(&[0, 4, 0x13, 0x01, 0x0a, 0x0a]);
        hs.extend_from_slice(&[1, 0]);
        let groups = [0, 10, 0, 6, 0, 4, 0x11, 0xec, 0, 0x1d];
        let alpn = [0, 16, 0, 5, 0, 3, 2, b'h', b'3'];
        hs.extend_from_slice(&[0, (groups.len() + alpn.len()) as u8]);
        hs.extend_from_slice(&groups);
        hs.extend_from_slice(&alpn);
        let o = client_hello_offers(&hs).unwrap();
        assert_eq!(o.suites, [0x1301, 0x0a0a]);
        assert_eq!(o.groups, [0x11ec, 0x001d]);
        let h = Handshake {
            data: Box::new(quinn::crypto::rustls::HandshakeData {
                protocol: Some(b"h3".to_vec()),
                server_name: None,
            }),
            suite: 0x1301,
            group: 0x11ec,
            hello: Some(Arc::new(o)),
        };
        let mut info = TlsInfo::default();
        h.details(&mut info);
        assert_eq!(&*info.group, b"X25519MLKEM768");
        assert_eq!(&*info.peer_groups, b"X25519MLKEM768:X25519");
        assert_eq!(&*info.peer_ciphers, b"TLS_AES_128_GCM_SHA256:0x0a0a");
        assert_eq!(&*info.alpn, b"h3");
        // Cut short anywhere: nothing.
        for n in 0..hs.len() - alpn.len() - 1 {
            assert!(client_hello_offers(&hs[..n]).is_none(), "{n}");
        }
    }

    #[test]
    fn server_hello_group_reads_the_key_share() {
        let mut hs = vec![2, 0, 0, 0, 3, 3];
        hs.extend_from_slice(&[0; 32]);
        hs.push(0);
        hs.extend_from_slice(&[0x13, 0x01, 0]);
        // supported_versions, then key_share with group X25519.
        let ext = [0, 43, 0, 2, 3, 4, 0, 51, 0, 4, 0, 0x1d, 0, 0];
        hs.extend_from_slice(&[0, ext.len() as u8]);
        hs.extend_from_slice(&ext);
        assert_eq!(server_hello_group(&hs), Some(0x1d));
        assert_eq!(server_hello_group(&hs[..hs.len() - 4]), None);
    }

    #[test]
    fn server_hello_suite_reads_past_the_session_id() {
        let mut hs = vec![2, 0, 0, 0x30, 3, 3];
        hs.extend_from_slice(&[0; 32]);
        hs.push(4);
        hs.extend_from_slice(&[9; 4]);
        hs.extend_from_slice(&[0x13, 0x03, 0]);
        assert_eq!(server_hello_suite(&hs), Some(0x1303));
        assert_eq!(suite_name(0x1303), "TLS_CHACHA20_POLY1305_SHA256");
        // Not a ServerHello, or cut short.
        hs[0] = 8;
        assert_eq!(server_hello_suite(&hs), None);
        hs[0] = 2;
        assert_eq!(server_hello_suite(&hs[..40]), None);
    }
}
