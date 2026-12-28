//! HTTP/3 over QUIC: requests reach the same routes as HTTP/1.1 and
//! HTTP/2, request bodies are relayed and TLS responses advertise h3.

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use bytes::{Buf, Bytes};
use proxelo_api::snapshot::v1::{
    self as ir, Action, Certificate, HostMatch, Listener, ListenerTls, PathMatch, ProxyAction,
    Route, Site, Target, Upstream, action, host_match, path_match,
};
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;

/// An upstream echoing the request line and body length.
fn echo() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            thread::spawn(move || {
                let mut buf = Vec::new();
                let mut b = [0u8; 4096];
                let head_end = loop {
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p + 4;
                    }
                    match s.read(&mut b) {
                        Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
                        _ => return,
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let line = head.lines().next().unwrap_or_default().to_owned();
                let lower = head.to_ascii_lowercase();
                let mut body = buf[head_end..].to_vec();
                if let Some(n) = lower
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                {
                    while body.len() < n {
                        match s.read(&mut b) {
                            Ok(k) if k > 0 => body.extend_from_slice(&b[..k]),
                            _ => break,
                        }
                    }
                } else if lower.contains("transfer-encoding: chunked") {
                    while !body.ends_with(b"0\r\n\r\n") {
                        match s.read(&mut b) {
                            Ok(k) if k > 0 => body.extend_from_slice(&b[..k]),
                            _ => break,
                        }
                    }
                }
                let len = if lower.contains("transfer-encoding: chunked") {
                    dechunked_len(&body)
                } else {
                    body.len()
                };
                let text = format!("{line} body={len}");
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                        text.len()
                    )
                    .as_bytes(),
                );
            });
        }
    });
    addr
}

/// The data length of a chunked body.
fn dechunked_len(mut b: &[u8]) -> usize {
    let mut n = 0;
    loop {
        let Some(eol) = b.windows(2).position(|w| w == b"\r\n") else {
            return n;
        };
        let size =
            usize::from_str_radix(std::str::from_utf8(&b[..eol]).unwrap().trim(), 16).unwrap();
        if size == 0 {
            return n;
        }
        n += size;
        b = &b[eol + 2 + size + 2..];
    }
}

fn start(upstream: SocketAddr) -> SocketAddr {
    start_quic(upstream, None)
}

fn start_quic(upstream: SocketAddr, quic: Option<ir::Quic>) -> SocketAddr {
    start_with(upstream, quic, None)
}

/// `start_quic`, answering every request with `text` when it is set.
fn start_with(upstream: SocketAddr, quic: Option<ir::Quic>, text: Option<&str>) -> SocketAddr {
    start_tls(upstream, quic, text, ListenerTls::default(), None)
}

/// `start_with` with the listener's TLS settings.
fn start_tls(
    upstream: SocketAddr,
    quic: Option<ir::Quic>,
    text: Option<&str>,
    tls: ListenerTls,
    response_headers: Option<ir::HeaderOps>,
) -> SocketAddr {
    start_changing(upstream, quic, text, tls, response_headers, |_| None)
}

/// `start_tls`, then what `change` makes of the snapshot, applied over it.
fn start_changing(
    upstream: SocketAddr,
    quic: Option<ir::Quic>,
    text: Option<&str>,
    tls: ListenerTls,
    response_headers: Option<ir::HeaderOps>,
    change: impl FnOnce(ir::Snapshot) -> Option<ir::Snapshot>,
) -> SocketAddr {
    let addr = common::free_addr();
    let snap = ir::Snapshot {
        revision: 1,
        listeners: vec![Listener {
            address: addr.to_string(),
            tls: Some(ListenerTls {
                default_certificate: Some(0),
                ..tls
            }),
            http2: true,
            http3: true,
            quic,
            ..Default::default()
        }],
        certificates: vec![Certificate {
            id: "cert".into(),
            chain_pem: include_str!("data/example.com.crt").into(),
            key_pem: include_str!("data/example.com.key").into(),
            ..Default::default()
        }],
        sites: vec![Site {
            listeners: vec![0],
            hostnames: vec![HostMatch {
                kind: host_match::Kind::Exact as i32,
                value: "example.com".into(),
            }],
            certificates: vec![0],
            routes: vec![Route {
                path: Some(PathMatch {
                    kind: path_match::Kind::Prefix as i32,
                    value: "/".into(),
                }),
                action: Some(Action {
                    kind: Some(match text {
                        None => action::Kind::Proxy(ProxyAction {
                            upstream: 0,
                            ..Default::default()
                        }),
                        Some(t) => action::Kind::Return(ir::ReturnAction {
                            status: 200,
                            text: t.into(),
                        }),
                    }),
                }),
                response_headers,
                ..Default::default()
            }],
            ..Default::default()
        }],
        upstreams: vec![Upstream {
            targets: vec![Target {
                address: upstream.to_string(),
                weight: 1,
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    };
    proxelo_snapshot::validate(&snap).unwrap();
    let rt = Runtime::build(&snap).unwrap();
    let server = Server::new(Runtime::empty(), 2);
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let mut listeners = Listeners::new(vec![workers.handle().clone()], false);
    listeners.apply(&server, rt).unwrap();
    if let Some(next) = change(snap) {
        // The endpoint has started with the first one.
        std::thread::sleep(std::time::Duration::from_millis(300));
        listeners
            .apply(&server, Runtime::build(&next).unwrap())
            .unwrap();
    }
    // The runtime and sockets live for the rest of the test process.
    std::mem::forget(listeners);
    std::mem::forget(workers);
    addr
}

#[derive(Debug)]
struct AnyCert;

impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn client(alpn: &[u8]) -> quinn::Endpoint {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert))
        .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    ep
}

/// Sends `req` on its own hq-interop stream and reads the answer, or the
/// stream's reset code.
async fn hq(conn: &quinn::Connection, req: &[u8]) -> Result<Vec<u8>, quinn::VarInt> {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(req).await.unwrap();
    send.finish().unwrap();
    match recv.read_to_end(1 << 20).await {
        Ok(v) => Ok(v),
        Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(code))) => Err(code),
        Err(e) => panic!("{e}"),
    }
}

async fn get(addr: SocketAddr, method: &str, body: &[u8]) -> (u16, Vec<u8>, http::HeaderMap) {
    get_with(
        addr,
        method,
        body,
        rustls::crypto::aws_lc_rs::default_provider(),
    )
    .await
}

async fn get_with(
    addr: SocketAddr,
    method: &str,
    body: &[u8],
    provider: rustls::crypto::CryptoProvider,
) -> (u16, Vec<u8>, http::HeaderMap) {
    let provider = Arc::new(provider);
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    let conn = ep.connect(addr, "example.com").unwrap().await.unwrap();
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    let drive = tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    let req = http::Request::builder()
        .method(method)
        .uri("https://example.com/x?y=1")
        .body(())
        .unwrap();
    let mut stream = send.send_request(req).await.unwrap();
    if !body.is_empty() {
        stream
            .send_data(Bytes::copy_from_slice(body))
            .await
            .unwrap();
    }
    stream.finish().await.unwrap();
    let resp = stream.recv_response().await.unwrap();
    let mut out = Vec::new();
    while let Some(mut d) = stream.recv_data().await.unwrap() {
        out.extend_from_slice(&d.copy_to_bytes(d.remaining()));
    }
    drop(stream);
    drop(send);
    drive.abort();
    (resp.status().as_u16(), out, resp.headers().clone())
}

#[tokio::test]
async fn requests_over_http3() {
    let addr = start(echo());
    let (status, body, _) = get(addr, "GET", b"").await;
    assert_eq!(status, 200);
    assert_eq!(String::from_utf8_lossy(&body), "GET /x?y=1 HTTP/1.1 body=0");
    let (status, body, _) = get(addr, "POST", &[7u8; 100_000]).await;
    assert_eq!(status, 200);
    assert!(
        String::from_utf8_lossy(&body).ends_with("body=100000"),
        "{body:?}"
    );
}

/// An upstream that answers every request with `answer` and closes.
fn answering(answer: Vec<u8>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let (mut s, answer) = (s.unwrap(), answer.clone());
            thread::spawn(move || {
                let mut head = Vec::new();
                let mut b = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut b) {
                        Ok(n) if n > 0 => head.extend_from_slice(&b[..n]),
                        _ => return,
                    }
                }
                _ = s.write_all(&answer);
            });
        }
    });
    addr
}

/// An HTTP/3 answer: status, fields and body, whether the body ended
/// cleanly, and the trailers.
struct Answer {
    status: u16,
    headers: http::HeaderMap,
    body: Vec<u8>,
    whole: bool,
    trailers: Option<http::HeaderMap>,
}

/// Asks for `method` / over HTTP/3, waiting `pause` before the body is read;
/// None when the stream was reset without an answer.
async fn ask(addr: SocketAddr, method: &str, pause: Duration) -> Option<Answer> {
    let conn = client(b"h3").connect(addr, "example.com").unwrap();
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn.await.unwrap()))
        .await
        .unwrap();
    let drive = tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    let req = http::Request::builder()
        .method(method)
        .uri("https://example.com/")
        .body(())
        .unwrap();
    let mut stream = send.send_request(req).await.unwrap();
    stream.finish().await.unwrap();
    let mut answer = None;
    if let Ok(resp) = stream.recv_response().await {
        tokio::time::sleep(pause).await;
        let mut body = Vec::new();
        let whole = loop {
            match stream.recv_data().await {
                Ok(Some(mut d)) => body.extend_from_slice(&d.copy_to_bytes(d.remaining())),
                Ok(None) => break true,
                Err(_) => break false,
            }
        };
        let trailers = if whole {
            stream.recv_trailers().await.unwrap()
        } else {
            None
        };
        answer = Some(Answer {
            status: resp.status().as_u16(),
            headers: resp.headers().clone(),
            body,
            whole,
            trailers,
        });
    }
    drop(send);
    drive.abort();
    answer
}

/// However the upstream delimits its body, the stream ends with it; a body
/// cut short resets the stream rather than ending it.
#[tokio::test]
async fn response_bodies_over_http3() {
    let now = Duration::ZERO;
    let upstream = answering(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n\
          5\r\nhello\r\n6\r\n world\r\n0\r\nX-Sum: 11\r\n\r\n"
            .to_vec(),
    );
    let tls = ListenerTls::default();
    let addr = start_changing(upstream, None, None, tls, None, |mut s| {
        s.revision = 2;
        let action = s.sites[0].routes[0].action.as_mut().unwrap();
        action.kind = Some(action::Kind::Proxy(ProxyAction {
            pass_trailers: true,
            ..Default::default()
        }));
        Some(s)
    });
    let a = ask(addr, "GET", now).await.unwrap();
    assert!(a.whole);
    assert_eq!(a.body, b"hello world");
    assert!(!a.headers.contains_key("transfer-encoding"));
    assert_eq!(a.trailers.unwrap()["x-sum"], "11");

    let addr = start(answering(b"HTTP/1.1 200 OK\r\n\r\nto the end".to_vec()));
    let a = ask(addr, "GET", now).await.unwrap();
    assert!(a.whole);
    assert_eq!(a.body, b"to the end");

    let addr = start(answering(
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort".to_vec(),
    ));
    // The reset may overtake the head and what there was of the body.
    if let Some(a) = ask(addr, "GET", now).await {
        assert!(b"short".starts_with(&a.body[..]));
        assert!(!a.whole, "a body cut short must not look complete");
    }

    let addr = start(answering(
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n".to_vec(),
    ));
    let a = ask(addr, "HEAD", now).await.unwrap();
    assert!(a.whole);
    assert_eq!((a.status, a.body.len()), (200, 0));
    assert_eq!(a.headers["content-length"], "10");

    let addr = start(answering(
        b"HTTP/1.1 204 No Content\r\nX-A: b\r\n\r\n".to_vec(),
    ));
    let a = ask(addr, "GET", now).await.unwrap();
    assert!(a.whole);
    assert_eq!((a.status, a.body.len()), (204, 0));
    assert_eq!(a.headers["x-a"], "b");
}

/// A body larger than the client's flow control windows, read late, arrives
/// whole and in order.
#[tokio::test]
async fn large_response_waits_for_the_client() {
    let body: Vec<u8> = (0..20_000_000u32).map(|i| (i / 7 % 251) as u8).collect();
    let mut answer =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    answer.extend_from_slice(&body);
    let addr = start(answering(answer));
    let a = ask(addr, "GET", Duration::from_millis(300)).await.unwrap();
    assert!(a.whole);
    assert!(a.body == body, "{} of {} bytes", a.body.len(), body.len());
}

/// return 444 answers nothing: the stream is reset.
#[tokio::test]
async fn no_answer_resets_the_stream() {
    let addr = start_changing(
        echo(),
        None,
        Some("x"),
        ListenerTls::default(),
        None,
        |mut s| {
            s.revision = 2;
            let action = s.sites[0].routes[0].action.as_mut().unwrap();
            action.kind = Some(action::Kind::Return(ir::ReturnAction {
                status: 444,
                text: String::new(),
            }));
            Some(s)
        },
    );
    assert!(ask(addr, "GET", Duration::ZERO).await.is_none());
}

/// The variables of a request name its own protocol, not that of the
/// HTTP/1.1 bridge its stream is served through.
#[tokio::test]
async fn variables_name_http3() {
    let text = "$request|$server_protocol|$http3|$http_connection|\
                $ssl_curve|$ssl_alpn_protocol|$tcpinfo_rtt|$ssl_curves|$ssl_ciphers";
    let addr = start_with(echo(), None, Some(text));
    let (status, body, _) = get(addr, "GET", b"").await;
    assert_eq!(status, 200);
    let body = String::from_utf8_lossy(&body).into_owned();
    let f: Vec<&str> = body.split('|').collect();
    assert_eq!(
        f[..7],
        [
            "GET /x?y=1 HTTP/3.0",
            "HTTP/3.0",
            "h3",
            "",
            "X25519MLKEM768",
            "h3",
            ""
        ],
        "{body}"
    );
    assert!(f[7].contains("X25519"), "{body}");
    assert!(f[8].contains("TLS_AES_128_GCM_SHA256"), "{body}");
}

#[tokio::test]
async fn tls_responses_advertise_h3() {
    let addr = start(echo());
    let out = over_tls(addr).await;
    let want = format!("Alt-Svc: h3=\":{}\"; ma=86400", addr.port());
    assert!(out.contains(&want), "{out}");
    // A configured Alt-Svc replaces it.
    let own = ir::HeaderOps {
        add: vec![ir::HeaderValue {
            name: "alt-svc".into(),
            value: "h3=\":443\"; ma=60".into(),
            always: true,
            ..Default::default()
        }],
        ..Default::default()
    };
    let out = over_tls(start_tls(
        echo(),
        None,
        None,
        ListenerTls::default(),
        Some(own),
    ))
    .await;
    let got: Vec<&str> = out
        .lines()
        .filter(|l| l.to_ascii_lowercase().starts_with("alt-svc:"))
        .collect();
    assert_eq!(got, ["alt-svc: h3=\":443\"; ma=60"], "{out}");
}

/// GET / over TLS on TCP: the whole response.
async fn over_tls(addr: SocketAddr) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut c = openssl::ssl::SslConnector::builder(openssl::ssl::SslMethod::tls_client()).unwrap();
    c.set_verify(openssl::ssl::SslVerifyMode::NONE);
    let ssl = c
        .build()
        .configure()
        .unwrap()
        .into_ssl("example.com")
        .unwrap();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut tls = tokio_openssl::SslStream::new(ssl, tcp).unwrap();
    std::pin::Pin::new(&mut tls).connect().await.unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    // The server closes without close_notify after Connection: close.
    let _ = tls.read_to_end(&mut raw).await;
    String::from_utf8_lossy(&raw).into_owned()
}

#[tokio::test]
async fn hq_interop_streams_carry_http1_and_http09() {
    let quic = ir::Quic {
        hq: true,
        retry: true,
        stream_buffer_size: 10240,
        ..Default::default()
    };
    let addr = start_quic(echo(), Some(quic));
    let ep = client(b"hq-interop");
    let conn = ep.connect(addr, "example.com").unwrap().await.unwrap();
    let alpn = conn
        .handshake_data()
        .unwrap()
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .unwrap()
        .protocol
        .unwrap();
    assert_eq!(alpn, b"hq-interop");
    // HTTP/1.1: one request per stream, ended with FIN although the answer
    // keeps the connection alive; a second request on it is not read.
    let out = hq(
        &conn,
        b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\nGET /b HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    .await
    .unwrap();
    let out = String::from_utf8_lossy(&out);
    assert!(out.starts_with("HTTP/1.1 200 OK\r\n"), "{out}");
    assert!(out.contains("Connection: keep-alive\r\n"), "{out}");
    assert!(out.ends_with("GET /a HTTP/1.1 body=0"), "{out}");
    assert!(!out.contains("Alt-Svc"), "{out}");
    // HTTP/0.9: the body alone.
    let out = hq(&conn, b"GET /c\r\n").await.unwrap();
    assert_eq!(String::from_utf8_lossy(&out), "GET /c HTTP/1.1 body=0");
    // A request body within one stream buffer.
    let mut req = b"POST /d HTTP/1.1\r\nHost: example.com\r\nContent-Length: 9000\r\n\r\n".to_vec();
    req.extend_from_slice(&[7u8; 9000]);
    let out = hq(&conn, &req).await.unwrap();
    assert!(String::from_utf8_lossy(&out).ends_with("POST /d HTTP/1.1 body=9000"));
    // A head cut short by FIN is reset with H3_INTERNAL_ERROR, as nginx
    // resets it.
    let code = hq(&conn, b"GET /e HTTP/1.1\r\nHost: exa")
        .await
        .unwrap_err();
    assert_eq!(code, quinn::VarInt::from_u32(0x102));
    // nginx's transport limits: three unidirectional streams.
    for _ in 0..3 {
        conn.open_uni().await.unwrap();
    }
    let fourth = tokio::time::timeout(Duration::from_millis(200), conn.open_uni()).await;
    assert!(fourth.is_err(), "a fourth uni stream opened");
}

#[tokio::test]
async fn hq_is_refused_unless_enabled() {
    let addr = start(echo());
    let ep = client(b"hq-interop");
    assert!(ep.connect(addr, "example.com").unwrap().await.is_err());
}

/// Relays UDP between a client and `server`, counting the server's Retry
/// packets (long header, type 3).
fn retry_counter(server: SocketAddr) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let front = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let back = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    back.connect(server).unwrap();
    let addr = front.local_addr().unwrap();
    let retries = Arc::new(AtomicUsize::new(0));
    let client = Arc::new(std::sync::Mutex::new(None));
    let (f2, b2, c2, r2) = (
        front.try_clone().unwrap(),
        back.try_clone().unwrap(),
        client.clone(),
        retries.clone(),
    );
    thread::spawn(move || {
        let mut buf = [0u8; 65536];
        while let Ok((n, from)) = front.recv_from(&mut buf) {
            *client.lock().unwrap() = Some(from);
            let _ = back.send(&buf[..n]);
        }
    });
    thread::spawn(move || {
        let mut buf = [0u8; 65536];
        while let Ok(n) = b2.recv(&mut buf) {
            if n > 0 && buf[0] & 0xf0 == 0xf0 {
                r2.fetch_add(1, Ordering::Relaxed);
            }
            if let Some(to) = *c2.lock().unwrap() {
                let _ = f2.send_to(&buf[..n], to);
            }
        }
    });
    (addr, retries)
}

#[tokio::test]
async fn quic_retry_validates_addresses() {
    use std::sync::atomic::Ordering;
    for retry in [false, true] {
        let quic = ir::Quic {
            retry,
            ..Default::default()
        };
        let (addr, retries) = retry_counter(start_quic(echo(), Some(quic)));
        let conn = client(b"h3")
            .connect(addr, "example.com")
            .unwrap()
            .await
            .unwrap();
        conn.close(0u32.into(), b"");
        // A post-quantum key share spreads the ClientHello over two
        // Initial datagrams, and each one without a token gets a Retry.
        assert_eq!(retries.load(Ordering::Relaxed) > 0, retry, "retry {retry}");
    }
}

/// $ssl_cipher is the suite the connection negotiated.
#[tokio::test]
async fn ssl_cipher_is_the_negotiated_suite() {
    let addr = start_with(echo(), None, Some("$ssl_protocol $ssl_cipher"));
    let (_, body, _) = get(addr, "GET", b"").await;
    assert_eq!(
        String::from_utf8_lossy(&body),
        "TLSv1.3 TLS_AES_256_GCM_SHA384"
    );
    let mut chacha = rustls::crypto::aws_lc_rs::default_provider();
    // QUIC Initial packets need AES-128-GCM; the client prefers ChaCha20.
    chacha.cipher_suites = vec![
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    let (_, body, _) = get_with(addr, "GET", b"", chacha).await;
    assert_eq!(
        String::from_utf8_lossy(&body),
        "TLSv1.3 TLS_CHACHA20_POLY1305_SHA256"
    );
}

/// A client offering only X25519MLKEM768.
fn pq_only() -> rustls::crypto::CryptoProvider {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    p
}

/// Connects to `addr` with `provider`, returning whether the handshake
/// succeeded.
async fn handshake(addr: SocketAddr, provider: rustls::crypto::CryptoProvider) -> bool {
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    let ok = ep.connect(addr, "example.com").unwrap().await.is_ok();
    ep.close(0u32.into(), b"");
    ok
}

/// HTTP/3 offers the hybrid post-quantum key exchange X25519MLKEM768 by
/// default, and the listener's groups restrict it as they do over TCP.
#[tokio::test]
async fn http3_key_exchange_is_post_quantum_by_default() {
    let addr = start_with(echo(), None, Some("ok"));
    assert!(handshake(addr, pq_only()).await);
    let (status, body, _) = get_with(addr, "GET", b"", pq_only()).await;
    assert_eq!((status, &body[..]), (200, &b"ok"[..]));

    let classic = start_tls(
        echo(),
        None,
        Some("ok"),
        ListenerTls {
            groups: "X25519:prime256v1".into(),
            ..Default::default()
        },
        None,
    );
    assert!(!handshake(classic, pq_only()).await);
    let (status, _, _) = get(classic, "GET", b"").await;
    assert_eq!(status, 200);
}

/// A client showing the certificate `name` of tests/data.
fn with_cert(name: Option<&str>) -> quinn::Endpoint {
    use rustls::pki_types::pem::PemObject as _;
    let b = plain()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert));
    let mut tls = match name {
        Some(name) => {
            let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");
            let cert =
                rustls::pki_types::CertificateDer::from_pem_file(format!("{dir}/{name}.crt"));
            let key = rustls::pki_types::PrivateKeyDer::from_pem_file(format!("{dir}/{name}.key"));
            b.with_client_auth_cert(vec![cert.unwrap()], key.unwrap())
                .unwrap()
        }
        None => b.with_no_client_auth(),
    };
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.enable_early_data = true;
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    ep
}

/// The status and body of a GET on `conn`; None when the connection fails.
async fn try_get(conn: quinn::Connection) -> Option<(u16, String)> {
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .ok()?;
    let drive = tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    let req = http::Request::get("https://example.com/").body(()).unwrap();
    let mut stream = send.send_request(req).await.ok()?;
    stream.finish().await.ok()?;
    let status = stream.recv_response().await.ok()?.status().as_u16();
    let mut out = Vec::new();
    while let Some(mut d) = stream.recv_data().await.ok()? {
        out.extend_from_slice(&d.copy_to_bytes(d.remaining()));
    }
    drive.abort();
    Some((status, String::from_utf8(out).unwrap()))
}

fn client_auth(mode: ir::client_auth::Mode) -> ir::ClientAuth {
    ir::ClientAuth {
        mode: mode as i32,
        ca: include_str!("data/client-ca.crt").into(),
        crl: include_str!("data/client-ca.crl").into(),
        depth: 2,
        ..Default::default()
    }
}

/// ssl_verify_client over HTTP/3: certificates are asked for and checked as
/// over TCP, and `reject` fails the handshake.
#[tokio::test]
async fn client_certificates_over_http3() {
    use ir::client_auth::Mode;
    let start = |auth| {
        let tls = ListenerTls {
            client_auth: Some(auth),
            ..Default::default()
        };
        let text = "$ssl_client_verify $ssl_client_s_dn";
        start_tls(echo(), None, Some(text), tls, None)
    };
    let get = async |addr, name| {
        let ep = with_cert(name);
        let conn = ep.connect(addr, "example.com").unwrap().await.ok()?;
        try_get(conn).await
    };
    let good = Some((200, "SUCCESS CN=good".to_owned()));

    let require = start(client_auth(Mode::Require));
    assert_eq!(get(require, Some("client-good")).await, good);
    // Revoked, of another CA, and none.
    for name in [Some("client-bad"), Some("ocsp-good"), None] {
        assert_eq!(get(require, name).await.unwrap().0, 400, "{name:?}");
    }

    let optional = start(client_auth(Mode::Optional));
    assert_eq!(get(optional, Some("client-good")).await, good);
    assert_eq!(get(optional, Some("client-bad")).await.unwrap().0, 400);
    assert_eq!(get(optional, None).await, Some((200, "NONE ".into())));

    let no_ca = start(client_auth(Mode::OptionalNoCa));
    let (status, body) = get(no_ca, Some("ocsp-good")).await.unwrap();
    assert_eq!(status, 200);
    assert!(body.starts_with("FAILED:"), "{body}");

    let reject = start(ir::ClientAuth {
        reject: true,
        ..client_auth(Mode::Require)
    });
    assert_eq!(get(reject, Some("client-good")).await, good);
    for name in [Some("client-bad"), Some("ocsp-good"), None] {
        assert_eq!(get(reject, name).await, None, "{name:?}");
    }
}

/// The first connection after a change is under the new settings already.
#[tokio::test]
async fn new_settings_hold_from_the_first_connection() {
    let addr = start_changing(
        echo(),
        None,
        Some("in"),
        ListenerTls::default(),
        None,
        |mut s| {
            s.revision = 2;
            s.listeners[0].tls.as_mut().unwrap().client_auth =
                Some(client_auth(ir::client_auth::Mode::Require));
            Some(s)
        },
    );
    let conn = with_cert(None).connect(addr, "example.com").unwrap();
    assert_eq!(try_get(conn.await.unwrap()).await.unwrap().0, 400);
}

/// ssl_ocsp over HTTP/3: a check that cannot be made fails the certificate.
#[tokio::test]
async fn client_ocsp_over_http3() {
    let down = common::free_addr();
    let tls = ListenerTls {
        client_auth: Some(ir::ClientAuth {
            ca: include_str!("data/ocsp-ca.crt").into(),
            crl: String::new(),
            ocsp: Some(ir::ClientOcsp {
                responder: format!("http://{down}"),
                ..Default::default()
            }),
            ..client_auth(ir::client_auth::Mode::Require)
        }),
        ..Default::default()
    };
    let addr = start_tls(echo(), None, Some("ok"), tls, None);
    let ep = with_cert(Some("ocsp-good"));
    let conn = ep.connect(addr, "example.com").unwrap().await.unwrap();
    assert_eq!(try_get(conn).await.unwrap().0, 400);
}

/// A resumed connection, in 0-RTT too, has the certificate of its session,
/// but not on a listener with another check.
#[tokio::test]
async fn client_certificates_of_resumed_http3() {
    let start = |ca: &str| {
        let tls = ListenerTls {
            early_data: true,
            session_ticket_keys: vec![vec![5; 80]],
            client_auth: Some(ir::ClientAuth {
                ca: ca.into(),
                crl: String::new(),
                ..client_auth(ir::client_auth::Mode::Require)
            }),
            ..Default::default()
        };
        let text = "$ssl_client_verify $ssl_client_s_dn early=[$ssl_early_data]";
        start_tls(echo(), None, Some(text), tls, None)
    };
    let ca = include_str!("data/client-ca.crt");
    let (a, same) = (start(ca), start(ca));
    let other = start(include_str!("data/ocsp-ca.crt"));
    let ep = with_cert(Some("client-good"));
    let conn = ep.connect(a, "example.com").unwrap().await.unwrap();
    assert_eq!(
        try_get(conn).await,
        Some((200, "SUCCESS CN=good early=[]".into()))
    );
    in_early_data(&ep, same, "SUCCESS CN=good early=[1]").await;
    let conn = ep.connect(other, "example.com").unwrap().await.unwrap();
    assert_eq!(try_get(conn).await.unwrap().0, 400);
}

const ECH_PEM: &str = include_str!("data/ech.pem");
const ECH_OLD_PEM: &str = include_str!("data/ech-old.pem");

/// A client that keeps its sessions and offers early data.
fn resuming(
    builder: rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>,
) -> quinn::Endpoint {
    let mut tls = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.enable_early_data = true;
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    ep
}

fn builder() -> rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVersions> {
    rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
}

fn plain() -> rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier> {
    builder()
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
}

/// The body of a GET on `conn`.
async fn body_on(conn: quinn::Connection) -> String {
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    let drive = tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    let req = http::Request::get("https://example.com/").body(()).unwrap();
    let mut stream = send.send_request(req).await.unwrap();
    stream.finish().await.unwrap();
    assert_eq!(stream.recv_response().await.unwrap().status(), 200);
    let mut out = Vec::new();
    while let Some(mut d) = stream.recv_data().await.unwrap() {
        out.extend_from_slice(&d.copy_to_bytes(d.remaining()));
    }
    drive.abort();
    String::from_utf8(out).unwrap()
}

/// A connection of `ep` whose 0-RTT request was answered with `want`. The
/// mark is only for requests served before the handshake is done, and on a
/// busy machine the handshake may be first: then it is tried again.
async fn in_early_data(ep: &quinn::Endpoint, addr: SocketAddr, want: &str) -> quinn::Connection {
    for _ in 0..20 {
        let Ok((conn, accepted)) = ep.connect(addr, "example.com").unwrap().into_0rtt() else {
            panic!("no 0-RTT offered");
        };
        let body = body_on(conn.clone()).await;
        assert!(accepted.await);
        if body == want {
            return conn;
        }
        assert_eq!(body, want.replace("early=[1]", "early=[]"));
    }
    panic!("no request was served before the handshake was done");
}

/// ssl_early_data: a resuming client's request in 0-RTT is served and
/// marked, one after the handshake is not, and without it none is offered.
#[tokio::test]
async fn early_data_over_http3() {
    let text = Some("early=[$ssl_early_data] reused=$ssl_session_reused");
    let tls = |early_data| ListenerTls {
        early_data,
        ..Default::default()
    };
    let addr = start_tls(echo(), None, text, tls(true), None);
    let ep = resuming(plain());
    let conn = ep.connect(addr, "example.com").unwrap().await.unwrap();
    assert_eq!(body_on(conn).await, "early=[] reused=.");
    let conn = in_early_data(&ep, addr, "early=[1] reused=r").await;
    // The connection goes on past the handshake.
    let (mut s, _r) = conn.open_bi().await.unwrap();
    s.finish().unwrap();
    assert!(conn.close_reason().is_none());

    let addr = start_tls(echo(), None, text, tls(false), None);
    let ep = resuming(plain());
    let conn = ep.connect(addr, "example.com").unwrap().await.unwrap();
    assert_eq!(body_on(conn).await, "early=[] reused=.");
    let again = ep.connect(addr, "example.com").unwrap().into_0rtt();
    let Err(connecting) = again else {
        panic!("0-RTT offered without ssl_early_data");
    };
    assert_eq!(
        body_on(connecting.await.unwrap()).await,
        "early=[] reused=r"
    );
}

/// ssl_session_tickets off: sessions stay in the server's cache, and every
/// connection of a client resumes in 0-RTT, after the one before was closed.
#[tokio::test]
async fn early_data_without_tickets() {
    for name in ["h3-no-tickets", ""] {
        let tls = ListenerTls {
            early_data: true,
            no_session_tickets: true,
            session_cache_size: 100,
            session_cache_name: name.into(),
            ..Default::default()
        };
        let addr = start_tls(echo(), None, Some("ok"), tls, None);
        let ep = resuming(plain());
        let conn = ep.connect(addr, "example.com").unwrap().await.unwrap();
        assert_eq!(body_on(conn.clone()).await, "ok");
        conn.close(0u32.into(), b"");
        let mut taken = 0;
        for _ in 0..3 {
            // The server frees a closed connection after a while.
            tokio::time::sleep(std::time::Duration::from_millis(700)).await;
            let conn = match ep.connect(addr, "example.com").unwrap().into_0rtt() {
                Ok((conn, accepted)) => {
                    taken += u32::from(accepted.await);
                    conn
                }
                Err(connecting) => connecting.await.unwrap(),
            };
            if let Some((status, _)) = try_get(conn.clone()).await {
                assert_eq!(status, 200);
            }
            conn.close(0u32.into(), b"");
        }
        assert_eq!(taken, 3, "cache {name:?}");
    }
}

/// ssl_ech_file: the inner name reaches the site and the variables tell.
#[tokio::test]
async fn ech_over_http3() {
    use base64::Engine as _;
    if !proxelo_ossl::ECH {
        return;
    }
    let tls = ListenerTls {
        ech_keys: vec![ECH_PEM.into(), ECH_OLD_PEM.into()],
        ..Default::default()
    };
    let text = "$ssl_ech_status $ssl_ech_outer_server_name $ssl_server_name";
    let addr = start_tls(echo(), None, Some(text), tls, None);
    let ep = resuming(plain());
    let conn = ep.connect(addr, "example.com").unwrap().await.unwrap();
    assert_eq!(body_on(conn).await, "NOT_TRIED  example.com");

    let b64: String = ECH_OLD_PEM
        .split("-----BEGIN ECHCONFIG-----")
        .nth(1)
        .unwrap()
        .split("-----END")
        .next()
        .unwrap()
        .split_whitespace()
        .collect();
    let list = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .unwrap();
    let config = rustls::client::EchConfig::new(
        list.into(),
        rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
    )
    .unwrap();
    let ep = resuming(builder().with_ech(config.into()).unwrap());
    let conn = ep.connect(addr, "example.com").unwrap().await.unwrap();
    assert_eq!(body_on(conn).await, "SUCCESS other.test example.com");
}

/// A group the client sent no key share for: the server asks for another
/// ClientHello (HelloRetryRequest).
#[tokio::test]
async fn hello_retry_over_http3() {
    let tls = ListenerTls {
        groups: "secp384r1".into(),
        ..Default::default()
    };
    let addr = start_tls(echo(), None, Some("$ssl_curve"), tls, None);
    let (status, body, _) = get(addr, "GET", b"").await;
    assert_eq!((status, &body[..]), (200, &b"secp384r1"[..]));
}

/// Both ends change keys while a connection runs.
#[tokio::test]
async fn key_updates() {
    let addr = start_with(echo(), None, Some("ok"));
    let ep = client(b"h3");
    let conn = ep.connect(addr, "example.com").unwrap().await.unwrap();
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .unwrap();
    let drive = tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    for _ in 0..4 {
        let req = http::Request::get("https://example.com/").body(()).unwrap();
        let mut stream = send.send_request(req).await.unwrap();
        stream.finish().await.unwrap();
        assert_eq!(stream.recv_response().await.unwrap().status(), 200);
        while stream.recv_data().await.unwrap().is_some() {}
        conn.force_key_update();
    }
    drive.abort();
}
