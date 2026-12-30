//! HTTP/2 over TLS: request limits that keep a client from piling up work
//! by resetting streams (rapid reset, CVE-2023-44487).

mod common;

use std::net::{SocketAddr, TcpListener};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use bytes::Bytes;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use proxelo_api::snapshot::v1::{
    self as ir, Action, Certificate, HostMatch, Listener, ListenerTls, PathMatch, ProxyAction,
    Route, Site, Target, Upstream, action, host_match, path_match,
};
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;
use tokio::net::TcpStream;
use tokio_openssl::SslStream;

/// An upstream that holds every request for `delay`, then answers 200.
/// Counts the connections it accepted.
fn slow_upstream(delay: Duration) -> (SocketAddr, Arc<AtomicUsize>) {
    use std::io::{Read, Write};
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let count = seen.clone();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            thread::spawn(move || {
                let mut b = [0u8; 4096];
                let _ = s.read(&mut b);
                thread::sleep(delay);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            });
        }
    });
    (addr, seen)
}

/// `streams` is http2_max_concurrent_streams; zero is the default.
fn start(upstream: SocketAddr, streams: u32) -> SocketAddr {
    start_with(upstream, streams, Vec::new(), None)
}

/// Like [`start`], the route with add_trailer's `trailers` and `http`.
fn start_with(
    upstream: SocketAddr,
    streams: u32,
    trailers: Vec<ir::HeaderValue>,
    http: Option<ir::Http>,
) -> SocketAddr {
    start_site(upstream, streams, trailers, http, None)
}

/// Like [`start_with`], the site with `site_http`.
fn start_site(
    upstream: SocketAddr,
    streams: u32,
    trailers: Vec<ir::HeaderValue>,
    http: Option<ir::Http>,
    site_http: Option<ir::Http>,
) -> SocketAddr {
    let addr = common::free_addr();
    let snap = ir::Snapshot {
        revision: 1,
        listeners: vec![Listener {
            address: addr.to_string(),
            tls: Some(ListenerTls {
                default_certificate: Some(0),
                ..Default::default()
            }),
            http2: true,
            http2_max_concurrent_streams: streams,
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
            http: site_http,
            routes: vec![Route {
                path: Some(PathMatch {
                    kind: path_match::Kind::Prefix as i32,
                    value: "/".into(),
                }),
                action: Some(Action {
                    kind: Some(action::Kind::Proxy(ProxyAction {
                        upstream: 0,
                        ..Default::default()
                    })),
                }),
                response_trailers: trailers,
                http,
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
    // The runtime and sockets live for the rest of the test process.
    std::mem::forget(listeners);
    std::mem::forget(workers);
    addr
}

type Client = h2::client::SendRequest<Bytes>;

/// Opens an HTTP/2 connection; the returned task drives it and ends with it.
async fn connect(addr: SocketAddr) -> (Client, tokio::task::JoinHandle<Result<(), h2::Error>>) {
    let mut c = SslConnector::builder(SslMethod::tls_client()).unwrap();
    c.set_verify(SslVerifyMode::NONE);
    c.set_alpn_protos(b"\x02h2").unwrap();
    let ssl = c
        .build()
        .configure()
        .unwrap()
        .into_ssl("example.com")
        .unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut tls = SslStream::new(ssl, tcp).unwrap();
    Pin::new(&mut tls).connect().await.unwrap();
    let (send, conn) = h2::client::handshake(tls).await.unwrap();
    (send, tokio::spawn(conn))
}

fn get() -> http::Request<()> {
    http::Request::get("https://example.com/").body(()).unwrap()
}

#[tokio::test]
async fn serves_requests() {
    let (up, _) = slow_upstream(Duration::ZERO);
    let (mut send, _conn) = connect(start(up, 0)).await;
    for _ in 0..3 {
        send = send.ready().await.unwrap();
        let (resp, _) = send.send_request(get(), true).unwrap();
        let resp = resp.await.unwrap();
        assert_eq!(resp.status(), 200);
        let mut body = resp.into_body();
        let data = body.data().await.unwrap().unwrap();
        assert_eq!(&data[..], b"ok");
    }
}

/// keepalive_requests of the server the handshake chose bounds the streams
/// of a connection: GOAWAY after that many, as nginx does.
#[tokio::test]
async fn keepalive_requests_bounds_streams() {
    let (up, _) = slow_upstream(Duration::ZERO);
    let addr = start_site(
        up,
        0,
        Vec::new(),
        None,
        Some(ir::Http {
            keepalive_requests: 3,
            ..Default::default()
        }),
    );
    let (mut send, conn) = connect(addr).await;
    for _ in 0..3 {
        send = send.ready().await.unwrap();
        let (resp, _) = send.send_request(get(), true).unwrap();
        assert_eq!(resp.await.unwrap().status(), 200);
    }
    // After GOAWAY the client cannot open a fourth stream; the connection
    // then ends cleanly.
    let refused = match send.ready().await {
        Ok(mut s) => match s.send_request(get(), true) {
            Ok((r, _)) => r.await.is_err(),
            Err(_) => true,
        },
        Err(_) => true,
    };
    assert!(refused, "a fourth stream was served");
    tokio::time::timeout(Duration::from_secs(5), conn)
        .await
        .expect("the connection stays open")
        .unwrap()
        .unwrap();
}

/// keepalive_timeout closes a connection without streams, but not under one
/// that takes longer; keepalive_time and a timeout of 0 make a stream the last.
#[tokio::test]
async fn keepalive_ends_connections() {
    let site = |delay: u64, http| {
        let (up, _) = slow_upstream(Duration::from_millis(delay));
        start_site(up, 0, Vec::new(), None, Some(http))
    };
    let ends = |conn: tokio::task::JoinHandle<Result<(), h2::Error>>| async {
        tokio::time::timeout(Duration::from_secs(5), conn)
            .await
            .expect("the connection stays open")
            .unwrap()
            .unwrap();
    };
    let addr = site(
        1200,
        ir::Http {
            keepalive_timeout_ms: 400,
            ..Default::default()
        },
    );
    let (mut send, conn) = connect(addr).await;
    let (resp, _) = send.send_request(get(), true).unwrap();
    assert_eq!(resp.await.unwrap().status(), 200);
    let done = std::time::Instant::now();
    ends(conn).await;
    assert!(done.elapsed() > Duration::from_millis(300));
    // One that never sent a request.
    let (_send, conn) = connect(addr).await;
    ends(conn).await;

    for http in [
        ir::Http {
            keepalive_time_ms: 1,
            ..Default::default()
        },
        ir::Http {
            no_keepalive: true,
            ..Default::default()
        },
    ] {
        let (mut send, conn) = connect(site(0, http)).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let (resp, _) = send.send_request(get(), true).unwrap();
        assert_eq!(resp.await.unwrap().status(), 200);
        ends(conn).await;
    }
}

/// Streams the client resets stop counting against its stream limit, but
/// their requests keep running. The server refuses streams beyond the limit
/// until they finish, and closes a connection that keeps pushing.
#[tokio::test]
async fn rapid_reset_is_bounded() {
    let (up, seen) = slow_upstream(Duration::from_secs(3));
    let (mut send, conn) = connect(start(up, 0)).await;
    // Fill the stream limit with requests the upstream holds, then reset them
    // all once they reached it.
    let mut open = Vec::new();
    for _ in 0..128 {
        send = send.ready().await.unwrap();
        open.push(send.send_request(get(), true).unwrap());
    }
    for _ in 0..100 {
        if seen.load(Ordering::SeqCst) == 128 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(seen.load(Ordering::SeqCst), 128);
    for (_, stream) in &mut open {
        stream.send_reset(h2::Reason::CANCEL);
    }
    drop(open);

    // The client may open new streams, but the old requests still run:
    // new ones are refused without reaching the upstream.
    let mut refused = 0;
    let mut sent = 0;
    let end = loop {
        let ready = match send.ready().await {
            Ok(r) => r,
            Err(e) => break e,
        };
        send = ready;
        let (resp, _) = match send.send_request(get(), true) {
            Ok(r) => r,
            Err(e) => break e,
        };
        sent += 1;
        match resp.await {
            Err(e) if e.reason() == Some(h2::Reason::REFUSED_STREAM) => refused += 1,
            Err(e) => break e,
            Ok(r) => panic!("stream {sent} served: {}", r.status()),
        }
    };
    assert_eq!(seen.load(Ordering::SeqCst), 128, "upstream reached");
    assert_eq!(refused, 128, "refused before closing");
    // The stream may see the closed socket first; the connection saw the
    // GOAWAY.
    let _ = end;
    let ended = tokio::time::timeout(Duration::from_secs(5), conn).await;
    match ended {
        Ok(Ok(Err(e))) => assert_eq!(e.reason(), Some(h2::Reason::ENHANCE_YOUR_CALM), "{e}"),
        other => panic!("connection did not end with ENHANCE_YOUR_CALM: {other:?}"),
    }
}

/// http2_max_concurrent_streams: announced in SETTINGS, and streams beyond
/// it are refused.
#[tokio::test]
async fn concurrent_streams_limit() {
    let (up, seen) = slow_upstream(Duration::from_secs(2));
    let (mut send, _conn) = connect(start(up, 4)).await;
    // The server's SETTINGS arrive with its first frames.
    send = send.ready().await.unwrap();
    let (first, _) = send.send_request(get(), true).unwrap();
    assert_eq!(first.await.unwrap().status(), 200);
    assert_eq!(send.current_max_send_streams(), 4);
    seen.store(0, Ordering::SeqCst);
    let mut open = Vec::new();
    for _ in 0..4 {
        send = send.ready().await.unwrap();
        open.push(send.send_request(get(), true).unwrap());
    }
    for _ in 0..100 {
        if seen.load(Ordering::SeqCst) == 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(seen.load(Ordering::SeqCst), 4);
    for (resp, _) in open {
        assert_eq!(resp.await.unwrap().status(), 200);
    }
}

/// add_trailer's fields arrive as an HTTP/2 trailers frame.
#[tokio::test]
async fn response_trailers() {
    let (up, _) = slow_upstream(Duration::ZERO);
    let trailer = ir::HeaderValue {
        name: "X-T".into(),
        value: "$uri".into(),
        always: false,
        ..Default::default()
    };
    let (mut send, _conn) = connect(start_with(up, 0, vec![trailer], None)).await;
    send = send.ready().await.unwrap();
    let (resp, _) = send.send_request(get(), true).unwrap();
    let resp = resp.await.unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().get("content-length").is_none());
    let mut body = resp.into_body();
    let mut data = Vec::new();
    while let Some(d) = body.data().await {
        data.extend_from_slice(&d.unwrap());
    }
    assert_eq!(data, b"ok");
    let t = body.trailers().await.unwrap().unwrap();
    assert_eq!(t.get("x-t").unwrap(), "/");
}

/// The variables of a request name its own protocol, not that of the
/// HTTP/1.1 bridge its stream is served through.
#[tokio::test]
async fn variables_name_http2() {
    let (up, _) = slow_upstream(Duration::ZERO);
    let trailer = ir::HeaderValue {
        name: "X-T".into(),
        value: "$request|$server_protocol|$http2|$http_connection|".into(),
        always: false,
        ..Default::default()
    };
    let (mut send, _conn) = connect(start_with(up, 0, vec![trailer], None)).await;
    send = send.ready().await.unwrap();
    let (resp, _) = send.send_request(get(), true).unwrap();
    let resp = resp.await.unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().get("content-length").is_none());
    let mut body = resp.into_body();
    let mut data = Vec::new();
    while let Some(d) = body.data().await {
        data.extend_from_slice(&d.unwrap());
    }
    assert_eq!(data, b"ok");
    let t = body.trailers().await.unwrap().unwrap();
    assert_eq!(t.get("x-t").unwrap(), "GET / HTTP/2.0|HTTP/2.0|h2||");
}

/// early_hints: an upstream 103 arrives as an HTTP/2 informational
/// response before the final one.
#[tokio::test]
async fn early_hints() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let up = l.local_addr().unwrap();
    thread::spawn(move || {
        use std::io::{Read, Write};
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = s.write_all(
                b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n\
                  HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            );
        }
    });
    let http = ir::Http {
        early_hints: vec!["$http2".into()],
        ..Default::default()
    };
    let (mut send, _conn) = connect(start_with(up, 0, Vec::new(), Some(http))).await;
    send = send.ready().await.unwrap();
    let (mut resp, _) = send.send_request(get(), true).unwrap();
    let hint = std::future::poll_fn(|cx| resp.poll_informational(cx))
        .await
        .expect("an informational response")
        .unwrap();
    assert_eq!(hint.status(), 103);
    assert_eq!(hint.headers()["link"], "</a.css>; rel=preload");
    assert_eq!(resp.await.unwrap().status(), 200);
}

/// An upstream that answers each request with its body (Content-Length or
/// chunked) as a Content-Length body; GET /big gets [`BIG`] bytes of a
/// known pattern instead.
fn echo_upstream() -> SocketAddr {
    use std::io::{BufRead, BufReader, Read, Write};
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let s = s.unwrap();
            thread::spawn(move || {
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut w = s;
                loop {
                    let mut line = String::new();
                    if r.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    let big = line.starts_with("GET /big ");
                    let (mut len, mut chunked) = (0usize, false);
                    loop {
                        let mut h = String::new();
                        r.read_line(&mut h).unwrap();
                        let lower = h.to_ascii_lowercase();
                        if let Some(v) = lower.strip_prefix("content-length:") {
                            len = v.trim().parse().unwrap();
                        }
                        if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
                            chunked = true;
                        }
                        if h == "\r\n" {
                            break;
                        }
                    }
                    let mut body = vec![0u8; len];
                    r.read_exact(&mut body).unwrap();
                    if chunked {
                        loop {
                            let mut size = String::new();
                            r.read_line(&mut size).unwrap();
                            let n = usize::from_str_radix(size.trim(), 16).unwrap();
                            let mut part = vec![0u8; n + 2];
                            r.read_exact(&mut part).unwrap();
                            if n == 0 {
                                break;
                            }
                            body.extend_from_slice(&part[..n]);
                        }
                    }
                    if big {
                        body = (0..BIG).map(|i| (i % 251) as u8).collect();
                    }
                    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                    if w.write_all(head.as_bytes()).is_err() || w.write_all(&body).is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// Larger than HTTP/2's default 64 KiB stream window, so the response
/// waits for the client's window updates.
const BIG: usize = 1024 * 1024 + 17;

/// A request body reaches the upstream whole: with a content-length, and
/// without one (sent on as chunked) in several DATA frames.
#[tokio::test]
async fn request_bodies() {
    let (mut send, _conn) = connect(start(echo_upstream(), 0)).await;
    for with_length in [true, false] {
        let mut req = http::Request::post("https://example.com/echo");
        if with_length {
            req = req.header("content-length", "11");
        }
        send = send.ready().await.unwrap();
        let (resp, mut body) = send.send_request(req.body(()).unwrap(), false).unwrap();
        body.send_data(Bytes::from_static(b"hello "), false)
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        body.send_data(Bytes::from_static(b"world"), true).unwrap();
        let resp = resp.await.unwrap();
        assert_eq!(resp.status(), 200);
        let mut got = Vec::new();
        let mut rb = resp.into_body();
        while let Some(d) = rb.data().await {
            let d = d.unwrap();
            let _ = rb.flow_control().release_capacity(d.len());
            got.extend_from_slice(&d);
        }
        assert_eq!(got, b"hello world", "with content-length: {with_length}");
    }
}

/// A response larger than the stream window arrives whole and in order,
/// and the connection serves the next stream after it.
#[tokio::test]
async fn large_response_flow_control() {
    let (mut send, _conn) = connect(start(echo_upstream(), 0)).await;
    for _ in 0..2 {
        send = send.ready().await.unwrap();
        let req = http::Request::get("https://example.com/big")
            .body(())
            .unwrap();
        let (resp, _) = send.send_request(req, true).unwrap();
        let resp = resp.await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers()["content-length"], BIG.to_string().as_str());
        let mut rb = resp.into_body();
        let mut got = Vec::with_capacity(BIG);
        while let Some(d) = rb.data().await {
            let d = d.unwrap();
            // Slow reader: the server must wait for the window.
            tokio::time::sleep(Duration::from_millis(1)).await;
            let _ = rb.flow_control().release_capacity(d.len());
            got.extend_from_slice(&d);
        }
        assert_eq!(got.len(), BIG);
        assert!(got.iter().enumerate().all(|(i, &b)| b == (i % 251) as u8));
    }
}

/// A stream the client resets in the middle of a large response ends on
/// the server; the connection keeps serving other streams.
#[tokio::test]
async fn reset_mid_response() {
    let (mut send, _conn) = connect(start(echo_upstream(), 0)).await;
    send = send.ready().await.unwrap();
    let req = http::Request::get("https://example.com/big")
        .body(())
        .unwrap();
    let (resp, _) = send.send_request(req, true).unwrap();
    let resp = resp.await.unwrap();
    let mut rb = resp.into_body();
    // Take a little, never release the window, then drop: RST_STREAM.
    let _ = rb.data().await.unwrap().unwrap();
    drop(rb);
    for _ in 0..3 {
        send = send.ready().await.unwrap();
        let req = http::Request::post("https://example.com/echo")
            .header("content-length", "2")
            .body(())
            .unwrap();
        let (resp, mut body) = send.send_request(req, false).unwrap();
        body.send_data(Bytes::from_static(b"ok"), true).unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), resp)
            .await
            .expect("the connection still serves")
            .unwrap();
        assert_eq!(resp.status(), 200);
        let d = resp.into_body().data().await.unwrap().unwrap();
        assert_eq!(&d[..], b"ok");
    }
}

/// An HTTP/1.1 WebSocket upstream: answers the Upgrade with 101, then
/// echoes what arrives in upper case. Sends the request head it saw first.
fn websocket_upstream() -> (SocketAddr, std::sync::mpsc::Receiver<String>) {
    use std::io::{Read, Write};
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let tx = tx.clone();
            thread::spawn(move || {
                let mut buf = Vec::new();
                let mut b = [0u8; 4096];
                let end = loop {
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                    match s.read(&mut b) {
                        Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
                        _ => return,
                    }
                };
                let head = String::from_utf8_lossy(&buf[..end]).to_string();
                let _ = tx.send(head);
                let _ = s.write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: abc\r\nX-Up: 1\r\n\r\n",
                );
                let mut rest = buf[end..].to_vec();
                loop {
                    if !rest.is_empty() {
                        if s.write_all(&rest.to_ascii_uppercase()).is_err() {
                            return;
                        }
                        rest.clear();
                    }
                    match s.read(&mut b) {
                        Ok(n) if n > 0 => rest.extend_from_slice(&b[..n]),
                        _ => return,
                    }
                }
            });
        }
    });
    (addr, rx)
}

/// RFC 8441: a WebSocket opened by extended CONNECT reaches an HTTP/1.1
/// upstream as an Upgrade request, and the stream carries its bytes.
#[tokio::test]
async fn websocket_over_extended_connect() {
    let (up, heads) = websocket_upstream();
    let (mut send, _conn) = connect(start(up, 0)).await;
    // The server's SETTINGS, which allow extended CONNECT, have arrived once
    // a stream was answered.
    send = send.ready().await.unwrap();
    let (resp, _) = send.send_request(get(), true).unwrap();
    resp.await.unwrap();
    let _ = heads.recv_timeout(Duration::from_secs(5)).unwrap();
    let mut send = send.ready().await.unwrap();
    assert!(send.is_extended_connect_protocol_enabled());
    let req = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri("https://example.com/chat?room=1")
        .extension(h2::ext::Protocol::from_static("websocket"))
        .header("sec-websocket-version", "13")
        .header("sec-websocket-protocol", "chat")
        .body(())
        .unwrap();
    let (resp, mut body) = send.send_request(req, false).unwrap();
    let resp = resp.await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["x-up"], "1");
    assert!(!resp.headers().contains_key("sec-websocket-accept"));
    let head = heads.recv_timeout(Duration::from_secs(5)).unwrap();
    let lower = head.to_lowercase();
    assert!(head.starts_with("GET /chat?room=1 HTTP/1.1\r\n"), "{head}");
    assert!(lower.contains("\r\nupgrade: websocket\r\n"), "{head}");
    assert!(lower.contains("\r\nconnection: upgrade\r\n"), "{head}");
    assert!(lower.contains("\r\nsec-websocket-key: "), "{head}");
    assert!(
        lower.contains("\r\nsec-websocket-version: 13\r\n"),
        "{head}"
    );
    assert!(
        lower.contains("\r\nsec-websocket-protocol: chat\r\n"),
        "{head}"
    );
    let mut down = resp.into_body();
    for msg in [&b"hello"[..], b"second frame"] {
        body.send_data(Bytes::copy_from_slice(msg), false).unwrap();
        let mut got = Vec::new();
        while got.len() < msg.len() {
            let d = tokio::time::timeout(Duration::from_secs(5), down.data())
                .await
                .expect("echo arrives")
                .unwrap()
                .unwrap();
            let _ = down.flow_control().release_capacity(d.len());
            got.extend_from_slice(&d);
        }
        assert_eq!(got, msg.to_ascii_uppercase());
    }
    // The client ending its side ends the tunnel.
    body.send_data(Bytes::new(), true).unwrap();
    loop {
        let end = tokio::time::timeout(Duration::from_secs(5), down.data())
            .await
            .expect("the stream ends");
        match end {
            Some(Ok(d)) => assert!(d.is_empty(), "{d:?}"),
            _ => break,
        }
    }
}

/// Starts a proxy with one plain listener before an upstream answering ok.
fn start_plain() -> SocketAddr {
    start_plain_with(None)
}

/// Like [`start_plain`], reading request heads as `head` says.
fn start_plain_with(head: Option<ir::RequestHead>) -> SocketAddr {
    let (up, _) = slow_upstream(Duration::ZERO);
    start_plain_to(up, head, None)
}

/// Cleartext HTTP/2 to `up`, with `http` as the route's settings.
fn start_plain_to(
    up: SocketAddr,
    head: Option<ir::RequestHead>,
    http: Option<ir::Http>,
) -> SocketAddr {
    let addr = common::free_addr();
    let snap = ir::Snapshot {
        revision: 1,
        listeners: vec![Listener {
            address: addr.to_string(),
            head,
            ..Default::default()
        }],
        sites: vec![Site {
            listeners: vec![0],
            routes: vec![Route {
                http,
                path: Some(PathMatch {
                    kind: path_match::Kind::Prefix as i32,
                    value: "/".into(),
                }),
                action: Some(Action {
                    kind: Some(action::Kind::Proxy(ProxyAction {
                        upstream: 0,
                        ..Default::default()
                    })),
                }),
                ..Default::default()
            }],
            ..Default::default()
        }],
        upstreams: vec![Upstream {
            targets: vec![Target {
                address: up.to_string(),
                weight: 1,
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    };
    proxelo_snapshot::validate(&snap).unwrap();
    let server = Server::new(Runtime::empty(), 2);
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let mut listeners = Listeners::new(vec![workers.handle().clone()], false);
    listeners
        .apply(&server, Runtime::build(&snap).unwrap())
        .unwrap();
    std::mem::forget(listeners);
    std::mem::forget(workers);
    addr
}

/// A plain listener serves HTTP/2 to a client that opens with the preface
/// (h2c prior knowledge, as gRPC clients do) and HTTP/1.1 to the rest.
#[tokio::test]
async fn cleartext_prior_knowledge() {
    let addr = start_plain();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut send, conn) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(conn);
    for _ in 0..2 {
        send = send.ready().await.unwrap();
        let req = http::Request::get("http://example.com/").body(()).unwrap();
        let (resp, _) = send.send_request(req, true).unwrap();
        let resp = resp.await.unwrap();
        assert_eq!(resp.status(), 200);
        let data = resp.into_body().data().await.unwrap().unwrap();
        assert_eq!(&data[..], b"ok");
    }

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    tcp.read_to_end(&mut out).await.unwrap();
    assert!(
        out.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&out)
    );
}

/// A listener that takes larger heads takes them over HTTP/2 too.
#[tokio::test]
async fn large_heads() {
    let large = ir::RequestHead {
        max_size: 60 << 10,
        line_size: 60 << 10,
        ..Default::default()
    };
    for (head, want) in [(None, 431), (Some(large), 200)] {
        let tcp = TcpStream::connect(start_plain_with(head)).await.unwrap();
        let (send, conn) = h2::client::handshake(tcp).await.unwrap();
        tokio::spawn(conn);
        let mut send = send.ready().await.unwrap();
        let req = http::Request::get("http://example.com/")
            .header("x-big", "a".repeat(40_000))
            .body(())
            .unwrap();
        let (resp, _) = send.send_request(req, true).unwrap();
        assert_eq!(resp.await.unwrap().status(), want);
    }
}

/// The first bytes of a plain connection may come in pieces: the preface is
/// still HTTP/2, a request that starts like it is still HTTP/1.1, and nothing
/// read to tell them apart is lost.
#[tokio::test]
async fn cleartext_first_bytes_in_pieces() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let addr = start_plain();
    let pieces = |parts: Vec<Vec<u8>>| async move {
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        tcp.set_nodelay(true).unwrap();
        for p in parts {
            tcp.write_all(&p).await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        tcp
    };

    // The preface in three pieces, the last with an empty SETTINGS frame.
    let settings = b"\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00".to_vec();
    let mut tcp = pieces(vec![b"P".to_vec(), b"RI * HTTP/2.0\r\n".to_vec(), settings]).await;
    let mut head = [0; 9];
    tcp.read_exact(&mut head).await.unwrap();
    assert_eq!(head[3], 4, "a SETTINGS frame first: {head:?}");

    // HTTP/1.1 whose method starts like the preface.
    let rest =
        b"OST / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi";
    let mut tcp = pieces(vec![b"P".to_vec(), rest.to_vec()]).await;
    let mut out = Vec::new();
    tcp.read_to_end(&mut out).await.unwrap();
    assert!(
        out.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&out)
    );

    // A client that closes after a part of the preface is let go at once.
    let mut tcp = pieces(vec![b"PRI".to_vec()]).await;
    tcp.shutdown().await.unwrap();
    let mut out = Vec::new();
    let end = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut out)).await;
    end.expect("closed").unwrap();
    assert!(out.is_empty(), "{out:?}");
}

/// Responses of many streams at once, larger than the flow control windows
/// and small ones mixed, all arrive whole: writes gathered into one send are
/// not left behind when the connection goes idle.
#[tokio::test]
async fn concurrent_responses_all_arrive() {
    let (mut send, _conn) = connect(start(echo_upstream(), 0)).await;
    for _ in 0..5 {
        let mut streams = tokio::task::JoinSet::new();
        for i in 0..40 {
            send = send.ready().await.unwrap();
            let big = i % 10 == 0;
            // Around the size from which h2 flushes after each DATA frame.
            let body = vec![b'a' + (i % 26) as u8; 1000 + i];
            let (resp, mut up) = if big {
                let req = http::Request::get("https://example.com/big").body(());
                send.send_request(req.unwrap(), true).unwrap()
            } else {
                let req = http::Request::post("https://example.com/echo")
                    .header("content-length", body.len())
                    .body(());
                send.send_request(req.unwrap(), false).unwrap()
            };
            if !big {
                up.send_data(Bytes::from(body.clone()), true).unwrap();
            }
            streams.spawn(async move {
                let resp = resp.await.unwrap();
                assert_eq!(resp.status(), 200);
                let mut rb = resp.into_body();
                let mut got = Vec::new();
                while let Some(d) = rb.data().await {
                    let d = d.unwrap();
                    let _ = rb.flow_control().release_capacity(d.len());
                    got.extend_from_slice(&d);
                }
                if big {
                    assert_eq!(got.len(), BIG);
                } else {
                    assert_eq!(got, body);
                }
            });
        }
        tokio::time::timeout(Duration::from_secs(20), async {
            while let Some(r) = streams.join_next().await {
                r.unwrap();
            }
        })
        .await
        .expect("a response never finished");
    }
}

/// The listener's HTTP/2 settings reach the client, and a client that does
/// not answer PINGs is dropped.
#[tokio::test]
async fn http2_settings() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let addr = start_plain_with(Some(ir::RequestHead {
        http2: Some(ir::Http2Settings {
            max_concurrent_streams: 7,
            stream_window: 70_000,
            connection_window: 100_000,
            ping_interval_ms: 200,
            ping_timeout_ms: 200,
        }),
        ..Default::default()
    }));
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
        .await
        .unwrap();
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut got))
        .await
        .expect("the connection ends without PING answers")
        .ok();
    let (mut settings, mut window, mut ping) = (Vec::new(), 0, false);
    let mut at = &got[..];
    while at.len() >= 9 {
        let len = u32::from_be_bytes([0, at[0], at[1], at[2]]) as usize;
        let (kind, flags) = (at[3], at[4]);
        let body = &at[9..9 + len];
        match kind {
            4 if flags & 1 == 0 => {
                for e in body.chunks(6) {
                    let v = u32::from_be_bytes([e[2], e[3], e[4], e[5]]);
                    settings.push((u16::from_be_bytes([e[0], e[1]]), v));
                }
            }
            6 => ping = true,
            8 => window += u32::from_be_bytes([body[0], body[1], body[2], body[3]]),
            _ => {}
        }
        at = &at[9 + len..];
    }
    assert!(settings.contains(&(3, 7)), "{settings:?}");
    assert!(settings.contains(&(4, 70_000)), "{settings:?}");
    assert_eq!(window, 100_000 - 65_535);
    assert!(ping);
}

/// The flush timeout ends a response that is whole but that the client gives
/// no window for; before that the send timeout holds.
#[tokio::test]
async fn flush_timeout_after_the_response() {
    let up = |len: usize| {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for s in l.incoming() {
                let mut s = s.unwrap();
                let _ = s.read(&mut [0u8; 4096]);
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n");
                let _ = s.write_all(head.as_bytes());
                let _ = s.write_all(&vec![b'a'; len]);
            }
        });
        addr
    };
    for (len, ends) in [(3000, true), (4_000_000, false)] {
        let http = ir::Http {
            send_timeout_ms: 60_000,
            flush_timeout_ms: 300,
            ..Default::default()
        };
        let addr = start_plain_to(up(len), None, Some(http));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut send, conn) = h2::client::Builder::new()
            .initial_window_size(1000)
            .handshake::<_, bytes::Bytes>(tcp)
            .await
            .unwrap();
        tokio::spawn(conn);
        let req = http::Request::get("http://a.test/").body(()).unwrap();
        let (resp, _) = send.send_request(req, true).unwrap();
        let mut body = resp.await.unwrap().into_body();
        // The window is never given back.
        let all = async { while let Some(Ok(_)) = body.data().await {} };
        let ended = tokio::time::timeout(Duration::from_millis(1500), all).await;
        assert_eq!(ended.is_ok(), ends, "{len} bytes");
    }
}
