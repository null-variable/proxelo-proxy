//! stub_status. Its counters are process-wide, so this test has its own
//! binary.
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use proxelo_api::snapshot::v1::{
    self as ir, Action, Certificate, HostMatch, Listener, ListenerTls, PathMatch, Route, Site,
    action, host_match, path_match,
};
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;

fn route(path: &str, kind: action::Kind) -> Route {
    Route {
        path: Some(PathMatch {
            kind: path_match::Kind::Prefix as i32,
            value: path.into(),
        }),
        action: Some(Action { kind: Some(kind) }),
        ..Default::default()
    }
}

/// A plain listener and an HTTP/2 one.
fn start() -> (std::sync::Arc<Server>, SocketAddr, SocketAddr) {
    let free = || {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    };
    let (addr, tls) = (free(), free());
    let text = |t: &str| {
        action::Kind::Return(ir::ReturnAction {
            status: 200,
            text: t.into(),
        })
    };
    let snap = ir::Snapshot {
        revision: 1,
        listeners: vec![
            Listener {
                address: addr.to_string(),
                ..Default::default()
            },
            Listener {
                address: tls.to_string(),
                tls: Some(ListenerTls {
                    default_certificate: Some(0),
                    ..Default::default()
                }),
                http2: true,
                ..Default::default()
            },
        ],
        certificates: vec![Certificate {
            id: "cert".into(),
            chain_pem: include_str!("data/example.com.crt").into(),
            key_pem: include_str!("data/example.com.key").into(),
            ..Default::default()
        }],
        sites: vec![Site {
            listeners: vec![0, 1],
            certificates: vec![0],
            hostnames: vec![HostMatch {
                kind: host_match::Kind::Exact as i32,
                value: "example.com".into(),
            }],
            routes: vec![
                route("/status", action::Kind::StubStatus(ir::StubStatusAction {})),
                route(
                    "/vars",
                    text(
                        "$connections_active $connections_reading $connections_writing $connections_waiting",
                    ),
                ),
                route("/", text("ok")),
            ],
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
    std::mem::forget(listeners);
    std::mem::forget(workers);
    (server, addr, tls)
}

fn connect(addr: SocketAddr) -> TcpStream {
    let s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s
}

/// Sends `req` and reads one response with a Content-Length body.
fn exchange(s: &mut TcpStream, req: &str) -> (String, String) {
    s.write_all(req.as_bytes()).unwrap();
    let mut got = Vec::new();
    let mut b = [0u8; 4096];
    loop {
        if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&got[..end]).into_owned();
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .map_or(0, |v| v.parse().unwrap());
            if req.starts_with("HEAD") || got.len() >= end + 4 + len {
                let body = if req.starts_with("HEAD") {
                    String::new()
                } else {
                    String::from_utf8_lossy(&got[end + 4..end + 4 + len]).into_owned()
                };
                return (head, body);
            }
        }
        let n = s.read(&mut b).unwrap();
        assert!(n > 0, "closed: {:?}", String::from_utf8_lossy(&got));
        got.extend_from_slice(&b[..n]);
    }
}

fn get(s: &mut TcpStream, path: &str) -> (String, String) {
    exchange(
        s,
        &format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n"),
    )
}

/// The numbers of a stub_status page.
fn numbers(body: &str) -> Vec<u64> {
    body.split(|c: char| !c.is_ascii_digit())
        .filter(|w| !w.is_empty())
        .map(|w| w.parse().unwrap())
        .collect()
}

#[test]
fn stub_status_counts() {
    let (server, addr, tls) = start();
    // Two connections idle after a request, one in the middle of a head.
    let mut idle = connect(addr);
    get(&mut idle, "/");
    let mut idle2 = connect(addr);
    get(&mut idle2, "/");
    let mut partial = connect(addr);
    partial.write_all(b"GET / HTTP/1.1\r\n").unwrap();
    thread::sleep(Duration::from_millis(200));

    let mut s = connect(addr);
    let (head, body) = get(&mut s, "/status");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(head.contains("Content-Type: text/plain\r\n"), "{head}");
    let lines: Vec<&str> = body.lines().collect();
    assert_eq!(lines.len(), 4, "{body:?}");
    assert!(lines[0].starts_with("Active connections: ") && lines[0].ends_with(' '));
    assert_eq!(lines[1], "server accepts handled requests");
    assert!(lines[3].starts_with("Reading: ") && lines[3].ends_with(' '));
    let n = numbers(&body);
    // active, accepts, handled, requests, reading, writing, waiting
    assert_eq!(n.len(), 7, "{body:?}");
    assert_eq!(n[0], 4, "{body}");
    assert_eq!(n[1], 4, "{body}");
    assert_eq!(n[2], n[1]);
    // The two finished requests and this one.
    assert_eq!(n[3], 3, "{body}");
    assert_eq!(&n[4..], &[1, 1, 2], "{body}");

    // The variables, now with this connection waiting and the partial head
    // finished.
    partial.write_all(b"Host: example.com\r\n\r\n").unwrap();
    let mut b = [0u8; 256];
    assert!(partial.read(&mut b).unwrap() > 0);
    thread::sleep(Duration::from_millis(100));
    let (_, body) = get(&mut s, "/vars");
    assert_eq!(numbers(&body), vec![4, 0, 1, 3], "{body}");

    // HEAD has no body; other methods get 405.
    let (head, body) = exchange(&mut s, "HEAD /status HTTP/1.1\r\nHost: example.com\r\n\r\n");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(body.is_empty());
    let (head, _) = exchange(
        &mut s,
        "POST /status HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n",
    );
    assert!(head.starts_with("HTTP/1.1 405"), "{head}");

    // A connection closing after a response, draining a body it did not
    // read (lingering_close), no longer counts.
    let mut linger = connect(addr);
    let (head, _) = exchange(
        &mut linger,
        "POST /status HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nContent-Length: 100000\r\n\r\n",
    );
    assert!(head.starts_with("HTTP/1.1 405"), "{head}");
    linger.write_all(&[b'x'; 1000]).unwrap();
    thread::sleep(Duration::from_millis(100));
    let (_, body) = get(&mut s, "/vars");
    assert_eq!(numbers(&body), vec![5, 0, 1, 3], "{body}");
    drop(linger);

    // Closed connections leave the counts.
    drop(idle);
    drop(idle2);
    drop(partial);
    thread::sleep(Duration::from_millis(200));
    let (_, body) = get(&mut s, "/status");
    let n = numbers(&body);
    assert_eq!(n[0], 1, "{body}");
    assert_eq!(&n[4..], &[0, 1, 0], "{body}");

    // HTTP/2: a connection with answered streams is one active connection;
    // its streams are requests, never idle connections.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let got = rt.block_on(async {
        let mut send = h2_connect(tls).await;
        for path in ["/", "/", "/vars"] {
            send = send.ready().await.unwrap();
            let req = http::Request::get(format!("https://example.com{path}"))
                .body(())
                .unwrap();
            let (resp, _) = send.send_request(req, true).unwrap();
            let mut body = resp.await.unwrap().into_body();
            let mut got = Vec::new();
            while let Some(d) = body.data().await {
                got.extend_from_slice(&d.unwrap());
            }
            if path == "/vars" {
                return String::from_utf8(got).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        unreachable!()
    });
    // s and the HTTP/2 connection; one stream writing.
    assert_eq!(numbers(&got), vec![2, 0, 1, 1], "{got}");
    drop(rt);
    thread::sleep(Duration::from_millis(100));

    // The connection limit: s is open, so a limit of 2 admits one more and
    // closes the next at once; it counts as accepted but not handled.
    server.set_max_connections(2);
    let mut other = connect(addr);
    get(&mut other, "/");
    let mut over = connect(addr);
    let mut b = [0u8; 16];
    assert_eq!(over.read(&mut b).unwrap_or(0), 0);
    let (_, body) = get(&mut s, "/status");
    let n = numbers(&body);
    assert_eq!(n[0], 2, "{body}");
    assert_eq!(n[1] - n[2], 1, "{body}");
    drop(other);
    thread::sleep(Duration::from_millis(100));
    let mut again = connect(addr);
    assert!(get(&mut again, "/").0.starts_with("HTTP/1.1 200"));
    server.set_max_connections(0);
}

async fn h2_connect(addr: SocketAddr) -> h2::client::SendRequest<bytes::Bytes> {
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
    let mut c = SslConnector::builder(SslMethod::tls_client()).unwrap();
    c.set_verify(SslVerifyMode::NONE);
    c.set_alpn_protos(b"\x02h2").unwrap();
    let ssl = c
        .build()
        .configure()
        .unwrap()
        .into_ssl("example.com")
        .unwrap();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut tls = tokio_openssl::SslStream::new(ssl, tcp).unwrap();
    std::pin::Pin::new(&mut tls).connect().await.unwrap();
    let (send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(conn);
    send
}
