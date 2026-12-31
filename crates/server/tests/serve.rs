//! End-to-end tests over real sockets: a client, the server, and a scripted
//! upstream.

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use proxelo_api::snapshot::v1::{
    self as ir, Action, HostMatch, Listener, PathMatch, ProxyAction, Route, Site, StaticAction,
    Target, Upstream, action, host_match, path_match,
};
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;

/// The Server header with nginx's default server_tokens on.
const SERVER: &str = concat!("Server: proxelo/", env!("CARGO_PKG_VERSION"), "\r\n");

fn route(kind: path_match::Kind, path: &str, action: action::Kind) -> Route {
    Route {
        path: Some(PathMatch {
            kind: kind as i32,
            value: path.into(),
        }),
        action: Some(Action { kind: Some(action) }),
        ..Default::default()
    }
}

fn proxy(upstream: u32) -> action::Kind {
    action::Kind::Proxy(ProxyAction {
        upstream,
        ..Default::default()
    })
}

fn static_root(root: &std::path::Path) -> action::Kind {
    action::Kind::Static(StaticAction {
        root: root.to_str().unwrap().into(),
        index: vec!["index.html".into()],
        ..Default::default()
    })
}

fn upstream(addrs: &[SocketAddr], keepalive: u32) -> Upstream {
    Upstream {
        targets: addrs
            .iter()
            .map(|a| Target {
                address: a.to_string(),
                weight: 1,
                ..Default::default()
            })
            .collect(),
        keepalive_idle: keepalive,
        ..Default::default()
    }
}

fn snapshot(routes: Vec<Route>, upstreams: Vec<Upstream>) -> ir::Snapshot {
    ir::Snapshot {
        revision: 1,
        listeners: vec![Listener {
            address: common::free_addr().to_string(),
            ..Default::default()
        }],
        sites: vec![Site {
            listeners: vec![0],
            hostnames: vec![HostMatch {
                kind: host_match::Kind::Exact as i32,
                value: "example.com".into(),
            }],
            routes,
            ..Default::default()
        }],
        upstreams,
        ..Default::default()
    }
}

fn runtime(snap: &ir::Snapshot) -> Runtime {
    proxelo_snapshot::validate(snap).unwrap();
    Runtime::build(snap).unwrap()
}

/// Starts the server for `snap` on a background runtime and returns its
/// address, the snapshot's first listener.
fn start(snap: &ir::Snapshot) -> (Arc<Server>, SocketAddr) {
    let rt = runtime(snap);
    let addr = rt.listeners[0].addrs[0];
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
    (server, addr)
}

fn client(addr: SocketAddr) -> TcpStream {
    let s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s
}

/// Reads one response with a Content-Length or chunked body, or up to EOF.
fn read_response(s: &mut TcpStream) -> (String, Vec<u8>) {
    read_response_to(s, false)
}

fn read_response_to(s: &mut TcpStream, head_request: bool) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut b = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        let n = s.read(&mut b).unwrap();
        assert!(n > 0, "eof in head: {:?}", String::from_utf8_lossy(&buf));
        buf.extend_from_slice(&b[..n]);
    };
    let head = String::from_utf8(buf[..head_end].to_vec()).unwrap();
    let mut body = buf[head_end..].to_vec();
    let lower = head.to_ascii_lowercase();
    if head_request {
        return (head, body);
    }
    if let Some(len) = lower
        .lines()
        .find_map(|l| l.strip_prefix("content-length: "))
    {
        let len: usize = len.trim().parse().unwrap();
        while body.len() < len {
            let n = s.read(&mut b).unwrap();
            assert!(n > 0);
            body.extend_from_slice(&b[..n]);
        }
        assert_eq!(body.len(), len, "extra bytes after body");
    } else if lower.contains("transfer-encoding: chunked") {
        while !body.ends_with(b"0\r\n\r\n") {
            let n = s.read(&mut b).unwrap();
            assert!(n > 0);
            body.extend_from_slice(&b[..n]);
        }
    } else if !["HTTP/1.1 304", "HTTP/1.1 204"]
        .iter()
        .any(|p| head.starts_with(p))
        && !lower.contains("content-length")
    {
        s.read_to_end(&mut body).unwrap();
    }
    (head, body)
}

fn get(addr: SocketAddr, raw: &str) -> (String, Vec<u8>) {
    let mut s = client(addr);
    s.write_all(raw.as_bytes()).unwrap();
    read_response_to(&mut s, raw.starts_with("HEAD "))
}

fn status(head: &str) -> u16 {
    head[9..12].parse().unwrap()
}

/// A scripted HTTP/1.1 upstream. Each connection serves requests until EOF,
/// answering with the request line and Host it saw. Counts connections.
struct Echo {
    addr: SocketAddr,
    conns: Arc<AtomicUsize>,
}

fn echo(name: &'static str) -> Echo {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let conns = Arc::new(AtomicUsize::new(0));
    let c = conns.clone();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            c.fetch_add(1, Ordering::SeqCst);
            thread::spawn(move || {
                let mut buf = Vec::new();
                let mut b = [0u8; 4096];
                loop {
                    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                        match s.read(&mut b) {
                            Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
                            _ => return,
                        }
                        continue;
                    };
                    let head = String::from_utf8(buf[..end].to_vec()).unwrap();
                    buf.drain(..end + 4);
                    let lower = head.to_ascii_lowercase();
                    let mut body = Vec::new();
                    if let Some(len) = lower
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                    {
                        let len: usize = len.parse().unwrap();
                        while buf.len() < len {
                            let n = s.read(&mut b).unwrap();
                            buf.extend_from_slice(&b[..n]);
                        }
                        body = buf.drain(..len).collect();
                    } else if lower.contains("transfer-encoding: chunked") {
                        while !buf.windows(5).any(|w| w == b"0\r\n\r\n") {
                            let n = s.read(&mut b).unwrap();
                            buf.extend_from_slice(&b[..n]);
                        }
                        let end = buf.windows(5).position(|w| w == b"0\r\n\r\n").unwrap() + 5;
                        body = buf.drain(..end).collect();
                    }
                    let line = head.lines().next().unwrap();
                    let host = head
                        .lines()
                        .find_map(|l| l.strip_prefix("Host: "))
                        .unwrap_or("-");
                    let text = format!(
                        "{name} {line} host={host} body={}",
                        String::from_utf8_lossy(&body)
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nServer: up\r\nX-Accel-Buffering: no\r\nX-Up: {name}\r\n\r\n{text}",
                        text.len()
                    );
                    if s.write_all(resp.as_bytes()).is_err() {
                        return;
                    }
                    if lower.contains("connection: close") {
                        return;
                    }
                }
            });
        }
    });
    Echo { addr, conns }
}

/// Serves each connection with a fixed response, then closes.
fn canned(resp: &'static [u8]) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b);
            let _ = s.write_all(resp);
        }
    });
    addr
}

fn dead_addr() -> SocketAddr {
    // An ephemeral port closed again: connects are refused. A socket bound
    // without listening would not do, macOS drops the SYN and the connect
    // times out. Tests listen on common::free_addr ports below the
    // ephemeral range, so none of them is given this one.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

/// The static file tree, written once: tests run in parallel and rewriting a
/// file truncates it under a test that is serving it.
fn www() -> PathBuf {
    static DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("proxelo-serve-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("docs")).unwrap();
        std::fs::create_dir_all(dir.join("empty")).unwrap();
        std::fs::write(dir.join("index.html"), "<h1>home</h1>").unwrap();
        std::fs::write(dir.join("docs/index.html"), "docs").unwrap();
        std::fs::write(dir.join("a b.txt"), "space").unwrap();
        std::fs::write(dir.join("big.bin"), vec![7u8; 200_000]).unwrap();
        dir
    })
    .clone()
}

#[test]
fn static_files() {
    use path_match::Kind::Prefix;
    let root = www();
    let (_, addr) = start(&snapshot(
        vec![route(Prefix, "/", static_root(&root))],
        vec![],
    ));
    let host = "Host: example.com\r\n";

    let (h, b) = get(addr, &format!("GET / HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 200, "{h}");
    assert!(h.contains("Content-Type: text/html\r\n"));
    assert!(h.contains(SERVER));
    assert!(h.contains("ETag: \""));
    assert_eq!(b, b"<h1>home</h1>");

    let (h, b) = get(addr, &format!("GET /a%20b.txt HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 200);
    assert!(h.contains("Content-Type: text/plain\r\n"));
    assert_eq!(b, b"space");

    // Byte ranges, as nginx: one part, several, and none in the file.
    let (h, b) = get(
        addr,
        &format!("GET /a%20b.txt HTTP/1.1\r\n{host}Range: bytes=-3\r\n\r\n"),
    );
    assert_eq!(status(&h), 206, "{h}");
    assert!(h.contains("Content-Range: bytes 2-4/5\r\n"), "{h}");
    assert!(!h.contains("Accept-Ranges"), "{h}");
    assert_eq!(b, b"ace");
    let (h, b) = get(
        addr,
        &format!("GET /a%20b.txt HTTP/1.1\r\n{host}Range: bytes=0-0,3-4\r\n\r\n"),
    );
    assert_eq!(status(&h), 206, "{h}");
    let boundary = h
        .split("boundary=")
        .nth(1)
        .and_then(|r| r.split("\r\n").next())
        .expect("multipart boundary");
    assert_eq!(
        String::from_utf8(b).unwrap(),
        format!(
            "\r\n--{boundary}\r\nContent-Type: text/plain\r\nContent-Range: bytes 0-0/5\r\n\r\ns\r\n--{boundary}\r\nContent-Type: text/plain\r\nContent-Range: bytes 3-4/5\r\n\r\nce\r\n--{boundary}--\r\n"
        )
    );
    let (h, _) = get(
        addr,
        &format!("GET /a%20b.txt HTTP/1.1\r\n{host}Range: bytes=9-\r\n\r\n"),
    );
    assert_eq!(status(&h), 416, "{h}");
    assert!(h.contains("Content-Range: bytes */5\r\n"), "{h}");

    let (h, b) = get(addr, &format!("GET /big.bin HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 200);
    assert_eq!(b.len(), 200_000);

    let (h, _) = get(addr, &format!("GET /docs?x=1 HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 301);
    assert!(
        h.contains(&format!(
            "Location: http://example.com:{}/docs/?x=1\r\n",
            addr.port()
        )),
        "{h}"
    );

    let (h, b) = get(addr, &format!("GET /docs/ HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 200);
    assert_eq!(b, b"docs");

    assert_eq!(
        status(&get(addr, &format!("GET /empty/ HTTP/1.1\r\n{host}\r\n")).0),
        403
    );
    assert_eq!(
        status(&get(addr, &format!("GET /nope HTTP/1.1\r\n{host}\r\n")).0),
        404
    );
    assert_eq!(
        status(&get(addr, &format!("GET /../etc/passwd HTTP/1.1\r\n{host}\r\n")).0),
        400
    );
    assert_eq!(
        status(&get(addr, &format!("DELETE / HTTP/1.1\r\n{host}\r\n")).0),
        405
    );
    // POST is 405 only for a file that exists: nginx's static handler
    // opens the file first.
    let post = |path: &str| {
        status(
            &get(
                addr,
                &format!("POST {path} HTTP/1.1\r\n{host}Content-Length: 1\r\n\r\nx"),
            )
            .0,
        )
    };
    assert_eq!(post("/index.html"), 405);
    assert_eq!(post("/nope"), 404);
    assert_eq!(post("/docs"), 301);

    let (h, b) = get(
        addr,
        &format!("HEAD /index.html HTTP/1.1\r\n{host}Connection: close\r\n\r\n"),
    );
    assert_eq!(status(&h), 200);
    assert!(h.contains("Content-Length: 13\r\n"));
    assert!(b.is_empty());

    let etag = h
        .lines()
        .find_map(|l| l.strip_prefix("ETag: "))
        .unwrap()
        .to_string();
    let (h, _) = get(
        addr,
        &format!("GET /index.html HTTP/1.1\r\n{host}If-None-Match: {etag}\r\n\r\n"),
    );
    assert_eq!(status(&h), 304, "{h}");
}

#[test]
fn keepalive_pipelining_and_errors() {
    use path_match::Kind::Prefix;
    let root = www();
    let (_, addr) = start(&snapshot(
        vec![route(Prefix, "/", static_root(&root))],
        vec![],
    ));
    let mut s = client(addr);
    // Two pipelined requests and a body that must be skipped on a static route.
    s.write_all(
        b"GET /a%20b.txt HTTP/1.1\r\nHost: example.com\r\n\r\n\
          HEAD /docs/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\n\r\nabc\
          GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    .unwrap();
    // Responses may arrive in any split; read until the last body.
    let mut all = Vec::new();
    let mut b = [0u8; 4096];
    while !all.ends_with(b"<h1>home</h1>") {
        let n = s.read(&mut b).unwrap();
        assert!(n > 0, "{:?}", String::from_utf8_lossy(&all));
        all.extend_from_slice(&b[..n]);
    }
    let text = String::from_utf8(all).unwrap();
    let parts: Vec<_> = text.split("HTTP/1.1 ").skip(1).collect();
    assert_eq!(parts.len(), 3, "{text}");
    assert!(parts[0].starts_with("200") && parts[0].contains("Connection: keep-alive"));
    assert!(parts[0].ends_with("\r\n\r\nspace"), "{}", parts[0]);
    // HEAD of the index: headers only, body bytes of the request skipped.
    assert!(
        parts[1].starts_with("200") && parts[1].ends_with("\r\n\r\n"),
        "{}",
        parts[1]
    );
    assert!(parts[2].starts_with("200") && parts[2].ends_with("<h1>home</h1>"));

    // Smuggling attempt: 400 and close.
    let (h, _) = get(
        addr,
        "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
    );
    assert_eq!(status(&h), 400);
    assert!(h.contains("Connection: close"));

    // Unknown host goes to the default site, the first on the listener.
    let (h, _) = get(addr, "GET / HTTP/1.1\r\nHost: other.example\r\n\r\n");
    assert_eq!(status(&h), 200);

    let (h, _) = get(addr, "GET / HTTP/1.1\r\n\r\n");
    assert_eq!(status(&h), 400);

    let long = "a".repeat(40_000);
    let (h, _) = get(addr, &format!("GET /{long} HTTP/1.1\r\nHost: x\r\n\r\n"));
    assert_eq!(status(&h), 414);
}

#[test]
fn proxies_and_balances() {
    use path_match::Kind::{Exact, Prefix};
    let a = echo("a");
    let b = echo("b");
    let root = www();
    let snap = snapshot(
        vec![
            route(Prefix, "/", static_root(&root)),
            route(Prefix, "/api/", proxy(0)),
            route(Exact, "/docs/index.html", proxy(1)),
        ],
        vec![
            Upstream {
                host: "backend".into(),
                ..upstream(&[a.addr, b.addr], 8)
            },
            upstream(&[a.addr], 0),
        ],
    );
    let (_, addr) = start(&snap);

    let mut s = client(addr);
    let mut seen = Vec::new();
    for i in 0..4 {
        s.write_all(format!("GET /api/x?i={i} HTTP/1.1\r\nHost: Example.com:80\r\nConnection: keep-alive\r\nX-Req: 1\r\n\r\n").as_bytes())
            .unwrap();
        let (h, body) = read_response(&mut s);
        assert_eq!(status(&h), 200, "{h}");
        assert!(h.contains("Server: proxelo"), "{h}");
        assert!(!h.contains("Server: up"));
        assert!(!h.contains("X-Accel"), "internal headers hidden: {h}");
        let body = String::from_utf8(body).unwrap();
        assert!(
            body.ends_with(&format!("GET /api/x?i={i} HTTP/1.1 host=backend body=")),
            "{body}"
        );
        seen.push(body[..1].to_string());
    }
    assert_eq!(seen, ["a", "b", "a", "b"], "round robin");
    // Keepalive: one upstream connection each, reused.
    assert_eq!(a.conns.load(Ordering::SeqCst), 1);
    assert_eq!(b.conns.load(Ordering::SeqCst), 1);

    // POST with Content-Length and with a chunked body.
    s.write_all(b"POST /api/p HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello")
        .unwrap();
    let (_, body) = read_response(&mut s);
    assert!(String::from_utf8(body).unwrap().ends_with("body=hello"));
    s.write_all(b"POST /api/p HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n")
        .unwrap();
    // nginx proxy_request_buffering on: the body goes read in full, with
    // its length.
    let (_, body) = read_response(&mut s);
    let body = String::from_utf8(body).unwrap();
    assert!(body.ends_with("body=abc"), "{body}");

    // Index file found by the static route is proxied with the new URI,
    // over a non-keepalive upstream.
    let (h, body) = get(addr, "GET /docs/?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n");
    assert_eq!(status(&h), 200, "{h}");
    assert!(
        String::from_utf8(body)
            .unwrap()
            .starts_with("a GET /docs/index.html?q=1 HTTP/1.1"),
    );

    // An upstream without a name sends its target address, whatever the
    // client sent.
    let (h, body) = get(
        addr,
        "GET /docs/index.html HTTP/1.0\r\nHost: example.com\r\n\r\n",
    );
    assert!(h.contains("Connection: close"));
    let body = String::from_utf8(body).unwrap();
    assert!(body.contains("host=127.0.0.1:"), "{body}");
}

#[test]
fn upstream_failures() {
    use path_match::Kind::Prefix;
    let good = echo("good");
    let snap = snapshot(
        vec![
            route(Prefix, "/next/", proxy(0)),
            route(Prefix, "/dead/", proxy(1)),
            route(Prefix, "/bad/", proxy(2)),
            route(Prefix, "/close/", proxy(3)),
            route(Prefix, "/chunk/", proxy(4)),
            route(Prefix, "/short/", proxy(5)),
        ],
        vec![
            upstream(&[dead_addr(), good.addr], 0),
            upstream(&[dead_addr()], 0),
            upstream(&[canned(b"garbage\r\n\r\n")], 0),
            upstream(&[canned(b"HTTP/1.1 200 OK\r\n\r\nuntil-close")], 0),
            upstream(
                &[canned(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n",
                )],
                0,
            ),
            upstream(
                &[canned(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")],
                0,
            ),
        ],
    );
    let (_, addr) = start(&snap);
    let host = "Host: example.com\r\n";

    for _ in 0..2 {
        let (h, b) = get(addr, &format!("GET /next/ HTTP/1.1\r\n{host}\r\n"));
        assert_eq!(status(&h), 200, "next upstream on connect error: {h}");
        assert!(b.starts_with(b"good"));
    }
    assert_eq!(
        status(&get(addr, &format!("GET /dead/ HTTP/1.1\r\n{host}\r\n")).0),
        502
    );
    assert_eq!(
        status(&get(addr, &format!("GET /bad/ HTTP/1.1\r\n{host}\r\n")).0),
        502
    );

    // A body delimited by close is re-framed as chunked for HTTP/1.1 ...
    let (h, b) = get(addr, &format!("GET /close/ HTTP/1.1\r\n{host}\r\n"));
    assert!(h.contains("Transfer-Encoding: chunked"), "{h}");
    assert_eq!(b, b"b\r\nuntil-close\r\n0\r\n\r\n");
    // ... and chunked framing is removed for HTTP/1.0.
    let (h, b) = get(addr, "GET /chunk/ HTTP/1.0\r\n\r\n");
    assert!(!h.contains("Transfer-Encoding"));
    assert_eq!(b, b"hi");

    // A truncated upstream body closes the client connection.
    let mut s = client(addr);
    s.write_all(format!("GET /short/ HTTP/1.1\r\n{host}\r\n").as_bytes())
        .unwrap();
    let mut all = Vec::new();
    s.read_to_end(&mut all).unwrap();
    assert!(
        all.ends_with(b"\r\n\r\nabc"),
        "{:?}",
        String::from_utf8_lossy(&all)
    );
}

#[test]
fn swap_keeps_serving_and_pools() {
    use path_match::Kind::Prefix;
    let a = echo("a");
    let b = echo("b");
    let snap = snapshot(
        vec![route(Prefix, "/", proxy(0))],
        vec![upstream(&[a.addr], 4)],
    );
    let (server, addr) = start(&snap);
    let mut s = client(addr);
    let req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    s.write_all(req).unwrap();
    assert!(read_response(&mut s).1.starts_with(b"a "));

    // Swap in a snapshot with a new upstream first and the old one second;
    // the old target keeps its warm connection.
    let mut next = snapshot(
        vec![route(Prefix, "/", proxy(1)), route(Prefix, "/b/", proxy(0))],
        vec![upstream(&[b.addr], 4), upstream(&[a.addr], 4)],
    );
    next.revision = 2;
    next.listeners = snap.listeners.clone();
    server.swap(runtime(&next)).unwrap();
    assert_eq!(server.active().rt.revision, 2);

    s.write_all(req).unwrap();
    assert!(
        read_response(&mut s).1.starts_with(b"a "),
        "same connection sees new snapshot"
    );
    s.write_all(b"GET /b/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .unwrap();
    assert!(read_response(&mut s).1.starts_with(b"b "));
    assert_eq!(
        a.conns.load(Ordering::SeqCst),
        1,
        "pool carried over the swap"
    );
}

#[test]
fn apply_opens_and_closes_listeners() {
    use path_match::Kind::Prefix;
    let a = echo("a");
    let first = snapshot(
        vec![route(Prefix, "/", proxy(0))],
        vec![upstream(&[a.addr], 4)],
    );
    let old_addr: SocketAddr = first.listeners[0].address.parse().unwrap();
    let server = Server::new(Runtime::empty(), 1);
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let mut listeners = Listeners::new(vec![workers.handle().clone()], false);
    listeners.apply(&server, runtime(&first)).unwrap();
    assert_eq!(listeners.addrs(), vec![old_addr]);
    let req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mut held = client(old_addr);
    held.write_all(req).unwrap();
    assert!(read_response(&mut held).1.starts_with(b"a "));

    // A snapshot whose listener uses an address that is taken changes
    // nothing.
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut bad = first.clone();
    bad.revision = 2;
    bad.listeners[0].address = taken.local_addr().unwrap().to_string();
    assert!(listeners.apply(&server, runtime(&bad)).is_err());
    assert_eq!(server.active().rt.revision, 1);
    assert_eq!(listeners.addrs(), vec![old_addr]);

    // Moving to a new address opens it and closes the old one.
    let mut moved = first.clone();
    moved.revision = 3;
    let new_addr = common::free_addr();
    moved.listeners[0].address = new_addr.to_string();
    listeners.apply(&server, runtime(&moved)).unwrap();
    assert_eq!(listeners.addrs(), vec![new_addr]);
    let mut s = client(new_addr);
    s.write_all(req).unwrap();
    assert!(read_response(&mut s).1.starts_with(b"a "));
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while TcpStream::connect(old_addr).is_ok() {
        assert!(
            std::time::Instant::now() < deadline,
            "old address still accepts"
        );
        thread::sleep(Duration::from_millis(10));
    }

    // A connection accepted on the removed address closes at its next
    // request instead of being served by a listener that no longer exists.
    held.write_all(req).unwrap();
    let mut rest = Vec::new();
    let _ = held.read_to_end(&mut rest);
    assert!(rest.is_empty(), "{:?}", String::from_utf8_lossy(&rest));
}

/// Decodes a chunked body as the test reader returns it.
fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let line = b.windows(2).position(|w| w == b"\r\n").unwrap();
        let n = usize::from_str_radix(std::str::from_utf8(&b[..line]).unwrap(), 16).unwrap();
        b = &b[line + 2..];
        if n == 0 {
            return out;
        }
        out.extend_from_slice(&b[..n]);
        b = &b[n + 2..];
    }
}

#[test]
fn response_filters() {
    use path_match::Kind::Prefix;
    let root = std::env::temp_dir().join(format!("proxelo-filters-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("page.html"), "<p>Hello hello WORLD</p>").unwrap();
    std::fs::write(root.join("koi.txt"), "\u{416}x").unwrap();
    let mut table = vec![0u32; 256];
    table[0xf6] = 0x416;
    let mut static_route = route(Prefix, "/", static_root(&root));
    static_route.filters = Some(ir::Filters {
        sub: Some(ir::SubFilter {
            pairs: vec![ir::SubPair {
                r#match: "hello".into(),
                replacement: "bye $arg_n".into(),
            }],
            all: true,
            ..Default::default()
        }),
        charset: Some(ir::Charset {
            charset: "koi8-r".into(),
            source: "utf-8".into(),
            types: vec!["text/plain".into()],
            recode: Some(ir::charset::Recode::FromUtf8(ir::CharsetCodes {
                code_points: table,
            })),
            ..Default::default()
        }),
        userid: Some(ir::Userid {
            mode: ir::userid::Mode::On.into(),
            expires_max: true,
            ..Default::default()
        }),
        ..Default::default()
    });
    std::fs::create_dir_all(root.join("hidden")).unwrap();
    std::fs::write(root.join("hidden/top.html"), "<h1>top</h1>").unwrap();
    std::fs::write(root.join("hidden/end.html"), "<i>end</i>").unwrap();
    std::fs::create_dir_all(root.join("add")).unwrap();
    std::fs::write(root.join("add/body.html"), "body").unwrap();
    std::fs::write(root.join("add/data.json"), "{}").unwrap();
    let mut internal = route(Prefix, "/hidden/", static_root(&root));
    internal.internal = true;
    let mut added = route(Prefix, "/add/", static_root(&root));
    added.filters = Some(ir::Filters {
        addition: Some(ir::Addition {
            before: "/hidden/top.html".into(),
            after: "/hidden/end.html".into(),
            ..Default::default()
        }),
        ..Default::default()
    });
    std::fs::create_dir_all(root.join("ssi")).unwrap();
    std::fs::write(
        root.join("ssi/page.html"),
        concat!(
            r#"<!--#set var="who" value="$arg_who" -->"#,
            r#"<!--#include virtual="part.html?n=2" -->|"#,
            r#"<!--#include virtual="/hidden/top.html" set="top" -->"#,
            r#"<!--#echo var="top" -->|"#,
            r#"<!--#block name="miss" -->[<!--#echo var="who" -->]<!--#endblock -->"#,
            r#"<!--#include virtual="/hidden/nope.html" stub="miss" -->|"#,
            r#"<!--#if expr="$who = /^(?<first>.)/" --><!--#echo var="first" --><!--#else -->none<!--#endif -->"#,
        ),
    )
    .unwrap();
    std::fs::write(
        root.join("ssi/part.html"),
        r#"part <!--#echo var="arg_n" --> <!--#echo var="who" -->"#,
    )
    .unwrap();
    let mut ssi = route(Prefix, "/ssi/", static_root(&root));
    ssi.filters = Some(ir::Filters {
        ssi: Some(ir::Ssi::default()),
        ..Default::default()
    });
    let up = canned(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 11\r\nETag: \"x\"\r\n\r\nsay hello!\n");
    let mut proxied = route(Prefix, "/up/", proxy(0));
    proxied.filters = Some(ir::Filters {
        sub: Some(ir::SubFilter {
            pairs: vec![ir::SubPair {
                r#match: "HELLO".into(),
                replacement: "hi".into(),
            }],
            last_modified: true,
            ..Default::default()
        }),
        ..Default::default()
    });
    let (_, addr) = start(&snapshot(
        vec![static_route, internal, proxied, added, ssi],
        vec![upstream(&[up], 0)],
    ));
    let host = "Host: example.com\r\n";

    let (h, b) = get(addr, &format!("GET /page.html?n=1 HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 200, "{h}");
    assert!(h.contains("Transfer-Encoding: chunked\r\n"), "{h}");
    assert!(
        !h.contains("Content-Length") && !h.contains("ETag") && !h.contains("Last-Modified"),
        "{h}"
    );
    assert!(!h.contains("Accept-Ranges"), "{h}");
    assert_eq!(dechunk(&b), b"<p>bye 1 bye 1 WORLD</p>");
    let cookie = h
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: uid="))
        .expect("userid cookie");
    assert!(
        cookie.ends_with("; expires=Thu, 31-Dec-37 23:55:55 GMT; path=/"),
        "{cookie}"
    );
    let value = &cookie[..cookie.find(';').unwrap()];
    assert_eq!(value.len(), 24, "{value}");

    // The client's cookie is kept, not set again.
    let (h, _) = get(
        addr,
        &format!("GET /page.html HTTP/1.1\r\n{host}Cookie: uid={value}\r\n\r\n"),
    );
    assert!(!h.contains("Set-Cookie"), "{h}");

    let (h, b) = get(addr, &format!("GET /koi.txt HTTP/1.1\r\n{host}\r\n"));
    assert!(
        h.contains("Content-Type: text/plain; charset=koi8-r\r\n"),
        "{h}"
    );
    assert_eq!(dechunk(&b), b"\xf6x");

    assert_eq!(
        status(
            &get(
                addr,
                &format!("GET /hidden/page.html HTTP/1.1\r\n{host}\r\n")
            )
            .0
        ),
        404
    );

    let (h, b) = get(addr, &format!("GET /up/ HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 200, "{h}");
    assert!(h.contains("ETag: W/\"x\"\r\n"), "{h}");
    assert!(!h.contains("Content-Length"), "{h}");
    assert_eq!(dechunk(&b), b"say hi!\n");

    // addition wraps a 200 of its types with the internal routes' answers.
    let (h, b) = get(addr, &format!("GET /add/body.html HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 200, "{h}");
    assert!(
        !h.contains("Content-Length") && !h.contains("Accept-Ranges"),
        "{h}"
    );
    assert!(h.contains("ETag: W/\""), "{h}");
    assert_eq!(dechunk(&b), b"<h1>top</h1>body<i>end</i>");
    // HTTP/1.0 gets it unframed, then the connection closes.
    let (h, b) = get(addr, &format!("GET /add/body.html HTTP/1.0\r\n{host}\r\n"));
    assert!(!h.contains("Transfer-Encoding"), "{h}");
    assert_eq!(b, b"<h1>top</h1>body<i>end</i>");
    // Other types and statuses pass as they are.
    let (_, b) = get(addr, &format!("GET /add/data.json HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(b, b"{}");
    let (h, _) = get(addr, &format!("GET /add/nope.html HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 404, "{h}");
    let (h, b) = get(
        addr,
        &format!("GET /add/body.html HTTP/1.1\r\n{host}Range: bytes=0-1\r\n\r\n"),
    );
    assert_eq!(status(&h), 200, "{h}");
    assert_eq!(dechunk(&b), b"<h1>top</h1>body<i>end</i>");

    // ssi: includes run in place, through the filters of their route, and
    // share the variables of the page.
    let (h, b) = get(
        addr,
        &format!("GET /ssi/page.html?who=ann HTTP/1.1\r\n{host}\r\n"),
    );
    assert_eq!(status(&h), 200, "{h}");
    assert!(
        !h.contains("Content-Length") && !h.contains("ETag") && !h.contains("Last-Modified"),
        "{h}"
    );
    assert_eq!(
        String::from_utf8(dechunk(&b)).unwrap(),
        "part 2 ann|&lt;h1&gt;top&lt;/h1&gt;|[ann]|a"
    );
    let (_, b) = get(addr, &format!("GET /ssi/page.html HTTP/1.0\r\n{host}\r\n"));
    assert_eq!(
        String::from_utf8(b).unwrap(),
        "part 2 |&lt;h1&gt;top&lt;/h1&gt;|[]|none"
    );
    // A Range or validator of the page leaves the includes whole.
    let (h, b) = get(
        addr,
        &format!(
            "GET /ssi/page.html?who=ann HTTP/1.1\r\n{host}Range: bytes=0-1\r\nIf-Modified-Since: Thu, 01 Jan 2099 00:00:00 GMT\r\n\r\n"
        ),
    );
    assert_eq!(status(&h), 200, "{h}");
    assert_eq!(
        String::from_utf8(dechunk(&b)).unwrap(),
        "part 2 ann|&lt;h1&gt;top&lt;/h1&gt;|[ann]|a"
    );
}

/// Accepts connections and sends each request head and body it reads down
/// `tx`, answering 200 with an empty body.
fn recorder() -> (SocketAddr, std::sync::mpsc::Receiver<String>) {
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
                    if let Some(e) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break e + 4;
                    }
                    match s.read(&mut b) {
                        Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
                        _ => return,
                    }
                };
                let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .map_or(0, |v| v.parse().unwrap());
                while buf.len() < end + len {
                    let n = s.read(&mut b).unwrap();
                    buf.extend_from_slice(&b[..n]);
                }
                let _ = tx.send(String::from_utf8_lossy(&buf[..end + len]).into_owned());
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            });
        }
    });
    (addr, rx)
}

#[test]
fn mirror() {
    use path_match::Kind::Prefix;
    let (up, seen) = recorder();
    let app = echo("app");
    let mut internal = route(Prefix, "/copy/", proxy(1));
    internal.internal = true;
    let mut main = route(Prefix, "/api/", proxy(0));
    main.mirror = Some(ir::Mirror {
        uris: vec!["/copy/a".into(), "/copy/b".into()],
        request_body: true,
        ..Default::default()
    });
    let mut bodiless = route(Prefix, "/nobody/", proxy(0));
    bodiless.mirror = Some(ir::Mirror {
        uris: vec!["/copy/c".into()],
        request_body: false,
        ..Default::default()
    });
    let (_, addr) = start(&snapshot(
        vec![internal, main, bodiless],
        vec![upstream(&[app.addr], 0), upstream(&[up], 0)],
    ));
    let host = "Host: example.com\r\n";
    let recv = || seen.recv_timeout(Duration::from_secs(5)).expect("mirrored");

    // The client gets the main answer; each mirror URI sees the method,
    // arguments and body.
    let (h, b) = get(
        addr,
        &format!("POST /api/x?q=1 HTTP/1.1\r\n{host}Content-Length: 4\r\n\r\nping"),
    );
    assert_eq!(status(&h), 200, "{h}");
    let b = String::from_utf8(b).unwrap();
    assert!(b.starts_with("app POST /api/x?q=1 HTTP/1.1 "), "{b}");
    assert!(b.ends_with(" body=ping"), "{b}");
    let mut got = [recv(), recv()];
    got.sort();
    for (m, uri) in got.iter().zip(["/copy/a?q=1", "/copy/b?q=1"]) {
        assert!(m.starts_with(&format!("POST {uri} HTTP/1.1\r\n")), "{m}");
        assert!(m.ends_with("\r\n\r\nping"), "{m}");
    }

    let (h, _) = get(
        addr,
        &format!("PUT /nobody/ HTTP/1.1\r\n{host}Content-Length: 2\r\n\r\nhi"),
    );
    assert_eq!(status(&h), 200, "{h}");
    let m = recv();
    assert!(m.starts_with("PUT /copy/c HTTP/1.1\r\n"), "{m}");
    assert!(m.ends_with("\r\n\r\n"), "{m}");

    // The internal route is not reachable from outside.
    let (h, _) = get(addr, &format!("GET /copy/a HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 404, "{h}");
    assert!(seen.recv_timeout(Duration::from_millis(200)).is_err());
}

/// nginx charset with a byte table keeps the length: Content-Length, a
/// strong ETag and ranges stay, and the bytes are mapped as they go out.
#[test]
fn charset_table() {
    use path_match::Kind::Prefix;
    use std::io::Read as _;
    let root = std::env::temp_dir().join(format!("proxelo-charset-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("a.html"), b"ab\xc1\xc2cd").unwrap();
    let mut table: Vec<u8> = (0..=255).collect();
    table[0xc1] = 0xe1;
    table[0xc2] = b'?';
    let filters = ir::Filters {
        charset: Some(ir::Charset {
            charset: "windows-1251".into(),
            source: "koi8-r".into(),
            types: vec!["text/html".into()],
            recode: Some(ir::charset::Recode::Table(table)),
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut plain = route(Prefix, "/", static_root(&root));
    plain.filters = Some(filters.clone());
    let mut gz = route(Prefix, "/gz/", static_root(&root));
    gz.filters = Some(filters);
    gz.rewrites = vec![ir::Rewrite {
        regex: "^/gz/(.*)$".into(),
        replacement: "/$1".into(),
        flag: ir::rewrite::Flag::Break.into(),
        ..Default::default()
    }];
    gz.compression = Some(ir::Compression {
        encodings: vec![ir::compression::Encoding::Gzip.into()],
        min_length: 1,
        ..Default::default()
    });
    let (_, addr) = start(&snapshot(vec![plain, gz], vec![]));
    let host = "Host: example.com\r\n";

    let (h, b) = get(addr, &format!("GET /a.html HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 200, "{h}");
    assert!(
        h.contains("Content-Type: text/html; charset=windows-1251\r\n"),
        "{h}"
    );
    assert!(
        h.contains("Content-Length: 6\r\n") && h.contains("Accept-Ranges: bytes"),
        "{h}"
    );
    assert!(h.contains("ETag: \""), "{h}");
    assert_eq!(b, b"ab\xe1?cd");

    let (h, b) = get(
        addr,
        &format!("GET /a.html HTTP/1.1\r\n{host}Range: bytes=2-3\r\n\r\n"),
    );
    assert_eq!(status(&h), 206, "{h}");
    assert_eq!(b, b"\xe1?");

    // Compressed after the filters: recoded on the way into the encoder.
    let (h, b) = get(
        addr,
        &format!("GET /gz/a.html HTTP/1.1\r\n{host}Accept-Encoding: gzip\r\n\r\n"),
    );
    assert!(h.contains("Content-Encoding: gzip\r\n"), "{h}");
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(&dechunk(&b)[..])
        .read_to_end(&mut out)
        .unwrap();
    assert_eq!(out, b"ab\xe1?cd");
}

/// nginx gzip_disable msie6 and the large_client_header_buffers line limit.
#[test]
fn gzip_disable_msie6_and_line_size() {
    use path_match::Kind::Prefix;
    let root = std::env::temp_dir().join(format!("proxelo-msie6-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("a.html"), b"hello hello hello").unwrap();
    let mut r = route(Prefix, "/", static_root(&root));
    r.compression = Some(ir::Compression {
        encodings: vec![ir::compression::Encoding::Gzip.into()],
        min_length: 1,
        disable_msie6: true,
        ..Default::default()
    });
    let mut snap = snapshot(vec![r], vec![]);
    snap.listeners[0].head = Some(ir::RequestHead {
        line_size: 80,
        buffer_size: 64,
        ..Default::default()
    });
    let (_, addr) = start(&snap);
    let gz = |ua: &str| {
        let (h, _) = get(
            addr,
            &format!(
                "GET /a.html HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: gzip\r\nUser-Agent: {ua}\r\n\r\n"
            ),
        );
        assert_eq!(status(&h), 200, "{h}");
        h.contains("Content-Encoding: gzip")
    };
    // MSIE 4 to 6 before SP2 is plain; 6 with SV1, 7 and Opera are not.
    assert!(!gz("Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.0)"));
    assert!(!gz("Mozilla/4.0 (compatible; MSIE 5.5; Windows 98)"));
    assert!(gz(
        "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)"
    ));
    assert!(gz("Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0)"));
    assert!(gz("Opera/9.0 (MSIE 6.0; Windows NT 5.0)"));
    // nginx looks for SV1 from the eighth byte after "MSIE ".
    assert!(!gz("X MSIE 6.SV1x"));
    assert!(gz("X MSIE 6.0SV1"));
    // A request line past 80 bytes is 414, a header line 400.
    let (h, _) = get(
        addr,
        &format!(
            "GET /{} HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "a".repeat(70)
        ),
    );
    assert_eq!(status(&h), 414, "{h}");
    let (h, _) = get(
        addr,
        &format!(
            "GET /a.html HTTP/1.1\r\nHost: example.com\r\nX: {}\r\n\r\n",
            "v".repeat(77)
        ),
    );
    assert_eq!(status(&h), 400, "{h}");
    let _ = std::fs::remove_dir_all(&root);
}

/// nginx geo proxy and proxy_recursive: from a listed proxy the address
/// looked up is the one X-Forwarded-For reports.
#[test]
fn geo_proxy() {
    use path_match::Kind::Prefix;
    let ret = action::Kind::Return(ir::ReturnAction {
        status: 200,
        text: "$g $r".into(),
    });
    let mut snap = snapshot(vec![route(Prefix, "/", ret)], vec![]);
    let geo = |name: &str, recursive: bool| ir::Lookup {
        name: name.into(),
        kind: Some(ir::lookup::Kind::Geo(ir::LookupGeo {
            default: "far".into(),
            entries: vec![
                ir::LookupGeoEntry {
                    cidr: "10.0.0.0/8".into(),
                    value: "ten".into(),
                    ..Default::default()
                },
                ir::LookupGeoEntry {
                    cidr: "192.168.0.1".into(),
                    value: "lan".into(),
                    ..Default::default()
                },
                ir::LookupGeoEntry {
                    cidr: "127.0.0.1".into(),
                    value: "lo".into(),
                    ..Default::default()
                },
            ],
            proxies: vec!["127.0.0.0/8".into(), "10.0.0.0/8".into()],
            proxy_recursive: recursive,
            ..Default::default()
        })),
        ..Default::default()
    };
    snap.lookups = vec![geo("g", false), geo("r", true)];
    let (_, addr) = start(&snap);
    let ask = |xff: &str| {
        let (h, b) = get(
            addr,
            &format!("GET / HTTP/1.1\r\nHost: example.com\r\n{xff}\r\n"),
        );
        assert_eq!(status(&h), 200, "{h}");
        String::from_utf8(b).unwrap()
    };
    assert_eq!(ask(""), "lo lo");
    assert_eq!(ask("X-Forwarded-For: 192.168.0.1\r\n"), "lan lan");
    // Recursive skips trusted addresses from the right.
    assert_eq!(ask("X-Forwarded-For: 192.168.0.1, 10.1.1.1\r\n"), "ten lan");
    assert_eq!(ask("X-Forwarded-For: 8.8.8.8, 10.1.1.1\r\n"), "ten far");
    assert_eq!(ask("X-Forwarded-For: bogus\r\n"), "lo lo");
}

/// nginx geoip with geoip_proxy and geoip_proxy_recursive: the answers
/// nginx 1.31.10 gave for the same database and X-Forwarded-For values.
#[test]
fn geoip_proxy() {
    use ir::lookup_geoip::Field;
    use path_match::Kind::Prefix;
    let ret = action::Kind::Return(ir::ReturnAction {
        status: 200,
        text: "$cc $rc $c3".into(),
    });
    let mut snap = snapshot(vec![route(Prefix, "/", ret)], vec![]);
    let db = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../snapshot/testdata/country.mmdb"
    );
    let geoip = |name: &str, field: Field, recursive: bool| ir::Lookup {
        name: name.into(),
        kind: Some(ir::lookup::Kind::Geoip(ir::LookupGeoip {
            path: db.into(),
            field: field as i32,
            proxies: vec!["127.0.0.0/8".into(), "10.1.0.0/16".into()],
            proxy_recursive: recursive,
        })),
        ..Default::default()
    };
    snap.lookups = vec![
        geoip("cc", Field::CountryCode, false),
        geoip("rc", Field::CountryCode, true),
        geoip("c3", Field::CountryCode3, false),
    ];
    let (_, addr) = start(&snap);
    let ask = |xff: &str| {
        let (h, b) = get(
            addr,
            &format!("GET / HTTP/1.1\r\nHost: example.com\r\n{xff}\r\n"),
        );
        assert_eq!(status(&h), 200, "{h}");
        String::from_utf8(b).unwrap()
    };
    assert_eq!(ask(""), "KR KR KOR");
    assert_eq!(ask("X-Forwarded-For: 2001:db8::5\r\n"), "US US USA");
    assert_eq!(ask("X-Forwarded-For: 10.2.0.1\r\n"), "XK XK ");
    assert_eq!(ask("X-Forwarded-For: 8.8.8.8\r\n"), "  ");
    assert_eq!(ask("X-Forwarded-For: bogus\r\n"), "KR KR KOR");
    // Recursive passes the trusted 10.1.0.1 for 10.2.0.1.
    assert_eq!(ask("X-Forwarded-For: 10.2.0.1, 10.1.0.1\r\n"), "DE XK DEU");
}

/// nginx mp4: a file cut at ?start= and ?end= is the one nginx 1.31.10
/// sends, byte for byte (the .cut files are its answers).
#[test]
fn mp4_cuts_like_nginx() {
    use path_match::Kind::Prefix;
    let data = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/mp4");
    let dir = data.to_str().unwrap();
    let mp4 = |prefix: &str, key: bool, buffer: u32, max: u32| {
        let mut r = route(
            Prefix,
            prefix,
            action::Kind::Static(StaticAction {
                root: format!("{dir}/"),
                alias: prefix.len() as u32,
                mp4: Some(ir::Mp4 {
                    start_key_frame: key,
                    max_buffer_size: max,
                    buffer_size: buffer,
                }),
                ..Default::default()
            }),
        );
        r.id = prefix.into();
        r
    };
    let snap = snapshot(
        vec![
            mp4("/", false, 0, 0),
            mp4("/k/", true, 0, 0),
            // mp4_max_buffer_size limits a moov above mp4_buffer_size.
            mp4("/tiny/", false, 1024, 2048),
            mp4("/max/", false, 0, 1024),
            // small.mp4's moov has 3095 bytes of data.
            mp4("/edge/", false, 1024, 3094),
            mp4("/fits/", false, 1024, 3095),
        ],
        vec![],
    );
    let (_, addr) = start(&snap);
    let fetch = |path: &str, extra: &str| {
        get(
            addr,
            &format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n{extra}\r\n"),
        )
    };
    let want = |name: &str| std::fs::read(data.join(name)).unwrap();
    for (path, cut) in [
        ("/small.mp4?start=1.5", "small-1.5.cut"),
        ("/small.mp4?x=1&START=1.5", "small-1.5.cut"),
        ("/small.mp4?start=1.5&end=2.5", "small-1.5-2.5.cut"),
        ("/vfast.mp4?start=1.5", "vfast-1.5.cut"),
        ("/k/small.mp4?start=1.55", "small-key-1.55.cut"),
    ] {
        let (h, b) = fetch(path, "");
        assert_eq!(status(&h), 200, "{path} {h}");
        assert!(h.contains("Accept-Ranges: bytes"), "{h}");
        assert!(
            b == want(cut),
            "{path}: {} bytes differ from {cut}",
            b.len()
        );
    }
    let whole = want("small.mp4");
    // No start, a bad one, an end not above zero: the file as it is.
    for path in [
        "/small.mp4",
        "/small.mp4?start=x",
        "/small.mp4?end=0",
        "/small.mp4?xstart=1",
    ] {
        let (h, b) = fetch(path, "");
        assert_eq!(status(&h), 200, "{path} {h}");
        assert!(b == whole, "{path}");
    }
    // A start past the end and a moov above mp4_max_buffer_size: 500.
    // small.mp4's moov is above 2k, vfast.mp4's below; both are below the
    // 512k mp4_buffer_size /max/ reads at a time.
    assert_eq!(status(&fetch("/small.mp4?start=5", "").0), 500);
    assert_eq!(status(&fetch("/tiny/small.mp4?start=1.5", "").0), 500);
    let (h, b) = fetch("/tiny/vfast.mp4?start=1.5", "");
    assert_eq!(status(&h), 200, "{h}");
    assert!(b == want("vfast-1.5.cut"));
    assert_eq!(status(&fetch("/edge/small.mp4?start=1.5", "").0), 500);
    let (h, b) = fetch("/fits/small.mp4?start=1.5", "");
    assert_eq!(status(&h), 200, "{h}");
    assert!(b == want("small-1.5.cut"));
    // An atom after a moov-first file's mdat is left out.
    let (h, b) = fetch("/vjunk.mp4?start=1.5", "");
    assert_eq!(status(&h), 200, "{h}");
    assert!(b == want("vfast-1.5.cut"));
    // A start at the end: no samples left.
    assert_eq!(status(&fetch("/vfast.mp4?start=4", "").0), 500);
    let (h, b) = fetch("/vfast.mp4?start=3.999", "");
    assert_eq!((status(&h), b.len()), (200, 799), "{h}");
    let (h, b) = fetch("/max/small.mp4?start=1.5", "");
    assert_eq!(status(&h), 200, "{h}");
    assert!(b == want("small-1.5.cut"));
    // Validators and ranges are those of the cut; one range at most.
    let cut = want("small-1.5.cut");
    let (h, _) = fetch("/small.mp4?start=1.5", "");
    let etag = h
        .lines()
        .find_map(|l| l.strip_prefix("ETag: "))
        .unwrap()
        .to_string();
    assert!(etag.ends_with(&format!("-{:x}\"", cut.len())), "{etag}");
    let (h, b) = fetch(
        "/small.mp4?start=1.5",
        &format!("If-None-Match: {etag}\r\n"),
    );
    assert_eq!(status(&h), 304, "{h}");
    assert!(b.is_empty());
    let (h, b) = fetch("/small.mp4?start=1.5", "Range: bytes=10-19\r\n");
    assert_eq!(status(&h), 206, "{h}");
    assert!(
        h.contains(&format!("Content-Range: bytes 10-19/{}", cut.len())),
        "{h}"
    );
    assert_eq!(b, &cut[10..20]);
    // A range across the head and the samples.
    let (h, b) = fetch("/small.mp4?start=1.5", "Range: bytes=-6000\r\n");
    assert_eq!(status(&h), 206, "{h}");
    assert_eq!(b, &cut[cut.len() - 6000..]);
    // Two ranges are served whole; a second one past the end is skipped.
    let (h, b) = fetch("/small.mp4?start=1.5", "Range: bytes=0-9,20-29\r\n");
    assert_eq!(status(&h), 200, "{h}");
    assert!(b == cut);
    let (h, b) = fetch("/small.mp4?start=1.5", "Range: bytes=0-9, 900000-\r\n");
    assert_eq!(status(&h), 206, "{h}");
    assert_eq!(b, &cut[..10]);
    let (h, _) = fetch("/small.mp4?start=1.5", "Range: bytes=900000-\r\n");
    assert_eq!(status(&h), 416, "{h}");
    let (h, b) = get(
        addr,
        "HEAD /small.mp4?start=1.5 HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    assert!(h.contains(&format!("Content-Length: {}", cut.len())), "{h}");
    assert!(b.is_empty());
}

/// nginx mp4 over a grid of starts and ends, with and without
/// mp4_start_key_frame: the status and the FNV-1a hash of each answer of
/// nginx 1.31.10 (grid.txt).
#[test]
fn mp4_grid_like_nginx() {
    use path_match::Kind::Prefix;
    let data = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/mp4");
    let dir = data.to_str().unwrap();
    let mp4 = |prefix: &str, key: bool| {
        let mut r = route(
            Prefix,
            prefix,
            action::Kind::Static(StaticAction {
                root: format!("{dir}/"),
                alias: prefix.len() as u32,
                mp4: Some(ir::Mp4 {
                    start_key_frame: key,
                    ..Default::default()
                }),
                ..Default::default()
            }),
        );
        r.id = prefix.into();
        r
    };
    let (_, addr) = start(&snapshot(vec![mp4("/", false), mp4("/k/", true)], vec![]));
    let fnv = |b: &[u8]| {
        b.iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, &c| {
            (h ^ u64::from(c)).wrapping_mul(0x100_0000_01b3)
        })
    };
    let grid = std::fs::read_to_string(data.join("grid.txt")).unwrap();
    let mut wrong = Vec::new();
    for line in grid.lines() {
        let mut f = line.split(' ');
        let (path, want, hash) = (f.next().unwrap(), f.next().unwrap(), f.next().unwrap());
        let (h, b) = get(
            addr,
            &format!("GET /{path} HTTP/1.1\r\nHost: example.com\r\n\r\n"),
        );
        let got = status(&h);
        let got_hash = if got == 200 { fnv(&b) } else { 0 };
        if got.to_string() != want || format!("{got_hash:016x}") != hash {
            wrong.push(format!("{path}: {got} {got_hash:016x}, want {want} {hash}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {}: {:#?}",
        wrong.len(),
        grid.lines().count(),
        &wrong[..wrong.len().min(10)]
    );
}

/// nginx json_set: values from a JSON source; invalid JSON leaves them
/// empty.
#[test]
fn json_lookups() {
    use path_match::Kind::Prefix;
    let ret = action::Kind::Return(ir::ReturnAction {
        status: 200,
        text: "[$a] [$b] [$c]".into(),
    });
    let mut snap = snapshot(vec![route(Prefix, "/", ret)], vec![]);
    let key = |k: &str| ir::LookupJsonStep {
        step: Some(ir::lookup_json_step::Step::Key(k.into())),
    };
    let json = |name: &str, path: Vec<ir::LookupJsonStep>| ir::Lookup {
        name: name.into(),
        source: "$http_x_json".into(),
        kind: Some(ir::lookup::Kind::Json(ir::LookupJson {
            path,
            max_depth: 3,
        })),
    };
    snap.lookups = vec![
        json("a", vec![key("a")]),
        json(
            "b",
            vec![
                key("b"),
                ir::LookupJsonStep {
                    step: Some(ir::lookup_json_step::Step::Index(1)),
                },
            ],
        ),
        // A lookup over another: the value of $b as JSON.
        ir::Lookup {
            source: "$b".into(),
            ..json("c", vec![key("k")])
        },
    ];
    let (_, addr) = start(&snap);
    let ask = |json: &str| {
        let (h, b) = get(
            addr,
            &format!("GET / HTTP/1.1\r\nHost: example.com\r\nX-Json: {json}\r\n\r\n"),
        );
        assert_eq!(status(&h), 200, "{h}");
        String::from_utf8(b).unwrap()
    };
    assert_eq!(
        ask(r#"{"a":"x\u00e9","b":[0,{"k":true}]}"#),
        "[xé] [{\"k\":true}] [true]"
    );
    assert_eq!(ask(r#"{"a":1,"a":null}"#), "[null] [] []");
    assert_eq!(ask(r#"{"a":1,}"#), "[] [] []");
    // Deeper than json_max_depth 3.
    assert_eq!(ask(r#"{"a":1,"b":[[[]]]}"#), "[] [] []");
    assert_eq!(ask(""), "[] [] []");
}

/// nginx's browser module and $msie.
#[test]
fn browser_variables() {
    use path_match::Kind::Prefix;
    let ret = action::Kind::Return(ir::ReturnAction {
        status: 200,
        text: "[$modern_browser] [$ancient_browser] [$msie]".into(),
    });
    let mut r = route(Prefix, "/", ret.clone());
    r.http = Some(ir::Http {
        browsers: Some(ir::Browsers {
            modern: vec![ir::ModernBrowser {
                name: ir::modern_browser::Name::Msie as i32,
                version: 9_000_000,
            }],
            ancient_value: Some("old".into()),
            ..Default::default()
        }),
        ..Default::default()
    });
    let snap = snapshot(vec![r, route(Prefix, "/plain", ret)], vec![]);
    let (_, addr) = start(&snap);
    let ask = |path: &str, ua: &str| {
        let (h, b) = get(
            addr,
            &format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n{ua}\r\n"),
        );
        assert_eq!(status(&h), 200, "{h}");
        String::from_utf8(b).unwrap()
    };
    let msie = |v: &str| format!("User-Agent: Mozilla/4.0 (compatible; MSIE {v}; Windows NT)\r\n");
    assert_eq!(ask("/", &msie("10.0")), "[1] [] [1]");
    assert_eq!(ask("/", &msie("8.0")), "[] [old] [1]");
    assert_eq!(ask("/", "User-Agent: curl/8\r\n"), "[] [old] []");
    assert_eq!(ask("/", ""), "[] [old] []");
    // Without browsers every User-Agent is ancient, valued "1".
    assert_eq!(ask("/plain", &msie("10.0")), "[] [1] [1]");
    // nginx needs three bytes after "MSIE ".
    assert_eq!(ask("/plain", "User-Agent: MSIE 6.\r\n"), "[] [1] []");
    assert_eq!(ask("/plain", "User-Agent: MSIE 6.0\r\n"), "[] [1] [1]");
}

/// nginx $http_<name>: headers of one name are joined, cookies with "; ".
#[test]
fn repeated_request_headers_in_variables() {
    let mut snap = snapshot(vec![], vec![]);
    snap.sites[0].r#return = Some(ir::ReturnAction {
        status: 200,
        text: "[$http_x_a|$http_cookie|$cookie_b|$http_x_e|$http_x_none]".into(),
    });
    let (_, addr) = start(&snap);
    let mut s = client(addr);
    s.write_all(
        b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nX-A: 1\r\nX-B: 0\r\nx-a: 2\r\n\
          Cookie: a=1\r\nCookie: b=2\r\nX-E:\r\nX-E: z\r\n\r\n",
    )
    .unwrap();
    let mut got = String::new();
    s.read_to_string(&mut got).unwrap();
    assert!(got.ends_with("[1, 2|a=1; b=2|2|, z|]"), "{got}");
}

/// nginx $proxy_add_x_forwarded_for: the request's X-Forwarded-For
/// headers, joined with ", ", then the client address.
#[test]
fn proxy_add_x_forwarded_for() {
    use path_match::Kind::Prefix;
    let snap = snapshot(
        vec![route(
            Prefix,
            "/",
            action::Kind::Return(ir::ReturnAction {
                status: 200,
                text: "[$proxy_add_x_forwarded_for]".into(),
            }),
        )],
        vec![],
    );
    let (_, addr) = start(&snap);
    let (_, body) = get(
        addr,
        "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(body, b"[127.0.0.1]");
    let (_, body) = get(
        addr,
        "GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 1.1.1.1, 2.2.2.2\r\n\
         x-forwarded-for: 3.3.3.3\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(body, b"[1.1.1.1, 2.2.2.2, 3.3.3.3, 127.0.0.1]");
}

/// nginx proxy_redirect, proxy_cookie_* and proxy_intercept_errors.
#[test]
fn proxy_header_edits() {
    use path_match::Kind::Prefix;
    let up = canned(
        concat!(
            "HTTP/1.1 302 Found\r\n",
            "Location: http://up.local:8080/app/next\r\n",
            "Refresh: 5; url=http://up.local:8080/app/r\r\n",
            "Set-Cookie: sid=1; Domain=.UP.local; Path=/app/x; Secure\r\n",
            "Set-Cookie: other=2; path=/elsewhere\r\n",
            "Set-Cookie: noattrs\r\n",
            "Content-Length: 0\r\n\r\n",
        )
        .as_bytes(),
    );
    let missing = canned(b"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nnope");
    let mut edited = route(Prefix, "/app/", proxy(0));
    let rw = |kind: ir::header_rewrite::Kind, pattern: &str, replacement: &str| ir::HeaderRewrite {
        kind: kind.into(),
        pattern: pattern.into(),
        replacement: replacement.into(),
    };
    use ir::header_rewrite::Kind as K;
    if let Some(ir::Action {
        kind: Some(action::Kind::Proxy(p)),
    }) = &mut edited.action
    {
        p.redirects = vec![
            rw(K::Regex, "^nomatch", "/never"),
            rw(K::Unspecified, "http://up.local:8080/app/", "/"),
        ];
        p.cookie_domains = vec![rw(K::Unspecified, "up.local", "example.com")];
        p.cookie_paths = vec![rw(K::RegexCaseless, "^/APP/(.*)$", "/$1")];
        p.cookie_flags = vec![ir::CookieFlags {
            cookie: "SID".into(),
            regex: false,
            flags: vec!["nosecure".into(), "httponly".into(), "samesite=lax".into()],
        }];
    }
    let mut intercepted = route(Prefix, "/gone/", proxy(1));
    if let Some(ir::Action {
        kind: Some(action::Kind::Proxy(p)),
    }) = &mut intercepted.action
    {
        p.intercept_errors = true;
    }
    intercepted.error_pages = vec![ir::ErrorPage {
        keep_status: false,
        codes: vec![404],
        target: Some(ir::error_page::Target::Uri("/app/page".into())),
        status: Some(410),
    }];
    let mut passed = route(Prefix, "/pass/", proxy(1));
    passed.error_pages = intercepted.error_pages.clone();
    let (_, addr) = start(&snapshot(
        vec![edited, intercepted, passed],
        vec![upstream(&[up], 0), upstream(&[missing], 0)],
    ));
    let host = "Host: example.com\r\n";

    let (h, _) = get(addr, &format!("GET /app/a HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 302, "{h}");
    let port = addr.port();
    assert!(
        h.contains(&format!("Location: http://example.com:{port}/next\r\n")),
        "{h}"
    );
    assert!(h.contains("Refresh: 5; url=/r\r\n"), "{h}");
    assert!(
        h.contains("Set-Cookie: sid=1; Domain=.example.com; Path=/x; HttpOnly; SameSite=Lax\r\n"),
        "{h}"
    );
    // No rule applied: the bytes stay.
    assert!(
        h.contains("Set-Cookie: other=2; path=/elsewhere\r\n"),
        "{h}"
    );
    assert!(h.contains("Set-Cookie: noattrs\r\n"), "{h}");

    // The 404 becomes the error page, a 410 with the other route's body.
    let (h, b) = get(addr, &format!("GET /gone/x HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 410, "{h}");
    assert!(!b.ends_with(b"nope"), "{h}");
    // Without intercept_errors the upstream's 404 goes through.
    let (h, b) = get(addr, &format!("GET /pass/x HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 404, "{h}");
    assert_eq!(b, b"nope");
}

/// nginx proxy_method, proxy_set_body, proxy_pass_request_headers,
/// proxy_pass_request_body, proxy_pass_header, proxy_bind and
/// proxy_limit_rate.
#[test]
fn proxy_request_edits() {
    use path_match::Kind::Prefix;
    let (rec, seen) = recorder();
    let hidden = canned(
        concat!(
            "HTTP/1.1 200 OK\r\n",
            "Server: backend/1\r\n",
            "Date: Tue, 01 Jan 2030 00:00:00 GMT\r\n",
            "X-Accel-Redirect: /kept\r\n",
            "X-Accel-Buffering: no\r\n",
            "Content-Length: 2\r\n\r\nok",
        )
        .as_bytes(),
    );
    let big = canned(
        Box::leak(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: 40000\r\n\r\n{}",
                "x".repeat(40000)
            )
            .into_boxed_str(),
        )
        .as_bytes(),
    );
    let with = |path: &str, up: u32, f: &dyn Fn(&mut ProxyAction)| {
        let mut r = route(Prefix, path, proxy(up));
        if let Some(Action {
            kind: Some(action::Kind::Proxy(p)),
        }) = &mut r.action
        {
            f(p);
        }
        r
    };
    let routes = vec![
        with("/method/", 0, &|p| p.method = "PUT".into()),
        with("/body/", 0, &|p| {
            p.method = "$arg_m".into();
            p.body = Some("uri=$uri".into());
        }),
        with("/bare/", 0, &|p| {
            p.no_request_headers = true;
            p.no_request_body = true;
        }),
        with("/noheaders/", 0, &|p| p.no_request_headers = true),
        with("/bind/", 0, &|p| p.bind = "127.0.0.1".into()),
        with("/badbind/", 0, &|p| p.bind = "$arg_b".into()),
        with("/tbind/", 0, &|p| {
            p.bind = "127.0.0.1".into();
            p.bind_transparent = true;
        }),
        with("/hidden/", 1, &|_| {}),
        with("/passed/", 1, &|p| {
            p.pass_headers = vec!["x-accel-redirect".into(), "server".into(), "date".into()];
        }),
        with("/slow/", 2, &|p| p.limit_rate = 10_000),
    ];
    let (_, addr) = start(&snapshot(
        routes,
        vec![
            upstream(&[rec], 0),
            upstream(&[hidden], 0),
            upstream(&[big], 0),
        ],
    ));
    let host = "Host: example.com\r\n";
    let recv = || seen.recv_timeout(Duration::from_secs(5)).unwrap();

    let (h, _) = get(
        addr,
        &format!("POST /method/x HTTP/1.1\r\n{host}X-A: 1\r\nContent-Length: 3\r\n\r\nabc"),
    );
    assert_eq!(status(&h), 200, "{h}");
    let r = recv();
    assert!(r.starts_with("PUT /method/x HTTP/1.1\r\n"), "{r}");
    assert!(
        r.contains("X-A: 1\r\n") && r.ends_with("\r\n\r\nabc"),
        "{r}"
    );

    // The body is replaced and the client's is dropped; a method that
    // expands to nothing keeps the client's.
    let (h, _) = get(
        addr,
        &format!("POST /body/x?m=PATCH HTTP/1.1\r\n{host}Content-Length: 3\r\n\r\nabc"),
    );
    assert_eq!(status(&h), 200, "{h}");
    let r = recv();
    assert!(r.starts_with("PATCH /body/x?m=PATCH HTTP/1.1\r\n"), "{r}");
    assert!(r.contains("Content-Length: 11\r\n"), "{r}");
    assert!(!r.contains("Content-Length: 3"), "{r}");
    assert!(r.ends_with("\r\n\r\nuri=/body/x"), "{r}");
    let (h, _) = get(addr, &format!("GET /body/y HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 200, "{h}");
    assert!(recv().starts_with("GET /body/y"));

    let (h, _) = get(
        addr,
        &format!("POST /bare/x HTTP/1.1\r\n{host}X-A: 1\r\nContent-Length: 3\r\n\r\nabc"),
    );
    assert_eq!(status(&h), 200, "{h}");
    let r = recv();
    assert!(r.starts_with("POST /bare/x HTTP/1.1\r\n"), "{r}");
    assert!(!r.contains("X-A") && !r.contains("Content-Length"), "{r}");
    assert!(r.contains("Host: ") && r.ends_with("\r\n\r\n"), "{r}");

    // Without the client's headers its body keeps its length.
    let (h, _) = get(
        addr,
        &format!("POST /noheaders/x HTTP/1.1\r\n{host}X-A: 1\r\nContent-Length: 3\r\n\r\nabc"),
    );
    assert_eq!(status(&h), 200, "{h}");
    let r = recv();
    assert!(
        !r.contains("X-A") && r.contains("Content-Length: 3\r\n"),
        "{r}"
    );
    assert!(r.ends_with("\r\n\r\nabc"), "{r}");

    // A valid local address and one that is not: both connect.
    for path in ["/bind/x", "/badbind/x?b=nonsense", "/badbind/x"] {
        let (h, _) = get(addr, &format!("GET {path} HTTP/1.1\r\n{host}\r\n"));
        assert_eq!(status(&h), 200, "{path} {h}");
        recv();
    }
    // transparent: connects where IP_TRANSPARENT is allowed (Linux with
    // CAP_NET_ADMIN), else fails as nginx's bind does.
    let (h, _) = get(addr, &format!("GET /tbind/x HTTP/1.1\r\n{host}\r\n"));
    let required = std::env::var_os("PROXELO_REQUIRE_TRANSPARENT").is_some();
    assert!(!required || transparent_allowed(), "IP_TRANSPARENT refused");
    if transparent_allowed() {
        assert_eq!(status(&h), 200, "{h}");
        recv();
    } else {
        assert_eq!(status(&h), 502, "{h}");
    }

    let (h, _) = get(addr, &format!("GET /hidden/ HTTP/1.1\r\n{host}\r\n"));
    assert!(h.contains(SERVER) && !h.contains("backend"), "{h}");
    assert!(!h.contains("X-Accel") && !h.contains("2030"), "{h}");
    let (h, _) = get(addr, &format!("GET /passed/ HTTP/1.1\r\n{host}\r\n"));
    assert!(
        h.contains("Server: backend/1\r\n") && !h.contains("proxelo"),
        "{h}"
    );
    assert!(h.contains("Date: Tue, 01 Jan 2030 00:00:00 GMT\r\n"), "{h}");
    assert_eq!(h.matches("Date: ").count(), 1, "{h}");
    assert!(h.contains("X-Accel-Redirect: /kept\r\n"), "{h}");
    assert!(!h.contains("X-Accel-Buffering"), "{h}");

    // Past what came with the head, reads go at 10000 bytes a second
    // after the first second's worth.
    let t = std::time::Instant::now();
    let (h, b) = get(addr, &format!("GET /slow/ HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 200, "{h}");
    assert_eq!(b.len(), 40000);
    assert!(
        t.elapsed() >= Duration::from_millis(1000),
        "{:?}",
        t.elapsed()
    );
}

/// An upstream that answers and closes without reading the whole body: its
/// answer goes to the client.
#[test]
fn answer_before_the_body() {
    use path_match::Kind::Prefix;
    let early = canned(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\nno");
    let mut streamed = route(Prefix, "/stream/", proxy(0));
    if let Some(Action {
        kind: Some(action::Kind::Proxy(p)),
    }) = &mut streamed.action
    {
        p.no_request_buffering = true;
    }
    let (_, addr) = start(&snapshot(
        vec![route(Prefix, "/", proxy(0)), streamed],
        vec![upstream(&[early], 0)],
    ));
    for path in ["/", "/stream/"].repeat(10) {
        let mut s = client(addr);
        let mut w = s.try_clone().unwrap();
        let writer = thread::spawn(move || {
            let body = vec![b'x'; 900_000];
            let head = format!(
                "POST {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nContent-Length: 900000\r\n\r\n"
            );
            let _ = w.write_all(head.as_bytes());
            let _ = w.write_all(&body);
        });
        let mut got = Vec::new();
        let _ = s.read_to_end(&mut got);
        writer.join().unwrap();
        let got = String::from_utf8_lossy(&got);
        assert!(
            got.starts_with("HTTP/1.1 403 ") && got.ends_with("\r\n\r\nno"),
            "{got}"
        );
    }
}

/// A kept connection that closes once a request was sent on it: a GET goes
/// again on a new one, a POST may have been acted on and does not.
#[test]
fn kept_connection_closes_after_a_request() {
    use path_match::Kind::Prefix;
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let up = l.local_addr().unwrap();
    let (tx, seen) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let tx = tx.clone();
            thread::spawn(move || {
                let mut b = [0u8; 4096];
                // Answers the first request, reads the second and closes.
                for answer in [true, false] {
                    let n = s.read(&mut b).unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let _ = tx.send(String::from_utf8_lossy(&b[..n]).into_owned());
                    if answer {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                    }
                }
            });
        }
    });
    let (_, addr) = start(&snapshot(
        vec![route(Prefix, "/", proxy(0))],
        vec![upstream(&[up], 8)],
    ));
    let mut s = client(addr);
    let mut ask = |method: &str, path: &str| {
        let req =
            format!("{method} {path} HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n");
        s.write_all(req.as_bytes()).unwrap();
        status(&read_response(&mut s).0)
    };
    let count = |path: &str| {
        let mut n = 0;
        while let Ok(r) = seen.recv_timeout(Duration::from_millis(300)) {
            n += usize::from(r.contains(path));
        }
        n
    };
    assert_eq!(ask("GET", "/first"), 200);
    assert_eq!(ask("GET", "/get"), 200);
    assert_eq!(count("/get"), 2);
    // The connection the GET was repeated on is kept now.
    assert_eq!(ask("POST", "/post"), 502);
    assert_eq!(count("/post"), 1);
}

/// Requests of a bandwidth zone share its rate, in the directions a route
/// names; the first second's worth passes at once.
#[test]
fn shared_bandwidth() {
    use path_match::Kind::Prefix;
    use proxelo_api::snapshot::v1::{BandwidthZone, SharedBandwidth};
    use std::time::Instant;
    let big = canned(
        Box::leak(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: 40000\r\n\r\n{}",
                "x".repeat(40000)
            )
            .into_boxed_str(),
        )
        .as_bytes(),
    );
    let (rec, seen) = recorder();
    let limited = |path: &str, up: u32, zone: u32, request: bool| {
        let mut r = route(Prefix, path, proxy(up));
        r.shared_bandwidths = vec![SharedBandwidth {
            zone,
            request,
            response: !request,
        }];
        r
    };
    let mut snap = snapshot(
        vec![
            limited("/down/", 0, 0, false),
            limited("/up/", 1, 1, true),
            limited("/up-free/", 0, 1, true),
        ],
        vec![upstream(&[big], 0), upstream(&[rec], 0)],
    );
    let zone = |id: &str| BandwidthZone {
        id: id.into(),
        rate: 40_000,
    };
    snap.bandwidth_zones = vec![zone("a"), zone("b")];
    let (_, addr) = start(&snap);
    let host = "Host: example.com\r\n";

    // 80000 bytes in all: 40000 at once, the rest takes a second.
    let t = Instant::now();
    let both: Vec<_> = (0..2)
        .map(|_| {
            std::thread::spawn(move || {
                let (h, b) = get(addr, &format!("GET /down/ HTTP/1.1\r\n{host}\r\n"));
                assert_eq!(status(&h), 200, "{h}");
                assert_eq!(b.len(), 40000);
            })
        })
        .collect();
    both.into_iter().for_each(|j| j.join().unwrap());
    let took = t.elapsed();
    assert!(took >= Duration::from_millis(900), "{took:?}");
    assert!(took < Duration::from_secs(4), "{took:?}");

    // A limit on requests leaves responses alone.
    let t = Instant::now();
    for _ in 0..3 {
        let (h, _) = get(addr, &format!("GET /up-free/ HTTP/1.1\r\n{host}\r\n"));
        assert_eq!(status(&h), 200, "{h}");
    }
    assert!(
        t.elapsed() < Duration::from_millis(900),
        "{:?}",
        t.elapsed()
    );

    let t = Instant::now();
    let body = "y".repeat(80_000);
    let (h, _) = get(
        addr,
        &format!("POST /up/ HTTP/1.1\r\n{host}Content-Length: 80000\r\n\r\n{body}"),
    );
    assert_eq!(status(&h), 200, "{h}");
    assert!(
        seen.recv_timeout(Duration::from_secs(5))
            .unwrap()
            .ends_with('y')
    );
    assert!(
        t.elapsed() >= Duration::from_millis(900),
        "{:?}",
        t.elapsed()
    );
}

/// Requests are turned away while the upstream fails; a route whose zone
/// counts the same status as a success, and other routes, go on.
#[test]
fn admission_control() {
    use path_match::Kind::Prefix;
    let bad = canned(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\n\r\nbad");
    let limited = |path: &str, zone: Option<u32>| {
        let mut r = route(Prefix, path, proxy(0));
        r.admission = zone;
        r
    };
    let mut snap = snapshot(
        vec![
            limited("/strict/", Some(0)),
            limited("/lax/", Some(1)),
            limited("/free/", None),
        ],
        vec![upstream(&[bad], 0)],
    );
    let zone = |id: &str, last: u32| ir::AdmissionZone {
        id: id.into(),
        window_ms: 60_000,
        threshold_bp: 9500,
        aggression: 1.0,
        min_rps: 0,
        max_rejection_bp: 10_000,
        http_success: vec![ir::admission_zone::StatusRange { first: 100, last }],
        grpc_success: vec![0],
    };
    snap.admission_zones = vec![zone("strict", 399), zone("lax", 599)];
    let (_, addr) = start(&snap);
    let ask = |path: &str| {
        let (h, _) = get(
            addr,
            &format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n"),
        );
        status(&h)
    };
    // After n failures n/(n+1) of the requests are turned away.
    assert_eq!(ask("/strict/"), 500);
    let turned = (0..200).filter(|_| ask("/strict/") == 503).count();
    assert!(turned > 100, "{turned}");
    assert!((0..20).all(|_| ask("/lax/") == 500));
    assert!((0..20).all(|_| ask("/free/") == 500));
}

/// Header rules take the proxy's own Server header away or replace it, on
/// files, returns, error pages, proxied answers and those made before a
/// route is chosen (headers-more, Caddy's `header -Server`).
#[test]
fn server_header_rules() {
    use path_match::Kind::Prefix;
    let root = www();
    let up = echo("a");
    let remove = || {
        Some(ir::HeaderOps {
            remove: vec!["Server".into()],
            ..Default::default()
        })
    };
    let set = |always| {
        Some(ir::HeaderOps {
            set: vec![ir::HeaderValue {
                name: "Server".into(),
                value: "mine".into(),
                always,
                ..Default::default()
            }],
            ..Default::default()
        })
    };
    let ret = |status, text: &str| {
        action::Kind::Return(ir::ReturnAction {
            status,
            text: text.into(),
        })
    };
    let with = |path: &str, action, ops| {
        let mut r = route(Prefix, path, action);
        r.response_headers = ops;
        r
    };
    let mut snap = snapshot(
        vec![
            with("/", static_root(&root), remove()),
            with("/up/", proxy(0), remove()),
            with("/set/", ret(200, "x"), set(true)),
            with("/set404/", ret(404, "x"), set(true)),
            with("/plain404/", ret(404, "x"), set(false)),
            with("/keep/", ret(200, "x"), None),
        ],
        vec![upstream(&[up.addr], 0)],
    );
    snap.sites[0].response_headers = remove();
    let (_, addr) = start(&snap);
    let ask = |req: &str| {
        get(
            addr,
            &format!("{req} HTTP/1.1\r\nHost: example.com\r\n\r\n"),
        )
        .0
    };
    for req in [
        "GET /index.html",
        "GET /docs",
        "GET /none",
        "GET /up/x",
        "CONNECT x:1",
    ] {
        let h = ask(req);
        assert!(!h.contains("Server:"), "{req}: {h}");
        assert!(h.contains("Date: "), "{req}: {h}");
    }
    for req in ["GET /set/", "GET /set404/"] {
        let h = ask(req);
        assert_eq!(h.matches("Server:").count(), 1, "{req}: {h}");
        assert!(h.contains("Server: mine\r\n"), "{req}: {h}");
    }
    // Not marked always: an error keeps the proxy's own.
    assert!(ask("GET /plain404/").contains(SERVER));
    assert!(ask("GET /keep/").contains(SERVER));
    // Requests that do not parse get the default server's rules.
    let long = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(64 * 1024));
    for (req, status) in [("GET / HTTP/x\r\n\r\n", "400"), (&long, "414")] {
        let h = get(addr, req).0;
        assert!(h.starts_with(&format!("HTTP/1.1 {status}")), "{h}");
        assert!(!h.contains("Server:"), "{h}");
    }
    let mut ops = set(true).unwrap();
    ops.set.push(ir::HeaderValue {
        name: "X-Uri".into(),
        value: "[$request_uri$arg_a$http_x]".into(),
        always: true,
        ..Default::default()
    });
    snap.sites[0].response_headers = Some(ops);
    snap.listeners[0].address = common::free_addr().to_string();
    let (_, addr) = start(&snap);
    // Nothing of the request before shows in the answer.
    let mut c = TcpStream::connect(addr).unwrap();
    c.write_all(
        b"GET /set/?a=1 HTTP/1.1\r\nHost: example.com\r\nX: secret\r\n\r\nGET / HTTP/x\r\n\r\n",
    )
    .unwrap();
    let mut all = Vec::new();
    let _ = c.read_to_end(&mut all);
    let all = String::from_utf8_lossy(&all);
    let bad = &all[all.find("HTTP/1.1 400").expect("a 400")..];
    assert_eq!(bad.matches("Server:").count(), 1, "{bad}");
    assert!(bad.contains("Server: mine\r\n"), "{bad}");
    assert!(bad.contains("X-Uri: []\r\n"), "{bad}");
}

#[test]
fn core_http_settings() {
    use path_match::Kind::Prefix;
    let root = www();
    let mut types = std::collections::HashMap::new();
    types.insert("bin".to_string(), "application/x-test".to_string());
    // The route turns off ETag, ranges and server tokens and types .bin.
    let mut files = route(Prefix, "/", static_root(&root));
    files.http = Some(ir::Http {
        no_etag: true,
        max_ranges: Some(0),
        server_tokens: ir::ServerTokens::Off as i32,
        types,
        keepalive_header_s: 5,
        no_port_in_redirect: true,
        ..Default::default()
    });
    // A small body limit on one route, a redirect without its port on another.
    let mut small = route(Prefix, "/small/", static_root(&root));
    small.http = Some(ir::Http {
        max_body: 4,
        ..Default::default()
    });
    let mut snap = snapshot(vec![files, small], vec![]);
    // Route settings are resolved by the control plane: the site's are not
    // inherited here.
    snap.sites[0].http = Some(ir::Http {
        max_body: 1,
        ..Default::default()
    });
    snap.listeners[0].head = Some(ir::RequestHead {
        max_headers: 3,
        strict_names: true,
        keep_slashes: true,
        ..Default::default()
    });
    let (_, addr) = start(&snap);
    let host = "Host: example.com\r\n";

    let (h, _) = get(addr, &format!("GET /big.bin HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 200, "{h}");
    assert!(h.contains("Content-Type: application/x-test\r\n"), "{h}");
    assert!(!h.contains("ETag:") && !h.contains("Accept-Ranges"), "{h}");
    assert!(h.contains("Server: proxelo\r\n"), "{h}");
    assert!(h.contains("Keep-Alive: timeout=5\r\n"), "{h}");
    // max_ranges 0: a range gets the whole file.
    let (h, _) = get(
        addr,
        &format!("GET /big.bin HTTP/1.1\r\n{host}Range: bytes=0-1\r\n\r\n"),
    );
    assert_eq!(status(&h), 200, "{h}");

    let (h, _) = get(
        addr,
        &format!("POST /small/x HTTP/1.1\r\n{host}Content-Length: 5\r\n\r\nhello"),
    );
    assert_eq!(status(&h), 413, "{h}");
    // The route's default body limit (1m), not the site's, applies.
    let (h, _) = get(
        addr,
        &format!("GET /index.html HTTP/1.1\r\n{host}Content-Length: 5\r\n\r\nhello"),
    );
    assert_eq!(status(&h), 200, "{h}");

    // port_in_redirect off: the directory redirect names no port.
    let (h, _) = get(addr, &format!("GET /docs HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 301, "{h}");
    assert!(h.contains("Location: http://example.com/docs/\r\n"), "{h}");

    // The listener's head limits.
    let (h, _) = get(
        addr,
        &format!("GET / HTTP/1.1\r\n{host}A: 1\r\nB: 2\r\nC: 3\r\n\r\n"),
    );
    assert_eq!(status(&h), 400, "max_headers: {h}");
    let (h, _) = get(addr, &format!("GET / HTTP/1.1\r\n{host}X.Y: 1\r\n\r\n"));
    assert_eq!(status(&h), 400, "strict_names: {h}");
    // keep_slashes: //small/ does not match the /small/ route (server
    // tokens on) but / (off).
    let (h, _) = get(addr, &format!("GET /small/x HTTP/1.1\r\n{host}\r\n"));
    assert!(h.contains(SERVER), "{h}");
    let (h, _) = get(addr, &format!("GET //small/x HTTP/1.1\r\n{host}\r\n"));
    assert!(h.contains("Server: proxelo\r\n"), "{h}");
}

#[test]
fn expires() {
    use path_match::Kind::{Exact, Prefix};
    let root = www();
    let with = |kind, path: &str, action, expires: &str| {
        let mut r = route(kind, path, action);
        r.http = Some(ir::Http {
            expires: expires.into(),
            ..Default::default()
        });
        r
    };
    let text = |s: &str| {
        action::Kind::Return(ir::ReturnAction {
            status: 200,
            text: s.into(),
        })
    };
    // Last-Modified is 2030-01-01; the upstream's own Expires and
    // Cache-Control are replaced.
    let up = canned(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nLast-Modified: Tue, 01 Jan 2030 00:00:00 GMT\r\nExpires: x\r\nCache-Control: private\r\nConnection: close\r\n\r\nok",
    );
    let routes = vec![
        with(Prefix, "/", static_root(&root), "1h"),
        with(Exact, "/epoch", text("e"), "epoch"),
        with(Exact, "/max", text("m"), "max"),
        with(Exact, "/past", text("p"), "-1"),
        with(Exact, "/zero", text("z"), "0"),
        with(Exact, "/missing", static_root(&root), "1h"),
        with(Prefix, "/up/", proxy(0), "modified 1d"),
        with(Exact, "/var", text("v"), "$arg_e"),
    ];
    let mut snap = snapshot(routes, vec![upstream(&[up], 0)]);
    snap.sites[0].routes[5].action = Some(Action {
        kind: Some(static_root(&root.join("none"))),
    });
    let (_, addr) = start(&snap);
    let host = "Host: example.com\r\n";
    let header = |h: &str, n: &str| {
        h.lines()
            .find_map(|l| l.strip_prefix(&format!("{n}: ")))
            .map(str::to_owned)
    };
    let secs = |v: &str| {
        jiff::fmt::strtime::parse("%a, %d %b %Y %H:%M:%S GMT", v)
            .unwrap()
            .to_datetime()
            .unwrap()
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .unwrap()
            .timestamp()
            .as_second()
    };
    let now = jiff::Timestamp::now().as_second();

    let (h, _) = get(addr, &format!("GET /index.html HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 200, "{h}");
    assert_eq!(
        header(&h, "Cache-Control").as_deref(),
        Some("max-age=3600"),
        "{h}"
    );
    let at = secs(&header(&h, "Expires").unwrap());
    assert!((at - now - 3600).abs() <= 2, "{h}");

    let (h, _) = get(addr, &format!("GET /epoch HTTP/1.1\r\n{host}\r\n"));
    assert!(
        h.contains("Expires: Thu, 01 Jan 1970 00:00:01 GMT\r\nCache-Control: no-cache\r\n"),
        "{h}"
    );
    let (h, _) = get(addr, &format!("GET /max HTTP/1.1\r\n{host}\r\n"));
    assert!(
        h.contains(
            "Expires: Thu, 31 Dec 2037 23:55:55 GMT\r\nCache-Control: max-age=315360000\r\n"
        ),
        "{h}"
    );
    let (h, _) = get(addr, &format!("GET /past HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(
        header(&h, "Cache-Control").as_deref(),
        Some("no-cache"),
        "{h}"
    );
    assert!(
        (secs(&header(&h, "Expires").unwrap()) - now + 1).abs() <= 2,
        "{h}"
    );
    let (h, _) = get(addr, &format!("GET /zero HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(
        header(&h, "Cache-Control").as_deref(),
        Some("max-age=0"),
        "{h}"
    );
    // Not on a 404.
    let (h, _) = get(addr, &format!("GET /missing HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 404, "{h}");
    assert!(
        !h.contains("Expires") && !h.contains("Cache-Control"),
        "{h}"
    );

    // modified 1d: one day after the upstream's Last-Modified, which
    // replaces its Expires and Cache-Control.
    let (h, b) = get(addr, &format!("GET /up/a HTTP/1.1\r\n{host}\r\n"));
    assert_eq!((status(&h), &b[..]), (200, &b"ok"[..]), "{h}");
    assert_eq!(h.matches("Expires: ").count(), 1, "{h}");
    assert_eq!(h.matches("Cache-Control: ").count(), 1, "{h}");
    assert!(
        h.contains("Expires: Wed, 02 Jan 2030 00:00:00 GMT\r\n"),
        "{h}"
    );
    let age: i64 = header(&h, "Cache-Control").unwrap()["max-age=".len()..]
        .parse()
        .unwrap();
    assert!((age - (1_893_456_000 + 86_400 - now)).abs() <= 2, "{h}");

    // A variable value is parsed per response; one that does not parse
    // sends nothing, and the response's own headers stay.
    let (h, _) = get(addr, &format!("GET /var?e=max HTTP/1.1\r\n{host}\r\n"));
    assert!(h.contains("Cache-Control: max-age=315360000\r\n"), "{h}");
    let (h, b) = get(addr, &format!("GET /var?e=soon HTTP/1.1\r\n{host}\r\n"));
    assert!(
        !h.contains("Expires") && !h.contains("Cache-Control"),
        "{h}"
    );
    // Expanding the value leaves the return's text alone.
    assert_eq!(b, b"v", "{h}");
}

/// The rewrites of an error page see the status it is for in $status.
#[test]
fn error_page_rewrites_by_status() {
    use path_match::Kind::Prefix;
    let root = www();
    std::fs::write(root.join("err-404.html"), "custom 404").unwrap();
    let mut named = route(Prefix, "/", static_root(&root));
    named.rewrites = vec![ir::Rewrite {
        regex: "^.*$".into(),
        replacement: "/err-$status.html".into(),
        flag: ir::rewrite::Flag::Break.into(),
        ..Default::default()
    }];
    let mut r = route(Prefix, "/", static_root(&root));
    r.error_pages = vec![ir::ErrorPage {
        keep_status: false,
        codes: vec![404],
        target: Some(ir::error_page::Target::Named(0)),
        status: None,
    }];
    let mut snap = snapshot(vec![r], vec![]);
    snap.sites[0].named_routes = vec![named];
    let (_server, addr) = start(&snap);
    let (h, body) = get(
        addr,
        "GET /missing HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status(&h), 404, "{h}");
    assert_eq!(body, b"custom 404");
}

#[test]
fn canonical_slashes() {
    use ir::static_action::Slashes;
    use path_match::Kind::Prefix;
    let root = www();
    let files = |prefix: &str, slashes: Slashes| {
        route(
            Prefix,
            prefix,
            action::Kind::Static(StaticAction {
                root: format!("{}/", root.display()),
                index: vec!["index.html".into()],
                alias: prefix.len() as u32,
                slashes: slashes.into(),
                ..Default::default()
            }),
        )
    };
    let mut page = files("/", Slashes::Canonical);
    page.rewrites = vec![ir::Rewrite {
        regex: "^.*$".into(),
        replacement: "/err-$status.html".into(),
        flag: ir::rewrite::Flag::Break.into(),
        ..Default::default()
    }];
    let mut kept = files("/kept/", Slashes::Canonical);
    kept.error_pages = vec![ir::ErrorPage {
        codes: vec![404, 405],
        target: Some(ir::error_page::Target::Named(0)),
        status: None,
        keep_status: true,
    }];
    let mut snap = snapshot(
        vec![
            files("/", Slashes::Canonical),
            files("/any/", Slashes::Any),
            kept,
        ],
        vec![],
    );
    snap.sites[0].named_routes = vec![page];
    let (_server, addr) = start(&snap);
    let ask = |method: &str, path: &str| {
        let (h, body) = get(
            addr,
            &format!("{method} {path} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n"),
        );
        let location = h
            .lines()
            .find_map(|l| l.strip_prefix("Location: "))
            .unwrap_or_default()
            .to_owned();
        (status(&h), location, body)
    };
    for (method, path, code, location) in [
        ("GET", "/docs", 308, "/docs/"),
        ("GET", "/docs?a=1", 308, "/docs/?a=1"),
        ("GET", "/index.html/", 308, "/index.html"),
        ("GET", "/a%20b.txt/", 308, "/a%20b.txt"),
        ("GET", "/empty", 404, ""),
        ("GET", "/empty/", 404, ""),
        ("POST", "/index.html", 405, ""),
        ("POST", "/missing", 404, ""),
        // The error page is missing too: the first error's status stays.
        ("POST", "/kept/index.html", 405, ""),
        ("GET", "/kept/missing", 404, ""),
    ] {
        let (got, to, _) = ask(method, path);
        assert_eq!(got, code, "{method} {path}");
        assert!(
            to.ends_with(location) && to.is_empty() == location.is_empty(),
            "{method} {path}: {to}"
        );
    }
    for (path, want) in [
        ("/docs/", &b"docs"[..]),
        ("/any/docs", b"docs"),
        ("/any/index.html/", b"<h1>home</h1>"),
    ] {
        let (got, _, body) = ask("GET", path);
        assert_eq!((got, &body[..]), (200, want), "{path}");
    }
}

/// Removing a prefix from a normalized path can leave a `..` segment.
#[test]
fn stripped_prefix_stays_in_root() {
    use ir::static_action::Slashes;
    use path_match::Kind::{Prefix, Regex};
    let root = www();
    let docs = root.join("docs");
    let files = |kind, prefix: &str, st: StaticAction| {
        route(
            kind,
            prefix,
            action::Kind::Static(StaticAction {
                index: vec!["index.html".into()],
                ..st
            }),
        )
    };
    let under = |slashes: Slashes| StaticAction {
        root: docs.display().to_string(),
        slashes: slashes.into(),
        ..Default::default()
    };
    let mut routes = Vec::new();
    for (prefix, slashes) in [("/n", Slashes::Unspecified), ("/c", Slashes::Canonical)] {
        let mut r = files(Prefix, prefix, under(slashes));
        r.rewrites = vec![ir::Rewrite {
            regex: format!("^{prefix}/?(.*)$"),
            replacement: "/$1".into(),
            flag: ir::rewrite::Flag::Break.into(),
            ..Default::default()
        }];
        routes.push(r);
    }
    routes.push(files(
        Prefix,
        "/a",
        StaticAction {
            root: format!("{}/", docs.display()),
            alias: 2,
            ..Default::default()
        },
    ));
    routes.push(files(
        Regex,
        "^/r(.*)$",
        StaticAction {
            root: format!("{}/$1", docs.display()),
            alias_regex: true,
            ..Default::default()
        },
    ));
    let (_server, addr) = start(&snapshot(routes, vec![]));
    let ask = |path: &str| {
        get(
            addr,
            &format!("GET {path} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n"),
        )
    };
    for prefix in ["/n", "/c", "/a", "/r"] {
        let (h, body) = ask(&format!("{prefix}/index.html"));
        assert_eq!((status(&h), &body[..]), (200, &b"docs"[..]), "{prefix}");
        for up in ["../index.html", "..%2findex.html", "../docs/index.html"] {
            let (h, _) = ask(&format!("{prefix}{up}"));
            assert_eq!(status(&h), 404, "{prefix}{up}");
        }
    }
}

#[test]
fn error_page_recursion_and_conditionals() {
    use path_match::Kind::Prefix;
    let root = www();
    // /a/ and /b/ send 404 to the other's missing page, so the second
    // error_page only applies with recursive_error_pages.
    let page = |to: &str| {
        vec![ir::ErrorPage {
            keep_status: false,
            codes: vec![404],
            target: Some(ir::error_page::Target::Uri(to.into())),
            status: None,
        }]
    };
    let mut a = route(Prefix, "/a/", static_root(&root));
    a.error_pages = page("/b/missing");
    let mut b = route(Prefix, "/b/", static_root(&root));
    b.error_pages = page("/index.html");
    let mut ra = a.clone();
    ra.path.as_mut().unwrap().value = "/ra/".into();
    ra.error_pages = page("/rb/missing");
    let mut rb = b.clone();
    rb.path.as_mut().unwrap().value = "/rb/".into();
    rb.http = Some(ir::Http {
        recursive_error_pages: true,
        ..Default::default()
    });
    let mut before = route(Prefix, "/", static_root(&root));
    before.http = Some(ir::Http {
        if_modified_since: ir::IfModifiedSince::Before as i32,
        ..Default::default()
    });
    let docs = route(Prefix, "/docs/", static_root(&root));
    let (_, addr) = start(&snapshot(vec![a, b, ra, rb, docs, before], vec![]));
    let host = "Host: example.com\r\n";

    let (h, b) = get(addr, &format!("GET /a/missing HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 404, "{h}");
    assert!(!b.starts_with(b"<h1>home"), "not recursive");
    // error_page without `=` keeps the 404.
    let (h, b) = get(addr, &format!("GET /ra/missing HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 404, "{h}");
    assert_eq!(b, b"<h1>home</h1>");

    // if_modified_since before: a later date is unmodified too.
    let later = "If-Modified-Since: Fri, 01 Jan 2100 00:00:00 GMT\r\n";
    let (h, _) = get(
        addr,
        &format!("GET /index.html HTTP/1.1\r\n{host}{later}\r\n"),
    );
    assert_eq!(status(&h), 304, "{h}");
    let early = "If-Modified-Since: Thu, 01 Jan 1970 00:00:00 GMT\r\n";
    let (h, _) = get(
        addr,
        &format!("GET /index.html HTTP/1.1\r\n{host}{early}\r\n"),
    );
    assert_eq!(status(&h), 200, "{h}");
    // exact (the default) needs the same date.
    let (h, _) = get(
        addr,
        &format!("GET /docs/index.html HTTP/1.1\r\n{host}{later}\r\n"),
    );
    assert_eq!(status(&h), 200, "{h}");
}

#[test]
fn if_block_settings() {
    use ir::rewrite::Step;
    use ir::rewrite_if::Op;
    use path_match::Kind::Prefix;
    let root = www();
    let up = echo("up");
    // location / { root www; if ($arg_p) { add_header X-If yes; proxy_pass
    // up; } }: when the if holds its settings answer, with its header.
    let mut r = route(Prefix, "/", static_root(&root));
    r.rewrites = vec![ir::Rewrite {
        step: Some(Step::If(ir::RewriteIf {
            op: Op::Unspecified.into(),
            value: "$arg_p".into(),
            route: Some(0),
            ..Default::default()
        })),
        ..Default::default()
    }];
    r.response_headers = Some(ir::HeaderOps {
        set: vec![ir::HeaderValue {
            name: "X-Loc".into(),
            value: "outer".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    let mut inner = route(Prefix, "/", proxy(0));
    inner.id = "rt_if".into();
    inner.response_headers = Some(ir::HeaderOps {
        set: vec![ir::HeaderValue {
            name: "X-If".into(),
            value: "yes".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    let mut snap = snapshot(vec![r], vec![upstream(&[up.addr], 0)]);
    snap.sites[0].named_routes = vec![inner];
    let (_, addr) = start(&snap);
    let host = "Host: example.com\r\n";

    let (h, b) = get(addr, &format!("GET /index.html HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 200, "{h}");
    assert!(h.contains("X-Loc: outer\r\n") && !h.contains("X-If"), "{h}");
    assert!(!String::from_utf8_lossy(&b).starts_with("up "), "{h}");

    let (h, b) = get(addr, &format!("GET /index.html?p=1 HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 200, "{h}");
    assert!(h.contains("X-If: yes\r\n") && !h.contains("X-Loc"), "{h}");
    let b = String::from_utf8_lossy(&b);
    assert!(b.starts_with("up GET /index.html?p=1 "), "{b}");

    // "0" is false.
    let (h, _) = get(addr, &format!("GET /index.html?p=0 HTTP/1.1\r\n{host}\r\n"));
    assert!(h.contains("X-Loc: outer\r\n"), "{h}");

    // An if route that is not a named route is refused.
    let mut bad = snap.clone();
    if let Some(Step::If(c)) = &mut bad.sites[0].routes[0].rewrites[0].step {
        c.route = Some(1);
    }
    assert!(proxelo_snapshot::validate(&bad).is_err());
}

#[test]
fn rewrite_if_set_break_return() {
    use ir::rewrite::Step;
    use ir::rewrite_if::Op;
    use path_match::Kind::Prefix;
    let root = www();
    let ret = |status: u32, text: &str| ir::Rewrite {
        step: Some(Step::Return(ir::ReturnAction {
            status,
            text: text.into(),
        })),
        ..Default::default()
    };
    let cond_ci =
        |op: Op, value: &str, operand: &str, negate: bool, caseless: bool, then| ir::Rewrite {
            step: Some(Step::If(ir::RewriteIf {
                op: op.into(),
                value: value.into(),
                operand: operand.into(),
                negate,
                caseless,
                then,
                ..Default::default()
            })),
            ..Default::default()
        };
    let cond = |op: Op, value: &str, operand: &str, negate: bool, then: Vec<ir::Rewrite>| {
        cond_ci(op, value, operand, negate, false, then)
    };
    let set = |name: &str, value: &str| ir::Rewrite {
        step: Some(Step::Set(ir::RewriteSet {
            name: name.into(),
            value: value.into(),
        })),
        ..Default::default()
    };
    let rule = |regex: &str, replacement: &str| ir::Rewrite {
        regex: regex.into(),
        replacement: replacement.into(),
        ..Default::default()
    };
    let mut r = route(
        Prefix,
        "/",
        action::Kind::Return(ir::ReturnAction {
            status: 200,
            text: "end $who $uri".into(),
        }),
    );
    // try_files the nginx 0.6 way.
    let mut files = route(Prefix, "/f/", static_root(&root));
    files.rewrites = vec![cond(
        Op::Exists,
        "$request_filename",
        "",
        true,
        vec![ret(200, "no $request_filename")],
    )];
    let file = format!("{}/index.html", root.display());
    r.rewrites = vec![
        set("who", "anon"),
        cond(
            Op::Equal,
            "$arg_user",
            "",
            true,
            vec![set("who", "$arg_user")],
        ),
        cond(
            Op::Regex,
            "$http_user_agent",
            "^curl/(\\d+)",
            false,
            vec![ret(200, "curl $1")],
        ),
        cond(Op::File, &file, "", false, vec![set("who", "$who+file")]),
        cond(Op::Directory, &file, "", false, vec![ret(500, "not a dir")]),
        cond(
            Op::Unspecified,
            "$arg_stop",
            "",
            false,
            vec![ir::Rewrite {
                step: Some(Step::Break(true)),
                ..Default::default()
            }],
        ),
        rule("^/old/(.*)$", "/new/$1"),
        cond_ci(
            Op::Regex,
            "$uri",
            "^/NEW/",
            false,
            true,
            vec![ret(200, "caseless $uri")],
        ),
        ret(200, "fell through $who $uri"),
    ];
    let mut snap = snapshot(vec![r, files], vec![]);
    snap.variables = vec!["who".into()];
    let (_, addr) = start(&snap);
    let host = "Host: example.com\r\n";
    let body = |req: &str| get(addr, &format!("{req}\r\n{host}\r\n")).1;

    std::fs::create_dir_all(root.join("f")).unwrap();
    std::fs::write(root.join("f/here.txt"), "here").unwrap();
    assert_eq!(body("GET /f/here.txt HTTP/1.1"), b"here");
    assert_eq!(
        String::from_utf8(body("GET /f/gone HTTP/1.1")).unwrap(),
        format!("no {}/f/gone", root.display())
    );

    assert_eq!(body("GET /x HTTP/1.1"), b"fell through anon+file /x");
    assert_eq!(body("GET /x?user=bo HTTP/1.1"), b"fell through bo+file /x");
    assert_eq!(
        get(
            addr,
            &format!("GET /x HTTP/1.1\r\n{host}User-Agent: curl/8\r\n\r\n")
        )
        .1,
        b"curl 8"
    );
    // break leaves the rewrites; the action answers.
    assert_eq!(body("GET /x?stop=1 HTTP/1.1"), b"end anon+file /x");
    // A rewrite without a flag continues; ~* is caseless.
    assert_eq!(body("GET /old/a HTTP/1.1"), b"caseless /new/a");
    // set is per request.
    assert_eq!(body("GET /x HTTP/1.1"), b"fell through anon+file /x");

    // A set of an undeclared variable is rejected.
    let mut bad = snap.clone();
    bad.variables.clear();
    assert!(Runtime::build(&bad).is_err());

    // set may overwrite a map variable, as nginx's named fallbacks do with
    // map $host $upstream_host; before the set the map answers.
    let mut r = route(
        Prefix,
        "/",
        action::Kind::Return(ir::ReturnAction {
            status: 200,
            text: "$up".into(),
        }),
    );
    r.rewrites = vec![cond(
        Op::Unspecified,
        "$arg_fallback",
        "",
        false,
        vec![set("up", "fallback.example")],
    )];
    let mut snap = snapshot(vec![r], vec![]);
    snap.lookups = vec![ir::Lookup {
        name: "up".into(),
        source: "$host".into(),
        kind: Some(ir::lookup::Kind::Map(ir::LookupMap {
            default: "$host".into(),
            ..Default::default()
        })),
    }];
    let (_, addr) = start(&snap);
    assert_eq!(body_at(addr, "GET / HTTP/1.1"), b"example.com");
    assert_eq!(
        body_at(addr, "GET /?fallback=1 HTTP/1.1"),
        b"fallback.example"
    );
}

fn body_at(addr: SocketAddr, req: &str) -> Vec<u8> {
    get(addr, &format!("{req}\r\nHost: example.com\r\n\r\n")).1
}

/// An upstream that reads one request head and body (by Content-Length or
/// chunked), sends it on `tx` and answers with `reply(request)`.
fn scripted(
    reply: impl Fn(&str, &mut TcpStream) + Send + Sync + 'static,
) -> (SocketAddr, std::sync::mpsc::Receiver<String>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let reply = Arc::new(reply);
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let (tx, reply) = (tx.clone(), Arc::clone(&reply));
            thread::spawn(move || {
                let mut buf = Vec::new();
                let mut b = [0u8; 65536];
                let end = loop {
                    if let Some(e) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break e + 4;
                    }
                    match s.read(&mut b) {
                        Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
                        _ => return,
                    }
                };
                let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                if head.contains("transfer-encoding: chunked") {
                    while !buf[end..].windows(5).any(|w| w == b"0\r\n\r\n") {
                        match s.read(&mut b) {
                            Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
                            _ => return,
                        }
                    }
                } else {
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                        .map_or(0, |v| v.parse().unwrap());
                    while buf.len() < end + len {
                        match s.read(&mut b) {
                            Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
                            _ => return,
                        }
                    }
                }
                let req = String::from_utf8_lossy(&buf).into_owned();
                let _ = tx.send(req.clone());
                reply(&req, &mut s);
            });
        }
    });
    (addr, rx)
}

#[test]
fn upstream_buffering_ranges_and_timeouts() {
    use path_match::Kind::Prefix;
    let ok = |body: &'static str| {
        move |_: &str, s: &mut TcpStream| {
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"v1\"\r\nX-Up: 1\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    };
    let (good, seen) = scripted(ok("0123456789"));
    // Answers the head, then the body after a pause.
    let (slow, _) = scripted(|_, s| {
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nab");
        thread::sleep(Duration::from_millis(600));
        let _ = s.write_all(b"cd");
    });
    // Takes a while to refuse: a 502 after the next_upstream_timeout.
    let (refuse, refused) = scripted(|_, s| {
        thread::sleep(Duration::from_millis(300));
        let _ = s.write_all(
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
    });
    let (late, late_seen) = scripted(ok("late"));
    let (refuse2, refused2) = scripted(|_, s| {
        thread::sleep(Duration::from_millis(300));
        let _ = s.write_all(
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
    });
    let (late2, late2_seen) = scripted(ok("late"));
    let with = |path: &str, up: u32, f: &dyn Fn(&mut ProxyAction)| {
        let mut r = route(Prefix, path, proxy(up));
        if let Some(Action {
            kind: Some(action::Kind::Proxy(p)),
        }) = &mut r.action
        {
            f(p);
        }
        r
    };
    let http502 = |p: &mut ProxyAction| {
        p.next_upstream = vec![
            ir::NextUpstream::Error.into(),
            ir::NextUpstream::Http502.into(),
            ir::NextUpstream::NonIdempotent.into(),
        ];
    };
    let routes = vec![
        with("/buf/", 0, &|_| {}),
        with("/stream/", 0, &|p| p.no_request_buffering = true),
        with("/ranges/", 0, &|p| p.force_ranges = true),
        with("/plain/", 0, &|_| {}),
        with("/unbuffered/", 1, &|p| p.no_buffering = true),
        with("/buffered/", 1, &|_| {}),
        with("/retry/", 2, &|p| http502(p)),
        with("/expire/", 3, &|p| {
            http502(p);
            p.next_upstream_timeout_ms = 100;
        }),
        with("/keepalive/", 0, &|p| p.socket_keepalive = true),
    ];
    let (_, addr) = start(&snapshot(
        routes,
        vec![
            upstream(&[good], 0),
            upstream(&[slow], 0),
            upstream(&[refuse, late], 0),
            upstream(&[refuse2, late2], 0),
        ],
    ));
    let host = "Host: example.com\r\n";
    let recv =
        |rx: &std::sync::mpsc::Receiver<String>| rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // proxy_request_buffering on (the default): a chunked body goes with
    // its length; large ones spill to a file and still arrive whole.
    let (h, _) = get(
        addr,
        &format!(
            "POST /buf/x HTTP/1.1\r\n{host}Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"
        ),
    );
    assert_eq!(status(&h), 200, "{h}");
    let r = recv(&seen);
    assert!(
        r.contains("Content-Length: 5\r\n") && r.ends_with("\r\n\r\nabcde"),
        "{r}"
    );
    assert!(!r.to_ascii_lowercase().contains("transfer-encoding"), "{r}");
    let big = "y".repeat(100_000);
    let (h, _) = get(
        addr,
        &format!(
            "POST /buf/x HTTP/1.1\r\n{host}Content-Length: {}\r\n\r\n{big}",
            big.len()
        ),
    );
    assert_eq!(status(&h), 200, "{h}");
    let r = recv(&seen);
    assert!(
        r.ends_with(&big) && r.contains("Content-Length: 100000\r\n"),
        "{}",
        &r[..200]
    );

    // off: the client's framing goes through.
    let (h, _) = get(
        addr,
        &format!(
            "POST /stream/x HTTP/1.1\r\n{host}Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
        ),
    );
    assert_eq!(status(&h), 200, "{h}");
    let r = recv(&seen);
    assert!(
        r.contains("Transfer-Encoding: chunked\r\n") && r.ends_with("3\r\nabc\r\n0\r\n\r\n"),
        "{r}"
    );

    // proxy_force_ranges: one range answered here; several get the whole
    // body; a mismatched If-Range too; past the end is 416.
    let range =
        |path: &str, extra: &str| get(addr, &format!("GET {path} HTTP/1.1\r\n{host}{extra}\r\n"));
    let (h, b) = range("/ranges/a", "Range: bytes=2-4\r\n");
    assert_eq!(status(&h), 206, "{h}");
    assert!(
        h.contains("Content-Range: bytes 2-4/10\r\n")
            && h.contains("Content-Length: 3\r\n")
            && !h.contains("Accept-Ranges"),
        "{h}"
    );
    assert_eq!(b, b"234");
    recv(&seen);
    let (h, b) = range("/ranges/a", "Range: bytes=-3\r\nIf-Range: \"v1\"\r\n");
    assert_eq!((status(&h), &b[..]), (206, &b"789"[..]), "{h}");
    recv(&seen);
    let (h, b) = range("/ranges/a", "Range: bytes=0-1,4-5\r\n");
    assert_eq!((status(&h), &b[..]), (200, &b"0123456789"[..]), "{h}");
    assert!(h.contains("Accept-Ranges: bytes\r\n"), "{h}");
    recv(&seen);
    let (h, b) = range("/ranges/a", "Range: bytes=2-4\r\nIf-Range: \"v0\"\r\n");
    assert_eq!((status(&h), b.len()), (200, 10), "{h}");
    recv(&seen);
    let (h, _) = range("/ranges/a", "Range: bytes=20-\r\n");
    assert_eq!(status(&h), 416, "{h}");
    assert!(h.contains("Content-Range: bytes */10\r\n"), "{h}");
    // nginx's error page keeps the other upstream headers, not the ETag.
    assert!(
        h.contains("X-Up: 1\r\n") && !h.contains("ETag") && !h.contains("Accept-Ranges"),
        "{h}"
    );
    recv(&seen);
    // Without it the upstream's answer is passed on.
    let (h, b) = range("/plain/a", "Range: bytes=2-4\r\n");
    assert_eq!((status(&h), b.len()), (200, 10), "{h}");
    recv(&seen);

    // proxy_buffering off: the first part reaches the client before the
    // upstream sends the rest.
    let first_part = |path: &str| {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(400)))
            .unwrap();
        s.write_all(format!("GET {path} HTTP/1.1\r\n{host}\r\n").as_bytes())
            .unwrap();
        let mut got = Vec::new();
        let mut b = [0u8; 4096];
        while let Ok(n) = s.read(&mut b) {
            if n == 0 {
                break;
            }
            got.extend_from_slice(&b[..n]);
            if got.ends_with(b"ab") || got.ends_with(b"abcd") {
                break;
            }
        }
        String::from_utf8(got).unwrap()
    };
    assert!(first_part("/unbuffered/").ends_with("\r\n\r\nab"));
    // Buffered, the head and the first bytes wait for the 64 KiB or the end.
    assert!(!first_part("/buffered/").ends_with("ab"));

    // A spooled POST can go to the next target; next_upstream_timeout stops
    // that once it has passed.
    let (h, b) = get(
        addr,
        &format!("POST /retry/x HTTP/1.1\r\n{host}Content-Length: 3\r\n\r\nabc"),
    );
    assert_eq!((status(&h), &b[..]), (200, &b"late"[..]), "{h}");
    assert!(recv(&refused).ends_with("abc"));
    assert!(recv(&late_seen).ends_with("abc"));
    let (h, _) = get(
        addr,
        &format!("POST /expire/x HTTP/1.1\r\n{host}Content-Length: 3\r\n\r\nabc"),
    );
    assert_eq!(status(&h), 502, "{h}");
    recv(&refused2);
    assert!(late2_seen.recv_timeout(Duration::from_millis(300)).is_err());

    // SO_KEEPALIVE does not change the exchange.
    let (h, _) = get(addr, &format!("GET /keepalive/ HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 200, "{h}");
    recv(&seen);
}

#[test]
fn ignore_client_abort() {
    use path_match::Kind::Prefix;
    // 8 MiB in pieces, far past socket buffers; reports whether every write
    // went through.
    let (tx, done) = std::sync::mpsc::channel();
    let tx = std::sync::Mutex::new(tx);
    let (up, _) = scripted(move |_, s| {
        const N: usize = 128;
        let piece = vec![b'z'; 65536];
        let mut ok = s
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                    N * piece.len()
                )
                .as_bytes(),
            )
            .is_ok();
        for _ in 0..N {
            ok = ok && s.write_all(&piece).is_ok();
            thread::sleep(Duration::from_millis(2));
        }
        let _ = tx.lock().unwrap().send(ok);
    });
    let mut keep = route(Prefix, "/keep/", proxy(0));
    if let Some(Action {
        kind: Some(action::Kind::Proxy(p)),
    }) = &mut keep.action
    {
        p.ignore_client_abort = true;
    }
    let (_, addr) = start(&snapshot(
        vec![route(Prefix, "/drop/", proxy(0)), keep],
        vec![upstream(&[up], 0)],
    ));
    let hang_up = |path: &str| {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n").as_bytes())
            .unwrap();
        let mut b = [0u8; 1024];
        let _ = s.read(&mut b);
        drop(s);
        done.recv_timeout(Duration::from_secs(10)).unwrap()
    };
    assert!(
        !hang_up("/drop/"),
        "the upstream is cut off with the client"
    );
    assert!(
        hang_up("/keep/"),
        "the upstream response is read to its end"
    );
}

#[test]
fn listen_proxy_protocol() {
    use path_match::Kind::Prefix;
    let vars = "$remote_addr:$remote_port $realip_remote_addr pp=$proxy_protocol_addr:$proxy_protocol_port \
                $proxy_protocol_server_addr:$proxy_protocol_server_port";
    let ret = action::Kind::Return(ir::ReturnAction {
        status: 200,
        text: vars.into(),
    });
    let mut snap = snapshot(vec![route(Prefix, "/", ret)], vec![]);
    snap.listeners[0].proxy_protocol = true;
    snap.listeners[0].so_keepalive = Some(ir::SoKeepalive {
        on: true,
        idle_s: 30,
        interval_s: 5,
        count: 3,
    });
    snap.sites[0].real_ip = Some(ir::RealIp {
        from: vec!["127.0.0.0/8".into()],
        header: "proxy_protocol".into(),
        ..Default::default()
    });
    let (_, addr) = start(&snap);
    let host = "Host: example.com\r\n";

    let (h, b) = get(
        addr,
        &format!("PROXY TCP4 203.0.113.7 198.51.100.2 4000 443\r\nGET / HTTP/1.1\r\n{host}\r\n"),
    );
    assert_eq!(status(&h), 200, "{h}");
    assert_eq!(
        String::from_utf8_lossy(&b),
        "203.0.113.7:4000 127.0.0.1 pp=203.0.113.7:4000 198.51.100.2:443"
    );

    // Version 2, the binary form, sent in two writes.
    let mut v2 = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c".to_vec();
    v2.extend_from_slice(&[192, 0, 2, 9, 10, 0, 0, 1]);
    v2.extend_from_slice(&7000u16.to_be_bytes());
    v2.extend_from_slice(&80u16.to_be_bytes());
    let mut s = client(addr);
    s.write_all(&v2[..10]).unwrap();
    thread::sleep(Duration::from_millis(50));
    s.write_all(&v2[10..]).unwrap();
    write!(s, "GET / HTTP/1.1\r\n{host}Connection: close\r\n\r\n").unwrap();
    let (h, b) = read_response(&mut s);
    assert_eq!(status(&h), 200, "{h}");
    assert_eq!(
        String::from_utf8_lossy(&b),
        "192.0.2.9:7000 127.0.0.1 pp=192.0.2.9:7000 10.0.0.1:80"
    );

    // UNKNOWN carries no addresses: the connection's own stay.
    let (h, b) = get(
        addr,
        &format!("PROXY UNKNOWN\r\nGET / HTTP/1.1\r\n{host}\r\n"),
    );
    assert_eq!(status(&h), 200, "{h}");
    assert!(
        String::from_utf8_lossy(&b).starts_with("127.0.0.1:"),
        "{b:?}"
    );
    assert!(String::from_utf8_lossy(&b).contains(" pp=: :"), "{b:?}");

    // Without a header nginx closes the connection with no answer. The
    // close can come before the request is written, which then fails with
    // a reset.
    let mut s = client(addr);
    let _ = write!(s, "GET / HTTP/1.1\r\n{host}\r\n");
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    assert!(buf.is_empty(), "{:?}", String::from_utf8_lossy(&buf));
}

/// A PROXY protocol v2 header from 10.0.0.1:7000 to `dst`, with ztunnel's
/// identity TLV unless `id` is empty.
fn mesh_header(dst: ([u8; 4], u16), id: &str) -> Vec<u8> {
    let mut v = b"\r\n\r\n\0\r\nQUIT\n\x21\x11".to_vec();
    let tlv = if id.is_empty() { 0 } else { 3 + id.len() };
    v.extend((12 + tlv as u16).to_be_bytes());
    v.extend([10, 0, 0, 1]);
    v.extend(dst.0);
    v.extend([0x1b, 0x58]);
    v.extend(dst.1.to_be_bytes());
    if !id.is_empty() {
        v.push(0xD0);
        v.extend((id.len() as u16).to_be_bytes());
        v.extend(id.as_bytes());
    }
    v
}

/// A destination that is not HTTP is relayed from its first byte, also when
/// the server speaks first, and only to the identities allowed; the others
/// of the listener stay HTTP.
#[test]
fn streams_by_proxy_protocol_destination() {
    use path_match::Kind::Prefix;
    let db = TcpListener::bind("127.0.0.1:0").unwrap();
    let db_addr = db.local_addr().unwrap();
    thread::spawn(move || {
        for s in db.incoming() {
            let mut s = s.unwrap();
            s.write_all(b"hello\n").unwrap();
            let mut b = [0; 4];
            if s.read_exact(&mut b).is_ok() {
                s.write_all(&b).unwrap();
            }
        }
    });
    let only = |e: &str| ir::Authorization {
        allow: vec![e.into()],
        deny: vec![],
    };
    let mut snap = snapshot(
        vec![route(
            Prefix,
            "/",
            action::Kind::Return(ir::ReturnAction {
                status: 200,
                text: "web".into(),
            }),
        )],
        vec![upstream(&[db_addr], 0)],
    );
    snap.listeners[0].proxy_protocol = true;
    snap.listeners[0].destination_stream = Some(0);
    snap.sites[0].routes[0].access = Some(ir::Access {
        authorizations: vec![only(
            r#"auth.principal.endsWith("/sa/web") && auth.source_ip == "10.0.0.1" && auth.destination_port == 80"#,
        )],
        ..Default::default()
    });
    snap.streams = vec![ir::Stream {
        routes: vec![ir::StreamRoute {
            upstream: 0,
            destinations: vec!["10.96.0.9:3306".into()],
            authorizations: vec![only(
                r#"auth.principal.endsWith("/sa/web") && auth.destination_ip == "10.96.0.9""#,
            )],
            ..Default::default()
        }],
        ..Default::default()
    }];
    let (_, addr) = start(&snap);
    let ip = [10, 96, 0, 9];
    let web = "spiffe://cluster.local/ns/shop/sa/web";
    let other = "spiffe://cluster.local/ns/shop/sa/other";

    let mut s = client(addr);
    s.write_all(&mesh_header((ip, 3306), web)).unwrap();
    let mut b = [0; 6];
    s.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"hello\n");
    s.write_all(b"ping").unwrap();
    s.read_exact(&mut b[..4]).unwrap();
    assert_eq!(&b[..4], b"ping");

    for id in [other, ""] {
        let mut s = client(addr);
        s.write_all(&mesh_header((ip, 3306), id)).unwrap();
        let mut got = Vec::new();
        let _ = s.read_to_end(&mut got);
        assert!(got.is_empty(), "{id}: {got:?}");
    }

    for (port, id, want) in [
        (80, web, 200),
        (80, other, 403),
        (80, "", 403),
        (81, web, 403),
    ] {
        let mut s = client(addr);
        let mut v = mesh_header((ip, port), id);
        v.extend(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        s.write_all(&v).unwrap();
        let (h, _) = read_response(&mut s);
        assert_eq!(status(&h), want, "{port} {id}");
    }

    snap.listeners[0].proxy_protocol = false;
    assert!(proxelo_snapshot::validate(&snap).is_err());
}

/// Mesh traffic: the site is that of the Service the client called, whatever
/// the Host, and a client's namespace can have its own.
#[test]
fn sites_by_proxy_protocol_destination() {
    use path_match::Kind::Prefix;
    let text = |t: &str| {
        action::Kind::Return(ir::ReturnAction {
            status: 200,
            text: t.into(),
        })
    };
    let mut snap = snapshot(vec![route(Prefix, "/", text("any"))], vec![]);
    snap.listeners[0].proxy_protocol = true;
    snap.listeners[0].default_site = None;
    snap.sites[0].hostnames.clear();
    let mut shop = snap.sites[0].clone();
    snap.sites[0].destinations = vec!["10.96.0.9:80".into()];
    shop.id = "shop".into();
    shop.destinations = vec!["10.96.0.9:80".into()];
    shop.source_namespace = "shop".into();
    shop.routes = vec![route(Prefix, "/", text("shop"))];
    snap.sites.push(shop);
    let (_, addr) = start(&snap);

    let send = |dst: [u8; 4], id: &str| {
        let mut v = b"\r\n\r\n\0\r\nQUIT\n\x21\x11".to_vec();
        let tlv = if id.is_empty() { 0 } else { 3 + id.len() };
        v.extend((12 + tlv as u16).to_be_bytes());
        v.extend([10, 0, 0, 1]);
        v.extend(dst);
        v.extend([0x1b, 0x58, 0, 80]);
        if !id.is_empty() {
            v.push(0xD0);
            v.extend((id.len() as u16).to_be_bytes());
            v.extend(id.as_bytes());
        }
        v.extend(b"GET / HTTP/1.1\r\nHost: whatever\r\nConnection: close\r\n\r\n");
        let mut s = client(addr);
        s.write_all(&v).unwrap();
        let (h, b) = read_response(&mut s);
        (status(&h), String::from_utf8_lossy(&b).into_owned())
    };
    let svc = [10, 96, 0, 9];
    assert_eq!(send(svc, ""), (200, "any".into()));
    let id = |ns: &str| format!("spiffe://cluster.local/ns/{ns}/sa/web");
    assert_eq!(send(svc, &id("other")), (200, "any".into()));
    assert_eq!(send(svc, &id("shop")), (200, "shop".into()));
    assert_eq!(send([10, 96, 0, 10], &id("shop")).0, 404);
}

/// Connections to a destination, HTTP or not, are counted until they close;
/// one over the limit is closed without an answer, after the zone's delay.
#[test]
fn connection_limits_by_destination() {
    use path_match::Kind::Prefix;
    let db = TcpListener::bind("127.0.0.1:0").unwrap();
    let db_addr = db.local_addr().unwrap();
    thread::spawn(move || {
        for s in db.incoming() {
            thread::spawn(move || {
                let mut s = s.unwrap();
                s.write_all(b"hello\n").unwrap();
                let _ = s.read(&mut [0; 1]);
            });
        }
    });
    let web = action::Kind::Return(ir::ReturnAction {
        status: 200,
        text: "web".into(),
    });
    let mut snap = snapshot(vec![route(Prefix, "/", web)], vec![upstream(&[db_addr], 0)]);
    let zone = |id: &str, delay_ms| ir::ConnZone {
        id: id.into(),
        key: "all".into(),
        max: 1,
        delay_ms,
        ..Default::default()
    };
    snap.conn_zones = vec![zone("web", 0), zone("db", 400)];
    snap.listeners[0].proxy_protocol = true;
    snap.listeners[0].destination_stream = Some(0);
    snap.sites[0].destinations = vec!["10.96.0.9:80".into()];
    snap.sites[0].conn_limits = vec![0];
    snap.streams = vec![ir::Stream {
        routes: vec![ir::StreamRoute {
            upstream: 0,
            destinations: vec!["10.96.0.9:3306".into()],
            conn_limits: vec![1],
            ..Default::default()
        }],
        ..Default::default()
    }];
    let (_, addr) = start(&snap);
    let open = |port: u16| {
        let mut s = client(addr);
        let mut v = mesh_header(([10, 96, 0, 9], port), "");
        if port == 80 {
            v.extend(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        }
        s.write_all(&v).unwrap();
        s
    };
    // What a connection gets first, and how long that took.
    let first = |s: &mut TcpStream| {
        let started = std::time::Instant::now();
        let mut b = [0; 5];
        let n = s.read(&mut b).unwrap_or(0);
        (b[..n].to_vec(), started.elapsed())
    };
    // A closed connection gives its place back a moment later.
    let again = |port| {
        for _ in 0..40 {
            let mut s = open(port);
            if !first(&mut s).0.is_empty() {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!("{port}: still limited");
    };
    for (port, want, delay) in [(80, &b"HTTP/"[..], 0), (3306, b"hello", 400)] {
        let mut held = open(port);
        assert_eq!(first(&mut held).0, want, "{port}");
        let (got, took) = first(&mut open(port));
        assert!(got.is_empty(), "{port}: {got:?}");
        assert!(took >= Duration::from_millis(delay), "{port}: {took:?}");
        drop(held);
        again(port);
    }

    let mut bad = snap.clone();
    bad.sites[0].conn_limits = vec![2];
    assert!(proxelo_snapshot::validate(&bad).is_err());
    let mut bad = snap.clone();
    bad.streams[0].routes[0].conn_limits = vec![2];
    assert!(proxelo_snapshot::validate(&bad).is_err());
    snap.sites[0].destinations.clear();
    assert!(proxelo_snapshot::validate(&snap).is_err());
}

/// Connections to a destination, HTTP or not, pass at a rate, and those to a
/// site only when its authorizations let them.
#[test]
fn connection_rates_and_authorizations_by_destination() {
    use path_match::Kind::Prefix;
    let web = action::Kind::Return(ir::ReturnAction {
        status: 200,
        text: "web".into(),
    });
    let up = canned(b"hello");
    let mut snap = snapshot(vec![route(Prefix, "/", web)], vec![upstream(&[up], 0)]);
    // One connection in 100 seconds, for each client address.
    let zone = |id: &str| ir::RateZone {
        id: id.into(),
        key: "$remote_addr".into(),
        rate_milli: 10,
        ..Default::default()
    };
    snap.rate_zones = vec![zone("web"), zone("db")];
    snap.listeners[0].proxy_protocol = true;
    snap.listeners[0].destination_stream = Some(0);
    let mut closed = snap.sites[0].clone();
    closed.id = "closed".into();
    closed.destinations = vec!["10.96.0.10:80".into()];
    closed.conn_authorizations = vec![ir::Authorization {
        deny: vec![r#"auth.principal != "" || request.remote_addr != "10.0.0.1""#.into()],
        ..Default::default()
    }];
    snap.sites[0].destinations = vec!["10.96.0.9:80".into()];
    snap.sites[0].conn_rate_limits = vec![0];
    snap.sites.push(closed);
    snap.streams = vec![ir::Stream {
        routes: vec![ir::StreamRoute {
            upstream: 0,
            destinations: vec!["10.96.0.9:3306".into()],
            rate_limits: vec![1],
            ..Default::default()
        }],
        ..Default::default()
    }];
    let (_, addr) = start(&snap);
    let first = |host: u8, port: u16, id: &str| {
        let mut s = client(addr);
        let mut v = mesh_header(([10, 96, 0, host], port), id);
        v.extend(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        s.write_all(&v).unwrap();
        let mut b = [0; 5];
        let n = s.read(&mut b).unwrap_or(0);
        String::from_utf8_lossy(&b[..n]).into_owned()
    };
    for (port, want) in [(80, "HTTP/"), (3306, "hello")] {
        assert_eq!(first(9, port, ""), want, "{port}");
        assert_eq!(first(9, port, ""), "", "{port}: over the rate");
    }
    for _ in 0..2 {
        assert_eq!(first(10, 80, ""), "HTTP/");
        assert_eq!(first(10, 80, "spiffe://cluster.local/ns/a/sa/b"), "");
    }

    let mut bad = snap.clone();
    bad.sites[0].conn_rate_limits = vec![2];
    assert!(proxelo_snapshot::validate(&bad).is_err());
    let mut bad = snap.clone();
    bad.streams[0].routes[0].rate_limits = vec![2];
    assert!(proxelo_snapshot::validate(&bad).is_err());
    snap.sites[1].destinations.clear();
    assert!(proxelo_snapshot::validate(&snap).is_err());
}

/// The narrowest address block of a destination decides between the streams
/// and the sites. Only destinations whose routes have names wait for a
/// ClientHello, and a dynamic target is looked up with the system resolver.
#[test]
fn destination_blocks() {
    use path_match::Kind::Prefix;
    let speaks = |text: &'static [u8]| {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        thread::spawn(move || {
            for s in l.incoming() {
                let _ = s.unwrap().write_all(text);
            }
        });
        addr
    };
    let (first, tls) = (speaks(b"first"), speaks(b"named"));
    let mut dynamic = upstream(&[], 0);
    dynamic.dynamic = true;
    dynamic.system_resolver = true;
    let mut snap = snapshot(
        vec![route(
            Prefix,
            "/",
            action::Kind::Return(ir::ReturnAction {
                status: 200,
                text: "site".into(),
            }),
        )],
        vec![upstream(&[first], 0), dynamic],
    );
    snap.listeners[0].proxy_protocol = true;
    snap.listeners[0].destination_stream = Some(0);
    snap.sites[0].destinations = vec!["10.96.0.0/16:80".into()];
    snap.streams = vec![ir::Stream {
        routes: vec![
            ir::StreamRoute {
                upstream: 0,
                destinations: vec!["10.0.0.0/8:80".into(), "10.96.7.0/24:80".into()],
                ..Default::default()
            },
            ir::StreamRoute {
                upstream: 1,
                target: format!("localhost:{}", tls.port()),
                destinations: vec!["10.0.0.0/8:443".into()],
                server_names: vec![HostMatch {
                    kind: host_match::Kind::Wildcard as i32,
                    value: "*.wild.test".into(),
                }],
                ..Default::default()
            },
        ],
        ..Default::default()
    }];
    let (_s, addr) = start(&snap);
    let open = |dst| {
        let mut s = client(addr);
        s.write_all(&mesh_header(dst, "")).unwrap();
        s
    };
    let read = |mut s: TcpStream| {
        let mut b = Vec::new();
        let _ = s.read_to_end(&mut b);
        String::from_utf8_lossy(&b).into_owned()
    };
    // The client sends nothing: the server speaks first.
    assert_eq!(read(open(([10, 1, 0, 1], 80))), "first");
    assert_eq!(read(open(([10, 96, 7, 1], 80))), "first");
    let mut s = open(([10, 96, 1, 1], 80));
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .unwrap();
    assert!(read(s).ends_with("site"));

    let hello = |name: &str| {
        let ctx = openssl::ssl::SslConnector::builder(openssl::ssl::SslMethod::tls()).unwrap();
        let mut c = ctx.build().configure().unwrap();
        c.set_verify(openssl::ssl::SslVerifyMode::NONE);
        c.set_verify_hostname(false);
        let mut hello = Vec::new();
        let _ = c.connect(name, Capture(&mut hello));
        let mut s = open(([10, 2, 0, 1], 443));
        s.write_all(&hello).unwrap();
        read(s)
    };
    assert_eq!(hello("a.wild.test"), "named");
    assert_eq!(hello("other.test"), "");
}

/// Connections to the addresses of a waypoint's workloads: HTTP goes to the
/// workload site on any port, the rest to the workload stream, and addresses
/// of other workloads to neither.
#[test]
fn waypoint_workload_addresses() {
    use path_match::Kind::Prefix;
    let text = |t: &str| {
        action::Kind::Return(ir::ReturnAction {
            status: 200,
            text: t.into(),
        })
    };
    let mut snap = snapshot(vec![route(Prefix, "/", text("service"))], vec![]);
    let mut pods = snap.sites[0].clone();
    pods.id = "pods".into();
    pods.hostnames.clear();
    pods.listeners.clear();
    pods.routes = vec![route(Prefix, "/", text("workload"))];
    snap.sites.push(pods);
    snap.sites[0].destinations = vec!["10.96.0.0/16:80".into()];
    snap.listeners[0].proxy_protocol = true;
    snap.listeners[0].waypoint = "shop/wp".into();
    snap.listeners[0].workload_site = Some(1);
    snap.listeners[0].workload_stream = Some(0);
    snap.streams = vec![ir::Stream {
        return_text: Some("stream".into()),
        ..Default::default()
    }];
    let (_s, addr) = start(&snap);
    let pod = |waypoint: &str| proxelo_server::Workload {
        waypoint: waypoint.into(),
        ..Default::default()
    };
    proxelo_server::set_workloads(
        false,
        [
            (vec![[10, 77, 0, 1].into()], pod("shop/wp")),
            (vec![[10, 77, 0, 2].into()], pod("shop/other")),
            (vec![[10, 96, 0, 7].into()], pod("shop/wp")),
        ],
        [],
    );
    let ask = |dst, parts: &[&[u8]]| {
        let mut s = client(addr);
        s.write_all(&mesh_header(dst, "")).unwrap();
        for p in parts {
            let _ = s.write_all(p);
            std::thread::sleep(Duration::from_millis(20));
        }
        let mut b = Vec::new();
        let _ = s.read_to_end(&mut b);
        String::from_utf8_lossy(&b).into_owned()
    };
    let get: &[u8] = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    for port in [80, 8080] {
        assert!(ask(([10, 77, 0, 1], port), &[get]).ends_with("workload"));
    }
    // A request that comes in pieces is HTTP all the same.
    let split = ask(([10, 77, 0, 1], 80), &[&get[..2], &get[2..9], &get[9..]]);
    assert!(split.ends_with("workload"), "{split}");
    assert_eq!(ask(([10, 77, 0, 1], 80), &[b"\x00\x01binary"]), "stream");
    // The destination of a site stays that site's.
    assert!(ask(([10, 96, 0, 7], 80), &[get]).ends_with("service"));
    for other in [[10, 77, 0, 2], [10, 77, 0, 3]] {
        let got = ask((other, 80), &[get]);
        assert!(
            !got.contains("workload") && !got.contains("stream"),
            "{got}"
        );
        assert_ne!(ask((other, 80), &[b"\x00\x01binary\r\n\r\n"]), "stream");
    }
}

/// Keeps what a TLS client writes first, its ClientHello.
#[derive(Debug)]
struct Capture<'a>(&'a mut Vec<u8>);

impl Read for Capture<'_> {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::UnexpectedEof.into())
    }
}

impl Write for Capture<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Requests and connections of a waypoint in Istio's standard metrics, with
/// the workloads of both ends and a Telemetry's overrides.
#[test]
fn istio_metrics() {
    use path_match::Kind::Prefix;
    let up = canned(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    let mut snap = snapshot(vec![route(Prefix, "/", proxy(0))], vec![upstream(&[up], 0)]);
    let metrics = |name: &str| ir::IstioMetrics {
        service: format!("{name}.metrics-test.svc.cluster.local"),
        service_name: name.into(),
        service_namespace: "metrics-test".into(),
        overrides: Vec::new(),
    };
    snap.listeners[0].proxy_protocol = true;
    snap.listeners[0].destination_stream = Some(0);
    snap.sites[0].destinations = vec!["10.96.0.9:80".into()];
    let mut web = metrics("web");
    web.overrides = vec![
        ir::IstioMetricOverride {
            metric: "requests_total".into(),
            labels: vec![ir::IstioMetricLabel {
                name: "custom_dimension".into(),
                value: "$request_method".into(),
            }],
            removed_labels: vec!["source_principal".into()],
            ..Default::default()
        },
        ir::IstioMetricOverride {
            metric: "response_bytes".into(),
            drop: true,
            ..Default::default()
        },
    ];
    snap.sites[0].istio_metrics = Some(web);
    snap.streams = vec![ir::Stream {
        routes: vec![ir::StreamRoute {
            upstream: 0,
            destinations: vec!["10.96.0.9:3306".into()],
            istio_metrics: Some(metrics("db")),
            ..Default::default()
        }],
        ..Default::default()
    }];
    let (server, addr) = start(&snap);
    let pod = |name: &str| proxelo_server::Workload {
        name: name.into(),
        app: name.into(),
        ..Default::default()
    };
    proxelo_server::set_workloads(
        false,
        [
            (vec![[10, 0, 0, 1].into()], pod("caller")),
            (vec![up.ip()], pod("server")),
        ],
        [],
    );
    let id = "spiffe://cluster.local/ns/a/sa/b";
    let mut s = client(addr);
    s.write_all(&mesh_header(([10, 96, 0, 9], 80), id)).unwrap();
    s.write_all(
        b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    )
    .unwrap();
    assert!(read_response(&mut s).0.starts_with("HTTP/1.1 200"));
    drop(s);
    // A gRPC request whose response has no grpc-status.
    let mut s = client(addr);
    s.write_all(&mesh_header(([10, 96, 0, 9], 80), id)).unwrap();
    s.write_all(
        b"PUT / HTTP/1.1\r\nHost: x\r\nContent-Type: application/grpc\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(read_response(&mut s).0.starts_with("HTTP/1.1 200"));
    drop(s);
    let mut s = client(addr);
    s.write_all(&mesh_header(([10, 96, 0, 9], 3306), ""))
        .unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let mut b = [0; 15];
    s.read_exact(&mut b).unwrap();
    drop(s);

    let mut text = String::new();
    for _ in 0..150 {
        text = proxelo_server::metrics::render(&server);
        if text.contains("istio_tcp_connections_closed_total{") {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let line = |metric: &str, service: &str| -> Vec<&str> {
        text.lines()
            .filter(|l| {
                l.starts_with(&format!("istio_{metric}{{"))
                    && l.contains(&format!("destination_service_name=\"{service}\""))
            })
            .collect()
    };
    let one = |metric: &str, service: &str| -> &str {
        let l = line(metric, service);
        assert_eq!(l.len(), 1, "{metric}: {text}");
        l[0]
    };
    let http = |metric: &str| -> &str {
        let l = line(metric, "web");
        l.into_iter()
            .find(|l| l.contains(r#"request_protocol="http""#))
            .unwrap()
    };
    // One of each protocol.
    let all = line("requests_total", "web");
    assert_eq!(all.len(), 2, "{text}");
    let grpc = r#"request_protocol="grpc",response_code="200",grpc_response_status="2""#;
    assert!(all.iter().any(|l| l.contains(grpc)), "{all:?}");
    let l = all.iter().find(|l| !l.contains(grpc)).unwrap();
    for want in [
        r#"source_workload="caller""#,
        r#"destination_workload="server""#,
        r#"request_protocol="http",response_code="200""#,
        r#"custom_dimension="POST""#,
        "} 1",
    ] {
        assert!(l.contains(want), "{want}: {l}");
    }
    assert!(!l.contains("source_principal"), "{l}");
    // The overrides are of one metric each.
    let l = http("request_duration_milliseconds_count");
    assert!(l.contains(&format!("source_principal=\"{id}\"")), "{l}");
    assert!(line("response_bytes_count", "web").is_empty());
    // The head of 63 bytes and the body of 5.
    let head = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nConnection: close\r\n\r\n".len();
    let l = http("request_bytes_sum");
    assert!(l.ends_with(&format!("}} {}", head + 5)), "{l}");

    for m in [
        "tcp_connections_opened_total",
        "tcp_connections_closed_total",
    ] {
        let l = one(m, "db");
        assert!(l.ends_with("} 1"), "{l}");
        assert!(l.contains(r#"destination_workload="server""#), "{l}");
        assert!(l.contains(r#"connection_security_policy="none""#), "{l}");
    }
    assert!(!one("tcp_received_bytes_total", "db").ends_with("} 0"));
}

/// A line for each connection to a destination, HTTP or not, once it ends,
/// also for one that was refused.
#[test]
fn connection_access_logs_by_destination() {
    use path_match::Kind::Prefix;
    let file = std::env::temp_dir().join(format!("pxconnlog-{}", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let lines = |want: usize| {
        let mut all: Vec<String> = Vec::new();
        for _ in 0..150 {
            let text = std::fs::read_to_string(&file).unwrap_or_default();
            all = text.lines().map(str::to_owned).collect();
            if all.len() >= want {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        all
    };
    let web = action::Kind::Return(ir::ReturnAction {
        status: 200,
        text: "web".into(),
    });
    let up = canned(b"hello");
    let mut snap = snapshot(vec![route(Prefix, "/", web)], vec![upstream(&[up], 0)]);
    let log = |name: &str| ir::AccessLog {
        path: file.to_string_lossy().into_owned(),
        format: format!("{name} $proxy_protocol_addr $proxy_protocol_server_port"),
        ..Default::default()
    };
    snap.access_logs = vec![log("web"), log("db")];
    snap.listeners[0].proxy_protocol = true;
    snap.listeners[0].destination_stream = Some(0);
    snap.sites[0].destinations = vec!["10.96.0.9:80".into()];
    snap.sites[0].conn_access_logs = vec![0];
    snap.sites[0].conn_authorizations = vec![ir::Authorization {
        deny: vec![r#"auth.principal.startsWith("spiffe:")"#.into()],
        ..Default::default()
    }];
    snap.streams = vec![ir::Stream {
        routes: vec![ir::StreamRoute {
            upstream: 0,
            destinations: vec!["10.96.0.9:3306".into()],
            access_logs: vec![1],
            ..Default::default()
        }],
        ..Default::default()
    }];
    let (_, addr) = start(&snap);
    let open = |port: u16, id: &str| {
        let mut s = client(addr);
        s.write_all(&mesh_header(([10, 96, 0, 9], port), id))
            .unwrap();
        s
    };
    let mut s = open(80, "");
    for _ in 0..2 {
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        assert!(read_response(&mut s).0.starts_with("HTTP/1.1 200"));
    }
    // Two requests, and no line while the connection is open.
    thread::sleep(Duration::from_millis(200));
    assert!(lines(0).is_empty());
    drop(s);
    assert_eq!(lines(1), ["web 10.0.0.1 80"]);
    let mut b = [0; 5];
    let mut s = open(80, "spiffe://cluster.local/ns/a/sa/b");
    assert_eq!(s.read(&mut b).unwrap_or(0), 0);
    assert_eq!(lines(2)[1..], ["web 10.0.0.1 80"]);
    let mut s = open(3306, "");
    s.write_all(b"hi").unwrap();
    s.read_exact(&mut b).unwrap();
    drop(s);
    assert_eq!(lines(3)[2..], ["db 10.0.0.1 3306"]);
    let _ = std::fs::remove_file(&file);

    let mut bad = snap.clone();
    bad.sites[0].conn_access_logs = vec![2];
    assert!(proxelo_snapshot::validate(&bad).is_err());
    let mut bad = snap.clone();
    bad.streams[0].routes[0].access_logs = vec![2];
    assert!(proxelo_snapshot::validate(&bad).is_err());
    snap.sites[0].conn_authorizations.clear();
    snap.sites[0].destinations.clear();
    assert!(proxelo_snapshot::validate(&snap).is_err());
}

/// The site of a connection's destination may read heads its own way.
#[test]
fn rewritten_targets() {
    let mut snap = snapshot(vec![], vec![]);
    snap.listeners[0].head = Some(ir::RequestHead {
        normalize_path: true,
        keep_slashes: true,
        ..Default::default()
    });
    snap.sites = vec![Site {
        listeners: vec![0],
        r#return: Some(ir::ReturnAction {
            status: 200,
            text: "[$request_uri $uri $args]".into(),
        }),
        ..Default::default()
    }];
    let ask = |addr, target: &str| {
        let mut s = client(addr);
        let req = format!("GET {target} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).unwrap();
        let mut got = String::new();
        s.read_to_string(&mut got).unwrap();
        got
    };
    let (_, addr) = start(&snap);
    for (target, want) in [
        ("/a/../b%20c?x=/../y", "[/b%20c?x=/../y /b c x=/../y]"),
        ("/a//b", "[/a//b /a//b ]"),
        ("/../a", "[/a /a ]"),
        ("http://a/x/./y?z", "[/x/y?z /x/y z]"),
    ] {
        let got = ask(addr, target);
        assert!(got.ends_with(want), "{target}: {got}");
    }
    assert!(ask(addr, "/a%00").starts_with("HTTP/1.1 400"));

    snap.listeners[0].head = Some(ir::RequestHead {
        normalize_path: true,
        merge_target_slashes: true,
        unescape_slashes: true,
        ..Default::default()
    });
    snap.listeners[0].address = common::free_addr().to_string();
    let (_, addr) = start(&snap);
    let got = ask(addr, "/a%2F/b?c//d");
    assert!(got.ends_with("[/a/b?c//d /a/b c//d]"), "{got}");
}

#[test]
fn escaped_slashes() {
    let mut snap = snapshot(vec![], vec![]);
    snap.sites = vec![Site {
        listeners: vec![0],
        r#return: Some(ir::ReturnAction {
            status: 200,
            text: "[$request_uri]".into(),
        }),
        ..Default::default()
    }];
    let ask = |addr, target: &str, more: &str| {
        let mut s = client(addr);
        let req = format!(
            "POST {target} HTTP/1.1\r\nHost: a\r\n{more}Content-Length: 3\r\n\r\nabcGET /next HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut got = String::new();
        s.read_to_string(&mut got).unwrap();
        got
    };
    snap.listeners[0].head = Some(ir::RequestHead {
        normalize_path: true,
        unescape_slashes: true,
        redirect_unescaped_slashes: true,
        ..Default::default()
    });
    let (_, addr) = start(&snap);
    for (target, location) in [
        ("/a%2Fb?c=%2F", "/a/b?c=%2F"),
        ("/a/x%5C..%2F../b", "/b"),
        // Never to another host.
        ("/%2Fb.example/", "/.//b.example/"),
        ("/%5Cb.example/", "/.//b.example/"),
    ] {
        let got = ask(addr, target, "");
        assert!(got.starts_with("HTTP/1.1 307 "), "{target}: {got}");
        assert!(
            got.contains(&format!("\r\nLocation: {location}\r\n")),
            "{target}: {got}"
        );
        // The connection goes on after the body.
        assert!(got.ends_with("[/next]"), "{target}: {got}");
    }
    assert!(ask(addr, "/a/./b?%2F", "").contains("[/a/b?%2F]"));
    let got = ask(addr, "/a%2Fb", "Content-Type: application/grpc+proto\r\n");
    assert!(got.starts_with("HTTP/1.1 400 "), "{got}");
    let got = ask(addr, "/a%2Fb", "Content-Type: application/grpc-web\r\n");
    assert!(got.starts_with("HTTP/1.1 307 "), "{got}");

    snap.listeners[0].head = Some(ir::RequestHead {
        reject_escaped_slashes: true,
        ..Default::default()
    });
    snap.listeners[0].address = common::free_addr().to_string();
    let (_, addr) = start(&snap);
    assert!(ask(addr, "/a%5cb", "").starts_with("HTTP/1.1 400 "));
    assert!(ask(addr, "/a%20b?%2F", "").contains("[/a%20b?%2F]"));
}

#[test]
fn generated_request_ids() {
    let mut snap = snapshot(vec![], vec![]);
    snap.listeners[0].head = Some(ir::RequestHead {
        generate_request_id: true,
        ..Default::default()
    });
    snap.sites = vec![Site {
        listeners: vec![0],
        r#return: Some(ir::ReturnAction {
            status: 200,
            text: "$http_x_request_id".into(),
        }),
        ..Default::default()
    }];
    let (_, addr) = start(&snap);
    let mut s = client(addr);
    let mut ask = |more: &str| {
        write!(s, "GET / HTTP/1.1\r\nHost: a\r\n{more}\r\n").unwrap();
        String::from_utf8(read_response(&mut s).1).unwrap()
    };
    let (one, two) = (ask(""), ask(""));
    assert_ne!(one, two);
    let parts: Vec<_> = one.split('-').map(str::len).collect();
    assert_eq!(parts, [8, 4, 4, 4, 12], "{one}");
    assert_eq!(one.as_bytes()[14], b'4', "{one}");
    assert!(b"89ab".contains(&one.as_bytes()[19]), "{one}");
    assert_eq!(ask("X-Request-ID: mine\r\n"), "mine");
}

/// A client's X-Forwarded-Client-Cert is gone for variables and upstreams,
/// however it is spelled, when the listener drops it.
#[test]
fn forwarded_client_certs() {
    let mut snap = snapshot(vec![], vec![]);
    snap.sites = vec![Site {
        listeners: vec![0],
        r#return: Some(ir::ReturnAction {
            status: 200,
            text: "[$http_x_forwarded_client_cert][$http_x_other]".into(),
        }),
        ..Default::default()
    }];
    for (drop, want) in [(false, "[URI=a][b]"), (true, "[][b]")] {
        snap.listeners[0].head = Some(ir::RequestHead {
            underscores: true,
            drop_forwarded_client_cert: drop,
            ..Default::default()
        });
        snap.listeners[0].address = common::free_addr().to_string();
        let (_, addr) = start(&snap);
        for name in ["X-Forwarded-Client-Cert", "x_forwarded_client_cert"] {
            let mut s = client(addr);
            write!(
                s,
                "GET / HTTP/1.1\r\nHost: a\r\n{name}: URI=a\r\nX-Other: b\r\n\r\n"
            )
            .unwrap();
            let got = String::from_utf8(read_response(&mut s).1).unwrap();
            assert_eq!(got, want, "{name}, drop {drop}");
        }
    }

    // An expression decides for each request, whatever the flag says.
    snap.listeners[0].proxy_protocol = true;
    for drop in [false, true] {
        snap.listeners[0].head = Some(ir::RequestHead {
            drop_forwarded_client_cert: drop,
            keep_client_cert_expr: r#""x-other" in request.headers && request.headers["x-other"] == "b" && auth.destination_port == 80"#.into(),
            ..Default::default()
        });
        snap.listeners[0].address = common::free_addr().to_string();
        let (_, addr) = start(&snap);
        for (port, other, want) in [
            (80, "X-Other: b\r\n", "[URI=a][b]"),
            (80, "X-Other: c\r\n", "[][c]"),
            (80, "", "[][]"),
            (81, "X-Other: b\r\n", "[][b]"),
        ] {
            let mut s = client(addr);
            s.write_all(&mesh_header(([10, 96, 0, 9], port), ""))
                .unwrap();
            write!(
                s,
                "GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-Client-Cert: URI=a\r\n{other}\r\n"
            )
            .unwrap();
            let got = String::from_utf8(read_response(&mut s).1).unwrap();
            assert_eq!(got, want, "{port} {other} drop {drop}");
        }
    }

    // One of the connection's identity takes its place, on each request.
    snap.listeners[0].head = Some(ir::RequestHead {
        forwarded_client_cert_by: "spiffe://td/wp".into(),
        ..Default::default()
    });
    snap.listeners[0].address = common::free_addr().to_string();
    let (_, addr) = start(&snap);
    for id in ["spiffe://td/ns/shop/sa/web", ""] {
        let mut s = client(addr);
        s.write_all(&mesh_header(([10, 96, 0, 9], 80), id)).unwrap();
        for sent in ["", "X-Forwarded-Client-Cert: URI=a\r\n"] {
            write!(s, "GET / HTTP/1.1\r\nHost: a\r\n{sent}\r\n").unwrap();
            let got = String::from_utf8(read_response(&mut s).1).unwrap();
            assert_eq!(got, format!("[By=spiffe://td/wp;URI={id}][]"), "{sent}");
        }
    }
}

/// A listener can say what the scheme of requests is; $https still tells of
/// the connection.
#[test]
fn set_schemes() {
    let mut snap = snapshot(vec![], vec![]);
    snap.sites = vec![Site {
        listeners: vec![0],
        r#return: Some(ir::ReturnAction {
            status: 200,
            text: "[$scheme][$http_x_forwarded_proto][$https]".into(),
        }),
        ..Default::default()
    }];
    for (scheme, want) in [
        ("", "[http][ftp][]"),
        ("http", "[http][http][]"),
        ("https", "[https][https][]"),
    ] {
        snap.listeners[0].head = Some(ir::RequestHead {
            scheme: scheme.into(),
            ..Default::default()
        });
        snap.listeners[0].address = common::free_addr().to_string();
        let (_, addr) = start(&snap);
        let mut s = client(addr);
        for _ in 0..2 {
            write!(
                s,
                "GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-Proto: ftp\r\n\r\n"
            )
            .unwrap();
            let got = String::from_utf8(read_response(&mut s).1).unwrap();
            assert_eq!(got, want, "{scheme}");
        }
    }
}

#[test]
fn stripped_hosts() {
    let mut snap = snapshot(vec![], vec![]);
    snap.listeners[0].head = Some(ir::RequestHead {
        strip_host_dot: true,
        strip_matching_host_port: true,
        ..Default::default()
    });
    snap.sites = vec![Site {
        listeners: vec![0],
        r#return: Some(ir::ReturnAction {
            status: 200,
            text: "$http_host".into(),
        }),
        ..Default::default()
    }];
    let (_, addr) = start(&snap);
    let mut s = client(addr);
    let mut ask = |host: &str| {
        write!(s, "GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
        String::from_utf8(read_response(&mut s).1).unwrap()
    };
    assert_eq!(ask(&format!("A.b.:{}", addr.port())), "A.b");
    assert_eq!(ask("a.b.:1"), "a.b:1");
    assert_eq!(ask("a.b"), "a.b");
}

#[test]
fn request_timeouts() {
    let up = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = up.local_addr().unwrap();
    std::thread::spawn(move || {
        // Never answers: the requests are not whole.
        let held: Vec<_> = up.incoming().collect();
        drop(held);
    });
    for buffered in [true, false] {
        let mut route = route(path_match::Kind::Prefix, "/", proxy(0));
        if let Some(Action {
            kind: Some(action::Kind::Proxy(p)),
        }) = &mut route.action
        {
            p.no_request_buffering = !buffered;
        }
        let mut snap = snapshot(vec![route], vec![upstream(&[up_addr], 0)]);
        snap.listeners[0].head = Some(ir::RequestHead {
            request_timeout_ms: 600,
            ..Default::default()
        });
        let (_, addr) = start(&snap);
        let mut s = client(addr);
        let began = std::time::Instant::now();
        s.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 100\r\n\r\n")
            .unwrap();
        // Each byte comes in time; all of them do not.
        let mut w = s.try_clone().unwrap();
        std::thread::spawn(move || {
            while w.write_all(b"x").is_ok() && began.elapsed() < Duration::from_secs(3) {
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let (head, _) = read_response(&mut s);
        assert!(head.starts_with("HTTP/1.1 408 "), "{head}");
        assert!(head.contains("Connection: close"), "{head}");
        let took = began.elapsed();
        assert!(took >= Duration::from_millis(500), "{took:?}");
        assert!(took < Duration::from_secs(2), "{took:?}");
    }
}

#[test]
fn heads_by_destination() {
    let up = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = up.local_addr().unwrap();
    drop(up);
    let mut snap = snapshot(vec![], vec![upstream(&[up_addr], 0)]);
    snap.listeners[0].proxy_protocol = true;
    let site = |port: u16, head| Site {
        listeners: vec![0],
        destinations: vec![format!("10.96.0.9:{port}")],
        head,
        r#return: Some(ir::ReturnAction {
            status: 200,
            text: "[$http_x_y]".into(),
        }),
        ..Default::default()
    };
    snap.sites = vec![
        site(1, None),
        site(
            2,
            Some(ir::RequestHead {
                underscores: true,
                max_headers: 3,
                ..Default::default()
            }),
        ),
    ];
    let (_, addr) = start(&snap);
    let ask = |port: u16, more: &str| {
        let mut s = client(addr);
        s.write_all(&mesh_header(([10, 96, 0, 9], port), ""))
            .unwrap();
        let req = format!("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nx_y: 1\r\n{more}\r\n");
        s.write_all(req.as_bytes()).unwrap();
        let mut got = String::new();
        s.read_to_string(&mut got).unwrap();
        got
    };
    let got = ask(1, "a: 1\r\n");
    assert!(got.ends_with("[]"), "{got}");
    let got = ask(2, "");
    assert!(got.ends_with("[1]"), "{got}");
    let got = ask(2, "a: 1\r\n");
    assert!(got.starts_with("HTTP/1.1 400"), "{got}");

    snap.sites[1].destinations.clear();
    assert!(proxelo_snapshot::validate(&snap).is_err());
}

/// The sessions of a route share its bandwidth, each way by itself, and a
/// route may answer without its upstream.
#[test]
fn stream_shared_bandwidth_and_direct_response() {
    const N: usize = 25_000;
    // Sends N bytes, or takes as many first when asked with "u".
    let up = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = up.local_addr().unwrap();
    thread::spawn(move || {
        for s in up.incoming() {
            thread::spawn(move || {
                let mut s = s.unwrap();
                let mut b = vec![0; N];
                s.read_exact(&mut b[..1]).unwrap();
                if b[0] == b'u' {
                    s.read_exact(&mut b[1..]).unwrap();
                    s.write_all(b"done").unwrap();
                } else {
                    s.write_all(&b).unwrap();
                }
            });
        }
    });
    let mut snap = snapshot(vec![], vec![upstream(&[up_addr], 0)]);
    let zone = |id: &str| ir::BandwidthZone {
        id: id.into(),
        rate: 20_000,
    };
    snap.bandwidth_zones = vec![zone("up"), zone("down")];
    snap.listeners[0].proxy_protocol = true;
    snap.listeners[0].destination_stream = Some(0);
    let share = |zone, request| ir::SharedBandwidth {
        zone,
        request,
        response: !request,
    };
    snap.streams = vec![ir::Stream {
        routes: vec![
            ir::StreamRoute {
                destinations: vec!["10.96.0.9:1".into()],
                shared_bandwidths: vec![share(0, true), share(1, false)],
                ..Default::default()
            },
            ir::StreamRoute {
                destinations: vec!["10.96.0.9:2".into()],
                direct_response: Some(b"no $service\n".to_vec()),
                ..Default::default()
            },
        ],
        ..Default::default()
    }];
    let (_, addr) = start(&snap);
    let open = |port: u16| {
        let mut s = client(addr);
        s.write_all(&mesh_header(([10, 96, 0, 9], port), ""))
            .unwrap();
        s
    };
    let mut got = Vec::new();
    open(2).read_to_end(&mut got).unwrap();
    assert_eq!(got, b"no $service\n");

    // Two sessions of 25 kB at 20 kB/s, of which the first second's is free.
    for (first, len) in [(b'd', N), (b'u', 4)] {
        let started = std::time::Instant::now();
        thread::scope(|t| {
            for _ in 0..2 {
                t.spawn(|| {
                    let mut s = open(1);
                    let mut b = vec![first; if first == b'u' { N } else { 1 }];
                    s.write_all(&b).unwrap();
                    b.resize(len, 0);
                    s.read_exact(&mut b).unwrap();
                });
            }
        });
        let took = started.elapsed();
        let (least, most) = (Duration::from_millis(1400), Duration::from_secs(4));
        assert!(took >= least && took < most, "{first}: {took:?}");
    }

    let mut bad = snap.clone();
    bad.streams[0].routes[0].shared_bandwidths[0].zone = 2;
    assert!(proxelo_snapshot::validate(&bad).is_err());
    snap.streams[0].routes.remove(0);
    snap.streams[0].udp = true;
    assert!(proxelo_snapshot::validate(&snap).is_err());
}

#[test]
fn stream_proxy_protocol_and_realip() {
    // The upstream answers with the first line it got: the PROXY header the
    // stream sends on, built from the client address realip set.
    let up = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = up.local_addr().unwrap();
    thread::spawn(move || {
        for s in up.incoming() {
            let Ok(mut s) = s else { continue };
            let mut line = Vec::new();
            let mut b = [0u8; 1];
            while s.read_exact(&mut b).is_ok() && b[0] != b'\n' {
                line.push(b[0]);
            }
            let mut rest = [0u8; 4];
            let _ = s.read_exact(&mut rest);
            let _ = s.write_all(&line);
            let _ = s.write_all(b"|");
            let _ = s.write_all(&rest);
        }
    });
    let stream_addr = common::free_addr();
    let mut snap = snapshot(vec![], vec![upstream(&[up_addr], 0)]);
    snap.streams = vec![ir::Stream {
        address: stream_addr.to_string(),
        routes: vec![ir::StreamRoute {
            upstream: 0,
            ..Default::default()
        }],
        proxy_protocol: true,
        accept_proxy_protocol: true,
        proxy_protocol_timeout_ms: 200,
        real_ip_from: vec!["127.0.0.1".into()],
        ..Default::default()
    }];
    start(&snap);

    let mut s = client(stream_addr);
    s.write_all(b"PROXY TCP4 203.0.113.7 198.51.100.2 4000 443\r\nping")
        .unwrap();
    let mut got = Vec::new();
    let _ = s.read_to_end(&mut got);
    let got = String::from_utf8_lossy(&got);
    assert!(
        got.starts_with("PROXY TCP4 203.0.113.7 127.0.0.1 4000 "),
        "{got}"
    );
    assert!(got.ends_with("|ping"), "{got}");

    // No header in time: closed before the upstream is asked.
    let mut s = client(stream_addr);
    let started = std::time::Instant::now();
    let mut got = Vec::new();
    let _ = s.read_to_end(&mut got);
    assert!(
        got.is_empty() && started.elapsed() < Duration::from_secs(2),
        "{got:?}"
    );
}

#[test]
fn alias_limit_except_satisfy() {
    use path_match::Kind::Prefix;
    let root = www();
    // /files/ is served from <www>/docs/ with nginx alias.
    let mut docs = root.join("docs").to_str().unwrap().to_string();
    docs.push('/');
    let alias = |prefix: &str, try_files: Option<ir::TryFiles>| {
        let mut r = route(
            Prefix,
            prefix,
            action::Kind::Static(StaticAction {
                root: docs.clone(),
                index: vec!["index.html".into()],
                alias: prefix.len() as u32,
                try_files,
                ..Default::default()
            }),
        );
        r.id = prefix.into();
        r
    };
    let files = alias("/files/", None);
    let exact = alias(
        "/only/",
        Some(ir::TryFiles {
            files: vec!["$uri".into()],
            fallback: Some(ir::try_files::Fallback::Status(404)),
        }),
    );
    let tried = alias(
        "/tried/",
        Some(ir::TryFiles {
            files: vec!["$uri".into(), "/index.html".into()],
            fallback: Some(ir::try_files::Fallback::Status(404)),
        }),
    );
    // 10.0.0.0/8 or alice:secret, with a 300 ms auth_delay; GET is open.
    let user = ir::BasicAuth {
        realm: "r".into(),
        users: vec![ir::BasicUser {
            name: "alice".into(),
            hash: "{PLAIN}secret".into(),
        }],
    };
    let guarded = ir::Access {
        rules: vec![
            ir::AccessRule {
                allow: true,
                cidr: "10.0.0.0/8".into(),
            },
            ir::AccessRule {
                allow: false,
                cidr: String::new(),
            },
        ],
        basic_auth: Some(user),
        satisfy_any: true,
        auth_delay_ms: 300,
        ..Default::default()
    };
    let mut admin = route(
        Prefix,
        "/admin/",
        action::Kind::Return(ir::ReturnAction {
            status: 200,
            text: "admin".into(),
        }),
    );
    admin.access = Some(ir::Access {
        limit_except: Some(Box::new(ir::LimitExcept {
            methods: vec!["GET".into()],
            access: Some(Box::new(guarded)),
        })),
        ..Default::default()
    });
    let snap = snapshot(vec![files, exact, tried, admin], vec![]);
    let (_, addr) = start(&snap);
    let host = "Host: example.com\r\n";

    let (h, b) = get(addr, &format!("GET /files/ HTTP/1.1\r\n{host}\r\n"));
    assert_eq!((status(&h), &b[..]), (200, &b"docs"[..]), "{h}");
    let (h, b) = get(
        addr,
        &format!("GET /files/index.html HTTP/1.1\r\n{host}\r\n"),
    );
    assert_eq!((status(&h), &b[..]), (200, &b"docs"[..]), "{h}");
    // The file is looked up under the alias, not the prefix: docs/ has no
    // a b.txt.
    let (h, _) = get(
        addr,
        &format!("GET /files/a%20b.txt HTTP/1.1\r\n{host}\r\n"),
    );
    assert_eq!(status(&h), 404, "{h}");
    // try_files names are under the alias directory; the URI keeps the
    // location prefix.
    let (h, b) = get(addr, &format!("GET /tried/nope HTTP/1.1\r\n{host}\r\n"));
    assert_eq!((status(&h), &b[..]), (200, &b"docs"[..]), "{h}");
    // $uri starts with the location prefix, which nginx drops before the
    // alias root.
    let (h, b) = get(
        addr,
        &format!("GET /only/index.html HTTP/1.1\r\n{host}\r\n"),
    );
    assert_eq!((status(&h), &b[..]), (200, &b"docs"[..]), "{h}");

    // limit_except GET: GET and HEAD pass, other methods need the address
    // or the password.
    let (h, _) = get(addr, &format!("GET /admin/ HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 200, "{h}");
    let mut c = client(addr);
    write!(
        c,
        "HEAD /admin/ HTTP/1.1\r\n{host}Connection: close\r\n\r\n"
    )
    .unwrap();
    let (h, _) = read_response_to(&mut c, true);
    assert_eq!(status(&h), 200, "{h}");
    let started = std::time::Instant::now();
    let (h, _) = get(
        addr,
        &format!("POST /admin/ HTTP/1.1\r\n{host}Content-Length: 0\r\n\r\n"),
    );
    assert_eq!(status(&h), 401, "{h}");
    assert!(h.contains("WWW-Authenticate: Basic realm=\"r\"\r\n"), "{h}");
    assert!(
        started.elapsed() >= Duration::from_millis(300),
        "{:?}",
        started.elapsed()
    );
    // satisfy any: the password alone is enough though the address is
    // denied, and no challenge is sent.
    let started = std::time::Instant::now();
    let (h, b) = get(
        addr,
        &format!(
            "POST /admin/ HTTP/1.1\r\n{host}Authorization: Basic YWxpY2U6c2VjcmV0\r\nContent-Length: 0\r\n\r\n"
        ),
    );
    assert_eq!((status(&h), &b[..]), (200, &b"admin"[..]), "{h}");
    assert!(!h.contains("WWW-Authenticate"), "{h}");
    assert!(
        started.elapsed() < Duration::from_millis(300),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn access_log_condition_and_escape() {
    let dir = std::env::temp_dir().join(format!("pxlog-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = |n: &str| dir.join(n).to_string_lossy().into_owned();
    let text = |s: &str| {
        action::Kind::Return(ir::ReturnAction {
            status: 200,
            text: s.into(),
        })
    };
    let with_log = |p: &str, log: u32| Route {
        access_log: Some(log),
        ..route(path_match::Kind::Prefix, p, text("ok"))
    };
    let mut snap = snapshot(
        vec![
            with_log("/if/", 0),
            with_log("/raw/", 1),
            with_log("/expr/", 2),
        ],
        vec![],
    );
    snap.access_logs = vec![
        ir::AccessLog {
            path: path("if.log"),
            format: "$uri $arg_v".into(),
            condition: "$arg_log".into(),
            ..Default::default()
        },
        ir::AccessLog {
            path: path("raw.log"),
            format: "$arg_v|$arg_none".into(),
            escape_none: true,
            ..Default::default()
        },
        ir::AccessLog {
            path: path("expr.log"),
            format: "$uri".into(),
            expr: r#"response.code == 200 && response.size == 2 && request.query["v"] == "x""#
                .into(),
            ..Default::default()
        },
    ];
    let (_server, addr) = start(&snap);
    for t in [
        "/if/a?log=1&v=x",
        "/if/b?log=0",
        "/if/c",
        "/if/d?log=yes",
        "/raw/a?v=\"q\"",
        "/expr/none",
        "/expr/other?v=y",
        "/expr/a?v=x",
    ] {
        let (head, _) = get(
            addr,
            &format!("GET {t} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"),
        );
        assert_eq!(status(&head), 200, "{t}: {head}");
    }
    // The writer thread appends asynchronously.
    let read = |n: &str| {
        for _ in 0..50 {
            if let Ok(s) = std::fs::read_to_string(dir.join(n))
                && s.lines().count() >= 1
                && (n != "if.log" || s.lines().count() >= 2)
            {
                return s;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("{n} not written");
    };
    // if=: "" and "0" are not logged. Lines from different workers may
    // arrive in either order.
    let mut lines: Vec<String> = read("if.log").lines().map(String::from).collect();
    lines.sort();
    assert_eq!(lines, ["/if/a x", "/if/d -"]);
    // escape=none: the value as it is; an empty one is still "-".
    assert_eq!(read("raw.log"), "\"q\"|-\n");
    // expr: neither false nor failing, as for a missing key, is logged.
    assert_eq!(read("expr.log"), "/expr/a\n");
    let _ = std::fs::remove_dir_all(&dir);
}

/// lingering_close and reset_timedout_connection: how the connection ends
/// after a response the client was still sending to.
#[test]
fn closing_connections() {
    use path_match::Kind::Prefix;
    let ret = |path: &str, status: u32, http: ir::Http| {
        let mut r = route(
            Prefix,
            path,
            action::Kind::Return(ir::ReturnAction {
                status,
                text: "no".into(),
            }),
        );
        r.http = Some(http);
        r
    };
    let routes = vec![
        ret("/linger/", 403, ir::Http::default()),
        ret(
            "/off/",
            403,
            ir::Http {
                lingering_close: ir::LingeringClose::Off as i32,
                ..Default::default()
            },
        ),
        ret(
            "/short/",
            403,
            ir::Http {
                lingering_timeout_ms: 1000,
                ..Default::default()
            },
        ),
        ret(
            "/reset/",
            444,
            ir::Http {
                reset_timedout_connection: true,
                ..Default::default()
            },
        ),
        ret("/close/", 444, ir::Http::default()),
    ];
    let (_, addr) = start(&snapshot(routes, vec![]));
    // A 403 to a request whose 1 MB body was not read: the connection
    // closes, so the rest of the body must be drained, not refused.
    let big = |path: &str| {
        let mut s = client(addr);
        let head = format!(
            "POST {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nContent-Length: 1048576\r\n\r\n"
        );
        s.write_all(head.as_bytes()).unwrap();
        s
    };
    // Lingering: the server keeps reading, so the whole body goes out and
    // the response arrives intact; the close is a FIN.
    let mut s = big("/linger/");
    s.write_all(&vec![b'x'; 1 << 20]).unwrap();
    let (head, body) = read_response(&mut s);
    assert_eq!(status(&head), 403);
    assert_eq!(body, b"no");
    assert!(head.contains("Connection: close"), "{head}");
    let mut rest = Vec::new();
    assert_eq!(s.read_to_end(&mut rest).unwrap(), 0);

    // lingering_timeout: data keeps being read while it comes; a client
    // quiet for longer is let go, and what it sends then is refused.
    let mut s = big("/short/");
    let (head, _) = read_response(&mut s);
    assert_eq!(status(&head), 403);
    for _ in 0..5 {
        thread::sleep(Duration::from_millis(250));
        s.write_all(&[b'x'; 16384]).unwrap();
    }
    thread::sleep(Duration::from_millis(2000));
    let refused = (0..64).try_for_each(|_| s.write_all(&[b'x'; 16384]));
    let read = s.read(&mut [0u8; 16]);
    assert!(
        refused.is_err() || read.is_err(),
        "expected a reset: {refused:?} {read:?}"
    );

    // Off: the socket closes with data unread, which the system answers
    // with a reset.
    let mut s = big("/off/");
    let (head, _) = read_response(&mut s);
    assert_eq!(status(&head), 403);
    thread::sleep(Duration::from_millis(100));
    let sent = (0..64).try_for_each(|_| s.write_all(&[b'x'; 16384]));
    let read = s.read(&mut [0u8; 16]);
    assert!(
        sent.is_err() || read.is_err(),
        "expected a reset: {sent:?} {read:?}"
    );

    // 444 with reset_timedout_connection: a reset, not an EOF.
    let mut s = client(addr);
    s.write_all(b"GET /reset/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .unwrap();
    let e = s.read(&mut [0u8; 16]).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset);
    // Without it: a plain close.
    let mut s = client(addr);
    s.write_all(b"GET /close/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .unwrap();
    assert_eq!(s.read(&mut [0u8; 16]).unwrap(), 0);
}

#[test]
fn invalid_referer() {
    use path_match::Kind::Prefix;
    let mut r = route(
        Prefix,
        "/img/",
        action::Kind::Return(ir::ReturnAction {
            status: 200,
            text: "[$invalid_referer]".into(),
        }),
    );
    r.http = Some(ir::Http {
        valid_referers: Some(ir::Referers {
            none: true,
            hosts: vec!["*.example.com".into()],
            ..Default::default()
        }),
        ..Default::default()
    });
    let open = route(
        Prefix,
        "/",
        action::Kind::Return(ir::ReturnAction {
            status: 200,
            text: "[$invalid_referer]".into(),
        }),
    );
    let (_, addr) = start(&snapshot(vec![r, open], vec![]));
    let ask = |path: &str, referer: Option<&str>| {
        let extra = referer.map_or(String::new(), |r| format!("Referer: {r}\r\n"));
        let (head, body) = get(
            addr,
            &format!(
                "GET {path} HTTP/1.1\r\nHost: example.com\r\n{extra}Connection: close\r\n\r\n"
            ),
        );
        assert_eq!(status(&head), 200);
        String::from_utf8(body).unwrap()
    };
    assert_eq!(ask("/img/a", None), "[]");
    assert_eq!(ask("/img/a", Some("https://www.example.com/page")), "[]");
    assert_eq!(ask("/img/a", Some("http://evil.com/")), "[1]");
    assert_eq!(ask("/img/a", Some("example.com")), "[1]");
    // Without valid_referers every request is valid.
    assert_eq!(ask("/other", Some("http://evil.com/")), "[]");
}

#[test]
fn response_trailers() {
    use path_match::Kind::Prefix;
    let tv = |name: &str, value: &str, always: bool| ir::HeaderValue {
        name: name.into(),
        value: value.into(),
        always,
        ..Default::default()
    };
    let ret = |path: &str, status: u32, text: &str| {
        route(
            Prefix,
            path,
            action::Kind::Return(ir::ReturnAction {
                status,
                text: text.into(),
            }),
        )
    };
    let (up, _) = scripted(|_, s| {
        let _ = s.write_all(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n\
              2\r\nhi\r\n0\r\nX-Up: up\r\nX-Hidden: h\r\nDate: d\r\n\r\n",
        );
    });
    let (fixed, _) = scripted(|_, s| {
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    });
    let mut r = ret("/ret/", 200, "hello");
    r.response_trailers = vec![tv("X-T", "$uri", false), tv("X-E", "", false)];
    let mut not_found = ret("/nf/", 404, "nope");
    not_found.response_trailers = vec![tv("X-T", "t", false)];
    let mut always = ret("/always/", 404, "nope");
    always.response_trailers = vec![tv("X-A", "a", true), tv("X-T", "t", false)];
    let mut plain = route(Prefix, "/p/", proxy(0));
    plain.response_trailers = vec![tv("X-Own", "own", false)];
    let mut passed = route(
        Prefix,
        "/pt/",
        action::Kind::Proxy(ProxyAction {
            upstream: 0,
            pass_trailers: true,
            hide_headers: vec!["X-Hidden".into()],
            ..Default::default()
        }),
    );
    passed.response_trailers = vec![tv("X-Own", "own", false)];
    let relay = route(
        Prefix,
        "/relay/",
        action::Kind::Proxy(ProxyAction {
            upstream: 0,
            ..Default::default()
        }),
    );
    let mut length = route(Prefix, "/len/", proxy(1));
    length.response_trailers = vec![tv("X-L", "l", false)];
    let root = std::env::temp_dir().join(format!("proxelo-trailers-{}", std::process::id()));
    std::fs::create_dir_all(root.join("f/d")).unwrap();
    std::fs::write(root.join("f/a.txt"), "file").unwrap();
    let mut file = route(Prefix, "/f/", static_root(&root));
    file.response_trailers = vec![tv("X-F", "f", false)];
    let snap = snapshot(
        vec![r, not_found, always, plain, passed, relay, length, file],
        vec![upstream(&[up], 0), upstream(&[fixed], 0)],
    );
    let (_, addr) = start(&snap);
    let raw = |req: &str| {
        let mut s = client(addr);
        s.write_all(req.as_bytes()).unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        let (head, body) = out.split_once("\r\n\r\n").unwrap();
        (head.to_owned(), body.to_owned())
    };
    let get11 = |path: &str| {
        raw(&format!(
            "GET {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
        ))
    };

    // A return gets chunked, without Content-Length, ending in the trailer;
    // the empty value is left out.
    let (head, body) = get11("/ret/a");
    assert!(head.contains("Transfer-Encoding: chunked"), "{head}");
    assert!(!head.contains("Content-Length"), "{head}");
    assert_eq!(body, "5\r\nhello\r\n0\r\nX-T: /ret/a\r\n\r\n");
    // Not for a 404 without `always`: its framing stays.
    let (head, body) = get11("/nf/");
    assert!(head.contains("Content-Length: 4"), "{head}");
    assert_eq!(body, "nope");
    let (_, body) = get11("/always/");
    assert_eq!(body, "4\r\nnope\r\n0\r\nX-A: a\r\n\r\n");
    // HTTP/1.0 and HEAD get none.
    let (head, body) = raw("GET /ret/a HTTP/1.0\r\nHost: example.com\r\n\r\n");
    assert!(head.contains("Content-Length: 5"), "{head}");
    assert_eq!(body, "hello");
    let (head, body) =
        raw("HEAD /ret/a HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n");
    assert!(head.contains("Content-Length: 5"), "{head}");
    assert_eq!(body, "");

    // Upstream trailers are dropped unless passed; add_trailer's follow.
    let (_, body) = get11("/p/");
    assert_eq!(body, "2\r\nhi\r\n0\r\nX-Own: own\r\n\r\n");
    let (_, body) = get11("/relay/");
    assert_eq!(body, "2\r\nhi\r\n0\r\n\r\n");
    // Passed less the hidden ones and nginx's own (Date).
    let (_, body) = get11("/pt/");
    assert_eq!(body, "2\r\nhi\r\n0\r\nX-Up: up\r\nX-Own: own\r\n\r\n");
    // A body of known length is reframed for the trailer.
    let (head, body) = get11("/len/");
    assert!(head.contains("Transfer-Encoding: chunked"), "{head}");
    assert!(!head.contains("Content-Length"), "{head}");
    assert_eq!(body, "2\r\nok\r\n0\r\nX-L: l\r\n\r\n");
    // A file goes whole and chunked, its Range ignored as nginx's range
    // filter does without a length.
    let (head, body) = raw(
        "GET /f/a.txt HTTP/1.1\r\nHost: example.com\r\nRange: bytes=0-1\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status(&head), 200, "{head}");
    assert!(!head.contains("Accept-Ranges"), "{head}");
    assert_eq!(body, "4\r\nfile\r\n0\r\nX-F: f\r\n\r\n");
    // A directory redirect is a 301, which has trailers too.
    let (head, body) = get11("/f/d");
    assert_eq!(status(&head), 301, "{head}");
    assert!(body.ends_with("0\r\nX-F: f\r\n\r\n"), "{body}");
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn disable_symlinks() {
    use ir::disable_symlinks::Mode;
    use path_match::Kind::Prefix;
    use std::os::unix::fs::symlink;
    // Canonical: the temp directory itself may be under a link.
    let base = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("proxelo-symlinks-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let tree = base.join("tree");
    // Under each location prefix: a file, a link to it, a link to the
    // directory, and an index that is a link.
    for p in ["on", "from", "owner", "open"] {
        let d = tree.join(p);
        std::fs::create_dir_all(d.join("real")).unwrap();
        std::fs::create_dir_all(d.join("ix")).unwrap();
        std::fs::write(d.join("real/f.txt"), "file").unwrap();
        symlink(d.join("real/f.txt"), d.join("real/l.txt")).unwrap();
        symlink(d.join("real"), d.join("dir")).unwrap();
        symlink(d.join("real/f.txt"), d.join("ix/index.html")).unwrap();
        std::fs::write(d.join("ix/index.txt"), "second").unwrap();
    }
    // The roots go through a link, which from=$document_root leaves
    // unchecked.
    let root = base.join("root");
    symlink(&tree, &root).unwrap();
    // index.html is a link; index.txt is not.
    let files = || {
        action::Kind::Static(StaticAction {
            root: root.to_str().unwrap().into(),
            index: vec!["index.html".into(), "index.txt".into()],
            ..Default::default()
        })
    };
    let with = |path: &str, mode: Mode, from: &str| {
        let mut r = route(Prefix, path, files());
        r.http = Some(ir::Http {
            disable_symlinks: Some(ir::DisableSymlinks {
                mode: mode as i32,
                from: from.into(),
            }),
            ..Default::default()
        });
        r
    };
    let routes = vec![
        with("/on/", Mode::On, ""),
        with("/from/", Mode::On, "$document_root"),
        with("/owner/", Mode::IfNotOwner, ""),
        route(Prefix, "/open/", files()),
    ];
    let (_, addr) = start(&snapshot(routes, vec![]));
    let ask = |path: &str| {
        let (head, body) = get(
            addr,
            &format!("GET {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"),
        );
        let st = status(&head);
        (
            st,
            if st == 200 {
                String::from_utf8(body).unwrap()
            } else {
                String::new()
            },
        )
    };
    let ok = (200, "file".to_owned());
    // Off: links are followed.
    assert_eq!(ask("/open/dir/f.txt"), ok);
    assert_eq!(ask("/open/real/l.txt"), ok);
    assert_eq!(ask("/open/ix/"), ok);
    // On: the link to the root is refused already.
    assert_eq!(ask("/on/real/f.txt").0, 403);
    // from=$document_root: the root is not checked, what is below it is.
    assert_eq!(ask("/from/real/f.txt"), ok);
    assert_eq!(ask("/from/dir/f.txt").0, 403);
    assert_eq!(ask("/from/real/l.txt").0, 403);
    assert_eq!(ask("/from/real/none").0, 404);
    assert_eq!(ask("/from/ix/").0, 403);
    // A refused index stops the search, as in nginx.
    assert_eq!(ask("/from/ix/").0, 403);
    // if_not_owner: links to files of the same owner are followed.
    assert_eq!(ask("/owner/dir/l.txt"), ok);
    std::fs::remove_dir_all(&base).unwrap();
}

#[test]
fn empty_gif_secure_link_msie_refresh_memcached_gzip() {
    use base64::Engine;
    use path_match::Kind::Prefix;
    let ret = |path: &str, status: u32, text: &str| {
        route(
            Prefix,
            path,
            action::Kind::Return(ir::ReturnAction {
                status,
                text: text.into(),
            }),
        )
    };
    let gif = route(
        Prefix,
        "/gif",
        action::Kind::EmptyGif(ir::EmptyGifAction {}),
    );
    let mut link = ret("/s/", 200, "[$secure_link][$secure_link_expires]");
    link.http = Some(ir::Http {
        secure_link: Some(ir::SecureLink {
            link: "$arg_md5,$arg_e".into(),
            md5: "$arg_e$uri k".into(),
            ..Default::default()
        }),
        ..Default::default()
    });
    let mut secret = ret("/p/", 200, "[$secure_link]");
    secret.http = Some(ir::Http {
        secure_link: Some(ir::SecureLink {
            secret: "k".into(),
            ..Default::default()
        }),
        ..Default::default()
    });
    let mut refresh = ret("/r", 302, "/to?a=\"b c\"");
    refresh.http = Some(ir::Http {
        msie_refresh: true,
        ..Default::default()
    });
    // Other redirects are not refreshed.
    let mut other = ret("/o", 307, "/to");
    other.http = refresh.http.clone();
    let plain = ret("/n", 302, "/to");
    let mc = |path: &str, flag: u32| {
        route(
            Prefix,
            path,
            action::Kind::Memcached(ir::MemcachedAction {
                proxy: Some(ProxyAction {
                    upstream: 0,
                    ..Default::default()
                }),
                key: "k".into(),
                gzip_flag: flag,
            }),
        )
    };
    let up = canned(b"VALUE k 6 2\r\nhi\r\nEND\r\n");
    let (_, addr) = start(&snapshot(
        vec![
            gif,
            link,
            secret,
            refresh,
            other,
            plain,
            mc("/mc", 2),
            mc("/m0", 0),
        ],
        vec![upstream(&[up], 0)],
    ));
    let ask = |method: &str, path: &str, extra: &str| {
        get(
            addr,
            &format!(
                "{method} {path} HTTP/1.1\r\nHost: example.com\r\n{extra}Connection: close\r\n\r\n"
            ),
        )
    };

    // empty_gif and nginx's conditional handling of it.
    let (head, body) = ask("GET", "/gif", "");
    assert_eq!(status(&head), 200, "{head}");
    assert!(head.contains("Content-Type: image/gif\r\n"), "{head}");
    assert!(
        head.contains("Last-Modified: Mon, 28 Sep 1970 06:00:00 GMT\r\n"),
        "{head}"
    );
    assert_eq!(body.len(), 43);
    assert_eq!(&body[..6], b"GIF89a");
    let lm = "If-Modified-Since: Mon, 28 Sep 1970 06:00:00 GMT\r\n";
    let (head, body) = ask("GET", "/gif", lm);
    assert_eq!(status(&head), 304, "{head}");
    assert!(body.is_empty() && !head.contains("Content-Type"), "{head}");
    let (head, _) = ask("GET", "/gif", "If-None-Match: *\r\n");
    assert_eq!(status(&head), 304, "{head}");
    let (head, _) = ask("GET", "/gif", "If-None-Match: \"x\"\r\n");
    assert_eq!(status(&head), 200, "{head}");
    let (head, _) = ask("GET", "/gif", "If-Match: \"x\"\r\n");
    assert_eq!(status(&head), 412, "{head}");
    let (head, _) = ask(
        "GET",
        "/gif",
        "If-Unmodified-Since: Fri, 02 Jan 1970 00:00:00 GMT\r\n",
    );
    assert_eq!(status(&head), 412, "{head}");
    let ius = "If-Unmodified-Since: Mon, 28 Sep 1970 06:00:00 GMT\r\n";
    assert_eq!(status(&ask("GET", "/gif", ius).0), 200);
    let (head, body) = ask("HEAD", "/gif", "");
    assert!(status(&head) == 200 && head.contains("Content-Length: 43\r\n") && body.is_empty());
    let (head, _) = ask("POST", "/gif", "Content-Length: 0\r\n");
    assert_eq!(status(&head), 405, "{head}");

    // secure_link with md5 and expires.
    let md5 = |s: &str| {
        let d = openssl::hash::hash(openssl::hash::MessageDigest::md5(), s.as_bytes()).unwrap();
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(d)
    };
    let body = |path: &str| String::from_utf8(ask("GET", path, "").1).unwrap();
    let future = "4102444800";
    let good = md5(&format!("{future}/s/x k"));
    assert_eq!(
        body(&format!("/s/x?md5={good}&e={future}")),
        format!("[1][{future}]")
    );
    let past = md5("1000/s/x k");
    assert_eq!(body(&format!("/s/x?md5={past}&e=1000")), "[0][1000]");
    // A wrong hash: empty, though the expires part is still set.
    assert_eq!(
        body(&format!("/s/y?md5={good}&e={future}")),
        format!("[][{future}]")
    );
    assert_eq!(body(&format!("/s/x?md5={good}&e=0")), "[][]");
    assert_eq!(
        body(&format!("/s/x?md5=!!&e={future}")),
        format!("[][{future}]")
    );
    // Without expires the link does not expire.
    let plain_md5 = md5("/s/x k");
    let (_, b) = get(
        addr,
        &format!("GET /s/x?md5={plain_md5} HTTP/1.1\r\nHost: e\r\nConnection: close\r\n\r\n"),
    );
    // $arg_md5,$arg_e is "<md5>," with an empty expires: not a number.
    assert_eq!(String::from_utf8(b).unwrap(), "[][]");

    // secure_link_secret.
    let hex: String = openssl::hash::hash(openssl::hash::MessageDigest::md5(), b"a/b.txtk")
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(body(&format!("/p/{hex}/a/b.txt")), "[a/b.txt]");
    assert_eq!(body(&format!("/p/{hex}/a/c.txt")), "[]");

    // msie_refresh: MSIE gets a 200 page that refreshes, escaped.
    let msie = "User-Agent: Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)\r\n";
    let (head, b) = ask("GET", "/r", msie);
    assert_eq!(status(&head), 200, "{head}");
    assert!(!head.contains("Location"), "{head}");
    assert!(head.contains("Content-Type: text/html\r\n"), "{head}");
    assert_eq!(
        String::from_utf8(b).unwrap(),
        "<html><head><meta http-equiv=\"Refresh\" content=\"0; URL=/to?a=%22b%20c%22\"></head><body></body></html>\r\n"
    );
    let (head, _) = ask("GET", "/r", "User-Agent: Mozilla/5.0 Gecko/20100101\r\n");
    assert_eq!(status(&head), 302, "{head}");
    // Opera claiming MSIE is not MSIE; without msie_refresh MSIE is
    // redirected.
    let (head, _) = ask("GET", "/r", "User-Agent: Opera/9 (MSIE 6.0)\r\n");
    assert_eq!(status(&head), 302, "{head}");
    let (head, _) = ask("GET", "/n", msie);
    assert_eq!(status(&head), 302, "{head}");
    let (head, _) = ask("GET", "/o", msie);
    assert_eq!(status(&head), 307, "{head}");

    // memcached_gzip_flag: flags 6 share bit 2.
    let (head, b) = ask("GET", "/mc", "");
    assert_eq!(status(&head), 200, "{head}");
    assert!(head.contains("Content-Encoding: gzip\r\n"), "{head}");
    assert_eq!(b, b"hi");
    let (head, _) = ask("GET", "/m0", "");
    assert!(
        status(&head) == 200 && !head.contains("Content-Encoding"),
        "{head}"
    );
}

#[test]
fn upstream_store() {
    use std::os::unix::fs::PermissionsExt;
    let (up, _) = scripted(|req, s| {
        let path = req.split(' ').nth(1).unwrap_or("").to_owned();
        let lm = "Last-Modified: Sun, 06 Nov 1994 08:49:37 GMT\r\n";
        let reply = match path.as_str() {
            "/s/a/b/full" => format!("HTTP/1.1 200 OK\r\n{lm}Content-Length: 5\r\n\r\nhello"),
            "/s/chunk" => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n".into(),
            "/s/miss" => "HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nnope".into(),
            "/s/short" => "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc".into(),
            "/s/close" => "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nuntil-close".into(),
            "/s/slow" => {
                // The client is gone before the large body comes.
                let body = vec![b'x'; 4 << 20];
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                thread::sleep(Duration::from_millis(300));
                let _ = s.write_all(&body);
                return;
            }
            _ => "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nhead".into(),
        };
        let _ = s.write_all(reply.as_bytes());
    });
    let root = std::env::temp_dir().join(format!("proxelo-store-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let stored = route(
        path_match::Kind::Prefix,
        "/s/",
        action::Kind::Proxy(ProxyAction {
            upstream: 0,
            store: Some(ir::UpstreamStore {
                path: format!("{}$uri", root.display()),
                access: 0o640,
            }),
            ..Default::default()
        }),
    );
    let (_, addr) = start(&snapshot(vec![stored], vec![upstream(&[up], 0)]));
    let get = |method: &str, path: &str| {
        let mut s = client(addr);
        write!(
            s,
            "{method} {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    };
    let file = |p: &str| std::fs::read(root.join(p)).ok();

    assert!(get("GET", "/s/a/b/full").ends_with("\r\n\r\nhello"));
    assert_eq!(file("s/a/b/full").as_deref(), Some(&b"hello"[..]));
    let m = std::fs::metadata(root.join("s/a/b/full")).unwrap();
    assert_eq!(m.permissions().mode() & 0o777, 0o640);
    assert_eq!(
        m.modified().unwrap(),
        std::time::UNIX_EPOCH + Duration::from_secs(784_111_777)
    );
    // Created directories get x where r is set.
    let d = std::fs::metadata(root.join("s/a/b")).unwrap();
    assert_eq!(d.permissions().mode() & 0o777, 0o750);

    // The decoded body of a chunked response.
    assert!(get("GET", "/s/chunk").contains("abc"));
    assert_eq!(file("s/chunk").as_deref(), Some(&b"abcde"[..]));
    // A body ending at close is whole.
    assert!(get("GET", "/s/close").contains("until-close"));
    assert_eq!(file("s/close").as_deref(), Some(&b"until-close"[..]));

    // Not a 200, a truncated body, or a HEAD: nothing is stored.
    assert!(get("GET", "/s/miss").starts_with("HTTP/1.1 404"));
    let _ = get("GET", "/s/short");
    let _ = get("HEAD", "/s/head");
    assert_eq!(file("s/miss"), None);
    assert_eq!(file("s/short"), None);
    assert_eq!(file("s/head"), None);

    // The response is read to its end after the client went away.
    {
        let mut s = client(addr);
        s.write_all(b"GET /s/slow HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .unwrap();
    }
    let mut waited = 0;
    while file("s/slow").is_none() && waited < 100 {
        thread::sleep(Duration::from_millis(50));
        waited += 1;
    }
    assert_eq!(file("s/slow").map(|f| f.len()), Some(4 << 20));
    // No temporary file is left.
    let left = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(&format!("proxelo-store-{}-", std::process::id()))
        })
        .count();
    assert_eq!(left, 0);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn body_in_file_and_early_read() {
    use path_match::Kind::Prefix;
    let (up, seen) = scripted(|_, s| {
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    });
    let in_file = |path: &str, mode: ir::BodyInFile| {
        let mut r = route(Prefix, path, proxy(0));
        r.request_headers = Some(ir::HeaderOps {
            set: vec![ir::HeaderValue {
                name: "X-File".into(),
                value: "[$request_body_file]".into(),
                ..Default::default()
            }],
            ..Default::default()
        });
        r.http = Some(ir::Http {
            max_body: 1 << 20,
            body_in_file: mode.into(),
            ..Default::default()
        });
        r
    };
    let ret = route(
        Prefix,
        "/ret/",
        action::Kind::Return(ir::ReturnAction {
            status: 200,
            text: "[$request_body]".into(),
        }),
    );
    let mut snap = snapshot(
        vec![
            in_file("/keep/", ir::BodyInFile::On),
            in_file("/clean/", ir::BodyInFile::Clean),
            in_file("/plain/", ir::BodyInFile::Unspecified),
            ret,
        ],
        vec![upstream(&[up], 0)],
    );
    snap.sites[0].body_early_read = vec!["$http_x_early".into()];
    snap.sites[0].http = Some(ir::Http {
        max_body: 100,
        ..Default::default()
    });
    let (_, addr) = start(&snap);
    let post = |path: &str, extra: &str, body: &str| {
        let mut s = client(addr);
        write!(
            s,
            "POST {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n{extra}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    };
    let file_seen = || -> String {
        let req = seen.recv_timeout(Duration::from_secs(5)).unwrap();
        let line = req
            .lines()
            .find_map(|l| {
                l.strip_prefix("X-File: ")
                    .or_else(|| l.strip_prefix("x-file: "))
            })
            .unwrap_or("")
            .to_owned();
        line.trim_matches(['[', ']']).to_owned()
    };

    // client_body_in_file_only on: the file stays, holding the body.
    assert!(post("/keep/a", "", "hello").starts_with("HTTP/1.1 200"));
    let kept = file_seen();
    assert!(!kept.is_empty());
    assert_eq!(std::fs::read(&kept).unwrap(), b"hello");
    std::fs::remove_file(&kept).unwrap();
    // An empty body has a file too.
    assert!(post("/keep/e", "", "").starts_with("HTTP/1.1 200"));
    let empty = file_seen();
    assert_eq!(std::fs::read(&empty).unwrap(), b"");
    std::fs::remove_file(&empty).unwrap();
    // clean: removed when the request ends.
    assert!(post("/clean/a", "", "hello").starts_with("HTTP/1.1 200"));
    let cleaned = file_seen();
    assert!(!cleaned.is_empty());
    let mut gone = false;
    for _ in 0..50 {
        if !std::path::Path::new(&cleaned).exists() {
            gone = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(gone, "{cleaned} left");
    // Also while the connection stays open for another request.
    let mut ka = client(addr);
    ka.write_all(b"POST /clean/k HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello")
        .unwrap();
    let (head, _) = read_response(&mut ka);
    assert_eq!(status(&head), 200);
    let open_file = file_seen();
    let mut gone = false;
    for _ in 0..50 {
        if !std::path::Path::new(&open_file).exists() {
            gone = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(gone, "{open_file} left on a kept-alive connection");
    drop(ka);
    // Off: no file.
    assert!(post("/plain/a", "", "hello").starts_with("HTTP/1.1 200"));
    assert_eq!(file_seen(), "");

    // client_body_early_read: $request_body is set before the route
    // reads anything; without the predicate a return never reads it.
    let early = post("/ret/", "X-Early: 1\r\n", "early body");
    assert!(early.ends_with("\r\n\r\n[early body]"), "{early}");
    let late = post("/ret/", "X-Early: 0\r\n", "early body");
    assert!(late.ends_with("\r\n\r\n[]"), "{late}");
    // The site's max_body_size applies before any route.
    let big = "x".repeat(200);
    assert!(post("/keep/b", "X-Early: yes\r\n", &big).starts_with("HTTP/1.1 413"));
    // Without the early read the route's limit applies.
    assert!(post("/keep/b", "", &big).starts_with("HTTP/1.1 200"));
    let big_file = file_seen();
    let _ = std::fs::remove_file(big_file);
}

#[test]
fn early_hints() {
    use path_match::Kind::Prefix;
    let (up, _) = scripted(|_, s| {
        let _ = s.write_all(
            b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\nX-Pad: p\r\nX-Hide: h\r\n\r\n\
              HTTP/1.1 103 Early Hints\r\nX-Pad: only\r\n\r\n\
              HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        );
    });
    let mut hinted = route(
        Prefix,
        "/h/",
        action::Kind::Proxy(ProxyAction {
            upstream: 0,
            hide_headers: vec!["x-hide".into()],
            ..Default::default()
        }),
    );
    hinted.http = Some(ir::Http {
        // $http2 is empty here, so the header decides.
        early_hints: vec!["$http2".into(), "$http_x_hints".into()],
        ..Default::default()
    });
    let snap = snapshot(
        vec![hinted, route(Prefix, "/plain/", proxy(0))],
        vec![upstream(&[up], 0)],
    );
    let (_, addr) = start(&snap);
    let get = |req: &str| {
        let mut s = client(addr);
        s.write_all(req.as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    };
    let req = |path: &str, version: &str, hints: &str| {
        format!(
            "GET {path} {version}\r\nHost: example.com\r\nConnection: close\r\nX-Hints: {hints}\r\n\r\n"
        )
    };
    // Hidden headers are dropped, and a 103 with nothing left is not sent.
    let r = get(&req("/h/a", "HTTP/1.1", "1"));
    assert!(
        r.starts_with(
            "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\n"
        ),
        "{r}"
    );
    assert_eq!(r.matches("103").count(), 1, "{r}");
    // The predicate is false: the 103 is dropped.
    assert!(get(&req("/h/a", "HTTP/1.1", "0")).starts_with("HTTP/1.1 200"));
    // Not for HTTP/1.0, nor without early_hints.
    assert!(get(&req("/h/a", "HTTP/1.0", "1")).starts_with("HTTP/1.1 200"));
    assert!(get(&req("/plain/a", "HTTP/1.1", "1")).starts_with("HTTP/1.1 200"));
}

/// nginx post_action: once the response is done the request is made again
/// for the post action's URI or named route, and its answer goes nowhere.
#[test]
fn post_action() {
    use path_match::Kind::Prefix;
    let (up, seen) = scripted(|req, s| {
        let body = if req.starts_with("POST /main") {
            "main"
        } else {
            "post"
        };
        let _ = write!(
            s,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
    });
    let to = |t| Some(ir::PostAction { target: Some(t) });
    let mut main = route(Prefix, "/main", proxy(0));
    main.post_action = to(ir::post_action::Target::Uri("/after".into()));
    let mut named = route(Prefix, "/named", proxy(0));
    named.post_action = to(ir::post_action::Target::Named(0));
    let mut closed = route(
        Prefix,
        "/closed",
        action::Kind::Return(ir::ReturnAction {
            status: 444,
            ..Default::default()
        }),
    );
    closed.post_action = to(ir::post_action::Target::Uri("/after".into()));
    // The post action's own post action is not followed.
    let mut after = route(Prefix, "/after", proxy(0));
    after.post_action = to(ir::post_action::Target::Uri("/again".into()));
    // The named route has an upstream of its own.
    let (other, named_seen) = scripted(|_, s| {
        let _ = s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n");
    });
    let mut snap = snapshot(
        vec![
            main,
            named,
            closed,
            after,
            route(Prefix, "/again", proxy(0)),
        ],
        vec![upstream(&[up], 0), upstream(&[other], 0)],
    );
    snap.sites[0].named_routes = vec![Route {
        action: Some(Action {
            kind: Some(proxy(1)),
        }),
        ..Default::default()
    }];
    snap.sites[0].post_action = to(ir::post_action::Target::Uri("/again".into()));
    let (_, addr) = start(&snap);
    let send = |req: &str| {
        let mut s = client(addr);
        s.write_all(req.as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    };
    let next = || {
        seen.recv_timeout(Duration::from_secs(2))
            .map(|r| r.lines().next().unwrap_or("").to_owned())
            .unwrap_or_default()
    };
    let r = send(
        "POST /main?a=1 HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi",
    );
    assert!(r.ends_with("\r\n\r\nmain"), "{r}");
    assert_eq!(next(), "POST /main?a=1 HTTP/1.1");
    // The method and the body go along, the arguments do not.
    let req = seen.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(req.starts_with("POST /after HTTP/1.1\r\n"), "{req}");
    assert!(req.ends_with("\r\n\r\nhi"), "{req}");
    assert_eq!(seen.recv_timeout(Duration::from_millis(300)).ok(), None);
    // A named route keeps the URI and arguments.
    send("GET /named/x?b=2 HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n");
    assert_eq!(next(), "GET /named/x?b=2 HTTP/1.1");
    let req = named_seen.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(req.starts_with("GET /named/x?b=2 HTTP/1.1\r\n"), "{req}");
    // Not after return 444.
    send("GET /closed HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n");
    assert_eq!(seen.recv_timeout(Duration::from_millis(300)).ok(), None);
    // Without a route the site's applies.
    let r = send("GET /nowhere HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n");
    assert!(r.starts_with("HTTP/1.1 404"), "{r}");
    assert_eq!(next(), "GET /again HTTP/1.1");
}

/// nginx alias in a regex location: the root, with the location's captures,
/// names the file itself; try_files names are files under it as written.
#[test]
fn alias_regex_captures() {
    use path_match::Kind::Regex;
    let root = www();
    let dir = root.to_str().unwrap();
    let regex = |path: &str, alias: String, try_files: Option<ir::TryFiles>| {
        let mut r = route(
            Regex,
            path,
            action::Kind::Static(StaticAction {
                root: alias,
                index: vec!["index.html".into()],
                alias_regex: true,
                try_files,
                ..Default::default()
            }),
        );
        r.id = path.into();
        r
    };
    let snap = snapshot(
        vec![
            regex("^/img/(.+)$", format!("{dir}/$1"), None),
            regex("^/dir/(\\w+)/$", format!("{dir}/$1/"), None),
            regex(
                "^/t/(.*)$",
                format!("{dir}/$1"),
                Some(ir::TryFiles {
                    files: vec!["/docs/index.html".into()],
                    fallback: Some(ir::try_files::Fallback::Status(404)),
                }),
            ),
            regex(
                "^/fn/(.*)$",
                format!("{dir}/$1"),
                Some(ir::TryFiles {
                    files: vec!["$uri".into()],
                    fallback: Some(ir::try_files::Fallback::Status(418)),
                }),
            ),
        ],
        vec![],
    );
    let (_, addr) = start(&snap);
    let host = "Host: example.com\r\n";
    let (h, b) = get(
        addr,
        &format!("GET /img/docs/index.html HTTP/1.1\r\n{host}\r\n"),
    );
    assert_eq!((status(&h), &b[..]), (200, &b"docs"[..]), "{h}");
    let (h, b) = get(addr, &format!("GET /img/a%20b.txt HTTP/1.1\r\n{host}\r\n"));
    assert_eq!((status(&h), &b[..]), (200, &b"space"[..]), "{h}");
    // The index file is an internal redirect to /dir/docs/index.html,
    // which the location no longer matches, as in nginx.
    let (h, _) = get(addr, &format!("GET /dir/docs/ HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 404, "{h}");
    let (h, _) = get(addr, &format!("GET /img/nope HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 404, "{h}");
    // A try_files name is under the expanded root; the file found is then
    // the URI under the plain root.
    let (h, b) = get(addr, &format!("GET /t/ HTTP/1.1\r\n{host}\r\n"));
    assert_eq!((status(&h), &b[..]), (200, &b"docs"[..]), "{h}");
    // $uri under the expanded root: a file named like the full path.
    let (h, _) = get(addr, &format!("GET /fn/index.html HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 418, "{h}");
}

/// access_log buffer= with flush= holds lines until the flush time; gzip
/// writes gzip members that read back as the lines.
#[test]
fn access_log_buffer_flush_gzip() {
    use std::io::Read;
    let dir = std::env::temp_dir().join(format!("pxlogbuf-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = |n: &str| dir.join(n).to_string_lossy().into_owned();
    let with_log = |p: &str, log: u32| Route {
        access_log: Some(log),
        ..route(
            path_match::Kind::Prefix,
            p,
            action::Kind::Return(ir::ReturnAction {
                status: 200,
                text: "ok".into(),
            }),
        )
    };
    let mut snap = snapshot(vec![with_log("/buf/", 0), with_log("/gz/", 1)], vec![]);
    snap.access_logs = vec![
        ir::AccessLog {
            path: path("buf.log"),
            format: "$uri".into(),
            buffer_size: 4096,
            flush_ms: 600,
            ..Default::default()
        },
        ir::AccessLog {
            path: path("gz.log.gz"),
            format: "$uri".into(),
            buffer_size: 4096,
            flush_ms: 100,
            gzip_level: 9,
            ..Default::default()
        },
    ];
    let (_server, addr) = start(&snap);
    let started = std::time::Instant::now();
    for t in ["/buf/a", "/buf/b", "/gz/a", "/gz/b"] {
        let (head, _) = get(
            addr,
            &format!("GET {t} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"),
        );
        assert_eq!(status(&head), 200, "{t}: {head}");
    }
    thread::sleep(Duration::from_millis(300));
    // Well inside the flush time nothing was written.
    if started.elapsed() < Duration::from_millis(500) {
        assert_eq!(std::fs::read(dir.join("buf.log")).unwrap_or_default(), b"");
    }
    let mut buf = String::new();
    for _ in 0..100 {
        buf = std::fs::read_to_string(dir.join("buf.log")).unwrap_or_default();
        if !buf.is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    // Workers log in the order requests finish, not the order sent.
    let sorted = |s: &str| {
        let mut l: Vec<&str> = s.lines().collect();
        l.sort_unstable();
        l.join("\n")
    };
    assert_eq!(sorted(&buf), "/buf/a\n/buf/b");
    assert!(started.elapsed() >= Duration::from_millis(600));
    let raw = std::fs::read(dir.join("gz.log.gz")).unwrap();
    assert_eq!(&raw[..2], &[0x1f, 0x8b]);
    let mut out = String::new();
    flate2::read::MultiGzDecoder::new(&raw[..])
        .read_to_string(&mut out)
        .unwrap();
    assert!(out.ends_with('\n'), "{out:?}");
    assert_eq!(sorted(&out), "/gz/a\n/gz/b");
    let _ = std::fs::remove_dir_all(&dir);
}

/// image_filter as nginx 1.31.10 answered: the head it rebuilds, the
/// connection ending after a body it could not take, ranges off, HEAD,
/// 304, error_page and the buffer limit.
#[test]
fn image_filter_like_nginx() {
    use path_match::Kind::Prefix;
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/image");
    let img = |prefix: &str, f: ir::ImageFilter| {
        let mut r = route(
            Prefix,
            prefix,
            action::Kind::Static(StaticAction {
                root: format!("{}/", dir.display()),
                alias: prefix.len() as u32,
                ..Default::default()
            }),
        );
        r.filters = Some(ir::Filters {
            image: Some(f),
            ..Default::default()
        });
        r
    };
    use ir::image_filter::Mode;
    let mode = |m: Mode, w: &str, h: &str| ir::ImageFilter {
        mode: m.into(),
        width: w.into(),
        height: h.into(),
        buffer_size: 1 << 20,
        ..Default::default()
    };
    let mut resize = img("/r/", mode(Mode::Resize, "100", "100"));
    resize.response_headers = Some(ir::HeaderOps {
        add: vec![ir::HeaderValue {
            name: "X-Kept".into(),
            value: "yes".into(),
            always: false,
            ..Default::default()
        }],
        ..Default::default()
    });
    let mut fallback = img("/fb/", mode(Mode::Resize, "10", "10"));
    fallback.error_pages = vec![ir::ErrorPage {
        keep_status: false,
        codes: vec![415],
        target: Some(ir::error_page::Target::Uri("/test/a.jpg".into())),
        status: Some(0),
    }];
    let mut small = mode(Mode::Resize, "10", "10");
    small.buffer_size = 1024;
    let mut none = mode(Mode::Test, "", "");
    none.buffer_size = 0;
    let mut gz = img("/gz/", mode(Mode::Size, "", ""));
    gz.compression = Some(ir::Compression {
        encodings: vec![ir::compression::Encoding::Gzip.into()],
        min_length: 1,
        types: vec!["application/json".into()],
        ..Default::default()
    });
    let snap = snapshot(
        vec![
            img("/test/", mode(Mode::Test, "", "")),
            img("/size/", mode(Mode::Size, "", "")),
            resize,
            img(
                "/var/",
                ir::ImageFilter {
                    mode: Mode::Resize.into(),
                    width: "$arg_w".into(),
                    height: "$arg_h".into(),
                    buffer_size: 1 << 20,
                    ..Default::default()
                },
            ),
            fallback,
            img("/small/", small),
            img("/none/", none),
            gz,
        ],
        vec![],
    );
    let (_, addr) = start(&snap);
    // The answers on one connection, and whether it stayed open.
    let pair = |first: &str| -> (String, Vec<u8>, bool) {
        let mut s = client(addr);
        let req = |m: &str, p: &str, extra: &str| {
            format!("{m} {p} HTTP/1.1\r\nHost: example.com\r\n{extra}\r\n")
        };
        let (m, rest) = first.split_once(' ').unwrap();
        let (p, extra) = rest.split_once('|').unwrap_or((rest, ""));
        let extra: String = extra
            .split(';')
            .filter(|h| !h.is_empty())
            .map(|h| format!("{h}\r\n"))
            .collect();
        s.write_all(req(m, p, &extra).as_bytes()).unwrap();
        let (head, body) = read_response_to(&mut s, m == "HEAD");
        // A second request shows whether the connection stayed.
        let _ = s.write_all(req("GET", "/test/a.jpg", "Connection: close\r\n").as_bytes());
        let mut more = Vec::new();
        let _ = s.read_to_end(&mut more);
        (head, body, more.starts_with(b"HTTP/1.1 200"))
    };
    let header = |head: &str, name: &str| -> Option<String> {
        head.lines().find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
        })
    };
    let etag = |name: &str| {
        let m = std::fs::metadata(dir.join(name)).unwrap();
        let t = m
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        format!("\"{t:x}-{:x}\"", m.len())
    };

    // test: the image as it is, typed by its bytes; ranges are off.
    let (head, body, open) = pair("GET /test/a.jpg");
    assert_eq!(status(&head), 200);
    assert_eq!(body, std::fs::read(dir.join("a.jpg")).unwrap());
    assert_eq!(header(&head, "content-type").as_deref(), Some("image/jpeg"));
    assert_eq!(header(&head, "etag"), Some(etag("a.jpg")));
    assert!(header(&head, "last-modified").is_some());
    assert_eq!(header(&head, "accept-ranges"), None);
    assert!(open);
    // Anything else: 415, and the connection ends.
    let (head, _, open) = pair("GET /test/h.txt");
    assert_eq!((status(&head), open), (415, false));
    let (head, _, open) = pair("GET /test/tr-rot90.gif|Range: bytes=0-1");
    assert_eq!((status(&head), open), (200, true));

    // size: JSON, a clean head; "{}" for no image.
    let (head, body, open) = pair("GET /size/d.webp");
    assert_eq!(
        body,
        b"{ \"img\" : { \"width\": 100, \"height\": 50, \"type\": \"webp\" } }\r\n"
    );
    assert_eq!(
        header(&head, "content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(
        (header(&head, "etag"), header(&head, "last-modified")),
        (None, None)
    );
    assert!(open);
    let (head, body, open) = pair("GET /size/missing");
    assert_eq!(
        (status(&head), &body[..], open),
        (200, &b"{}\r\n"[..], false)
    );
    let (head, body, _) = pair("HEAD /size/a.jpg");
    assert_eq!(header(&head, "content-length").as_deref(), Some("61"));
    assert!(body.is_empty());

    // resize: a new image with a weak ETag, the route's headers kept.
    let (head, body, open) = pair("GET /r/a.jpg|Range: bytes=0-9");
    assert_eq!(status(&head), 200);
    assert_eq!(header(&head, "etag"), Some(format!("W/{}", etag("a.jpg"))));
    assert_eq!(header(&head, "x-kept").as_deref(), Some("yes"));
    assert_eq!(header(&head, "accept-ranges"), None);
    assert_eq!(
        header(&head, "content-length"),
        Some(body.len().to_string())
    );
    assert!(open);
    let jpeg = proxelo_gd::Image::decode(proxelo_gd::Format::Jpeg, &body).unwrap();
    assert_eq!((jpeg.width(), jpeg.height()), (100, 66));
    // HEAD sends the new length.
    let (head, hbody, _) = pair("HEAD /r/a.jpg");
    assert_eq!(
        header(&head, "content-length"),
        Some(body.len().to_string())
    );
    assert!(hbody.is_empty());
    // Small enough: the file itself.
    let (head, body, _) = pair("GET /r/tr.gif");
    assert_eq!(header(&head, "etag"), Some(etag("tr.gif")));
    assert_eq!(body, std::fs::read(dir.join("tr.gif")).unwrap());
    // 304 passes the filter.
    let (head, _, open) = pair(&format!("GET /r/a.jpg|If-None-Match: {}", etag("a.jpg")));
    assert_eq!((status(&head), open), (304, true));
    // Not an image, or a 404 page: 415 with the always headers only, and
    // the connection ends.
    let (head, _, open) = pair("GET /r/missing");
    assert_eq!((status(&head), open), (415, false));
    assert_eq!(header(&head, "x-kept"), None);

    // Variables: no number is 415, "-" any size.
    assert_eq!(status(&pair("GET /var/a.jpg?w=0&h=5").0), 415);
    let (head, body, _) = pair("GET /var/a.jpg?w=-&h=20");
    assert_eq!(status(&head), 200);
    let jpeg = proxelo_gd::Image::decode(proxelo_gd::Format::Jpeg, &body).unwrap();
    assert_eq!((jpeg.width(), jpeg.height()), (30, 20));

    // error_page takes the 415; its answer is not filtered again.
    let (head, body, open) = pair("GET /fb/h.txt");
    assert_eq!(status(&head), 200);
    assert_eq!(body, std::fs::read(dir.join("a.jpg")).unwrap());
    assert!(!open);

    // A Content-Length over image_filter_buffer: 415 from the header
    // filter, and the connection stays.
    let (head, _, open) = pair("GET /small/a.jpg");
    assert_eq!((status(&head), open), (415, true));
    assert_eq!(status(&pair("GET /small/tr.gif").0), 200);
    assert_eq!(status(&pair("GET /none/tr.gif").0), 415);

    // Compression runs on the filter's answer.
    let (head, body, _) = pair("GET /gz/a.jpg|Accept-Encoding: gzip");
    assert_eq!(header(&head, "content-encoding").as_deref(), Some("gzip"));
    let mut json = String::new();
    std::io::Read::read_to_string(
        &mut flate2::read::GzDecoder::new(&dechunk(&body)[..]),
        &mut json,
    )
    .unwrap();
    assert!(json.starts_with("{ \"img\" : { \"width\": 300,"));
}

/// An HTTP/0.9 request, a GET with no version, is answered as nginx does:
/// the body alone, whatever made it, and the connection closes. Other
/// methods get the 400 page, also without a head; a malformed request line
/// is still an HTTP/1.1 400.
#[test]
fn http09_like_nginx() {
    use path_match::Kind::Prefix;
    let root = std::env::temp_dir().join(format!("proxelo-h09-{}", std::process::id()));
    std::fs::create_dir_all(root.join("f")).unwrap();
    std::fs::write(
        root.join("f/a.txt"),
        b"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
    )
    .unwrap();
    let (up, seen) = scripted(|_, s| {
        let _ = s.write_all(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nup!\r\n0\r\n\r\n",
        );
    });
    let mut files = route(Prefix, "/f/", static_root(&root));
    files.compression = Some(ir::Compression {
        encodings: vec![ir::compression::Encoding::Gzip.into()],
        min_length: 1,
        http10: true,
        ..Default::default()
    });
    let text = route(
        Prefix,
        "/t",
        action::Kind::Return(ir::ReturnAction {
            status: 200,
            text: "p=$server_protocol r=$request s=$status".into(),
        }),
    );
    let snap = snapshot(
        vec![files, text, route(Prefix, "/p/", proxy(0))],
        vec![upstream(&[up], 0)],
    );
    let (_, addr) = start(&snap);
    let send = |req: &[u8]| {
        let mut s = client(addr);
        s.write_all(req).unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).unwrap();
        String::from_utf8(out).unwrap()
    };
    assert_eq!(send(b"GET /t?a=1\r\n"), "p= r=GET /t?a=1 s=200");
    // What follows the request line is not read: no second request either.
    assert_eq!(
        send(b"GET  /t \nHost: x\r\n\r\nGET /t HTTP/1.1\r\n\r\n"),
        "p= r=GET  /t  s=200"
    );
    // Static files are never compressed for it.
    assert_eq!(
        send(b"GET /f/a.txt\r\nAccept-Encoding: gzip\r\n\r\n"),
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
    );
    // An error page; the upstream's chunked body is passed unframed and the
    // upstream is asked in HTTP/1.1.
    let page = send(b"GET /f/none\r\n");
    assert!(
        page.starts_with("<html>\r\n<head><title>404 Not Found"),
        "{page}"
    );
    assert_eq!(send(b"GET /p/x\r\n"), "up!");
    assert!(seen.recv().unwrap().starts_with("GET /p/x HTTP/1.1\r\n"));
    let bad = send(b"HEAD /t\r\n");
    assert!(
        bad.starts_with("<html>\r\n<head><title>400 Bad Request"),
        "{bad}"
    );
    for raw in [
        &b"GET /t x\r\n"[..],
        b"GET t\r\n",
        b"GET /t HTTP/1.2\r\n\r\n",
    ] {
        assert!(
            send(raw).starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "{raw:?}"
        );
    }
    assert!(send(b"GET /t HTTP/2\r\n\r\n").starts_with("HTTP/1.1 505 "));
}

/// A request body that does not parse while it is being discarded gets
/// nginx's 400 in place of the response, or closes after the error page
/// already chosen; one that parses leaves the connection at the next
/// request.
#[test]
fn bad_discarded_body_like_nginx() {
    use path_match::Kind::Prefix;
    let root = std::env::temp_dir().join(format!("proxelo-discard-{}", std::process::id()));
    std::fs::create_dir_all(root.join("f")).unwrap();
    std::fs::write(root.join("f/a.txt"), b"file").unwrap();
    let text = route(
        Prefix,
        "/t",
        action::Kind::Return(ir::ReturnAction {
            status: 200,
            text: "text".into(),
        }),
    );
    let snap = snapshot(vec![route(Prefix, "/f/", static_root(&root)), text], vec![]);
    let (_, addr) = start(&snap);
    let send = |req: &[u8]| {
        let mut s = client(addr);
        s.write_all(req).unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).unwrap();
        String::from_utf8(out).unwrap()
    };
    let bad = "Transfer-Encoding: chunked\r\n\r\nzz\r\n";
    for (target, status) in [
        ("GET /f/a.txt", "400 Bad Request"),
        ("GET /t", "400 Bad Request"),
        ("GET /f/none", "404 Not Found"),
        ("HEAD /f/a.txt", "400 Bad Request"),
    ] {
        let out = send(format!("{target} HTTP/1.1\r\nHost: x\r\n{bad}").as_bytes());
        assert!(
            out.starts_with(&format!("HTTP/1.1 {status}\r\n")),
            "{target}: {out}"
        );
        assert!(out.contains("Connection: close\r\n"), "{target}: {out}");
        assert_eq!(out.matches("HTTP/1.1 ").count(), 1, "{target}: {out}");
    }
    let out = send(
        b"GET /f/a.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\nGET /t HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert!(out.starts_with("HTTP/1.1 200 OK\r\n"), "{out}");
    assert!(out.ends_with("\r\n\r\ntext"), "{out}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn xslt_like_nginx() {
    use path_match::Kind::Prefix;
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../xslt/tests/data");
    let sheet = |name: &str, params: &[&str]| ir::XsltSheet {
        path: dir.join(name).display().to_string(),
        params: params.iter().map(|p| p.to_string()).collect(),
    };
    let tmp = std::env::temp_dir().join(format!("proxelo-xslt-{}", std::process::id()));
    let xs = |prefix: &str, x: ir::Xslt| {
        let root = if matches!(prefix, "/ext/" | "/noext/") {
            &tmp
        } else {
            &dir
        };
        let mut r = route(
            Prefix,
            prefix,
            action::Kind::Static(StaticAction {
                root: format!("{}/", root.display()),
                alias: prefix.len() as u32,
                ..Default::default()
            }),
        );
        r.filters = Some(ir::Filters {
            xslt: Some(x),
            ..Default::default()
        });
        r
    };
    let ents = dir.join("ents.dtd").display().to_string();
    let snap = snapshot(
        vec![
            // xslt_string_param q "it's \"$arg_q\"" replaces the inherited
            // xslt_param, as nginx merges the list.
            xs(
                "/page/",
                ir::Xslt {
                    sheets: vec![sheet("page.xsl", &["s='a%20b':who='param'"])],
                    params: vec![ir::XsltParam {
                        name: "q".into(),
                        value: "it's \"$arg_q\"".into(),
                        string: true,
                    }],
                    entities: ents.clone(),
                    ..Default::default()
                },
            ),
            xs(
                "/chain/",
                ir::Xslt {
                    sheets: vec![sheet("page.xsl", &[]), sheet("wrap.xsl", &["tag=$arg_t"])],
                    params: vec![ir::XsltParam {
                        name: "who".into(),
                        value: "'world'".into(),
                        string: false,
                    }],
                    entities: ents.clone(),
                    ..Default::default()
                },
            ),
            xs(
                "/text/",
                ir::Xslt {
                    sheets: vec![sheet("text.xsl", &[])],
                    types: vec!["text/plain".into(), "text/xml".into()],
                    entities: ents.clone(),
                    last_modified: true,
                    ..Default::default()
                },
            ),
            {
                let mut r = xs(
                    "/ep/",
                    ir::Xslt {
                        sheets: vec![sheet("text.xsl", &[])],
                        entities: ents.clone(),
                        ..Default::default()
                    },
                );
                r.error_pages = vec![ir::ErrorPage {
                    keep_status: false,
                    codes: vec![500],
                    target: Some(ir::error_page::Target::Uri("/ep/doc.xml".into())),
                    status: None,
                }];
                r
            },
            xs(
                "/ext/",
                ir::Xslt {
                    sheets: vec![sheet("text.xsl", &[])],
                    external_entities: true,
                    ..Default::default()
                },
            ),
            xs(
                "/noext/",
                ir::Xslt {
                    sheets: vec![sheet("text.xsl", &[])],
                    ..Default::default()
                },
            ),
            xs(
                "/unq/",
                ir::Xslt {
                    sheets: vec![sheet("page.xsl", &["s=a%20b"])],
                    ..Default::default()
                },
            ),
        ],
        vec![],
    );
    let (_, addr) = start(&snap);
    let get = |req: &str| -> (String, Vec<u8>, Vec<u8>) {
        let mut s = client(addr);
        s.write_all(req.as_bytes()).unwrap();
        let mut all = Vec::new();
        s.read_to_end(&mut all).unwrap();
        let end = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let head = String::from_utf8_lossy(&all[..end]).into_owned();
        let body = all[end..].to_vec();
        (head, body, all)
    };
    let header = |head: &str, name: &str| -> Option<String> {
        head.lines().find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
        })
    };
    let one = |p: &str, extra: &str| {
        get(&format!(
            "GET {p} HTTP/1.1\r\nHost: example.com\r\n{extra}Connection: close\r\n\r\n"
        ))
    };
    let data = |n: &str| std::fs::read(dir.join(n)).unwrap();

    // Parameters: global string, stylesheet XPath and URL-unescaped; a
    // Range is not answered under the filter.
    let (head, body, _) = one("/page/doc.xml?q=x", "Range: bytes=0-3\r\n");
    assert_eq!(status(&head), 200, "{head}");
    assert_eq!(body, data("page.html"));
    assert_eq!(
        header(&head, "content-type").as_deref(),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(
        header(&head, "content-length"),
        Some(body.len().to_string())
    );
    assert_eq!(header(&head, "last-modified"), None);
    assert_eq!(header(&head, "etag"), None);
    assert_eq!(header(&head, "accept-ranges"), None);

    // Two stylesheets: the last one's media type and encoding.
    let (head, body, _) = one("/chain/doc.xml?t=w", "");
    assert_eq!(status(&head), 200);
    assert_eq!(body, data("chain.xml"));
    assert_eq!(
        header(&head, "content-type").as_deref(),
        Some("application/x-wrapped; charset=ISO-8859-1")
    );

    // xslt_last_modified: Last-Modified kept, ETag weakened; the type
    // stays without a charset.
    let (head, body, _) = one("/text/doc.xml", "");
    assert_eq!(status(&head), 200);
    assert_eq!(String::from_utf8(body).unwrap(), "T:Hello & 안녕");
    assert_eq!(header(&head, "content-type").as_deref(), Some("text/xml"));
    assert!(header(&head, "last-modified").is_some());
    assert!(header(&head, "etag").unwrap().starts_with("W/\""), "{head}");

    // A 304 passes as it is, its validators kept.
    // (if_modified_since exact: the date of the file itself, which
    // xslt_last_modified keeps.)
    let (h, _, _) = one("/text/doc.xml", "");
    let modified = header(&h, "last-modified").unwrap();
    let (head, body, _) = one(
        "/page/doc.xml",
        &format!("If-Modified-Since: {modified}\r\n"),
    );
    assert_eq!(status(&head), 304, "{head}");
    assert!(body.is_empty());
    assert_eq!(header(&head, "content-length"), None, "{head}");
    assert!(header(&head, "etag").unwrap().starts_with('"'), "{head}");
    assert!(header(&head, "last-modified").is_some(), "{head}");
    // A file of a type not listed passes as it is, ranges and all.
    let (head, body, _) = one("/page/page.xsl", "Range: bytes=0-4\r\n");
    assert_eq!(status(&head), 206, "{head}");
    assert_eq!(body, b"<?xml");
    assert!(header(&head, "etag").unwrap().starts_with('"'), "{head}");
    assert!(header(&head, "last-modified").is_some());

    // Not well-formed, and a failed transform: 500, then the connection
    // ends whatever follows.
    for p in ["/text/bad.xml", "/unq/doc.xml"] {
        let (head, _, all) = get(&format!(
            "GET {p} HTTP/1.1\r\nHost: example.com\r\n\r\nGET /text/doc.xml HTTP/1.1\r\nHost: example.com\r\n\r\n"
        ));
        assert_eq!(status(&head), 500, "{p}");
        assert_eq!(header(&head, "connection").as_deref(), Some("close"), "{p}");
        assert_eq!(all.windows(9).filter(|w| w == b"HTTP/1.1 ").count(), 1);
    }

    // The error page after a failed transform is transformed too.
    let (head, body, _) = one("/ep/bad.xml", "");
    assert_eq!(status(&head), 500, "{head}");
    assert_eq!(String::from_utf8(body).unwrap(), "T:Hello & 안녕");
    assert_eq!(header(&head, "connection").as_deref(), Some("close"));

    // xml_external_entities: a SYSTEM entity reads its file, else nothing.
    std::fs::create_dir_all(&tmp).unwrap();
    let ext = tmp.join("ext-abs.xml");
    std::fs::write(
        &ext,
        format!(
            "<?xml version=\"1.0\"?>\n<!DOCTYPE doc [<!ENTITY e SYSTEM \"{}\">]>\n<doc><title>x&e;y</title></doc>\n",
            dir.join("e.txt").display()
        ),
    )
    .unwrap();
    for (p, want) in [("/ext/", "T:xEXTy"), ("/noext/", "T:xy")] {
        let (head, body, _) = one(&format!("{p}ext-abs.xml"), "");
        assert_eq!(status(&head), 200, "{p} {head}");
        assert_eq!(String::from_utf8(body).unwrap(), want, "{p}");
    }
    std::fs::remove_dir_all(&tmp).unwrap();
    // HEAD: the head of the transformed GET.
    let (head, body, _) =
        get("HEAD /page/doc.xml?q=x HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n");
    assert_eq!(status(&head), 200);
    assert!(body.is_empty());
    assert_eq!(
        header(&head, "content-length"),
        Some(data("page.html").len().to_string())
    );
}

/// Whether this process may set IP_TRANSPARENT.
fn transparent_allowed() -> bool {
    #[cfg(target_os = "linux")]
    {
        let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        s.set_ip_transparent_v4(true).is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    false
}

/// Response and request timeouts: past the deadline before the head is a
/// 504; after it the response is cut off.
#[test]
fn proxy_deadlines() {
    use path_match::Kind::Prefix;
    // The head and the body after `delay`, both late when they wait.
    let (head_late, _) = scripted(|_, s| {
        thread::sleep(Duration::from_millis(400));
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    });
    let (head_late2, _) = scripted(|_, s| {
        thread::sleep(Duration::from_millis(400));
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    });
    let (body_late, _) = scripted(|_, s| {
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nab");
        thread::sleep(Duration::from_millis(400));
        let _ = s.write_all(b"cd");
    });
    let timed = |path: &str, up: u32, response: u32, request: u32| {
        let mut r = route(Prefix, path, proxy(up));
        if let Some(Action {
            kind: Some(action::Kind::Proxy(p)),
        }) = &mut r.action
        {
            p.response_timeout_ms = response;
            p.request_timeout_ms = request;
        }
        r
    };
    let dir = std::env::temp_dir().join(format!("pxdeadline-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let logged = |mut r: Route| {
        r.access_log = Some(0);
        r
    };
    let mut snap = snapshot(
        vec![
            timed("/head/", 0, 150, 0),
            timed("/request/", 0, 0, 150),
            timed("/body/", 1, 150, 0),
            {
                let mut r = timed("/streamed/", 1, 150, 0);
                if let Some(Action {
                    kind: Some(action::Kind::Proxy(p)),
                }) = &mut r.action
                {
                    p.no_buffering = true;
                }
                logged(r)
            },
            logged(timed("/roomy/", 0, 2000, 2000)),
        ],
        // Two targets that one failure takes down, were it counted.
        vec![
            Upstream {
                max_fails: 1,
                fail_timeout_ms: 10_000,
                ..upstream(&[head_late, head_late2], 0)
            },
            upstream(&[body_late], 0),
        ],
    );
    // $request_completion: the response cut off is not complete.
    snap.access_logs = vec![ir::AccessLog {
        path: dir.join("a.log").to_string_lossy().into_owned(),
        format: "$uri [$request_completion]".into(),
        ..Default::default()
    }];
    let (_, addr) = start(&snap);
    let host = "Host: example.com\r\n";
    // A deadline is no failure of the targets, which stay up, and no
    // other target is tried.
    for path in ["/head/", "/request/", "/head/", "/request/", "/head/"] {
        let t = std::time::Instant::now();
        let (h, _) = get(addr, &format!("GET {path} HTTP/1.1\r\n{host}\r\n"));
        assert_eq!(status(&h), 504, "{path}: {h}");
        assert!(
            t.elapsed() < Duration::from_millis(350),
            "{path}: {:?}",
            t.elapsed()
        );
    }
    // The head came in time but the response is buffered, so nothing went
    // out yet: still a 504.
    let (h, _) = get(addr, &format!("GET /body/ HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 504, "{h}");
    // Unbuffered, the head went out: the connection closes after "ab".
    let mut c = client(addr);
    c.write_all(format!("GET /streamed/ HTTP/1.1\r\n{host}\r\n").as_bytes())
        .unwrap();
    let mut raw = Vec::new();
    c.read_to_end(&mut raw).unwrap();
    let raw = String::from_utf8(raw).unwrap();
    assert!(raw.starts_with("HTTP/1.1 200 "), "{raw}");
    assert!(raw.ends_with("\r\n\r\nab"), "{raw}");
    let (h, b) = get(addr, &format!("GET /roomy/ HTTP/1.1\r\n{host}\r\n"));
    assert_eq!(status(&h), 200, "{h}");
    assert_eq!(b, b"ok");
    let mut lines = Vec::new();
    for _ in 0..100 {
        if let Ok(s) = std::fs::read_to_string(dir.join("a.log"))
            && s.lines().count() >= 2
        {
            lines = s.lines().map(String::from).collect();
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    lines.sort();
    assert_eq!(lines, ["/roomy/ [OK]", "/streamed/ [-]"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Mirror copies that start in a route keep the original's URI; a share
/// of zero copies nothing.
#[test]
fn mirror_routes() {
    use path_match::Kind::Prefix;
    let (up, seen) = recorder();
    let app = echo("app");
    let mut main = route(Prefix, "/api/", proxy(0));
    main.mirror = Some(ir::Mirror {
        uris: vec![],
        request_body: true,
        routes: vec![
            ir::MirrorRoute {
                named: 0,
                basis_points: None,
            },
            ir::MirrorRoute {
                named: 0,
                basis_points: Some(0),
            },
        ],
    });
    let mut snap = snapshot(
        vec![main],
        vec![upstream(&[app.addr], 0), upstream(&[up], 0)],
    );
    snap.sites[0].named_routes = vec![route(Prefix, "/", proxy(1))];
    let (_, addr) = start(&snap);
    let host = "Host: example.com\r\n";
    for _ in 0..3 {
        let (h, _) = get(
            addr,
            &format!("POST /api/x?q=1 HTTP/1.1\r\n{host}Content-Length: 4\r\n\r\nping"),
        );
        assert_eq!(status(&h), 200, "{h}");
        let m = seen.recv_timeout(Duration::from_secs(5)).expect("mirrored");
        assert!(m.starts_with("POST /api/x?q=1 HTTP/1.1\r\n"), "{m}");
        assert!(m.ends_with("\r\n\r\nping"), "{m}");
    }
    assert!(seen.recv_timeout(Duration::from_millis(300)).is_err());

    // A named route the site lacks is refused at load.
    let mut bad = snap.clone();
    bad.sites[0].routes[0].mirror.as_mut().unwrap().routes[0].named = 5;
    assert!(proxelo_snapshot::validate(&bad).is_err());
}

/// The connection and process variables a diagnostic page shows, and the
/// response ones an access log reads: $sent_http_* of the head that went
/// out, $request_completion and $pipe.
#[test]
fn diagnostic_variables() {
    use path_match::Kind::Prefix;
    let dir = std::env::temp_dir().join(format!("pxdiag-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let app = echo("app");
    let mut wtf = route(
        Prefix,
        "/wtf",
        action::Kind::Return(ir::ReturnAction {
            status: 200,
            text: "host=$hostname v=$nginx_version pid=$pid pipe=$pipe \
                   rtt=$tcpinfo_rtt cwnd=$tcpinfo_snd_cwnd space=$tcpinfo_rcv_space \
                   var=$tcpinfo_rttvar done=[$request_completion] \
                   curve=[$ssl_curve$ssl_curves$ssl_ciphers$ssl_alpn_protocol$ssl_session_id] \
                   cert=[$ssl_client_fingerprint$ssl_client_v_start$ssl_client_v_end$ssl_client_v_remain]"
                .into(),
        }),
    );
    wtf.access_log = Some(0);
    let mut app_route = route(Prefix, "/app/", proxy(0));
    app_route.access_log = Some(0);
    let mut snap = snapshot(vec![wtf, app_route], vec![upstream(&[app.addr], 0)]);
    snap.access_logs = vec![ir::AccessLog {
        path: dir.join("a.log").to_string_lossy().into_owned(),
        format: "$uri|$sent_http_content_type|$sent_http_content_length|$sent_http_x_none|\
                 $request_completion|$pipe|${status}"
            .into(),
        ..Default::default()
    }];
    let (_server, addr) = start(&snap);

    let (h, b) = get(
        addr,
        "GET /wtf HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status(&h), 200, "{h}");
    let b = String::from_utf8(b).unwrap();
    let field = |k: &str| {
        b.split(' ')
            .find_map(|f| f.strip_prefix(&format!("{k}=")))
            .unwrap_or_else(|| panic!("{k} in {b}"))
            .to_owned()
    };
    assert_eq!(field("host"), proxelo_sockopt::hostname().unwrap(), "{b}");
    assert_eq!(field("v"), env!("CARGO_PKG_VERSION"));
    assert_eq!(field("pid"), std::process::id().to_string());
    assert_eq!(field("pipe"), ".");
    // TCP_INFO of the client connection: a congestion window and receive
    // space; the round trip may round to 0 on loopback.
    for k in ["cwnd", "space"] {
        assert!(field(k).parse::<u32>().unwrap() > 0, "{k}: {b}");
    }
    for k in ["rtt", "var"] {
        field(k).parse::<u32>().unwrap();
    }
    // Not complete while the response is still being made; no TLS.
    assert_eq!(field("done"), "[]");
    assert_eq!(field("curve"), "[]");
    assert_eq!(field("cert"), "[]");

    // Two requests in one write: the second is pipelined.
    let mut c = client(addr);
    c.write_all(
        b"GET /app/1 HTTP/1.1\r\nHost: example.com\r\n\r\n\
          GET /app/2 HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    for _ in 0..2 {
        let (h, _) = read_response(&mut c);
        assert_eq!(status(&h), 200, "{h}");
    }

    let log = dir.join("a.log");
    let mut lines = Vec::new();
    for _ in 0..100 {
        if let Ok(s) = std::fs::read_to_string(&log)
            && s.lines().count() >= 3
        {
            lines = s.lines().map(String::from).collect();
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    lines.sort();
    // The upstream sends no Content-Type: none went out.
    // nginx sends $proxy_host as the Host.
    let echo_len = |p: &str| format!("app GET {p} HTTP/1.1 host={} body=", app.addr).len();
    assert_eq!(
        lines,
        [
            format!("/app/1|-|{}|-|OK|.|200", echo_len("/app/1")),
            format!("/app/2|-|{}|-|OK|p|200", echo_len("/app/2")),
            // A return's text is typed default_type.
            format!("/wtf|application/octet-stream|{}|-|OK|.|200", b.len()),
        ],
        "{lines:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cors() {
    use path_match::Kind::Prefix;
    let up = canned(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nAccess-Control-Allow-Origin: http://upstream\r\n\r\nhi",
    );
    let policy = ir::Cors {
        allow_origins: vec!["https://www.foo.com".into(), "https://*.bar.com".into()],
        allow_methods: vec!["GET".into(), "PUT".into()],
        allow_headers: vec!["x-one".into(), "x-two".into()],
        expose_headers: vec!["x-out".into()],
        allow_credentials: true,
        max_age_s: 3600,
    };
    let mut api = route(Prefix, "/api/", proxy(0));
    api.cors = Some(policy.clone());
    api.methods = vec!["GET".into()];
    // The policy wins over a header set by hand.
    api.response_headers = Some(ir::HeaderOps {
        add: vec![ir::HeaderValue {
            name: "Access-Control-Allow-Origin".into(),
            value: "*".into(),
            always: true,
            ..Default::default()
        }],
        ..Default::default()
    });
    let mut denied = route(Prefix, "/denied/", proxy(0));
    denied.cors = Some(policy.clone());
    denied.access = Some(ir::Access {
        rules: vec![ir::AccessRule {
            allow: false,
            cidr: String::new(),
        }],
        ..Default::default()
    });
    let mut star = route(Prefix, "/star/", proxy(0));
    star.cors = Some(ir::Cors {
        allow_origins: vec!["*".into()],
        allow_methods: vec!["*".into()],
        allow_headers: vec!["*".into()],
        expose_headers: vec!["*".into()],
        ..Default::default()
    });
    let mut any = route(Prefix, "/any/", proxy(0));
    any.cors = Some(ir::Cors {
        allow_credentials: true,
        ..star.cors.clone().unwrap()
    });
    let plain = route(Prefix, "/plain/", proxy(0));
    let (_, addr) = start(&snapshot(
        vec![api, denied, star, any, plain],
        vec![upstream(&[up], 0)],
    ));
    // The status and the CORS and Vary lines, sorted.
    let ask = |method: &str, path: &str, extra: &str| {
        let (h, _) = get(
            addr,
            &format!("{method} {path} HTTP/1.1\r\nHost: example.com\r\n{extra}\r\n"),
        );
        let mut l: Vec<String> = h
            .lines()
            .filter(|l| l.starts_with("Access-Control-") || l.starts_with("Vary"))
            .map(|l| l.replace("Access-Control-", ""))
            .collect();
        l.sort();
        (status(&h), l.join("|"), h)
    };
    let pre = "Access-Control-Request-Method: GET\r\nAccess-Control-Request-Headers: x-a, x-b\r\n";
    let foo = "Origin: https://www.foo.com\r\n";
    let full = "Allow-Credentials: true|Allow-Headers: x-one, x-two|Allow-Methods: GET, PUT|Allow-Origin: https://www.foo.com|Expose-Headers: x-out|Max-Age: 3600|Vary: Origin";

    // Answered though the route takes only GET, and before the access rules.
    for path in ["/api/", "/denied/"] {
        let (st, l, h) = ask("OPTIONS", path, &format!("{foo}{pre}"));
        assert_eq!((st, l.as_str()), (204, full));
        assert!(!h.contains("Content-Length"), "{h}");
    }
    let (st, l, _) = ask(
        "OPTIONS",
        "/api/",
        &format!("Origin: https://evil.com\r\n{pre}"),
    );
    assert_eq!((st, l.as_str()), (204, "Vary: Origin"));
    // The real request: the upstream's header is replaced, and an error
    // answer has the headers too.
    let real = "Allow-Credentials: true|Allow-Origin: https://www.foo.com|Expose-Headers: x-out|Vary: Origin";
    let (st, l, _) = ask("GET", "/api/", foo);
    assert_eq!((st, l.as_str()), (200, real));
    let (st, l, _) = ask("GET", "/denied/", foo);
    assert_eq!((st, l.as_str()), (403, real));
    let (_, l, _) = ask("GET", "/api/", "Origin: https://evil.com\r\n");
    assert_eq!(l, "Vary: Origin");
    let (_, l, _) = ask("GET", "/api/", "");
    assert_eq!(l, "Vary: Origin");
    // Wildcards, without and with credentials.
    let (_, l, _) = ask("OPTIONS", "/star/", &format!("{foo}{pre}"));
    assert_eq!(
        l,
        "Allow-Headers: x-a, x-b|Allow-Methods: GET|Allow-Origin: *|Expose-Headers: *"
    );
    let (_, l, _) = ask("OPTIONS", "/any/", &format!("{foo}{pre}"));
    assert_eq!(
        l,
        "Allow-Credentials: true|Allow-Headers: x-a, x-b|Allow-Methods: GET|Allow-Origin: https://www.foo.com|Vary: Origin"
    );
    // An OPTIONS request that is no preflight, and a route without a policy.
    let (st, _, _) = ask("OPTIONS", "/star/", foo);
    assert_eq!(st, 200);
    let (_, l, _) = ask("GET", "/plain/", foo);
    assert_eq!(l, "Allow-Origin: http://upstream");
}

/// A header the forward auth answer sets replaces the client's own, and one
/// the answer leaves out does not reach the upstream from the client.
#[test]
fn forward_auth_headers_not_spoofed() {
    use path_match::Kind::Prefix;
    // Answers with the request head it got as the body.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let up = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut buf = Vec::new();
            let mut b = [0u8; 4096];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut b) {
                    Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
                    _ => break,
                }
            }
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                buf.len()
            );
            let _ = s.write_all(&buf);
        }
    });
    let auth = canned(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-User: alice\r\nConnection: close\r\n\r\n",
    );
    let mut r = route(Prefix, "/", proxy(0));
    r.access = Some(ir::Access {
        forward_auth: Some(ir::ForwardAuth {
            upstream: 1,
            uri: "/check".into(),
            copy_headers: vec!["x-user".into(), "x-role".into()],
            ..Default::default()
        }),
        ..Default::default()
    });
    // An allowed address is enough here, so the service is not asked.
    let mut any = r.clone();
    any.path.as_mut().unwrap().value = "/any/".into();
    let access = any.access.as_mut().unwrap();
    access.satisfy_any = true;
    access.rules = vec![ir::AccessRule {
        allow: true,
        cidr: String::new(),
    }];
    let (_, addr) = start(&snapshot(
        vec![r, any],
        vec![upstream(&[up], 0), upstream(&[auth], 0)],
    ));
    let (h, b) = get(
        addr,
        "GET /any/ HTTP/1.1\r\nHost: example.com\r\nX-User: root\r\n\r\n",
    );
    assert_eq!(status(&h), 200, "{h}");
    let seen = String::from_utf8(b).unwrap().to_ascii_lowercase();
    assert!(!seen.contains("x-user:"), "{seen}");
    let (h, b) = get(
        addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nX-User: root\r\nX-Role: admin\r\n\r\n",
    );
    assert_eq!(status(&h), 200, "{h}");
    let seen = String::from_utf8(b).unwrap().to_ascii_lowercase();
    let users: Vec<&str> = seen.lines().filter(|l| l.starts_with("x-user:")).collect();
    assert_eq!(users, ["x-user: alice"], "{seen}");
    assert!(!seen.contains("x-role:"), "{seen}");
}

/// A header set only with some statuses leaves the upstream's alone with
/// the others.
#[test]
fn unsent_set_keeps_the_upstream_header() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let up = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut b = [0u8; 4096];
            let n = s.read(&mut b).unwrap();
            let status = if b[..n].starts_with(b"GET /missing") {
                "404 Not Found"
            } else {
                "200 OK"
            };
            let _ = write!(
                s,
                "HTTP/1.1 {status}\r\nX-A: up\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
        }
    });
    let mut r = route(path_match::Kind::Prefix, "/", proxy(0));
    r.response_headers = Some(ir::HeaderOps {
        set: vec![ir::HeaderValue {
            name: "X-A".into(),
            value: "mine".into(),
            always: false,
            ..Default::default()
        }],
        ..Default::default()
    });
    let (_, addr) = start(&snapshot(vec![r], vec![upstream(&[up], 0)]));
    let ask = |path: &str| {
        let req = format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n");
        get(addr, &req).0.to_ascii_lowercase()
    };
    let ok = ask("/");
    assert!(ok.contains("x-a: mine") && !ok.contains("x-a: up"), "{ok}");
    let missing = ask("/missing");
    assert!(
        missing.contains("x-a: up") && !missing.contains("x-a: mine"),
        "{missing}"
    );
}

/// Headers sent only without, or only with, one of their name in the
/// original message, and a literal '$'.
#[test]
fn headers_by_presence() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let up = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut raw = Vec::new();
            let mut b = [0; 4096];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut b) {
                    Ok(n) if n > 0 => raw.extend_from_slice(&b[..n]),
                    _ => break,
                }
            }
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nX-Has: up\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                raw.len()
            );
            let _ = s.write_all(&raw);
        }
    });
    let ops = || {
        let h = |name: &str, when| ir::HeaderValue {
            name: name.into(),
            value: "$$mine".into(),
            when: when as i32,
            ..Default::default()
        };
        use ir::header_value::When::{Absent, Present};
        Some(ir::HeaderOps {
            add: vec![h("X-Has", Absent), h("X-New", Absent)],
            ..Default::default()
        })
        .map(|mut o| {
            // Replacing one that is there takes the original away.
            o.set = vec![h("X-Old", Present)];
            o
        })
    };
    let mut r = route(path_match::Kind::Prefix, "/", proxy(0));
    r.request_headers = ops();
    r.response_headers = ops();
    let (_, addr) = start(&snapshot(vec![r], vec![upstream(&[up], 0)]));
    let (head, body) = get(
        addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nX-Has: up\r\nX-Old: up\r\n\r\n",
    );
    let head = head.to_ascii_lowercase();
    let body = String::from_utf8(body).unwrap().to_ascii_lowercase();
    for m in [&head, &body] {
        assert!(m.contains("x-has: up") && !m.contains("x-has: $"), "{m}");
        assert!(m.contains("x-new: $mine"), "{m}");
    }
    assert!(
        body.contains("x-old: $mine") && !body.contains("x-old: up"),
        "{body}"
    );
    assert!(!head.contains("x-old"), "{head}");
}

/// A waypoint answers failed requests with Envoy's 503; an upstream's own 502
/// stays.
#[test]
fn envoy_failure_status() {
    use path_match::Kind::Prefix;
    let closing = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed = closing.local_addr().unwrap();
    std::thread::spawn(move || {
        for c in closing.incoming() {
            let _ = std::io::Read::read(&mut c.unwrap(), &mut [0; 4096]);
        }
    });
    let own = canned(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
    let mut snap = snapshot(
        vec![
            route(Prefix, "/dead", proxy(0)),
            route(Prefix, "/closed", proxy(1)),
            route(Prefix, "/none", proxy(2)),
            route(Prefix, "/own", proxy(3)),
        ],
        vec![
            upstream(&[common::free_addr()], 0),
            upstream(&[closed], 0),
            ir::Upstream {
                discovered: true,
                ..upstream(&[], 0)
            },
            upstream(&[own], 0),
        ],
    );
    for (on, want) in [(false, 502), (true, 503)] {
        snap.listeners[0].address = common::free_addr().to_string();
        snap.sites[0].envoy_failure_status = on;
        let (_s, addr) = start(&snap);
        for (path, want) in [
            ("/dead", want),
            ("/closed", want),
            ("/none", want),
            ("/own", 502),
        ] {
            let (head, _) = get(
                addr,
                &format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"),
            );
            assert_eq!(status(&head), want, "{path} {on}");
        }
    }
}

/// Envoy local_reply_config: the first mapper that matches changes a
/// response the proxy made; an upstream's stays.
#[test]
fn proxy_status() {
    use path_match::Kind::Prefix;
    let e = echo("a");
    // Reads a request and closes the connection without an answer.
    let closing = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed = closing.local_addr().unwrap();
    std::thread::spawn(move || {
        for c in closing.incoming() {
            let _ = std::io::Read::read(&mut c.unwrap(), &mut [0; 4096]);
        }
    });
    let ret = |status, text: &str| {
        action::Kind::Return(ir::ReturnAction {
            status,
            text: text.into(),
        })
    };
    let mut snap = snapshot(
        vec![
            route(Prefix, "/up", proxy(0)),
            route(Prefix, "/dead", proxy(1)),
            route(Prefix, "/closed", proxy(2)),
            route(Prefix, "/404", ret(404, "")),
            route(Prefix, "/ok", ret(200, "fine")),
        ],
        vec![
            upstream(&[e.addr], 0),
            upstream(&[common::free_addr()], 0),
            upstream(&[closed], 0),
        ],
    );
    let ask = |addr, method: &str, path: &str| {
        let (head, _) = get(
            addr,
            &format!("{method} {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"),
        );
        let line = head
            .lines()
            .find_map(|l| l.strip_prefix("Proxy-Status: "))
            .map(str::to_owned);
        (status(&head), line)
    };
    let some = |s: &str| Some(s.to_owned());
    let refused = "wp; error=connection_refused; \
        details=\"upstream_reset_before_response_started{remote_connection_failure}; UF\"";

    // None without the setting.
    let (_s, addr) = start(&snap);
    assert_eq!(ask(addr, "GET", "/dead"), (502, None));

    snap.listeners[0].address = common::free_addr().to_string();
    snap.sites[0].proxy_status = Some(ir::ProxyStatus {
        name: "wp".into(),
        ..Default::default()
    });
    let (_s, addr) = start(&snap);
    assert_eq!(ask(addr, "GET", "/dead"), (502, some(refused)));
    assert_eq!(ask(addr, "HEAD", "/dead"), (502, some(refused)));
    assert_eq!(
        ask(addr, "GET", "/closed"),
        (
            502,
            some(
                "wp; error=connection_terminated; \
                 details=\"upstream_reset_before_response_started{connection_termination}; UC\""
            )
        )
    );
    assert_eq!(
        ask(addr, "GET", "/none"),
        (
            404,
            some("wp; error=destination_not_found; details=\"route_not_found; NR\"")
        )
    );
    // Answers that are no failure.
    assert_eq!(ask(addr, "GET", "/404"), (404, None));
    assert_eq!(ask(addr, "GET", "/ok"), (200, None));
    assert_eq!(ask(addr, "GET", "/up"), (200, None));

    // The recommended status comes after what the local replies say.
    snap.listeners[0].address = common::free_addr().to_string();
    snap.sites[0].proxy_status = Some(ir::ProxyStatus {
        name: "wp".into(),
        no_flags: true,
        recommended_status: true,
        ..Default::default()
    });
    snap.sites[0].local_replies = Some(ir::LocalReplies {
        mappers: vec![ir::LocalReplyMapper {
            expr: "response.code == 502".into(),
            status: 418,
            ..Default::default()
        }],
        ..Default::default()
    });
    let (_s, addr) = start(&snap);
    assert_eq!(
        ask(addr, "GET", "/dead"),
        (502, some(&refused.replace("; UF", "")))
    );
    assert_eq!(ask(addr, "GET", "/none").0, 500);

    snap.listeners[0].address = common::free_addr().to_string();
    snap.sites[0].proxy_status = Some(ir::ProxyStatus {
        name: "wp".into(),
        no_details: true,
        ..Default::default()
    });
    let (_s, addr) = start(&snap);
    assert_eq!(
        ask(addr, "GET", "/dead"),
        (418, some("wp; error=connection_refused"))
    );
}

#[test]
fn local_replies() {
    use path_match::Kind::Prefix;
    let e = echo("a");
    let ret = |status, text: &str| {
        action::Kind::Return(ir::ReturnAction {
            status,
            text: text.into(),
        })
    };
    let header = |name: &str, value: &str| ir::HeaderValue {
        name: name.into(),
        value: value.into(),
        ..Default::default()
    };
    let format = |text: &str, escape_json, content_type: &str| {
        Some(ir::LocalReplyFormat {
            text: text.into(),
            escape_json,
            content_type: content_type.into(),
            ..Default::default()
        })
    };
    let dead = common::free_addr();
    let mut snap = snapshot(
        vec![
            route(Prefix, "/", proxy(0)),
            route(Prefix, "/dead", proxy(1)),
            route(Prefix, "/403", ret(403, "no \"entry\"")),
            route(Prefix, "/404", ret(404, "")),
            route(Prefix, "/429", ret(429, "slow")),
            route(Prefix, "/moved", ret(301, "/new")),
            route(Prefix, "/ok", ret(200, "fine")),
        ],
        vec![upstream(&[e.addr], 0), upstream(&[dead], 0)],
    );
    snap.sites[0].local_replies = Some(ir::LocalReplies {
        mappers: vec![
            ir::LocalReplyMapper {
                expr: "response.code == 502".into(),
                status: 503,
                body: Some("gone".into()),
                headers: Some(ir::HeaderOps {
                    set: vec![header("Server", "wp"), header("X-Was", "$status")],
                    add: vec![header("X-Empty", "$arg_none")],
                    ..Default::default()
                }),
                ..Default::default()
            },
            ir::LocalReplyMapper {
                expr: "response.code == 403".into(),
                format: format(
                    r#"{"code":$status,"text":"$local_reply_body","q":"$arg_q"}"#,
                    true,
                    "",
                ),
                ..Default::default()
            },
            ir::LocalReplyMapper {
                expr: "response.code == 429".into(),
                headers: Some(ir::HeaderOps {
                    add: vec![header("Retry-After", "7")],
                    ..Default::default()
                }),
                ..Default::default()
            },
            ir::LocalReplyMapper {
                expr: "response.code >= 400 && 'x-html' in request.headers".into(),
                format: format("<b>$local_reply_body</b>", false, "text/html"),
                ..Default::default()
            },
        ],
        ..Default::default()
    });
    let (_, addr) = start(&snap);
    let ask = |method: &str, path: &str, more: &str| {
        let (head, body) = get(
            addr,
            &format!(
                "{method} {path} HTTP/1.1\r\nHost: example.com\r\n{more}Connection: close\r\n\r\n"
            ),
        );
        (head, String::from_utf8(body).unwrap())
    };
    let (head, body) = ask("GET", "/dead", "");
    assert!(
        head.starts_with("HTTP/1.1 503 Service Temporarily Unavailable\r\n"),
        "{head}"
    );
    assert!(
        head.contains("\r\nServer: wp\r\n") && !head.contains("proxelo"),
        "{head}"
    );
    assert!(
        head.contains("\r\nX-Was: 502\r\n") && !head.contains("X-Empty"),
        "{head}"
    );
    assert!(head.contains("\r\nContent-Type: text/plain\r\n"), "{head}");
    assert_eq!(body, "gone");

    let json = r#"{"code":403,"text":"no \"entry\"","q":"-"}"#;
    let (head, body) = ask("GET", "/403", "");
    assert_eq!((status(&head), &*body), (403, json));
    assert_eq!(
        head.matches("Content-Type: application/json\r\n").count(),
        1,
        "{head}"
    );
    // HEAD has the length and no body.
    let (head, body) = ask("HEAD", "/403", "");
    assert!(
        head.contains(&format!("Content-Length: {}\r\n", json.len())),
        "{head}"
    );
    assert_eq!(body, "");

    // Only a header: the text and its type stay.
    let (head, body) = ask("GET", "/429", "X-Html: 1\r\n");
    assert!(head.contains("\r\nRetry-After: 7\r\n"), "{head}");
    assert_eq!((status(&head), &*body), (429, "slow"));

    let (head, body) = ask("GET", "/404", "X-Html: 1\r\n");
    assert!(head.contains("\r\nContent-Type: text/html\r\n"), "{head}");
    assert_eq!((status(&head), &*body), (404, "<b>Not Found</b>"));
    let (_, body) = ask("GET", "/404", "");
    assert!(body.contains("<h1>404 Not Found</h1>"), "{body}");
    assert_eq!(ask("GET", "/ok", "").1, "fine");
    let (head, body) = ask("GET", "/up", "X-Html: 1\r\n");
    assert_eq!(status(&head), 200);
    assert!(body.starts_with("a "), "{body}");

    // A format for all: redirects keep their Location.
    snap.listeners[0].address = common::free_addr().to_string();
    snap.sites[0].local_replies = Some(ir::LocalReplies {
        mappers: vec![],
        format: format("$status:$local_reply_body", false, ""),
        ..Default::default()
    });
    let (_, addr) = start(&snap);
    for (path, want) in [
        ("/moved", "301:"),
        ("/ok", "200:fine"),
        ("/dead", "502:Bad Gateway"),
    ] {
        let raw = format!("GET {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n");
        let (head, body) = get(addr, &raw);
        assert_eq!(String::from_utf8(body).unwrap(), want);
        assert_eq!(head.contains("Location: "), path == "/moved", "{head}");
    }
    // A request that does not parse has the default site's.
    let (head, body) = get(addr, "GET / HTTP/1.1\r\nBad Header\r\n\r\n");
    assert_eq!((status(&head), &body[..]), (400, &b"400:Bad Request"[..]));
}

/// Custom mappers put a new response in place of the proxy's own, never of an
/// upstream's, and the other mappers see that one too.
#[test]
fn local_replies_custom() {
    use path_match::Kind::Prefix;
    let e = echo("a");
    let dead = common::free_addr();
    let ops = |name: &str, value: &str| {
        Some(ir::HeaderOps {
            set: vec![ir::HeaderValue {
                name: name.into(),
                value: value.into(),
                ..Default::default()
            }],
            ..Default::default()
        })
    };
    let ret = |status, text: &str| {
        action::Kind::Return(ir::ReturnAction {
            status,
            text: text.into(),
        })
    };
    let mut snap = snapshot(
        vec![
            route(Prefix, "/", proxy(0)),
            route(Prefix, "/dead", proxy(1)),
            route(Prefix, "/403", ret(403, "no")),
            route(Prefix, "/404", ret(404, "none")),
            route(Prefix, "/moved", ret(301, "/new")),
        ],
        vec![upstream(&[e.addr], 0), upstream(&[dead], 0)],
    );
    snap.sites[0].local_replies = Some(ir::LocalReplies {
        mappers: vec![
            ir::LocalReplyMapper {
                expr: "response.code == 502".into(),
                status: 503,
                headers: ops("X-Kind", "dead"),
                ..Default::default()
            },
            ir::LocalReplyMapper {
                expr: "response.code == 499".into(),
                headers: ops("X-Again", "$status"),
                ..Default::default()
            },
        ],
        custom: vec![
            ir::LocalReplyMapper {
                expr: r#"string(response.code / 100) + "xx" == "5xx" && "x-kind" in response.headers && response.headers["x-kind"] == "dead""#.into(),
                status: 499,
                format: Some(ir::LocalReplyFormat {
                    text: "$status $local_reply_body $sent_http_x_kind [$arg_none]".into(),
                    omit_empty: true,
                    ..Default::default()
                }),
                headers: ops("X-Was", "$status"),
                ..Default::default()
            },
            ir::LocalReplyMapper {
                expr: "response.code == 403".into(),
                body: Some("50% é".into()),
                ..Default::default()
            },
            ir::LocalReplyMapper {
                expr: "response.code in [200, 301]".into(),
                body: Some(String::new()),
                ..Default::default()
            },
        ],
        ..Default::default()
    });
    let (_s, addr) = start(&snap);
    let ask = |method: &str, path: &str, more: &str| {
        let (head, body) = get(
            addr,
            &format!(
                "{method} {path} HTTP/1.1\r\nHost: example.com\r\n{more}Connection: close\r\n\r\n"
            ),
        );
        (head, String::from_utf8(body).unwrap())
    };
    let want = "503 Bad Gateway dead []";
    let (head, body) = ask("GET", "/dead", "");
    assert_eq!((status(&head), &*body), (499, want), "{head}");
    // The headers of the old response are gone, those for all stay.
    assert!(
        !head.contains("X-Kind") && !head.contains("text/html") && head.contains("\r\nServer: "),
        "{head}"
    );
    assert!(
        head.contains("\r\nX-Was: 503\r\n") && head.contains("\r\nX-Again: 499\r\n"),
        "{head}"
    );
    assert_eq!(head.matches("Content-Length: ").count(), 1, "{head}");
    let (head, body) = ask("HEAD", "/dead", "");
    assert!(
        head.contains(&format!("Content-Length: {}\r\n", want.len())),
        "{head}"
    );
    assert_eq!(body, "");

    let (head, body) = ask("GET", "/403", "");
    assert_eq!((status(&head), &*body), (403, "50% é"));
    let (head, body) = ask("GET", "/403", "Content-Type: application/grpc\r\n");
    assert_eq!((status(&head), &*body), (200, ""), "{head}");
    for line in [
        "Content-Type: application/grpc",
        "grpc-status: 7",
        "grpc-message: 50%25 %C3%A9",
    ] {
        assert!(head.contains(&format!("\r\n{line}\r\n")), "{head}");
    }

    let (head, body) = ask("GET", "/moved", "");
    assert_eq!((status(&head), &*body), (301, ""));
    assert!(!head.contains("Location"), "{head}");
    assert_eq!(ask("GET", "/404", "").1, "none");
    assert!(ask("GET", "/up", "").1.starts_with("a "));
}

/// Early header changes apply in order, before routing and before the proxy
/// reads or sets headers of its own.
#[test]
fn early_header_changes() {
    use path_match::Kind::Prefix;
    let value = |name: &str, value: &str, when: i32| ir::HeaderValue {
        name: name.into(),
        value: value.into(),
        when,
        ..Default::default()
    };
    let ret = |text: &str| {
        action::Kind::Return(ir::ReturnAction {
            status: 200,
            text: text.into(),
        })
    };
    let mut snap = snapshot(
        vec![route(
            Prefix,
            "/",
            ret(
                "[$http_x_old][$http_x_new][$http_x_copy][$http_x_there][$http_x_none][$host][$http_x_forwarded_proto]",
            ),
        )],
        vec![],
    );
    let present = ir::header_value::When::Present as i32;
    let absent = ir::header_value::When::Absent as i32;
    snap.listeners[0].head = Some(ir::RequestHead {
        scheme: "https".into(),
        early_headers: vec![
            ir::HeaderOps {
                set: vec![
                    value("X-New", "$http_x_old$uri", 0),
                    value("Host", "b.test", 0),
                    value("X-Forwarded-Proto", "ftp", 0),
                ],
                add: vec![value("X-There", "added", absent)],
                remove: vec!["X-Old".into()],
            },
            ir::HeaderOps {
                set: vec![value("X-Copy", "$http_x_new", 0)],
                add: vec![value("X-None", "no", present)],
                ..Default::default()
            },
        ],
        ..Default::default()
    });
    let (_, addr) = start(&snap);
    let mut s = client(addr);
    for _ in 0..2 {
        write!(
            s,
            "GET /p HTTP/1.1\r\nHost: a\r\nX-Old: 1\r\nX-New: no\r\nX-There: 2\r\n\r\n"
        )
        .unwrap();
        let got = String::from_utf8(read_response(&mut s).1).unwrap();
        assert_eq!(got, "[][1/p][1/p][2][][b.test][https]");
    }
    snap.listeners[0].head.as_mut().unwrap().early_headers[1].set[0].name = "a b".into();
    let e = proxelo_snapshot::Runtime::build(&snap)
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("listeners[0].head.early_headers[1].set[0].name"),
        "{e}"
    );
}

/// A chunked request with a Content-Length too: 400, or taken as chunked,
/// without the length reaching the upstream.
#[test]
fn chunked_requests_with_a_length() {
    use path_match::Kind::Prefix;
    for allow in [false, true] {
        let (up, seen) = scripted(|_, s| {
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        });
        let mut snap = snapshot(vec![route(Prefix, "/", proxy(0))], vec![upstream(&[up], 0)]);
        snap.listeners[0].head = Some(ir::RequestHead {
            allow_chunked_length: allow,
            ..Default::default()
        });
        let (_, addr) = start(&snap);
        let mut s = client(addr);
        s.write_all(
            b"POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        )
        .unwrap();
        let (head, _) = read_response(&mut s);
        if !allow {
            assert!(head.starts_with("HTTP/1.1 400"), "{head}");
            continue;
        }
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        // The connection is at the next request.
        s.write_all(b"GET /b HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
        assert!(read_response(&mut s).0.starts_with("HTTP/1.1 200"));
        let first = seen.recv().unwrap();
        let first = first.to_ascii_lowercase();
        assert!(first.starts_with("post /a "), "{first}");
        assert!(!first.contains("content-length: 3"), "{first}");
    }
}

fn head_rules(h: ir::RequestHead, routes: Vec<ir::Route>, up: Vec<Upstream>) -> ir::Snapshot {
    let mut snap = snapshot(routes, up);
    snap.listeners[0].head = Some(h);
    snap
}

/// Requests may not switch to the protocols refused; others go on.
#[test]
fn refused_upgrades() {
    use path_match::Kind::Prefix;
    let up = echo("a").addr;
    let snap = head_rules(
        ir::RequestHead {
            refused_upgrades: vec!["foo".into()],
            ..Default::default()
        },
        vec![route(Prefix, "/", proxy(0))],
        vec![upstream(&[up], 0)],
    );
    let (_, addr) = start(&snap);
    for (to, want) in [("FOO", "HTTP/1.1 403"), ("bar", "HTTP/1.1 200")] {
        let mut s = client(addr);
        write!(
            s,
            "GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: {to}\r\n\r\n"
        )
        .unwrap();
        let (head, _) = read_response(&mut s);
        assert!(head.starts_with(want), "{to}: {head}");
    }
}

/// A request with a bad path was read whole: with keep_invalid the
/// connection goes on after its 400.
#[test]
fn invalid_requests_keep_the_connection() {
    use path_match::Kind::Prefix;
    for keep in [false, true] {
        let snap = head_rules(
            ir::RequestHead {
                keep_invalid: keep,
                ..Default::default()
            },
            vec![route(Prefix, "/", proxy(0))],
            vec![upstream(&[echo("a").addr], 0)],
        );
        let (_, addr) = start(&snap);
        let mut s = client(addr);
        s.write_all(b"GET /../x HTTP/1.1\r\nHost: a\r\n\r\n")
            .unwrap();
        let (head, _) = read_response(&mut s);
        assert!(head.starts_with("HTTP/1.1 400"), "{head}");
        assert_eq!(!head.contains("Connection: close"), keep, "{head}");
        if keep {
            s.write_all(b"GET /b HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
            assert!(read_response(&mut s).0.starts_with("HTTP/1.1 200"));
        }
    }
}

/// With forward_expect the upstream answers Expect: with a 100, which the
/// client gets before it sends the body, or with a final answer.
#[test]
fn forwarded_expect() {
    use path_match::Kind::Prefix;
    for refuse in [false, true] {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let up = l.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut got = Vec::new();
            let mut b = [0u8; 1024];
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut b).unwrap();
                assert!(n > 0);
                got.extend_from_slice(&b[..n]);
            }
            let head = String::from_utf8(got).unwrap().to_ascii_lowercase();
            assert!(head.contains("expect: 100-continue"), "{head}");
            assert!(head.ends_with("\r\n\r\n"), "body before the 100: {head}");
            if refuse {
                s.write_all(b"HTTP/1.1 417 No\r\nContent-Length: 0\r\n\r\n")
                    .unwrap();
                return;
            }
            s.write_all(
                b"HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n",
            )
            .unwrap();
            let mut body = [0u8; 5];
            s.read_exact(&mut body).unwrap();
            assert_eq!(&body, b"hello");
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .unwrap();
        });
        let snap = head_rules(
            ir::RequestHead {
                forward_expect: true,
                ..Default::default()
            },
            vec![route(Prefix, "/", proxy(0))],
            vec![upstream(&[up], 0)],
        );
        let (_, addr) = start(&snap);
        let mut s = client(addr);
        s.write_all(
            b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n",
        )
        .unwrap();
        if refuse {
            assert!(read_response(&mut s).0.starts_with("HTTP/1.1 417"));
        } else {
            let mut interim = [0u8; 25];
            s.read_exact(&mut interim).unwrap();
            assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
            s.write_all(b"hello").unwrap();
            assert!(read_response(&mut s).0.starts_with("HTTP/1.1 200"));
        }
        t.join().unwrap();
    }
}

/// Lines when a request arrives, when its connection switches protocols and
/// while it runs, in the site's further logs too.
#[test]
fn access_log_events() {
    use path_match::Kind::Prefix;
    let dir = std::env::temp_dir().join(format!("pxlogev-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = |n: &str| dir.join(n).to_string_lossy().into_owned();
    let lines = |n: &str, want: usize| {
        let mut all = Vec::new();
        for _ in 0..150 {
            let text = std::fs::read_to_string(dir.join(n)).unwrap_or_default();
            all = text.lines().map(str::to_owned).collect();
            if all.len() >= want {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        all
    };
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let up = l.local_addr().unwrap();
    let t = thread::spawn(move || {
        for upgrade in [false, true] {
            let (mut s, _) = l.accept().unwrap();
            let mut got = Vec::new();
            let mut b = [0u8; 1024];
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut b).unwrap();
                assert!(n > 0);
                got.extend_from_slice(&b[..n]);
            }
            if upgrade {
                s.write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: foo\r\n\r\n",
                )
                .unwrap();
            }
            thread::sleep(Duration::from_millis(700));
            if !upgrade {
                s.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok")
                    .unwrap();
            }
        }
    });
    let mut snap = snapshot(
        vec![Route {
            access_log: Some(0),
            ..route(Prefix, "/", proxy(0))
        }],
        vec![upstream(&[up], 0)],
    );
    let log = |n: &str| ir::AccessLog {
        path: path(n),
        format: "$uri $status".into(),
        ..Default::default()
    };
    snap.access_logs = vec![
        log("plain.log"),
        ir::AccessLog {
            on_request: true,
            on_upgrade: true,
            ..log("events.log")
        },
        ir::AccessLog {
            interval_ms: 200,
            ..log("interval.log")
        },
    ];
    snap.sites[0].more_access_logs = vec![1, 2];
    let (_, addr) = start(&snap);

    let mut s = client(addr);
    let began = std::time::Instant::now();
    s.write_all(b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    assert_eq!(lines("events.log", 1), ["/a -"], "before the answer");
    assert!(read_response(&mut s).0.starts_with("HTTP/1.1 200"));
    // One line each 200 ms and one at the end.
    let most = began.elapsed().as_millis() as usize / 200 + 1;
    assert_eq!(lines("events.log", 2), ["/a -", "/a 200"]);
    assert_eq!(lines("plain.log", 1), ["/a 200"]);
    let every = lines("interval.log", 3);
    assert!((3..=most).contains(&every.len()), "{most}: {every:?}");
    assert_eq!(every[0], "/a -");
    assert_eq!(every.last().unwrap(), "/a 200");

    let mut s = client(addr);
    s.write_all(b"GET /b HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: foo\r\n\r\n")
        .unwrap();
    let mut rest = Vec::new();
    s.read_to_end(&mut rest).unwrap();
    assert!(rest.starts_with(b"HTTP/1.1 101"));
    assert_eq!(lines("events.log", 5)[2..], ["/b -", "/b 101", "/b 101"]);
    t.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
