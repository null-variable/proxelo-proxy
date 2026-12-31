//! Proxy targets chosen per request and per session (nginx proxy_pass
//! with variables), resolved with a fake DNS server.

mod common;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use proxelo_api::snapshot::v1::{
    self as ir, Action, HostMatch, Listener, PathMatch, ProxyAction, Resolver, Route, Site, Target,
    Upstream, action, host_match, path_match,
};
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;

/// A DNS server answering A queries for names ending in `.test` with
/// 127.0.0.1 (TTL 60), NXDOMAIN for others; the questions it got.
fn dns() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = s.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    thread::spawn(move || {
        let mut b = [0u8; 512];
        loop {
            let (n, from) = s.recv_from(&mut b).unwrap();
            let q = &b[..n];
            let mut i = 12;
            let mut name = Vec::new();
            while q[i] != 0 {
                let l = q[i] as usize;
                name.push(String::from_utf8_lossy(&q[i + 1..i + 1 + l]).into_owned());
                i += 1 + l;
            }
            let qend = i + 5;
            let qtype = u16::from_be_bytes([q[i + 1], q[i + 2]]);
            let name = name.join(".");
            let found = name.ends_with(".test");
            seen2.lock().unwrap().push(name);
            let mut r = q[..qend].to_vec();
            r[2] = 0x81;
            r[3] = if found { 0x80 } else { 0x83 };
            r[6..12].copy_from_slice(&[0, 0, 0, 0, 0, 0]);
            if found && qtype == 1 {
                r[7] = 1;
                r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                r.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
            }
            s.send_to(&r, from).unwrap();
        }
    });
    (addr, seen)
}

/// An HTTP upstream answering `name` and the request line and Host header
/// it got.
fn backend(name: &'static str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            thread::spawn(move || {
                let mut buf = Vec::new();
                let mut b = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut b) {
                        Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
                        _ => return,
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let line = head.lines().next().unwrap_or_default();
                let host = head
                    .lines()
                    .find_map(|l| l.strip_prefix("Host: "))
                    .unwrap_or_default();
                let body = format!("{name} {line} {host}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    addr
}

fn start(snap: &ir::Snapshot) {
    proxelo_snapshot::validate(snap).unwrap();
    let rt = Runtime::build(snap).unwrap();
    let server = Server::new(Runtime::empty(), 2);
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let mut listeners = Listeners::new(vec![workers.handle().clone()], false);
    server.set_background(listeners.background());
    listeners.apply(&server, rt).unwrap();
    std::mem::forget(listeners);
    std::mem::forget(workers);
    std::mem::forget(server);
}

fn dynamic(resolver: Option<SocketAddr>) -> Upstream {
    Upstream {
        id: "dyn".into(),
        dynamic: true,
        resolver: resolver.map(|r| Resolver {
            servers: vec![r.to_string()],
            no_ipv6: true,
            timeout_ms: 2000,
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn site(listen: SocketAddr, target: &str, upstreams: Vec<Upstream>) -> ir::Snapshot {
    ir::Snapshot {
        revision: 1,
        listeners: vec![Listener {
            address: listen.to_string(),
            ..Default::default()
        }],
        sites: vec![Site {
            listeners: vec![0],
            hostnames: vec![HostMatch {
                kind: host_match::Kind::Exact as i32,
                value: "example.com".into(),
            }],
            routes: vec![Route {
                path: Some(PathMatch {
                    kind: path_match::Kind::Prefix as i32,
                    value: "/".into(),
                }),
                action: Some(Action {
                    kind: Some(action::Kind::Proxy(ProxyAction {
                        upstream: 0,
                        target: target.into(),
                        ..Default::default()
                    })),
                }),
                ..Default::default()
            }],
            ..Default::default()
        }],
        upstreams,
        ..Default::default()
    }
}

/// GET /x?a=1 with X-Target `target`: the status and body.
fn get(addr: SocketAddr, target: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(
        s,
        "GET /x?a=1 HTTP/1.1\r\nHost: example.com\r\nX-Target: {target}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let (head, body) = out.split_once("\r\n\r\n").unwrap();
    (head[9..12].parse().unwrap(), body.to_owned())
}

#[test]
fn http_targets_resolve_per_request() {
    let (ns, seen) = dns();
    let app = backend("app");
    let fixed = backend("fixed");
    let listen = common::free_addr();
    let mut snap = site(
        listen,
        "$http_x_target",
        vec![
            dynamic(Some(ns)),
            Upstream {
                id: "fixed".into(),
                host: "Fixed.Name".into(),
                targets: vec![Target {
                    address: fixed.to_string(),
                    weight: 1,
                    ..Default::default()
                }],
                ..Default::default()
            },
            // The first upstream of a host wins.
            Upstream {
                id: "later".into(),
                host: "fixed.name".into(),
                targets: vec![Target {
                    address: "127.0.0.1:1".into(),
                    weight: 1,
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
    );
    start(&snap);
    let port = app.port();
    // The URI of the target replaces the client's; Host has the port.
    assert_eq!(
        get(listen, &format!("app.test:{port}/p/q?b=2")),
        (200, format!("app GET /p/q?b=2 HTTP/1.1 app.test:{port}"))
    );
    // Without a URI, the client's; the answer is cached for its TTL.
    assert_eq!(
        get(listen, &format!("APP.test:{port}")),
        (200, format!("app GET /x?a=1 HTTP/1.1 APP.test:{port}"))
    );
    assert_eq!(*seen.lock().unwrap(), ["app.test"]);
    // An argument-only URI gets a slash.
    assert_eq!(
        get(listen, &format!("app.test:{port}?z")).1,
        format!("app GET /?z HTTP/1.1 app.test:{port}")
    );
    // An upstream host is used without a lookup, case-insensitively;
    // Host is the target's.
    assert_eq!(
        get(listen, "fixed.name").1,
        "fixed GET /x?a=1 HTTP/1.1 fixed.name"
    );
    // With a port it is not that upstream.
    assert_eq!(get(listen, "fixed.name:81").0, 502);
    // An IP address needs no lookup.
    assert_eq!(
        get(listen, &format!("127.0.0.1:{port}/ip")).1,
        format!("app GET /ip HTTP/1.1 127.0.0.1:{port}")
    );
    assert_eq!(get(listen, "nowhere.example:80").0, 502);
    for bad in ["", "a:b:c", "app.test:0", "app.test:x/"] {
        assert_eq!(get(listen, bad).0, 500, "{bad}");
    }
    assert_eq!(
        *seen.lock().unwrap(),
        ["app.test", "fixed.name", "nowhere.example"]
    );

    // No resolver: a name is a 502, an address still works.
    let listen = common::free_addr();
    snap.listeners[0].address = listen.to_string();
    snap.upstreams[0] = dynamic(None);
    start(&snap);
    assert_eq!(get(listen, &format!("app.test:{port}")).0, 502);
    assert_eq!(get(listen, &format!("127.0.0.1:{port}")).0, 200);
}

#[test]
fn stream_targets_resolve_per_session() {
    let (ns, seen) = dns();
    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = echo.local_addr().unwrap().port();
    thread::spawn(move || {
        for s in echo.incoming() {
            let Ok(mut s) = s else { continue };
            let _ = s.write_all(b"echo");
        }
    });
    let mut streams = Vec::new();
    // Held until all are picked, so no port comes twice.
    let mut held = Vec::new();
    for target in [
        format!("app.test:{port}"),
        "app.test".into(),
        format!("$x:{port}"),
        format!("app.test:{port}/x"),
    ] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = l.local_addr().unwrap();
        held.push(l);
        streams.push(ir::Stream {
            address: address.to_string(),
            routes: vec![ir::StreamRoute {
                upstream: 0,
                target,
                ..Default::default()
            }],
            timeout_ms: 5000,
            sets: vec![ir::RewriteSet {
                name: "x".into(),
                value: "gone.example".into(),
            }],
            ..Default::default()
        });
    }
    drop(held);
    let addrs: Vec<SocketAddr> = streams.iter().map(|s| s.address.parse().unwrap()).collect();
    start(&ir::Snapshot {
        revision: 1,
        streams,
        variables: vec!["x".into()],
        upstreams: vec![dynamic(Some(ns))],
        ..Default::default()
    });
    let read = |a: SocketAddr| {
        let mut s = TcpStream::connect(a).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    };
    assert_eq!(read(addrs[0]), "echo");
    assert_eq!(read(addrs[0]), "echo");
    // No port, and a name that is not found: the session closes.
    assert_eq!(read(addrs[1]), "");
    assert_eq!(read(addrs[2]), "");
    // A URI has no place in a stream target.
    assert_eq!(read(addrs[3]), "");
    assert_eq!(*seen.lock().unwrap(), ["app.test", "gone.example"]);
}

#[test]
fn targets_need_a_dynamic_upstream() {
    let fixed = Upstream {
        targets: vec![Target {
            address: "127.0.0.1:1".into(),
            weight: 1,
            ..Default::default()
        }],
        ..Default::default()
    };
    let err = |s: &ir::Snapshot| proxelo_snapshot::validate(s).unwrap_err().to_string();
    let listen = common::free_addr();
    assert!(err(&site(listen, "$host", vec![fixed.clone()])).contains("must be dynamic"));
    assert!(err(&site(listen, "", vec![dynamic(None)])).contains("needs a target"));
    let mut both = dynamic(None);
    both.targets = fixed.targets.clone();
    assert!(err(&site(listen, "$host", vec![both])).contains("conflicts with targets"));
    proxelo_snapshot::validate(&site(listen, "$host", vec![dynamic(None)])).unwrap();
    // For grpc too, not for gateway or memcached.
    let mut grpc = site(listen, "$host", vec![dynamic(None)]);
    let Some(action::Kind::Proxy(p)) = grpc.sites[0].routes[0].action.take().unwrap().kind else {
        unreachable!()
    };
    grpc.sites[0].routes[0].action = Some(Action {
        kind: Some(action::Kind::Grpc(ir::GrpcAction {
            proxy: Some(p.clone()),
            web: false,
            transcoder: None,
            http1_bridge: None,
        })),
    });
    proxelo_snapshot::validate(&grpc).unwrap();
    grpc.sites[0].routes[0].action = Some(Action {
        kind: Some(action::Kind::Memcached(ir::MemcachedAction {
            proxy: Some(p),
            ..Default::default()
        })),
    });
    assert!(err(&grpc).contains("is only for proxy, grpc and tunnel actions"));
}
