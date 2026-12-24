//! nginx tunnel_pass: HTTP/1.1 CONNECT relayed to an upstream.

mod common;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::thread;
use std::time::Duration;

use proxelo_api::snapshot::v1::{
    self as ir, Action, HostMatch, Listener, PathMatch, ProxyAction, Resolver, Route, Site, Target,
    TunnelAction, Upstream, action, host_match, path_match,
};
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;

/// A DNS server answering A queries for names ending in `.test` with
/// 127.0.0.1, NXDOMAIN for others.
fn dns() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = s.local_addr().unwrap();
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
            let qtype = u16::from_be_bytes([q[i + 1], q[i + 2]]);
            let found = name.join(".").ends_with(".test");
            let mut r = q[..i + 5].to_vec();
            r[2] = 0x81;
            r[3] = if found { 0x80 } else { 0x83 };
            r[6..12].copy_from_slice(&[0; 6]);
            if found && qtype == 1 {
                r[7] = 1;
                r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                r.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
            }
            s.send_to(&r, from).unwrap();
        }
    });
    addr
}

/// A TCP upstream that answers `name:` and each chunk it reads.
fn echo(name: &'static str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            thread::spawn(move || {
                let mut b = [0u8; 4096];
                while let Ok(n) = s.read(&mut b) {
                    if n == 0 || s.write_all(format!("{name}:").as_bytes()).is_err() {
                        return;
                    }
                    if s.write_all(&b[..n]).is_err() {
                        return;
                    }
                }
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

fn tunnel(upstream: u32, target: &str) -> action::Kind {
    action::Kind::Tunnel(TunnelAction {
        proxy: Some(ProxyAction {
            upstream,
            target: target.into(),
            connect_timeout_ms: 2000,
            read_timeout_ms: 5000,
            send_timeout_ms: 5000,
            ..Default::default()
        }),
    })
}

fn site(name: &str, listener: u32, routes: Vec<Route>) -> Site {
    Site {
        listeners: vec![listener],
        hostnames: vec![HostMatch {
            kind: host_match::Kind::Exact as i32,
            value: name.into(),
        }],
        routes,
        ..Default::default()
    }
}

/// Listeners `a` (two sites: tunnel.test tunnels, plain.test does not) and
/// `b` (tunnels to the fixed upstream); upstreams 0 dynamic, 1 fixed.
fn snapshot(ns: SocketAddr, fixed: SocketAddr) -> (ir::Snapshot, SocketAddr, SocketAddr) {
    let (la, lb) = (
        TcpListener::bind("127.0.0.1:0").unwrap(),
        TcpListener::bind("127.0.0.1:0").unwrap(),
    );
    let (a, b) = (la.local_addr().unwrap(), lb.local_addr().unwrap());
    drop((la, lb));
    let snap = ir::Snapshot {
        revision: 1,
        listeners: vec![
            Listener {
                address: a.to_string(),
                ..Default::default()
            },
            Listener {
                address: b.to_string(),
                ..Default::default()
            },
        ],
        sites: vec![
            site(
                "tunnel.test",
                0,
                vec![route("/", tunnel(0, "$host:$request_port"))],
            ),
            site(
                "plain.test",
                0,
                vec![route(
                    "/",
                    action::Kind::Return(ir::ReturnAction {
                        status: 200,
                        ..Default::default()
                    }),
                )],
            ),
            site("fixed.test", 1, vec![route("/", tunnel(1, ""))]),
        ],
        upstreams: vec![
            Upstream {
                id: "dyn".into(),
                dynamic: true,
                resolver: Some(Resolver {
                    servers: vec![ns.to_string()],
                    no_ipv6: true,
                    timeout_ms: 2000,
                    ..Default::default()
                }),
                ..Default::default()
            },
            Upstream {
                id: "fixed".into(),
                targets: vec![Target {
                    address: fixed.to_string(),
                    weight: 1,
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    (snap, a, b)
}

/// Sends `head`, then `after` once a 200 came; returns all that was read
/// until the connection closed or went quiet.
fn talk(addr: SocketAddr, head: &str, after: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_millis(1500)))
        .unwrap();
    s.write_all(head.as_bytes()).unwrap();
    let mut out = Vec::new();
    let mut b = [0u8; 4096];
    let mut sent = false;
    loop {
        match s.read(&mut b) {
            Ok(n) if n > 0 => out.extend_from_slice(&b[..n]),
            _ => break,
        }
        if !sent && out.windows(4).any(|w| w == b"\r\n\r\n") && out.starts_with(b"HTTP/1.1 200") {
            sent = true;
            if !after.is_empty() {
                s.write_all(after).unwrap();
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn status(resp: &str) -> &str {
    &resp[9..12]
}

#[test]
fn connect_tunnels_to_the_target() {
    let ns = dns();
    let app = echo("app");
    let fixed = echo("fixed");
    let (snap, a, b) = snapshot(ns, fixed);
    start(&snap);
    thread::sleep(Duration::from_millis(100));
    let port = app.port();

    // $host:$request_port from the request line, resolved per request; the
    // bytes after the head reach the upstream first.
    let r = talk(
        a,
        &format!("CONNECT tunnel.test:{port} HTTP/1.1\r\nHost: tunnel.test:{port}\r\n\r\nearly"),
        b"later",
    );
    assert!(r.starts_with("HTTP/1.1 200 OK\r\n"), "{r}");
    assert!(r.contains("\r\nConnection: close\r\n"), "{r}");
    assert!(!r.contains("Content-Length"), "{r}");
    // The echo reads in whatever pieces TCP delivers: early and later may
    // come as one read. Both reach it, early first.
    let body = r.split_once("\r\n\r\n").unwrap().1;
    assert!(body.starts_with("app:early"), "{r}");
    assert!(body.replace("app:", "") == "earlylater", "{r}");

    // An IP address is used as it is; Host does not pick the target.
    let r = talk(
        a,
        &format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: tunnel.test\r\n\r\n"),
        b"x",
    );
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(r.ends_with("app:x"), "{r}");

    // A fixed upstream; the request line's target does not matter.
    let r = talk(
        b,
        "CONNECT fixed.test:1 HTTP/1.1\r\nHost: fixed.test:1\r\n\r\n",
        b"y",
    );
    assert!(r.ends_with("fixed:y"), "{r}");

    // A name that does not resolve, and a port nothing listens on.
    let r = talk(
        a,
        "CONNECT nowhere.example:80 HTTP/1.1\r\nHost: tunnel.test\r\n\r\n",
        b"",
    );
    assert_eq!(status(&r), "502", "{r}");
    let closed = common::free_addr();
    let r = talk(
        a,
        &format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: tunnel.test\r\n\r\n",
            closed.port()
        ),
        b"",
    );
    assert_eq!(status(&r), "502", "{r}");
}

#[test]
fn connect_is_refused_like_nginx() {
    let ns = dns();
    let fixed = echo("fixed");
    let (snap, a, _) = snapshot(ns, fixed);
    start(&snap);
    thread::sleep(Duration::from_millis(100));

    // Other methods to a tunnel: 405, and the connection stays usable.
    let r = talk(
        a,
        "GET / HTTP/1.1\r\nHost: tunnel.test\r\nConnection: close\r\n\r\n",
        b"",
    );
    assert_eq!(status(&r), "405", "{r}");
    // CONNECT to a server without a tunnel, or over HTTP/1.0: 405.
    let r = talk(
        a,
        "CONNECT plain.test:80 HTTP/1.1\r\nHost: plain.test\r\n\r\n",
        b"",
    );
    assert_eq!(status(&r), "405", "{r}");
    assert!(r.contains("Connection: close"), "{r}");
    let r = talk(
        a,
        "CONNECT tunnel.test:80 HTTP/1.0\r\nHost: tunnel.test\r\n\r\n",
        b"",
    );
    assert_eq!(status(&r), "405", "{r}");
    // A body, or a target that is not host:port: 400.
    let r = talk(
        a,
        "CONNECT tunnel.test:80 HTTP/1.1\r\nHost: tunnel.test\r\nContent-Length: 3\r\n\r\nabc",
        b"",
    );
    assert_eq!(status(&r), "400", "{r}");
    let r = talk(
        a,
        "CONNECT tunnel.test HTTP/1.1\r\nHost: tunnel.test\r\n\r\n",
        b"",
    );
    assert_eq!(status(&r), "400", "{r}");
}

#[test]
fn a_failed_connect_moves_on_unless_off() {
    let ns = dns();
    let alive = echo("alive");
    let dead = common::free_addr();
    for off in [false, true] {
        let (mut snap, _, b) = snapshot(ns, alive);
        // Round robin starts at the first target: the dead one.
        snap.upstreams[1].targets.insert(
            0,
            Target {
                address: dead.to_string(),
                weight: 1,
                ..Default::default()
            },
        );
        if off {
            let Some(action::Kind::Tunnel(t)) = snap.sites[2].routes[0]
                .action
                .as_mut()
                .and_then(|a| a.kind.as_mut())
            else {
                unreachable!()
            };
            t.proxy.as_mut().unwrap().next_upstream = vec![ir::NextUpstream::Off as i32];
        }
        start(&snap);
        thread::sleep(Duration::from_millis(100));
        let r = talk(
            b,
            "CONNECT fixed.test:1 HTTP/1.1\r\nHost: fixed.test\r\n\r\n",
            b"z",
        );
        if off {
            assert_eq!(status(&r), "502", "{r}");
        } else {
            assert!(r.ends_with("alive:z"), "{r}");
        }
    }
}

#[test]
fn tunnels_are_validated() {
    let (snap, _, _) = snapshot(
        "127.0.0.1:53".parse().unwrap(),
        "127.0.0.1:1".parse().unwrap(),
    );
    let mut s = snap.clone();
    s.sites[0].routes[0] = route("/", tunnel(0, ""));
    let e = proxelo_snapshot::validate(&s).unwrap_err().to_string();
    assert!(
        e.contains("action.tunnel.proxy.upstream") && e.contains("needs a target"),
        "{e}"
    );
    let mut s = snap.clone();
    s.sites[2].routes[0] = route("/", tunnel(1, "$host:1"));
    let e = proxelo_snapshot::validate(&s).unwrap_err().to_string();
    assert!(e.contains("must be dynamic with a target"), "{e}");
    let mut s = snap.clone();
    s.sites[2].routes[0] = route("/", tunnel(5, ""));
    let e = proxelo_snapshot::validate(&s).unwrap_err().to_string();
    assert!(e.contains("no such upstream"), "{e}");
    let mut s = snap;
    s.sites[2].routes[0] = route("/", action::Kind::Tunnel(TunnelAction { proxy: None }));
    let e = proxelo_snapshot::validate(&s).unwrap_err().to_string();
    assert!(
        e.contains("action.tunnel.proxy") && e.contains("missing"),
        "{e}"
    );
}

/// Sets the read and send timeouts of the fixed tunnel.
fn fixed_timeouts(snap: &mut ir::Snapshot, read_ms: u64, send_ms: u64) {
    let Some(action::Kind::Tunnel(t)) = snap.sites[2].routes[0]
        .action
        .as_mut()
        .and_then(|a| a.kind.as_mut())
    else {
        unreachable!()
    };
    let p = t.proxy.as_mut().unwrap();
    p.read_timeout_ms = read_ms as _;
    p.send_timeout_ms = send_ms as _;
}

/// A tunnel through the fixed site, its 200 read.
fn open_fixed(addr: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(b"CONNECT fixed.test:1 HTTP/1.1\r\nHost: fixed.test\r\n\r\n")
        .unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut b).unwrap();
        head.push(b[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 200"));
    s
}

/// nginx: data in either direction restarts the read timeout, so a client
/// that only listens is not cut off while the upstream sends.
#[test]
fn a_silent_client_keeps_a_busy_tunnel() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let up = l.local_addr().unwrap();
    thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        for _ in 0..12 {
            thread::sleep(Duration::from_millis(200));
            if s.write_all(b"x").is_err() {
                return;
            }
        }
        // Then quiet: the timeout ends the tunnel.
        thread::sleep(Duration::from_secs(20));
    });
    let (mut snap, _, b) = snapshot(dns(), up);
    fixed_timeouts(&mut snap, 1000, 5000);
    start(&snap);
    thread::sleep(Duration::from_millis(100));
    let mut s = open_fixed(b);
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    assert_eq!(out.len(), 12);
}

/// tunnel_send_timeout bounds writes to an upstream that stopped reading,
/// also when the read timeout is longer.
#[test]
fn an_upstream_that_does_not_read_ends_the_tunnel() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let up = l.local_addr().unwrap();
    thread::spawn(move || {
        let (_s, _) = l.accept().unwrap();
        thread::sleep(Duration::from_secs(60));
    });
    let (mut snap, _, b) = snapshot(dns(), up);
    fixed_timeouts(&mut snap, 60_000, 1000);
    start(&snap);
    thread::sleep(Duration::from_millis(100));
    let mut s = open_fixed(b);
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let chunk = vec![0u8; 1 << 20];
    let e = loop {
        if let Err(e) = s.write_all(&chunk) {
            break e;
        }
    };
    assert!(
        !matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
        "still open: {e}"
    );
}
