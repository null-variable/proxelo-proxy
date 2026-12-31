//! Upstream features over real sockets: active health checks, sticky
//! cookies and the request queue.
mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use proxelo_api::snapshot::v1::{
    self as ir, Action, HealthCheck, HostMatch, Listener, PathMatch, ProxyAction, Route, Site,
    Sticky, Target, Upstream, action, health_check, host_match, path_match, sticky,
};
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;

fn snapshot(up: Upstream) -> ir::Snapshot {
    let addr = common::free_addr();
    ir::Snapshot {
        revision: 1,
        listeners: vec![Listener {
            address: addr.to_string(),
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
                        ..Default::default()
                    })),
                }),
                ..Default::default()
            }],
            ..Default::default()
        }],
        upstreams: vec![up],
        ..Default::default()
    }
}

fn upstream(addrs: &[SocketAddr]) -> Upstream {
    Upstream {
        targets: addrs
            .iter()
            .map(|a| Target {
                address: a.to_string(),
                weight: 1,
                ..Default::default()
            })
            .collect(),
        max_fails: 0,
        ..Default::default()
    }
}

fn start(snap: &ir::Snapshot) -> SocketAddr {
    proxelo_snapshot::validate(snap).unwrap();
    let rt = Runtime::build(snap).unwrap();
    let addr = rt.listeners[0].addrs[0];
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
    addr
}

/// An upstream answering `name` with a status that `healthy` switches
/// between 200 and 503, one request per connection.
fn backend(name: &'static str, healthy: Arc<AtomicBool>, delay: Duration) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let healthy = healthy.clone();
            thread::spawn(move || {
                let mut buf = Vec::new();
                let mut b = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut b) {
                        Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
                        _ => return,
                    }
                }
                thread::sleep(delay);
                let status = if healthy.load(Ordering::SeqCst) {
                    "200 OK"
                } else {
                    "503 Service Unavailable"
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{name}",
                    name.len()
                );
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    addr
}

fn get(addr: SocketAddr, extra: &str) -> (String, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(
        s,
        "GET /x HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n{extra}\r\n"
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let (head, body) = out.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

#[test]
fn active_health_check_takes_a_target_out_and_back() {
    let a_ok = Arc::new(AtomicBool::new(true));
    let a = backend("a", a_ok.clone(), Duration::ZERO);
    let b = backend("b", Arc::new(AtomicBool::new(true)), Duration::ZERO);
    let mut up = upstream(&[a, b]);
    up.health_check = Some(HealthCheck {
        kind: health_check::Kind::Http.into(),
        interval_ms: 50,
        timeout_ms: 500,
        ..Default::default()
    });
    let addr = start(&snapshot(up));
    let bodies = |n| (0..n).map(|_| get(addr, "").1).collect::<Vec<_>>();
    assert!(bodies(4).contains(&"a".to_owned()));
    a_ok.store(false, Ordering::SeqCst);
    thread::sleep(Duration::from_millis(300));
    assert!(bodies(6).iter().all(|b| b == "b"), "a is out");
    a_ok.store(true, Ordering::SeqCst);
    thread::sleep(Duration::from_millis(300));
    assert!(bodies(6).contains(&"a".to_owned()), "a is back");
}

#[test]
fn sticky_cookie_pins_the_target() {
    let on = Arc::new(AtomicBool::new(true));
    let a = backend("a", on.clone(), Duration::ZERO);
    let b = backend("b", on, Duration::ZERO);
    let mut up = upstream(&[a, b]);
    up.sticky = Some(Sticky {
        kind: sticky::Kind::Cookie.into(),
        cookie: "srv".into(),
        http_only: true,
        ..Default::default()
    });
    let addr = start(&snapshot(up));
    let (head, first) = get(addr, "");
    let cookie = head
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: srv="))
        .expect("sticky cookie set");
    assert!(cookie.ends_with("; Path=/; HttpOnly"), "{cookie}");
    let value = &cookie[..8];
    for _ in 0..6 {
        let (head, body) = get(addr, &format!("Cookie: x=1; srv={value}\r\n"));
        assert_eq!(body, first);
        assert!(!head.contains("Set-Cookie"), "already pinned: {head}");
    }
}

#[test]
fn queue_waits_for_max_conns() {
    let on = Arc::new(AtomicBool::new(true));
    let a = backend("a", on, Duration::from_millis(150));
    let mut up = upstream(&[a]);
    up.targets[0].max_conns = 1;
    up.queue_size = 4;
    up.queue_timeout_ms = 5000;
    let addr = start(&snapshot(up));
    let reqs: Vec<_> = (0..3)
        .map(|_| thread::spawn(move || get(addr, "")))
        .collect();
    for r in reqs {
        let (head, body) = r.join().unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert_eq!(body, "a");
    }

    // Without a queue the second concurrent request fails at once.
    let on = Arc::new(AtomicBool::new(true));
    let a = backend("a", on, Duration::from_millis(300));
    let mut up = upstream(&[a]);
    up.targets[0].max_conns = 1;
    let addr = start(&snapshot(up));
    let slow = thread::spawn(move || get(addr, ""));
    thread::sleep(Duration::from_millis(100));
    let (head, _) = get(addr, "");
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    assert!(slow.join().unwrap().0.starts_with("HTTP/1.1 200"));
}

/// An upstream answering `name` that starts a session with
/// `Set-Cookie: sid=<name>-<n>` for a request without a sid cookie.
fn session_backend(name: &'static str) -> SocketAddr {
    slow_session_backend(name, Duration::ZERO)
}

/// `session_backend` that sends the body `delay` after the head.
fn slow_session_backend(name: &'static str, delay: Duration) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for (n, s) in l.incoming().enumerate() {
            let mut s = s.unwrap();
            let mut buf = Vec::new();
            let mut b = [0u8; 4096];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut b) {
                    Ok(k) if k > 0 => buf.extend_from_slice(&b[..k]),
                    _ => break,
                }
            }
            let set = if String::from_utf8_lossy(&buf).contains("sid=") {
                String::new()
            } else {
                format!("Set-Cookie: SID = {name}-{n}; Path=/\r\n")
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\n{set}Content-Length: {}\r\nConnection: close\r\n\r\n",
                name.len()
            );
            thread::spawn(move || {
                let _ = s.write_all(resp.as_bytes());
                thread::sleep(delay);
                let _ = s.write_all(name.as_bytes());
            });
        }
    });
    addr
}

#[test]
fn sticky_learn_follows_the_session() {
    let a = session_backend("a");
    let b = session_backend("b");
    let mut up = upstream(&[a, b]);
    up.sticky = Some(Sticky {
        kind: sticky::Kind::Learn.into(),
        lookup: vec!["$cookie_sid".into()],
        create: vec!["$upstream_cookie_sid".into()],
        timeout_ms: 60_000,
        max_sessions: 100,
        ..Default::default()
    });
    let addr = start(&snapshot(up));
    // Round robin alternates; each new session is learned on its target.
    let mut sessions = Vec::new();
    for _ in 0..4 {
        let (head, body) = get(addr, "");
        let sid = head
            .lines()
            .find_map(|l| l.strip_prefix("Set-Cookie: SID = "))
            .and_then(|v| v.split(';').next())
            .expect("session started")
            .to_owned();
        assert!(sid.starts_with(&body), "{sid} from {body}");
        sessions.push((sid, body));
    }
    assert!(sessions.iter().any(|(_, b)| b == "a") && sessions.iter().any(|(_, b)| b == "b"));
    for (sid, body) in &sessions {
        for _ in 0..3 {
            let (_, got) = get(addr, &format!("Cookie: x=1; sid={sid}\r\n"));
            assert_eq!(&got, body, "session {sid}");
        }
    }
    // An unknown session is balanced, and not learned without a create value.
    let got: Vec<String> = (0..4)
        .map(|_| get(addr, "Cookie: sid=nobody\r\n").1)
        .collect();
    assert!(
        got.contains(&"a".into()) && got.contains(&"b".into()),
        "{got:?}"
    );
}

#[test]
fn sticky_learn_sessions_expire_and_cap() {
    let a = session_backend("a");
    let b = session_backend("b");
    let mut up = upstream(&[a, b]);
    up.sticky = Some(Sticky {
        kind: sticky::Kind::Learn.into(),
        lookup: vec!["$cookie_sid".into()],
        create: vec!["$upstream_cookie_sid".into()],
        timeout_ms: 400,
        max_sessions: 1,
        learn_after_header: true,
        ..Default::default()
    });
    let addr = start(&snapshot(up));
    let sid = |head: &str| {
        head.lines()
            .find_map(|l| l.strip_prefix("Set-Cookie: SID = "))
            .and_then(|v| v.split(';').next())
            .unwrap()
            .to_owned()
    };
    let (h1, b1) = get(addr, "");
    let s1 = sid(&h1);
    let pinned =
        |s: &str, body: &str| (0..4).all(|_| get(addr, &format!("Cookie: sid={s}\r\n")).1 == body);
    assert!(pinned(&s1, &b1));
    // With room for one session, the second replaces the first.
    let (h2, b2) = get(addr, "");
    let s2 = sid(&h2);
    assert!(pinned(&s2, &b2));
    assert!(!pinned(&s1, &b1), "{s1} was replaced");
    // Unused past the timeout, a session is forgotten; use keeps it alive.
    for _ in 0..3 {
        thread::sleep(Duration::from_millis(200));
        assert!(pinned(&s2, &b2), "{s2} kept alive by use");
    }
    thread::sleep(Duration::from_millis(500));
    assert!(!pinned(&s2, &b2), "{s2} expired");
}

#[test]
fn sticky_learn_sessions_survive_a_reload() {
    let a = session_backend("a");
    let b = session_backend("b");
    let mut up = upstream(&[a, b]);
    up.sticky = Some(Sticky {
        kind: sticky::Kind::Learn.into(),
        lookup: vec!["$cookie_sid".into()],
        create: vec!["$upstream_cookie_sid".into()],
        timeout_ms: 60_000,
        max_sessions: 100,
        ..Default::default()
    });
    up.id = "app".into();
    let snap = snapshot(up);
    let rt = Runtime::build(&snap).unwrap();
    let addr = rt.listeners[0].addrs[0];
    let server = Server::new(Runtime::empty(), 2);
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let mut listeners = Listeners::new(vec![workers.handle().clone()], false);
    listeners.apply(&server, rt).unwrap();
    let mut pinned = Vec::new();
    for _ in 0..2 {
        let (head, body) = get(addr, "");
        let sid = head
            .lines()
            .find_map(|l| l.strip_prefix("Set-Cookie: SID = "))
            .and_then(|v| v.split(';').next())
            .unwrap()
            .to_owned();
        pinned.push((sid, body));
    }
    server.swap(Runtime::build(&snap).unwrap()).unwrap();
    for (sid, body) in &pinned {
        for _ in 0..3 {
            assert_eq!(&get(addr, &format!("Cookie: sid={sid}\r\n")).1, body);
        }
    }
    drop(listeners);
    std::mem::forget(workers);
}

#[test]
fn sticky_learn_header_learns_before_the_body() {
    for after_header in [true, false] {
        let a = slow_session_backend("a", Duration::from_millis(600));
        let b = slow_session_backend("b", Duration::from_millis(600));
        let mut up = upstream(&[a, b]);
        up.sticky = Some(Sticky {
            kind: sticky::Kind::Learn.into(),
            lookup: vec!["$cookie_sid".into()],
            create: vec!["$upstream_cookie_sid".into()],
            timeout_ms: 60_000,
            max_sessions: 100,
            learn_after_header: after_header,
            ..Default::default()
        });
        let addr = start(&snapshot(up));
        // The first response (target a, session a-0) is still streaming
        // while the next requests carry its session.
        let first = thread::spawn(move || get(addr, ""));
        thread::sleep(Duration::from_millis(200));
        let got: Vec<String> = (0..2)
            .map(|_| thread::spawn(move || get(addr, "Cookie: sid=a-0\r\n").1))
            .collect::<Vec<_>>()
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect();
        assert_eq!(first.join().unwrap().1, "a");
        if after_header {
            assert_eq!(got, ["a", "a"], "learned at the head");
        } else {
            assert!(got.contains(&"b".into()), "not learned yet: {got:?}");
        }
    }
}

/// An upstream that answers an Upgrade request with 101 and the request
/// head it got, then echoes bytes upper-cased; a plain request gets 200.
fn upgrade_backend() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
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
                let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
                if !head.contains("\r\nupgrade: websocket\r\n") {
                    let body = head.replace("\r\n", "|");
                    let _ = write!(
                        s,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    return;
                }
                let body = head.replace("\r\n", "|");
                let _ = write!(
                    s,
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: abc\r\nX-Head: {body}\r\n\r\n"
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
    addr
}

fn read_head(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut b = [0u8; 4096];
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(i + 4);
            return (String::from_utf8(buf).unwrap(), rest);
        }
        let n = s.read(&mut b).unwrap();
        assert!(n > 0, "closed before the head");
        buf.extend_from_slice(&b[..n]);
    }
}

#[test]
fn websocket_upgrade_is_relayed() {
    let addr = start(&snapshot(upstream(&[upgrade_backend()])));
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    // The first frame rides with the head.
    s.write_all(
        b"GET /ws HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: k\r\n\r\nhello",
    )
    .unwrap();
    let (head, mut rest) = read_head(&mut s);
    let lower = head.to_lowercase();
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
    assert!(lower.contains("\r\nupgrade: websocket\r\n"), "{head}");
    assert!(lower.contains("\r\nconnection: upgrade\r\n"), "{head}");
    assert!(
        lower.contains("\r\nsec-websocket-accept: abc\r\n"),
        "{head}"
    );
    // The upstream got the switch, the key and no keep-alive token.
    assert!(lower.contains("|connection: upgrade|"), "{head}");
    assert!(lower.contains("|sec-websocket-key: k|"), "{head}");
    assert!(!lower.contains("keep-alive"), "{head}");
    while rest.len() < 5 {
        let mut b = [0u8; 64];
        let n = s.read(&mut b).unwrap();
        assert!(n > 0);
        rest.extend_from_slice(&b[..n]);
    }
    assert_eq!(rest, b"HELLO");
    // Later bytes go both ways on the same connection.
    for msg in [&b"ping"[..], b"second frame"] {
        s.write_all(msg).unwrap();
        let mut got = vec![0u8; msg.len()];
        s.read_exact(&mut got).unwrap();
        assert_eq!(got, msg.to_ascii_uppercase());
    }
}

#[test]
fn upgrade_needs_connection_upgrade() {
    let addr = start(&snapshot(upstream(&[upgrade_backend()])));
    // Upgrade without the Connection token is not a switch: the header is
    // hop-by-hop and dropped.
    let (head, body) = get(addr, "Upgrade: websocket\r\n");
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    assert!(!body.contains("upgrade"), "{body}");
}

#[test]
fn unix_socket_target() {
    let dir = std::env::temp_dir().join(format!("pxunix-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("app.sock");
    let _ = std::fs::remove_file(&path);
    let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            thread::spawn(move || {
                let mut buf = Vec::new();
                let mut b = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut b) {
                        Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
                        _ => return,
                    }
                }
                // The body is the Host the proxy sent.
                let head = String::from_utf8_lossy(&buf).into_owned();
                let host = head
                    .lines()
                    .find_map(|l| l.strip_prefix("Host: "))
                    .unwrap_or("")
                    .to_owned();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{host}",
                    host.len()
                );
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    let mut up = upstream(&[]);
    up.targets.push(Target {
        address: format!("unix:{}", path.display()),
        weight: 1,
        ..Default::default()
    });
    up.health_check = Some(HealthCheck {
        kind: health_check::Kind::Http.into(),
        interval_ms: 50,
        timeout_ms: 500,
        ..Default::default()
    });
    let addr = start(&snapshot(up));
    thread::sleep(Duration::from_millis(150));
    let (head, body) = get(addr, "");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(body, "localhost");
    let _ = std::fs::remove_dir_all(&dir);
}

/// An upstream answering 503 for its first `fails` requests, then 200;
/// counts the requests in `seen`.
fn flaky_backend(fails: usize, seen: Arc<std::sync::atomic::AtomicUsize>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let n = seen.fetch_add(1, Ordering::SeqCst);
            let mut buf = Vec::new();
            let mut b = [0u8; 4096];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut b) {
                    Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
                    _ => break,
                }
            }
            let status = if n < fails {
                "503 Service Unavailable"
            } else {
                "200 OK"
            };
            let _ = write!(
                s,
                "HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            );
        }
    });
    addr
}

fn proxy_of(snap: &mut ir::Snapshot) -> &mut ProxyAction {
    match &mut snap.sites[0].routes[0].action {
        Some(Action {
            kind: Some(action::Kind::Proxy(p)),
        }) => p,
        _ => unreachable!(),
    }
}

#[test]
fn outlier_detection_ejects_a_failing_target() {
    let bad_on = Arc::new(AtomicBool::new(false));
    let bad = backend("bad", bad_on.clone(), Duration::ZERO);
    let good = backend("good", Arc::new(AtomicBool::new(true)), Duration::ZERO);
    let mut up = upstream(&[bad, good]);
    up.outlier_detection = Some(ir::OutlierDetection {
        consecutive_gateway_errors: 2,
        base_ejection_ms: 60_000,
        max_ejection_percent: 50,
        ..Default::default()
    });
    let addr = start(&snapshot(up));
    // Round robin: the bad target answers 503 twice in four requests and
    // is then out; the good one takes every request after.
    let first: Vec<String> = (0..4).map(|_| get(addr, "").0).collect();
    assert_eq!(first.iter().filter(|h| h.contains(" 503 ")).count(), 2);
    for _ in 0..6 {
        let (head, body) = get(addr, "");
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert_eq!(body, "good");
    }
}

#[test]
fn circuit_breaker_answers_503_over_max_requests() {
    let slow = backend(
        "a",
        Arc::new(AtomicBool::new(true)),
        Duration::from_millis(400),
    );
    let mut up = upstream(&[slow]);
    up.circuit_breaker = Some(ir::CircuitBreaker {
        max_requests: 1,
        ..Default::default()
    });
    let addr = start(&snapshot(up));
    let held = thread::spawn(move || get(addr, ""));
    thread::sleep(Duration::from_millis(150));
    let (head, _) = get(addr, "");
    assert!(head.starts_with("HTTP/1.1 503"), "{head}");
    assert!(held.join().unwrap().0.starts_with("HTTP/1.1 200"));
    // Once the request in progress is done, the next one passes.
    assert!(get(addr, "").0.starts_with("HTTP/1.1 200"));
}

/// Keeps connections alive and answers each request, after `delay`, with
/// "<connection number> <what came before the request>".
fn counting_backend(delay: Duration) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for (n, s) in l.incoming().enumerate() {
            let mut s = s.unwrap();
            thread::spawn(move || {
                let (mut buf, mut first) = (Vec::new(), None);
                let mut b = [0; 4096];
                loop {
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n")
                        || !buf.windows(4).any(|w| w == b"GET ")
                    {
                        match s.read(&mut b) {
                            Ok(k) if k > 0 => buf.extend_from_slice(&b[..k]),
                            _ => return,
                        }
                    }
                    let at = buf.windows(4).position(|w| w == b"GET ").unwrap();
                    let head = first.get_or_insert_with(|| buf[..at].to_vec());
                    let body = format!("{n} {}", head.escape_ascii());
                    buf.clear();
                    thread::sleep(delay);
                    let r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if s.write_all(r.as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

#[test]
fn max_connections_waits_for_a_connection() {
    let mut up = upstream(&[counting_backend(Duration::from_millis(150))]);
    up.keepalive_idle = 4;
    up.queue_timeout_ms = 5000;
    up.circuit_breaker = Some(ir::CircuitBreaker {
        max_connections: 1,
        ..Default::default()
    });
    let addr = start(&snapshot(up.clone()));
    let reqs: Vec<_> = (0..4)
        .map(|_| thread::spawn(move || get(addr, "")))
        .collect();
    for r in reqs {
        let (head, body) = r.join().unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert_eq!(body, "0 ", "one connection serves them all");
    }
    // The wait ends with the queue timeout.
    up.targets = upstream(&[counting_backend(Duration::from_millis(600))]).targets;
    up.queue_timeout_ms = 100;
    let addr = start(&snapshot(up));
    let held = thread::spawn(move || get(addr, ""));
    thread::sleep(Duration::from_millis(150));
    let (head, _) = get(addr, "");
    assert!(head.starts_with("HTTP/1.1 503"), "{head}");
    assert!(held.join().unwrap().0.starts_with("HTTP/1.1 200"));
}

#[test]
fn proxy_protocol_names_the_client() {
    let mut up = upstream(&[counting_backend(Duration::ZERO)]);
    up.keepalive_idle = 4;
    up.proxy_protocol = 1;
    let addr = start(&snapshot(up.clone()));
    // Two requests of one client share a connection, another gets its own.
    let twice = |addr: SocketAddr| {
        let mut s = TcpStream::connect(addr).unwrap();
        let me = s.local_addr().unwrap();
        let bodies: Vec<String> = (0..2)
            .map(|_| {
                s.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
                    .unwrap();
                let (head, mut body) = read_head(&mut s);
                let n: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .unwrap()
                    .parse()
                    .unwrap();
                while body.len() < n {
                    let mut b = [0; 1024];
                    let k = s.read(&mut b).unwrap();
                    assert!(k > 0);
                    body.extend_from_slice(&b[..k]);
                }
                String::from_utf8(body).unwrap()
            })
            .collect();
        (me, bodies)
    };
    for n in 0..2 {
        let (me, bodies) = twice(addr);
        let want = format!(
            "{n} PROXY TCP4 127.0.0.1 127.0.0.1 {} {}\\r\\n",
            me.port(),
            addr.port()
        );
        assert_eq!(bodies, [want.clone(), want]);
    }
    up.proxy_protocol = 2;
    let (_, bodies) = twice(start(&snapshot(up)));
    assert!(
        bodies[0].starts_with(r"2 \r\n\r\n\x00\r\nQUIT\n!\x11"),
        "{}",
        bodies[0]
    );
}

#[test]
fn proxy_protocol_passes_the_destination_on() {
    let mut up = upstream(&[counting_backend(Duration::ZERO)]);
    up.proxy_protocol = 1;
    let mut snap = snapshot(up);
    snap.listeners[0].proxy_protocol = true;
    let mut s = TcpStream::connect(start(&snap)).unwrap();
    s.write_all(
        b"PROXY TCP4 10.1.1.1 10.2.2.2 1111 80\r\n\
          GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    // Where the client connected to, not this listener's address.
    assert!(out.contains(" 10.2.2.2 "), "{out}");
    assert!(out.contains(r" 80\r\n"), "{out}");
}

#[test]
fn retry_backoff_tries_one_target_again() {
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let a = flaky_backend(2, seen.clone());
    let mut snap = snapshot(upstream(&[a]));
    let p = proxy_of(&mut snap);
    p.next_upstream = vec![
        ir::NextUpstream::Error.into(),
        ir::NextUpstream::Http503.into(),
    ];
    p.next_upstream_tries = 3;
    p.retry_backoff_ms = 100;
    let addr = start(&snap);
    let t = std::time::Instant::now();
    let (head, body) = get(addr, "");
    let took = t.elapsed();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(body, "ok");
    assert_eq!(seen.load(Ordering::SeqCst), 3);
    // 100 ms, then 200 ms, each plus up to half again.
    assert!(took >= Duration::from_millis(300), "{took:?}");
    // Without a backoff one target is tried once.
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let a = flaky_backend(1, seen.clone());
    let mut snap = snapshot(upstream(&[a]));
    let p = proxy_of(&mut snap);
    p.next_upstream = vec![ir::NextUpstream::Http503.into()];
    p.next_upstream_tries = 3;
    let addr = start(&snap);
    assert!(get(addr, "").0.starts_with("HTTP/1.1 503"));
    assert_eq!(seen.load(Ordering::SeqCst), 1);
}

#[test]
fn fault_injection_aborts_and_delays() {
    let a = backend("a", Arc::new(AtomicBool::new(true)), Duration::ZERO);
    let mut snap = snapshot(upstream(&[a]));
    snap.sites[0].routes[0].fault = Some(ir::Fault {
        abort_status: 418,
        abort_basis_points: 10_000,
        ..Default::default()
    });
    let addr = start(&snap);
    assert!(get(addr, "").0.starts_with("HTTP/1.1 418"));

    let a = backend("a", Arc::new(AtomicBool::new(true)), Duration::ZERO);
    let mut snap = snapshot(upstream(&[a]));
    snap.sites[0].routes[0].fault = Some(ir::Fault {
        delay_ms: 300,
        delay_basis_points: 10_000,
        abort_status: 503,
        abort_basis_points: 0,
    });
    let addr = start(&snap);
    let t = std::time::Instant::now();
    let (head, body) = get(addr, "");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(body, "a");
    assert!(t.elapsed() >= Duration::from_millis(300));
}

#[test]
fn hedging_sends_a_slow_request_to_another_target() {
    let slow = backend(
        "slow",
        Arc::new(AtomicBool::new(true)),
        Duration::from_millis(800),
    );
    let fast = backend("fast", Arc::new(AtomicBool::new(true)), Duration::ZERO);
    let mut snap = snapshot(upstream(&[slow, fast]));
    let Some(action::Kind::Proxy(p)) = &mut snap.sites[0].routes[0].action.as_mut().unwrap().kind
    else {
        panic!()
    };
    p.hedge_delay_ms = 100;
    let addr = start(&snap);
    // Round robin goes to "slow" first: the hedge answers.
    for _ in 0..4 {
        let t = std::time::Instant::now();
        let (head, body) = get(addr, "");
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert_eq!(body, "fast");
        assert!(
            t.elapsed() < Duration::from_millis(600),
            "{:?}",
            t.elapsed()
        );
    }
    // A POST with a body is not hedged: it waits for its target.
    let mut bodies = Vec::new();
    for _ in 0..2 {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(
            s,
            "POST /x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx"
        )
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        bodies.push(out.split_once("\r\n\r\n").unwrap().1.to_owned());
    }
    bodies.sort();
    assert_eq!(bodies, ["fast", "slow"]);
}

/// Targets of a Kubernetes Service, configured or discovered, carry it as a
/// label of their metrics; others have no such label.
#[test]
fn service_label() {
    let [a, b, c] = [
        common::free_addr(),
        common::free_addr(),
        common::free_addr(),
    ];
    let mut up = upstream(&[a, b]);
    up.id = "up_a".into();
    up.targets[0].service = "shop/web-canary".into();
    up.discovered = true;
    up.discovered_service = "shop/web".into();
    let snap = snapshot(up);
    proxelo_snapshot::validate(&snap).unwrap();
    let resolved = [(proxelo_snapshot::discovered_key("up_a"), [c].into())]
        .into_iter()
        .collect();
    let rt = Runtime::build_with(&snap, &resolved).unwrap();
    let server = Server::new(Runtime::empty(), 1);
    let workers = tokio::runtime::Runtime::new().unwrap();
    let mut listeners = Listeners::new(vec![workers.handle().clone()], false);
    server.set_background(listeners.background());
    listeners.apply(&server, rt).unwrap();
    let text = proxelo_server::metrics::render(&server);
    for (addr, service) in [
        (a, ",service=\"shop/web-canary\""),
        (b, ""),
        (c, ",service=\"shop/web\""),
    ] {
        let line = format!(
            "proxelo_upstream_failures_total{{upstream=\"up_a\",target=\"{addr}\"{service}}} 0\n"
        );
        assert!(text.contains(&line), "{line}{text}");
    }
}
