//! Draining (graceful shutdown) and keepalive_min_timeout. Draining is
//! process-wide, so this test has its own binary.
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use proxelo_api::snapshot::v1::{
    self as ir, Action, HostMatch, Listener, PathMatch, Route, Site, action, host_match, path_match,
};
use proxelo_server::{Listeners, Server, drain};
use proxelo_snapshot::Runtime;

fn route(path: &str, min_ms: u32) -> Route {
    Route {
        path: Some(PathMatch {
            kind: path_match::Kind::Prefix as i32,
            value: path.into(),
        }),
        action: Some(Action {
            kind: Some(action::Kind::Return(ir::ReturnAction {
                status: 200,
                text: "ok".into(),
            })),
        }),
        http: Some(ir::Http {
            keepalive_min_timeout_ms: min_ms,
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn start() -> SocketAddr {
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let snap = ir::Snapshot {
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
            routes: vec![route("/min/", 600), route("/", 0)],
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
    addr
}

/// Sends one request and reads its 2-byte answer, leaving the connection
/// idle.
fn request(addr: SocketAddr, path: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(s, "GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n").unwrap();
    let mut got = Vec::new();
    let mut b = [0u8; 1024];
    while !got.ends_with(b"ok") {
        let n = s.read(&mut b).unwrap();
        assert!(n > 0);
        got.extend_from_slice(&b[..n]);
    }
    s
}

#[test]
fn keepalive_min_timeout_outlasts_draining() {
    let addr = start();
    let mut plain = request(addr, "/");
    let mut min = request(addr, "/min/");
    let t = Instant::now();
    drain::start();
    // An idle connection closes as draining starts...
    assert_eq!(plain.read(&mut [0u8; 16]).unwrap(), 0);
    assert!(
        t.elapsed() < Duration::from_millis(300),
        "{:?}",
        t.elapsed()
    );
    // ...one with keepalive_min_timeout only after it.
    thread::sleep(Duration::from_millis(100));
    assert_eq!(min.read(&mut [0u8; 16]).unwrap(), 0);
    let waited = t.elapsed();
    assert!(
        waited >= Duration::from_millis(450) && waited < Duration::from_secs(3),
        "{waited:?}"
    );
}
