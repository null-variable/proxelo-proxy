//! The response cache over real sockets: storing, hits, HEAD, purge and
//! revalidation.
mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use proxelo_api::distrib::v1::Purge;
use proxelo_api::snapshot::v1::{
    self as ir, Action, CacheValid, CacheZone, HostMatch, Listener, PathMatch, ProxyAction, Route,
    Site, Target, Upstream, action, host_match, path_match,
};
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;

fn snapshot(dir: &str, up: SocketAddr, cache: ir::Cache) -> ir::Snapshot {
    let addr = common::free_addr();
    ir::Snapshot {
        revision: 1,
        listeners: vec![Listener {
            address: addr.to_string(),
            ..Default::default()
        }],
        cache_zones: vec![CacheZone {
            id: "z".into(),
            path: dir.into(),
            levels: vec![1, 2],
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
                    kind: Some(action::Kind::Proxy(ProxyAction::default())),
                }),
                cache: Some(cache),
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
    }
}

fn start(snap: &ir::Snapshot) -> (SocketAddr, Arc<Server>) {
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
    (addr, server)
}

/// An upstream counting requests. It answers `304` to a request with
/// If-None-Match, otherwise `body` with `headers`.
fn backend(headers: &'static str, body: &'static str) -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let n = hits.clone();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let n = n.clone();
            thread::spawn(move || {
                let mut buf = Vec::new();
                let mut b = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut b) {
                        Ok(k) if k > 0 => buf.extend_from_slice(&b[..k]),
                        _ => return,
                    }
                }
                n.fetch_add(1, Ordering::SeqCst);
                let req = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                let resp = if req.contains("if-none-match") {
                    "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n".to_owned()
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    (addr, hits)
}

fn request(addr: SocketAddr, method: &str, extra: &str) -> (String, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(
        s,
        "{method} / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n{extra}\r\n"
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let (head, body) = out.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

fn dir(name: &str) -> String {
    let d = std::env::temp_dir().join(format!("pxc-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d.to_string_lossy().into_owned()
}

fn valid(seconds: u32) -> Vec<CacheValid> {
    vec![CacheValid {
        seconds,
        ..Default::default()
    }]
}

#[test]
fn stores_serves_and_purges() {
    let (up, hits) = backend(
        "Cache-Tag: t1\r\nETag: \"v1\"\r\nAccept-Ranges: bytes\r\n",
        "hello",
    );
    let d = dir("hit");
    let (addr, server) = start(&snapshot(
        &d,
        up,
        ir::Cache {
            zone: 0,
            valid: valid(60),
            ..Default::default()
        },
    ));
    let (h, b) = request(addr, "GET", "");
    assert!(h.starts_with("HTTP/1.1 200"), "{h}");
    assert_eq!(b, "hello");
    let (h, b) = request(addr, "GET", "");
    assert!(h.starts_with("HTTP/1.1 200"), "{h}");
    assert!(h.contains("Content-Length: 5"), "{h}");
    assert_eq!(b, "hello");
    assert_eq!(hits.load(Ordering::SeqCst), 1, "second GET is a hit");
    let (h, b) = request(addr, "HEAD", "");
    assert!(h.contains("Content-Length: 5"), "{h}");
    assert_eq!(b, "");
    let (h, _) = request(addr, "GET", "If-None-Match: \"v1\"\r\n");
    assert!(h.starts_with("HTTP/1.1 304"), "{h}");
    let (h, b) = request(addr, "GET", "Range: bytes=1-2\r\n");
    assert!(h.starts_with("HTTP/1.1 206"), "{h}");
    assert_eq!(b, "el");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let done = server.purge(&Purge {
        id: "p".into(),
        zone_id: "z".into(),
        tags: vec!["t1".into()],
        ..Default::default()
    });
    assert_eq!((done.removed, done.error.as_str()), (1, ""));
    request(addr, "GET", "");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "purged entry is fetched again"
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn not_stored_when_private() {
    let (up, hits) = backend("Cache-Control: private\r\n", "x");
    let d = dir("private");
    let (addr, _s) = start(&snapshot(
        &d,
        up,
        ir::Cache {
            valid: valid(60),
            ..Default::default()
        },
    ));
    request(addr, "GET", "");
    request(addr, "GET", "");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn expired_entry_is_revalidated() {
    let (up, hits) = backend("ETag: \"v1\"\r\nCache-Control: max-age=1\r\n", "body");
    let d = dir("reval");
    let (addr, _s) = start(&snapshot(
        &d,
        up,
        ir::Cache {
            valid: valid(60),
            revalidate: true,
            ..Default::default()
        },
    ));
    request(addr, "GET", "");
    thread::sleep(Duration::from_millis(2100));
    // The upstream answers 304; the stored body goes out.
    let (h, b) = request(addr, "GET", "");
    assert!(h.starts_with("HTTP/1.1 200"), "{h}");
    assert_eq!(b, "body");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let _ = std::fs::remove_dir_all(&d);
}

/// As nginx: a stored response without the upstream's Accept-Ranges is sent
/// whole, unless the route forces ranges.
#[test]
fn ranges_need_accept_ranges() {
    for force in [false, true] {
        let (up, hits) = backend("ETag: \"v1\"\r\n", "hello");
        let d = dir(if force { "ranges-forced" } else { "ranges" });
        let mut snap = snapshot(
            &d,
            up,
            ir::Cache {
                valid: valid(60),
                ..Default::default()
            },
        );
        snap.sites[0].routes[0].action = Some(Action {
            kind: Some(action::Kind::Proxy(ProxyAction {
                force_ranges: force,
                ..Default::default()
            })),
        });
        let (addr, _s) = start(&snap);
        request(addr, "GET", "");
        let (h, _) = request(addr, "GET", "");
        assert_eq!(h.contains("Accept-Ranges: bytes"), force, "{h}");
        let (h, b) = request(addr, "GET", "Range: bytes=1-2\r\n");
        let want = if force {
            ("206", "el")
        } else {
            ("200", "hello")
        };
        assert_eq!((&h[9..12], b.as_str()), want, "{h}");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }
}

/// As nginx: a range asked of a response not stored yet is answered from it
/// while the whole body is stored; one its headers keep out is sent whole.
#[test]
fn ranges_while_storing() {
    for (headers, stored) in [
        ("Accept-Ranges: bytes\r\nETag: \"v1\"\r\n", true),
        ("Accept-Ranges: bytes\r\nCache-Control: no-store\r\n", false),
    ] {
        let (up, hits) = backend(headers, "hello");
        let (addr, _s) = start(&snapshot(
            &dir(if stored { "fill-range" } else { "fill-whole" }),
            up,
            ir::Cache {
                valid: valid(60),
                ..Default::default()
            },
        ));
        let (h, b) = request(addr, "GET", "Range: bytes=9-\r\n");
        assert!(!stored || h.starts_with("HTTP/1.1 416"), "{h}");
        assert!(!stored || h.contains("Content-Range: bytes */5"), "{h}");
        assert_eq!(b.contains("416 Requested Range"), stored, "{b}");
        let (h, b) = request(addr, "GET", "Range: bytes=1-2\r\n");
        let want = if stored {
            ("206", "el")
        } else {
            ("200", "hello")
        };
        assert_eq!((&h[9..12], b.as_str()), want, "{h}");
        assert_eq!(h.contains("Accept-Ranges"), !stored, "{h}");
        // The 416 stored nothing, the 206 the whole body.
        let (h, b) = request(addr, "GET", "");
        assert_eq!(b, "hello");
        assert_eq!(h.matches("Accept-Ranges: bytes").count(), 1, "{h}");
        assert_eq!(hits.load(Ordering::SeqCst), if stored { 2 } else { 3 });
        if stored {
            let (h, b) = request(addr, "GET", "Range: bytes=9-\r\n");
            assert!(h.starts_with("HTTP/1.1 416"), "{h}");
            assert!(h.contains("Content-Type: text/html"), "{h}");
            assert!(!h.contains("ETag"), "{h}");
            assert!(b.contains("416 Requested Range"), "{b}");
            assert_eq!(hits.load(Ordering::SeqCst), 2);
        }
    }
}

/// An upstream serving `body` with Range support, counting requests.
fn ranged(body: &'static [u8]) -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let n = hits.clone();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let n = n.clone();
            thread::spawn(move || {
                let mut buf = Vec::new();
                let mut b = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut b) {
                        Ok(k) if k > 0 => buf.extend_from_slice(&b[..k]),
                        _ => return,
                    }
                }
                n.fetch_add(1, Ordering::SeqCst);
                let req = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                let r = req
                    .split("\r\n")
                    .find_map(|l| l.strip_prefix("range: bytes="))
                    .unwrap();
                let (a, z) = r.split_once('-').unwrap();
                let a: usize = a.parse().unwrap();
                let z = z.parse::<usize>().unwrap().min(body.len() - 1);
                let head = format!(
                    "HTTP/1.1 206 Partial Content\r\nETag: \"e\"\r\nContent-Range: bytes {a}-{z}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len(),
                    z + 1 - a
                );
                let _ = s.write_all(head.as_bytes());
                let _ = s.write_all(&body[a..=z]);
            });
        }
    });
    (addr, hits)
}

#[test]
fn slices_are_fetched_and_stored_apart() {
    let body = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let (up, hits) = ranged(body);
    let d = dir("slice");
    let (addr, _s) = start(&snapshot(
        &d,
        up,
        ir::Cache {
            valid: vec![CacheValid {
                seconds: 60,
                statuses: vec![200, 206],
                ..Default::default()
            }],
            slice: 10,
            ..Default::default()
        },
    ));
    let (h, b) = request(addr, "GET", "Range: bytes=12-14\r\n");
    assert!(h.starts_with("HTTP/1.1 206"), "{h}");
    assert!(h.contains("Content-Range: bytes 12-14/36"), "{h}");
    assert_eq!(b, "cde");
    assert_eq!(hits.load(Ordering::SeqCst), 1, "one slice fetched");
    let (h, b) = request(addr, "GET", "");
    assert!(h.starts_with("HTTP/1.1 200"), "{h}");
    assert!(h.contains("Content-Length: 36"), "{h}");
    assert_eq!(b.as_bytes(), body);
    assert_eq!(hits.load(Ordering::SeqCst), 4, "three more slices");
    let (_, b) = request(addr, "GET", "Range: bytes=8-21\r\n");
    assert_eq!(b, "89abcdefghijkl");
    assert_eq!(hits.load(Ordering::SeqCst), 4, "all from the store");
    let _ = std::fs::remove_dir_all(&d);
}

/// nginx proxy_cache_bypass and proxy_no_cache: any argument that is not
/// empty or "0" counts, and no_cache sees the upstream's response.
#[test]
fn variables_bypass_and_keep_out_of_the_cache() {
    let (up, hits) = backend("X-Keep-Out: 0\r\n", "x");
    let d = dir("when");
    let (addr, _s) = start(&snapshot(
        &d,
        up,
        ir::Cache {
            valid: valid(60),
            bypass_when: vec!["$cookie_a$http_x_skip".into(), "$http_x_other".into()],
            no_store_when: vec!["$upstream_http_x_keep_out".into()],
            ..Default::default()
        },
    ));
    let count = |extra: &str| {
        request(addr, "GET", extra);
        hits.load(Ordering::SeqCst)
    };
    assert_eq!(count(""), 1);
    assert_eq!(count(""), 1, "stored: the header is 0");
    assert_eq!(count("X-Skip: 0\r\n"), 1, "0 does not bypass");
    assert_eq!(count("X-Skip: 1\r\n"), 2);
    assert_eq!(count("X-Other: yes\r\n"), 3);
    assert_eq!(count("X-Skip: 0\r\nCookie: a=0\r\n"), 4, "00 is not 0");
    let _ = std::fs::remove_dir_all(&d);

    let (up, hits) = backend("X-Keep-Out: 1\r\n", "x");
    let d = dir("when-out");
    let (addr, _s) = start(&snapshot(
        &d,
        up,
        ir::Cache {
            valid: valid(60),
            no_store_when: vec!["$upstream_http_x_keep_out".into()],
            ..Default::default()
        },
    ));
    request(addr, "GET", "");
    request(addr, "GET", "");
    assert_eq!(hits.load(Ordering::SeqCst), 2, "not stored");
    let _ = std::fs::remove_dir_all(&d);
}

/// A plugin that changes the body changes what is sent, not what is stored.
#[test]
fn stores_what_came_before_plugins() {
    let bytes = wat::parse_str(
        r#"(module
  (import "env" "proxy_set_buffer_bytes"
    (func $set (param i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "<<")
  (func (export "proxy_on_memory_allocate") (param i32) (result i32) (i32.const 1024))
  (func (export "proxy_on_vm_start") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_configure") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_context_create") (param i32 i32))
  (func (export "proxy_on_request_headers") (param i32 i32 i32) (result i32) (i32.const 0))
  (func (export "proxy_on_request_body") (param i32 i32 i32) (result i32) (i32.const 0))
  (func (export "proxy_on_response_headers") (param i32 i32 i32) (result i32) (i32.const 0))
  (func (export "proxy_on_response_body") (param i32 i32 i32) (result i32)
    (drop (call $set (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 2)))
    (i32.const 0)))"#,
    )
    .unwrap();
    let modules = dir("plugin-modules");
    std::fs::create_dir_all(&modules).unwrap();
    proxelo_server::set_wasm_dir(modules.clone().into());
    let sha256 = proxelo_snapshot::hex(&openssl::sha::sha256(&bytes));
    proxelo_server::store_wasm_module(&sha256, &bytes).unwrap();

    let (up, hits) = backend("", "hello");
    let d = dir("plugin");
    let mut snap = snapshot(
        &d,
        up,
        ir::Cache {
            valid: valid(60),
            ..Default::default()
        },
    );
    snap.wasm_modules = vec![ir::WasmModule { sha256 }];
    snap.sites[0].routes[0].access = Some(ir::Access {
        wasm: vec![ir::WasmFilter {
            name: "p".into(),
            response_body: true,
            ..Default::default()
        }],
        ..Default::default()
    });
    let (addr, _s) = start(&snap);
    let (h, b) = request(addr, "GET", "");
    assert!(h.contains("Content-Length: 7"), "{h}");
    assert_eq!(b, "<<hello");
    let (h, b) = request(addr, "GET", "");
    assert_eq!(hits.load(Ordering::SeqCst), 1, "second GET is a hit");
    assert!(h.contains("Content-Length: 5"), "{h}");
    assert_eq!(b, "hello");
    let _ = std::fs::remove_dir_all(&modules);
}
