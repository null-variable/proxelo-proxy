//! Envoy external processing: one stream for each request, over HTTP/2.
mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use proxelo_api::snapshot::v1::{
    self as ir, Access, Action, ExternalProcessor, HostMatch, Listener, PathMatch, ProxyAction,
    Route, Site, Target, Upstream, WasmFilter, action, host_match, path_match,
};
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;

type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

/// A length-delimited protobuf field.
fn ld(tag: u8, v: &[u8]) -> Vec<u8> {
    let mut out = vec![tag << 3 | 2];
    let mut n = v.len();
    while n >= 128 {
        out.push(n as u8 | 128);
        n >>= 7;
    }
    out.push(n as u8);
    out.extend_from_slice(v);
    out
}

fn has(data: &[u8], want: &str) -> bool {
    data.windows(want.len()).any(|w| w == want.as_bytes())
}

/// A HeaderMutation that sets `name`.
fn set(name: &str, value: &str) -> Vec<u8> {
    let h = [ld(1, name.as_bytes()), ld(3, value.as_bytes())].concat();
    ld(1, &ld(1, &h))
}

/// The service's answer to `m`, a ProcessingRequest, by the path `path` of
/// the request. `None` ends the stream.
fn answer(path: &str, m: &[u8]) -> Option<Vec<u8>> {
    // Skips nothing: what a step sends comes first.
    let step = m[0] >> 3;
    let common = |parts: &[Vec<u8>]| ld(1, &parts.concat());
    Some(match step {
        2 if path == "/deny" => ld(
            7,
            &[
                ld(1, &[8, 0x93, 0x03]), // 403
                ld(2, &set("x-why", "policy")),
                ld(3, b"not here"),
            ]
            .concat(),
        ),
        2 if path == "/close" => return None,
        2 if path == "/wrong" => ld(4, &[]),
        // CONTINUE_AND_REPLACE with a body.
        2 if path == "/replace" => ld(1, &common(&[vec![8, 1], ld(3, &ld(1, b"whole new"))])),
        2 => ld(
            1,
            &common(&[ld(
                2,
                &[
                    set("x-ext", "in"),
                    set(":path", "/changed?q=1"),
                    ld(2, b"x-drop"),
                ]
                .concat(),
            )]),
        ),
        4 => ld(3, &common(&[ld(3, &ld(1, b"a longer request body"))])),
        3 if path == "/late-deny" => ld(7, &[ld(1, &[8, 0xad, 0x03]), ld(3, b"hidden")].concat()), // 429
        3 => ld(
            2,
            &common(&[ld(
                2,
                &[set("x-ext", "out"), set(":status", "201")].concat(),
            )]),
        ),
        5 => ld(
            4,
            &common(&[ld(2, &set("x-body", "seen")), ld(3, &ld(1, b"new body"))]),
        ),
        _ => panic!("step {step}"),
    })
}

/// An external processor and the messages it got.
fn service(rt: &tokio::runtime::Handle) -> (SocketAddr, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Seen::default();
    let log = seen.clone();
    rt.spawn(async move {
        let l = tokio::net::TcpListener::from_std(l).unwrap();
        loop {
            let (s, _) = l.accept().await.unwrap();
            let log = log.clone();
            tokio::spawn(async move {
                let mut c = h2::server::handshake(s).await.unwrap();
                while let Some(Ok((req, mut respond))) = c.accept().await {
                    let log = log.clone();
                    tokio::spawn(async move {
                        assert_eq!(
                            req.uri().path(),
                            "/envoy.service.ext_proc.v3.ExternalProcessor/Process"
                        );
                        let mut body = req.into_body();
                        let resp = http::Response::builder().status(200).body(()).unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        let mut data: Vec<u8> = Vec::new();
                        let mut path = String::new();
                        while let Some(Ok(d)) = body.data().await {
                            let _ = body.flow_control().release_capacity(d.len());
                            data.extend_from_slice(&d);
                            while data.len() >= 5 {
                                let n = u32::from_be_bytes(data[1..5].try_into().unwrap()) as usize;
                                if data.len() < 5 + n {
                                    break;
                                }
                                let m: Vec<u8> = data.drain(..5 + n).skip(5).collect();
                                for p in [
                                    "/deny",
                                    "/close",
                                    "/wrong",
                                    "/replace",
                                    "/late-deny",
                                    "/slow",
                                ] {
                                    if path.is_empty() && has(&m, p) {
                                        path = p.into();
                                    }
                                }
                                log.lock().unwrap().push(m.clone());
                                if path == "/slow" {
                                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                                }
                                let Some(a) = answer(&path, &m) else {
                                    let mut t = http::HeaderMap::new();
                                    t.insert("grpc-status", "0".parse().unwrap());
                                    let _ = send.send_trailers(t);
                                    return;
                                };
                                let mut f = vec![0];
                                f.extend_from_slice(&(a.len() as u32).to_be_bytes());
                                f.extend_from_slice(&a);
                                let _ = send.send_data(Bytes::from(f), false);
                            }
                        }
                        log.lock().unwrap().push(b"end".to_vec());
                        let mut t = http::HeaderMap::new();
                        t.insert("grpc-status", "0".parse().unwrap());
                        let _ = send.send_trailers(t);
                    });
                }
            });
        }
    });
    (addr, seen)
}

/// Reads one request: its head and the Content-Length body.
fn read_request(s: &mut TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut b = [0u8; 4096];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
            let len = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "))
                .map_or(0, |v| v.parse::<usize>().unwrap());
            if buf.len() >= end + 4 + len {
                return buf;
            }
        }
        match s.read(&mut b) {
            Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
            _ => return buf,
        }
    }
}

/// Answers each request with `answer` of it and closes.
fn http_service(answer: fn(&[u8]) -> Vec<u8>) -> (SocketAddr, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Seen::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let req = read_request(&mut s);
            let answer = answer(&req);
            // Before the answer, after which the test looks.
            log.lock().unwrap().push(req);
            let _ = s.write_all(&answer);
        }
    });
    (addr, seen)
}

/// The upstream: the request it got is the body of its answer.
fn echo(req: &[u8]) -> Vec<u8> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nX-Up: upstream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        req.len()
    );
    [head.as_bytes(), req].concat()
}

/// A proxy to the echo with the service `svc` as `f` has it.
fn start(rt: &tokio::runtime::Handle, svc: SocketAddr, f: WasmFilter) -> SocketAddr {
    let addr = common::free_addr();
    let (up, _) = http_service(echo);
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
            routes: vec![Route {
                path: Some(PathMatch {
                    kind: path_match::Kind::Prefix as i32,
                    value: "/".into(),
                }),
                access: Some(Access {
                    wasm: vec![f],
                    ..Default::default()
                }),
                action: Some(Action {
                    kind: Some(action::Kind::Proxy(ProxyAction::default())),
                }),
                ..Default::default()
            }],
            ..Default::default()
        }],
        upstreams: [up, svc]
            .iter()
            .map(|a| Upstream {
                targets: vec![Target {
                    address: a.to_string(),
                    weight: 1,
                    ..Default::default()
                }],
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    proxelo_snapshot::validate(&snap).unwrap();
    let built = Runtime::build(&snap).unwrap();
    let server = Server::new(Runtime::empty(), 2);
    let mut listeners = Listeners::new(vec![rt.clone()], false);
    listeners.apply(&server, built).unwrap();
    std::mem::forget(listeners);
    addr
}

fn filter(bodies: bool) -> WasmFilter {
    WasmFilter {
        name: "p".into(),
        timeout_ms: 500,
        request_body: bodies,
        response_body: bodies,
        max_body: 4096,
        external: Some(ExternalProcessor {
            upstream: 1,
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// Sends `line` with `rest` (more headers, the blank line and the body).
fn send(addr: SocketAddr, line: &str, rest: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    write!(
        s,
        "{line} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n{rest}"
    )
    .unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn changes_headers_and_bodies() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (svc, seen) = service(rt.handle());
    let addr = start(rt.handle(), svc, filter(true));
    let r = send(
        addr,
        "POST /x",
        "X-Drop: 1\r\nX-Ext: mine\r\nContent-Length: 5\r\n\r\nhello",
    );
    assert!(r.starts_with("HTTP/1.1 201"), "{r}");
    assert!(r.contains("x-ext: out\r\n"), "{r}");
    assert!(r.contains("x-body: seen\r\n"), "{r}");
    assert!(r.ends_with("\r\n\r\nnew body"), "{r}");
    std::thread::sleep(std::time::Duration::from_millis(100));
    let seen = seen.lock().unwrap();
    // One stream: headers, body, headers, body, then our end of it.
    let steps: Vec<u8> = seen.iter().map(|m| m[0] >> 3).collect();
    assert_eq!(steps[..4], [2, 4, 3, 5]);
    assert_eq!(seen.last().unwrap(), b"end");
    assert!(has(&seen[1], "hello"));
    // The echo shows what the upstream got.
    let up = &seen[3];
    assert!(has(up, "POST /changed?q=1 HTTP/1.1"), "{up:?}");
    assert!(has(up, "x-ext: in") && !has(up, "mine"), "{up:?}");
    assert!(!has(up, "X-Drop") && has(up, "a longer request body"));
}

#[test]
fn headers_alone_leave_the_bodies() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (svc, seen) = service(rt.handle());
    let addr = start(rt.handle(), svc, filter(false));
    let r = send(addr, "POST /x", "Content-Length: 5\r\n\r\nhello");
    assert!(r.starts_with("HTTP/1.1 201") && r.ends_with("hello"), "{r}");
    assert!(r.contains("POST /changed?q=1"), "{r}");
    let steps: Vec<u8> = seen.lock().unwrap().iter().map(|m| m[0] >> 3).collect();
    assert_eq!(steps[..2], [2, 3]);
    // A body of no concern to it may be any size.
    let big = "b".repeat(9000);
    let r = send(
        addr,
        "POST /x",
        &format!("Content-Length: 9000\r\n\r\n{big}"),
    );
    assert!(r.ends_with(&big), "{}", r.len());
}

#[test]
fn answers_itself() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (svc, _) = service(rt.handle());
    let addr = start(rt.handle(), svc, filter(true));
    let r = send(addr, "GET /deny", "\r\n");
    assert!(r.starts_with("HTTP/1.1 403"), "{r}");
    assert!(
        r.contains("x-why: policy\r\n") && r.ends_with("not here"),
        "{r}"
    );
    let r = send(addr, "GET /late-deny", "\r\n");
    assert!(
        r.starts_with("HTTP/1.1 429") && r.ends_with("hidden"),
        "{r}"
    );
    let r = send(addr, "POST /replace", "Content-Length: 5\r\n\r\nhello");
    assert!(r.starts_with("HTTP/1.1 201"), "{r}");
    // Ended well: the request goes on as it was.
    let r = send(addr, "GET /close", "\r\n");
    assert!(
        r.starts_with("HTTP/1.1 200") && r.contains("GET /close"),
        "{r}"
    );
    let big = "b".repeat(9000);
    let r = send(
        addr,
        "POST /x",
        &format!("Content-Length: 9000\r\n\r\n{big}"),
    );
    assert!(r.starts_with("HTTP/1.1 413"), "{r}");
}

#[test]
fn replaces_the_whole_request() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (svc, seen) = service(rt.handle());
    let mut f = filter(true);
    f.response_body = false;
    let addr = start(rt.handle(), svc, f);
    let r = send(addr, "POST /replace", "Content-Length: 5\r\n\r\nhello");
    assert!(r.ends_with("whole new"), "{r}");
    let steps: Vec<u8> = seen.lock().unwrap().iter().map(|m| m[0] >> 3).collect();
    assert_eq!(steps[..2], [2, 3]);
}

#[test]
fn failures_close_or_open() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (svc, _) = service(rt.handle());
    let down = common::free_addr();
    let addr = start(rt.handle(), svc, filter(false));
    let status = |addr, path: &str| send(addr, &format!("GET {path}"), "\r\n")[9..12].to_owned();
    assert_eq!(status(addr, "/wrong"), "500");
    assert_eq!(status(addr, "/slow"), "504");
    assert_eq!(status(start(rt.handle(), down, filter(false)), "/x"), "500");
    let mut f = filter(false);
    f.external.as_mut().unwrap().status_on_error = 503;
    let addr = start(rt.handle(), svc, f);
    assert_eq!(status(addr, "/wrong"), "503");
    assert_eq!(status(addr, "/slow"), "504");
    let mut f = filter(false);
    f.fail_open = true;
    let addr = start(rt.handle(), svc, f.clone());
    for path in ["/wrong", "/slow"] {
        let r = send(addr, &format!("GET {path}"), "\r\n");
        assert!(r.starts_with("HTTP/1.1 200") && !r.contains("x-ext"), "{r}");
    }
    assert_eq!(status(start(rt.handle(), down, f), "/x"), "200");
}
