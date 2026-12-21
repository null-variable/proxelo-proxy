//! Global rate limiting through an Envoy rate limit service over h2c.
mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use proxelo_api::snapshot::v1::{
    self as ir, Access, Action, GlobalRateLimit, HostMatch, Listener, PathMatch,
    RateLimitDescriptor, RateLimitEntry, ReturnAction, Route, Site, Target, Upstream, action,
    host_match, path_match,
};
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Protobuf fields of `msg` as (tag, bytes) for length-delimited ones.
fn fields(mut msg: &[u8]) -> Vec<(u64, &[u8])> {
    let varint = |b: &mut &[u8]| {
        let mut v = 0u64;
        for s in 0.. {
            let x = b[0];
            *b = &b[1..];
            v |= u64::from(x & 0x7f) << (7 * s);
            if x & 0x80 == 0 {
                break;
            }
        }
        v
    };
    let mut out = Vec::new();
    while !msg.is_empty() {
        let key = varint(&mut msg);
        match key & 7 {
            0 => {
                varint(&mut msg);
            }
            2 => {
                let n = varint(&mut msg) as usize;
                out.push((key >> 3, &msg[..n]));
                msg = &msg[n..];
            }
            w => panic!("wire type {w}"),
        }
    }
    out
}

/// "domain|key=value,key=value;..." of a RateLimitRequest.
fn describe(req: &[u8]) -> String {
    let mut domain = String::new();
    let mut ds = Vec::new();
    for (tag, v) in fields(req) {
        match tag {
            1 => domain = String::from_utf8(v.to_vec()).unwrap(),
            2 => {
                let mut es = Vec::new();
                for (_, e) in fields(v) {
                    let kv: Vec<String> = fields(e)
                        .iter()
                        .map(|(_, s)| String::from_utf8(s.to_vec()).unwrap())
                        .collect();
                    es.push(kv.join("="));
                }
                ds.push(es.join(","));
            }
            _ => {}
        }
    }
    format!("{domain}|{}", ds.join(";"))
}

/// A rate limit service allowing `limit` calls per distinct request
/// description; over it, OVER_LIMIT with a header. Records descriptions.
fn service(rt: &tokio::runtime::Handle, limit: usize) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let counts = Arc::new(Mutex::new(HashMap::<String, usize>::new()));
    rt.spawn(async move {
        let l = tokio::net::TcpListener::from_std(l).unwrap();
        loop {
            let (s, _) = l.accept().await.unwrap();
            let (log, counts) = (log.clone(), counts.clone());
            tokio::spawn(async move {
                let mut c = h2::server::handshake(s).await.unwrap();
                while let Some(Ok((req, mut respond))) = c.accept().await {
                    let (log, counts) = (log.clone(), counts.clone());
                    tokio::spawn(async move {
                        assert_eq!(
                            req.uri().path(),
                            "/envoy.service.ratelimit.v3.RateLimitService/ShouldRateLimit"
                        );
                        let mut body = req.into_body();
                        let mut data = Vec::new();
                        while let Some(d) = body.data().await {
                            data.extend_from_slice(&d.unwrap());
                        }
                        let d = describe(&data[5..]);
                        log.lock().unwrap().push(d.clone());
                        let n = {
                            let mut c = counts.lock().unwrap();
                            let n = c.entry(d).or_default();
                            *n += 1;
                            *n
                        };
                        // RateLimitResponse: overall_code, and on OVER_LIMIT
                        // response_headers_to_add {key, value}.
                        let mut msg = if n > limit {
                            vec![0x08, 2]
                        } else {
                            vec![0x08, 1]
                        };
                        if n > limit {
                            let h = [&[0x0a, 7][..], b"x-limit", &[0x12, 1], b"2"].concat();
                            msg.extend_from_slice(&[0x1a, h.len() as u8]);
                            msg.extend_from_slice(&h);
                        }
                        let mut framed = vec![0, 0, 0, 0, msg.len() as u8];
                        framed.extend_from_slice(&msg);
                        let resp = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .body(())
                            .unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        send.send_data(Bytes::from(framed), false).unwrap();
                        let mut t = http::HeaderMap::new();
                        t.insert("grpc-status", "0".parse().unwrap());
                        send.send_trailers(t).unwrap();
                    });
                }
            });
        }
    });
    (addr, seen)
}

fn start(rt: &tokio::runtime::Handle, service: SocketAddr, deny: bool) -> SocketAddr {
    let addr = common::free_addr();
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
                    global_rate_limit: Some(GlobalRateLimit {
                        upstream: 0,
                        domain: "edge".into(),
                        descriptors: vec![
                            RateLimitDescriptor {
                                entries: vec![RateLimitEntry {
                                    key: "path".into(),
                                    value: "$uri".into(),
                                }],
                            },
                            // Left out without the header.
                            RateLimitDescriptor {
                                entries: vec![RateLimitEntry {
                                    key: "user".into(),
                                    value: "$http_x_user".into(),
                                }],
                            },
                        ],
                        timeout_ms: 500,
                        failure_mode_deny: deny,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                action: Some(Action {
                    kind: Some(action::Kind::Return(ReturnAction {
                        status: 200,
                        text: "ok".into(),
                    })),
                }),
                ..Default::default()
            }],
            ..Default::default()
        }],
        upstreams: vec![Upstream {
            targets: vec![Target {
                address: service.to_string(),
                weight: 1,
                ..Default::default()
            }],
            ..Default::default()
        }],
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

async fn get(addr: SocketAddr, path: &str, extra: &str) -> String {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req =
        format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n{extra}Connection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

#[test]
fn over_limit_answers_429_with_the_service_headers() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (svc, seen) = service(rt.handle(), 2);
    let addr = start(rt.handle(), svc, false);
    rt.block_on(async {
        for _ in 0..2 {
            let r = get(addr, "/a", "").await;
            assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        }
        let r = get(addr, "/a", "").await;
        assert!(r.starts_with("HTTP/1.1 429"), "{r}");
        assert!(r.contains("\r\nx-limit: 2\r\n"), "{r}");
        // Another path is counted apart.
        assert!(get(addr, "/b", "").await.starts_with("HTTP/1.1 200"));
        // With the header the second descriptor goes too.
        assert!(
            get(addr, "/a", "X-User: u1\r\n")
                .await
                .starts_with("HTTP/1.1 200")
        );
    });
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0], "edge|path=/a");
    assert_eq!(seen.last().unwrap(), "edge|path=/a;user=u1");
}

#[test]
fn an_unreachable_service_fails_open_or_closed() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let dead = common::free_addr();
    let open = start(rt.handle(), dead, false);
    let closed = start(rt.handle(), dead, true);
    rt.block_on(async {
        assert!(get(open, "/", "").await.starts_with("HTTP/1.1 200"));
        assert!(get(closed, "/", "").await.starts_with("HTTP/1.1 500"));
    });
}
