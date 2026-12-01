//! grpc_pass over HTTP/2 cleartext: which answers move on to the next target
//! (grpc_next_upstream).
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use proxelo_api::snapshot::v1::{
    self as ir, Action, GrpcAction, HostMatch, Listener, NextUpstream, PathMatch, ProxyAction,
    Route, Site, Target, Upstream, action, host_match, path_match,
};
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// An h2c upstream answering every stream with `status`; counts the streams.
fn upstream(rt: &tokio::runtime::Handle, status: u16) -> (SocketAddr, Arc<AtomicUsize>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let count = seen.clone();
    rt.spawn(async move {
        let l = tokio::net::TcpListener::from_std(l).unwrap();
        loop {
            let (s, _) = l.accept().await.unwrap();
            let count = count.clone();
            tokio::spawn(async move {
                let mut c = h2::server::handshake(s).await.unwrap();
                // Each stream in its own task: the connection must keep being
                // polled (accept) for the stream's DATA frames to be read.
                while let Some(Ok((req, mut respond))) = c.accept().await {
                    count.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let mut body = req.into_body();
                        while let Some(d) = body.data().await {
                            let _ = d;
                        }
                        let resp = http::Response::builder().status(status).body(()).unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        send.send_data(Bytes::from(format!("from {status}")), true)
                            .unwrap();
                    });
                }
            });
        }
    });
    (addr, seen)
}

fn start(rt: &tokio::runtime::Handle, ups: &[SocketAddr], next: &[NextUpstream]) -> SocketAddr {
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
            routes: vec![Route {
                path: Some(PathMatch {
                    kind: path_match::Kind::Prefix as i32,
                    value: "/".into(),
                }),
                action: Some(Action {
                    kind: Some(action::Kind::Grpc(GrpcAction {
                        proxy: Some(ProxyAction {
                            upstream: 0,
                            next_upstream: next.iter().map(|n| *n as i32).collect(),
                            ..Default::default()
                        }),
                    })),
                }),
                ..Default::default()
            }],
            ..Default::default()
        }],
        upstreams: vec![Upstream {
            targets: ups
                .iter()
                .map(|a| Target {
                    address: a.to_string(),
                    weight: 1,
                    ..Default::default()
                })
                .collect(),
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

async fn request(addr: SocketAddr, method: &str) -> String {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "{method} /svc HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

#[test]
fn next_upstream_statuses() {
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let rt = workers.handle().clone();
    let (busy, busy_seen) = upstream(&rt, 429);
    let (good, good_seen) = upstream(&rt, 200);
    let retry = start(
        &rt,
        &[busy, good],
        &[NextUpstream::Error, NextUpstream::Http429],
    );
    let keep = start(&rt, &[busy, good], &[NextUpstream::Error]);
    let post = start(&rt, &[busy, good], &[NextUpstream::Http429]);
    let post_any = start(
        &rt,
        &[busy, good],
        &[NextUpstream::Http429, NextUpstream::NonIdempotent],
    );
    workers.block_on(async {
        // Round robin starts at the busy target on each fresh upstream; a
        // 429 moves on when listed.
        let r = request(retry, "GET").await;
        assert!(
            r.starts_with("HTTP/1.1 200") && r.contains("from 200"),
            "{r}"
        );
        assert_eq!(busy_seen.load(Ordering::SeqCst), 1);
        // Not listed: the 429 goes to the client.
        let r = request(keep, "GET").await;
        assert!(
            r.starts_with("HTTP/1.1 429") && r.contains("from 429"),
            "{r}"
        );
        assert_eq!(busy_seen.load(Ordering::SeqCst), 2);
        // A POST went out once: it moves on only with non_idempotent.
        let r = request(post, "POST").await;
        assert!(r.starts_with("HTTP/1.1 429"), "{r}");
        let r = request(post_any, "POST").await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert_eq!(busy_seen.load(Ordering::SeqCst), 4);
        assert_eq!(good_seen.load(Ordering::SeqCst), 2);
    });
}
