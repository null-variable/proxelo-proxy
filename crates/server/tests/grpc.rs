//! grpc_pass over HTTP/2: which answers move on to the next target
//! (grpc_next_upstream), and TLS to the upstream (grpcs://).
mod common;

use std::net::SocketAddr;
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
    serve(rt, status, None)
}

/// `upstream`, over TLS when `tls` is set; then it accepts only h2 by ALPN
/// and answers with the SNI name the client sent.
fn serve(
    rt: &tokio::runtime::Handle,
    status: u16,
    tls: Option<openssl::ssl::SslAcceptor>,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let tls = tls.map(Arc::new);
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let count = seen.clone();
    rt.spawn(async move {
        let l = tokio::net::TcpListener::from_std(l).unwrap();
        loop {
            let (s, peer) = l.accept().await.unwrap();
            let count = count.clone();
            let tls = tls.clone();
            tokio::spawn(async move {
                let (io, sni): (Box<dyn Io>, String) = match tls {
                    None => (Box::new(s), String::new()),
                    Some(a) => {
                        let ssl = openssl::ssl::Ssl::new(a.context()).unwrap();
                        let mut s = tokio_openssl::SslStream::new(ssl, s).unwrap();
                        if std::pin::Pin::new(&mut s).accept().await.is_err()
                            || s.ssl().selected_alpn_protocol() != Some(b"h2")
                        {
                            return;
                        }
                        let sni = s.ssl().servername(openssl::ssl::NameType::HOST_NAME);
                        let sni = sni.unwrap_or("").to_owned();
                        (Box::new(s), sni)
                    }
                };
                let mut c = h2::server::handshake(io).await.unwrap();
                // Each stream in its own task: the connection must keep being
                // polled (accept) for the stream's DATA frames to be read.
                while let Some(Ok((req, mut respond))) = c.accept().await {
                    count.fetch_add(1, Ordering::SeqCst);
                    let sni = sni.clone();
                    let peer = peer;
                    tokio::spawn(async move {
                        let scheme = req.uri().scheme_str().unwrap_or("no").to_owned();
                        let mut body = req.into_body();
                        while let Some(d) = body.data().await {
                            let _ = d;
                        }
                        let resp = http::Response::builder().status(status).body(()).unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        send.send_data(
                            Bytes::from(format!("from {status}{sni} over {scheme} by {peer}")),
                            true,
                        )
                        .unwrap();
                    });
                }
            });
        }
    });
    (addr, seen)
}

trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for T {}

fn start(rt: &tokio::runtime::Handle, ups: &[SocketAddr], next: &[NextUpstream]) -> SocketAddr {
    start_tls(rt, ups, next, None)
}

fn start_tls(
    rt: &tokio::runtime::Handle,
    ups: &[SocketAddr],
    next: &[NextUpstream],
    tls: Option<ir::UpstreamTls>,
) -> SocketAddr {
    start_with(rt, ups, next, tls, "")
}

fn start_with(
    rt: &tokio::runtime::Handle,
    ups: &[SocketAddr],
    next: &[NextUpstream],
    tls: Option<ir::UpstreamTls>,
    bind: &str,
) -> SocketAddr {
    let addr = common::free_addr();
    let snap = snapshot(addr, ups, next, tls, bind);
    proxelo_snapshot::validate(&snap).unwrap();
    let built = Runtime::build(&snap).unwrap();
    let server = Server::new(Runtime::empty(), 2);
    let mut listeners = Listeners::new(vec![rt.clone()], false);
    listeners.apply(&server, built).unwrap();
    std::mem::forget(listeners);
    addr
}

fn snapshot(
    addr: SocketAddr,
    ups: &[SocketAddr],
    next: &[NextUpstream],
    tls: Option<ir::UpstreamTls>,
    bind: &str,
) -> ir::Snapshot {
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
                    kind: Some(action::Kind::Grpc(GrpcAction {
                        proxy: Some(ProxyAction {
                            upstream: 0,
                            next_upstream: next.iter().map(|n| *n as i32).collect(),
                            bind: bind.into(),
                            ..Default::default()
                        }),
                        web: true,
                        transcoder: None,
                        http1_bridge: None,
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
            tls,
            ..Default::default()
        }],
        ..Default::default()
    }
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

/// A target chosen per request, looked up with the system resolver. One that
/// is not found is a 502, or the 503 of Envoy where the site asks for it.
#[test]
fn dynamic_target() {
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let rt = workers.handle().clone();
    let (up, seen) = upstream(&rt, 200);
    let start = |target: String, envoy: bool| {
        let addr = common::free_addr();
        let mut snap = snapshot(addr, &[], &[], None, "");
        snap.upstreams[0].dynamic = true;
        snap.upstreams[0].system_resolver = true;
        snap.sites[0].envoy_failure_status = envoy;
        let action = snap.sites[0].routes[0].action.as_mut().unwrap();
        let Some(action::Kind::Grpc(g)) = &mut action.kind else {
            unreachable!()
        };
        g.proxy.as_mut().unwrap().target = target;
        proxelo_snapshot::validate(&snap).unwrap();
        let server = Server::new(Runtime::empty(), 2);
        let mut listeners = Listeners::new(vec![rt.clone()], false);
        listeners
            .apply(&server, Runtime::build(&snap).unwrap())
            .unwrap();
        std::mem::forget(listeners);
        addr
    };
    let found = start(format!("localhost:{}", up.port()), false);
    let missing = start("missing.invalid:80".into(), false);
    let envoy = start("missing.invalid:80".into(), true);
    workers.block_on(async {
        for _ in 0..2 {
            let r = request(found, "POST").await;
            assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        }
        let r = request(missing, "POST").await;
        assert!(r.starts_with("HTTP/1.1 502"), "{r}");
        let r = request(envoy, "POST").await;
        assert!(r.starts_with("HTTP/1.1 503"), "{r}");
    });
    assert_eq!(seen.load(Ordering::SeqCst), 2);
}

/// grpcs://: TLS with SNI and ALPN h2, as nginx's grpc module sets.
#[test]
fn grpcs_upstream() {
    use openssl::pkey::PKey;
    use openssl::ssl::{AlpnError, SslAcceptor, SslMethod, select_next_proto};
    use openssl::x509::X509;
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let rt = workers.handle().clone();
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/");
    let mut a = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    let pem = std::fs::read(format!("{dir}example.com.crt")).unwrap();
    a.set_certificate(&X509::from_pem(&pem).unwrap()).unwrap();
    let key = std::fs::read(format!("{dir}example.com.key")).unwrap();
    a.set_private_key(&PKey::private_key_from_pem(&key).unwrap())
        .unwrap();
    // Only h2; a connection that did not negotiate it is dropped.
    a.set_alpn_select_callback(|_, client| {
        select_next_proto(b"\x02h2", client).ok_or(AlpnError::ALERT_FATAL)
    });
    let (up, seen) = serve(&rt, 200, Some(a.build()));
    let tls = ir::UpstreamTls {
        server_name: "grpc.example.com".into(),
        sni: true,
        ..Default::default()
    };
    let secure = start_tls(&rt, &[up], &[], Some(tls));
    let plain = start(&rt, &[up], &[]);
    workers.block_on(async {
        let r = request(secure, "POST").await;
        assert!(
            r.starts_with("HTTP/1.1 200")
                && r.contains("from 200grpc.example.com")
                && r.contains("over https"),
            "{r}"
        );
        // Cleartext h2 to a TLS port fails.
        let r = request(plain, "POST").await;
        assert!(r.starts_with("HTTP/1.1 502"), "{r}");
    });
    assert_eq!(seen.load(Ordering::SeqCst), 1);
}

/// grpc_bind: the upstream connection comes from the bound address, and
/// the connection is kept for the requests after it.
/// A connection made under other TLS settings carries no request after a
/// reload: the new settings may not accept the target.
#[test]
fn reload_with_other_tls_settings() {
    use openssl::pkey::PKey;
    use openssl::ssl::{AlpnError, SslAcceptor, SslMethod, select_next_proto};
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let rt = workers.handle().clone();
    let cert = include_str!("data/example.com.crt");
    let key = include_bytes!("data/example.com.key");
    let mut a = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    a.set_certificate(&openssl::x509::X509::from_pem(cert.as_bytes()).unwrap())
        .unwrap();
    a.set_private_key(&PKey::private_key_from_pem(key).unwrap())
        .unwrap();
    a.set_alpn_select_callback(|_, client| {
        select_next_proto(b"\x02h2", client).ok_or(AlpnError::ALERT_FATAL)
    });
    let (up, _) = serve(&rt, 200, Some(a.build()));

    let addr = common::free_addr();
    let server = Server::new(Runtime::empty(), 2);
    let mut listeners = Listeners::new(vec![rt.clone()], false);
    let mut apply = |tls: ir::UpstreamTls| {
        let snap = snapshot(addr, &[up], &[], Some(tls), "");
        proxelo_snapshot::validate(&snap).unwrap();
        listeners
            .apply(&server, Runtime::build(&snap).unwrap())
            .unwrap();
    };
    // The answer names the peer address of the connection it came over.
    let ask = || workers.block_on(request(addr, "POST"));
    let peer = |r: &str| r.rsplit(" by ").next().unwrap().to_owned();
    let unchecked = ir::UpstreamTls {
        server_name: "example.com".into(),
        ..Default::default()
    };
    apply(unchecked.clone());
    let first = ask();
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    // The same settings keep the connection.
    apply(unchecked.clone());
    assert_eq!(peer(&ask()), peer(&first));
    // Checked for a name the certificate does not have.
    apply(ir::UpstreamTls {
        server_name: "other.example".into(),
        verify: true,
        ca: cert.into(),
        ..Default::default()
    });
    let r = ask();
    assert!(r.starts_with("HTTP/1.1 502"), "{r}");
    std::mem::forget(listeners);
}

#[test]
fn bind_local_address() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (up, seen) = upstream(rt.handle(), 200);
    let port = common::free_addr().port();
    let local = format!("127.0.0.1:{port}");
    let addr = start_with(rt.handle(), &[up], &[], None, &local);
    for _ in 0..2 {
        let got = rt.block_on(request(addr, "POST"));
        assert!(got.contains(&format!("by {local}\r\n")), "{got}");
    }
    assert_eq!(seen.load(Ordering::SeqCst), 2);
}

/// The forward auth's headers reach a gRPC upstream in place of the
/// client's.
#[test]
fn forward_auth_headers() {
    use std::io::{Read as _, Write as _};
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let rt = workers.handle().clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let auth = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b);
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-User: alice\r\nConnection: close\r\n\r\n",
            );
        }
    });
    // Answers with the x-user and x-role values it got.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let up = l.local_addr().unwrap();
    rt.spawn(async move {
        let l = tokio::net::TcpListener::from_std(l).unwrap();
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut c = h2::server::handshake(s).await.unwrap();
                while let Some(Ok((req, mut respond))) = c.accept().await {
                    let got: Vec<_> = ["x-user", "x-role"]
                        .iter()
                        .flat_map(|n| req.headers().get_all(*n))
                        .map(|v| v.to_str().unwrap().to_owned())
                        .collect();
                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    send.send_data(Bytes::from(format!("got {got:?}")), true)
                        .unwrap();
                }
            });
        }
    });
    let addr = start_access(
        &rt,
        &[up, auth],
        ir::Access {
            forward_auth: Some(ir::ForwardAuth {
                upstream: 1,
                uri: "/".into(),
                copy_headers: vec!["x-user".into(), "x-role".into()],
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    workers.block_on(async {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(
            b"GET /svc HTTP/1.1\r\nHost: example.com\r\nX-User: root\r\nX-Role: admin\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(out.contains("got [\"alice\"]"), "{out}");
    });
}

/// A gRPC route with `access` to the first upstream; each address is an
/// upstream of its own.
fn start_access(rt: &tokio::runtime::Handle, ups: &[SocketAddr], access: ir::Access) -> SocketAddr {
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
                action: Some(Action {
                    kind: Some(action::Kind::Grpc(GrpcAction {
                        proxy: Some(ProxyAction::default()),
                        web: false,
                        transcoder: None,
                        http1_bridge: None,
                    })),
                }),
                access: Some(access),
                ..Default::default()
            }],
            ..Default::default()
        }],
        upstreams: ups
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

/// An h2c upstream answering with its request's content type and body, then
/// trailers; `/html` answers a page instead, `/only` trailers only.
fn echo(rt: &tokio::runtime::Handle) -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let up = l.local_addr().unwrap();
    rt.spawn(async move {
        let l = tokio::net::TcpListener::from_std(l).unwrap();
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut c = h2::server::handshake(s).await.unwrap();
                while let Some(Ok((req, mut respond))) = c.accept().await {
                    tokio::spawn(async move {
                        let path = req.uri().path().to_owned();
                        let query = req.uri().query().unwrap_or("-").to_owned();
                        let ct = req.headers()["content-type"].clone();
                        let mut body = req.into_body();
                        let mut got = Vec::new();
                        while let Some(d) = body.data().await {
                            got.extend_from_slice(&d.unwrap());
                        }
                        let resp = http::Response::builder().status(200);
                        match path.as_str() {
                            "/html" => {
                                let r = resp.header("content-type", "text/html");
                                let mut send =
                                    respond.send_response(r.body(()).unwrap(), false).unwrap();
                                send.send_data(Bytes::from_static(b"<p>"), true).unwrap();
                            }
                            "/only" => {
                                let r = resp
                                    .header("content-type", "application/grpc")
                                    .header("grpc-status", "12");
                                respond.send_response(r.body(()).unwrap(), true).unwrap();
                            }
                            _ => {
                                let r = resp
                                    .header("content-type", "application/grpc+proto")
                                    .header("x-got", ct)
                                    .header("x-query", query);
                                let mut send =
                                    respond.send_response(r.body(()).unwrap(), false).unwrap();
                                send.send_data(Bytes::from(got), false).unwrap();
                                let mut t = http::HeaderMap::new();
                                if path == "/fail" {
                                    t.insert("grpc-status", "5".parse().unwrap());
                                    t.insert("grpc-message", "gone".parse().unwrap());
                                } else {
                                    t.insert("grpc-status", "0".parse().unwrap());
                                }
                                send.send_trailers(t).unwrap();
                            }
                        }
                    });
                }
            });
        }
    });
    up
}

/// The head and the unchunked body of the answer to a POST.
async fn post(addr: SocketAddr, path: &str, headers: &str, body: &[u8]) -> (String, Vec<u8>) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: example.com\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body);
    s.write_all(&req).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let i = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let head = String::from_utf8(out[..i].to_vec()).unwrap().to_lowercase();
    let mut rest = &out[i..];
    if !head.contains("transfer-encoding: chunked") {
        return (head, rest.to_vec());
    }
    let mut body = Vec::new();
    loop {
        let n = rest.windows(2).position(|w| w == b"\r\n").unwrap();
        let len = usize::from_str_radix(std::str::from_utf8(&rest[..n]).unwrap(), 16).unwrap();
        rest = &rest[n + 2..];
        if len == 0 {
            // What is left is the trailer section.
            assert_eq!(rest, b"\r\n", "{:?}", String::from_utf8_lossy(rest));
            return (head, body);
        }
        body.extend_from_slice(&rest[..len]);
        rest = &rest[len + 2..];
    }
}

/// gRPC-Web, binary and text: gRPC upstream, the trailers in the body.
#[test]
fn grpc_web() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let rt = workers.handle().clone();
    let addr = start(&rt, &[echo(&rt)], &[]);
    let message = b"\0\0\0\0\x02hi";
    let trailers = b"\x80\0\0\0\x10grpc-status: 0\r\n";
    let whole = [&message[..], &trailers[..]].concat();
    let text = [STANDARD.encode(message), STANDARD.encode(trailers)].concat();
    workers.block_on(async {
        let ct = "Content-Type: application/grpc-web+proto\r\n";
        let (head, body) = post(addr, "/s/m", ct, message).await;
        assert!(
            head.contains("content-type: application/grpc-web+proto\r\n"),
            "{head}"
        );
        assert!(head.contains("x-got: application/grpc+proto\r\n"), "{head}");
        assert_eq!(body, whole);

        // Text, the request in pieces padded on their own.
        let sent = [
            STANDARD.encode(&message[..5]),
            STANDARD.encode(&message[5..]),
        ]
        .concat();
        let ct = "Content-Type: application/grpc-web-text\r\n";
        let (head, body) = post(addr, "/s/m", ct, sent.as_bytes()).await;
        assert!(
            head.contains("content-type: application/grpc-web-text+proto\r\n"),
            "{head}"
        );
        assert!(head.contains("x-got: application/grpc\r\n"), "{head}");
        assert_eq!(String::from_utf8(body).unwrap(), text);

        // Accept picks the response's format.
        let both = "Content-Type: application/grpc-web\r\nAccept: application/grpc-web-text\r\n";
        let (_, body) = post(addr, "/s/m", both, message).await;
        assert_eq!(String::from_utf8(body).unwrap(), text);

        let (head, _) = post(addr, "/s/m", ct, b"not base64!").await;
        assert!(head.starts_with("http/1.1 400"), "{head}");

        // An answer without gRPC is not touched; one of trailers only has
        // them in its head.
        let (head, body) = post(addr, "/html", ct, b"").await;
        assert!(head.contains("content-type: text/html\r\n"), "{head}");
        assert_eq!(body, b"<p>");
        let (head, body) = post(addr, "/only", ct, b"").await;
        assert!(
            head.contains("content-type: application/grpc-web-text\r\n"),
            "{head}"
        );
        assert!(
            head.contains("grpc-status: 12\r\n") && body.is_empty(),
            "{head}"
        );
    });
}

/// The admission zone counts gRPC answers by grpc-status, of the trailers or
/// of an answer without a body, not by their HTTP status.
#[test]
fn admission_by_grpc_status() {
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let rt = workers.handle().clone();
    let up = echo(&rt);
    let start = |success: u32, http: bool| {
        let addr = common::free_addr();
        let mut snap = snapshot(addr, &[up], &[], None, "");
        snap.sites[0].routes[0].admission = Some(0);
        let all = ir::admission_zone::StatusRange {
            first: 100,
            last: 599,
        };
        snap.admission_zones = vec![ir::AdmissionZone {
            id: "z".into(),
            window_ms: 60_000,
            threshold_bp: 9500,
            aggression: 1.0,
            min_rps: 0,
            max_rejection_bp: 10_000,
            http_success: http.then_some(all).into_iter().collect(),
            grpc_success: vec![success],
        }];
        proxelo_snapshot::validate(&snap).unwrap();
        let server = Server::new(Runtime::empty(), 2);
        let mut listeners = Listeners::new(vec![rt.clone()], false);
        listeners
            .apply(&server, Runtime::build(&snap).unwrap())
            .unwrap();
        std::mem::forget(listeners);
        addr
    };
    let turned = |addr, path: &'static str| {
        workers.block_on(async move {
            let ct = "Content-Type: application/grpc-web\r\n";
            let mut n = 0;
            for _ in 0..40 {
                let (head, _) = post(addr, path, ct, b"\0\0\0\0\x02hi").await;
                n += usize::from(head.starts_with("http/1.1 503"));
            }
            n
        })
    };
    assert_eq!(turned(start(0, false), "/s/m"), 0);
    assert_eq!(turned(start(12, false), "/only"), 0);
    let n = turned(start(5, true), "/s/m");
    assert!(n > 10, "{n}");
    let n = turned(start(0, true), "/only");
    assert!(n > 10, "{n}");
}

/// Calls over HTTP/1.1 get their trailers as headers, and with
/// `upgrade_protobuf` protobuf requests are calls.
#[test]
fn http1_bridge() {
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let rt = workers.handle().clone();
    let up = echo(&rt);
    let start = |upgrade_protobuf, ignore_query| {
        let addr = common::free_addr();
        let mut snap = snapshot(addr, &[up], &[], None, "");
        let action = snap.sites[0].routes[0].action.as_mut().unwrap();
        let Some(action::Kind::Grpc(g)) = &mut action.kind else {
            unreachable!()
        };
        g.http1_bridge = Some(ir::GrpcHttp1Bridge {
            upgrade_protobuf,
            ignore_query,
        });
        proxelo_snapshot::validate(&snap).unwrap();
        let server = Server::new(Runtime::empty(), 2);
        let mut listeners = Listeners::new(vec![rt.clone()], false);
        listeners
            .apply(&server, Runtime::build(&snap).unwrap())
            .unwrap();
        std::mem::forget(listeners);
        addr
    };
    let (plain, full) = (start(false, false), start(true, true));
    let message = b"\0\0\0\0\x02hi";
    workers.block_on(async {
        let grpc = "Content-Type: application/grpc\r\n";
        let (head, body) = post(plain, "/s/m?a=1", grpc, message).await;
        assert!(head.starts_with("http/1.1 200"), "{head}");
        assert!(head.contains("content-length: 7\r\n"), "{head}");
        assert!(head.contains("grpc-status: 0\r\n"), "{head}");
        assert!(head.contains("x-query: a=1\r\n"), "{head}");
        assert_eq!(body, message);

        let (head, body) = post(plain, "/fail", grpc, message).await;
        assert!(head.starts_with("http/1.1 503"), "{head}");
        assert!(head.contains("grpc-status: 5\r\n"), "{head}");
        assert!(head.contains("grpc-message: gone\r\n"), "{head}");
        assert_eq!(body, message);

        // One without a body has its status in the head already.
        let (head, _) = post(plain, "/only", grpc, message).await;
        assert!(head.starts_with("http/1.1 200"), "{head}");
        assert_eq!(head.matches("grpc-status:").count(), 1, "{head}");

        // The message alone, both ways.
        let proto = "Content-Type: application/x-protobuf\r\n";
        let (head, body) = post(full, "/s/m?a=1", proto, b"hi").await;
        assert!(head.contains("x-got: application/grpc\r\n"), "{head}");
        assert!(head.contains("x-query: -\r\n"), "{head}");
        assert!(head.contains("content-length: 2\r\n"), "{head}");
        assert_eq!(body, b"hi");
        // Off, such a request is none: its trailers stay trailers.
        let mut s = tokio::net::TcpStream::connect(plain).await.unwrap();
        let req = format!(
            "POST /s/m HTTP/1.1\r\nHost: example.com\r\n{proto}Content-Length: 2\r\nConnection: close\r\n\r\nhi"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        let out = out.to_lowercase();
        assert!(out.contains("x-got: application/x-protobuf\r\n"), "{out}");
        assert!(
            out.ends_with("2\r\nhi\r\n0\r\ngrpc-status: 0\r\n\r\n"),
            "{out}"
        );

        // Not gRPC's answer, and gRPC-Web.
        let (head, body) = post(full, "/html", grpc, message).await;
        assert!(head.contains("content-type: text/html\r\n"), "{head}");
        assert_eq!(body, b"<p>");
        let web = "Content-Type: application/grpc-web\r\n";
        let (head, body) = post(full, "/fail", web, message).await;
        assert!(head.starts_with("http/1.1 200"), "{head}");
        assert!(body.starts_with(message) && body.len() > message.len());
    });
}
