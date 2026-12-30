//! Forward auth over gRPC (Envoy ext_authz) and its HTTP options.
mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use proxelo_api::snapshot::v1::{
    self as ir, Access, Action, ForwardAuth, HostMatch, Listener, PathMatch, ProxyAction, Route,
    Site, Target, Upstream, action, host_match, path_match,
};
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;

type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

/// A length-delimited protobuf field.
fn ld(tag: u8, v: &[u8]) -> Vec<u8> {
    assert!(v.len() < 128);
    [&[tag << 3 | 2, v.len() as u8], v].concat()
}

/// A HeaderValueOption, with its append_action.
fn header(name: &str, value: &str, action: u8) -> Vec<u8> {
    let h = [ld(1, name.as_bytes()), ld(2, value.as_bytes())].concat();
    [ld(1, &h), vec![0x18, action]].concat()
}

fn has(data: &[u8], want: &str) -> bool {
    data.windows(want.len()).any(|w| w == want.as_bytes())
}

/// An ext_authz service answering by what the path in the check has.
fn grpc_service(rt: &tokio::runtime::Handle) -> (SocketAddr, Seen) {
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
                            "/envoy.service.auth.v3.Authorization/Check"
                        );
                        let mut body = req.into_body();
                        let mut data = Vec::new();
                        while let Some(d) = body.data().await {
                            data.extend_from_slice(&d.unwrap());
                        }
                        let mut status = "0";
                        let msg = if has(&data, "/deny") {
                            let denied = [
                                ld(1, &[0x08, 0x92, 0x03]), // 402
                                ld(2, &header("x-why", "not paid", 0)),
                                ld(2, &header("content-length", "999", 0)),
                                ld(3, b"pay first"),
                            ]
                            .concat();
                            [ld(1, &[0x08, 7]), ld(2, &denied)].concat()
                        } else if has(&data, "/plain") {
                            ld(1, &[0x08, 7])
                        } else if has(&data, "/broken") {
                            status = "13";
                            Vec::new()
                        } else {
                            let ok = [
                                ld(2, &header("x-user", "alice", 0)),
                                ld(2, &header("host", "evil", 0)),
                                ld(5, b"x-secret"),
                                ld(6, &header("x-up", "service", 2)),
                                ld(7, &[ld(1, b"a"), ld(2, b"9")].concat()),
                                ld(8, b"drop"),
                            ]
                            .concat();
                            [ld(1, &[]), ld(3, &ok)].concat()
                        };
                        log.lock().unwrap().push(data);
                        let mut framed = vec![0];
                        framed.extend_from_slice(&(msg.len() as u32).to_be_bytes());
                        framed.extend_from_slice(&msg);
                        let resp = http::Response::builder().status(200).body(()).unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        send.send_data(Bytes::from(framed), false).unwrap();
                        let mut t = http::HeaderMap::new();
                        t.insert("grpc-status", status.parse().unwrap());
                        send.send_trailers(t).unwrap();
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
            let response = answer(&req);
            // The client may inspect the log as soon as it sees the response.
            log.lock().unwrap().push(req);
            let _ = s.write_all(&response);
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

fn start(rt: &tokio::runtime::Handle, service: SocketAddr, auth: ForwardAuth) -> SocketAddr {
    start_with(rt, &[service], auth, |_| {})
}

/// As `start`, with more services (upstreams 1, 2, ...) and `change` made to
/// the site.
fn start_with(
    rt: &tokio::runtime::Handle,
    services: &[SocketAddr],
    auth: ForwardAuth,
    change: impl FnOnce(&mut Site),
) -> SocketAddr {
    start_vars(rt, services, auth, &[], change)
}

/// As `start_with`, with set variables declared.
fn start_vars(
    rt: &tokio::runtime::Handle,
    services: &[SocketAddr],
    auth: ForwardAuth,
    variables: &[&str],
    change: impl FnOnce(&mut Site),
) -> SocketAddr {
    start_snapshot(rt, services, auth, |snap| {
        snap.variables = variables.iter().map(|v| v.to_string()).collect();
        change(&mut snap.sites[0]);
    })
}

/// As `start_with`, with `change` made to the whole snapshot.
fn start_snapshot(
    rt: &tokio::runtime::Handle,
    services: &[SocketAddr],
    auth: ForwardAuth,
    change: impl FnOnce(&mut ir::Snapshot),
) -> SocketAddr {
    let addr = common::free_addr();
    let (up, _) = http_service(echo);
    let mut snap = ir::Snapshot {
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
                    forward_auth: Some(ForwardAuth {
                        upstream: 1,
                        timeout_ms: 2000,
                        ..auth
                    }),
                    ..Default::default()
                }),
                action: Some(Action {
                    kind: Some(action::Kind::Proxy(ProxyAction::default())),
                }),
                ..Default::default()
            }],
            ..Default::default()
        }],
        upstreams: std::iter::once(&up)
            .chain(services)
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
    change(&mut snap);
    proxelo_snapshot::validate(&snap).unwrap();
    let built = Runtime::build(&snap).unwrap();
    let server = Server::new(Runtime::empty(), 2);
    let mut listeners = Listeners::new(vec![rt.clone()], false);
    listeners.apply(&server, built).unwrap();
    std::mem::forget(listeners);
    addr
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

fn grpc(auth: ForwardAuth) -> ForwardAuth {
    ForwardAuth { grpc: true, ..auth }
}

#[test]
fn grpc_allows_and_changes_the_request() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (svc, seen) = grpc_service(rt.handle());
    let addr = start(
        rt.handle(),
        svc,
        grpc(ForwardAuth {
            max_body: 8,
            ..Default::default()
        }),
    );
    let r = send(
        addr,
        "POST /x?a=1&drop=2&b=3",
        "X-User: root\r\nX-Secret: s3cret\r\nContent-Length: 5\r\n\r\nhello",
    );
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    // The response header of the service replaces the upstream's.
    assert!(r.contains("\r\nx-up: service\r\n"), "{r}");
    assert!(!r.contains("X-Up: upstream"), "{r}");
    // What the upstream got.
    let got = r.split_once("\r\n\r\n").unwrap().1;
    assert!(got.starts_with("POST /x?b=3&a=9 HTTP/1.1\r\n"), "{got}");
    assert!(got.contains("x-user: alice\r\n"), "{got}");
    assert!(!got.contains("root"), "{got}");
    assert!(!got.contains("s3cret"), "{got}");
    assert!(!got.contains("evil"), "{got}");
    assert!(got.ends_with("\r\n\r\nhello"), "{got}");
    let seen = seen.lock().unwrap();
    for want in [
        "POST",
        "/x?a=1&drop=2&b=3",
        "example.com",
        "s3cret",
        "hello",
    ] {
        assert!(has(&seen[0], want), "{want}");
    }
}

#[test]
fn grpc_denials_and_failures() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (svc, _) = grpc_service(rt.handle());
    let addr = start(rt.handle(), svc, grpc(ForwardAuth::default()));
    let r = send(addr, "GET /deny", "\r\n");
    assert!(r.starts_with("HTTP/1.1 402"), "{r}");
    assert!(r.contains("\r\nx-why: not paid\r\n"), "{r}");
    assert!(r.contains("\r\nContent-Length: 9\r\n"), "{r}");
    assert!(!r.contains("999"), "{r}");
    assert!(r.ends_with("\r\n\r\npay first"), "{r}");
    let r = send(addr, "GET /plain", "\r\n");
    assert!(r.starts_with("HTTP/1.1 403"), "{r}");
    let r = send(addr, "GET /broken", "\r\n");
    assert!(r.starts_with("HTTP/1.1 500"), "{r}");

    let open = start(
        rt.handle(),
        svc,
        grpc(ForwardAuth {
            failure_mode_allow: true,
            ..Default::default()
        }),
    );
    let r = send(open, "GET /broken", "\r\n");
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    // A denial is not a failure.
    let r = send(open, "GET /plain", "\r\n");
    assert!(r.starts_with("HTTP/1.1 403"), "{r}");
}

/// Envoy status_on_error: for a failed check, not for a denial.
#[test]
fn failed_checks_get_the_status_on_error() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (svc, _) = grpc_service(rt.handle());
    let addr = start(
        rt.handle(),
        svc,
        grpc(ForwardAuth {
            status_on_error: 503,
            ..Default::default()
        }),
    );
    let r = send(addr, "GET /broken", "\r\n");
    assert!(r.starts_with("HTTP/1.1 503"), "{r}");
    let r = send(addr, "GET /plain", "\r\n");
    assert!(r.starts_with("HTTP/1.1 403"), "{r}");

    let (svc, _) = http_service(|req| {
        if has(req, "GET /deny") {
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
        } else if has(req, "GET /gone") {
            Vec::new()
        } else {
            b"HTTP/1.1 502 Bad Gateway\r\nX-Secret: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
        }
    });
    let addr = start(
        rt.handle(),
        svc,
        ForwardAuth {
            uri: "$request_uri".into(),
            pass_denial: true,
            status_on_error: 403,
            ..Default::default()
        },
    );
    for (path, status) in [("/deny", 401), ("/gone", 403), ("/error", 403)] {
        let r = send(addr, &format!("GET {path}"), "\r\n");
        assert!(r.starts_with(&format!("HTTP/1.1 {status}")), "{path}: {r}");
        assert!(!r.contains("X-Secret"), "{path}: {r}");
    }
}

/// The destination in a check is the PROXY header's, not the socket's.
#[test]
fn grpc_tells_the_proxied_destination() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (svc, seen) = grpc_service(rt.handle());
    let auth = grpc(ForwardAuth::default());
    let addr = start_snapshot(rt.handle(), &[svc], auth, |snap| {
        snap.listeners[0].proxy_protocol = true;
    });
    let line = "PROXY TCP4 203.0.113.7 198.51.100.2 4000 443\r\nGET /";
    let r = send(addr, line, "\r\n");
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(has(&seen.lock().unwrap()[0], "198.51.100.2"));
}

#[test]
fn grpc_sends_only_the_listed_headers() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (svc, seen) = grpc_service(rt.handle());
    let addr = start(
        rt.handle(),
        svc,
        grpc(ForwardAuth {
            limit_headers: true,
            request_headers: vec!["x-token".into()],
            ..Default::default()
        }),
    );
    let r = send(addr, "GET /", "X-Token: t0ken\r\nX-Other: 0ther\r\n\r\n");
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    let seen = seen.lock().unwrap();
    assert!(has(&seen[0], "t0ken"));
    assert!(!has(&seen[0], "0ther"));
}

#[test]
fn http_passes_the_answer_on() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (svc, seen) = http_service(|req| {
        if has(req, "/deny") {
            b"HTTP/1.1 302 Found\r\nLocation: https://login.test/?a=b c\r\nTransfer-Encoding: chunked\r\nConnection: close, X-Hop\r\nX-Hop: 1\r\n\r\n2\r\ngo\r\n0\r\n\r\n".to_vec()
        } else {
            b"HTTP/1.1 200 OK\r\nX-User: alice\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec()
        }
    });
    let addr = start(
        rt.handle(),
        svc,
        ForwardAuth {
            uri: "/auth$request_uri".into(),
            copy_headers: vec!["x-user".into()],
            limit_headers: true,
            max_body: 4,
            original: true,
            pass_denial: true,
            ..Default::default()
        },
    );
    let r = send(
        addr,
        "PUT /ok",
        "Authorization: Bearer t\r\nX-Other: 0ther\r\nX-Forwarded-Uri: /fake\r\nContent-Length: 4\r\n\r\nbody",
    );
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    let got = r.split_once("\r\n\r\n").unwrap().1;
    assert!(got.contains("X-User: alice\r\n"), "{got}");
    assert!(got.ends_with("\r\n\r\nbody"), "{got}");
    {
        let seen = seen.lock().unwrap();
        let check = String::from_utf8_lossy(&seen[0]).into_owned();
        assert!(check.starts_with("PUT /auth/ok HTTP/1.1\r\n"), "{check}");
        assert!(check.contains("\r\nHost: example.com\r\n"), "{check}");
        assert!(check.contains("\r\nAuthorization: Bearer t\r\n"), "{check}");
        assert!(check.contains("\r\nContent-Length: 4\r\n"), "{check}");
        assert!(check.ends_with("\r\n\r\nbody"), "{check}");
        assert!(!check.contains("0ther"), "{check}");
        assert!(!check.contains("/fake"), "{check}");
    }

    let r = send(addr, "GET /deny", "\r\n");
    assert!(r.starts_with("HTTP/1.1 302"), "{r}");
    assert!(
        r.contains("\r\nLocation: https://login.test/?a=b c\r\n"),
        "{r}"
    );
    assert!(!r.contains("X-Hop"), "{r}");
    assert!(r.ends_with("\r\n\r\ngo"), "{r}");

    // A body past the limit is refused without asking, whatever its framing.
    let asked = seen.lock().unwrap().len();
    let r = send(addr, "POST /ok", "Content-Length: 5\r\n\r\nhello");
    assert!(r.starts_with("HTTP/1.1 413"), "{r}");
    let r = send(
        addr,
        "POST /ok",
        "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    );
    assert!(r.starts_with("HTTP/1.1 413"), "{r}");
    assert_eq!(seen.lock().unwrap().len(), asked);
}

/// nginx auth_request_set: the variables come from the service's answer,
/// also when it denies or there is none.
#[test]
fn variables_from_the_answer() {
    use ir::{HeaderOps, HeaderValue, RewriteSet};
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (svc, _) = http_service(|req| {
        if has(req, "GET /auth/deny") {
            b"HTTP/1.1 403 Forbidden\r\nX-User: mallory\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
        } else if has(req, "GET /auth/gone") {
            Vec::new()
        } else {
            b"HTTP/1.1 204 No Content\r\nX-User: alice\r\nSet-Cookie: sid=s1; Path=/\r\nConnection: close\r\n\r\n".to_vec()
        }
    });
    let set = |name: &str, value: &str| RewriteSet {
        name: name.into(),
        value: value.into(),
    };
    let addr = start_vars(
        rt.handle(),
        &[svc],
        ForwardAuth {
            uri: "/auth$uri".into(),
            sets: vec![
                set("user", "$upstream_http_x_user"),
                set("seen", "$user/$upstream_cookie_sid/$upstream_status"),
            ],
            ..Default::default()
        },
        &["user", "seen"],
        |site| {
            site.routes[0].response_headers = Some(HeaderOps {
                set: vec![HeaderValue {
                    name: "X-Seen".into(),
                    value: "$seen".into(),
                    always: true,
                    ..Default::default()
                }],
                ..Default::default()
            });
        },
    );
    for (path, status, seen) in [
        ("/ok", 200, "alice/s1/204"),
        ("/deny", 403, "mallory//403"),
        ("/gone", 500, "//502"),
    ] {
        let r = send(addr, &format!("GET {path}"), "\r\n");
        assert!(r.starts_with(&format!("HTTP/1.1 {status}")), "{r}");
        assert!(r.contains(&format!("\r\nX-Seen: {seen}\r\n")), "{r}");
    }
}

/// Services of the site are asked in order before the route is chosen, each
/// about the request the ones before it left.
#[test]
fn site_services_run_before_the_route_is_chosen() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (first, _) = grpc_service(rt.handle());
    let (second, seen) = http_service(|_| {
        b"HTTP/1.1 200 OK\r\nX-Tier: gold\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec()
    });
    let addr = start_with(
        rt.handle(),
        &[first, second],
        ForwardAuth::default(),
        |site| {
            site.forward_auths = vec![
                grpc(ForwardAuth {
                    upstream: 1,
                    timeout_ms: 2000,
                    ..Default::default()
                }),
                ForwardAuth {
                    upstream: 2,
                    timeout_ms: 2000,
                    uri: "$request_uri".into(),
                    copy_headers: vec!["x-tier".into()],
                    ..Default::default()
                },
            ];
            // Only a request with what both services set has a route.
            let r = &mut site.routes[0];
            r.access = None;
            r.headers = [("x-user", "alice"), ("x-tier", "gold")]
                .map(|(n, v)| ir::ValueMatch {
                    name: n.into(),
                    op: ir::value_match::Op::Equals as i32,
                    value: v.into(),
                })
                .to_vec();
        },
    );
    let r = send(
        addr,
        "GET /x?a=1&drop=2",
        "X-User: root\r\nX-Tier: fake\r\nX-Secret: s3cret\r\n\r\n",
    );
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(r.contains("\r\nx-up: service\r\n"), "{r}");
    let got = r.split_once("\r\n\r\n").unwrap().1;
    assert!(got.starts_with("GET /x?a=9 HTTP/1.1\r\n"), "{got}");
    for gone in ["root", "fake", "s3cret", "evil"] {
        assert!(!got.contains(gone), "{gone}: {got}");
    }
    {
        let seen = seen.lock().unwrap();
        let check = String::from_utf8_lossy(&seen[0]).into_owned();
        assert!(check.starts_with("GET /x?a=9 HTTP/1.1\r\n"), "{check}");
        assert!(check.contains("x-user: alice\r\n"), "{check}");
        assert!(!check.contains("s3cret"), "{check}");
    }

    // A denial or a failure ends it: the second service is not asked.
    let r = send(addr, "GET /deny", "\r\n");
    assert!(r.starts_with("HTTP/1.1 402"), "{r}");
    assert!(r.ends_with("\r\n\r\npay first"), "{r}");
    let r = send(addr, "GET /broken", "\r\n");
    assert!(r.starts_with("HTTP/1.1 500"), "{r}");
    assert_eq!(seen.lock().unwrap().len(), 1);
}

/// Without a route the site's service still decides first.
#[test]
fn site_services_guard_a_site_without_routes() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (svc, _) = grpc_service(rt.handle());
    let addr = start_with(rt.handle(), &[svc], ForwardAuth::default(), |site| {
        site.routes.clear();
        site.forward_auths = vec![grpc(ForwardAuth {
            upstream: 1,
            timeout_ms: 2000,
            ..Default::default()
        })];
    });
    let r = send(addr, "GET /plain", "\r\n");
    assert!(r.starts_with("HTTP/1.1 403"), "{r}");
    let r = send(addr, "GET /", "\r\n");
    assert!(r.starts_with("HTTP/1.1 404"), "{r}");
}

/// The simulator routes by the answers it is given for the site's services.
#[test]
fn simulated_site_services() {
    use proxelo_api::sim::v1::{AuthAnswer, Header, HttpRequest};
    let build = |auth: ForwardAuth| {
        let route = |id: &str, tier: Option<&str>| Route {
            id: id.into(),
            path: Some(PathMatch {
                kind: path_match::Kind::Prefix as i32,
                value: "/".into(),
            }),
            headers: tier
                .map(|v| ir::ValueMatch {
                    name: "x-tier".into(),
                    op: ir::value_match::Op::Equals as i32,
                    value: v.into(),
                })
                .into_iter()
                .collect(),
            action: Some(Action {
                kind: Some(action::Kind::Return(ir::ReturnAction {
                    status: 200,
                    text: id.into(),
                })),
            }),
            ..Default::default()
        };
        Runtime::build(&ir::Snapshot {
            revision: 1,
            listeners: vec![Listener {
                address: "127.0.0.1:80".into(),
                default_site: Some(0),
                ..Default::default()
            }],
            upstreams: vec![Upstream {
                targets: vec![Target {
                    address: "127.0.0.1:1".into(),
                    weight: 1,
                    ..Default::default()
                }],
                ..Default::default()
            }],
            sites: vec![Site {
                listeners: vec![0],
                forward_auths: vec![auth],
                routes: vec![route("gold", Some("gold")), route("rest", None)],
                ..Default::default()
            }],
            ..Default::default()
        })
        .unwrap()
    };
    let run = |rt: &Runtime, answers: Vec<AuthAnswer>| {
        let r = proxelo_server::simulate(
            rt,
            &HttpRequest {
                target: "/".into(),
                headers: vec![Header {
                    name: "X-Tier".into(),
                    value: "gold".into(),
                }],
                forward_auths: answers,
                ..Default::default()
            },
        );
        (r.status, r.route)
    };
    let answer = |status, name: &str| AuthAnswer {
        status,
        headers: vec![Header {
            name: name.into(),
            value: "gold".into(),
        }],
    };
    let auth = ForwardAuth {
        timeout_ms: 1000,
        uri: "/check".into(),
        copy_headers: vec!["x-tier".into()],
        ..Default::default()
    };
    let http = build(auth.clone());
    // The client's own header does not count; the service's does.
    assert_eq!(run(&http, vec![]), (200, "rest".into()));
    assert_eq!(run(&http, vec![answer(0, "X-Tier")]), (200, "gold".into()));
    assert_eq!(run(&http, vec![answer(403, "X-Tier")]).0, 403);
    assert_eq!(run(&http, vec![answer(302, "X-Tier")]).0, 500);
    assert_eq!(run(&http, vec![answer(700, "X-Tier")]).0, 400);
    let pass = build(ForwardAuth {
        pass_denial: true,
        ..auth.clone()
    });
    assert_eq!(run(&pass, vec![answer(302, "X-Tier")]).0, 302);
    let status = build(ForwardAuth {
        pass_denial: true,
        status_on_error: 403,
        ..auth.clone()
    });
    assert_eq!(run(&status, vec![answer(302, "X-Tier")]).0, 302);
    assert_eq!(run(&status, vec![answer(503, "X-Tier")]).0, 403);
    let open = build(ForwardAuth {
        failure_mode_allow: true,
        ..auth
    });
    assert_eq!(
        run(&open, vec![answer(503, "X-Tier")]),
        (200, "rest".into())
    );
    // Over gRPC the service sets any header.
    let grpc = build(ForwardAuth {
        upstream: 0,
        ..grpc(ForwardAuth {
            timeout_ms: 1000,
            ..Default::default()
        })
    });
    assert_eq!(
        run(&grpc, vec![answer(200, "x-tier")]),
        (200, "gold".into())
    );
    assert_eq!(run(&grpc, vec![answer(402, "x-tier")]).0, 402);
}
