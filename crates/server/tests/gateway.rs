//! FastCGI over real sockets: hidden headers, caught stderr, a streamed
//! request body and caching; uwsgi over TLS.
mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use proxelo_api::snapshot::v1::{
    self as ir, Action, CacheValid, CacheZone, GatewayAction, GatewayParam, HostMatch, Listener,
    PathMatch, ProxyAction, Route, Site, Target, Upstream, action, gateway_action, host_match,
    path_match,
};
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;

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

fn route(path: &str, g: GatewayAction, cache: Option<ir::Cache>) -> Route {
    Route {
        path: Some(PathMatch {
            kind: path_match::Kind::Prefix as i32,
            value: path.into(),
        }),
        action: Some(Action {
            kind: Some(action::Kind::Gateway(g)),
        }),
        cache,
        ..Default::default()
    }
}

fn gateway(p: ProxyAction) -> GatewayAction {
    GatewayAction {
        protocol: gateway_action::Protocol::Fastcgi as i32,
        proxy: Some(p),
        params: [
            ("REQUEST_METHOD", "$request_method"),
            ("SCRIPT_NAME", "$uri"),
            ("CONTENT_LENGTH", "$content_length"),
        ]
        .into_iter()
        .map(|(n, v)| GatewayParam {
            name: n.into(),
            value: v.into(),
            ..Default::default()
        })
        .collect(),
        ..Default::default()
    }
}

/// The body of a chunked response.
fn dechunk(mut b: &str) -> String {
    let mut out = String::new();
    loop {
        let (size, rest) = b.split_once("\r\n").unwrap();
        let n = usize::from_str_radix(size.trim(), 16).unwrap();
        if n == 0 {
            return out;
        }
        out.push_str(&rest[..n]);
        b = &rest[n + 2..];
    }
}

fn snapshot(up: SocketAddr, dir: &str, routes: Vec<Route>) -> ir::Snapshot {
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
            routes,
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

/// What the FastCGI server saw of one request.
#[derive(Debug, Default)]
struct Seen {
    params: Vec<(String, String)>,
    stdin: Vec<u8>,
    /// The stdin records arrived in more than one read: the head went
    /// before the body was complete.
    split: bool,
}

impl Seen {
    fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

fn record(out: &mut Vec<u8>, kind: u8, content: &[u8]) {
    out.extend_from_slice(&[1, kind, 0, 1]);
    out.extend_from_slice(&(content.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(content);
}

fn read_len(b: &[u8], i: &mut usize) -> usize {
    if b[*i] < 128 {
        *i += 1;
        usize::from(b[*i - 1])
    } else {
        let n = u32::from_be_bytes([b[*i] & 0x7f, b[*i + 1], b[*i + 2], b[*i + 3]]);
        *i += 4;
        n as usize
    }
}

/// A FastCGI server: each request gets stderr then stdout by its
/// SCRIPT_NAME: "/err" writes "PHP Fatal: x" to stderr first.
fn fcgi() -> (SocketAddr, mpsc::Receiver<Seen>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let tx = tx.clone();
            thread::spawn(move || {
                let mut seen = Seen::default();
                let mut params = Vec::new();
                let mut stdin_reads = 0;
                loop {
                    let mut h = [0u8; 8];
                    if s.read_exact(&mut h).is_err() {
                        return;
                    }
                    let len = usize::from(u16::from_be_bytes([h[4], h[5]]));
                    let mut c = vec![0u8; len + usize::from(h[6])];
                    s.read_exact(&mut c).unwrap();
                    c.truncate(len);
                    match h[1] {
                        4 => params.extend_from_slice(&c),
                        5 if len == 0 => break,
                        5 => {
                            stdin_reads += 1;
                            seen.stdin.extend_from_slice(&c);
                        }
                        _ => {}
                    }
                }
                seen.split = stdin_reads > 1;
                let mut i = 0;
                while i < params.len() {
                    let n = read_len(&params, &mut i);
                    let v = read_len(&params, &mut i);
                    let name = String::from_utf8_lossy(&params[i..i + n]).into_owned();
                    let value = String::from_utf8_lossy(&params[i + n..i + n + v]).into_owned();
                    i += n + v;
                    seen.params.push((name, value));
                }
                let script = seen.param("SCRIPT_NAME").unwrap_or_default().to_owned();
                let method = seen.param("REQUEST_METHOD").unwrap_or_default().to_owned();
                let mut out = Vec::new();
                if script.starts_with("/err") {
                    record(&mut out, 7, b"PHP Fatal: x");
                }
                record(&mut out, 7, b"PHP Notice: y");
                let body = format!("{method} {script} {}", seen.stdin.len());
                let resp = format!(
                    "Status: 200 OK\r\nContent-Type: text/plain\r\nX-Powered-By: php\r\nX-Kept: 1\r\nCache-Control: max-age=60\r\n\r\n{}",
                    if method == "HEAD" { "" } else { &body }
                );
                record(&mut out, 6, resp.as_bytes());
                record(&mut out, 6, b"");
                record(&mut out, 3, &[0; 8]);
                tx.send(seen).unwrap();
                let _ = s.write_all(&out);
            });
        }
    });
    (addr, rx)
}

fn send(addr: SocketAddr, raw: &[u8], pause_after: Option<usize>) -> (String, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    match pause_after {
        Some(n) => {
            s.write_all(&raw[..n]).unwrap();
            thread::sleep(Duration::from_millis(300));
            s.write_all(&raw[n..]).unwrap();
        }
        None => s.write_all(raw).unwrap(),
    }
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let out = String::from_utf8_lossy(&out).into_owned();
    let (head, body) = out.split_once("\r\n\r\n").unwrap_or((&out, ""));
    let body = if head.contains("Transfer-Encoding: chunked") {
        dechunk(body)
    } else {
        body.to_owned()
    };
    (head.to_owned(), body)
}

fn get(addr: SocketAddr, method: &str, path: &str) -> (String, String) {
    send(
        addr,
        format!("{method} {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            .as_bytes(),
        None,
    )
}

#[test]
fn fastcgi_settings() {
    let (up, seen) = fcgi();
    let dir = std::env::temp_dir().join(format!("pxg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cache = ir::Cache {
        zone: 0,
        key: "$request_uri".into(),
        valid: vec![CacheValid {
            seconds: 60,
            ..Default::default()
        }],
        keep_head: true,
        ..Default::default()
    };
    let snap = snapshot(
        up,
        &dir.to_string_lossy(),
        vec![
            route(
                "/",
                GatewayAction {
                    catch_stderr: vec!["PHP Fatal".into()],
                    ..gateway(ProxyAction {
                        hide_headers: vec!["x-powered-by".into()],
                        no_request_buffering: true,
                        ..Default::default()
                    })
                },
                None,
            ),
            route("/c/", gateway(ProxyAction::default()), Some(cache)),
        ],
    );
    let (addr, _server) = start(&snap);

    // fastcgi_hide_header: X-Powered-By is dropped, others pass.
    let (head, body) = get(addr, "GET", "/a");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(
        !head.to_ascii_lowercase().contains("x-powered-by"),
        "{head}"
    );
    assert!(head.contains("X-Kept: 1"), "{head}");
    assert_eq!(body, "GET /a 0");
    seen.recv().unwrap();

    // fastcgi_catch_stderr: a caught string fails the attempt with 502;
    // other stderr does not.
    let (head, _) = get(addr, "GET", "/err");
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    seen.recv().unwrap();

    // fastcgi_request_buffering off: the params go before the body is
    // complete, which then arrives in more than one stdin record.
    let req = b"POST /up HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nContent-Length: 10\r\n\r\n0123456789";
    let (head, body) = send(addr, req, Some(req.len() - 5));
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(body, "POST /up 10");
    let s = seen.recv().unwrap();
    assert_eq!(s.stdin, b"0123456789");
    assert!(s.split, "{s:?}");
    assert_eq!(s.param("CONTENT_LENGTH"), Some("10"));

    // fastcgi_cache: the second GET is a hit; HEAD goes upstream as HEAD
    // and is not stored for a GET.
    let (h1, b1) = get(addr, "GET", "/c/x");
    assert_eq!(b1, "GET /c/x 0");
    assert!(h1.starts_with("HTTP/1.1 200"), "{h1}");
    seen.recv().unwrap();
    let (h2, b2) = get(addr, "GET", "/c/x");
    assert!(h2.starts_with("HTTP/1.1 200"), "{h2}");
    assert_eq!(b2, b1);
    assert!(
        seen.recv_timeout(Duration::from_millis(300)).is_err(),
        "hit went upstream"
    );
    let (h3, _) = get(addr, "HEAD", "/c/y");
    assert!(h3.starts_with("HTTP/1.1 200"), "{h3}");
    let s = seen.recv().unwrap();
    assert_eq!(s.param("REQUEST_METHOD"), Some("HEAD"));
    let (_, b4) = get(addr, "GET", "/c/y");
    assert_eq!(b4, "GET /c/y 0");
    seen.recv().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn body_in_file() {
    let (up, seen) = fcgi();
    let mut g = gateway(ProxyAction::default());
    g.params.push(GatewayParam {
        name: "BODY_FILE".into(),
        value: "$request_body_file".into(),
        ..Default::default()
    });
    let mut keep = route("/keep/", g.clone(), None);
    keep.http = Some(ir::Http {
        body_in_file: ir::BodyInFile::On.into(),
        ..Default::default()
    });
    let mut clean = route("/clean/", g, None);
    clean.http = Some(ir::Http {
        body_in_file: ir::BodyInFile::Clean.into(),
        ..Default::default()
    });
    let snap = snapshot(up, "/nonexistent", vec![keep, clean]);
    let (addr, _server) = start(&snap);
    let post = |path: &str| {
        send(
            addr,
            format!("POST {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nContent-Length: 5\r\n\r\nhello")
                .as_bytes(),
            None,
        )
    };

    let (head, _) = post("/keep/a");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let s = seen.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(s.stdin, b"hello");
    let file = s.param("BODY_FILE").unwrap().to_owned();
    assert_eq!(std::fs::read(&file).unwrap(), b"hello");
    std::fs::remove_file(&file).unwrap();

    let (head, _) = post("/clean/a");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let file = seen
        .recv_timeout(Duration::from_secs(5))
        .unwrap()
        .param("BODY_FILE")
        .unwrap()
        .to_owned();
    assert!(!file.is_empty());
    let mut gone = false;
    for _ in 0..50 {
        if !std::path::Path::new(&file).exists() {
            gone = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(gone, "{file} left");
}

/// uwsgis://: the uwsgi packet goes over TLS when the upstream has it.
/// uwsgi_string follows the parameters inside the packet size.
#[test]
fn uwsgi_over_tls() {
    use openssl::pkey::PKey;
    use openssl::ssl::{SslAcceptor, SslMethod};
    use openssl::x509::X509;
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/");
    let mut a = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    let pem = std::fs::read(format!("{dir}example.com.crt")).unwrap();
    a.set_certificate(&X509::from_pem(&pem).unwrap()).unwrap();
    let key = std::fs::read(format!("{dir}example.com.key")).unwrap();
    a.set_private_key(&PKey::private_key_from_pem(&key).unwrap())
        .unwrap();
    let a = a.build();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let up = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = a.accept(s.unwrap()) else {
                continue;
            };
            // The 4-byte header: modifier1, little-endian size, modifier2.
            let mut head = [0u8; 4];
            if s.read_exact(&mut head).is_err() {
                continue;
            }
            let mut vars = vec![0u8; usize::from(u16::from_le_bytes([head[1], head[2]]))];
            s.read_exact(&mut vars).unwrap();
            let mut i = 0;
            let mut uri = String::new();
            let mut extra = String::new();
            while i < vars.len() {
                if !vars[i..].starts_with(&[11, 0]) && !vars[i..].starts_with(&[3, 0]) {
                    // Not a parameter: the rest is uwsgi_string.
                    extra = String::from_utf8_lossy(&vars[i..]).into_owned();
                    break;
                }
                let field = |i: &mut usize| {
                    let n = usize::from(u16::from_le_bytes([vars[*i], vars[*i + 1]]));
                    *i += 2 + n;
                    String::from_utf8_lossy(&vars[*i - n..*i]).into_owned()
                };
                let (k, v) = (field(&mut i), field(&mut i));
                if k == "REQUEST_URI" {
                    uri = v;
                }
            }
            let body = format!("tls uwsgi {uri}{extra}");
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = s.shutdown();
        }
    });
    let mut g = gateway(ProxyAction {
        upstream: 0,
        ..Default::default()
    });
    g.protocol = gateway_action::Protocol::Uwsgi as i32;
    g.params = vec![GatewayParam {
        name: "REQUEST_URI".into(),
        value: "$request_uri".into(),
        ..Default::default()
    }];
    let tmp = std::env::temp_dir().join(format!("pxl-uwsgis-{}", std::process::id()));
    let snap = |tls, g: &ir::GatewayAction| {
        let mut s = snapshot(up, tmp.to_str().unwrap(), vec![route("/", g.clone(), None)]);
        s.upstreams[0].tls = tls;
        s
    };
    let (addr, _server) = start(&snap(Some(ir::UpstreamTls::default()), &g));
    let (head, body) = get(addr, "GET", "/app?x=1");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(body, "tls uwsgi /app?x=1");
    g.uwsgi_string = " +extra".into();
    let (addr, _server) = start(&snap(Some(ir::UpstreamTls::default()), &g));
    let (head, body) = get(addr, "GET", "/app?x=1");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(body, "tls uwsgi /app?x=1 +extra");
    // Without TLS the TLS server sees no handshake.
    let (addr, _server) = start(&snap(None, &g));
    let (head, _) = get(addr, "GET", "/app");
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
}

/// The forward auth's headers reach a FastCGI upstream as HTTP_ parameters,
/// and the client cannot give them, with "-" or "_".
#[test]
fn forward_auth_params() {
    let (up, seen) = fcgi();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let auth = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b);
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-User: alice\r\nConnection: close\r\n\r\n",
            );
        }
    });
    let mut r = route(
        "/",
        GatewayAction {
            pass_request_headers: true,
            ..gateway(ProxyAction::default())
        },
        None,
    );
    r.access = Some(ir::Access {
        forward_auth: Some(ir::ForwardAuth {
            upstream: 1,
            uri: "/".into(),
            copy_headers: vec!["x-user".into(), "x-role".into()],
            ..Default::default()
        }),
        ..Default::default()
    });
    let mut snap = snapshot(up, "/tmp", vec![r]);
    snap.listeners[0].head = Some(ir::RequestHead {
        underscores: true,
        ..Default::default()
    });
    let mut a = snap.upstreams[0].clone();
    a.targets[0].address = auth.to_string();
    snap.upstreams.push(a);
    let (addr, _server) = start(&snap);
    let (head, _) = send(
        addr,
        b"GET /a HTTP/1.1\r\nHost: example.com\r\nX-User: root\r\nX_Role: admin\r\nX-Other: 1\r\nConnection: close\r\n\r\n",
        None,
    );
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let seen = seen.recv().unwrap();
    let users: Vec<_> = seen
        .params
        .iter()
        .filter(|(n, _)| n == "HTTP_X_USER")
        .collect();
    assert_eq!(users, [&("HTTP_X_USER".to_owned(), "alice".to_owned())]);
    assert_eq!(seen.param("HTTP_X_ROLE"), None);
    assert_eq!(seen.param("HTTP_X_OTHER"), Some("1"));
}
