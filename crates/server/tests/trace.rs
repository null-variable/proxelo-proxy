//! OpenTelemetry tracing over real sockets: traceparent goes upstream and
//! spans reach an OTLP/HTTP collector.
mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use proxelo_api::snapshot::v1::{
    self as ir, Action, HostMatch, Listener, PathMatch, ProxyAction, Route, Site, Target, Tracer,
    Upstream, action, host_match, path_match,
};
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;

/// Reads one HTTP/1.1 request: its head and its Content-Length body.
fn read_request(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut b = [0u8; 4096];
    let end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        let n = s.read(&mut b).unwrap();
        assert!(n > 0, "closed early");
        buf.extend_from_slice(&b[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let len = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    while buf.len() < end + len {
        let n = s.read(&mut b).unwrap();
        assert!(n > 0, "closed early");
        buf.extend_from_slice(&b[..n]);
    }
    (head, buf[end..end + len].to_vec())
}

/// A backend that answers with the traceparent it got.
fn backend() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let (head, _) = read_request(&mut s);
            let tp = head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .filter(|(k, _)| k.eq_ignore_ascii_case("traceparent"))
                .map(|(_, v)| v.trim())
                .collect::<Vec<_>>()
                .join(",");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{tp}",
                tp.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    addr
}

/// A collector that passes on the path and body of each POST.
fn collector() -> (SocketAddr, mpsc::Receiver<(String, String)>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let (head, body) = read_request(&mut s);
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
            let _ = tx.send((head, String::from_utf8(body).unwrap()));
        }
    });
    (addr, rx)
}

fn get(addr: SocketAddr, extra: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(
        s,
        "GET /a HTTP/1.1\r\nHost: example.com\r\n{extra}Connection: close\r\n\r\n"
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out.split_once("\r\n\r\n").unwrap().1.to_owned()
}

#[test]
fn spans_reach_the_collector_and_traceparent_goes_upstream() {
    let addr = common::free_addr();
    let (col, spans) = collector();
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
                id: "rt_a".into(),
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
                tracer: Some(0),
                ..Default::default()
            }],
            ..Default::default()
        }],
        upstreams: vec![Upstream {
            targets: vec![Target {
                address: backend().to_string(),
                weight: 1,
                ..Default::default()
            }],
            ..Default::default()
        }],
        tracers: vec![Tracer {
            endpoint: format!("http://{col}/v1/traces"),
            service_name: "edge".into(),
            sample_basis_points: 10_000,
            headers: vec![ir::HeaderValue {
                name: "x-api-key".into(),
                value: "k".into(),
                ..Default::default()
            }],
            flush_ms: 100,
            attributes: [
                ("m", "${request_method}", ""),
                ("d", "$http_x_none", "fallback"),
                ("none", "$http_x_none", ""),
            ]
            .map(|(name, value, default)| ir::SpanAttribute {
                name: name.into(),
                value: value.into(),
                default: default.into(),
            })
            .into(),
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
    server.set_background(listeners.background());
    listeners.apply(&server, rt).unwrap();
    std::mem::forget(listeners);
    std::mem::forget(workers);
    let server = Box::leak(Box::new(server));
    let _ = server;
    thread::sleep(Duration::from_millis(100));

    // A new trace: the backend gets a fresh traceparent, sampled.
    let tp = get(addr, "");
    assert_eq!(tp.len(), 55, "{tp}");
    assert!(tp.starts_with("00-") && tp.ends_with("-01"), "{tp}");
    // A client's trace continues: same trace ID, a new span, and the
    // client's traceparent is replaced rather than sent too.
    let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let tp2 = get(addr, &format!("traceparent: {parent}\r\n"));
    assert!(!tp2.contains(','), "one traceparent: {tp2}");
    assert!(
        tp2.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"),
        "{tp2}"
    );
    assert_ne!(&tp2[36..52], "00f067aa0ba902b7");

    // Both spans arrive, perhaps in two exports.
    let mut got = Vec::new();
    while got.len() < 2 {
        let (head, body) = spans.recv_timeout(Duration::from_secs(5)).expect("export");
        assert!(head.starts_with("POST /v1/traces "), "{head}");
        assert!(head.to_ascii_lowercase().contains("x-api-key: k"), "{head}");
        assert!(head.contains("application/json"), "{head}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rs = &v["resourceSpans"][0];
        assert_eq!(
            rs["resource"]["attributes"][0]["value"]["stringValue"],
            "edge"
        );
        for s in rs["scopeSpans"][0]["spans"].as_array().unwrap() {
            got.push(s.clone());
        }
    }
    assert_eq!(got[0]["name"], "GET rt_a");
    assert!(got[0].get("parentSpanId").is_none());
    assert_eq!(got[0]["spanId"].as_str().unwrap(), &tp[36..52]);
    assert_eq!(got[1]["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(got[1]["parentSpanId"], "00f067aa0ba902b7");
    let attrs = got[1]["attributes"].as_array().unwrap();
    let status = attrs
        .iter()
        .find(|a| a["key"] == "http.response.status_code")
        .unwrap();
    assert_eq!(status["value"]["intValue"], "200");
    assert!(attrs.iter().any(|a| a["key"] == "upstream.address"));
    let custom = |k: &str| {
        attrs
            .iter()
            .find(|a| a["key"] == k)
            .map(|a| a["value"]["stringValue"].as_str().unwrap())
    };
    assert_eq!(
        (custom("m"), custom("d"), custom("none")),
        (Some("GET"), Some("fallback"), None)
    );
}
