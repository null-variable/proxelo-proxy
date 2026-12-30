//! Envoy's decompressor: bodies decoded on their way through.
mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};

use proxelo_api::snapshot::v1::{
    self as ir, Action, Decompressor, HostMatch, Http, Listener, PathMatch, ProxyAction, Route,
    Site, Target, Upstream, action, compression::Encoding, host_match, path_match,
};
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn brotli(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    brotli::CompressorWriter::new(&mut out, 4096, 5, 22)
        .write_all(data)
        .unwrap();
    out
}

fn zstd(data: &[u8]) -> Vec<u8> {
    zstd::encode_all(data, 3).unwrap()
}

/// Some text that compresses, longer than one read.
fn text() -> Vec<u8> {
    (0..20_000)
        .flat_map(|i| format!("line {i}\n").into_bytes())
        .collect()
}

fn find(data: &[u8], what: &[u8]) -> Option<usize> {
    data.windows(what.len()).position(|w| w == what)
}

/// Splits a message into its head, in lowercase, and its body without
/// chunked framing. `None` until it is complete.
fn split(m: &[u8]) -> Option<(String, Vec<u8>)> {
    let end = find(m, b"\r\n\r\n")? + 4;
    let head = String::from_utf8_lossy(&m[..end]).to_ascii_lowercase();
    let mut rest = &m[end..];
    if !head.contains("\r\ntransfer-encoding: chunked") {
        let len = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length: "))
            .map_or(0, |v| v.parse::<usize>().unwrap());
        return (rest.len() >= len).then(|| (head, rest[..len].to_vec()));
    }
    let mut body = Vec::new();
    loop {
        let i = find(rest, b"\r\n")?;
        let n = usize::from_str_radix(std::str::from_utf8(&rest[..i]).unwrap(), 16).unwrap();
        rest = &rest[i + 2..];
        if n == 0 {
            // The trailer lines go with the head.
            let end = if rest.starts_with(b"\r\n") {
                0
            } else {
                find(rest, b"\r\n\r\n")? + 2
            };
            return Some((head + &String::from_utf8_lossy(&rest[..end]), body));
        }
        body.extend_from_slice(rest.get(..n)?);
        rest = rest.get(n + 2..)?;
    }
}

fn read_message(s: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut b = [0u8; 16384];
    loop {
        if let Some(m) = split(&buf) {
            return Some(m);
        }
        match s.read(&mut b) {
            Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
            _ => return None,
        }
    }
}

/// An upstream that answers with the request's head in X-Head, its lines
/// joined by "|". The path says what the body is: the request's, or text
/// in an encoding.
fn upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let Some((head, body)) = read_message(&mut s) else {
                continue;
            };
            let path = head.split(' ').nth(1).unwrap();
            let (more, body) = match path {
                "/gzip" => ("Content-Encoding: gzip\r\nETag: \"a\"\r\n", gzip(&text())),
                "/br" => ("Content-Encoding: br\r\n", brotli(&text())),
                "/zstd" => ("Content-Encoding: zstd\r\n", zstd(&text())),
                "/two" => ("Content-Encoding: gzip, x\r\n", gzip(b"two")),
                "/keep" => (
                    "Content-Encoding: gzip\r\nCache-Control: no-transform\r\n",
                    gzip(b"keep"),
                ),
                "/plain" => ("", b"plain".to_vec()),
                _ => ("", body),
            };
            let seen = head.trim_end().replace("\r\n", "|");
            let head = format!(
                "HTTP/1.1 200 OK\r\nX-Head: {seen}\r\n{more}Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(&[head.as_bytes(), &body].concat());
        }
    });
    addr
}

fn all() -> Vec<Decompressor> {
    [Encoding::Gzip, Encoding::Brotli, Encoding::Zstd]
        .iter()
        .map(|&e| Decompressor {
            encoding: e as i32,
            request: true,
            response: true,
            advertise: true,
            ..Default::default()
        })
        .collect()
}

fn start(
    rt: &tokio::runtime::Handle,
    list: Vec<Decompressor>,
    max: u64,
    stream: bool,
) -> SocketAddr {
    let addr = common::free_addr();
    let up = upstream();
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
                http: Some(Http {
                    max_body: max,
                    ..Default::default()
                }),
                decompressors: list,
                action: Some(Action {
                    kind: Some(action::Kind::Proxy(ProxyAction {
                        no_request_buffering: stream,
                        ..Default::default()
                    })),
                }),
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
    };
    proxelo_snapshot::validate(&snap).unwrap();
    let built = Runtime::build(&snap).unwrap();
    let server = Server::new(Runtime::empty(), 2);
    let mut listeners = Listeners::new(vec![rt.clone()], false);
    listeners.apply(&server, built).unwrap();
    std::mem::forget(listeners);
    addr
}

fn send(addr: SocketAddr, line: &str, headers: &str, body: &[u8]) -> (String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    let head =
        format!("{line} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n{headers}\r\n");
    let _ = s.write_all(&[head.as_bytes(), body].concat());
    read_message(&mut s).expect("an answer")
}

fn post(addr: SocketAddr, encoding: &str, body: &[u8]) -> (String, Vec<u8>) {
    let h = format!(
        "Content-Encoding: {encoding}\r\nContent-Length: {}\r\n",
        body.len()
    );
    send(addr, "POST /echo", &h, body)
}

fn seen(head: &str) -> &str {
    head.lines()
        .find_map(|l| l.strip_prefix("x-head: "))
        .unwrap()
}

#[test]
fn decodes_requests() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    for stream in [false, true] {
        let addr = start(rt.handle(), all(), 1 << 20, stream);
        for (e, body) in [
            ("gzip", gzip(&text())),
            ("br", brotli(&text())),
            ("zstd", zstd(&text())),
        ] {
            let (head, got) = post(addr, e, &body);
            assert!(head.starts_with("http/1.1 200"), "{e} {stream}: {head}");
            assert!(got == text(), "{e} {stream}: {} bytes", got.len());
            assert!(!seen(&head).contains("content-encoding"), "{head}");
        }
        // What is not encoded, or in another way, goes as it is.
        let (head, got) = post(addr, "x, gzip", b"as is");
        assert_eq!(got, b"as is");
        assert!(seen(&head).contains("content-encoding: x, gzip"), "{head}");
        let (head, got) = post(addr, "gzip, x", &gzip(b"in x"));
        assert_eq!(got, b"in x");
        assert!(seen(&head).contains("content-encoding: x"), "{head}");
        assert!(!seen(&head).contains("gzip, x"), "{head}");
    }
}

#[test]
fn decodes_chunked_requests_with_trailers() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let addr = start(rt.handle(), all(), 1 << 20, true);
    let mut body = Vec::new();
    for part in gzip(&text()).chunks(700) {
        body.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
        body.extend_from_slice(part);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(b"0\r\nX-Sum: 7\r\n\r\n");
    let h = "Content-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n";
    let (head, got) = send(addr, "POST /echo", h, &body);
    assert!(got == text(), "{} bytes: {head}", got.len());
    assert!(seen(&head).contains("x-sum: 7"), "{head}");
}

#[test]
fn refuses_bad_and_large_bodies() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let addr = start(rt.handle(), all(), 10_000, false);
    // Small as sent, too large decoded.
    let bomb = gzip(&vec![0; 1 << 20]);
    assert!(bomb.len() < 10_000);
    let (head, _) = post(addr, "gzip", &bomb);
    assert!(head.starts_with("http/1.1 413"), "{head}");
    for e in ["gzip", "br", "zstd"] {
        let (head, _) = post(addr, e, b"this is not encoded at all");
        assert!(head.starts_with("http/1.1 400"), "{e}: {head}");
    }
    // Cut short.
    let whole = gzip(b"some text to cut");
    let (head, _) = post(addr, "gzip", &whole[..whole.len() - 6]);
    assert!(head.starts_with("http/1.1 400"), "{head}");
}

#[test]
fn decodes_responses() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let addr = start(rt.handle(), all(), 1 << 20, false);
    for path in ["/gzip", "/br", "/zstd"] {
        let (head, got) = send(addr, &format!("GET {path}"), "", b"");
        assert!(got == text(), "{path}: {} bytes", got.len());
        assert!(!head.contains("content-encoding"), "{path}: {head}");
        assert!(!head.contains("content-length"), "{path}: {head}");
        assert!(
            seen(&head).contains("accept-encoding: gzip,br,zstd"),
            "{head}"
        );
    }
    let (head, got) = send(addr, "GET /two", "", b"");
    assert_eq!(got, b"two");
    assert!(head.contains("content-encoding: x\r\n"), "{head}");
    // Cache-Control: no-transform and plain bodies stay.
    let (head, got) = send(addr, "GET /keep", "", b"");
    assert_eq!(got, gzip(b"keep"));
    assert!(head.contains("content-encoding: gzip"), "{head}");
    let (head, got) = send(addr, "GET /plain", "", b"");
    assert_eq!(got, b"plain");
    assert!(head.contains("content-length: 5"), "{head}");
}

#[test]
fn directions_are_separate() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let list = vec![Decompressor {
        encoding: Encoding::Gzip as i32,
        request: true,
        ..Default::default()
    }];
    let addr = start(rt.handle(), list, 1 << 20, false);
    let (head, got) = send(addr, "GET /two", "Accept-Encoding: br\r\n", b"");
    assert_eq!(got, gzip(b"two"));
    assert!(seen(&head).contains("accept-encoding: br"), "{head}");
    assert!(!seen(&head).contains("br,gzip"), "{head}");
    let (_, got) = post(addr, "gzip", &gzip(b"up"));
    assert_eq!(got, b"up");
}

#[test]
fn limits_the_ratio() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let limited = |max_ratio| {
        let mut list = all();
        list.iter_mut().for_each(|d| d.max_ratio = max_ratio);
        start(rt.handle(), list, 1 << 22, false)
    };
    let addr = limited(100);
    let zeros = vec![0; 1 << 20];
    for (e, bomb) in [
        ("gzip", gzip(&zeros)),
        ("br", brotli(&zeros)),
        ("zstd", zstd(&zeros)),
    ] {
        let (head, _) = post(addr, e, &bomb);
        assert!(head.starts_with("http/1.1 400"), "{e}: {head}");
    }
    let (_, got) = post(addr, "gzip", &gzip(&text()));
    assert!(got == text(), "{} bytes", got.len());
    let (_, got) = send(addr, "GET /gzip", "", b"");
    assert!(got == text(), "{} bytes", got.len());
    // The text shrinks to less than half: its response is cut off.
    let mut s = TcpStream::connect(limited(1)).unwrap();
    s.write_all(b"GET /gzip HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    assert!(!out.ends_with(b"0\r\n\r\n") && out.len() < text().len());
}
