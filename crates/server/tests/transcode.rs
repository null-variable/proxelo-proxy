//! gRPC-JSON transcoding against a gRPC server.

mod common;

use std::net::SocketAddr;

use bytes::Bytes;
use proxelo_api::snapshot::v1::{
    self as ir, Action, GrpcAction, GrpcTranscoder, HostMatch, Listener, PathMatch, ProxyAction,
    Route, Site, Target, TranscoderStream, Upstream, action, host_match, path_match,
};
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Answers with the request's message, whose field 1 is a name in both. The
/// call is described in x-got. Names pick failures.
fn library(rt: &tokio::runtime::Handle) -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let addr = l.local_addr().unwrap();
    rt.spawn(async move {
        let l = tokio::net::TcpListener::from_std(l).unwrap();
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut c = h2::server::handshake(s).await.unwrap();
                while let Some(Ok((req, mut respond))) = c.accept().await {
                    tokio::spawn(async move {
                        let (head, mut body) = req.into_parts();
                        let mut data = Vec::new();
                        while let Some(d) = body.data().await {
                            let d = d.unwrap();
                            body.flow_control().release_capacity(d.len()).unwrap();
                            data.extend_from_slice(&d);
                        }
                        let has = |s: &str| data.windows(s.len()).any(|w| w == s.as_bytes());
                        let h = |n: &str| {
                            head.headers
                                .get(n)
                                .map_or("-", |v| v.to_str().unwrap())
                                .to_owned()
                        };
                        let got = format!(
                            "{} {} {} {} {}",
                            head.method,
                            head.uri.path_and_query().unwrap(),
                            h("content-type"),
                            h("accept"),
                            h("x-user"),
                        );
                        let resp = http::Response::builder()
                            .header("content-type", "application/grpc")
                            .header("x-got", got);
                        if has("denied") {
                            let resp = resp
                                .header("grpc-status", "7")
                                .header("grpc-message", "not%20yours");
                            respond.send_response(resp.body(()).unwrap(), true).unwrap();
                            return;
                        }
                        let mut send = respond
                            .send_response(resp.body(()).unwrap(), false)
                            .unwrap();
                        let mut trailers = http::HeaderMap::new();
                        let status = if has("missing") {
                            trailers.insert("grpc-message", "no \"book\"".parse().unwrap());
                            "5"
                        } else {
                            // In two pieces, across the frame's header.
                            let rest = data.split_off(3);
                            send.send_data(Bytes::from(data.clone()), false).unwrap();
                            send.send_data(Bytes::from(rest.clone()), false).unwrap();
                            if head.uri.path().ends_with("/Watch") {
                                let again = [data, rest].concat();
                                send.send_data(Bytes::from(again), false).unwrap();
                            }
                            "0"
                        };
                        trailers.insert("grpc-status", status.parse().unwrap());
                        send.send_trailers(trailers).unwrap();
                    });
                }
            });
        }
    });
    addr
}

fn start(rt: &tokio::runtime::Handle, options: GrpcTranscoder) -> SocketAddr {
    let protos = concat!(env!("CARGO_MANIFEST_DIR"), "/../snapshot/tests/protos");
    let mut c = protox::Compiler::new([protos]).unwrap();
    c.include_imports(true).open_file("library.proto").unwrap();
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
                        http1_bridge: None,
                        transcoder: Some(GrpcTranscoder {
                            descriptors: c.encode_file_descriptor_set(),
                            services: vec!["library.v1.Library".into()],
                            ..options
                        }),
                    })),
                }),
                ..Default::default()
            }],
            ..Default::default()
        }],
        upstreams: vec![Upstream {
            targets: vec![Target {
                address: library(rt).to_string(),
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

async fn call(addr: SocketAddr, line: &str, headers: &str, body: &str) -> (String, String) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "{line} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    let (head, body) = out.split_once("\r\n\r\n").unwrap();
    (format!("{head}\r\n"), body.to_owned())
}

#[test]
fn transcoding() {
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let addr = start(workers.handle(), GrpcTranscoder::default());
    workers.block_on(async {
        let hs = "Accept: application/json\r\nX-User: u\r\n";
        let (head, body) = call(addr, "GET /v1/shelves/1/books/a%20b?x=1", hs, "").await;
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        assert!(
            head.contains("Content-Type: application/json\r\n"),
            "{head}"
        );
        assert!(
            head.contains("x-got: POST /library.v1.Library/GetBook application/grpc - u\r\n"),
            "{head}"
        );
        assert!(!head.contains("grpc-status"), "{head}");
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["name"], "shelves/1/books/a b", "{body}");
        assert_eq!(json["pages"], "0", "{body}");

        // The body, with the path's field in it.
        let ct = "Content-Type: application/json\r\n";
        let (_, body) = call(
            addr,
            "POST /v1/shelves/1/books/2:archive",
            ct,
            r#"{"pageTitle":"t","pages":"9"}"#,
        )
        .await;
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["name"], "shelves/1/books/2", "{body}");
        assert_eq!(
            (&json["pageTitle"], &json["pages"]),
            (&"t".into(), &"9".into())
        );

        // Errors in the trailers and in the head.
        let (head, body) = call(addr, "GET /v1/shelves/1/books/missing", "", "").await;
        assert!(head.starts_with("HTTP/1.1 404 "), "{head}");
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        let want = serde_json::json!({"code": 5, "message": "no \"book\"", "details": []});
        assert_eq!(json, want);
        let (head, body) = call(addr, "GET /v1/shelves/1/books/denied", "", "").await;
        assert!(head.starts_with("HTTP/1.1 403 "), "{head}");
        assert!(body.contains("not yours"), "{body}");

        // A stream is a line for each message, and one for an error.
        let (head, body) = call(addr, "GET /v1/watch/w", "", "").await;
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        assert_eq!(body.matches("{\"result\":{").count(), 2, "{body}");
        assert!(body.ends_with("0\r\n\r\n"), "{body}");
        let (_, body) = call(addr, "GET /v1/watch/missing", "", "").await;
        assert!(body.contains("{\"error\":{"), "{body}");
        let (head, _) = call(addr, "GET /v1/watch/denied", "", "").await;
        assert!(head.starts_with("HTTP/1.1 403 "), "{head}");

        for (line, body, want) in [
            ("GET /v1/nothing", "", "404"),
            ("DELETE /v1/shelves/1/books/2", "", "404"),
            ("POST /v1/shelves/1/books/2:archive", "{", "400"),
        ] {
            let (head, _) = call(addr, line, ct, body).await;
            assert!(
                head.starts_with(&format!("HTTP/1.1 {want} ")),
                "{line}: {head}"
            );
        }

        // gRPC goes on as it is.
        let ct = "Content-Type: application/grpc\r\n";
        let line = "POST /library.v1.Library/Hidden";
        let (head, body) = call(addr, line, ct, "\0\0\0\0\x03\n\x01x").await;
        assert!(
            head.contains("content-type: application/grpc\r\n"),
            "{head}"
        );
        assert!(body.contains("grpc-status: 0"), "{body}");
    });
}

/// The answers with the options of Envoy's filter.
#[test]
fn options() {
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let with = |stream: TranscoderStream| {
        start(
            workers.handle(),
            GrpcTranscoder {
                pass_unmatched: true,
                omit_defaults: true,
                proto_names: true,
                plain_errors: true,
                strict_query: true,
                ignored_query: vec!["key".into()],
                auto_mapping: true,
                stream: stream as i32,
                ..Default::default()
            },
        )
    };
    let array = with(TranscoderStream::Array);
    let lines = with(TranscoderStream::Lines);
    let events = with(TranscoderStream::Events);
    workers.block_on(async {
        // Default values are left out, and names are the proto's.
        let ct = "Content-Type: application/json\r\n";
        let line = "POST /v1/shelves/1/books/2:archive";
        let (_, body) = call(array, line, ct, r#"{"pageTitle":"t"}"#).await;
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"name": "shelves/1/books/2", "page_title": "t"})
        );

        // An error keeps its gRPC headers, from the head or the trailers.
        let (head, body) = call(array, "GET /v1/shelves/1/books/denied", "", "").await;
        assert!(head.starts_with("HTTP/1.1 403 "), "{head}");
        assert!(head.contains("grpc-status: 7\r\n"), "{head}");
        assert!(head.contains("grpc-message: not%20yours\r\n"), "{head}");
        assert_eq!(body, "");
        let (head, body) = call(array, "GET /v1/shelves/1/books/missing", "", "").await;
        assert!(head.starts_with("HTTP/1.1 404 "), "{head}");
        assert!(head.contains("grpc-status: 5\r\n"), "{head}");
        assert_eq!(body, "");

        // A request without a rule reaches the upstream as it is.
        let (head, _) = call(array, "GET /v1/nothing", "", "").await;
        assert!(head.contains("x-got: GET /v1/nothing "), "{head}");

        // Nor does one with a query parameter the message lacks.
        let line = "GET /v1/shelves/1/books/2?key=1&shelf=2";
        let (head, _) = call(array, line, "", "").await;
        assert!(head.contains("x-got: GET /v1/shelves/1/"), "{head}");
        let line = "GET /v1/shelves/1/books/2?key=1";
        let (head, _) = call(array, line, "", "").await;
        assert!(head.contains("x-got: POST /library.v1."), "{head}");

        // A method without a rule is served by its gRPC path.
        let line = "POST /library.v1.Library/Hidden";
        let (head, body) = call(array, line, ct, r#"{"name":"h"}"#).await;
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        assert_eq!(body, r#"{"name":"h"}"#);

        let book = r#"{"name":"b"}"#;
        for (addr, kind, want) in [
            (
                array,
                "application/json",
                vec![format!("[{book}"), format!(",{book}"), "]".into()],
            ),
            (lines, "application/json", vec![format!("{book}\n{book}\n")]),
            (
                events,
                "text/event-stream",
                vec![format!("data: {book}\n\ndata: {book}\n\n")],
            ),
        ] {
            let (head, body) = call(addr, "GET /v1/watch/b", "", "").await;
            assert!(
                head.contains(&format!("Content-Type: {kind}\r\n")),
                "{head}"
            );
            // Without the chunk sizes, which depend on the reads.
            let data = dechunked(&body);
            assert_eq!(data, want.concat(), "{body}");
            assert!(body.contains("grpc-status: 0\r\n"), "{body}");
        }
    });
}

/// The data of a chunked body.
fn dechunked(mut body: &str) -> String {
    let mut out = String::new();
    while let Some((size, rest)) = body.split_once("\r\n") {
        let n = usize::from_str_radix(size, 16).unwrap();
        if n == 0 {
            break;
        }
        out.push_str(&rest[..n]);
        body = &rest[n + 2..];
    }
    out
}
