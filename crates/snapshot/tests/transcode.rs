//! gRPC-JSON transcoding rules and messages.

use prost::Message as _;
use prost_reflect::{DescriptorPool, DynamicMessage};
use proxelo_snapshot::Transcoder;
use serde_json::{Value, json};

/// As protoc writes it with --include_imports; prost's own types would drop
/// the google.api.http options.
fn descriptors() -> Vec<u8> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/protos");
    protox::Compiler::new([dir])
        .unwrap()
        .include_imports(true)
        .open_file("library.proto")
        .unwrap()
        .encode_file_descriptor_set()
}

fn message(name: &str) -> prost_reflect::MessageDescriptor {
    DescriptorPool::decode(descriptors().as_slice())
        .unwrap()
        .get_message_by_name(name)
        .unwrap()
}

/// The method's path and the request message as JSON without defaults.
fn call(method: &str, path: &str, query: &str, body: &str) -> Option<(String, Value)> {
    let t = Transcoder::build(&descriptors(), &[]).unwrap();
    let m = t.find(method.as_bytes(), path.as_bytes(), b"")?;
    let bytes = m.request(query.as_bytes(), body.as_bytes())?;
    let input = match m.rule.path.rsplit('/').next().unwrap() {
        "GetBook" | "GetSpecial" | "Watch" => "GetBookRequest",
        "ListBooks" => "ListBooksRequest",
        "UpdateBook" => "UpdateBookRequest",
        _ => "Book",
    };
    let msg = DynamicMessage::decode(message(&format!("library.v1.{input}")), &*bytes).unwrap();
    Some((m.rule.path.clone(), serde_json::to_value(&msg).unwrap()))
}

#[test]
fn requests() {
    let lib = |m: &str| format!("/library.v1.Library/{m}");
    for (method, path, query, body, want, fields) in [
        (
            "GET",
            "/v1/shelves/1/books/2",
            "",
            "",
            "GetBook",
            json!({"name": "shelves/1/books/2"}),
        ),
        (
            "GET",
            "/v1/files/a/b/c",
            "",
            "",
            "GetBook",
            json!({"name": "a/b/c"}),
        ),
        ("GET", "/v1/files", "", "", "GetBook", json!({})),
        // Literals win over *.
        (
            "GET",
            "/v1/shelves/1/books/special",
            "",
            "",
            "GetSpecial",
            json!({"name": "1"}),
        ),
        (
            "GET",
            "/v1/shelves/1/books",
            "page_size=5&tags=a&tags=b%26c&filter.genre=GENRE_NOVEL&filter.inPrint=true\
             &since=2026-01-02T03:04:05Z&loaned=false&parent=other&nope=1",
            "",
            "ListBooks",
            json!({
                "parent": "shelves/1", "pageSize": 5, "tags": ["a", "b&c"],
                "filter": {"genre": "GENRE_NOVEL", "inPrint": true},
                "since": "2026-01-02T03:04:05Z", "loaned": false
            }),
        ),
        (
            "GET",
            "/v1/shelves/1/books",
            "filter.genre=1",
            "",
            "ListBooks",
            json!({"parent": "shelves/1", "filter": {"genre": "GENRE_NOVEL"}}),
        ),
        // The path wins over the body, whichever name that uses.
        (
            "PATCH",
            "/v1/shelves/1/books/2",
            "create=true&book.pages=9",
            r#"{"name": "x", "page_title": "T", "pages": "12", "unknown": 1}"#,
            "UpdateBook",
            json!({"book": {"name": "shelves/1/books/2", "pageTitle": "T", "pages": "12"}, "create": true}),
        ),
        (
            "POST",
            "/v1/shelves/1/books/2:archive",
            "pages=3",
            r#"{"genre": 1}"#,
            "Archive",
            json!({"name": "shelves/1/books/2", "genre": "GENRE_NOVEL"}),
        ),
    ] {
        let got = call(method, path, query, body);
        assert_eq!(got, Some((lib(want), fields)), "{method} {path}");
    }
}

#[test]
fn refused() {
    for (method, path) in [
        ("POST", "/v1/shelves/1/books/2"),
        ("GET", "/v1/shelves//books/2"),
        ("GET", "/v1/shelves/1/books/2/3"),
        ("GET", "/v1/shelves/1"),
        ("POST", "/library.v1.Library/Hidden"),
    ] {
        let t = Transcoder::build(&descriptors(), &[]).unwrap();
        assert!(
            t.find(method.as_bytes(), path.as_bytes(), b"").is_none(),
            "{method} {path}"
        );
    }
    for (method, path, query, body) in [
        ("GET", "/v1/shelves/1/books", "page_size=many", ""),
        ("GET", "/v1/shelves/1/books", "filter.in_print=yes", ""),
        ("GET", "/v1/shelves/1/books", "filter=x", ""),
        ("POST", "/v1/shelves/1/books/2:archive", "", "{"),
        ("POST", "/v1/shelves/1/books/2:archive", "", "[]"),
        (
            "POST",
            "/v1/shelves/1/books/2:archive",
            "",
            r#"{"pages": {}}"#,
        ),
    ] {
        assert_eq!(
            call(method, path, query, body),
            None,
            "{method} {path} {query} {body}"
        );
    }
}

#[test]
fn responses() {
    let t = Transcoder::build(&descriptors(), &["library.v1.Library".into()]).unwrap();
    let parse = |name: &str, v: Value| {
        DynamicMessage::deserialize(message(name), v)
            .unwrap()
            .encode_to_vec()
    };
    let json = |b: Vec<u8>| serde_json::from_slice::<Value>(&b).unwrap();
    // Defaults are printed, 64-bit numbers are strings.
    let full = json!({"name": "n", "pageTitle": "", "pages": "7", "genre": "GENRE_UNSPECIFIED"});
    let rule = t.find(b"GET", b"/v1/watch/n", b"").unwrap().rule;
    assert!(rule.server_streaming);
    let book = parse("library.v1.Book", json!({"name": "n", "pages": 7}));
    assert_eq!(json(rule.response(&book).unwrap()), full);
    assert_eq!(rule.response(b"\xff"), None);

    let rule = t.find(b"GET", b"/v1/shelves/1/books", b"").unwrap().rule;
    let books = parse(
        "library.v1.ListBooksResponse",
        json!({"books": [{"name": "n", "pages": 7}]}),
    );
    assert_eq!(json(rule.response(&books).unwrap()), json!([full]));
    assert_eq!(json(rule.response(b"").unwrap()), json!([]));
}

#[test]
fn bad_descriptors() {
    assert!(Transcoder::build(b"\xff\xff", &[]).is_err());
    let e = Transcoder::build(&descriptors(), &["library.v1.Nope".into()]).unwrap_err();
    assert!(e.contains("library.v1.Nope"), "{e}");
    let e = Transcoder::build(b"", &[]).unwrap_err();
    assert!(e.contains("google.api.http"), "{e}");
}
