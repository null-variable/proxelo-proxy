//! Response head and generated page writers.

use std::io::Write as _;
use std::net::SocketAddr;

use proxelo_http1::{Version, push_u64, reason};
use proxelo_snapshot::{Http, ServerTokens};

use crate::exchange::{Browser, Exchange};
use crate::worker;

/// The Server header value and error page footer for `tokens` (nginx
/// server_tokens).
pub(crate) fn server(tokens: ServerTokens) -> &'static [u8] {
    match tokens {
        ServerTokens::Off => b"proxelo",
        ServerTokens::On | ServerTokens::Build => {
            concat!("proxelo/", env!("CARGO_PKG_VERSION")).as_bytes()
        }
    }
}

/// Writes the status line and the headers every response carries. Without
/// `tokens` there is no Server header.
pub(crate) fn start(
    out: &mut Vec<u8>,
    tokens: Option<ServerTokens>,
    status: u16,
    reason_phrase: &[u8],
) {
    start_with(out, tokens, status, reason_phrase, None, None);
}

/// [`start`] with an upstream's Server and Date in place of the proxy's
/// (nginx proxy_pass_header).
pub(crate) fn start_with(
    out: &mut Vec<u8>,
    tokens: Option<ServerTokens>,
    status: u16,
    reason_phrase: &[u8],
    server_value: Option<&[u8]>,
    date: Option<&[u8]>,
) {
    out.extend_from_slice(b"HTTP/1.1 ");
    push_u64(out, u64::from(status));
    out.push(b' ');
    if reason_phrase.is_empty() {
        out.extend_from_slice(reason(status).as_bytes());
    } else {
        out.extend_from_slice(reason_phrase);
    }
    if let Some(tokens) = tokens {
        out.extend_from_slice(b"\r\nServer: ");
        out.extend_from_slice(server_value.unwrap_or(server(tokens)));
    }
    out.extend_from_slice(b"\r\nDate: ");
    match date {
        Some(d) => out.extend_from_slice(d),
        None => out.extend_from_slice(&worker::date()),
    }
    out.extend_from_slice(b"\r\n");
}

/// Writes the headers configured for the response (`extra`, complete lines)
/// and Connection, with Keep-Alive: timeout=N on a kept connection when
/// `keepalive_header` is set (keepalive_timeout's second argument). The
/// caller ends the head.
pub(crate) fn connection(
    out: &mut Vec<u8>,
    keep_alive: bool,
    extra: &[u8],
    keepalive_header: Option<u32>,
) {
    out.extend_from_slice(extra);
    if keep_alive {
        out.extend_from_slice(b"Connection: keep-alive\r\n");
        if let Some(t) = keepalive_header {
            out.extend_from_slice(b"Keep-Alive: timeout=");
            push_u64(out, u64::from(t));
            out.extend_from_slice(b"\r\n");
        }
    } else {
        out.extend_from_slice(b"Connection: close\r\n");
    }
}

/// nginx's comment lines that keep MSIE and Chrome from replacing a short
/// error page with their own (msie_padding).
const MSIE_PADDING: &[u8] = b"<!-- a padding to disable MSIE and Chrome friendly error page -->\r\n<!-- a padding to disable MSIE and Chrome friendly error page -->\r\n<!-- a padding to disable MSIE and Chrome friendly error page -->\r\n<!-- a padding to disable MSIE and Chrome friendly error page -->\r\n<!-- a padding to disable MSIE and Chrome friendly error page -->\r\n<!-- a padding to disable MSIE and Chrome friendly error page -->\r\n";

/// Finishes a head started with [`start`] with the HTML page nginx generates
/// for `status`. `head` omits the body for HEAD requests.
pub(crate) fn page(
    out: &mut Vec<u8>,
    x: &Exchange,
    status: u16,
    keep_alive: bool,
    head: bool,
    extra: &[u8],
) {
    let footer = server(x.http.server_tokens);
    let padding: &[u8] = if x.http.msie_padding
        && status >= 400
        && x.req.version >= Version::Http10
        && matches!(
            x.browser(),
            Browser::Msie | Browser::Msie6 | Browser::Chrome
        ) {
        MSIE_PADDING
    } else {
        b""
    };
    // Oversized heads and ssl_verify_client failures: 400 with nginx's
    // explanation.
    let detail: &[u8] = match status {
        494 => b"Request Header Or Cookie Too Large",
        495 => b"The SSL certificate error",
        496 => b"No required SSL certificate was sent",
        _ => b"",
    };
    if !detail.is_empty() {
        let body_len = b"<html>\r\n<head><title>400 </title></head>\r\n<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n<center></center>\r\n<hr><center></center>\r\n</body>\r\n</html>\r\n".len()
            + 2 * detail.len()
            + footer.len()
            + padding.len();
        out.extend_from_slice(b"Content-Type: text/html\r\nContent-Length: ");
        push_u64(out, body_len as u64);
        out.extend_from_slice(b"\r\n");
        connection(out, keep_alive, extra, x.http.keepalive_header);
        out.extend_from_slice(b"\r\n");
        if !head {
            out.extend_from_slice(b"<html>\r\n<head><title>400 ");
            out.extend_from_slice(detail);
            out.extend_from_slice(b"</title></head>\r\n<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n<center>");
            out.extend_from_slice(detail);
            out.extend_from_slice(b"</center>\r\n<hr><center>");
            out.extend_from_slice(footer);
            out.extend_from_slice(b"</center>\r\n</body>\r\n</html>\r\n");
            out.extend_from_slice(padding);
        }
        return;
    }
    const PRE: &[u8] = b"<html>\r\n<head><title>";
    const MID: &[u8] = b"</title></head>\r\n<body>\r\n<center><h1>";
    const POST: &[u8] = b"</h1></center>\r\n<hr><center>";
    const END: &[u8] = b"</center>\r\n</body>\r\n</html>\r\n";
    // nginx's page titles follow the status line except for 302 and 401.
    let reason = match status {
        302 => &b"Found"[..],
        401 => b"Authorization Required",
        _ => reason(status).as_bytes(),
    };
    // "404 Not Found": three digits, a space and the reason, twice.
    let title = 4 + reason.len();
    let len =
        PRE.len() + MID.len() + POST.len() + footer.len() + END.len() + 2 * title + padding.len();

    out.extend_from_slice(b"Content-Type: text/html\r\nContent-Length: ");
    push_u64(out, len as u64);
    out.extend_from_slice(b"\r\n");
    connection(out, keep_alive, extra, x.http.keepalive_header);
    out.extend_from_slice(b"\r\n");
    if head {
        return;
    }
    out.extend_from_slice(PRE);
    for part in [MID, POST] {
        push_u64(out, u64::from(status));
        out.push(b' ');
        out.extend_from_slice(reason);
        out.extend_from_slice(part);
    }
    out.extend_from_slice(footer);
    out.extend_from_slice(END);
    out.extend_from_slice(padding);
}

/// Appends what goes before the path of a Location the proxy makes itself:
/// `scheme://host[:port]` as [`push_origin`], or nothing with
/// absolute_redirect off. The host honours server_name_in_redirect and the
/// port port_in_redirect.
pub(crate) fn push_location_origin(out: &mut Vec<u8>, x: &Exchange) {
    if !x.http.absolute_redirect {
        return;
    }
    let local = if x.http.port_in_redirect {
        x.local
    } else {
        // The scheme's default port is never written.
        SocketAddr::new(x.local.ip(), if x.https_scheme() { 443 } else { 80 })
    };
    push_origin(out, x.https_scheme(), x.redirect_host(), local);
}

/// Appends a decoded path percent-encoded where it could not appear literally
/// in a URI path or header value.
pub(crate) fn push_uri_path(out: &mut Vec<u8>, path: &[u8]) {
    for &c in path {
        if c <= b' ' || c >= 0x7f || matches!(c, b'"' | b'%' | b'?' | b'#') {
            out.push(b'%');
            out.push(b"0123456789ABCDEF"[usize::from(c >> 4)]);
            out.push(b"0123456789ABCDEF"[usize::from(c & 15)]);
        } else {
            out.push(c);
        }
    }
}

/// Appends `scheme://host[:port]` for an absolute Location: the request
/// host, or the local address without one, and the port unless it is the
/// scheme's default.
pub(crate) fn push_origin(out: &mut Vec<u8>, https: bool, host: &[u8], local: SocketAddr) {
    out.extend_from_slice(if https { b"https://" } else { b"http://" });
    if host.is_empty() {
        match local {
            SocketAddr::V4(a) => _ = write!(out, "{}", a.ip()),
            SocketAddr::V6(a) => _ = write!(out, "[{}]", a.ip()),
        }
    } else {
        out.extend_from_slice(host);
    }
    if local.port() != if https { 443 } else { 80 } {
        out.push(b':');
        push_u64(out, u64::from(local.port()));
    }
}

/// Appends a header value, percent-encoding control bytes, spaces and
/// non-ASCII so a value built from the decoded path cannot break the head.
pub(crate) fn push_header_value(out: &mut Vec<u8>, value: &[u8]) {
    for &c in value {
        if c <= b' ' || c >= 0x7f {
            out.push(b'%');
            out.push(b"0123456789ABCDEF"[usize::from(c >> 4)]);
            out.push(b"0123456789ABCDEF"[usize::from(c & 15)]);
        } else {
            out.push(c);
        }
    }
}

/// Appends a configured header value. Spaces and UTF-8 are kept; CR, LF and
/// other control bytes, which could split the head, are dropped.
pub(crate) fn push_header_value_lenient(out: &mut Vec<u8>, value: &[u8]) {
    out.extend(
        value
            .iter()
            .copied()
            .filter(|&c| c >= b' ' && c != 0x7f || c == b'\t'),
    );
}

/// Content type by file extension: the route's `types`, then nginx's default
/// `mime.types`, then its `default_type`.
pub(crate) fn mime_for<'a>(http: &'a Http, path: &[u8]) -> &'a [u8] {
    let fallback: &[u8] = if http.default_type.is_empty() {
        b"application/octet-stream"
    } else {
        &http.default_type
    };
    let ext = match path.iter().rposition(|&c| c == b'.' || c == b'/') {
        Some(i) if path[i] == b'.' => &path[i + 1..],
        _ => return fallback,
    };
    match http.type_of(ext) {
        Some(Some(t)) => t,
        Some(None) => fallback,
        None => builtin_mime(ext).unwrap_or(fallback),
    }
}

fn builtin_mime(ext: &[u8]) -> Option<&'static [u8]> {
    const TABLE: &[(&[u8], &[u8])] = &[
        (b"html", b"text/html"),
        (b"htm", b"text/html"),
        (b"shtml", b"text/html"),
        (b"css", b"text/css"),
        (b"xml", b"text/xml"),
        (b"txt", b"text/plain"),
        (b"js", b"application/javascript"),
        (b"mjs", b"application/javascript"),
        (b"json", b"application/json"),
        (b"wasm", b"application/wasm"),
        (b"pdf", b"application/pdf"),
        (b"zip", b"application/zip"),
        (b"gif", b"image/gif"),
        (b"jpeg", b"image/jpeg"),
        (b"jpg", b"image/jpeg"),
        (b"png", b"image/png"),
        (b"svg", b"image/svg+xml"),
        (b"svgz", b"image/svg+xml"),
        (b"webp", b"image/webp"),
        (b"avif", b"image/avif"),
        (b"ico", b"image/x-icon"),
        (b"woff", b"font/woff"),
        (b"woff2", b"font/woff2"),
        (b"mp4", b"video/mp4"),
        (b"webm", b"video/webm"),
        (b"flv", b"video/x-flv"),
        (b"mp3", b"audio/mpeg"),
    ];
    TABLE
        .iter()
        .find(|(e, _)| e.eq_ignore_ascii_case(ext))
        .map(|&(_, m)| m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exchange(ua: Option<&str>) -> Exchange {
        let mut x = Exchange::new(
            "127.0.0.1:80".parse().unwrap(),
            "10.0.0.1:1".parse().unwrap(),
        );
        let mut head = b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec();
        if let Some(ua) = ua {
            head.extend_from_slice(format!("User-Agent: {ua}\r\n").as_bytes());
        }
        head.extend_from_slice(b"\r\n");
        assert!(proxelo_http1::parse_request(&head, &mut x.req).unwrap());
        x.head = head;
        x
    }

    #[test]
    fn page_length_matches_body() {
        let x = exchange(None);
        for (status, title) in [
            (301, "Moved Permanently"),
            (302, "Found"),
            (400, "Bad Request"),
            (404, "Not Found"),
            (502, "Bad Gateway"),
        ] {
            let mut out = Vec::new();
            page(&mut out, &x, status, true, false, b"");
            let text = String::from_utf8(out).unwrap();
            let (head, body) = text.split_once("\r\n\r\n").unwrap();
            assert!(
                head.contains(&format!("Content-Length: {}", body.len())),
                "{head}"
            );
            // The status line keeps reason() ("302 Moved Temporarily");
            // nginx's 302 page says Found.
            assert!(
                body.contains(&format!("<title>{status} {title}</title>")),
                "{body}"
            );
            assert!(body.contains(&format!(
                "<center>proxelo/{}</center>",
                env!("CARGO_PKG_VERSION")
            )));
        }
    }

    #[test]
    fn msie_padding_and_tokens() {
        let mut x = exchange(Some("Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)"));
        let mut out = Vec::new();
        page(&mut out, &x, 404, true, false, b"");
        let text = String::from_utf8(out).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(head.contains(&format!("Content-Length: {}", body.len())));
        assert_eq!(body.matches("<!-- a padding").count(), 6);
        // A 3xx is not padded; a non-browser is not either.
        let mut out = Vec::new();
        page(&mut out, &x, 301, true, false, b"");
        assert!(!String::from_utf8(out).unwrap().contains("padding"));
        let h = Http {
            msie_padding: false,
            server_tokens: ServerTokens::Off,
            ..Http::default()
        };
        x.http = std::sync::Arc::new(h);
        let mut out = Vec::new();
        page(&mut out, &x, 404, true, false, b"");
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("padding"));
        assert!(text.contains("<center>proxelo</center>"));
    }

    #[test]
    fn head_page_has_no_body() {
        let mut out = Vec::new();
        page(&mut out, &exchange(None), 404, false, true, b"");
        assert!(out.ends_with(b"Connection: close\r\n\r\n"));
    }

    #[test]
    fn keepalive_header() {
        let mut out = Vec::new();
        connection(&mut out, true, b"", Some(20));
        assert_eq!(out, b"Connection: keep-alive\r\nKeep-Alive: timeout=20\r\n");
        out.clear();
        connection(&mut out, false, b"", Some(20));
        assert_eq!(out, b"Connection: close\r\n");
    }

    #[test]
    fn host_and_server_name_as_nginx() {
        let mut x = exchange(None);
        x.server_name = b"first.example".to_vec();
        let t = proxelo_snapshot::Template::parse("$host $server_name $http3").unwrap();
        let mut out = Vec::new();
        x.host = b"asked.example".to_vec();
        crate::vars::expand_into(&mut x, &t, &mut out, None);
        assert_eq!(out, b"asked.example first.example ");
        // No Host: the first server_name, not the local address.
        out.clear();
        x.host.clear();
        x.h3 = true;
        crate::vars::expand_into(&mut x, &t, &mut out, None);
        assert_eq!(out, b"first.example first.example h3");
        out.clear();
        x.hq = true;
        crate::vars::expand_into(&mut x, &t, &mut out, None);
        assert_eq!(out, b"first.example first.example hq");
    }

    #[test]
    fn location_origin_flags() {
        let mut x = exchange(None);
        x.local = "127.0.0.1:8080".parse().unwrap();
        x.host = b"a".to_vec();
        x.server_name = b"first.example".to_vec();
        let origin = |x: &Exchange| {
            let mut out = Vec::new();
            push_location_origin(&mut out, x);
            String::from_utf8(out).unwrap()
        };
        assert_eq!(origin(&x), "http://a:8080");
        let h = Http {
            port_in_redirect: false,
            server_name_in_redirect: true,
            ..Http::default()
        };
        x.http = std::sync::Arc::new(h);
        assert_eq!(origin(&x), "http://first.example");
        let h = Http {
            absolute_redirect: false,
            ..Http::default()
        };
        x.http = std::sync::Arc::new(h);
        assert_eq!(origin(&x), "");
    }

    #[test]
    fn escapes_uri() {
        let mut out = Vec::new();
        push_uri_path(&mut out, b"/a b\r\n%\"?#/\xc3\xa9");
        assert_eq!(out, b"/a%20b%0D%0A%25%22%3F%23/%C3%A9");
    }

    #[test]
    fn mime_types() {
        let d = Http::default();
        assert_eq!(mime_for(&d, b"/a/index.HTML"), b"text/html");
        assert_eq!(mime_for(&d, b"/a.b/file"), b"application/octet-stream");
        assert_eq!(mime_for(&d, b"/x.woff2"), b"font/woff2");
        assert_eq!(mime_for(&d, b"/x."), b"application/octet-stream");
        let mut h = Http {
            default_type: b"text/plain"[..].into(),
            types: Box::new([(b"html"[..].into(), b"text/x-html"[..].into())]),
            ..Http::default()
        };
        assert_eq!(mime_for(&h, b"/a.HTML"), b"text/x-html");
        assert_eq!(mime_for(&h, b"/a.css"), b"text/css");
        assert_eq!(mime_for(&h, b"/a.zzz"), b"text/plain");
        h.types_only = true;
        assert_eq!(mime_for(&h, b"/a.css"), b"text/plain");
    }
}
