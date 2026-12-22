//! gRPC-Web, the gRPC of browsers, which cannot read trailers: the frames of
//! gRPC with the trailers as a last frame of the body, all of it in base64
//! for the -text types.
//! https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-WEB.md

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::BufMut;
use http::HeaderMap;

use crate::exchange::Exchange;

const WEB: &[u8] = b"application/grpc-web";
const GRPC: &[u8] = b"application/grpc";

/// A gRPC-Web request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Web {
    /// The request body is base64.
    pub text_body: bool,
    /// The response body is to be base64.
    pub text: bool,
}

/// `s` after the prefix `p` in any case.
fn after<'a>(s: &'a [u8], p: &[u8]) -> Option<&'a [u8]> {
    (s.len() >= p.len() && s[..p.len()].eq_ignore_ascii_case(p)).then(|| &s[p.len()..])
}

/// Whether what follows a media type's name ends the name.
fn ends(rest: &[u8]) -> bool {
    matches!(rest.first(), None | Some(b'+' | b';' | b' ' | b'\t' | b','))
}

/// A gRPC-Web media type: whether it is a -text one, and what follows
/// (`+proto`, parameters).
fn parse(t: &[u8]) -> Option<(bool, &[u8])> {
    let rest = after(t.trim_ascii(), WEB)?;
    match after(rest, b"-text") {
        Some(rest) if ends(rest) => Some((true, rest)),
        None if ends(rest) => Some((false, rest)),
        _ => None,
    }
}

impl Web {
    /// `None` when the request is not gRPC-Web. The response has the format
    /// Accept names, else the request's.
    pub fn of(x: &Exchange) -> Option<Self> {
        let (text_body, _) = parse(x.request_header(b"content-type")?)?;
        let accept = x.request_header(b"accept");
        let text = accept
            .and_then(|a| a.split(|&c| c == b',').find_map(parse))
            .map_or(text_body, |(text, _)| text);
        Some(Self { text_body, text })
    }

    /// The response's Content-Type for the upstream's, `None` when that is
    /// not gRPC.
    pub fn content_type(self, upstream: &[u8]) -> Option<Vec<u8>> {
        let rest = after(upstream.trim_ascii(), GRPC).filter(|r| ends(r))?;
        let text: &[u8] = if self.text { b"-text" } else { b"" };
        Some([WEB, text, rest].concat())
    }

    /// The trailers as a frame.
    pub fn trailers(t: &HeaderMap) -> Vec<u8> {
        let mut out = vec![0x80, 0, 0, 0, 0];
        for (name, value) in t {
            out.put_slice(name.as_str().as_bytes());
            out.put_slice(b": ");
            out.put_slice(value.as_bytes());
            out.put_slice(b"\r\n");
        }
        let len = (out.len() - 5) as u32;
        out[1..5].copy_from_slice(&len.to_be_bytes());
        out
    }

    /// Body bytes for the client. Each piece is padded on its own, so that
    /// a stream's messages are not held back for the next ones.
    pub fn encode(self, data: &[u8]) -> std::borrow::Cow<'_, [u8]> {
        if self.text {
            STANDARD.encode(data).into_bytes().into()
        } else {
            data.into()
        }
    }
}

/// Whether a Content-Type is gRPC's or gRPC-Web's.
pub(crate) fn is_grpc(t: &[u8]) -> bool {
    parse(t).is_some() || after(t.trim_ascii(), GRPC).is_some_and(ends)
}

/// The gRPC Content-Type of a gRPC-Web one.
pub(crate) fn upstream_type(t: &[u8]) -> Vec<u8> {
    match parse(t) {
        Some((_, rest)) => [GRPC, rest].concat(),
        None => t.to_vec(),
    }
}

/// Decodes base64 made of pieces padded on their own.
pub(crate) fn decode(mut s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    while !s.is_empty() {
        let end = s
            .iter()
            .position(|&c| c == b'=')
            .map_or(s.len(), |i| (i / 4 + 1) * 4);
        STANDARD.decode_vec(s.get(..end)?, &mut out).ok()?;
        s = &s[end..];
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn types() {
        assert_eq!(parse(b"application/grpc-web"), Some((false, &b""[..])));
        assert_eq!(
            parse(b"Application/gRPC-Web-Text+proto"),
            Some((true, &b"+proto"[..]))
        );
        for t in ["application/grpc", "application/grpc-website", "text/plain"] {
            assert_eq!(parse(t.as_bytes()), None, "{t}");
        }
        assert_eq!(
            upstream_type(b"application/grpc-web-text+proto"),
            b"application/grpc+proto"
        );
        let w = Web {
            text_body: false,
            text: true,
        };
        assert_eq!(
            w.content_type(b"application/grpc+proto").unwrap(),
            b"application/grpc-web-text+proto"
        );
        assert_eq!(w.content_type(b"text/html"), None);
    }

    #[test]
    fn pieces() {
        assert_eq!(decode(b"").unwrap(), b"");
        assert_eq!(decode(b"YQ==YmM=ZGVm").unwrap(), b"abcdef");
        for bad in ["YQ", "YQ=", "Y===", "YW!j", "=", "YQ==Y"] {
            assert_eq!(decode(bad.as_bytes()), None, "{bad}");
        }
    }
}
