//! Small nginx content and variable handlers: empty_gif, msie_refresh and
//! secure_link.

use openssl::hash::{MessageDigest, hash};
use proxelo_http1::{Method, http_date, push_u64};
use proxelo_snapshot::SecureLink;

use crate::conn::{Conn, KeepAlive};
use crate::exchange::{Browser, Exchange};
use crate::reply;

/// nginx empty_gif: a 1x1 transparent GIF.
const EMPTY_GIF: [u8; 43] = [
    b'G', b'I', b'F', b'8', b'9', b'a', 0x01, 0x00, 0x01, 0x00, 0x80, 0x01, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x01, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x4c, 0x01, 0x00, 0x3b,
];

/// The GIF's Last-Modified, as nginx sets it (Mon, 28 Sep 1970 06:00:00 GMT).
const EMPTY_GIF_MODIFIED: u64 = 23_349_600;

impl Conn {
    /// Sends the empty GIF, or its 304 after
    /// [`empty_gif_precondition`] said so.
    pub(crate) async fn send_empty_gif(
        &mut self,
        ops: &proxelo_snapshot::HeaderOps,
        not_modified: bool,
    ) -> KeepAlive {
        let modified = http_date(EMPTY_GIF_MODIFIED);
        let status = if not_modified {
            304
        } else {
            self.x.status(200)
        };
        let body = !not_modified;
        self.extra(ops, status, Some(EMPTY_GIF_MODIFIED));
        let keep = self.x.keeps_alive();
        let out = &mut self.out;
        out.clear();
        reply::start(out, self.x.http.server_tokens, status, b"");
        if body {
            out.extend_from_slice(b"Content-Type: image/gif\r\nContent-Length: ");
            push_u64(out, EMPTY_GIF.len() as u64);
            out.extend_from_slice(b"\r\n");
        }
        // nginx's header filter drops Last-Modified unless 200, 206 or 304.
        if matches!(status, 200 | 304) {
            out.extend_from_slice(b"Last-Modified: ");
            out.extend_from_slice(&modified);
            out.extend_from_slice(b"\r\n");
        }
        reply::connection(out, keep, &self.x.resp_extra, self.x.http.keepalive_header);
        out.extend_from_slice(b"\r\n");
        let mut n = 0;
        if body && self.x.req.method != Method::Head {
            out.extend_from_slice(&EMPTY_GIF);
            n = EMPTY_GIF.len();
        }
        self.send(keep, status, n).await
    }

    /// nginx msie_refresh: whether a 301 or 302 goes to MSIE as a page that
    /// refreshes to the Location instead.
    pub(crate) fn refreshes(&self, status: u16) -> bool {
        self.x.http.msie_refresh
            && matches!(status, 301 | 302)
            && matches!(self.x.browser(), Browser::Msie | Browser::Msie6)
    }

    /// The 200 page of msie_refresh to `location`, without Location,
    /// Last-Modified or ETag.
    pub(crate) async fn send_refresh(&mut self, location: &[u8]) -> KeepAlive {
        let keep = self.x.keeps_alive();
        let tmpl = &mut self.x.tmpl;
        tmpl.clear();
        tmpl.extend_from_slice(b"<html><head><meta http-equiv=\"Refresh\" content=\"0; URL=");
        escape_refresh(tmpl, location);
        tmpl.extend_from_slice(b"\"></head><body></body></html>\r\n");
        let out = &mut self.out;
        out.clear();
        reply::start(out, self.x.http.server_tokens, 200, b"");
        out.extend_from_slice(b"Content-Type: text/html\r\nContent-Length: ");
        push_u64(out, self.x.tmpl.len() as u64);
        out.extend_from_slice(b"\r\n");
        reply::connection(out, keep, &self.x.resp_extra, self.x.http.keepalive_header);
        out.extend_from_slice(b"\r\n");
        let mut n = 0;
        if self.x.req.method != Method::Head {
            out.extend_from_slice(&self.x.tmpl);
            n = self.x.tmpl.len();
        }
        self.send(keep, 200, n).await
    }
}

/// nginx's not_modified filter for the empty GIF, a 200 with
/// Last-Modified and no ETag: 412, 304 or `None` (send it).
pub(crate) fn empty_gif_precondition(x: &Exchange) -> Option<u16> {
    if x.status(200) != 200 || x.is_sub() {
        return None;
    }
    let modified = &http_date(EMPTY_GIF_MODIFIED)[..];
    let secs = |v: &[u8]| {
        std::str::from_utf8(v)
            .ok()
            .and_then(crate::compress::httpdate_secs)
    };
    let lm = EMPTY_GIF_MODIFIED;
    if let Some(v) = x.main_header(b"if-unmodified-since")
        && !secs(v).is_some_and(|t| t >= lm)
    {
        return Some(412);
    }
    // Without an ETag only "*" matches.
    if let Some(v) = x.main_header(b"if-match")
        && v != b"*"
    {
        return Some(412);
    }
    let ims = x.main_header(b"if-modified-since");
    let inm = x.main_header(b"if-none-match");
    if ims.is_none() && inm.is_none() {
        return None;
    }
    if ims.is_some() && !x.unmodified_since(modified) {
        return None;
    }
    if let Some(v) = inm
        && v != b"*"
    {
        return None;
    }
    Some(304)
}

/// Appends `s` with the characters nginx's NGX_ESCAPE_REFRESH escapes as
/// %XX: controls, space, `"'<>\^`{|}~` and bytes from 0x7f.
fn escape_refresh(out: &mut Vec<u8>, s: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &c in s {
        let esc = !(0x20..0x7f).contains(&c)
            || matches!(
                c,
                b' ' | b'"' | b'\'' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'~'
            );
        if esc {
            out.extend_from_slice(&[b'%', HEX[usize::from(c >> 4)], HEX[usize::from(c & 15)]]);
        } else {
            out.push(c);
        }
    }
}

/// `$secure_link` into `out`; `$secure_link_expires` when `expires`.
pub(crate) fn secure_link(x: &mut Exchange, out: &mut Vec<u8>, expires: bool) {
    let Some(l) = x.http.secure_link.clone() else {
        return;
    };
    match &*l {
        SecureLink::Secret(secret) => {
            if !expires && let Some(part) = secret_part(x.req.target.get(&x.head), secret) {
                out.extend_from_slice(part);
            }
        }
        SecureLink::Md5 { link, md5 } => {
            let mut v = Vec::new();
            crate::vars::expand_into(x, link, &mut v, None);
            let (hash_part, exp) = match v.iter().position(|&c| c == b',') {
                Some(i) => (&v[..i], Some(&v[i + 1..])),
                None => (&v[..], None),
            };
            if expires {
                // nginx sets it once the expires part parses, before the
                // hash is checked.
                if let Some(e) = exp
                    && atotm(e).is_some_and(|t| t > 0)
                {
                    out.extend_from_slice(e);
                }
                return;
            }
            let deadline = match exp {
                Some(e) => match atotm(e) {
                    Some(t) if t > 0 => t,
                    _ => return,
                },
                None => 0,
            };
            if hash_part.len() > 24 {
                return;
            }
            let Some(given) = base64url(hash_part) else {
                return;
            };
            let mut m = Vec::new();
            crate::vars::expand_into(x, md5, &mut m, None);
            let Ok(d) = hash(MessageDigest::md5(), &m) else {
                return;
            };
            if given.len() != 16 || !openssl::memcmp::eq(&given, &d) {
                return;
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            out.push(if deadline != 0 && deadline < now {
                b'0'
            } else {
                b'1'
            });
        }
    }
}

/// The part of the raw URI after `/<prefix>/<32 hex>/` when the hex is
/// MD5(part + secret) (secure_link_secret).
fn secret_part<'a>(uri: &'a [u8], secret: &[u8]) -> Option<&'a [u8]> {
    let rest = uri.get(1..)?;
    let a = rest.iter().position(|&c| c == b'/')? + 1;
    let b = rest[a..].iter().position(|&c| c == b'/')? + a;
    let (hex, part) = (&rest[a..b], &rest[b + 1..]);
    if hex.len() != 32 || part.is_empty() {
        return None;
    }
    let mut m = Vec::with_capacity(part.len() + secret.len());
    m.extend_from_slice(part);
    m.extend_from_slice(secret);
    let d = hash(MessageDigest::md5(), &m).ok()?;
    let mut given = [0u8; 16];
    for (i, g) in given.iter_mut().enumerate() {
        let h = |c: u8| (c as char).to_digit(16);
        *g = (h(hex[2 * i])? * 16 + h(hex[2 * i + 1])?) as u8;
    }
    openssl::memcmp::eq(&given, &d).then_some(part)
}

/// nginx ngx_atotm: decimal seconds, `None` when empty, not digits or too
/// large.
fn atotm(s: &[u8]) -> Option<u64> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(s)
        .ok()?
        .parse::<i64>()
        .ok()
        .map(|v| v as u64)
}

/// nginx ngx_decode_base64url: the URL alphabet, padding optional, and
/// trailing bits ignored.
fn base64url(s: &[u8]) -> Option<Vec<u8>> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    };
    let mut len = 0;
    while len < s.len() && s[len] != b'=' {
        val(s[len])?;
        len += 1;
    }
    if len % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(len * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0;
    for &c in &s[..len] {
        acc = acc << 6 | u32::from(val(c)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(base64url(b"AQID").unwrap(), [1, 2, 3]);
        assert_eq!(base64url(b"_-8").unwrap(), [0xff, 0xef]);
        assert_eq!(base64url(b"AQ==").unwrap(), [1]);
        assert!(base64url(b"A").is_none());
        assert!(base64url(b"A+B/").is_none());
        assert_eq!(atotm(b"123"), Some(123));
        assert!(atotm(b"").is_none() && atotm(b"1a").is_none() && atotm(b"-1").is_none());
        let mut out = Vec::new();
        escape_refresh(&mut out, b"/a b\"<x>?q=1&r=~\x01\x80");
        assert_eq!(out, b"/a%20b%22%3Cx%3E?q=1&r=%7E%01%80");
        let d = hash(MessageDigest::md5(), b"pathsecret").unwrap();
        let hex: String = d.iter().map(|b| format!("{b:02x}")).collect();
        let uri = format!("/p/{hex}/path");
        assert_eq!(secret_part(uri.as_bytes(), b"secret"), Some(&b"path"[..]));
        assert_eq!(secret_part(uri.as_bytes(), b"other"), None);
        assert_eq!(
            secret_part(format!("/p/{hex}/").as_bytes(), b"secret"),
            None
        );
        assert_eq!(secret_part(b"/p/abc/path", b"secret"), None);
    }
}
