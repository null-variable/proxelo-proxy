//! CORS: the Access-Control-* headers of a route's responses and the answer
//! to preflight requests.

use proxelo_snapshot::{Cors, CorsList};

use crate::exchange::Exchange;
use crate::reply;

/// The headers the policy owns: a response has the policy's or none.
pub(crate) fn owns(name: &[u8]) -> bool {
    const PREFIX: &[u8] = b"access-control-";
    name.len() > PREFIX.len()
        && name[..PREFIX.len()].eq_ignore_ascii_case(PREFIX)
        && [
            &b"allow-origin"[..],
            b"allow-methods",
            b"allow-headers",
            b"allow-credentials",
            b"expose-headers",
            b"max-age",
        ]
        .iter()
        .any(|n| name[PREFIX.len()..].eq_ignore_ascii_case(n))
}

fn line(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    if value.is_empty() {
        return;
    }
    out.extend_from_slice(name);
    out.extend_from_slice(b": ");
    reply::push_header_value_lenient(out, value);
    out.extend_from_slice(b"\r\n");
}

/// Makes `c` the CORS policy of the request's response. Whether the request
/// is a preflight, which the policy answers.
pub(crate) fn enter(x: &mut Exchange, c: &Cors) -> bool {
    let mut out = std::mem::take(&mut x.cors_lines);
    out.clear();
    if !c.star() {
        out.extend_from_slice(b"Vary: Origin\r\n");
    }
    let origin = x.request_header(b"origin");
    let asked = x.request_header(b"access-control-request-method");
    let preflight =
        x.req.method_span.get(&x.head) == b"OPTIONS" && origin.is_some() && asked.is_some();
    if let Some(origin) = origin
        && c.allows(origin)
    {
        let sent = if c.star() { b"*" } else { origin };
        line(&mut out, b"Access-Control-Allow-Origin", sent);
        if c.credentials {
            line(&mut out, b"Access-Control-Allow-Credentials", b"true");
        }
        match &c.expose {
            CorsList::Listed(l) => line(&mut out, b"Access-Control-Expose-Headers", l),
            // With credentials "*" would be a header of that name.
            CorsList::Any if c.credentials => {}
            CorsList::Any => line(&mut out, b"Access-Control-Expose-Headers", b"*"),
        }
        if preflight {
            let methods = match &c.methods {
                CorsList::Listed(l) => l,
                CorsList::Any => asked.unwrap_or_default(),
            };
            line(&mut out, b"Access-Control-Allow-Methods", methods);
            let headers = match &c.headers {
                CorsList::Listed(l) => l,
                CorsList::Any => x
                    .request_header(b"access-control-request-headers")
                    .unwrap_or_default(),
            };
            line(&mut out, b"Access-Control-Allow-Headers", headers);
            if c.max_age != 0 {
                let age = c.max_age.to_string();
                line(&mut out, b"Access-Control-Max-Age", age.as_bytes());
            }
        }
    }
    x.cors = true;
    x.cors_lines = out;
    x.reset_extra();
    preflight
}

/// The request moved to a route without a policy.
pub(crate) fn leave(x: &mut Exchange) {
    if x.cors {
        x.cors = false;
        x.cors_lines.clear();
        x.reset_extra();
    }
}
