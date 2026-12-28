//! Header changes from HeaderOps: response headers (nginx add_header, with
//! proxy_hide_header for removals) and the request sent upstream
//! (proxy_set_header).

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use jiff::Timestamp;
use proxelo_http1::{Method, http_date};
use proxelo_snapshot::{Expires, ExpiresTime, HeaderOps, HeaderValue};

use crate::exchange::Exchange;
use crate::reply;
use crate::vars::expand_into;

/// Statuses nginx's add_header applies to without `always`.
fn add_header_status(status: u16) -> bool {
    matches!(
        status,
        200 | 201 | 204 | 206 | 301 | 302 | 303 | 304 | 307 | 308
    )
}

/// Whether a response with `status` gets add_trailer's trailers, which
/// makes it chunked (nginx expect_trailers and the chunked filter): a main
/// request's response with a body, to a client that takes chunks, and a
/// trailer for the status.
pub(crate) fn trailing(x: &Exchange, status: u16) -> bool {
    let Some(list) = &x.trailers else {
        return false;
    };
    !x.is_sub()
        && x.req.method != Method::Head
        && status >= 200
        && !matches!(status, 204 | 304)
        && crate::compress::chunked_for(x)
        && list.iter().any(|h| h.always || add_header_status(status))
}

/// Ends a chunked body: the last chunk with the upstream trailers that go
/// on, then add_trailer's for the response's status (nginx's trailers and
/// chunked filters). Empty values are left out.
pub(crate) fn last_chunk(x: &mut Exchange, out: &mut Vec<u8>) {
    out.extend_from_slice(b"0\r\n");
    out.extend_from_slice(&x.up_trailers);
    let status = x.trailer_status;
    if status != 0
        && let Some(list) = x.trailers.clone()
    {
        let any = add_header_status(status);
        for h in list.iter().filter(|h| any || h.always) {
            push(x, out, h);
        }
    }
    out.extend_from_slice(b"\r\n");
}

/// Expands `t` without touching `x.tmpl`, which may hold the response
/// body (a return's text).
fn value(x: &mut Exchange, t: &proxelo_snapshot::Template) -> Vec<u8> {
    let mut v = Vec::new();
    expand_into(x, t, &mut v, None);
    v
}

fn push(x: &mut Exchange, out: &mut Vec<u8>, h: &HeaderValue) {
    let v = value(x, &h.value);
    // nginx skips a header whose value is empty.
    if v.is_empty() {
        return;
    }
    out.extend_from_slice(&h.name);
    out.extend_from_slice(b": ");
    reply::push_header_value_lenient(out, &v);
    out.extend_from_slice(b"\r\n");
}

/// Whether the original header `name` of a response with `status` is
/// dropped: removed, or replaced by one that is sent with this status.
pub(crate) fn drops(ops: &HeaderOps, name: &[u8], status: u16) -> bool {
    let any = add_header_status(status);
    ops.remove.iter().any(|r| r.eq_ignore_ascii_case(name))
        || ops
            .set
            .iter()
            .any(|h| (any || h.always) && h.name.eq_ignore_ascii_case(name))
}

/// Whether `ops` take the proxy's own Server header away: they remove it,
/// or set another (`any`: also those not marked always).
pub(crate) fn clears_server(ops: &HeaderOps, any: bool) -> bool {
    let server = |n: &[u8]| n.eq_ignore_ascii_case(b"server");
    ops.remove.iter().any(|n| server(n))
        || ops.set.iter().any(|h| (any || h.always) && server(&h.name))
}

/// Expands the set and add lines of `ops` and the expires lines for a
/// response with `status` into `x.resp_extra`. `modified` is the response's
/// Last-Modified in seconds since the epoch, if it has one.
/// `has` tells whether the original response has a header of a name.
pub(crate) fn response(
    x: &mut Exchange,
    ops: &HeaderOps,
    status: u16,
    modified: Option<u64>,
    has: impl Fn(&[u8]) -> bool,
) {
    x.trailer_status = if trailing(x, status) { status } else { 0 };
    if ops.is_empty() && x.http.expires == Expires::Off {
        x.no_server = false;
        x.reset_extra();
        return;
    }
    let mut out = std::mem::take(&mut x.resp_extra);
    out.clear();
    let any = add_header_status(status);
    x.no_server = clears_server(ops, any);
    // A configured Alt-Svc replaces the one an HTTP/3 listener advertises.
    let configured = ops
        .set
        .iter()
        .chain(ops.add.iter())
        .any(|h| (any || h.always) && h.name.eq_ignore_ascii_case(b"alt-svc"));
    if !configured {
        out.extend_from_slice(&x.alt_svc);
    }
    // nginx's headers filter: expires first, main requests only.
    x.expires_sent = any && !x.is_sub() && expires(x, modified, &mut out);
    for h in ops.set.iter().chain(ops.add.iter()) {
        if (any || h.always) && !x.replaces(&h.name) && h.applies(|| has(&h.name)) {
            push(x, &mut out, h);
        }
    }
    // The userid filter runs after add_header.
    out.extend_from_slice(&x.uid_lines);
    out.extend_from_slice(&x.cors_lines);
    out.extend_from_slice(&x.auth_out);
    out.extend_from_slice(&x.err_lines);
    x.resp_extra = out;
}

/// Appends the Expires and Cache-Control lines of `x.http.expires`
/// (`ngx_http_set_expires`); false when it is off for this response.
fn expires(x: &mut Exchange, modified: Option<u64>, out: &mut Vec<u8>) -> bool {
    let http = Arc::clone(&x.http);
    // Whether the time is in the configuration rather than a variable:
    // nginx then sends no-cache for any negative time.
    let (time, fixed) = match &http.expires {
        Expires::Off => return false,
        Expires::Set(t) => (*t, true),
        Expires::Dynamic {
            modified: m,
            value: t,
        } => {
            let v = value(x, t);
            match std::str::from_utf8(&v).map(|v| ExpiresTime::parse(v, *m)) {
                Ok(Ok(Some(t))) => (t, false),
                _ => return false,
            }
        }
    };
    let (at, cache_control) = expires_at(time, fixed, modified, now());
    out.extend_from_slice(b"Expires: ");
    out.extend_from_slice(&http_date(at.max(0) as u64));
    out.extend_from_slice(b"\r\nCache-Control: ");
    match cache_control {
        Some(age) => {
            out.extend_from_slice(b"max-age=");
            out.extend_from_slice(age.to_string().as_bytes());
        }
        None => out.extend_from_slice(b"no-cache"),
    }
    out.extend_from_slice(b"\r\n");
    true
}

/// Whether `name` is one of the headers expires replaces.
pub(crate) fn expires_header(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"expires") || name.eq_ignore_ascii_case(b"cache-control")
}

/// Seconds since the epoch of an HTTP date.
pub(crate) fn http_secs(v: &[u8]) -> Option<u64> {
    std::str::from_utf8(v)
        .ok()
        .and_then(crate::compress::httpdate_secs)
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// The Expires time and the Cache-Control max-age (`None`: no-cache) of
/// `time` at `now`, for a response last modified at `modified`.
fn expires_at(
    time: ExpiresTime,
    fixed: bool,
    modified: Option<u64>,
    now: i64,
) -> (i64, Option<i64>) {
    let (offset, at) = match time {
        ExpiresTime::Epoch => return (1, None),
        // nginx's fixed "Thu, 31 Dec 2037 23:55:55 GMT" and ten years.
        ExpiresTime::Max => return (2_145_916_555, Some(315_360_000)),
        ExpiresTime::Access(0) | ExpiresTime::Modified(0) => return (now, Some(0)),
        ExpiresTime::Daily(t) => (t, next_time(t, now)),
        ExpiresTime::Access(t) => (t, now + t),
        ExpiresTime::Modified(t) => (t, modified.map_or(now, |m| m as i64) + t),
    };
    let max_age = at - now;
    if (fixed && offset < 0) || max_age < 0 {
        (at, None)
    } else {
        (at, Some(max_age))
    }
}

/// The next moment the local clock reads `secs` after midnight, later than
/// `now` (`ngx_next_time`).
fn next_time(secs: i64, now: i64) -> i64 {
    let Ok(ts) = Timestamp::from_second(now) else {
        return now;
    };
    let today = ts.to_zoned_datetime(crate::worker::zone().clone());
    let at = |d: &jiff::ZonedDateTime| {
        d.with()
            .hour((secs / 3600) as i8)
            .minute((secs / 60 % 60) as i8)
            .second((secs % 60) as i8)
            .subsec_nanosecond(0)
            .build()
            .map(|z| z.timestamp().as_second())
    };
    match at(&today) {
        Ok(t) if t > now => t,
        _ => today
            .tomorrow()
            .ok()
            .and_then(|d| at(&d).ok())
            .unwrap_or(now),
    }
}

/// Appends the set and add lines of `ops` for the upstream request to `out`.
/// The caller leaves out the original headers `ops.drops`. `now` are the
/// request's headers when plugins changed them.
pub(crate) fn request(
    x: &mut Exchange,
    ops: &HeaderOps,
    now: Option<&crate::wasm::Pairs>,
    out: &mut Vec<u8>,
) {
    for h in ops.set.iter().chain(ops.add.iter()) {
        let has = || match now {
            Some(now) => now.iter().any(|(n, _)| n.eq_ignore_ascii_case(&h.name)),
            None => x.request_header(&h.name).is_some(),
        };
        if h.applies(has) {
            push(x, out, h);
        }
    }
}
