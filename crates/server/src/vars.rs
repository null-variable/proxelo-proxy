//! nginx variables: expanding templates against the request.

use std::io::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use proxelo_http1::{Version, push_u64};
use proxelo_snapshot::{Part, Table, Template, Var, murmur2};

use crate::exchange::{Browser, Exchange};
use crate::tls::ClientVerify;

/// Expands `t` into `tmpl`.
pub(crate) fn expand(x: &mut Exchange, t: &Template) {
    let mut out = std::mem::take(&mut x.tmpl);
    out.clear();
    expand_into(x, t, &mut out, None);
    x.tmpl = out;
}

/// How access logs escape variable values (nginx log_format escape=).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Escape {
    /// `"`, `\` and bytes outside printable ASCII as `\xHH`.
    Default,
    /// JSON string escapes.
    Json,
    /// As they are (escape=none).
    None,
}

/// Escapes `buf[start..]` in place.
pub(crate) fn escape(buf: &mut Vec<u8>, start: usize, mode: Escape) {
    if mode == Escape::None {
        return;
    }
    let json = mode == Escape::Json;
    let needs = buf[start..]
        .iter()
        .any(|&c| c < 0x20 || c == b'"' || c == b'\\' || (!json && c >= 0x7f));
    if !needs {
        return;
    }
    let raw = buf.split_off(start);
    for c in raw {
        match c {
            b'"' | b'\\' if json => {
                buf.push(b'\\');
                buf.push(c);
            }
            b'\n' if json => buf.extend_from_slice(b"\\n"),
            b'\r' if json => buf.extend_from_slice(b"\\r"),
            b'\t' if json => buf.extend_from_slice(b"\\t"),
            c if json && c < 0x20 => _ = write!(buf, "\\u{c:04x}"),
            // UTF-8 passes through JSON as is.
            c if json => buf.push(c),
            c if !(0x20..0x7f).contains(&c) || c == b'"' || c == b'\\' => {
                _ = write!(buf, "\\x{c:02X}");
            }
            c => buf.push(c),
        }
    }
}

/// Appends the expansion of `t` to `out`. With `log`, variable values are
/// escaped and unset ones expand to "-", as in nginx access logs.
pub(crate) fn expand_into(x: &mut Exchange, t: &Template, out: &mut Vec<u8>, log: Option<Escape>) {
    for p in t.parts() {
        let start = out.len();
        if let Part::Lit(l) = p {
            out.extend_from_slice(l);
            continue;
        }
        part(x, p, out);
        if let Some(mode) = log {
            if out.len() == start {
                out.push(b'-');
            } else {
                escape(out, start, mode);
            }
        }
    }
}

/// The protocol of a request that reached the HTTP/1.1 code from an HTTP/2
/// or HTTP/3 stream, as nginx names it.
fn bridged_protocol(x: &Exchange) -> Option<&'static [u8]> {
    if x.h2 {
        Some(b"HTTP/2.0")
    } else if x.h3 && !x.hq {
        Some(b"HTTP/3.0")
    } else {
        None
    }
}

/// Appends the value of `p` to `out`. `false` when the variable has no
/// value in this request (nginx `not_found`): an absent header, cookie,
/// argument, claim or capture.
pub(crate) fn part(x: &mut Exchange, p: &Part, out: &mut Vec<u8>) -> bool {
    let v = match p {
        Part::Lit(l) => Some(&l[..]),
        Part::Var(Var::Capture(i)) => x.caps.get(usize::from(*i)),
        Part::Var(v) => {
            var(x, *v, out);
            return true;
        }
        // The bridge to HTTP/1.1 adds "Connection: close"; HTTP/2 and HTTP/3
        // clients send no such header.
        Part::Header(name) => x.request_header(name).filter(|v| {
            bridged_protocol(x).is_none() || &name[..] != b"connection" || *v != b"close"
        }),
        Part::Cookie(name) => x.cookie(name),
        Part::AuthResp(name) => x.auth_resp(name),
        Part::UpstreamHeader(name) => return x.upstream_header(name, out),
        Part::SentHeader(name) => return x.sent_header(name, out),
        Part::UpstreamCookie(name) => x.upstream_cookie(name),
        Part::JwtClaim(name) | Part::JwtHeader(name) => {
            let Some(j) = &x.jwt else { return false };
            let doc = if matches!(p, Part::JwtClaim(_)) {
                &j.claims
            } else {
                &j.header
            };
            let start = out.len();
            crate::jwt::field(doc, name, out);
            return out.len() > start;
        }
        Part::Lookup(i) => {
            let (s, e) = lookup(x, *i);
            Some(&x.lookup_buf[s as usize..e as usize])
        }
        Part::Arg(name) => x.args.split(|&c| c == b'&').find_map(|kv| {
            let (k, v) = kv.split_at(kv.iter().position(|&c| c == b'=')?);
            k.eq_ignore_ascii_case(name).then_some(&v[1..])
        }),
    };
    match v {
        Some(v) => {
            out.extend_from_slice(v);
            true
        }
        None => false,
    }
}

/// The value of lookup `i` in this request: a span of `lookup_buf`,
/// computed on first use. A lookup's templates use only earlier lookups, so
/// the recursion is bounded. A map regex leaves its captures as the
/// request's, as nginx does.
fn lookup(x: &mut Exchange, i: u32) -> (u32, u32) {
    if let Some(span) = x.lookup_vals.get(i as usize).copied().flatten() {
        return span;
    }
    let lookups = std::sync::Arc::clone(&x.lookups);
    let Some(l) = lookups.get(i as usize) else {
        return (0, 0);
    };
    // A nested lookup finds the scratch taken and uses a new one.
    let mut src = std::mem::take(&mut x.lookup_src);
    src.clear();
    expand_into(x, &l.source, &mut src, None);
    match &l.table {
        // Not set in this request.
        Table::Set => {
            x.lookup_src = src;
            return (0, 0);
        }
        Table::Map(t) => {
            let n = src.len();
            src.extend_from_within(..n);
            src[n..].make_ascii_lowercase();
            let mut caps = std::mem::take(&mut x.caps);
            let found = t.find(&src[..n], &src[n..], &mut caps);
            x.caps = caps;
            src.clear();
            // A regex that fails to run leaves the variable empty.
            if let Ok(v) = found {
                expand_into(x, v, &mut src, None);
            }
        }
        Table::Geo(t) => {
            let ip = lookup_addr(x, l, &src, t.proxy.as_ref());
            let v = match ip {
                Some(ip) => t.find(ip),
                None => t.find_none(),
            };
            src.clear();
            src.extend_from_slice(v);
        }
        Table::Split(t) => {
            let v = t.find(murmur2(&src));
            src.clear();
            src.extend_from_slice(v);
        }
        Table::Geoip(t) => {
            let ip = lookup_addr(x, l, &src, t.proxy.as_ref());
            src.clear();
            if let Some(ip) = ip {
                t.find_into(ip, &mut src);
            }
        }
        Table::Json(t) => {
            let n = src.len();
            // Not found or invalid: empty, as nginx's not found value.
            t.find_into(&mut src, n);
        }
    }
    let start = x.lookup_buf.len() as u32;
    x.lookup_buf.extend_from_slice(&src);
    x.lookup_src = src;
    let span = (start, x.lookup_buf.len() as u32);
    if let Some(slot) = x.lookup_vals.get_mut(i as usize) {
        *slot = Some(span);
    }
    span
}

/// The address a geo or geoip lookup reads: its source, else the client's;
/// from a listed proxy, the one X-Forwarded-For reports (nginx geo proxy,
/// geoip_proxy).
fn lookup_addr(
    x: &mut Exchange,
    l: &proxelo_snapshot::Lookup,
    src: &[u8],
    proxy: Option<&proxelo_snapshot::RealIp>,
) -> Option<std::net::IpAddr> {
    let ip = if l.source.parts().is_empty() {
        Some(x.peer.ip())
    } else {
        std::str::from_utf8(src)
            .ok()
            .and_then(|s| s.parse::<std::net::IpAddr>().ok())
    };
    match (ip, proxy) {
        (Some(ip), Some(ri)) => {
            let mut a = std::net::SocketAddr::new(ip, 0);
            crate::access::forwarded_for(x, &mut a, ri);
            Some(a.ip())
        }
        (ip, _) => ip,
    }
}

/// nginx set: gives the set variable in lookup slot `i` the expansion of
/// `t`. Lookups computed before keep their values, as nginx caches them.
pub(crate) fn set_var(x: &mut Exchange, i: u32, t: &Template) {
    let mut src = std::mem::take(&mut x.lookup_src);
    src.clear();
    expand_into(x, t, &mut src, None);
    let start = x.lookup_buf.len() as u32;
    x.lookup_buf.extend_from_slice(&src);
    x.lookup_src = src;
    if let Some(slot) = x.lookup_vals.get_mut(i as usize) {
        *slot = Some((start, x.lookup_buf.len() as u32));
    }
}

/// Writes `ip` as its Display does; IPv4, the common case in every log
/// line, without the formatting machinery.
fn push_ip(out: &mut Vec<u8>, ip: std::net::IpAddr) {
    match ip {
        std::net::IpAddr::V4(v4) => {
            for (i, b) in v4.octets().into_iter().enumerate() {
                if i > 0 {
                    out.push(b'.');
                }
                push_u64(out, u64::from(b));
            }
        }
        std::net::IpAddr::V6(_) => _ = write!(out, "{ip}"),
    }
}

fn secs(out: &mut Vec<u8>, s: f64) {
    _ = write!(out, "{s:.3}");
}

fn var(x: &mut Exchange, v: Var, out: &mut Vec<u8>) {
    match v {
        Var::Uri => out.extend_from_slice(&x.path),
        Var::Args => out.extend_from_slice(&x.args),
        Var::IsArgs => {
            if !x.args.is_empty() {
                out.push(b'?');
            }
        }
        Var::RequestUri => out.extend_from_slice(x.req.target.get(&x.head)),
        // nginx: the request's host, else the site's first server_name.
        Var::Host => out.extend_from_slice(if x.host.is_empty() {
            &x.server_name
        } else {
            &x.host
        }),
        Var::Scheme => out.extend_from_slice(if x.https() { b"https" } else { b"http" }),
        Var::RequestMethod => {
            if x.as_get {
                out.extend_from_slice(b"GET");
            } else {
                out.extend_from_slice(x.req.method_span.get(&x.head));
            }
        }
        Var::ServerPort => push_u64(out, u64::from(x.local.port())),
        Var::RequestPort => {
            if let Some(port) = x.request_port() {
                push_u64(out, u64::from(port));
            }
        }
        Var::IsRequestPort => {
            if x.request_port().is_some() {
                out.push(b':');
            }
        }
        Var::RemoteAddr => push_ip(out, x.peer.ip()),
        Var::BinaryRemoteAddr => match x.peer.ip() {
            std::net::IpAddr::V4(a) => out.extend_from_slice(&a.octets()),
            std::net::IpAddr::V6(a) => out.extend_from_slice(&a.octets()),
        },
        Var::RemotePort => push_u64(out, u64::from(x.peer.port())),
        Var::ServerAddr => push_ip(out, x.local.ip()),
        // nginx: the site's first server_name, whatever the request asked.
        Var::ServerName => out.extend_from_slice(&x.server_name),
        Var::ServerProtocol => {
            out.extend_from_slice(bridged_protocol(x).unwrap_or(match x.req.version {
                Version::Http09 => b"",
                Version::Http10 => b"HTTP/1.0",
                Version::Http11 => b"HTTP/1.1",
            }));
        }
        Var::Https => {
            if x.https() {
                out.extend_from_slice(b"on");
            }
        }
        Var::Http2 if x.h2 => out.extend_from_slice(if x.https() { b"h2" } else { b"h2c" }),
        Var::Http3 if x.h3 => out.extend_from_slice(if x.hq { b"hq" } else { b"h3" }),
        Var::Http2 | Var::Http3 => {}
        Var::SslProtocol => {
            if let Some(t) = &x.tls {
                out.extend_from_slice(t.protocol.as_bytes());
            }
        }
        Var::SslCipher => {
            if let Some(t) = &x.tls {
                out.extend_from_slice(t.cipher.as_bytes());
            }
        }
        Var::SslServerName => {
            if let Some(t) = &x.tls {
                out.extend_from_slice(&t.server_name);
            }
        }
        Var::Request => {
            // The request line as received, without the line ending.
            let line = x.head.split(|&c| c == b'\n').next().unwrap_or_default();
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            match (bridged_protocol(x), line.strip_suffix(b"HTTP/1.1")) {
                (Some(p), Some(start)) => {
                    out.extend_from_slice(start);
                    out.extend_from_slice(p);
                }
                _ => out.extend_from_slice(line),
            }
        }
        Var::RequestLength => push_u64(out, x.req.head_len as u64),
        // nginx has it only while the body is in memory.
        Var::RequestBody => {
            if let Some(b) = &x.early_body {
                out.extend_from_slice(b);
            } else if x.spool.active && x.spool.file.is_none() {
                out.extend_from_slice(&x.spool.mem);
            }
        }
        Var::RequestBodyFile => {
            if let Some(p) = &x.spool.named {
                out.extend_from_slice(p.as_os_str().as_encoded_bytes());
            }
        }
        Var::RequestId => {
            let id = *x.request_id();
            out.extend_from_slice(&id);
        }
        Var::RequestTime => secs(out, x.started.elapsed().as_secs_f64()),
        Var::Msec => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            _ = write!(out, "{}.{:03}", now.as_secs(), now.subsec_millis());
        }
        Var::TimeLocal => out.extend_from_slice(&crate::worker::clock().local),
        Var::TimeIso8601 => out.extend_from_slice(&crate::worker::clock().iso8601),
        Var::Status => {
            let status = [x.sent.status, x.err_status, x.paged_status];
            if let Some(s) = status.into_iter().find(|s| *s != 0) {
                push_u64(out, u64::from(s));
            }
        }
        Var::BytesSent => push_u64(out, x.sent.bytes),
        Var::BodyBytesSent => push_u64(out, x.sent.body_bytes),
        Var::Connection => push_u64(out, x.conn_id),
        Var::ConnectionRequests => push_u64(out, x.requests),
        Var::InvalidReferer => {
            if let Some(r) = x.http.referers.clone()
                && r.invalid(x.request_header(b"referer")).unwrap_or(true)
            {
                out.push(b'1');
            }
        }
        Var::SecureLink => crate::special::secure_link(x, out, false),
        Var::SecureLinkExpires => crate::special::secure_link(x, out, true),
        Var::Msie => {
            if matches!(x.browser(), Browser::Msie | Browser::Msie6) {
                out.push(b'1');
            }
        }
        Var::ModernBrowser | Var::AncientBrowser => {
            let b = &x.http.browsers;
            let modern = b.modern(x.request_header(b"user-agent"));
            match (modern, matches!(v, Var::ModernBrowser)) {
                (true, true) => out.extend_from_slice(&b.modern_value),
                (false, false) => out.extend_from_slice(&b.ancient_value),
                _ => {}
            }
        }
        Var::ConnectionsActive => push_u64(out, crate::metrics::status().active),
        Var::ConnectionsReading => push_u64(out, crate::metrics::status().reading),
        Var::ConnectionsWriting => push_u64(out, crate::metrics::status().writing),
        Var::ConnectionsWaiting => push_u64(out, crate::metrics::status().waiting),
        Var::UpstreamAddr => {
            if let Some(a) = &x.sent.upstream_addr {
                _ = write!(out, "{a}");
            }
        }
        Var::UpstreamStatus => {
            if x.sent.upstream_status != 0 {
                push_u64(out, u64::from(x.sent.upstream_status));
            }
        }
        Var::UpstreamConnectTime => {
            if let Some(s) = x.sent.upstream_connect {
                secs(out, s);
            }
        }
        Var::UpstreamHeaderTime => {
            if let Some(s) = x.sent.upstream_header {
                secs(out, s);
            }
        }
        Var::UpstreamResponseTime => {
            if let Some(s) = x.sent.upstream_response {
                secs(out, s);
            }
        }
        // Set by authentication policies, which do not exist yet.
        Var::RemoteUser => {
            let mut creds = std::mem::take(&mut x.scratch);
            if let Some(colon) = crate::access::basic_credentials(x, &mut creds) {
                out.extend_from_slice(&creds[..colon]);
            }
            creds.clear();
            x.scratch = creds;
        }
        Var::ProxyAddXForwardedFor => {
            // nginx joins several X-Forwarded-For headers with ", ".
            for h in x.req.headers.iter() {
                if h.name.get(&x.head).eq_ignore_ascii_case(b"x-forwarded-for") {
                    out.extend_from_slice(h.value.get(&x.head));
                    out.extend_from_slice(b", ");
                }
            }
            push_ip(out, x.peer.ip());
        }
        Var::RealipRemoteAddr => push_ip(out, x.conn_peer.ip()),
        Var::RealipRemotePort => push_u64(out, u64::from(x.conn_peer.port())),
        Var::ProxyProtocolAddr => {
            if let Some(h) = x.proxy {
                push_ip(out, h.src.ip());
            }
        }
        Var::ProxyProtocolPort => {
            if let Some(h) = x.proxy {
                push_u64(out, u64::from(h.src.port()));
            }
        }
        Var::ProxyProtocolServerAddr => {
            if let Some(h) = x.proxy {
                push_ip(out, h.dst.ip());
            }
        }
        Var::ProxyProtocolServerPort => {
            if let Some(h) = x.proxy {
                push_u64(out, u64::from(h.dst.port()));
            }
        }
        Var::Protocol => {
            if let Some(s) = &x.session {
                out.extend_from_slice(if s.udp { b"UDP" } else { b"TCP" });
            }
        }
        Var::BytesReceived => {
            if let Some(s) = &x.session {
                push_u64(out, s.received);
            }
        }
        Var::SessionTime => secs(out, x.started.elapsed().as_secs_f64()),
        Var::UpstreamBytesSent => {
            if let Some(s) = &x.session {
                push_u64(out, s.upstream_sent);
            }
        }
        Var::UpstreamBytesReceived => {
            if let Some(s) = &x.session {
                push_u64(out, s.upstream_received);
            }
        }
        Var::SslPrereadServerName => {
            if let Some(s) = &x.session {
                out.extend_from_slice(&s.preread_server_name);
            }
        }
        Var::SslPrereadAlpnProtocols => {
            if let Some(s) = &x.session {
                out.extend_from_slice(&s.preread_alpn);
            }
        }
        Var::SslPrereadProtocol => {
            if let Some(s) = &x.session {
                out.extend_from_slice(s.preread_protocol.as_bytes());
            }
        }
        Var::SslEarlyData => {
            if x.tls.as_ref().is_some_and(|t| t.early_data) {
                out.push(b'1');
            }
        }
        Var::SslEchStatus => {
            if let Some(t) = &x.tls {
                out.extend_from_slice(t.ech_status.as_bytes());
            }
        }
        Var::SslEchOuterServerName => {
            if let Some(t) = &x.tls {
                out.extend_from_slice(t.ech_outer_name.as_bytes());
            }
        }
        Var::SslSessionReused => {
            if let Some(t) = &x.tls {
                out.extend_from_slice(if t.session_reused { b"r" } else { b"." });
            }
        }
        Var::SslClientVerify => {
            if let Some(t) = &x.tls {
                match t.verify {
                    ClientVerify::None => out.extend_from_slice(b"NONE"),
                    ClientVerify::Success => out.extend_from_slice(b"SUCCESS"),
                    ClientVerify::Failed(r) => {
                        out.extend_from_slice(b"FAILED:");
                        out.extend_from_slice(r.as_bytes());
                    }
                }
            }
        }
        Var::SslClientSDn => {
            if let Some(t) = &x.tls {
                out.extend_from_slice(t.client_subject.as_bytes());
            }
        }
        Var::SslClientIDn => {
            if let Some(t) = &x.tls {
                out.extend_from_slice(t.client_issuer.as_bytes());
            }
        }
        Var::SslClientSerial => {
            if let Some(t) = &x.tls {
                out.extend_from_slice(t.client_serial.as_bytes());
            }
        }
        Var::SslClientCert => {
            if let Some(t) = &x.tls {
                // nginx indents continuation lines so the value fits a header.
                let pem = t.client_cert.trim_end().as_bytes();
                for (i, line) in pem.split(|&c| c == b'\n').enumerate() {
                    if i > 0 {
                        out.extend_from_slice(b"\n\t");
                    }
                    out.extend_from_slice(line);
                }
            }
        }
        Var::SslClientEscapedCert => {
            if let Some(t) = &x.tls {
                for &c in t.client_cert.as_bytes() {
                    if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~') {
                        out.push(c);
                    } else {
                        _ = write!(out, "%{c:02X}");
                    }
                }
            }
        }
        Var::DocumentRoot => out.extend_from_slice(&x.doc_root),
        Var::RequestFilename => {
            // nginx leaves it empty when the path is shorter than the alias.
            if let Some(rest) = proxelo_snapshot::alias_rest(x.doc_alias, &x.path) {
                out.extend_from_slice(&x.doc_root);
                out.extend_from_slice(rest);
            }
        }
        Var::ContentLength => match x.request_header(b"content-length") {
            Some(v) => out.extend_from_slice(v),
            None => {
                if let Some(n) = x.body_len {
                    push_u64(out, n);
                }
            }
        },
        Var::ContentType => {
            if let Some(v) = x.request_header(b"content-type") {
                out.extend_from_slice(v);
            }
        }
        Var::FastcgiScriptName => out.extend_from_slice(&x.script_name),
        Var::FastcgiPathInfo => out.extend_from_slice(&x.path_info),
        Var::ProxyHost => out.extend_from_slice(&x.proxy_host),
        Var::SliceRange => out.extend_from_slice(&x.slice_range),
        Var::UpstreamCacheStatus => out.extend_from_slice(x.cache_status),
        Var::OidcSub => out.extend_from_slice(&x.oidc_sub),
        Var::OidcEmail => out.extend_from_slice(&x.oidc_email),
        Var::UidGot => crate::filter::uid_var(x, false, out),
        Var::UidSet => crate::filter::uid_var(x, true, out),
        Var::Capture(i) => {
            if let Some(c) = x.caps.get(usize::from(i)) {
                out.extend_from_slice(c);
            }
        }
        Var::Hostname => out.extend_from_slice(HOSTNAME.as_bytes()),
        Var::NginxVersion => out.extend_from_slice(env!("CARGO_PKG_VERSION").as_bytes()),
        Var::Pid => push_u64(out, u64::from(std::process::id())),
        Var::Pipe => out.push(if x.pipelined { b'p' } else { b'.' }),
        Var::RequestCompletion => {
            if x.complete {
                out.extend_from_slice(b"OK");
            }
        }
        Var::TcpinfoRtt | Var::TcpinfoRttvar | Var::TcpinfoSndCwnd | Var::TcpinfoRcvSpace => {
            let Some(ti) = x
                .tcp_sock
                .as_deref()
                .and_then(|s| proxelo_sockopt::tcp_info(s).ok())
            else {
                return;
            };
            push_u64(
                out,
                u64::from(match v {
                    Var::TcpinfoRtt => ti.rtt,
                    Var::TcpinfoRttvar => ti.rttvar,
                    Var::TcpinfoSndCwnd => ti.snd_cwnd,
                    _ => ti.rcv_space,
                }),
            );
        }
        Var::SslCurve
        | Var::SslCurves
        | Var::SslCiphers
        | Var::SslAlpnProtocol
        | Var::SslSessionId
        | Var::SslClientFingerprint
        | Var::SslClientVStart
        | Var::SslClientVEnd => {
            if let Some(t) = &x.tls {
                out.extend_from_slice(match v {
                    Var::SslCurve => &t.group,
                    Var::SslCurves => &t.peer_groups,
                    Var::SslCiphers => &t.peer_ciphers,
                    Var::SslAlpnProtocol => &t.alpn,
                    Var::SslSessionId => &t.session_id,
                    Var::SslClientFingerprint => t.client_fingerprint.as_bytes(),
                    Var::SslClientVStart => t.client_v_start.as_bytes(),
                    _ => t.client_v_end.as_bytes(),
                });
            }
        }
        // nginx: whole days left, 0 within the last day or past the end.
        Var::SslClientVRemain => {
            if let Some(end) = x.tls.as_ref().and_then(|t| t.client_not_after) {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs() as i64);
                push_u64(out, u64::try_from((end - now) / 86_400).unwrap_or(0));
            }
        }
    }
}

/// $hostname, read once.
static HOSTNAME: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| proxelo_sockopt::hostname().unwrap_or_default());

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    #[test]
    fn push_ip_as_display() {
        for ip in [
            "0.0.0.0",
            "10.0.255.7",
            "255.255.255.255",
            "::1",
            "2001:db8::ff00:42:8329",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            let mut out = b"x".to_vec();
            super::push_ip(&mut out, ip);
            assert_eq!(out, format!("x{ip}").into_bytes());
        }
    }
}
