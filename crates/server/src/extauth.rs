//! Forward auth: asks a service whether to serve the request, over HTTP as
//! nginx auth_request or over gRPC as Envoy ext_authz
//! (envoy.service.auth.v3.Authorization/Check).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use prost::Message;
use proxelo_http1::{Body, ChunkedDecoder, HeaderKind, Response, Span, is_token, parse_response};
use proxelo_snapshot::ForwardAuth;
use tokio::time::timeout;

use crate::Active;
use crate::buf::Buf;
use crate::conn::Conn;
use crate::exchange::Exchange;
use crate::io::write_timeout;
use crate::tls::ClientVerify;
use crate::upstream::{Choice, Conn as UpConn};
use crate::vars::expand;

const PATH: &str = "/envoy.service.auth.v3.Authorization/Check";

/// The largest response body or message taken from the service.
const BODY_MAX: usize = 64 * 1024;

#[derive(Clone, PartialEq, Message)]
struct CheckRequest {
    #[prost(message, optional, tag = "1")]
    attributes: Option<AttributeContext>,
}

#[derive(Clone, PartialEq, Message)]
struct AttributeContext {
    #[prost(message, optional, tag = "1")]
    source: Option<Peer>,
    #[prost(message, optional, tag = "2")]
    destination: Option<Peer>,
    #[prost(message, optional, tag = "4")]
    request: Option<Request>,
    #[prost(message, optional, tag = "12")]
    tls_session: Option<TlsSession>,
}

#[derive(Clone, PartialEq, Message)]
struct Peer {
    #[prost(message, optional, tag = "1")]
    address: Option<Address>,
    #[prost(string, tag = "4")]
    principal: String,
}

#[derive(Clone, PartialEq, Message)]
struct Address {
    #[prost(message, optional, tag = "1")]
    socket_address: Option<SocketAddress>,
}

#[derive(Clone, PartialEq, Message)]
struct SocketAddress {
    #[prost(string, tag = "2")]
    address: String,
    #[prost(uint32, tag = "3")]
    port_value: u32,
}

#[derive(Clone, PartialEq, Message)]
struct TlsSession {
    #[prost(string, tag = "1")]
    sni: String,
}

#[derive(Clone, PartialEq, Message)]
struct Request {
    #[prost(message, optional, tag = "1")]
    time: Option<Timestamp>,
    #[prost(message, optional, tag = "2")]
    http: Option<HttpRequest>,
}

#[derive(Clone, PartialEq, Message)]
struct Timestamp {
    #[prost(int64, tag = "1")]
    seconds: i64,
    #[prost(int32, tag = "2")]
    nanos: i32,
}

#[derive(Clone, PartialEq, Message)]
struct HttpRequest {
    #[prost(string, tag = "1")]
    id: String,
    #[prost(string, tag = "2")]
    method: String,
    #[prost(map = "string, string", tag = "3")]
    headers: HashMap<String, String>,
    #[prost(string, tag = "4")]
    path: String,
    #[prost(string, tag = "5")]
    host: String,
    #[prost(string, tag = "6")]
    scheme: String,
    #[prost(int64, tag = "9")]
    size: i64,
    #[prost(string, tag = "10")]
    protocol: String,
    #[prost(string, tag = "11")]
    body: String,
    /// The body when it is not UTF-8, which `body` cannot carry.
    #[prost(bytes = "vec", tag = "12")]
    raw_body: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
struct CheckResponse {
    #[prost(message, optional, tag = "1")]
    status: Option<Status>,
    #[prost(message, optional, tag = "2")]
    denied: Option<Denied>,
    #[prost(message, optional, tag = "3")]
    ok: Option<Allowed>,
    #[prost(message, optional, tag = "5")]
    error: Option<Denied>,
}

/// google.rpc.Status and envoy.type.v3.HttpStatus, alike in what is read.
#[derive(Clone, PartialEq, Message)]
struct Status {
    #[prost(int32, tag = "1")]
    code: i32,
}

#[derive(Clone, PartialEq, Message)]
struct Denied {
    #[prost(message, optional, tag = "1")]
    status: Option<Status>,
    #[prost(message, repeated, tag = "2")]
    headers: Vec<HeaderOption>,
    #[prost(string, tag = "3")]
    body: String,
}

#[derive(Clone, PartialEq, Message)]
struct Allowed {
    #[prost(message, repeated, tag = "2")]
    headers: Vec<HeaderOption>,
    #[prost(string, repeated, tag = "5")]
    headers_to_remove: Vec<String>,
    #[prost(message, repeated, tag = "6")]
    response_headers: Vec<HeaderOption>,
    #[prost(message, repeated, tag = "7")]
    query_set: Vec<Pair>,
    #[prost(string, repeated, tag = "8")]
    query_remove: Vec<String>,
}

#[derive(Clone, PartialEq, Message)]
struct HeaderOption {
    #[prost(message, optional, tag = "1")]
    header: Option<Pair>,
    /// google.protobuf.BoolValue.
    #[prost(message, optional, tag = "2")]
    append: Option<bool>,
    #[prost(int32, tag = "3")]
    append_action: i32,
}

/// HeaderValue and QueryParameter; only the first has a raw value.
#[derive(Clone, PartialEq, Message)]
struct Pair {
    #[prost(string, tag = "1")]
    key: String,
    #[prost(string, tag = "2")]
    value: String,
    #[prost(bytes = "vec", tag = "3")]
    raw_value: Vec<u8>,
}

impl HeaderOption {
    /// The name and value, unless the header is one a service may not set:
    /// those that frame a message or route it.
    fn get(&self) -> Option<(&[u8], &[u8])> {
        let h = self.header.as_ref()?;
        let v = if h.raw_value.is_empty() {
            h.value.as_bytes()
        } else {
            &h.raw_value
        };
        settable(h.key.as_bytes()).then_some((h.key.as_bytes(), v))
    }
}

/// Whether the service may set or remove the header `name`.
pub(crate) fn settable(name: &[u8]) -> bool {
    const KEPT: [&[u8]; 9] = [
        b"host",
        b"content-length",
        b"transfer-encoding",
        b"connection",
        b"keep-alive",
        b"proxy-connection",
        b"upgrade",
        b"te",
        b"trailer",
    ];
    is_token(name) && !KEPT.iter().any(|k| k.eq_ignore_ascii_case(name))
}

fn push_line(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    out.extend_from_slice(name);
    out.extend_from_slice(b": ");
    crate::reply::push_header_value_lenient(out, value);
    out.extend_from_slice(b"\r\n");
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn peer(a: SocketAddr, principal: String) -> Peer {
    Peer {
        address: Some(Address {
            socket_address: Some(SocketAddress {
                address: a.ip().to_canonical().to_string(),
                port_value: a.port().into(),
            }),
        }),
        principal,
    }
}

/// Whether the check carries the client's header `name`.
fn sent(f: &ForwardAuth, name: &[u8]) -> bool {
    f.request_headers.as_ref().is_none_or(|l| {
        l.iter().any(|n| n.eq_ignore_ascii_case(name))
            || (!f.grpc && name.eq_ignore_ascii_case(b"authorization"))
    })
}

/// The Check call for the request in `x` with the body read for it.
fn check_request(x: &mut Exchange, f: &ForwardAuth, body: Vec<u8>) -> CheckRequest {
    let id = text(x.request_id());
    let method = text(x.req.method_span.get(&x.head));
    let path = text(x.req.target.get(&x.head));
    let host = text(x.request_header(b"host").unwrap_or(&x.host));
    let scheme = if x.https_scheme() { "https" } else { "http" };
    let mut headers = HashMap::new();
    for (n, v) in [
        (":method", method.as_str()),
        (":path", &path),
        (":authority", &host),
        (":scheme", scheme),
    ] {
        if sent(f, n.as_bytes()) {
            headers.insert(n.to_string(), v.to_string());
        }
    }
    for h in x.req.headers.iter() {
        let name = h.name.get(&x.head);
        if h.kind.is_hop_by_hop() || h.kind == HeaderKind::Host || !sent(f, name) {
            continue;
        }
        let v = String::from_utf8_lossy(h.value.get(&x.head));
        headers
            .entry(text(name).to_ascii_lowercase())
            .and_modify(|e| {
                e.push(',');
                e.push_str(&v);
            })
            .or_insert_with(|| v.clone().into_owned());
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let size = match x.req.body {
        Body::None => 0,
        Body::Length(n) => i64::try_from(n).unwrap_or(-1),
        // As Envoy says a length it does not know.
        _ if body.is_empty() => -1,
        _ => body.len() as i64,
    };
    let (body, raw_body) = match String::from_utf8(body) {
        Ok(s) => (s, Vec::new()),
        Err(e) => (String::new(), e.into_bytes()),
    };
    let principal = match &x.tls {
        Some(t) if matches!(t.verify, ClientVerify::Success) => t.client_subject.to_string(),
        _ => String::new(),
    };
    CheckRequest {
        attributes: Some(AttributeContext {
            source: Some(peer(x.peer, principal)),
            destination: Some(peer(x.destination(), String::new())),
            request: Some(Request {
                time: Some(Timestamp {
                    seconds: now.as_secs() as i64,
                    nanos: now.subsec_nanos() as i32,
                }),
                http: Some(HttpRequest {
                    id,
                    method,
                    headers,
                    path,
                    host,
                    scheme: scheme.into(),
                    size,
                    protocol: if x.h2 {
                        "HTTP/2"
                    } else if x.h3 && !x.hq {
                        "HTTP/3"
                    } else if x.req.version == proxelo_http1::Version::Http11 {
                        "HTTP/1.1"
                    } else {
                        "HTTP/1.0"
                    }
                    .into(),
                    body,
                    raw_body,
                }),
            }),
            tls_session: x.tls.as_ref().map(|t| TlsSession {
                sni: text(&t.server_name),
            }),
        }),
    }
}

/// `s` as a query string component.
fn push_query(out: &mut Vec<u8>, s: &str) {
    for &c in s.as_bytes() {
        if c.is_ascii_alphanumeric() || b"-._~".contains(&c) {
            out.push(c);
        } else {
            out.push(b'%');
            out.push(b"0123456789ABCDEF"[usize::from(c >> 4)]);
            out.push(b"0123456789ABCDEF"[usize::from(c & 15)]);
        }
    }
}

/// `args` without the parameters in `remove` and with those in `set`, which
/// replace the ones there.
fn query(args: &[u8], set: &[Pair], remove: &[String]) -> Vec<u8> {
    let mut out = Vec::with_capacity(args.len());
    for kv in args.split(|&c| c == b'&').filter(|kv| !kv.is_empty()) {
        let k = kv.split(|&c| c == b'=').next().unwrap_or_default();
        let k = percent_decoded(k);
        if remove.iter().any(|r| r.as_bytes() == k) || set.iter().any(|s| s.key.as_bytes() == k) {
            continue;
        }
        if !out.is_empty() {
            out.push(b'&');
        }
        out.extend_from_slice(kv);
    }
    for (i, p) in set.iter().enumerate() {
        // The last of a repeated name counts.
        if set[i + 1..].iter().any(|q| q.key == p.key) {
            continue;
        }
        if !out.is_empty() {
            out.push(b'&');
        }
        push_query(&mut out, &p.key);
        out.push(b'=');
        push_query(&mut out, &p.value);
    }
    out
}

pub(crate) fn percent_decoded(s: &[u8]) -> Vec<u8> {
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%'
            && let Some(&[a, b]) = s.get(i + 1..i + 3)
            && let (Some(a), Some(b)) = (hex(a), hex(b))
        {
            out.push(a << 4 | b);
            i += 3;
            continue;
        }
        out.push(if s[i] == b'+' { b' ' } else { s[i] });
        i += 1;
    }
    out
}

/// Puts what the service changes about an allowed request into `x`.
fn allow(x: &mut Exchange, ok: &Allowed) {
    for h in &ok.headers {
        let Some((n, v)) = h.get() else { continue };
        // Unlike for responses, append_action is not read here.
        if h.append != Some(true) {
            x.auth_names.extend_from_slice(n);
            x.auth_names.push(b'\n');
        }
        push_line(&mut x.auth_resp, n, v);
    }
    for n in &ok.headers_to_remove {
        if settable(n.as_bytes()) {
            x.auth_names.extend_from_slice(n.as_bytes());
            x.auth_names.push(b'\n');
        }
    }
    for h in &ok.response_headers {
        let Some((n, v)) = h.get() else { continue };
        let replace = match h.append {
            Some(append) => !append,
            None => matches!(h.append_action, 2 | 3),
        };
        if replace {
            x.auth_out_names.extend_from_slice(n);
            x.auth_out_names.push(b'\n');
        }
        push_line(&mut x.auth_out, n, v);
    }
    if !x.auth_out.is_empty() {
        x.reset_extra();
    }
    if !ok.query_set.is_empty() || !ok.query_remove.is_empty() {
        let args = query(&x.args, &ok.query_set, &ok.query_remove);
        if args != x.args {
            x.args = args;
            x.uri_changed = true;
        }
    }
}

/// Puts the arguments there are now into the request target.
fn retarget(x: &mut Exchange) {
    let target = x.req.target.get(&x.head);
    let path = target.split(|&c| c == b'?').next().unwrap_or_default();
    let mut target = path.to_vec();
    if !x.args.is_empty() {
        target.push(b'?');
        target.extend_from_slice(&x.args);
    }
    let start = x.head.len();
    x.head.extend_from_slice(&target);
    x.req.target = Span::new(start, x.head.len());
}

/// Removes the query arguments `names` from the request.
pub(crate) fn remove_args(x: &mut Exchange, names: &[String]) {
    if names.is_empty() || x.args.is_empty() {
        return;
    }
    let args = query(&x.args, &[], names);
    if args != x.args {
        x.args = args;
        retarget(x);
    }
}

/// Makes what a service changed about the request part of the request, so
/// that whatever comes next sees it as if the client had sent it.
fn commit(x: &mut Exchange) {
    let lines = std::mem::take(&mut x.auth_resp);
    let mut headers = std::mem::take(&mut x.req.headers);
    headers.retain(|h| {
        let name = h.name.get(&x.head);
        !settable(name) || !x.auth_owns(name)
    });
    for line in lines.split(|&c| c == b'\n') {
        let Some(colon) = line.iter().position(|&c| c == b':') else {
            continue;
        };
        if settable(&line[..colon]) {
            headers.push(&mut x.head, &line[..colon], line[colon + 1..].trim_ascii());
        }
    }
    x.req.headers = headers;
    x.auth_names.clear();
    // New arguments go into the target: the next service is told it, and
    // uri_changed would open internal routes to the client.
    if std::mem::take(&mut x.uri_changed) {
        retarget(x);
    }
    // Lookups may have been computed from the headers there were.
    x.lookup_vals.fill(None);
}

/// Drops the client's versions of the headers `f` copies, whatever the
/// service says.
fn drop_copied(x: &mut Exchange, f: &ForwardAuth) {
    for n in &f.copy_headers {
        x.auth_names.extend_from_slice(n);
        x.auth_names.push(b'\n');
    }
}

/// Takes `status` and `headers` as the answer of the site's service `f`, for
/// the simulator. `Err` is as for [`Conn::forward_auth`].
pub(crate) fn assume(
    x: &mut Exchange,
    f: &ForwardAuth,
    status: u16,
    headers: &[(&str, &str)],
) -> Result<(), u16> {
    drop_copied(x, f);
    if let Some(s) = f.status_on_error
        && !f.grpc
        && !f.failure_mode_allow
        && status >= 500
    {
        return Err(s);
    }
    if (200..300).contains(&status) {
        for (n, v) in headers {
            let n = n.as_bytes();
            if f.grpc && settable(n) {
                x.auth_names.extend_from_slice(n);
                x.auth_names.push(b'\n');
            } else if !f.copy_headers.iter().any(|c| c.eq_ignore_ascii_case(n)) {
                continue;
            }
            push_line(&mut x.auth_resp, n, v.as_bytes());
        }
    } else if f.grpc || (f.pass_denial && !(status >= 500 && f.failure_mode_allow)) {
        x.denied = true;
        return Err(status);
    } else if !(status >= 500 && f.failure_mode_allow) {
        return Err(if matches!(status, 401 | 403) {
            status
        } else {
            500
        });
    }
    commit(x);
    Ok(())
}

/// nginx auth_request_set: `up_head` holds the header lines of the service's
/// answer, `status` is its status.
fn set_vars(x: &mut Exchange, f: &ForwardAuth, status: u16) {
    let before = std::mem::replace(&mut x.sent.upstream_status, status);
    for (var, value) in &f.sets {
        crate::vars::set_var(x, *var, value);
    }
    x.sent.upstream_status = before;
}

impl Conn {
    /// Asks the services of `site` about this request, before its route is
    /// chosen. `Err` is as for [`Conn::forward_auth`].
    pub(crate) async fn site_auth(
        &mut self,
        active: &Active,
        site: &proxelo_snapshot::Site,
    ) -> Result<(), u16> {
        for f in &site.forward_auths {
            drop_copied(&mut self.x, f);
            self.forward_auth(active, f).await?;
            commit(&mut self.x);
        }
        self.x.auth_out_site = (self.x.auth_out.len(), self.x.auth_out_names.len());
        Ok(())
    }

    /// Asks the service of `f` about this request. `Err` is the status to
    /// answer; the service's own answer, when it is the client's, is in
    /// `wasm_local` with `x.denied` set.
    pub(crate) async fn forward_auth(
        &mut self,
        active: &Active,
        f: &ForwardAuth,
    ) -> Result<(), u16> {
        let body = match f.max_body {
            0 => Vec::new(),
            max => self.peek_within(max).await?.unwrap_or_default(),
        };
        // What the variables are when the service does not answer.
        if !f.sets.is_empty() {
            let before = std::mem::take(&mut self.x.up_head);
            set_vars(&mut self.x, f, 502);
            self.x.up_head = before;
        }
        let r = if f.grpc {
            Box::pin(self.check_grpc(active, f, body)).await
        } else {
            self.check_http(active, f, &body).await
        };
        match r {
            Some(r) => r,
            None if f.failure_mode_allow => Ok(()),
            None => Err(f.status_on_error.unwrap_or(500)),
        }
    }

    /// Makes the service's answer the client's.
    fn deny(&mut self, status: u16, headers: crate::wasm::Pairs, body: Vec<u8>) -> u16 {
        self.x.auth_header.clear();
        self.x.denied = true;
        self.wasm_local = Some(crate::wasm::Local {
            status,
            headers,
            body,
        });
        status
    }

    /// Envoy ext_authz. `None` when the call failed.
    async fn check_grpc(
        &mut self,
        active: &Active,
        f: &ForwardAuth,
        body: Vec<u8>,
    ) -> Option<Result<(), u16>> {
        let ups = &active.upstreams[f.upstream as usize];
        self.balancing_key(active, f.upstream);
        let i = ups.pick(&mut Choice::default(), &self.x.tmpl)?.index;
        let req = check_request(&mut self.x, f, body);
        let call = crate::grpc::unary(ups, i, f.timeout, PATH, &req, BODY_MAX);
        let r: Option<CheckResponse> = timeout(f.timeout, call).await.ok().flatten();
        let Some(r) = r else {
            ups.errored(i);
            active.metrics.upstream_failure(f.upstream, i);
            return None;
        };
        ups.succeeded(i);
        if r.status.as_ref().is_none_or(|s| s.code == 0) {
            if let Some(ok) = &r.ok {
                allow(&mut self.x, ok);
            }
            return Some(Ok(()));
        }
        if r.error.is_some() && f.failure_mode_allow {
            return None;
        }
        let fallback = if r.error.is_some() {
            f.status_on_error.unwrap_or(500)
        } else {
            403
        };
        let d = r.error.or(r.denied).unwrap_or_default();
        let status = d
            .status
            .and_then(|s| u16::try_from(s.code).ok())
            .filter(|s| (200..600).contains(s))
            .unwrap_or(fallback);
        let headers = d
            .headers
            .iter()
            .filter_map(HeaderOption::get)
            .map(|(n, v)| (n.to_vec(), v.to_vec()))
            .collect();
        Some(Err(self.deny(status, headers, d.body.into_bytes())))
    }

    /// nginx auth_request. `None` when the service did not answer.
    async fn check_http(
        &mut self,
        active: &Active,
        f: &ForwardAuth,
        body: &[u8],
    ) -> Option<Result<(), u16>> {
        let ups = &active.upstreams[f.upstream as usize];
        self.balancing_key(active, f.upstream);
        let i = ups.pick(&mut Choice::default(), &self.x.tmpl)?.index;
        let pool = &ups.pools()[i];
        let client = ups.client(&self.x);
        let mut up = match pool.take(client) {
            Some(c) => c,
            None => match ups
                .connect(
                    ups.slot(i),
                    client,
                    f.timeout,
                    None,
                    false,
                    Default::default(),
                )
                .await
            {
                Ok(s) => UpConn {
                    stream: s,
                    client,
                    used: 0,
                    opened: std::time::Instant::now(),
                },
                Err(_) => {
                    ups.errored(i);
                    active.metrics.upstream_failure(f.upstream, i);
                    return None;
                }
            },
        };
        let head_request = self.auth_head(f, &ups.host, ups.keepalive, &pool.addr, body);
        if write_timeout(&mut up.stream, &self.out, f.timeout)
            .await
            .is_err()
        {
            ups.failed(i);
            return None;
        }
        self.ubuf.end = 0;
        let head = loop {
            match parse_response(self.ubuf.filled(), head_request, &mut self.resp) {
                Ok(true) if self.resp.status >= 200 => break true,
                Ok(true) => {
                    self.ubuf.consume(self.resp.head_len);
                    continue;
                }
                Ok(false) if self.ubuf.end < 16 * 1024 => {}
                _ => break false,
            }
            match timeout(f.timeout, self.ubuf.fill(&mut up.stream, 4096, 16 * 1024)).await {
                Ok(Ok(n)) if n > 0 => {}
                _ => break false,
            }
        };
        if !head {
            ups.errored(i);
            active.metrics.upstream_failure(f.upstream, i);
            return None;
        }
        ups.succeeded(i);
        let status = self.resp.status;
        if !f.sets.is_empty() {
            let before = std::mem::take(&mut self.x.up_head);
            self.keep_up_head();
            set_vars(&mut self.x, f, status);
            self.x.up_head = before;
        }
        let allowed = (200..300).contains(&status);
        let failed = status >= 500 && (f.failure_mode_allow || f.status_on_error.is_some());
        let pass = f.pass_denial && !allowed && !failed;
        self.x.auth_resp.clear();
        self.x.auth_header.clear();
        let mut headers = Vec::new();
        for h in self.resp.headers.iter() {
            let name = h.name.get(&self.ubuf.data);
            let value = h.value.get(&self.ubuf.data);
            // Headers the response's Connection names are for this hop only.
            let hop = h.kind.is_hop_by_hop()
                || self.resp.headers.iter().any(|c| {
                    c.kind == HeaderKind::Connection
                        && c.value
                            .get(&self.ubuf.data)
                            .split(|&b| b == b',')
                            .any(|t| t.trim_ascii().eq_ignore_ascii_case(name))
                });
            if hop {
                continue;
            }
            if allowed && f.copy_headers.iter().any(|c| c.eq_ignore_ascii_case(name)) {
                push_line(&mut self.x.auth_resp, name, value);
            }
            if pass {
                headers.push((name.to_vec(), value.to_vec()));
            } else if status == 401 && name.eq_ignore_ascii_case(b"www-authenticate") {
                push_line(&mut self.x.auth_header, b"WWW-Authenticate", value);
            }
        }
        // A small body is read so the connection can be used again.
        let keep = self.resp.keep_alive && ups.keepalive && self.resp.body != Body::Close;
        let answer = if pass || keep {
            read_body(&mut self.ubuf, &self.resp, &mut up, f.timeout, BODY_MAX).await
        } else {
            None
        };
        if keep && answer.is_some() && self.ubuf.end == 0 {
            up.used += 1;
            if up.used < ups.keepalive_requests && up.opened.elapsed() < ups.keepalive_time {
                pool.put(up);
            }
        }
        self.ubuf.end = 0;
        if failed {
            return None;
        }
        if pass {
            return Some(Err(self.deny(status, headers, answer?)));
        }
        Some(match status {
            200..=299 => Ok(()),
            401 | 403 => Err(status),
            _ => Err(500),
        })
    }

    /// Writes the check to `out`: the expanded URI with the client's headers
    /// and where the request was going. Returns whether it is a HEAD.
    fn auth_head(
        &mut self,
        f: &ForwardAuth,
        host: &str,
        keepalive: bool,
        target: &proxelo_snapshot::TargetAddr,
        body: &[u8],
    ) -> bool {
        // What the check says about the request; the client's own versions
        // must not reach the service beside it.
        const OURS: [&[u8]; 4] = [
            b"x-forwarded-method",
            b"x-forwarded-proto",
            b"x-forwarded-host",
            b"x-forwarded-uri",
        ];
        let ours = |name: &[u8]| {
            OURS.iter().any(|o| {
                o.len() == name.len()
                    && o.iter().zip(name).all(|(&a, &b)| {
                        a == if b == b'_' {
                            b'-'
                        } else {
                            b.to_ascii_lowercase()
                        }
                    })
            })
        };
        expand(&mut self.x, &f.uri);
        let mut out = std::mem::take(&mut self.out);
        out.clear();
        let method = self.x.req.method_span.get(&self.x.head);
        // CONNECT has no path to ask about.
        let sent_method = if f.original && method != b"CONNECT" {
            method
        } else {
            b"GET"
        };
        let head = sent_method == b"HEAD";
        out.extend_from_slice(sent_method);
        out.push(b' ');
        crate::reply::push_header_value(&mut out, &self.x.tmpl);
        out.extend_from_slice(b" HTTP/1.1\r\n");
        for h in self.x.req.headers.iter() {
            let name = h.name.get(&self.x.head);
            if h.kind.is_hop_by_hop()
                || matches!(
                    h.kind,
                    HeaderKind::Host | HeaderKind::Expect | HeaderKind::ContentLength
                )
                || !sent(f, name)
                || ours(name)
            {
                continue;
            }
            out.extend_from_slice(name);
            out.extend_from_slice(b": ");
            out.extend_from_slice(h.value.get(&self.x.head));
            out.extend_from_slice(b"\r\n");
        }
        let client_host = self.x.request_header(b"host").unwrap_or(&self.x.host);
        if f.original && !client_host.is_empty() {
            out.extend_from_slice(b"Host: ");
            out.extend_from_slice(client_host);
            out.extend_from_slice(b"\r\n");
        } else if host.is_empty() {
            crate::upstream::push_host(&mut out, target);
        } else {
            out.extend_from_slice(b"Host: ");
            out.extend_from_slice(host.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"X-Forwarded-Method: ");
        out.extend_from_slice(method);
        out.extend_from_slice(if self.x.https_scheme() {
            b"\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Host: "
        } else {
            b"\r\nX-Forwarded-Proto: http\r\nX-Forwarded-Host: "
        });
        out.extend_from_slice(&self.x.host);
        out.extend_from_slice(b"\r\nX-Forwarded-Uri: ");
        out.extend_from_slice(self.x.req.target.get(&self.x.head));
        out.extend_from_slice(b"\r\n");
        if f.original || !body.is_empty() {
            out.extend_from_slice(b"Content-Length: ");
            proxelo_http1::push_u64(&mut out, body.len() as u64);
            out.extend_from_slice(b"\r\n");
        }
        if !keepalive {
            out.extend_from_slice(b"Connection: close\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(body);
        self.out = out;
        head
    }
}

/// The body of the response `resp`, whose head is still in `buf`.
/// `None` when it is cut short or larger than `max`.
pub(crate) async fn read_body(
    buf: &mut Buf,
    resp: &Response,
    up: &mut UpConn,
    limit: Duration,
    max: usize,
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut left = match resp.body {
        Body::Length(n) if n > max as u64 => return None,
        Body::Length(n) => n as usize,
        _ => 0,
    };
    let mut chunks = ChunkedDecoder::new();
    buf.consume(resp.head_len);
    loop {
        let take = match resp.body {
            Body::None => 0,
            Body::Length(_) => {
                let n = left.min(buf.end);
                out.extend_from_slice(&buf.data[..n]);
                left -= n;
                n
            }
            Body::Chunked => {
                let filled = buf.filled();
                chunks
                    .advance_with(filled, |r| out.extend_from_slice(&filled[r]))
                    .ok()?
            }
            Body::Close => {
                out.extend_from_slice(buf.filled());
                buf.end
            }
        };
        buf.consume(take);
        if out.len() > max {
            return None;
        }
        let done = match resp.body {
            Body::None => true,
            Body::Length(_) => left == 0,
            Body::Chunked => chunks.is_done(),
            Body::Close => false,
        };
        if done {
            return Some(out);
        }
        match timeout(limit, buf.fill(&mut up.stream, 4096, 16 * 1024)).await {
            Ok(Ok(0)) if resp.body == Body::Close => return Some(out),
            Ok(Ok(n)) if n > 0 => {}
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_changes() {
        let set = |k: &str, v: &str| Pair {
            key: k.into(),
            value: v.into(),
            raw_value: Vec::new(),
        };
        assert_eq!(query(b"a=1&b=2&a=3", &[], &["a".into()]), b"b=2");
        // An encoded name is the same parameter.
        assert_eq!(query(b"%61=1&b=2", &[], &["a".into()]), b"b=2");
        assert_eq!(query(b"a=1&b", &[set("a", "x&y")], &[]), b"b&a=x%26y");
        assert_eq!(query(b"", &[set("a", "1"), set("a", "2")], &[]), b"a=2");
    }

    #[test]
    fn framing_headers_are_not_settable() {
        assert!(settable(b"x-user"));
        for n in [
            &b"Host"[..],
            b"content-length",
            b"Transfer-Encoding",
            b":path",
            b"a b",
            b"",
        ] {
            assert!(!settable(n), "{n:?}");
        }
    }
}
