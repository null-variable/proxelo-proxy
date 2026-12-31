//! The state of one request as the phases see it, without the connection:
//! the parsed head, the current URI and what earlier phases decided. Serving
//! and the simulator run requests through the same [`Exchange`].

use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use proxelo_http1::{Method, Request, normalize_path_with};
use proxelo_snapshot::{Captures, Facts, Http, IfModifiedSince, Listener, MatchError};

use crate::tls::TlsInfo;

/// What the access log and metrics need about the response.
#[derive(Debug, Default, Clone)]
pub(crate) struct Sent {
    pub status: u16,
    /// Bytes written to the client, head included.
    pub bytes: u64,
    pub body_bytes: u64,
    pub upstream_addr: Option<proxelo_snapshot::TargetAddr>,
    pub upstream_status: u16,
    /// Seconds.
    pub upstream_connect: Option<f64>,
    pub upstream_header: Option<f64>,
    pub upstream_response: Option<f64>,
}

pub(crate) struct Exchange {
    pub local: SocketAddr,
    /// The client address: the connection's, or what real_ip set for this
    /// request.
    pub peer: SocketAddr,
    /// The connection's client address.
    pub conn_peer: SocketAddr,
    /// The connection's PROXY protocol header, when the listener reads one.
    pub proxy: Option<crate::pp::Header>,
    /// The current request head, copied out of the read buffer so pipelined
    /// bytes can move up while the request is handled.
    pub head: Vec<u8>,
    pub req: Request,
    /// Lowercase host without port, empty when the request has none.
    pub host: Vec<u8>,
    /// Decoded, normalized path.
    pub path: Vec<u8>,
    /// Query string without `?`.
    pub args: Vec<u8>,
    pub scratch: Vec<u8>,
    /// Expanded templates.
    pub tmpl: Vec<u8>,
    /// Groups of the last regex that matched in this request.
    pub caps: Captures,
    /// `path` or `args` differ from the request target.
    pub uri_changed: bool,
    /// An error page took over this request; another error is answered
    /// directly.
    pub error_paged: bool,
    /// Status set by an error page for the final response, 0 for none.
    pub err_status: u16,
    /// The status the error page is for: $status until the response has one.
    pub paged_status: u16,
    /// An error page turned the request into a GET; its body is not sent on.
    pub as_get: bool,
    /// Over TLS, with what the handshake chose.
    pub tls: Option<std::sync::Arc<TlsInfo>>,
    /// The request came in TLS early data ($ssl_early_data).
    pub early_data: bool,
    /// An L4 session, for the stream variables.
    pub session: Option<crate::stream::Session>,
    /// Served through HTTP/2.
    pub h2: bool,
    /// The request came over QUIC: HTTP/3, or with `hq` hq-interop.
    pub h3: bool,
    /// The request came over hq-interop (http3_hq): HTTP/1.x or 0.9 on a
    /// QUIC stream.
    pub hq: bool,
    pub started: Instant,
    /// Requests served on this connection, this one included.
    pub requests: u64,
    /// Connection serial number ($connection).
    pub conn_id: u64,
    /// $request_id: 32 hex digits, made when first used.
    pub request_id: [u8; 32],
    pub request_id_set: bool,
    /// The request's trace context, made when a traced route first needs
    /// it.
    pub trace: Option<crate::trace::Context>,
    pub sent: Sent,
    /// Response headers from the route's (or site's) HeaderOps, expanded
    /// as complete lines, added to generated responses.
    pub resp_extra: Vec<u8>,
    /// The header rules remove or replace the proxy's Server header.
    pub no_server: bool,
    /// A Set-Cookie line for a sticky session, added to a proxied response.
    pub sticky_cookie: Vec<u8>,
    /// Header lines of the last upstream response head, "name: value\n",
    /// for `$upstream_http_*` and `$upstream_cookie_*`.
    pub up_head: Vec<u8>,
    /// The sticky learn session ID the request carries.
    pub sticky_id: Vec<u8>,
    /// The request and connection limits ran for this request.
    pub limited: bool,
    /// The global rate limit service was asked about this request.
    pub global_limited: bool,
    /// Header lines the rate limit service gave an over-limit answer.
    pub rate_headers: Vec<u8>,
    /// Rate limit nodes held between lookup and accounting.
    pub rate_held: Vec<(u32, u32)>,
    /// A WWW-Authenticate line for a 401 from the access phase.
    pub auth_header: Vec<u8>,
    /// Response header lines of the forward auth that the request sent
    /// upstream carries.
    pub auth_resp: Vec<u8>,
    /// Names of the headers only the forward auth may give the upstream, a
    /// line each: the client's own are not sent on.
    pub auth_names: Vec<u8>,
    /// Header lines the forward auth adds to the response, and the names, a
    /// line each, of those that replace the upstream's.
    pub auth_out: Vec<u8>,
    pub auth_out_names: Vec<u8>,
    /// How much of `auth_out` and `auth_out_names` the site's checks wrote:
    /// a route's access phase starts over after it.
    pub auth_out_site: (usize, usize),
    /// The forward auth's own answer is the client's, past the error pages.
    pub denied: bool,
    /// The token a jwt policy verified.
    pub jwt: Option<Box<crate::jwt::Verified>>,
    /// The user whose password a basic auth policy verified.
    pub auth_user: Vec<u8>,
    /// The signed in user of an oidc policy.
    pub oidc_sub: Vec<u8>,
    pub oidc_email: Vec<u8>,
    /// Response throttling of the route that serves the request.
    pub bandwidth: Option<proxelo_snapshot::Bandwidth>,
    /// The admission zone that let the request in, which counts its outcome.
    pub admission: Option<u32>,
    /// The grpc-status of a gRPC answer, `Some(None)` while it has none.
    pub grpc_status: Option<Option<u32>>,
    /// Bytes written to the client so far, for the bandwidth limit.
    pub paced: u64,
    /// Byte rates the request body shares with other requests.
    pub shared_request: Vec<crate::limits::Shared>,
    /// Byte rates the response body shares with other requests.
    pub shared_response: Vec<crate::limits::Shared>,
    /// Part of the response was written, its head included.
    pub head_written: bool,
    /// Upstream body reads of the response being relayed (nginx
    /// proxy_limit_rate); `rate` zero: no limit.
    pub upstream_pace: proxelo_snapshot::Bandwidth,
    pub upstream_read: u64,
    pub upstream_since: std::time::Instant,
    /// The snapshot's lookup variables, set when the request starts.
    pub lookups: std::sync::Arc<[proxelo_snapshot::Lookup]>,
    /// Lookup values computed in this request: spans into `lookup_buf`,
    /// `None` until first used (nginx caches variables per request).
    pub lookup_vals: Vec<Option<(u32, u32)>>,
    pub lookup_buf: Vec<u8>,
    /// Scratch for computing a lookup.
    pub lookup_src: Vec<u8>,
    /// The snapshot's compression settings, set with `lookups`.
    pub compressions: std::sync::Arc<[proxelo_snapshot::Compression]>,
    /// Index into `compressions` for the route (or site) now answering.
    pub compression: Option<u32>,
    /// Vary: Accept-Encoding goes out with the response.
    pub vary: bool,
    /// $document_root, $fastcgi_script_name and $fastcgi_path_info of a
    /// gateway request.
    pub doc_root: Vec<u8>,
    /// The static route's alias length (see `phases::push_file`).
    pub doc_alias: u32,
    /// Each upstream read goes to the client at once (nginx proxy_buffering
    /// off, or X-Accel-Buffering: no).
    pub unbuffered: bool,
    /// nginx proxy_ignore_client_abort: the upstream response is read to its
    /// end after the client went away.
    pub ignore_abort: bool,
    /// The add_trailer list of the site or route (nginx add_trailer).
    pub trailers: Option<std::sync::Arc<[proxelo_snapshot::HeaderValue]>>,
    /// The status the response's trailers are for; 0 when it has none and
    /// its framing need not change for them (nginx expect_trailers).
    pub trailer_status: u16,
    /// nginx proxy_pass_trailers: the upstream's trailers go on.
    pub pass_trailers: bool,
    /// The trailer lines of the request body read last, each ending in CRLF.
    pub body_trailer: Vec<u8>,
    /// The upstream trailer lines that go on, each ending in CRLF.
    pub up_trailers: Vec<u8>,
    /// The client went away while `ignore_abort` held; writes are dropped.
    pub client_gone: bool,
    /// nginx proxy_force_ranges: a single byte range of a 200 of known
    /// length is answered here.
    pub force_ranges: bool,
    /// The request body read in full before going upstream (nginx
    /// proxy_request_buffering on).
    pub spool: crate::conn::Spool,
    /// The body client_body_early_read read, for `$request_body`.
    pub early_body: Option<Vec<u8>>,
    pub script_name: Vec<u8>,
    pub path_info: Vec<u8>,
    /// The request body was read in full with this length.
    pub body_len: Option<u64>,
    /// Bytes of the request body read from the client so far, without its
    /// framing.
    pub body_received: u64,
    /// Groups of fastcgi_split_path_info, kept apart from `$1`..`$9`.
    pub gw_caps: Captures,
    /// $proxy_host of the upstream being proxied to.
    pub proxy_host: Vec<u8>,
    /// The URI of a proxy target with variables, requested in place of
    /// the client's; empty: none.
    pub target_uri: Vec<u8>,
    /// $upstream_cache_status; empty when the route is not cached.
    pub cache_status: &'static [u8],
    /// $slice_range while a slice is fetched.
    pub slice_range: Vec<u8>,
    /// Conditional header lines of a cache revalidation, sent upstream.
    pub cache_cond: Vec<u8>,
    /// The upstream request goes out as GET (a cached HEAD).
    pub as_get_upstream: bool,
    /// A HEAD went upstream as another method (nginx proxy_method): the
    /// client gets the head only.
    pub drop_upstream_body: bool,
    /// Range is not answered (nginx allow_ranges off under image_filter).
    pub no_ranges: bool,
    /// image_filter refused the response: the error page that follows is
    /// not filtered.
    pub filter_failed: bool,
    /// The refusal came after the head (nginx's body filter): the
    /// connection then ends.
    pub filter_close: bool,
    /// The Alt-Svc line every response of this connection carries; empty
    /// unless the listener serves HTTP/3.
    pub alt_svc: Vec<u8>,
    /// Rule IDs proxy-wasm filters logged as matching.
    pub waf_rules: Vec<u32>,
    /// The response filters of the route (or site) now answering.
    pub filters: Option<std::sync::Arc<proxelo_snapshot::Filters>>,
    /// The userid cookie of this request.
    pub uid: crate::filter::Uid,
    /// Its Set-Cookie and P3P lines, in every response head.
    pub uid_lines: Vec<u8>,
    /// A CORS policy makes the response's Access-Control-* headers.
    pub cors: bool,
    /// Its header lines, in every response head.
    pub cors_lines: Vec<u8>,
    /// WWW-Authenticate lines of an upstream 401 that an error page
    /// intercepted, which the page keeps (nginx proxy_intercept_errors).
    pub err_lines: Vec<u8>,
    /// The extra lines hold expires' Expires and Cache-Control, which
    /// replace any the response already has.
    pub expires_sent: bool,
    /// Address of the socket that accepted the connection.
    pub listener: SocketAddr,
    /// Subrequest nesting: 0 for a client's request.
    pub depth: u8,
    /// The subrequest is a post_action repeat, which runs the access phase
    /// like nginx's main request does.
    pub post: bool,
    /// The route a subrequest starts in instead of its path's.
    pub start: Option<u32>,
    /// Core settings of the route (or site) answering; nginx's defaults
    /// until one is chosen.
    pub http: std::sync::Arc<Http>,
    /// The first hostname of the site answering, for
    /// server_name_in_redirect; empty before a site is chosen.
    pub server_name: Vec<u8>,
    /// When the connection was accepted (keepalive_time).
    pub conn_started: Instant,
    /// Adjacent slashes in the path stay (merge_slashes off).
    pub keep_slashes: bool,
    /// How the request target is rewritten before anything reads it.
    pub target_rules: proxelo_http1::TargetRules,
    /// A request without an X-Request-Id gets one.
    pub generate_request_id: bool,
    /// X-Forwarded-Client-Cert headers are dropped.
    pub drop_forwarded_client_cert: bool,
    /// Decides in its place whether they stay.
    pub keep_client_cert: Option<std::sync::Arc<proxelo_snapshot::Expr>>,
    /// Changes to the request's headers before anything reads them.
    pub early_headers: std::sync::Arc<[proxelo_snapshot::HeaderOps]>,
    /// They become one of this proxy, by this name, and the client's identity.
    pub forwarded_client_cert_by: Option<std::sync::Arc<str>>,
    /// Whether the request is taken to be https, whatever the connection is.
    pub set_https: Option<bool>,
    /// Protocols the request may not switch to.
    pub refused_upgrades: std::sync::Arc<[Box<str>]>,
    /// `Expect: 100-continue` goes on to the upstream.
    pub forward_expect: bool,
    /// A 400 for a request read whole keeps the connection.
    pub keep_invalid: bool,
    /// Access logs that also get lines while the request runs, and when the
    /// next periodic one is due.
    pub event_logs: Vec<(u32, Option<tokio::time::Instant>)>,
    pub host_rules: proxelo_snapshot::HostRules,
    /// The snapshot answering the request, for its subrequests. `None`
    /// between requests and in the simulator.
    pub active: Option<std::sync::Arc<crate::Active>>,
    /// The response is a generated error page (nginx without
    /// `r->request_output`).
    pub paged: bool,
    /// Changes to the responses the proxy makes itself, once the site is
    /// known; not for subrequests.
    pub local_replies: Option<std::sync::Arc<proxelo_snapshot::LocalReplies>>,
    /// The Proxy-Status header of failed requests, likewise.
    pub proxy_status: Option<std::sync::Arc<proxelo_snapshot::ProxyStatus>>,
    /// The site's `envoy_failure_status`, likewise.
    pub envoy_failure_status: bool,
    /// Why the request failed, for that header.
    pub failure: Option<crate::proxy_status::Failure>,
    /// The response is not one for `LocalReplies::custom`: a filter gave it
    /// in place of an upstream's, or the request does not parse.
    pub no_custom: bool,
    /// The status before they changed it, 0 for none.
    pub local_from: u16,
    /// `$local_reply_body`.
    pub local_body: Vec<u8>,
    /// ssi variables and blocks of the main request, shared with its
    /// subrequests.
    pub ssi: Option<crate::ssi::SharedRef>,
    /// $pipe: the request's head was already read with the previous one.
    pub pipelined: bool,
    /// $request_completion: the response went out whole.
    pub complete: bool,
    /// The upstream response ended before its body did.
    pub cut_short: bool,
    /// The response head sent to the client, for `$sent_http_*`; empty
    /// until it went out, or when no template reads them.
    pub sent_head: Vec<u8>,
    /// The client's TCP socket, for `$tcpinfo_*`; set only when a template
    /// reads them. An HTTP/2 stream shares its connection's.
    pub tcp_sock: Option<std::sync::Arc<std::net::TcpStream>>,
}

/// Lowercases `raw` into `out` without the port and a trailing dot.
/// The port of a host[:port] (an IPv6 address in brackets), as nginx
/// keeps it for $request_port: 1-65535, otherwise none.
fn host_port(raw: &[u8]) -> Option<u16> {
    let after = if raw.first() == Some(&b'[') {
        &raw[raw.iter().position(|&c| c == b']')? + 1..]
    } else {
        &raw[raw.iter().position(|&c| c == b':').unwrap_or(raw.len())..]
    };
    let digits = after.strip_prefix(b":")?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut port = 0u16;
    for &d in digits {
        port = port.checked_mul(10)?.checked_add(u16::from(d - b'0'))?;
    }
    (port != 0).then_some(port)
}

/// `raw` as `rules` leave it for a client that connected to port `to`.
fn strip_host(raw: &[u8], rules: proxelo_snapshot::HostRules, to: u16) -> Vec<u8> {
    // The colon of a port; those within brackets are of an IPv6 address.
    let colon = raw
        .iter()
        .rposition(|&c| c == b':')
        .filter(|&i| !raw[i..].contains(&b']'));
    let (name, port) = raw.split_at(colon.unwrap_or(raw.len()));
    let strip_port = !port[port.len().min(1)..].is_empty()
        && port[1..].iter().all(u8::is_ascii_digit)
        && (rules.strip_port || rules.strip_matching_port && host_port(raw) == Some(to));
    let name = match name.strip_suffix(b".") {
        Some(n) if rules.strip_dot => n,
        _ => name,
    };
    let port = if strip_port { &b""[..] } else { port };
    [name, port].concat()
}

fn host_key(raw: &[u8], out: &mut Vec<u8>) {
    let end = if raw.first() == Some(&b'[') {
        raw.iter()
            .position(|&c| c == b']')
            .map_or(raw.len(), |i| i + 1)
    } else {
        raw.iter().position(|&c| c == b':').unwrap_or(raw.len())
    };
    let h = &raw[..end];
    let h = h.strip_suffix(b".").unwrap_or(h);
    out.clear();
    out.extend(h.iter().map(u8::to_ascii_lowercase));
}

/// The settings before a site is chosen, shared: an Http is large, and
/// each connection and HTTP/2 stream starts with it.
fn default_http() -> std::sync::Arc<Http> {
    static DEFAULT: std::sync::LazyLock<std::sync::Arc<Http>> =
        std::sync::LazyLock::new(|| std::sync::Arc::new(Http::default()));
    std::sync::Arc::clone(&DEFAULT)
}

// Empty lists shared by new exchanges: `Arc::from([])` allocates each time,
// and an HTTP/2 stream is a new exchange per request.
static NO_LOOKUPS: std::sync::LazyLock<std::sync::Arc<[proxelo_snapshot::Lookup]>> =
    std::sync::LazyLock::new(|| std::sync::Arc::from([]));
static NO_COMPRESSIONS: std::sync::LazyLock<std::sync::Arc<[proxelo_snapshot::Compression]>> =
    std::sync::LazyLock::new(|| std::sync::Arc::from([]));

/// Whether header names `a` and `b` are the same when `_` counts as `-`.
fn same_name(a: &[u8], b: &[u8]) -> bool {
    let dash = |c: u8| if c == b'_' { b'-' } else { c };
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(&a, &b)| dash(a).eq_ignore_ascii_case(&dash(b)))
}

impl Exchange {
    pub fn new(local: SocketAddr, peer: SocketAddr) -> Self {
        let now = Instant::now();
        Self {
            local,
            peer,
            conn_peer: peer,
            proxy: None,
            head: Vec::new(),
            req: Request::default(),
            host: Vec::new(),
            path: Vec::new(),
            args: Vec::new(),
            scratch: Vec::new(),
            tmpl: Vec::new(),
            caps: Captures::default(),
            uri_changed: false,
            error_paged: false,
            err_status: 0,
            paged_status: 0,
            as_get: false,
            tls: None,
            early_data: false,
            session: None,
            h2: false,
            h3: false,
            hq: false,
            started: now,
            requests: 0,
            conn_id: 0,
            request_id: [0; 32],
            request_id_set: false,
            trace: None,
            sent: Sent::default(),
            resp_extra: Vec::new(),
            no_server: false,
            sticky_cookie: Vec::new(),
            up_head: Vec::new(),
            sticky_id: Vec::new(),
            limited: false,
            global_limited: false,
            rate_headers: Vec::new(),
            rate_held: Vec::new(),
            auth_header: Vec::new(),
            auth_resp: Vec::new(),
            auth_names: Vec::new(),
            auth_out: Vec::new(),
            auth_out_names: Vec::new(),
            auth_out_site: (0, 0),
            denied: false,
            jwt: None,
            auth_user: Vec::new(),
            oidc_sub: Vec::new(),
            oidc_email: Vec::new(),
            bandwidth: None,
            admission: None,
            grpc_status: None,
            paced: 0,
            shared_request: Vec::new(),
            shared_response: Vec::new(),
            head_written: false,
            upstream_pace: proxelo_snapshot::Bandwidth { rate: 0, after: 0 },
            upstream_read: 0,
            upstream_since: now,
            lookups: std::sync::Arc::clone(&NO_LOOKUPS),
            lookup_vals: Vec::new(),
            lookup_buf: Vec::new(),
            lookup_src: Vec::new(),
            compressions: std::sync::Arc::clone(&NO_COMPRESSIONS),
            compression: None,
            vary: false,
            doc_root: Vec::new(),
            doc_alias: 0,
            unbuffered: false,
            ignore_abort: false,
            client_gone: false,
            force_ranges: false,
            spool: crate::conn::Spool::default(),
            early_body: None,
            script_name: Vec::new(),
            path_info: Vec::new(),
            body_len: None,
            body_received: 0,
            gw_caps: Captures::default(),
            proxy_host: Vec::new(),
            target_uri: Vec::new(),
            cache_status: b"",
            slice_range: Vec::new(),
            cache_cond: Vec::new(),
            as_get_upstream: false,
            drop_upstream_body: false,
            no_ranges: false,
            filter_failed: false,
            filter_close: false,
            alt_svc: Vec::new(),
            waf_rules: Vec::new(),
            filters: None,
            trailers: None,
            trailer_status: 0,
            pass_trailers: false,
            body_trailer: Vec::new(),
            up_trailers: Vec::new(),
            uid: crate::filter::Uid::default(),
            uid_lines: Vec::new(),
            cors: false,
            cors_lines: Vec::new(),
            err_lines: Vec::new(),
            expires_sent: false,
            listener: local,
            depth: 0,
            post: false,
            start: None,
            http: default_http(),
            server_name: Vec::new(),
            conn_started: now,
            keep_slashes: false,
            target_rules: proxelo_http1::TargetRules::default(),
            generate_request_id: false,
            drop_forwarded_client_cert: false,
            keep_client_cert: None,
            early_headers: std::sync::Arc::default(),
            forwarded_client_cert_by: None,
            set_https: None,
            refused_upgrades: std::sync::Arc::default(),
            forward_expect: false,
            keep_invalid: false,
            event_logs: Vec::new(),
            host_rules: proxelo_snapshot::HostRules::default(),
            active: None,
            paged: false,
            local_replies: None,
            proxy_status: None,
            envoy_failure_status: false,
            failure: None,
            no_custom: false,
            local_from: 0,
            local_body: Vec::new(),
            ssi: None,
            pipelined: false,
            complete: false,
            cut_short: false,
            sent_head: Vec::new(),
            tcp_sock: None,
        }
    }

    /// A subrequest (nginx `r != r->main`).
    pub fn is_sub(&self) -> bool {
        self.depth > 0
    }

    /// Whether the connection has TLS.
    pub fn https(&self) -> bool {
        self.tls.is_some()
    }

    /// Whether the scheme of the request is https: as the listener or site
    /// says, or else by the connection.
    pub fn https_scheme(&self) -> bool {
        self.set_https.unwrap_or(self.https())
    }

    /// Makes `host` the one the request is for.
    pub(crate) fn set_host(&mut self, host: &[u8]) {
        self.req
            .headers
            .retain(|h| h.kind != proxelo_http1::HeaderKind::Host);
        self.req.headers.push(&mut self.head, b"Host", host);
        let end = self.head.len();
        self.req.host = Some(proxelo_http1::Span::new(end - host.len(), end));
        host_key(host, &mut self.host);
    }

    /// The unique ID of this request, made from 16 random bytes like nginx.
    pub fn request_id(&mut self) -> &[u8; 32] {
        if !self.request_id_set {
            let mut raw = [0u8; 16];
            if openssl::rand::rand_bytes(&mut raw).is_err() {
                raw = (self.conn_id as u128 ^ (self.requests as u128) << 64).to_le_bytes();
            }
            for (i, b) in raw.iter().enumerate() {
                self.request_id[2 * i] = b"0123456789abcdef"[usize::from(b >> 4)];
                self.request_id[2 * i + 1] = b"0123456789abcdef"[usize::from(b & 15)];
            }
            self.request_id_set = true;
        }
        &self.request_id
    }

    /// What the Server header says; `None` when it is not sent.
    pub fn server_tokens(&self) -> Option<proxelo_snapshot::ServerTokens> {
        (!self.no_server).then_some(self.http.server_tokens)
    }

    /// Empties the extra response header lines down to the connection's.
    pub fn reset_extra(&mut self) {
        self.expires_sent = false;
        self.resp_extra.clear();
        self.resp_extra.extend_from_slice(&self.alt_svc);
        self.resp_extra.extend_from_slice(&self.uid_lines);
        self.resp_extra.extend_from_slice(&self.cors_lines);
        self.resp_extra.extend_from_slice(&self.auth_out);
        self.resp_extra.extend_from_slice(&self.err_lines);
    }

    /// Starts the request parsed into `req` from `head`: host, path and
    /// arguments. `Err` is the status to answer, 400 for a path that leaves
    /// the root.
    pub fn begin(&mut self) -> Result<(), u16> {
        self.caps.clear();
        self.request_id_set = false;
        self.trace = None;
        self.sent = Sent::default();
        self.cors = false;
        self.cors_lines.clear();
        self.auth_out.clear();
        self.auth_out_names.clear();
        self.auth_out_site = (0, 0);
        self.denied = false;
        self.no_server = false;
        self.reset_extra();
        self.sticky_cookie.clear();
        self.up_head.clear();
        self.complete = false;
        self.cut_short = false;
        self.sent_head.clear();
        self.sticky_id.clear();
        self.peer = self.conn_peer;
        self.limited = false;
        self.global_limited = false;
        self.rate_headers.clear();
        self.auth_header.clear();
        self.auth_resp.clear();
        self.auth_names.clear();
        self.jwt = None;
        self.auth_user.clear();
        self.oidc_sub.clear();
        self.oidc_email.clear();
        self.waf_rules.clear();
        self.filters = None;
        self.trailers = None;
        self.trailer_status = 0;
        self.pass_trailers = false;
        self.body_trailer.clear();
        self.up_trailers.clear();
        self.uid.reset();
        self.uid_lines.clear();
        self.err_lines.clear();
        self.bandwidth = None;
        self.admission = None;
        self.grpc_status = None;
        self.paced = 0;
        self.shared_request.clear();
        self.shared_response.clear();
        self.head_written = false;
        self.upstream_pace.rate = 0;
        self.lookup_vals.clear();
        self.lookup_vals.resize(self.lookups.len(), None);
        self.lookup_buf.clear();
        self.compression = None;
        self.vary = false;
        self.doc_root.clear();
        self.doc_alias = 0;
        self.unbuffered = false;
        self.ignore_abort = false;
        self.client_gone = false;
        self.force_ranges = false;
        self.spool.clear();
        self.early_body = None;
        self.script_name.clear();
        self.path_info.clear();
        self.body_len = None;
        self.body_received = 0;
        self.proxy_host.clear();
        self.target_uri.clear();
        self.cache_status = b"";
        self.slice_range.clear();
        self.uri_changed = false;
        self.error_paged = false;
        self.err_status = 0;
        self.paged_status = 0;
        self.as_get = false;
        self.drop_upstream_body = false;
        self.no_ranges = false;
        self.filter_failed = false;
        self.filter_close = false;
        self.paged = false;
        self.local_replies = None;
        self.proxy_status = None;
        self.envoy_failure_status = false;
        self.failure = None;
        self.no_custom = false;
        self.local_from = 0;
        if !self.is_sub() {
            self.ssi = None;
        }
        self.rewrite_host();
        match self.req.host {
            Some(h) => host_key(h.get(&self.head), &mut self.host),
            None => self.host.clear(),
        }
        self.rewrite_target()?;
        let bad_path = normalize_path_with(
            self.req.path.get(&self.head),
            &mut self.path,
            !self.keep_slashes,
        )
        .is_err();
        self.args.clear();
        let target = self.req.target.get(&self.head);
        if let Some(q) = target.iter().position(|&c| c == b'?') {
            self.args.extend_from_slice(&target[q + 1..]);
        }
        self.change_headers();
        self.add_request_id();
        self.set_client_cert();
        self.set_forwarded_proto();
        if bad_path { Err(400) } else { Ok(()) }
    }

    /// Applies the listener's early header changes. A new Host is also the
    /// host the request is for.
    fn change_headers(&mut self) {
        if self.early_headers.is_empty() || self.head.is_empty() {
            return;
        }
        let all = std::sync::Arc::clone(&self.early_headers);
        let mut lines = Vec::new();
        for ops in all.iter() {
            lines.clear();
            crate::headers::request(self, ops, None, &mut lines);
            let head = &self.head;
            self.req.headers.retain(|h| !ops.drops(h.name.get(head)));
            for line in lines.split(|&c| c == b'\n') {
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                let Some(colon) = line.iter().position(|&c| c == b':') else {
                    continue;
                };
                self.req
                    .headers
                    .push(&mut self.head, &line[..colon], &line[colon + 2..]);
            }
            // A lookup may have read what changed.
            self.lookup_vals.fill(None);
        }
        let host = self
            .req
            .headers
            .iter()
            .find(|h| h.kind == proxelo_http1::HeaderKind::Host)
            .map(|h| h.value);
        self.req.host = host;
        match host {
            Some(h) => host_key(h.get(&self.head), &mut self.host),
            None => self.host.clear(),
        }
    }

    /// Applies the host rules to the host and the Host header.
    fn rewrite_host(&mut self) {
        let Some(h) = self.req.host else { return };
        if self.host_rules == proxelo_snapshot::HostRules::default() {
            return;
        }
        let to = self.proxy.as_ref().map_or(self.local, |p| p.dst).port();
        let raw = h.get(&self.head);
        let host = strip_host(raw, self.host_rules, to);
        if host == raw {
            return;
        }
        let start = self.head.len();
        self.head.extend_from_slice(&host);
        let new = proxelo_http1::Span::new(start, self.head.len());
        self.req.host = Some(new);
        for h in self.req.headers.iter_mut() {
            if h.kind == proxelo_http1::HeaderKind::Host {
                h.value = new;
            }
        }
    }

    /// Drops the client's X-Forwarded-Client-Cert headers, or puts one of the
    /// connection's identity in their place.
    fn set_client_cert(&mut self) {
        const NAME: &[u8] = b"x-forwarded-client-cert";
        if self.forwarded_client_cert_by.is_none() && self.keeps_client_cert() {
            return;
        }
        // Also spelled with underscores: $http_* and CGI-style upstreams
        // cannot tell the two apart.
        let head = &self.head;
        self.req
            .headers
            .retain(|h| !same_name(NAME, h.name.get(head)));
        if let Some(by) = &self.forwarded_client_cert_by
            && !self.head.is_empty()
        {
            let id = self.proxy.as_ref().and_then(|p| p.identity.as_deref());
            let value = format!("By={by};URI={}", id.unwrap_or_default());
            self.req
                .headers
                .push(&mut self.head, NAME, value.as_bytes());
        }
    }

    fn keeps_client_cert(&self) -> bool {
        let Some(e) = &self.keep_client_cert else {
            return !self.drop_forwarded_client_cert;
        };
        let request_path = self.received_path();
        let auth = proxelo_snapshot::Auth {
            request_path: &request_path,
            ..crate::access::connection_auth(
                self,
                self.tls.as_ref().map_or(b"", |t| &t.server_name),
            )
        };
        e.eval_auth(self, &auth)
    }

    /// Has X-Forwarded-Proto tell the scheme the request is given.
    fn set_forwarded_proto(&mut self) {
        const NAME: &[u8] = b"x-forwarded-proto";
        let Some(https) = self.set_https else { return };
        if self.is_sub() || self.head.is_empty() {
            return;
        }
        let head = &self.head;
        self.req
            .headers
            .retain(|h| !same_name(NAME, h.name.get(head)));
        let scheme: &[u8] = if https { b"https" } else { b"http" };
        self.req.headers.push(&mut self.head, NAME, scheme);
    }

    /// Adds an X-Request-Id to a request without one: `$request_id` as a
    /// random UUID.
    fn add_request_id(&mut self) {
        if !self.generate_request_id
            || self.is_sub()
            || self.head.is_empty()
            || self.request_header(b"x-request-id").is_some()
        {
            return;
        }
        let mut id = *self.request_id();
        // Version 4, variant 1.
        id[12] = b'4';
        id[16] = b"89ab"[usize::from(id[16] & 3)];
        let id = [&id[..8], &id[8..12], &id[12..16], &id[16..20], &id[20..]].join(&b'-');
        self.req.headers.push(&mut self.head, b"x-request-id", &id);
    }

    /// Applies the target rules, for the upstream to get the path that was
    /// matched. The rewritten target is added to `head`. `Err(307)` carries
    /// its Location in `auth_header`.
    fn rewrite_target(&mut self) -> Result<(), u16> {
        let raw = self.req.path.get(&self.head);
        if self.target_rules == proxelo_http1::TargetRules::default() || !raw.starts_with(b"/") {
            return Ok(());
        }
        let mut path = Vec::with_capacity(raw.len());
        let redirect = proxelo_http1::normalize_target(raw, &mut path, self.target_rules)
            .map_err(|_| 400u16)?;
        if path == raw {
            return Ok(());
        }
        let (start, end) = (self.head.len(), path.len());
        let target = self.req.target.get(&self.head);
        if let Some(q) = target.iter().position(|&c| c == b'?') {
            path.extend_from_slice(&target[q..]);
        }
        if redirect {
            let grpc = self.request_header(b"content-type").is_some_and(|t| {
                t.strip_prefix(b"application/grpc")
                    .is_some_and(|rest| matches!(rest.first(), None | Some(b'+' | b';')))
            });
            if grpc {
                return Err(400);
            }
            self.auth_header.extend_from_slice(b"Location: ");
            // Two slashes in front would name another host.
            if matches!(path.get(1), Some(b'/' | b'\\')) {
                self.auth_header.extend_from_slice(b"/.");
            }
            crate::reply::push_header_value(&mut self.auth_header, &path);
            self.auth_header.extend_from_slice(b"\r\n");
            return Err(307);
        }
        self.head.extend_from_slice(&path);
        self.req.target = proxelo_http1::Span::new(start, self.head.len());
        self.req.path = proxelo_http1::Span::new(start, start + end);
        Ok(())
    }

    /// The normalized path as received, before any rewrite.
    pub fn received_path(&self) -> Vec<u8> {
        let mut out = Vec::new();
        // An invalid one was answered with 400 before.
        let _ = normalize_path_with(self.req.path.get(&self.head), &mut out, !self.keep_slashes);
        out
    }

    /// The host for site lookup, `None` when the request has none.
    /// $request_port: the port of the host the request names.
    pub fn request_port(&self) -> Option<u16> {
        host_port(self.req.host?.get(&self.head))
    }

    /// Where the client connected to: as its PROXY header says, else here.
    pub(crate) fn destination(&self) -> SocketAddr {
        self.proxy.as_ref().map_or(self.local, |h| h.dst)
    }

    /// The site for the request: by the destination in the connection's PROXY
    /// protocol header, or else by its host.
    pub fn site(&self, listener: &Listener) -> Result<Option<u32>, MatchError> {
        if let Some(h) = &self.proxy
            && let Some(site) = listener.destination_site(h.dst, h.source_namespace())
        {
            return Ok(Some(site));
        }
        listener.request_site(self.host())
    }

    pub fn host(&self) -> Option<&[u8]> {
        (!self.host.is_empty()).then_some(&self.host[..])
    }

    /// The status to send: the one an error page set, if any.
    pub fn status(&self, status: u16) -> u16 {
        if self.err_status != 0 {
            self.err_status
        } else {
            status
        }
    }

    /// The value of cookie `name` from the Cookie headers ($cookie_<name>).
    pub fn cookie(&self, name: &[u8]) -> Option<&[u8]> {
        self.req
            .headers
            .iter()
            .filter(|h| h.name.get(&self.head).eq_ignore_ascii_case(b"cookie"))
            .flat_map(|h| h.value.get(&self.head).split(|&c| c == b';'))
            .find_map(|pair| {
                let pair = pair.trim_ascii_start();
                let eq = pair.iter().position(|&c| c == b'=')?;
                (&pair[..eq] == name).then(|| pair[eq + 1..].trim_ascii_end())
            })
    }

    /// The value of `name` in the forward auth response ($auth_resp_<name>).
    pub fn auth_resp(&self, name: &[u8]) -> Option<&[u8]> {
        self.auth_resp
            .split(|&c| c == b'\n')
            .filter_map(|l| {
                let colon = l.iter().position(|&c| c == b':')?;
                Some((&l[..colon], l[colon + 1..].trim_ascii()))
            })
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    /// Whether the client's header `name` is one the forward auth decides.
    /// `_` counts as `-`, which CGI-style upstreams cannot tell apart.
    pub fn auth_owns(&self, name: &[u8]) -> bool {
        !self.auth_names.is_empty()
            && self
                .auth_names
                .split(|&c| c == b'\n')
                .any(|n| same_name(n, name))
    }

    /// Whether the CORS policy or the forward auth replaces the response's
    /// header `name`.
    pub fn replaces(&self, name: &[u8]) -> bool {
        (self.cors && crate::cors::owns(name))
            || (!self.auth_out_names.is_empty()
                && self
                    .auth_out_names
                    .split(|&c| c == b'\n')
                    .any(|n| n.eq_ignore_ascii_case(name)))
    }

    /// Header lines of the upstream response named `name`.
    fn up_headers<'a>(&'a self, name: &'a [u8]) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.up_head.split(|&c| c == b'\n').filter_map(move |l| {
            let colon = l.iter().position(|&c| c == b':')?;
            same_name(&l[..colon], name).then(|| l[colon + 1..].trim_ascii())
        })
    }

    /// `$upstream_http_<name>`: the upstream response's `name` headers,
    /// joined with ", " as nginx joins repeated headers.
    pub fn upstream_header(&self, name: &[u8], out: &mut Vec<u8>) -> bool {
        let mut found = false;
        for v in self.up_headers(name) {
            if found {
                out.extend_from_slice(b", ");
            }
            out.extend_from_slice(v);
            found = true;
        }
        found
    }

    /// `$sent_http_<name>`: the `name` headers of the response sent to the
    /// client, joined as [`Exchange::upstream_header`] joins them.
    pub fn sent_header(&self, name: &[u8], out: &mut Vec<u8>) -> bool {
        let mut found = false;
        // The status line first, then "name: value\r\n" lines.
        for l in self.sent_head.split(|&c| c == b'\n').skip(1) {
            let Some(colon) = l.iter().position(|&c| c == b':') else {
                continue;
            };
            if !same_name(&l[..colon], name) {
                continue;
            }
            if found {
                out.extend_from_slice(b", ");
            }
            out.extend_from_slice(l[colon + 1..].trim_ascii());
            found = true;
        }
        found
    }

    /// `$upstream_cookie_<name>`: the value the upstream response's first
    /// Set-Cookie for `name` gives, as nginx's parse_set_cookie_lines.
    pub fn upstream_cookie(&self, name: &[u8]) -> Option<&[u8]> {
        self.up_headers(b"set-cookie").find_map(|v| {
            let rest = v
                .get(..name.len())
                .filter(|n| n.eq_ignore_ascii_case(name) && v.len() > name.len())
                .map(|_| &v[name.len()..])?;
            let rest = rest
                .trim_ascii_start()
                .strip_prefix(b"=")?
                .trim_ascii_start();
            Some(&rest[..rest.iter().position(|&c| c == b';').unwrap_or(rest.len())])
        })
    }

    /// `$http_<name>`: the request's `name` headers, joined with ", ", or
    /// "; " for cookies. As in nginx, `_` in a header's name is what `-` is.
    pub fn header_variable(&self, name: &[u8], out: &mut Vec<u8>) -> bool {
        // The bridge to HTTP/1.1 adds "Connection: close"; HTTP/2 and HTTP/3
        // clients send no such header.
        let bridged = (self.h2 || self.h3 && !self.hq) && name == b"connection";
        let mut found = false;
        for h in self.req.headers.iter() {
            let v = h.value.get(&self.head);
            if !same_name(h.name.get(&self.head), name) || bridged && v == b"close" {
                continue;
            }
            if found {
                out.extend_from_slice(if name == b"cookie" { b"; " } else { b", " });
            }
            out.extend_from_slice(v);
            found = true;
        }
        found
    }

    pub fn request_header(&self, name: &[u8]) -> Option<&[u8]> {
        self.req
            .headers
            .iter()
            .find(|h| h.name.get(&self.head).eq_ignore_ascii_case(name))
            .map(|h| h.value.get(&self.head))
    }

    /// A Range or conditional request header as answered locally: never in
    /// a subrequest, which nginx's range and not_modified filters skip.
    pub(crate) fn main_header(&self, name: &[u8]) -> Option<&[u8]> {
        if self.is_sub() || (self.no_ranges && name == b"range") {
            None
        } else {
            self.request_header(name)
        }
    }

    /// Whether If-Modified-Since says a response last modified at
    /// `modified` (an HTTP date) is unchanged, under if_modified_since.
    pub(crate) fn unmodified_since(&self, modified: &[u8]) -> bool {
        let Some(since) = self.main_header(b"if-modified-since") else {
            return false;
        };
        match self.http.if_modified_since {
            IfModifiedSince::Off => false,
            IfModifiedSince::Exact => since == modified,
            IfModifiedSince::Before => {
                let secs = |v: &[u8]| {
                    std::str::from_utf8(v)
                        .ok()
                        .and_then(crate::compress::httpdate_secs)
                };
                matches!((secs(modified), secs(since)), (Some(m), Some(s)) if m <= s)
            }
        }
    }

    /// The browser the User-Agent names, as far as nginx tells them apart.
    pub(crate) fn browser(&self) -> Browser {
        let Some(ua) = self.request_header(b"user-agent") else {
            return Browser::Other;
        };
        let find = |needle: &[u8]| ua.windows(needle.len()).position(|w| w == needle);
        if find(b"Opera").is_some() {
            return Browser::Other;
        }
        // nginx needs three bytes after "MSIE ".
        if let Some(i) = find(b"MSIE ").filter(|&i| i + 7 < ua.len()) {
            let v = &ua[i + 5..];
            let msie6 = v.get(1) == Some(&b'.')
                && match v.first() {
                    Some(b'4' | b'5') => true,
                    Some(b'6') => !v[3..].windows(3).any(|w| w == b"SV1"),
                    _ => false,
                };
            return if msie6 { Browser::Msie6 } else { Browser::Msie };
        }
        if find(b"Gecko/").is_some() {
            Browser::Other
        } else if find(b"Chrome/").is_some() {
            Browser::Chrome
        } else if find(b"Safari/").is_some() && find(b"Mac OS X").is_some() {
            Browser::Safari
        } else {
            Browser::Other
        }
    }

    /// The answer so far, for expressions; `event` is why they run.
    pub(crate) fn answer(&self, code: u16, event: &'static str) -> proxelo_snapshot::Response {
        proxelo_snapshot::Response {
            code,
            size: self.sent.body_bytes,
            duration_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            grpc_status: self.grpc_status.flatten(),
            event,
            flag: self.failure.map_or("", |f| f.flag()),
            headers: Default::default(),
        }
    }

    /// Whether the connection may stay open after this response: the
    /// request allows it, and the route's keepalive settings do too.
    pub(crate) fn keeps_alive(&self) -> bool {
        if !self.req.keep_alive {
            return false;
        }
        let h = &self.http;
        if h.keepalive_timeout.is_none()
            || self.requests >= h.keepalive_requests
            || self.conn_started.elapsed() > h.keepalive_time
        {
            return false;
        }
        match self.browser() {
            Browser::Msie6 => !(h.keepalive_disable.msie6 && self.req.method == Method::Post),
            Browser::Safari => !h.keepalive_disable.safari,
            _ => true,
        }
    }

    /// The host of a Location the proxy makes itself: the site's first
    /// name with server_name_in_redirect, else the request's.
    pub(crate) fn redirect_host(&self) -> &[u8] {
        if self.http.server_name_in_redirect && !self.server_name.is_empty() {
            &self.server_name
        } else {
            &self.host
        }
    }
}

/// What nginx's `ngx_http_process_user_agent` tells apart, as far as the
/// core settings care.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Browser {
    Msie,
    Msie6,
    Chrome,
    Safari,
    Other,
}

impl Facts for Exchange {
    fn method(&self) -> &[u8] {
        if self.as_get {
            b"GET"
        } else {
            self.req.method_span.get(&self.head)
        }
    }

    fn path(&self) -> &[u8] {
        &self.path
    }

    fn uri(&self) -> &[u8] {
        self.req.target.get(&self.head)
    }

    fn args(&self) -> &[u8] {
        &self.args
    }

    fn host(&self) -> &[u8] {
        &self.host
    }

    fn scheme(&self) -> &[u8] {
        if self.https_scheme() {
            b"https"
        } else {
            b"http"
        }
    }

    fn remote_addr(&self) -> IpAddr {
        self.peer.ip()
    }

    fn find_header(&self, f: &mut dyn FnMut(&[u8], &[u8]) -> bool) -> bool {
        self.req
            .headers
            .iter()
            .any(|h| f(h.name.get(&self.head), h.value.get(&self.head)))
    }
}

/// HEAD keeps its method through an error page; anything else becomes GET.
pub(crate) fn to_get(x: &mut Exchange) {
    if x.req.method != Method::Head {
        x.req.method = Method::Get;
        x.as_get = true;
    }
}

#[cfg(test)]
mod tests {
    use proxelo_snapshot::HostRules;

    use super::*;

    #[test]
    fn host_ports() {
        for (raw, want) in [
            (&b"example.com"[..], None),
            (b"example.com:8080", Some(8080)),
            (b"example.com:", None),
            (b"example.com:0", None),
            (b"example.com:65535", Some(65535)),
            (b"example.com:65536", None),
            (b"example.com:080", Some(80)),
            (b"example.com:0000443", Some(443)),
            (b"example.com:12a", None),
            (b"[::1]", None),
            (b"[::1]:443", Some(443)),
        ] {
            assert_eq!(host_port(raw), want, "{}", String::from_utf8_lossy(raw));
        }
    }

    #[test]
    fn stripped_hosts() {
        let rules = |strip_dot, strip_port, strip_matching_port| proxelo_snapshot::HostRules {
            strip_dot,
            strip_port,
            strip_matching_port,
        };
        let (dot, any, same) = (
            rules(true, false, false),
            rules(false, true, false),
            rules(false, false, true),
        );
        for (raw, rules, want) in [
            ("a.b.", dot, "a.b"),
            ("a.b.:80", dot, "a.b:80"),
            ("a.b:80", dot, "a.b:80"),
            ("[::1]:80", dot, "[::1]:80"),
            ("a:80", any, "a"),
            ("a.:81", any, "a."),
            ("a", any, "a"),
            ("a:", any, "a:"),
            ("a:x", any, "a:x"),
            ("[::1]", any, "[::1]"),
            ("[::1]:81", any, "[::1]"),
            ("a:80", same, "a"),
            ("a:81", same, "a:81"),
            (
                "a.:80",
                HostRules {
                    strip_dot: true,
                    ..same
                },
                "a",
            ),
            ("", rules(true, true, false), ""),
        ] {
            let got = strip_host(raw.as_bytes(), rules, 80);
            assert_eq!(String::from_utf8_lossy(&got), want, "{raw} {rules:?}");
        }
    }

    #[test]
    fn host_keys() {
        let mut out = Vec::new();
        for (raw, want) in [
            (&b"Example.COM"[..], &b"example.com"[..]),
            (b"example.com:8080", b"example.com"),
            (b"example.com.", b"example.com"),
            (b"[::1]:80", b"[::1]"),
        ] {
            host_key(raw, &mut out);
            assert_eq!(out, want);
        }
    }

    #[test]
    fn upstream_headers_and_cookies() {
        let a: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let mut x = Exchange::new(a, a);
        x.up_head.extend_from_slice(
            b"X-Id: 1\nSet-Cookie: sidx=no\nset-cookie:  SID =  v1 ; Path=/\n\
              Set-Cookie: sid=v2\nx-id: 2\nSet-Cookie: bad\n",
        );
        let mut out = Vec::new();
        assert!(x.upstream_header(b"x-id", &mut out));
        assert_eq!(out, b"1, 2");
        assert!(!x.upstream_header(b"x-none", &mut out));
        // The first Set-Cookie for the name; the value runs to ';' as in
        // nginx, keeping trailing spaces.
        assert_eq!(x.upstream_cookie(b"sid"), Some(&b"v1 "[..]));
        assert_eq!(x.upstream_cookie(b"bad"), None);
        x.up_head = b"Set-Cookie: k=val; Path=/\n".to_vec();
        assert_eq!(x.upstream_cookie(b"k"), Some(&b"val"[..]));
        assert_eq!(x.upstream_cookie(b"none"), None);
        x.up_head = b"X_Y: 1\n".to_vec();
        out.clear();
        assert!(x.upstream_header(b"x-y", &mut out));
        assert_eq!(out, b"1");
    }
}
