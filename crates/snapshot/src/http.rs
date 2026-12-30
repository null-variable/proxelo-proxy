//! nginx core settings resolved per listener ([`RequestHead`]) and per
//! request ([`Http`]), with nginx's defaults filled in for unset fields.

use std::sync::Arc;
use std::time::Duration;

use proxelo_api::snapshot::v1 as ir;

use crate::runtime::{HeaderOps, MatchError, Pattern};
use crate::template::Template;

/// How a request head is read before a site is known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestHead {
    /// First read buffer (client_header_buffer_size).
    pub buffer_size: usize,
    /// Head size at most (large_client_header_buffers number × size).
    pub max_size: usize,
    /// One line at most (large_client_header_buffers size).
    pub line_size: usize,
    /// Header lines at most (max_headers).
    pub max_headers: usize,
    /// client_header_timeout.
    pub timeout: Duration,
    /// underscores_in_headers.
    pub underscores: bool,
    /// Names may be any token but for underscores.
    pub token_names: bool,
    /// ignore_invalid_headers off.
    pub strict_names: bool,
    /// merge_slashes off.
    pub keep_slashes: bool,
    /// The request target itself has dot segments resolved, as in Envoy.
    pub normalize_path: bool,
    /// Runs of slashes in the request target become one.
    pub merge_target_slashes: bool,
    /// %2F and %5C in the request target are decoded first.
    pub unescape_slashes: bool,
    /// A request that had any is redirected to the result.
    pub redirect_unescaped_slashes: bool,
    /// A request target with any gets 400.
    pub reject_escaped_slashes: bool,
    /// A request without an X-Request-Id gets one.
    pub generate_request_id: bool,
    /// X-Forwarded-Client-Cert headers of the client are dropped.
    pub drop_forwarded_client_cert: bool,
    /// Decides in its place whether they stay.
    pub keep_client_cert: Option<Arc<crate::cond::Expr>>,
    /// They become one of this proxy, by this name, and the client's identity.
    pub forwarded_client_cert_by: Option<Arc<str>>,
    /// Whether requests are taken to be https, whatever the connection is.
    pub https: Option<bool>,
    /// Changes to the headers, in order, before anything reads them.
    pub early_headers: Arc<[HeaderOps]>,
    /// A chunked request may have a Content-Length too, which is dropped.
    pub chunked_length: bool,
    /// Protocols requests may not switch to.
    pub refused_upgrades: Arc<[Box<str>]>,
    /// `Expect: 100-continue` goes on to the upstream.
    pub forward_expect: bool,
    /// Ports of the PROXY protocol destination that tell the scheme.
    pub https_ports: Arc<[u32]>,
    pub http_ports: Arc<[u32]>,
    /// A 400 for a request read whole keeps the connection.
    pub keep_invalid: bool,
    pub http2: Http2Settings,
    pub host: HostRules,
    /// From the end of the head to the end of the body at most.
    pub request_timeout: Option<Duration>,
}

/// How the Host is rewritten before anything reads it, as in Envoy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostRules {
    /// Without a dot at the end of the name.
    pub strip_dot: bool,
    /// Without a port.
    pub strip_port: bool,
    /// Without the port the client connected to.
    pub strip_matching_port: bool,
}

/// How the HTTP/2 connections of clients run; `None` keeps the default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Http2Settings {
    pub max_streams: Option<u32>,
    pub stream_window: Option<u32>,
    pub connection_window: Option<u32>,
    /// How often a PING goes out, and how long its answer may take.
    pub ping: Option<(Duration, Duration)>,
}

impl Http2Settings {
    fn build(h: Option<&ir::Http2Settings>) -> Self {
        let Some(h) = h else { return Self::default() };
        let some = |v: u32| (v != 0).then_some(v);
        // What HTTP/2 allows.
        let window = |v: u32| some(v).map(|v| v.clamp(65_535, i32::MAX as u32));
        Self {
            max_streams: some(h.max_concurrent_streams),
            stream_window: window(h.stream_window),
            connection_window: window(h.connection_window),
            ping: some(h.ping_interval_ms).map(|i| {
                (
                    Duration::from_millis(i.into()),
                    millis(h.ping_timeout_ms, Duration::from_secs(20)),
                )
            }),
        }
    }
}

impl Default for RequestHead {
    fn default() -> Self {
        Self {
            buffer_size: 1024,
            max_size: 4 * 8 * 1024,
            line_size: 8 * 1024,
            max_headers: 1000,
            timeout: Duration::from_secs(60),
            underscores: false,
            token_names: false,
            strict_names: false,
            keep_slashes: false,
            normalize_path: false,
            merge_target_slashes: false,
            unescape_slashes: false,
            redirect_unescaped_slashes: false,
            reject_escaped_slashes: false,
            generate_request_id: false,
            drop_forwarded_client_cert: false,
            keep_client_cert: None,
            forwarded_client_cert_by: None,
            https: None,
            early_headers: Arc::default(),
            chunked_length: false,
            refused_upgrades: Arc::default(),
            forward_expect: false,
            https_ports: Arc::default(),
            http_ports: Arc::default(),
            keep_invalid: false,
            http2: Http2Settings::default(),
            host: HostRules::default(),
            request_timeout: None,
        }
    }
}

impl RequestHead {
    pub fn build(h: Option<&ir::RequestHead>) -> Self {
        let d = Self::default();
        let Some(h) = h else {
            return d;
        };
        let or = |v: u32, d: usize| if v == 0 { d } else { v as usize };
        Self {
            buffer_size: or(h.buffer_size, d.buffer_size),
            max_size: or(h.max_size, d.max_size),
            line_size: or(h.line_size, d.line_size),
            max_headers: or(h.max_headers, d.max_headers),
            timeout: millis(h.timeout_ms, d.timeout),
            underscores: h.underscores,
            token_names: h.token_names,
            strict_names: h.strict_names,
            keep_slashes: h.keep_slashes,
            normalize_path: h.normalize_path,
            merge_target_slashes: h.merge_target_slashes,
            unescape_slashes: h.unescape_slashes,
            redirect_unescaped_slashes: h.redirect_unescaped_slashes,
            reject_escaped_slashes: h.reject_escaped_slashes,
            generate_request_id: h.generate_request_id,
            drop_forwarded_client_cert: h.drop_forwarded_client_cert,
            forwarded_client_cert_by: (!h.forwarded_client_cert_by.is_empty())
                .then(|| h.forwarded_client_cert_by.as_str().into()),
            https: match h.scheme.as_str() {
                "http" => Some(false),
                "https" => Some(true),
                _ => None,
            },
            chunked_length: h.allow_chunked_length,
            refused_upgrades: h
                .refused_upgrades
                .iter()
                .map(|u| u.as_str().into())
                .collect(),
            forward_expect: h.forward_expect,
            https_ports: h.https_ports.as_slice().into(),
            http_ports: h.http_ports.as_slice().into(),
            keep_invalid: h.keep_invalid,
            http2: Http2Settings::build(h.http2.as_ref()),
            // These can fail to build: see `runtime::request_head`.
            early_headers: Arc::default(),
            keep_client_cert: None,
            host: HostRules {
                strip_dot: h.strip_host_dot,
                strip_port: h.strip_host_port,
                strip_matching_port: h.strip_matching_host_port,
            },
            request_timeout: (h.request_timeout_ms != 0)
                .then(|| Duration::from_millis(h.request_timeout_ms.into())),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerTokens {
    /// `proxelo/<version>`.
    On,
    /// `proxelo`.
    Off,
    /// `proxelo/<version>`, as nginx without a build name.
    Build,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IfModifiedSince {
    Off,
    Exact,
    Before,
}

/// Browsers that lose keepalive (keepalive_disable).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeepaliveDisable {
    pub msie6: bool,
    pub safari: bool,
}

/// Core settings of the route or site answering a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Http {
    /// client_max_body_size; `u64::MAX` is unlimited.
    pub max_body: u64,
    pub body_timeout: Duration,
    pub send_timeout: Duration,
    /// `send_timeout` once the whole response of the upstream is there.
    pub flush_timeout: Duration,
    /// Idle time before the next request; `None` closes after the response
    /// (keepalive_timeout 0).
    pub keepalive_timeout: Option<Duration>,
    /// Keep-Alive: timeout=N seconds, when set.
    pub keepalive_header: Option<u32>,
    pub keepalive_requests: u64,
    pub keepalive_time: Duration,
    pub keepalive_disable: KeepaliveDisable,
    pub server_tokens: ServerTokens,
    pub port_in_redirect: bool,
    pub server_name_in_redirect: bool,
    pub absolute_redirect: bool,
    pub msie_padding: bool,
    /// A 301 or 302 to MSIE is a 200 page with a Refresh meta tag.
    pub msie_refresh: bool,
    pub etag: bool,
    pub if_modified_since: IfModifiedSince,
    /// Ranges at most; 0 disables ranges. `None` leaves the codec's limit.
    pub max_ranges: Option<u32>,
    pub default_type: Box<[u8]>,
    /// Extension to type, lowercase extensions, sorted for lookup.
    pub types: Box<[TypeEntry]>,
    pub types_only: bool,
    pub recursive_error_pages: bool,
    pub expires: Expires,
    pub lingering_close: LingeringClose,
    pub lingering_time: Duration,
    pub lingering_timeout: Duration,
    /// Closes connections the client timed out on, and return 444, with a
    /// reset (SO_LINGER 0).
    pub reset_timedout_connection: bool,
    /// An idle keepalive connection stays at least this long after a
    /// response, even while draining.
    pub keepalive_min_timeout: Duration,
    /// valid_referers; `None`: every request is valid.
    pub referers: Option<Arc<Referers>>,
    /// disable_symlinks; `None`: links are followed.
    pub symlinks: Option<Symlinks>,
    /// secure_link; `None`: `$secure_link` is empty.
    pub secure_link: Option<Arc<SecureLink>>,
    /// client_body_in_file_only.
    pub body_in_file: BodyInFile,
    /// early_hints: an upstream 103 goes on to the client when any
    /// expands to neither empty nor "0".
    pub early_hints: Box<[Template]>,
    /// modern_browser and ancient_browser.
    pub browsers: Arc<Browsers>,
}

/// nginx's browser module: whether a User-Agent is modern or ancient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Browsers {
    /// In nginx's order (Opera first, as its User-Agent may name MSIE), as
    /// (offset the search starts at, what to find, then the version).
    modern: Box<[(usize, &'static [u8], u32)]>,
    modern_unlisted: bool,
    ancient: Box<[Box<[u8]>]>,
    netscape4: bool,
    pub modern_value: Box<[u8]>,
    pub ancient_value: Box<[u8]>,
}

impl Default for Browsers {
    fn default() -> Self {
        Browsers {
            modern: Box::default(),
            modern_unlisted: false,
            ancient: Box::default(),
            netscape4: false,
            modern_value: b"1".as_slice().into(),
            ancient_value: b"1".as_slice().into(),
        }
    }
}

/// Where nginx looks for each browser's version: skip, then find.
const MASKS: [(usize, &[u8]); 5] = [
    (0, b"Opera"),
    (b"Mozilla/4.0 (compatible; ".len(), b"MSIE "),
    (b"Mozilla/5.0 (".len(), b"rv:"),
    (b"Mozilla/5.0 (".len(), b"Safari/"),
    (b"Mozilla/5.0 (compatible; ".len(), b"Konqueror/"),
];

impl Browsers {
    fn build(b: &ir::Browsers) -> Result<Self, (&'static str, String)> {
        let mut modern = Vec::with_capacity(b.modern.len() + 1);
        for m in &b.modern {
            let slot = match m.name() {
                ir::modern_browser::Name::Unspecified => {
                    return Err(("browsers.modern.name", "missing".into()));
                }
                ir::modern_browser::Name::Opera => 0,
                ir::modern_browser::Name::Msie => 1,
                ir::modern_browser::Name::Gecko => 2,
                ir::modern_browser::Name::Safari => 3,
                ir::modern_browser::Name::Konqueror => 4,
            };
            modern.push((slot, m.version));
        }
        // Opera may name MSIE: unlisted, it is never modern by version.
        if !modern.is_empty() && !modern.iter().any(|m| m.0 == 0) {
            modern.push((0, 4_001_000_000));
        }
        modern.sort_by_key(|m| m.0);
        Ok(Browsers {
            modern: modern
                .into_iter()
                .map(|(slot, v)| (MASKS[slot].0, MASKS[slot].1, v))
                .collect(),
            modern_unlisted: b.modern_unlisted,
            ancient: b.ancient.iter().map(|a| a.as_bytes().into()).collect(),
            netscape4: b.netscape4,
            modern_value: b.modern_value.as_deref().unwrap_or("1").as_bytes().into(),
            ancient_value: b.ancient_value.as_deref().unwrap_or("1").as_bytes().into(),
        })
    }

    /// Whether `ua` is a modern browser, as nginx's ngx_http_browser.
    pub fn modern(&self, ua: Option<&[u8]>) -> bool {
        let Some(ua) = ua else {
            return self.modern_unlisted;
        };
        // strstr: an empty needle is found at the start.
        let find = |from: &[u8], needle: &[u8]| {
            needle.is_empty() || from.windows(needle.len()).any(|w| w == needle)
        };
        let at = |from: &[u8], needle: &[u8]| from.windows(needle.len()).position(|w| w == needle);
        if !self.modern.is_empty() {
            for &(skip, name, version) in self.modern.iter() {
                let Some(from) = ua.get(skip..) else {
                    continue;
                };
                let Some(at) = at(from, name) else {
                    continue;
                };
                let rest = &from[at..];
                // Opera's mask adds "Opera " though it finds "Opera".
                let add = if skip == 0 { 6 } else { name.len() };
                let Some(digits) = rest.get(add..).filter(|d| !d.is_empty()) else {
                    continue;
                };
                // nginx's ngx_uint_t arithmetic.
                let mut sum: u64 = 0;
                let mut part: u64 = 0;
                let mut scale: u64 = 1_000_000;
                for &c in digits {
                    match c {
                        b'0'..=b'9' => {
                            part = part.wrapping_mul(10).wrapping_add(u64::from(c - b'0'))
                        }
                        b'.' => {
                            sum = sum.wrapping_add(part.wrapping_mul(scale));
                            if sum > u64::from(version) {
                                return true;
                            }
                            part = 0;
                            scale /= 100;
                        }
                        _ => break,
                    }
                }
                sum = sum.wrapping_add(part.wrapping_mul(scale));
                return sum >= u64::from(version);
            }
        }
        if self.netscape4
            && ua.len() > b"Mozilla/4.72 ".len()
            && ua.starts_with(b"Mozilla/")
            && (b'1'..=b'4').contains(&ua[8])
        {
            return false;
        }
        if self.ancient.iter().any(|a| find(ua, a)) {
            return false;
        }
        self.modern_unlisted
    }
}

/// nginx client_body_in_file_only: proxied request bodies go to a named
/// file, `$request_body_file`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BodyInFile {
    #[default]
    Off,
    /// The file stays after the request.
    On,
    /// The file is removed when the request ends.
    Clean,
}

/// nginx secure_link: `secret` (secure_link_secret) or `link` and `md5`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecureLink {
    /// The URI is /<md5 hex>/<part>, the hex being MD5(part + secret).
    Secret(Box<[u8]>),
    /// `link` is "<base64url MD5>[,<expires>]", the hash being MD5(`md5`).
    Md5 { link: Template, md5: Template },
}

/// nginx disable_symlinks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symlinks {
    /// Links whose owner is their target's are allowed (if_not_owner).
    pub if_not_owner: bool,
    /// The unchecked leading part of the path (from=), if any.
    pub from: Option<Template>,
}

/// nginx valid_referers.
#[derive(Debug)]
pub struct Referers {
    none: bool,
    blocked: bool,
    /// Exact lowercase hosts.
    exact: Box<[RefererHost]>,
    /// `*.example.com` and `.example.com` as ".example.com", longest
    /// first.
    head: Box<[RefererHost]>,
    /// `www.example.*` as "www.example.", longest first.
    tail: Box<[RefererHost]>,
    regex: Box<[Pattern]>,
    host_regex: Box<[Pattern]>,
}

/// A valid_referers host entry.
#[derive(Debug)]
struct RefererHost {
    name: Box<[u8]>,
    /// The bare name after the dot matches too (`.example.com`).
    bare: bool,
    /// Path prefix the Referer must have; empty: any.
    path: Box<[u8]>,
}

impl PartialEq for Referers {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for Referers {}

impl Referers {
    pub fn build(r: &ir::Referers) -> Result<Self, String> {
        let (mut exact, mut head, mut tail) = (Vec::new(), Vec::new(), Vec::new());
        let mut seen = std::collections::HashSet::new();
        for h in &r.hosts {
            let (name, path) = match h.find('/') {
                Some(i) => h.split_at(i),
                None => (h.as_str(), ""),
            };
            let name = name.to_ascii_lowercase();
            if name.is_empty() || name.contains(':') {
                return Err(format!("invalid host {h:?}"));
            }
            // nginx: "conflicting parameter", whatever the paths.
            if !seen.insert(name.clone()) {
                return Err(format!("repeated host {h:?}"));
            }
            let entry = |name: String, bare| RefererHost {
                name: name.into_bytes().into(),
                bare,
                path: path.as_bytes().into(),
            };
            if let Some(rest) = name.strip_prefix("*.") {
                head.push(entry(format!(".{rest}"), false));
            } else if let Some(rest) = name.strip_prefix('.') {
                head.push(entry(format!(".{rest}"), true));
            } else if let Some(rest) = name.strip_suffix(".*") {
                tail.push(entry(format!("{rest}."), false));
            } else if name.contains('*') {
                return Err(format!("invalid wildcard {h:?}"));
            } else {
                exact.push(entry(name, false));
            }
        }
        if (r.none || r.blocked)
            && exact.is_empty()
            && head.is_empty()
            && tail.is_empty()
            && r.regex.is_empty()
            && r.host_regex.is_empty()
        {
            return Err("none or blocked needs a valid referer".into());
        }
        head.sort_by_key(|e| std::cmp::Reverse(e.name.len()));
        tail.sort_by_key(|e| std::cmp::Reverse(e.name.len()));
        let pats = |v: &[String], caseless| {
            v.iter()
                .map(|p| Pattern::new(p, caseless))
                .collect::<Result<Box<[_]>, _>>()
        };
        Ok(Self {
            none: r.none,
            blocked: r.blocked,
            exact: exact.into(),
            head: head.into(),
            tail: tail.into(),
            regex: pats(&r.regex, true)?,
            host_regex: pats(&r.host_regex, false)?,
        })
    }

    /// `$invalid_referer`: whether `referer` (the header, if sent) is not
    /// one of the valid ones.
    pub fn invalid(&self, referer: Option<&[u8]>) -> Result<bool, MatchError> {
        let Some(r) = referer else {
            return Ok(!self.none);
        };
        let rest = if r.len() < "http://i.ru".len() {
            None
        } else if r[..7].eq_ignore_ascii_case(b"http://") {
            Some(&r[7..])
        } else if r[..8].eq_ignore_ascii_case(b"https://") {
            Some(&r[8..])
        } else {
            None
        };
        let Some(rest) = rest else {
            return Ok(!self.blocked);
        };
        let end = rest
            .iter()
            .position(|&c| c == b'/' || c == b':')
            .unwrap_or(rest.len());
        // nginx copies at most 256 bytes of host.
        if end > 256 {
            return Ok(true);
        }
        let host = rest[..end].to_ascii_lowercase();
        if let Some(prefix) = self.find(&host) {
            let path = &rest[end..];
            let path = &path[path.iter().position(|&c| c == b'/').unwrap_or(path.len())..];
            return Ok(!path.starts_with(prefix));
        }
        for p in &self.host_regex {
            if p.is_match(&host)? {
                return Ok(false);
            }
        }
        for p in &self.regex {
            if p.is_match(rest)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The path prefix of the entry `host` matches: exact, then the
    /// longest `*.` / `.` wildcard, then the longest `.*` one.
    fn find(&self, host: &[u8]) -> Option<&[u8]> {
        let suffix = |e: &&RefererHost| {
            host.len() > e.name.len() && host.ends_with(&e.name) || e.bare && host == &e.name[1..]
        };
        let prefix = |e: &&RefererHost| host.len() > e.name.len() && host.starts_with(&e.name);
        self.exact
            .iter()
            .find(|e| *e.name == *host)
            .or_else(|| self.head.iter().find(suffix))
            .or_else(|| self.tail.iter().find(prefix))
            .map(|e| &*e.path)
    }
}

/// nginx lingering_close.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LingeringClose {
    /// When the request body was not read in full or more data is waiting.
    #[default]
    On,
    Always,
    Off,
}

/// nginx expires: Expires and Cache-Control on success and redirect
/// responses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Expires {
    #[default]
    Off,
    Set(ExpiresTime),
    /// A value with variables, parsed for each response; `modified` is the
    /// "modified" prefix. A value that does not parse sends nothing.
    Dynamic {
        modified: bool,
        value: Template,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpiresTime {
    /// Expires in 1970, Cache-Control no-cache.
    Epoch,
    /// Expires in 2037, Cache-Control ten years.
    Max,
    /// Seconds after the response; negative means in the past.
    Access(i64),
    /// Seconds after Last-Modified, or after the response without one.
    Modified(i64),
    /// The next local time of day this many seconds after midnight.
    Daily(i64),
}

impl ExpiresTime {
    /// Parses an nginx expires time (`ngx_http_parse_expires`); `None` is
    /// off. After "modified" only an offset is allowed.
    pub fn parse(v: &str, modified: bool) -> Result<Option<Self>, &'static str> {
        if !modified {
            match v {
                "epoch" => return Ok(Some(Self::Epoch)),
                "max" => return Ok(Some(Self::Max)),
                "off" => return Ok(None),
                _ => {}
            }
        }
        let (daily, minus, rest) = match v.as_bytes().first() {
            Some(b'@') if modified => {
                return Err("daily time cannot be used with \"modified\"");
            }
            Some(b'@') => (true, false, &v[1..]),
            Some(b'+') => (false, false, &v[1..]),
            Some(b'-') => (false, true, &v[1..]),
            _ => (false, false, v),
        };
        let mut t = parse_secs(rest).ok_or("invalid value")?;
        if daily {
            if t > 24 * 60 * 60 {
                return Err("daily time value must be less than 24 hours");
            }
            return Ok(Some(Self::Daily(t)));
        }
        if minus {
            t = -t;
        }
        Ok(Some(if modified {
            Self::Modified(t)
        } else {
            Self::Access(t)
        }))
    }
}

impl Expires {
    /// The runtime form of an expires setting such as "modified 1d"; a
    /// value with `$` is parsed per response.
    pub fn build(v: &str, lookups: &[Box<str>]) -> Result<Self, String> {
        if v.is_empty() {
            return Ok(Self::Off);
        }
        let (modified, value) = match v.strip_prefix("modified ") {
            Some(rest) => (true, rest),
            None => (false, v),
        };
        if value.contains('$') {
            return Ok(Self::Dynamic {
                modified,
                value: Template::parse_in(value, lookups)?,
            });
        }
        Ok(ExpiresTime::parse(value, modified)?.map_or(Self::Off, Self::Set))
    }
}

/// Seconds in nginx time syntax such as "1d 12h", "30m" or "90"
/// (`ngx_parse_time` with seconds): units y, M, w, d, h, m and s in that
/// order, each at most once; a bare number is seconds.
fn parse_secs(v: &str) -> Option<i64> {
    // Units from largest, by the order nginx requires.
    const UNITS: [(u8, i64); 7] = [
        (b'y', 365 * 86_400),
        (b'M', 30 * 86_400),
        (b'w', 7 * 86_400),
        (b'd', 86_400),
        (b'h', 3_600),
        (b'm', 60),
        (b's', 1),
    ];
    let b = v.as_bytes();
    let (mut total, mut value) = (0i64, 0i64);
    // Index into UNITS of the last unit; 7 after a space (nothing may follow
    // but a number).
    let mut step: Option<usize> = None;
    let mut valid = false;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        i += 1;
        if c.is_ascii_digit() {
            value = value.checked_mul(10)?.checked_add(i64::from(c - b'0'))?;
            valid = true;
            continue;
        }
        let (at, scale) = if c == b' ' {
            if step.is_some_and(|s| s >= 6) {
                return None;
            }
            (7, 1)
        } else {
            // "ms" is not allowed for seconds.
            if c == b'm' && b.get(i) == Some(&b's') {
                return None;
            }
            let at = UNITS.iter().position(|&(u, _)| u == c)?;
            if step.is_some_and(|s| s >= at) {
                return None;
            }
            (at, UNITS[at].1)
        };
        step = Some(at);
        total = total.checked_add(value.checked_mul(scale)?)?;
        value = 0;
        while b.get(i) == Some(&b' ') {
            i += 1;
        }
    }
    if !valid {
        return None;
    }
    total.checked_add(value)
}

impl Default for Http {
    fn default() -> Self {
        Self {
            max_body: 1024 * 1024,
            body_timeout: Duration::from_secs(60),
            send_timeout: Duration::from_secs(60),
            flush_timeout: Duration::from_secs(60),
            keepalive_timeout: Some(Duration::from_secs(75)),
            keepalive_header: None,
            keepalive_requests: 1000,
            keepalive_time: Duration::from_secs(3600),
            keepalive_disable: KeepaliveDisable {
                msie6: true,
                safari: false,
            },
            server_tokens: ServerTokens::On,
            port_in_redirect: true,
            server_name_in_redirect: false,
            absolute_redirect: true,
            msie_padding: true,
            msie_refresh: false,
            etag: true,
            if_modified_since: IfModifiedSince::Exact,
            max_ranges: None,
            default_type: Box::default(),
            types: Box::default(),
            types_only: false,
            recursive_error_pages: false,
            expires: Expires::Off,
            lingering_close: LingeringClose::On,
            lingering_time: Duration::from_secs(30),
            lingering_timeout: Duration::from_secs(5),
            reset_timedout_connection: false,
            keepalive_min_timeout: Duration::ZERO,
            referers: None,
            symlinks: None,
            secure_link: None,
            body_in_file: BodyInFile::Off,
            early_hints: Box::default(),
            browsers: Arc::default(),
        }
    }
}

/// One `types` entry: a lowercase extension and its content type.
pub type TypeEntry = (Box<[u8]>, Box<[u8]>);

impl Http {
    /// The runtime form of `h`; `None` when it is unset, so routes share
    /// one default. `shared` is the default to hand out then; `lookups`
    /// are the lookup variables templates may use.
    pub fn build(
        h: Option<&ir::Http>,
        shared: &Arc<Http>,
        lookups: &[Box<str>],
    ) -> Result<Arc<Http>, (&'static str, String)> {
        let Some(h) = h else {
            return Ok(Arc::clone(shared));
        };
        let expires = Expires::build(&h.expires, lookups).map_err(|e| ("expires", e))?;
        let d = Http::default();
        let mut types: Vec<TypeEntry> = h
            .types
            .iter()
            .map(|(k, v)| {
                (
                    k.to_ascii_lowercase().into_bytes().into(),
                    v.as_bytes().into(),
                )
            })
            .collect();
        types.sort();
        Ok(Arc::new(Http {
            max_body: if h.max_body == 0 {
                d.max_body
            } else {
                h.max_body
            },
            body_timeout: millis(h.body_timeout_ms, d.body_timeout),
            send_timeout: millis(h.send_timeout_ms, d.send_timeout),
            flush_timeout: millis(
                h.flush_timeout_ms,
                millis(h.send_timeout_ms, d.send_timeout),
            ),
            keepalive_timeout: if h.no_keepalive {
                None
            } else {
                Some(millis(h.keepalive_timeout_ms, Duration::from_secs(75)))
            },
            keepalive_header: (h.keepalive_header_s != 0).then_some(h.keepalive_header_s),
            keepalive_requests: if h.keepalive_requests == 0 {
                d.keepalive_requests
            } else {
                u64::from(h.keepalive_requests)
            },
            keepalive_time: millis(h.keepalive_time_ms, d.keepalive_time),
            keepalive_disable: if h.keepalive_disable.is_empty() {
                d.keepalive_disable
            } else {
                KeepaliveDisable {
                    msie6: h
                        .keepalive_disable
                        .contains(&(ir::KeepaliveDisable::Msie6 as i32)),
                    safari: h
                        .keepalive_disable
                        .contains(&(ir::KeepaliveDisable::Safari as i32)),
                }
            },
            server_tokens: match h.server_tokens() {
                ir::ServerTokens::Off => ServerTokens::Off,
                ir::ServerTokens::Build => ServerTokens::Build,
                ir::ServerTokens::Unspecified | ir::ServerTokens::On => ServerTokens::On,
            },
            port_in_redirect: !h.no_port_in_redirect,
            server_name_in_redirect: h.server_name_in_redirect,
            absolute_redirect: !h.relative_redirect,
            msie_padding: !h.no_msie_padding,
            msie_refresh: h.msie_refresh,
            etag: !h.no_etag,
            if_modified_since: match h.if_modified_since() {
                ir::IfModifiedSince::Off => IfModifiedSince::Off,
                ir::IfModifiedSince::Before => IfModifiedSince::Before,
                ir::IfModifiedSince::Unspecified | ir::IfModifiedSince::Exact => {
                    IfModifiedSince::Exact
                }
            },
            max_ranges: h.max_ranges,
            default_type: h.default_type.as_bytes().into(),
            types: types.into(),
            types_only: h.types_only,
            recursive_error_pages: h.recursive_error_pages,
            expires,
            lingering_close: match h.lingering_close() {
                ir::LingeringClose::Always => LingeringClose::Always,
                ir::LingeringClose::Off => LingeringClose::Off,
                ir::LingeringClose::Unspecified | ir::LingeringClose::On => LingeringClose::On,
            },
            lingering_time: millis(h.lingering_time_ms, d.lingering_time),
            lingering_timeout: millis(h.lingering_timeout_ms, d.lingering_timeout),
            reset_timedout_connection: h.reset_timedout_connection,
            keepalive_min_timeout: Duration::from_millis(h.keepalive_min_timeout_ms.into()),
            referers: match &h.valid_referers {
                Some(r) => Some(Arc::new(
                    Referers::build(r).map_err(|e| ("valid_referers", e))?,
                )),
                None => None,
            },
            symlinks: match &h.disable_symlinks {
                Some(d) => {
                    use ir::disable_symlinks::Mode;
                    let if_not_owner = match d.mode() {
                        Mode::Unspecified => None,
                        Mode::On => Some(false),
                        Mode::IfNotOwner => Some(true),
                    };
                    match if_not_owner {
                        Some(if_not_owner) => Some(Symlinks {
                            if_not_owner,
                            from: if d.from.is_empty() {
                                None
                            } else {
                                Some(
                                    Template::parse_in(&d.from, lookups)
                                        .map_err(|e| ("disable_symlinks.from", e))?,
                                )
                            },
                        }),
                        None => None,
                    }
                }
                None => None,
            },
            secure_link: match &h.secure_link {
                Some(l) if !l.secret.is_empty() => {
                    Some(Arc::new(SecureLink::Secret(l.secret.as_bytes().into())))
                }
                Some(l) if !l.link.is_empty() || !l.md5.is_empty() => {
                    let t = |v: &str, at: &'static str| {
                        Template::parse_in(v, lookups).map_err(|e| (at, e))
                    };
                    Some(Arc::new(SecureLink::Md5 {
                        link: t(&l.link, "secure_link.link")?,
                        md5: t(&l.md5, "secure_link.md5")?,
                    }))
                }
                _ => None,
            },
            early_hints: h
                .early_hints
                .iter()
                .map(|t| Template::parse_in(t, lookups).map_err(|e| ("early_hints", e)))
                .collect::<Result<_, _>>()?,
            browsers: match &h.browsers {
                Some(b) => Arc::new(Browsers::build(b)?),
                None => Arc::default(),
            },
            body_in_file: match h.body_in_file() {
                ir::BodyInFile::Unspecified => BodyInFile::Off,
                ir::BodyInFile::On => BodyInFile::On,
                ir::BodyInFile::Clean => BodyInFile::Clean,
            },
        }))
    }

    /// The configured type of `ext` (any case), if there is one; `Some(None)`
    /// means the built-in table must not be consulted.
    pub fn type_of(&self, ext: &[u8]) -> Option<Option<&[u8]>> {
        if self.types.is_empty() && !self.types_only {
            return None;
        }
        let key = ext.to_ascii_lowercase();
        match self.types.binary_search_by(|(k, _)| k[..].cmp(&key[..])) {
            Ok(i) => Some(Some(&self.types[i].1)),
            Err(_) if self.types_only => Some(None),
            Err(_) => None,
        }
    }
}

fn millis(ms: u32, default: Duration) -> Duration {
    if ms == 0 {
        default
    } else {
        Duration::from_millis(u64::from(ms))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_referers() {
        let r = Referers::build(&ir::Referers {
            none: true,
            blocked: true,
            hosts: vec![
                "Example.com".into(),
                "*.img.example.com".into(),
                ".cdn.example.net".into(),
                "www.example.*".into(),
                "example.org/pics/".into(),
            ],
            regex: vec![r"^google\.".into()],
            host_regex: vec![r"^\w+\.partner\.io$".into()],
        })
        .unwrap();
        let bad = |v: &str| r.invalid(Some(v.as_bytes())).unwrap();
        assert!(!r.invalid(None).unwrap());
        for ok in [
            "http://example.com/a",
            "HTTPS://EXAMPLE.COM:8443/",
            "http://example.com",
            "http://a.img.example.com/x",
            "http://cdn.example.net/",
            "http://x.y.cdn.example.net/",
            "http://www.example.co.uk/",
            "http://example.org/pics/1.jpg",
            "http://Google.de/search",
            "http://a1.partner.io/",
            // blocked: no http(s) scheme, or too short to have one.
            "example.com",
            "ftp://example.com/",
            "http://a",
        ] {
            assert!(!bad(ok), "{ok}");
        }
        for no in [
            "http://evil.com/",
            "http://img.example.com/",
            "http://www.example/",
            "http://www.example./",
            "http://example.org/",
            "http://example.org/pic",
            "http://notexample.com/",
            "http://a.b.partner.io/",
            "http://example.com.evil.com/",
        ] {
            assert!(bad(no), "{no}");
        }
        let long = format!("http://{}.example.com/", "a".repeat(300));
        assert!(bad(&long));

        // Without none or blocked.
        let r = Referers::build(&ir::Referers {
            hosts: vec!["example.com".into()],
            ..Default::default()
        })
        .unwrap();
        assert!(r.invalid(None).unwrap());
        assert!(r.invalid(Some(b"example.com")).unwrap());

        for (hosts, none) in [
            (vec![], true),
            (vec!["a.*.com".into()], false),
            (vec!["a:80".into()], false),
            (vec!["a.com".into(), "A.com/img/".into()], false),
        ] {
            let e = Referers::build(&ir::Referers {
                none,
                hosts,
                ..Default::default()
            });
            assert!(e.is_err(), "{e:?}");
        }
    }

    #[test]
    fn browsers_as_nginx() {
        use ir::modern_browser::Name;
        let modern = |name: Name, version| ir::ModernBrowser {
            name: name as i32,
            version,
        };
        // modern_browser gecko 27.0; msie 9.0; safari 600.1;
        // ancient_browser Links Lynx netscape4; modern_browser_value modern.
        let b = Browsers::build(&ir::Browsers {
            modern: vec![
                modern(Name::Gecko, 27_000_000),
                modern(Name::Msie, 9_000_000),
                modern(Name::Safari, 600_010_000),
            ],
            ancient: vec!["Links".into(), "Lynx".into()],
            netscape4: true,
            modern_value: Some("modern".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(&*b.modern_value, b"modern");
        assert_eq!(&*b.ancient_value, b"1");
        // As nginx 1.31.10 answered.
        for (ua, want) in [
            (None, false),
            (
                Some("Mozilla/5.0 (X11; rv:27.0) Gecko/20100101 Firefox/27.0"),
                true,
            ),
            (Some("Mozilla/5.0 (X11; rv:26.9) Gecko/20100101"), false),
            (Some("Mozilla/5.0 (X11; rv:27.0.1) Gecko"), true),
            (
                Some("Mozilla/4.0 (compatible; MSIE 8.0; Windows NT)"),
                false,
            ),
            (
                Some("Mozilla/4.0 (compatible; MSIE 10.0; Windows NT)"),
                true,
            ),
            (Some("Opera/9.80 (Windows NT 6.1; MSIE 10.0)"), false),
            (
                Some("Mozilla/4.0 (compatible; MSIE 9.0; Opera 10.5)"),
                false,
            ),
            (Some("Mozilla/4.72 [en]"), false),
            (Some("Lynx/2.8"), false),
            (Some("curl/8"), false),
            (
                Some("Mozilla/5.0 (Macintosh) AppleWebKit Safari/600.1.4"),
                true,
            ),
            (Some("Mozilla/5.0 (Macintosh) Safari/600"), false),
            (Some("Mozilla/5.0 (X11; rv:"), false),
            (Some("Mozilla/5.0 (X11; rv:28)"), true),
            (Some("Mozilla/5.0 (X11; rv:26.99999999.1)"), true),
            // nginx's 64-bit sum wraps below 27.0 by the end.
            (Some("Mozilla/5.0 (X11; rv:27.970298738277122415)"), false),
            // Modern as soon as a dotted part passes, though the sum wraps.
            (Some("Mozilla/5.0 (X11; rv:161409010644958576.64)"), true),
            // 2^58 * 1000000 wraps to 0.
            (Some("Mozilla/5.0 (X11; rv:288230376151711744.0)"), false),
        ] {
            assert_eq!(b.modern(ua.map(str::as_bytes)), want, "{ua:?}");
        }
        // modern_browser unlisted; ancient_browser Wget.
        let u = Browsers::build(&ir::Browsers {
            modern_unlisted: true,
            ancient: vec!["Wget".into()],
            ..Default::default()
        })
        .unwrap();
        for (ua, want) in [
            (None, true),
            (Some("Wget/1.0"), false),
            (Some("curl/8"), true),
            (Some("Mozilla/4.7"), true),
            (Some("Lynx/2.8"), true),
        ] {
            assert_eq!(u.modern(ua.map(str::as_bytes)), want, "{ua:?}");
        }
        // Netscape 4 needs more than "Mozilla/4.72 " and Mozilla/1 to 4.
        let n = Browsers::build(&ir::Browsers {
            modern_unlisted: true,
            netscape4: true,
            ..Default::default()
        })
        .unwrap();
        assert!(n.modern(Some(b"Mozilla/4.7")));
        assert!(n.modern(Some(b"Mozilla/4.72x")));
        assert!(!n.modern(Some(b"Mozilla/4.72xy")));
        assert!(!n.modern(Some(b"Mozilla/1.0 [en] X")));
        assert!(n.modern(Some(b"Mozilla/5.0 (X11) Gecko")));
        assert!(n.modern(Some(b"Mozilla/0.0 (X11) Gecko")));
        // An empty substring is in every User-Agent, as strstr finds it.
        let e = Browsers::build(&ir::Browsers {
            modern_unlisted: true,
            ancient: vec![String::new()],
            ..Default::default()
        })
        .unwrap();
        assert!(!e.modern(Some(b"curl/8")));
        // Listed with unlisted: a version that is not there moves on.
        let l = Browsers::build(&ir::Browsers {
            modern: vec![modern(Name::Gecko, 27_000_000)],
            modern_unlisted: true,
            ..Default::default()
        })
        .unwrap();
        assert!(l.modern(Some(b"Mozilla/5.0 (X11; rv:")));
        assert!(!l.modern(Some(b"Mozilla/5.0 (X11; rv:x")));
        assert!(l.modern(Some(b"Mozilla/5.0")));
        // Listed Opera: by its version after "Opera ".
        let o = Browsers::build(&ir::Browsers {
            modern: vec![modern(Name::Opera, 10_000_000), modern(Name::Msie, 1)],
            ..Default::default()
        })
        .unwrap();
        assert!(o.modern(Some(b"Mozilla/4.0 (compatible; MSIE 9.0; Opera 10.5)")));
        assert!(!o.modern(Some(b"Mozilla/4.0 (compatible; MSIE 9.0; Opera 9.5)")));
        // Konqueror after "Mozilla/5.0 (compatible; ".
        let k = Browsers::build(&ir::Browsers {
            modern: vec![modern(Name::Konqueror, 3_050_000)],
            ..Default::default()
        })
        .unwrap();
        assert!(k.modern(Some(b"Mozilla/5.0 (compatible; Konqueror/3.5; Linux)")));
        assert!(!k.modern(Some(b"Mozilla/5.0 (compatible; Konqueror/3.4; Linux)")));
        assert_eq!(
            Browsers::build(&ir::Browsers {
                modern: vec![modern(Name::Unspecified, 1)],
                ..Default::default()
            })
            .unwrap_err()
            .0,
            "browsers.modern.name"
        );
    }

    #[test]
    fn defaults_fill_zeroes() {
        let shared = Arc::new(Http::default());
        let h = Http::build(
            Some(&ir::Http {
                max_body: 10,
                keepalive_header_s: 20,
                keepalive_disable: vec![ir::KeepaliveDisable::None as i32],
                server_tokens: ir::ServerTokens::Off as i32,
                relative_redirect: true,
                types: [("HTML".to_owned(), "text/x-html".to_owned())].into(),
                ..Default::default()
            }),
            &shared,
            &[],
        )
        .unwrap();
        assert_eq!(h.max_body, 10);
        assert_eq!(h.body_timeout, Duration::from_secs(60));
        assert_eq!(h.keepalive_timeout, Some(Duration::from_secs(75)));
        assert_eq!(h.keepalive_header, Some(20));
        assert!(!h.keepalive_disable.msie6);
        assert_eq!(h.server_tokens, ServerTokens::Off);
        assert!(!h.absolute_redirect);
        assert_eq!(h.type_of(b"html"), Some(Some(&b"text/x-html"[..])));
        assert_eq!(h.type_of(b"css"), None);
        assert!(Arc::ptr_eq(
            &Http::build(None, &shared, &[]).unwrap(),
            &shared
        ));
    }

    #[test]
    fn no_keepalive_and_types_only() {
        let h = Http::build(
            Some(&ir::Http {
                no_keepalive: true,
                types_only: true,
                ..Default::default()
            }),
            &Arc::new(Http::default()),
            &[],
        )
        .unwrap();
        assert_eq!(h.keepalive_timeout, None);
        assert_eq!(h.type_of(b"css"), Some(None));
    }

    #[test]
    fn expires_times() {
        let p = |v| ExpiresTime::parse(v, false);
        assert_eq!(p("epoch"), Ok(Some(ExpiresTime::Epoch)));
        assert_eq!(p("max"), Ok(Some(ExpiresTime::Max)));
        assert_eq!(p("off"), Ok(None));
        assert_eq!(p("30"), Ok(Some(ExpiresTime::Access(30))));
        assert_eq!(p("-1"), Ok(Some(ExpiresTime::Access(-1))));
        assert_eq!(p("+1h"), Ok(Some(ExpiresTime::Access(3600))));
        assert_eq!(p("1d 12h"), Ok(Some(ExpiresTime::Access(129_600))));
        assert_eq!(
            p("1y2M3w"),
            Ok(Some(ExpiresTime::Access((365 + 60 + 21) * 86_400)))
        );
        assert_eq!(p("@15h30m"), Ok(Some(ExpiresTime::Daily(55_800))));
        assert_eq!(
            ExpiresTime::parse("1d", true),
            Ok(Some(ExpiresTime::Modified(86_400)))
        );
        for bad in ["", "1h1d", "1d1d", "5ms", "1x", "h", "1 2 3", "@25h"] {
            assert!(p(bad).is_err(), "{bad}");
        }
        assert!(ExpiresTime::parse("epoch", true).is_err());
        assert!(ExpiresTime::parse("@1h", true).is_err());
        assert_eq!(p("90 5"), Ok(Some(ExpiresTime::Access(95))));
        assert_eq!(p("1s 2"), Ok(Some(ExpiresTime::Access(3))));
        assert_eq!(Expires::build("", &[]), Ok(Expires::Off));
        assert_eq!(Expires::build("off", &[]), Ok(Expires::Off));
        assert_eq!(
            Expires::build("modified -1h", &[]),
            Ok(Expires::Set(ExpiresTime::Modified(-3600)))
        );
        assert!(matches!(
            Expires::build("modified $arg_e", &[]),
            Ok(Expires::Dynamic { modified: true, .. })
        ));
    }

    #[test]
    fn head_defaults() {
        let h = RequestHead::build(Some(&ir::RequestHead {
            max_headers: 5000,
            max_size: 16,
            line_size: 4,
            ..Default::default()
        }));
        assert_eq!(h.max_headers, 5000);
        assert_eq!(h.max_size, 16);
        assert_eq!(h.line_size, 4);
        let d = RequestHead::build(Some(&ir::RequestHead::default()));
        assert_eq!((d.max_headers, d.line_size), (1000, 8192));
        assert_eq!(h.buffer_size, 1024);
        assert_eq!(RequestHead::build(None), RequestHead::default());
    }
}
