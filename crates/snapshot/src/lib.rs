//! Validation of an incoming snapshot before it is swapped in.
//!
//! The control plane resolves references and inheritance. This crate only
//! checks what the proxy depends on to serve traffic safely: every index points
//! at an existing object and every match and action is fully specified.

mod access;
mod auth;
mod cache;
mod compression;
mod cond;
mod cors;
mod edits;
mod filters;
mod geoip;
mod http;
mod istio;
mod json;
mod lookup;
mod mail;
mod runtime;
mod template;
mod transcode;
mod wasm;

use std::fmt;

pub use access::{
    Access, AccessRule, AdmissionZone, Bandwidth, BandwidthZone, BasicAuth, BasicUser, Cidr,
    ConnZone, ForwardAuth, GlobalRateLimit, LimitExcept, RateZone, RealIp, SharedBandwidth,
    allowed,
};
pub use auth::{Jwt, JwtRule, Key, KeyKind, Oidc, SessionKey, Url, parse_jwks};
pub use cache::{Cache, CacheZone, Ignore as CacheIgnore, Stale, Valid};
pub use compression::{Compression, Decompressor, Encoding, Proxied, StaticGz};
pub use cond::{Auth, Authorization, Cond, Expr, Facts, Response};
pub use cors::{Cors, CorsList};
pub use edits::{CookieFlags, CookieName, HeaderRewrite, ProxyEdits, RewriteMatch, Store};
pub use filters::{
    Addition, Charset, Filters, ImageFilter, ImageMode, Mirror, Recode, Ssi, SubFilter, Types,
    Userid, UseridMode, Xslt, XsltParam, XsltSheet,
};
pub use http::{
    BodyInFile, Expires, ExpiresTime, HostRules, Http, IfModifiedSince, KeepaliveDisable,
    LingeringClose, Referers, RequestHead, SecureLink, ServerTokens, Symlinks,
};
pub use istio::{IstioMetricOverride, IstioMetrics};
pub use lookup::{GeoTable, Lookup, MapTable, SplitTable, Table, murmur2};
pub use mail::{AuthMethods, Capabilities, Mail, MailProtocol, MailStartTls};
pub use runtime::{
    ALIAS_ALL, AccessLog, Action, Adaptive, Autoindex, AutoindexFormat, Balancing, Buffers,
    BuildError, Captures, Certificate, CheckKind, Circuit, ClientAuth, ClientAuthMode, ClientOcsp,
    Dav, ErrorPage, ErrorTarget, FailurePercentage, Fallback, Fault, FileTest, Gateway,
    GatewayParam, GatewayProtocol, HeaderOps, HeaderValue, HealthCheck, LeastTime, Listener,
    ListenerTls, LocalReplies, LocalReplyFormat, LocalReplyMapper, LocalityFailover, MatchError,
    Memcached, Mp4, NextOn, OcspResponder, Outlier, Pattern, PostAction, Proxy, ProxyStatus, Quic,
    Resolved, Return, Rewrite, RewriteCond, RewriteFlag, RewriteIf, RewriteRule, Route, Runtime,
    Site, Slashes, SocketOpts, SpanAttribute, Stapling, StaticHandlers, Sticky, StickyCookie,
    StickyLearn, Stream, StreamContent, StreamRoute, SuccessRate, Target, TargetAddr, TcpKeepalive,
    TimeMetric, Tracer, TryFiles, Upstream, UpstreamTls, Warmup, Zones, alias_rest, climbs,
    discovered_key, parse_size, resolve_key,
};
pub use template::{
    Part, Template, Var, uses_sent_headers, uses_tcpinfo, uses_tls_details, variable,
};
pub use transcode::{
    Matched, Options as TranscodeOptions, Rule as TranscodeRule, StreamStyle, Transcoder,
};
pub use wasm::{
    Attribute, BodyMode, ExternalProcessor, MutationRules, NamePattern, ProcessingMode, WasmFilter,
    WasmModule, WasmPhase, hex,
};

use prost::Message;
use proxelo_api::snapshot::v1::{
    ErrorPage as IrErrorPage, PostAction as IrPostAction, ReturnAction, Route as IrRoute, Snapshot,
    action, error_page, host_match, path_match, post_action, try_files,
};

#[derive(Debug, PartialEq, Eq)]
pub enum LoadError {
    Decode(String),
    ListenerSite {
        listener: usize,
        site: u32,
    },
    SiteListener {
        site: usize,
        listener: u32,
    },
    UnspecifiedHost {
        site: usize,
        host: usize,
    },
    /// A field of a site; `field` is the path below the site, for example
    /// `routes[1].children[0].action`.
    Site {
        site: usize,
        field: String,
        error: &'static str,
    },
    EmptyUpstream {
        upstream: usize,
    },
    /// A top-level field, for example `listeners[0].tls.default_certificate`.
    Field {
        field: String,
        error: &'static str,
    },
    /// The hash does not match the bytes.
    Hash,
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(e) => write!(f, "decode: {e}"),
            Self::ListenerSite { listener, site } => {
                write!(f, "listeners[{listener}].default_site: no site {site}")
            }
            Self::SiteListener { site, listener } => {
                write!(f, "sites[{site}].listeners: no listener {listener}")
            }
            Self::UnspecifiedHost { site, host } => {
                write!(f, "sites[{site}].hostnames[{host}]: kind is unspecified")
            }
            Self::Site { site, field, error } => write!(f, "sites[{site}].{field}: {error}"),
            Self::EmptyUpstream { upstream } => write!(f, "upstreams[{upstream}]: no targets"),
            Self::Field { field, error } => write!(f, "{field}: {error}"),
            Self::Hash => f.write_str("hash does not match the snapshot"),
        }
    }
}

impl std::error::Error for LoadError {}

type Invalid = (String, &'static str);

/// Checks of the routes of one site.
struct SiteCheck<'a> {
    upstreams: usize,
    /// Which upstreams are dynamic, indexed like the snapshot's.
    dynamic: &'a [bool],
    named: usize,
    logs: usize,
    tracers: usize,
}

/// A proxy target with a dynamic upstream, and only then.
fn check_target(target: &str, upstream: u32, dynamic: &[bool]) -> Result<(), &'static str> {
    match (target.is_empty(), dynamic[upstream as usize]) {
        (true, true) => Err("needs a target"),
        (false, false) => Err("must be dynamic with a target"),
        _ => Ok(()),
    }
}

impl SiteCheck<'_> {
    fn routes(&self, routes: &[IrRoute], at: &str, matched: bool) -> Result<(), Invalid> {
        for (i, r) in routes.iter().enumerate() {
            self.route(r, &format!("{at}[{i}]"), matched)?;
        }
        Ok(())
    }

    /// The upstream settings of a gateway, memcached or grpc action.
    fn upstream(
        &self,
        p: Option<&proxelo_api::snapshot::v1::ProxyAction>,
        at: &str,
        kind: &str,
    ) -> Result<(), Invalid> {
        match p {
            None => Err((format!("{at}.action.{kind}.proxy"), "missing")),
            Some(p) if p.upstream as usize >= self.upstreams => Err((
                format!("{at}.action.{kind}.proxy.upstream"),
                "no such upstream",
            )),
            Some(p) if !p.target.is_empty() && kind != "grpc" => Err((
                format!("{at}.action.{kind}.proxy.target"),
                "is only for proxy, grpc and tunnel actions",
            )),
            Some(p) => check_target(&p.target, p.upstream, self.dynamic)
                .map_err(|e| (format!("{at}.action.{kind}.proxy.upstream"), e)),
        }
    }

    fn post_action(&self, p: Option<&IrPostAction>, at: &str) -> Result<(), Invalid> {
        match p.map(|p| &p.target) {
            None => Ok(()),
            Some(None) => Err((at.into(), "target is missing")),
            Some(Some(post_action::Target::Uri(u))) if !u.starts_with('/') => {
                Err((format!("{at}.uri"), "must start with /"))
            }
            Some(Some(post_action::Target::Named(n))) if *n as usize >= self.named => {
                Err((format!("{at}.named"), "no such named route"))
            }
            Some(Some(_)) => Ok(()),
        }
    }

    fn route(&self, route: &IrRoute, at: &str, matched: bool) -> Result<(), Invalid> {
        self.post_action(route.post_action.as_ref(), &format!("{at}.post_action"))?;
        if let Some(m) = &route.mirror
            && let Some(i) = m.routes.iter().position(|r| r.named as usize >= self.named)
        {
            return Err((
                format!("{at}.mirror.routes[{i}].named"),
                "no such named route",
            ));
        }
        let kind = route.path.as_ref().map(|p| p.kind());
        if matched {
            match kind {
                Some(path_match::Kind::Unspecified) | None => {
                    return Err((format!("{at}.path"), "missing or unspecified"));
                }
                Some(path_match::Kind::Prefix | path_match::Kind::PrefixPriority) => {}
                Some(_) if !route.children.is_empty() => {
                    return Err((format!("{at}.children"), "only prefix routes have children"));
                }
                Some(_) => {}
            }
        }
        match route.action.as_ref().and_then(|a| a.kind.as_ref()) {
            None => return Err((format!("{at}.action"), "missing")),
            Some(action::Kind::Proxy(p)) if p.upstream as usize >= self.upstreams => {
                return Err((format!("{at}.action.proxy.upstream"), "no such upstream"));
            }
            Some(action::Kind::Proxy(p)) => {
                check_target(&p.target, p.upstream, self.dynamic)
                    .map_err(|e| (format!("{at}.action.proxy.upstream"), e))?;
            }
            Some(action::Kind::Static(st)) => {
                if let Some(t) = &st.try_files {
                    let at = format!("{at}.action.static.try_files");
                    if t.files.is_empty() {
                        return Err((format!("{at}.files"), "empty"));
                    }
                    match t.fallback {
                        None => return Err((at, "fallback is missing")),
                        Some(try_files::Fallback::Named(n)) if n as usize >= self.named => {
                            return Err((format!("{at}.named"), "no such named route"));
                        }
                        Some(try_files::Fallback::Status(c)) if !(100..=999).contains(&c) => {
                            return Err((format!("{at}.status"), "must be 100-999"));
                        }
                        Some(_) => {}
                    }
                }
            }
            Some(action::Kind::Return(r)) => check_return(r, format!("{at}.action.return"))?,
            Some(action::Kind::Gateway(g)) => {
                if route.cache.as_ref().is_some_and(|c| c.slice != 0) {
                    return Err((format!("{at}.cache.slice"), "gateway routes are not sliced"));
                }
                self.upstream(g.proxy.as_ref(), at, "gateway")?
            }
            _ if route.cache.is_some() => {
                return Err((
                    format!("{at}.cache"),
                    "only proxy and gateway routes are cached",
                ));
            }
            Some(action::Kind::Memcached(m)) => self.upstream(m.proxy.as_ref(), at, "memcached")?,
            Some(action::Kind::Grpc(g)) => self.upstream(g.proxy.as_ref(), at, "grpc")?,
            Some(action::Kind::Tunnel(t)) => match &t.proxy {
                None => return Err((format!("{at}.action.tunnel.proxy"), "missing")),
                Some(p) if p.upstream as usize >= self.upstreams => {
                    return Err((
                        format!("{at}.action.tunnel.proxy.upstream"),
                        "no such upstream",
                    ));
                }
                Some(p) => check_target(&p.target, p.upstream, self.dynamic)
                    .map_err(|e| (format!("{at}.action.tunnel.proxy.upstream"), e))?,
            },
            Some(action::Kind::StubStatus(_) | action::Kind::EmptyGif(_)) => {}
        }
        check_rewrites(&route.rewrites, &format!("{at}.rewrites"))?;
        self.if_routes(&route.rewrites, &format!("{at}.rewrites"))?;
        self.error_pages(&route.error_pages, &format!("{at}.error_pages"))?;
        if route.access_log.is_some_and(|l| l as usize >= self.logs) {
            return Err((format!("{at}.access_log"), "no such access log"));
        }
        if route.tracer.is_some_and(|t| t as usize >= self.tracers) {
            return Err((format!("{at}.tracer"), "no such tracer"));
        }
        if matched {
            if let Some(i) = route.children.iter().position(|r| r.tier != 0) {
                return Err((
                    format!("{at}.children[{i}].tier"),
                    "only a site's top-level routes have tiers",
                ));
            }
            self.routes(&route.children, &format!("{at}.children"), true)?;
        }
        Ok(())
    }

    /// The if blocks' settings (`RewriteIf.route`) name named routes.
    fn if_routes(
        &self,
        rs: &[proxelo_api::snapshot::v1::Rewrite],
        at: &str,
    ) -> Result<(), Invalid> {
        use proxelo_api::snapshot::v1::rewrite::Step;
        for (i, r) in rs.iter().enumerate() {
            if let Some(Step::If(c)) = &r.step {
                if c.route.is_some_and(|n| n as usize >= self.named) {
                    return Err((format!("{at}[{i}].if.route"), "no such named route"));
                }
                self.if_routes(&c.then, &format!("{at}[{i}].if.then"))?;
            }
        }
        Ok(())
    }

    fn error_pages(&self, eps: &[IrErrorPage], at: &str) -> Result<(), Invalid> {
        for (i, e) in eps.iter().enumerate() {
            let at = format!("{at}[{i}]");
            if e.codes.is_empty() || e.codes.iter().any(|c| !(300..=599).contains(c)) {
                return Err((format!("{at}.codes"), "must be 300-599"));
            }
            match e.target {
                None => return Err((at, "target is missing")),
                Some(error_page::Target::Named(n)) if n as usize >= self.named => {
                    return Err((format!("{at}.named"), "no such named route"));
                }
                Some(_) => {}
            }
            if let Some(c) = e.status
                && c != 0
                && !(100..=999).contains(&c)
            {
                return Err((format!("{at}.status"), "must be 0 or 100-999"));
            }
        }
        Ok(())
    }
}

/// The return steps of rewrites, also inside ifs.
/// Whether `s` names a name server: an IP address or a host name (nginx
/// resolver), with an optional port.
fn name_server(s: &str) -> bool {
    if s.parse::<std::net::SocketAddr>().is_ok() || s.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    let host = match s.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok_and(|p| p != 0) => h,
        Some(_) => return false,
        None => s,
    };
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

fn check_rewrites(rs: &[proxelo_api::snapshot::v1::Rewrite], at: &str) -> Result<(), Invalid> {
    use proxelo_api::snapshot::v1::rewrite::Step;
    for (i, r) in rs.iter().enumerate() {
        match &r.step {
            Some(Step::Return(ret)) => check_return(ret, format!("{at}[{i}].return"))?,
            Some(Step::If(c)) => check_rewrites(&c.then, &format!("{at}[{i}].if.then"))?,
            _ => {}
        }
    }
    Ok(())
}

fn check_return(r: &ReturnAction, at: String) -> Result<(), Invalid> {
    if r.status > 999 {
        return Err((format!("{at}.status"), "must be 0-999"));
    }
    Ok(())
}

/// Decodes and validates a serialized snapshot, checking its hash when it
/// has one.
pub fn load(bytes: &[u8]) -> Result<Snapshot, LoadError> {
    let snap = Snapshot::decode(bytes).map_err(|e| LoadError::Decode(e.to_string()))?;
    if !snap.hash.is_empty() && hash(bytes).is_none_or(|h| h[..] != snap.hash[..]) {
        return Err(LoadError::Hash);
    }
    validate(&snap)?;
    Ok(snap)
}

/// SHA-256 of a serialized snapshot without its hash field (number 2), the
/// way the control plane computes it: it serializes the snapshot without the
/// hash, then adds the field. Dropping the field's records from the bytes
/// gives back exactly what was hashed, whatever their position. `None` for
/// malformed bytes.
pub fn hash(bytes: &[u8]) -> Option<[u8; 32]> {
    let mut h = openssl::sha::Sha256::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        let start = rest;
        let key = varint(&mut rest)?;
        let len = match key & 7 {
            0 => {
                varint(&mut rest)?;
                0
            }
            1 => 8,
            2 => usize::try_from(varint(&mut rest)?).ok()?,
            5 => 4,
            _ => return None,
        };
        rest = rest.get(len..)?;
        if key >> 3 != 2 {
            h.update(&start[..start.len() - rest.len()]);
        }
    }
    Some(h.finish())
}

fn varint(b: &mut &[u8]) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..10 {
        let (&c, rest) = b.split_first()?;
        *b = rest;
        v |= u64::from(c & 0x7f) << (7 * i);
        if c < 0x80 {
            return Some(v);
        }
    }
    None
}

/// The OCSP settings of a listener's or stream's TLS, as nginx checks them.
fn check_tls(
    t: &proxelo_api::snapshot::v1::ListenerTls,
) -> Result<(), (&'static str, &'static str)> {
    use proxelo_api::snapshot::v1::client_auth::Mode;
    if let Some(s) = &t.stapling {
        if t.certificate_compression {
            return Err(("stapling", "conflicts with certificate_compression"));
        }
        if !s.responder.is_empty() {
            OcspResponder::parse(&s.responder).map_err(|e| ("stapling.responder", e))?;
        }
    }
    if let Some(c) = &t.client_auth
        && c.reject
        && c.mode() == Mode::OptionalNoCa
    {
        return Err(("client_auth.reject", "conflicts with optional_no_ca"));
    }
    if let Some(c) = &t.client_auth
        && let Some(o) = &c.ocsp
    {
        if c.mode() == Mode::OptionalNoCa {
            return Err(("client_auth.ocsp", "conflicts with optional_no_ca"));
        }
        if !o.responder.is_empty() {
            OcspResponder::parse(&o.responder).map_err(|e| ("client_auth.ocsp.responder", e))?;
        }
        if !o.cache.is_empty() && o.cache_size == 0 {
            return Err(("client_auth.ocsp.cache_size", "required with cache"));
        }
    }
    if !t.session_cache_name.is_empty() && t.session_cache_size == 0 {
        return Err(("session_cache_size", "required with session_cache_name"));
    }
    Ok(())
}

/// Checks every cross reference and required field.
pub fn validate(snap: &Snapshot) -> Result<(), LoadError> {
    let sites = snap.sites.len();
    let listeners = snap.listeners.len();
    let upstreams = snap.upstreams.len();
    let no_zone = |l: &[u32]| l.iter().any(|&z| z as usize >= snap.conn_zones.len());
    let no_rate = |l: &[u32]| l.iter().any(|&z| z as usize >= snap.rate_zones.len());
    let dynamic: Vec<bool> = snap.upstreams.iter().map(|u| u.dynamic).collect();

    let certs = snap.certificates.len();
    let logs = snap.access_logs.len();
    let field = |field: String, error| Err(LoadError::Field { field, error });
    if let Some((u, _)) =
        snap.upstreams.iter().enumerate().find(|(_, u)| {
            u.dynamic && (!u.targets.is_empty() || u.discovered || u.sticky.is_some())
        })
    {
        return field(
            format!("upstreams[{u}].dynamic"),
            "conflicts with targets, discovery and sticky",
        );
    }
    for (i, l) in snap.listeners.iter().enumerate() {
        if let Some(site) = l.default_site
            && site as usize >= sites
        {
            return Err(LoadError::ListenerSite { listener: i, site });
        }
        if l.tls
            .as_ref()
            .and_then(|t| t.default_certificate)
            .is_some_and(|c| c as usize >= certs)
        {
            return field(
                format!("listeners[{i}].tls.default_certificate"),
                "no such certificate",
            );
        }
        if let Some(t) = &l.tls
            && let Err((f, e)) = check_tls(t)
        {
            return field(format!("listeners[{i}].tls.{f}"), e);
        }
        if l.http2 && l.tls.is_none() {
            return field(format!("listeners[{i}].http2"), "requires tls");
        }
        if l.http3 && l.tls.is_none() {
            return field(format!("listeners[{i}].http3"), "requires tls");
        }
        if l.quic.is_some() && !l.http3 {
            return field(format!("listeners[{i}].quic"), "requires http3");
        }
        if let Some(d) = l.destination_stream {
            let at = format!("listeners[{i}].destination_stream");
            if !l.proxy_protocol {
                return field(at, "requires proxy_protocol");
            }
            match snap.streams.get(d as usize) {
                None => return field(at, "no such stream"),
                Some(st) if st.udp => return field(at, "needs a TCP stream"),
                Some(_) => {}
            }
        }
        if !l.waypoint.is_empty() && !l.proxy_protocol {
            return field(
                format!("listeners[{i}].waypoint"),
                "requires proxy_protocol",
            );
        }
        if l.workload_site
            .is_some_and(|s| s as usize >= snap.sites.len())
        {
            return field(format!("listeners[{i}].workload_site"), "no such site");
        }
        if let Some(s) = l.workload_stream {
            let at = format!("listeners[{i}].workload_stream");
            match snap.streams.get(s as usize) {
                None => return field(at, "no such stream"),
                Some(st) if st.udp => return field(at, "needs a TCP stream"),
                Some(_) => {}
            }
        }
        if let Some(p) = l.passthrough {
            let at = format!("listeners[{i}].passthrough");
            if l.tls.is_none() {
                return field(at, "requires tls");
            }
            match snap.streams.get(p as usize) {
                None => return field(at, "no such stream"),
                Some(st) if st.udp || !st.ssl_preread => {
                    return field(at, "needs a TCP stream with ssl_preread");
                }
                Some(_) => {}
            }
        }
    }
    for (i, u) in snap.upstreams.iter().enumerate() {
        if u.tls
            .as_ref()
            .and_then(|t| t.certificate)
            .is_some_and(|c| c as usize >= certs)
        {
            return field(
                format!("upstreams[{i}].tls.certificate"),
                "no such certificate",
            );
        }
        if u.tls.as_ref().is_some_and(|t| {
            !t.verify && !(t.verify_dns_names.is_empty() && t.verify_uris.is_empty())
        }) {
            return field(
                format!("upstreams[{i}].tls.verify"),
                "required with verify_dns_names and verify_uris",
            );
        }
        if let Some(r) = &u.resolver {
            if r.servers.is_empty() {
                return field(format!("upstreams[{i}].resolver.servers"), "required");
            }
            for (j, s) in r.servers.iter().enumerate() {
                if !name_server(s) {
                    return field(
                        format!("upstreams[{i}].resolver.servers[{j}]"),
                        "must be an address or host name, with an optional port",
                    );
                }
            }
            if r.no_ipv4 && r.no_ipv6 {
                return field(
                    format!("upstreams[{i}].resolver"),
                    "ipv4 and ipv6 cannot both be off",
                );
            }
        }
    }

    for (i, st) in snap.streams.iter().enumerate() {
        let at = format!("streams[{i}]");
        let content = st.return_text.is_some() || !st.pass.is_empty();
        if st.routes.is_empty() && !content {
            return field(
                format!("{at}.routes"),
                "at least one route is required without return_text or pass",
            );
        }
        if st.return_text.is_some() && !st.pass.is_empty() {
            return field(format!("{at}.pass"), "cannot be set with return_text");
        }
        if st.udp && !st.pass.is_empty() {
            return field(format!("{at}.pass"), "is only for TCP");
        }
        for (r, route) in st.routes.iter().enumerate() {
            if st.udp && !route.wasm.is_empty() {
                return field(format!("{at}.routes[{r}].wasm"), "is only for TCP");
            }
            if !route.conn_limits.is_empty() {
                let at = format!("{at}.routes[{r}].conn_limits");
                if st.udp {
                    return field(at, "is only for TCP");
                }
                if no_zone(&route.conn_limits) {
                    return field(at, "no such connection zone");
                }
            }
            if st.udp && route.direct_response.is_some() {
                return field(
                    format!("{at}.routes[{r}].direct_response"),
                    "is only for TCP",
                );
            }
            if !route.shared_bandwidths.is_empty() {
                let at = format!("{at}.routes[{r}].shared_bandwidths");
                if st.udp {
                    return field(at, "is only for TCP");
                }
                let zones = snap.bandwidth_zones.len();
                if route
                    .shared_bandwidths
                    .iter()
                    .any(|b| b.zone as usize >= zones)
                {
                    return field(at, "no such bandwidth zone");
                }
            }
            if !route.rate_limits.is_empty() {
                let at = format!("{at}.routes[{r}].rate_limits");
                if st.udp {
                    return field(at, "is only for TCP");
                }
                if no_rate(&route.rate_limits) {
                    return field(at, "no such rate zone");
                }
            }
            if !route.access_logs.is_empty() {
                let at = format!("{at}.routes[{r}].access_logs");
                if st.udp {
                    return field(at, "is only for TCP");
                }
                if route.access_logs.iter().any(|&l| l as usize >= logs) {
                    return field(at, "no such access log");
                }
            }
            if route.upstream as usize >= upstreams {
                return field(format!("{at}.routes[{r}].upstream"), "no such upstream");
            }
            if let Err(e) = check_target(&route.target, route.upstream, &dynamic) {
                return field(format!("{at}.routes[{r}].upstream"), e);
            }
            if route
                .server_names
                .iter()
                .any(|h| h.kind() == host_match::Kind::Unspecified)
            {
                return field(format!("{at}.routes[{r}].server_names"), "unspecified kind");
            }
            if let Some(t) = &route.tls {
                let at = format!("{at}.routes[{r}].tls");
                if !st.ssl_preread {
                    return field(at, "needs ssl_preread");
                }
                if let Err((f, e)) = check_tls(t) {
                    return field(format!("{at}.{f}"), e);
                }
                if t.early_data {
                    return field(format!("{at}.early_data"), "is only for HTTP listeners");
                }
                if !t.separate_names.is_empty() {
                    return field(format!("{at}.separate_names"), "is only for HTTP listeners");
                }
                if t.default_certificate.is_none_or(|c| c as usize >= certs) {
                    return field(format!("{at}.default_certificate"), "no such certificate");
                }
            }
        }
        if no_zone(&st.conn_limits) {
            return field(format!("{at}.conn_limits"), "no such connection zone");
        }
        if st.access_log.is_some_and(|l| l as usize >= logs) {
            return field(format!("{at}.access_log"), "no such access log");
        }
        if st.udp
            && (st.tls.is_some() || st.ssl_preread || st.proxy_protocol || st.accept_proxy_protocol)
        {
            return field(
                format!("{at}.udp"),
                "tls, ssl_preread and proxy_protocol need TCP",
            );
        }
        if !st.real_ip_from.is_empty() && !st.accept_proxy_protocol {
            return field(format!("{at}.real_ip_from"), "needs accept_proxy_protocol");
        }
        if st.tls.is_some() && st.ssl_preread {
            return field(format!("{at}.ssl_preread"), "conflicts with tls");
        }
        if st.tls.is_none() && (st.reject_handshake || !st.alpn.is_empty()) {
            let f = if st.reject_handshake {
                "reject_handshake"
            } else {
                "alpn"
            };
            return field(format!("{at}.{f}"), "needs tls");
        }
        if let Some(t) = &st.tls
            && let Err((f, e)) = check_tls(t)
        {
            return field(format!("{at}.tls.{f}"), e);
        }
        if st.tls.as_ref().is_some_and(|t| t.early_data) {
            return field(format!("{at}.tls.early_data"), "is only for HTTP listeners");
        }
        if st
            .tls
            .as_ref()
            .is_some_and(|t| !t.separate_names.is_empty())
        {
            return field(
                format!("{at}.tls.separate_names"),
                "is only for HTTP listeners",
            );
        }
        // A stream rejecting every handshake needs no certificate.
        if let Some(t) = &st.tls
            && (!st.reject_handshake || t.default_certificate.is_some())
            && t.default_certificate.is_none_or(|c| c as usize >= certs)
        {
            return field(
                format!("{at}.tls.default_certificate"),
                "no such certificate",
            );
        }
    }

    for (i, m) in snap.mails.iter().enumerate() {
        use proxelo_api::snapshot::v1::mail::{AuthMethod, Protocol, StartTls};
        let at = format!("mails[{i}]");
        if m.auth_http.is_empty() {
            return field(format!("{at}.auth_http"), "required");
        }
        let tls_needed = m.ssl || m.starttls != StartTls::Unspecified as i32;
        match &m.tls {
            None if tls_needed => {
                return field(format!("{at}.tls"), "required with ssl or starttls");
            }
            None => {}
            Some(t) => {
                if let Err((f, e)) = check_tls(t) {
                    return field(format!("{at}.tls.{f}"), e);
                }
                if t.default_certificate.is_none_or(|c| c as usize >= certs) {
                    return field(
                        format!("{at}.tls.default_certificate"),
                        "no such certificate",
                    );
                }
            }
        }
        if m.ssl && m.starttls != StartTls::Unspecified as i32 {
            return field(
                format!("{at}.starttls"),
                "is not offered on an ssl listener",
            );
        }
        let smtp = m.protocol == Protocol::Smtp as i32;
        let pop3 = m.protocol == Protocol::Pop3 as i32;
        for (j, &a) in m.auth_methods.iter().enumerate() {
            let a = AuthMethod::try_from(a).unwrap_or_default();
            let ok = match a {
                AuthMethod::Apop => pop3,
                AuthMethod::None => smtp,
                AuthMethod::Login => !pop3,
                AuthMethod::Unspecified => false,
                _ => true,
            };
            if !ok {
                return field(format!("{at}.auth_methods[{j}]"), "not for this protocol");
            }
        }
        if !smtp && (m.greeting_delay_ms != 0 || m.smtp_auth || m.no_xclient) {
            return field(
                at,
                "greeting_delay_ms, smtp_auth and no_xclient are for SMTP",
            );
        }
    }

    for (s, site) in snap.sites.iter().enumerate() {
        let workloads = snap
            .listeners
            .iter()
            .any(|l| l.workload_site == Some(s as u32));
        if site.destinations.is_empty()
            && !workloads
            && !(site.conn_limits.is_empty()
                && site.conn_rate_limits.is_empty()
                && site.conn_authorizations.is_empty()
                && site.conn_access_logs.is_empty()
                && site.head.is_none())
        {
            return field(
                format!("sites[{s}].destinations"),
                "conn_* and head need them",
            );
        }
        if no_zone(&site.conn_limits) {
            let at = format!("sites[{s}].conn_limits");
            return field(at, "no such connection zone");
        }
        if no_rate(&site.conn_rate_limits) {
            let at = format!("sites[{s}].conn_rate_limits");
            return field(at, "no such rate zone");
        }
        if let Some(&listener) = site.listeners.iter().find(|&&l| l as usize >= listeners) {
            return Err(LoadError::SiteListener { site: s, listener });
        }
        for (h, host) in site.hostnames.iter().enumerate() {
            if host.kind() == host_match::Kind::Unspecified {
                return Err(LoadError::UnspecifiedHost { site: s, host: h });
            }
        }
        if site.certificates.iter().any(|&c| c as usize >= certs) {
            return field(format!("sites[{s}].certificates"), "no such certificate");
        }
        if site.access_log.is_some_and(|l| l as usize >= logs) {
            return field(format!("sites[{s}].access_log"), "no such access log");
        }
        if site.conn_access_logs.iter().any(|&l| l as usize >= logs) {
            return field(format!("sites[{s}].conn_access_logs"), "no such access log");
        }
        if site.more_access_logs.iter().any(|&l| l as usize >= logs) {
            return field(format!("sites[{s}].more_access_logs"), "no such access log");
        }
        if site
            .tracer
            .is_some_and(|t| t as usize >= snap.tracers.len())
        {
            return field(format!("sites[{s}].tracer"), "no such tracer");
        }
        let v = SiteCheck {
            upstreams,
            dynamic: &dynamic,
            named: site.named_routes.len(),
            logs,
            tracers: snap.tracers.len(),
        };
        let at = |field: String, error| LoadError::Site {
            site: s,
            field,
            error,
        };
        v.routes(&site.routes, "routes", true)
            .and_then(|()| {
                for (n, r) in site.named_routes.iter().enumerate() {
                    // A named route has no path; children are never searched.
                    v.route(r, &format!("named_routes[{n}]"), false)?;
                }
                if let Some(r) = &site.r#return {
                    check_return(r, "return".into())?;
                }
                check_rewrites(&site.rewrites, "rewrites")?;
                v.post_action(site.post_action.as_ref(), "post_action")?;
                v.error_pages(&site.error_pages, "error_pages")
            })
            .map_err(|(field, error)| at(field, error))?;
    }

    if let Some(u) = snap
        .upstreams
        .iter()
        .position(|u| u.targets.is_empty() && !u.discovered && !u.dynamic)
    {
        return Err(LoadError::EmptyUpstream { upstream: u });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxelo_api::snapshot::v1::{
        Action, HostMatch, Listener, PathMatch, ProxyAction, Route, Site, Target, Upstream,
    };

    fn proxy_route(upstream: u32) -> Route {
        Route {
            path: Some(PathMatch {
                kind: path_match::Kind::Prefix as i32,
                value: "/".into(),
            }),
            action: Some(Action {
                kind: Some(action::Kind::Proxy(ProxyAction {
                    upstream,
                    ..Default::default()
                })),
            }),
            ..Default::default()
        }
    }

    fn valid() -> Snapshot {
        Snapshot {
            revision: 1,
            listeners: vec![Listener {
                address: "0.0.0.0:80".into(),
                default_site: Some(0),
                ..Default::default()
            }],
            sites: vec![Site {
                listeners: vec![0],
                hostnames: vec![HostMatch {
                    kind: host_match::Kind::Exact as i32,
                    value: "example.com".into(),
                }],
                routes: vec![proxy_route(0)],
                ..Default::default()
            }],
            upstreams: vec![Upstream {
                targets: vec![Target {
                    address: "127.0.0.1:8080".into(),
                    weight: 1,
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn accepts_valid_snapshot() {
        let bytes = valid().encode_to_vec();
        assert_eq!(load(&bytes).map(|s| s.revision), Ok(1));
    }

    #[test]
    fn checks_resolvers() {
        let with = |servers: &[&str], no_ipv4: bool| {
            let mut s = valid();
            s.upstreams.push(proxelo_api::snapshot::v1::Upstream {
                resolver: Some(proxelo_api::snapshot::v1::Resolver {
                    servers: servers.iter().map(|&x| x.into()).collect(),
                    no_ipv4,
                    no_ipv6: true,
                    ..Default::default()
                }),
                targets: vec![proxelo_api::snapshot::v1::Target {
                    address: "app:80".into(),
                    resolve: true,
                    ..Default::default()
                }],
                ..Default::default()
            });
            validate(&s).map_err(|e| e.to_string())
        };
        assert_eq!(with(&["10.0.0.53", "[::1]:5353"], false), Ok(()));
        // nginx takes name servers by name, as kube-dns.kube-system.svc.
        assert_eq!(
            with(
                &["kube-dns.kube-system.svc.cluster.local", "dns:5353"],
                false
            ),
            Ok(())
        );
        assert_eq!(
            with(&["dns..local"], false),
            Err("upstreams[1].resolver.servers[0]: must be an address or host name, with an optional port".into())
        );
        assert_eq!(
            with(&["dns:port"], false),
            Err("upstreams[1].resolver.servers[0]: must be an address or host name, with an optional port".into())
        );
        assert_eq!(
            with(&[], false),
            Err("upstreams[1].resolver.servers: required".into())
        );
        assert_eq!(
            with(&["10.0.0.53"], true),
            Err("upstreams[1].resolver: ipv4 and ipv6 cannot both be off".into())
        );
    }

    #[test]
    fn rejects_garbage() {
        assert!(matches!(
            load(&[0xff, 0xff, 0xff]),
            Err(LoadError::Decode(_))
        ));
    }

    #[test]
    fn rejects_dangling_default_site() {
        let mut s = valid();
        s.listeners[0].default_site = Some(3);
        assert_eq!(
            validate(&s),
            Err(LoadError::ListenerSite {
                listener: 0,
                site: 3
            })
        );
    }

    #[test]
    fn quic_settings() {
        let mut s = valid();
        s.listeners[0].quic = Some(Default::default());
        assert_eq!(
            validate(&s),
            Err(LoadError::Field {
                field: "listeners[0].quic".into(),
                error: "requires http3"
            })
        );
        let q = |q: proxelo_api::snapshot::v1::Quic| Quic::build(Some(&q));
        // nginx's 64k default; a value is taken as it is.
        assert_eq!(q(Default::default()).stream_buffer, 65536);
        assert_eq!(q(Default::default()), Quic::build(None));
        let set = q(proxelo_api::snapshot::v1::Quic {
            hq: true,
            stream_buffer_size: 1,
            retry: true,
            gso: true,
            host_key: b"k".to_vec(),
        });
        assert!(set.hq && set.retry && set.gso);
        assert_eq!((set.stream_buffer, &*set.host_key), (1, &b"k"[..]));
    }

    #[test]
    fn mail_settings() {
        use proxelo_api::snapshot::v1 as ir;
        use proxelo_api::snapshot::v1::mail::{AuthMethod, Protocol, StartTls};
        let mail = |f: &dyn Fn(&mut ir::Mail)| {
            let mut s = valid();
            let mut m = ir::Mail {
                address: "127.0.0.1:1110".into(),
                protocol: Protocol::Pop3 as i32,
                auth_http: "127.0.0.1:9/auth".into(),
                ..Default::default()
            };
            f(&mut m);
            s.certificates = vec![ir::Certificate::default()];
            s.mails = vec![m];
            validate(&s).map_err(|e| e.to_string())
        };
        assert_eq!(mail(&|_| {}), Ok(()));
        let err = |f: &dyn Fn(&mut ir::Mail)| mail(f).unwrap_err();
        assert_eq!(
            err(&|m| m.auth_http.clear()),
            "mails[0].auth_http: required"
        );
        assert_eq!(
            err(&|m| m.ssl = true),
            "mails[0].tls: required with ssl or starttls"
        );
        assert_eq!(
            err(&|m| m.starttls = StartTls::Only as i32),
            "mails[0].tls: required with ssl or starttls"
        );
        let tls = |m: &mut ir::Mail| {
            m.tls = Some(ir::ListenerTls {
                default_certificate: Some(0),
                ..Default::default()
            })
        };
        assert_eq!(
            err(&|m| {
                tls(m);
                m.ssl = true;
                m.starttls = StartTls::On as i32;
            }),
            "mails[0].starttls: is not offered on an ssl listener"
        );
        assert_eq!(
            err(&|m| m.auth_methods = vec![AuthMethod::None as i32]),
            "mails[0].auth_methods[0]: not for this protocol"
        );
        assert_eq!(
            err(&|m| {
                m.protocol = Protocol::Imap as i32;
                m.auth_methods = vec![AuthMethod::Apop as i32];
            }),
            "mails[0].auth_methods[0]: not for this protocol"
        );
        assert_eq!(
            err(&|m| m.auth_methods = vec![AuthMethod::Login as i32]),
            "mails[0].auth_methods[0]: not for this protocol"
        );
        assert_eq!(
            err(&|m| m.smtp_auth = true),
            "mails[0]: greeting_delay_ms, smtp_auth and no_xclient are for SMTP"
        );
        assert_eq!(
            mail(&|m| {
                m.protocol = Protocol::Smtp as i32;
                m.auth_methods = vec![AuthMethod::None as i32, AuthMethod::Login as i32];
                m.smtp_auth = true;
            }),
            Ok(())
        );
    }

    #[test]
    fn rejects_dangling_site_listener() {
        let mut s = valid();
        s.sites[0].listeners = vec![1];
        assert_eq!(
            validate(&s),
            Err(LoadError::SiteListener {
                site: 0,
                listener: 1
            })
        );
    }

    #[test]
    fn rejects_unspecified_host_kind() {
        let mut s = valid();
        s.sites[0].hostnames[0].kind = 0;
        assert_eq!(
            validate(&s),
            Err(LoadError::UnspecifiedHost { site: 0, host: 0 })
        );
    }

    #[test]
    fn rejects_missing_path() {
        let mut s = valid();
        s.sites[0].routes[0].path = None;
        assert_eq!(
            validate(&s),
            Err(LoadError::Site {
                site: 0,
                field: "routes[0].path".into(),
                error: "missing or unspecified"
            })
        );
    }

    #[test]
    fn rejects_missing_action() {
        let mut s = valid();
        s.sites[0].routes[0].action = None;
        assert_eq!(
            validate(&s),
            Err(LoadError::Site {
                site: 0,
                field: "routes[0].action".into(),
                error: "missing"
            })
        );
    }

    #[test]
    fn rejects_dangling_upstream() {
        let mut s = valid();
        s.sites[0].routes[0] = proxy_route(1);
        assert_eq!(
            validate(&s),
            Err(LoadError::Site {
                site: 0,
                field: "routes[0].action.proxy.upstream".into(),
                error: "no such upstream"
            })
        );
    }

    #[test]
    fn checks_hash() {
        let mut s = valid();
        let unhashed = s.encode_to_vec();
        s.hash = openssl::sha::sha256(&unhashed).to_vec();
        let bytes = s.encode_to_vec();
        assert_eq!(hash(&bytes).map(|h| h.to_vec()), Some(s.hash.clone()));
        assert!(load(&bytes).is_ok());
        s.revision = 2;
        assert_eq!(load(&s.encode_to_vec()), Err(LoadError::Hash));
    }

    #[test]
    fn rejects_empty_upstream() {
        let mut s = valid();
        s.upstreams[0].targets.clear();
        assert_eq!(validate(&s), Err(LoadError::EmptyUpstream { upstream: 0 }));
    }
}
