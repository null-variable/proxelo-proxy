//! The runtime form of the access settings: real_ip, request and connection
//! limits, allow/deny rules, basic auth and forward auth.

use std::net::IpAddr;
use std::time::Duration;

use proxelo_api::snapshot::v1 as ir;

use crate::template::Template;

/// Keys a limit zone keeps when the snapshot gives none.
const DEFAULT_MAX_KEYS: u32 = 16384;

/// An address block. A bare address is a block of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    bits: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Self, String> {
        let (a, bits) = match s.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (s, None),
        };
        let addr: IpAddr = a.parse().map_err(|_| format!("{s:?} is not an address"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let bits = match bits {
            None => max,
            Some(b) => b
                .parse::<u8>()
                .ok()
                .filter(|&b| b <= max)
                .ok_or_else(|| format!("{s:?} has a bad prefix length"))?,
        };
        Ok(Self { addr, bits })
    }

    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    pub fn bits(&self) -> u8 {
        self.bits
    }

    /// Whether `ip` is in the block. An IPv4-mapped IPv6 address matches as
    /// IPv4, as nginx does.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.bits)).unwrap_or(0);
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.bits))
                    .unwrap_or(0);
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

/// nginx realip: the client address a trusted proxy reports.
#[derive(Debug)]
pub struct RealIp {
    pub from: Box<[Cidr]>,
    /// Lowercase header name.
    pub header: Box<[u8]>,
    pub recursive: bool,
    /// Then the address this many places from the right of X-Forwarded-For,
    /// whoever sent it. 0: not read.
    pub forwarded_hop: u32,
    /// Or, for a client in these, the last address outside of them.
    pub forwarded_from: Box<[Cidr]>,
}

impl RealIp {
    pub fn trusted(&self, ip: IpAddr) -> bool {
        self.from.iter().any(|c| c.contains(ip))
    }
}

/// A leaky bucket per key (nginx limit_req_zone and limit_req).
#[derive(Debug)]
pub struct RateZone {
    pub id: Box<str>,
    pub key: Template,
    /// Requests per 1000 seconds, as nginx keeps it.
    pub rate: u64,
    /// In thousandths of a request, like nginx's excess.
    pub burst: u64,
    pub delay: u64,
    pub status: u16,
    pub dry_run: bool,
    pub max_keys: usize,
}

/// Requests in progress per key (nginx limit_conn_zone and limit_conn).
#[derive(Debug)]
pub struct ConnZone {
    pub id: Box<str>,
    pub key: Template,
    pub max: u32,
    pub status: u16,
    pub dry_run: bool,
    pub max_keys: usize,
    /// How long a connection over the limit is held before it is closed.
    pub delay: std::time::Duration,
}

#[derive(Debug)]
pub struct AccessRule {
    pub allow: bool,
    /// `None`: every client.
    pub cidr: Option<Cidr>,
}

#[derive(Debug)]
pub struct BasicAuth {
    /// The quoted realm as sent in WWW-Authenticate.
    pub challenge: Box<[u8]>,
    pub users: Box<[BasicUser]>,
}

#[derive(Debug)]
pub struct BasicUser {
    pub name: Box<[u8]>,
    pub hash: Box<str>,
}

/// A rate limit descriptor: keys and their value templates.
pub type Descriptor = Box<[(Box<str>, Template)]>;

/// An Envoy rate limit service asked about each request.
#[derive(Debug)]
pub struct GlobalRateLimit {
    pub upstream: u32,
    pub domain: Box<str>,
    pub descriptors: Box<[Descriptor]>,
    pub timeout: Duration,
    pub failure_mode_deny: bool,
    pub status: u16,
}

#[derive(Debug)]
pub struct ForwardAuth {
    pub upstream: u32,
    pub uri: Template,
    pub timeout: Duration,
    /// Lowercase names.
    pub copy_headers: Box<[Box<[u8]>]>,
    /// The upstream is an Envoy ext_authz service, spoken to in gRPC.
    pub grpc: bool,
    /// Lowercase names of the only client headers sent. `None`: all.
    pub request_headers: Option<Box<[Box<[u8]>]>>,
    /// The request body goes along, up to this size. 0: it does not.
    pub max_body: u64,
    /// A failed check lets the request through.
    pub failure_mode_allow: bool,
    /// The check has the client's method and Host.
    pub original: bool,
    /// Any answer but 2xx is the client's as it is.
    pub pass_denial: bool,
    /// The answer when the check fails, which a 5xx then is too. `None`: 500.
    pub status_on_error: Option<u16>,
    /// Lookup slots given these values from the service's answer.
    pub sets: Box<[(u32, Template)]>,
}

/// The access settings of one route, in nginx phase order.
#[derive(Debug, Default)]
pub struct Access {
    pub rate_limits: Box<[u32]>,
    pub conn_limits: Box<[u32]>,
    pub rules: Box<[AccessRule]>,
    pub basic_auth: Option<BasicAuth>,
    pub jwt: Option<crate::auth::Jwt>,
    pub jwt_rules: Box<[crate::auth::JwtRule]>,
    pub oidc: Option<crate::auth::Oidc>,
    pub wasm: Box<[crate::wasm::WasmFilter]>,
    pub forward_auth: Option<ForwardAuth>,
    pub global_rate_limit: Option<GlobalRateLimit>,
    pub authorizations: Box<[crate::cond::Authorization]>,
    /// nginx satisfy any: one allowing check is enough.
    pub satisfy_any: bool,
    /// nginx auth_delay before a 401.
    pub auth_delay: Duration,
    /// nginx limit_except.
    pub limit_except: Option<Box<LimitExcept>>,
}

/// Requests whose method is not in `methods` use `access` (nginx
/// limit_except).
#[derive(Debug)]
pub struct LimitExcept {
    /// Uppercase; GET also allows HEAD.
    pub methods: Box<[Box<[u8]>]>,
    pub access: Access,
}

impl LimitExcept {
    /// Whether `method` is outside the list, so `access` applies.
    pub fn applies(&self, method: &[u8]) -> bool {
        let listed = |m: &[u8]| self.methods.iter().any(|x| **x == *m);
        !(listed(method) || method == b"HEAD" && listed(b"GET"))
    }
}

impl Access {
    pub fn is_empty(&self) -> bool {
        self.rate_limits.is_empty()
            && self.conn_limits.is_empty()
            && self.rules.is_empty()
            && self.basic_auth.is_none()
            && self.jwt.is_none()
            && self.jwt_rules.is_empty()
            && self.oidc.is_none()
            && self.wasm.is_empty()
            && self.forward_auth.is_none()
            && self.global_rate_limit.is_none()
            && self.authorizations.is_empty()
            && self.limit_except.is_none()
    }

    /// nginx allow/deny: the first rule that matches decides.
    pub fn allows(&self, ip: IpAddr) -> bool {
        allowed(&self.rules, ip)
    }
}

/// Response throttling of one request (nginx limit_rate, limit_rate_after).
#[derive(Debug, Clone, Copy)]
pub struct Bandwidth {
    /// Bytes per second.
    pub rate: u64,
    pub after: u64,
}

fn status(s: u32) -> Result<u16, String> {
    match s {
        0 => Ok(503),
        400..=599 => Ok(s as u16),
        _ => Err("must be 400-599".into()),
    }
}

fn max_keys(n: u32) -> usize {
    (if n == 0 { DEFAULT_MAX_KEYS } else { n }) as usize
}

/// `(field, error)` for the caller to place.
type Invalid = (String, String);

pub(crate) fn rate_zone(z: &ir::RateZone, names: &[Box<str>]) -> Result<RateZone, Invalid> {
    if z.rate_milli == 0 {
        return Err(("rate_milli".into(), "must be positive".into()));
    }
    Ok(RateZone {
        id: z.id.as_str().into(),
        key: Template::parse_in(&z.key, names).map_err(|e| ("key".to_string(), e))?,
        rate: z.rate_milli,
        burst: u64::from(z.burst) * 1000,
        delay: u64::from(z.delay) * 1000,
        status: status(z.status).map_err(|e| ("status".to_string(), e))?,
        dry_run: z.dry_run,
        max_keys: max_keys(z.max_keys),
    })
}

pub(crate) fn conn_zone(z: &ir::ConnZone, names: &[Box<str>]) -> Result<ConnZone, Invalid> {
    if z.max == 0 {
        return Err(("max".into(), "must be positive".into()));
    }
    Ok(ConnZone {
        id: z.id.as_str().into(),
        key: Template::parse_in(&z.key, names).map_err(|e| ("key".to_string(), e))?,
        max: z.max,
        status: status(z.status).map_err(|e| ("status".to_string(), e))?,
        dry_run: z.dry_run,
        max_keys: max_keys(z.max_keys),
        delay: std::time::Duration::from_millis(z.delay_ms.into()),
    })
}

pub(crate) fn real_ip(r: &ir::RealIp) -> Result<RealIp, Invalid> {
    let from = r
        .from
        .iter()
        .enumerate()
        .map(|(i, c)| Cidr::parse(c).map_err(|e| (format!("from[{i}]"), e)))
        .collect::<Result<_, _>>()?;
    let forwarded_from = r
        .forwarded_from
        .iter()
        .enumerate()
        .map(|(i, c)| Cidr::parse(c).map_err(|e| (format!("forwarded_from[{i}]"), e)))
        .collect::<Result<_, _>>()?;
    let header = if r.header.is_empty() {
        "x-real-ip"
    } else {
        &r.header
    };
    Ok(RealIp {
        from,
        header: header.to_ascii_lowercase().into_bytes().into(),
        recursive: r.recursive,
        forwarded_hop: r.forwarded_hop,
        forwarded_from,
    })
}

fn lowercase(names: &[String]) -> Box<[Box<[u8]>]> {
    names
        .iter()
        .map(|h| h.to_ascii_lowercase().into_bytes().into())
        .collect()
}

/// nginx allow and deny rules, in order.
pub(crate) fn rules(rules: &[ir::AccessRule]) -> Result<Box<[AccessRule]>, Invalid> {
    rules
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let cidr = if r.cidr.is_empty() {
                None
            } else {
                Some(Cidr::parse(&r.cidr).map_err(|e| (format!("rules[{i}].cidr"), e))?)
            };
            Ok(AccessRule {
                allow: r.allow,
                cidr,
            })
        })
        .collect()
}

/// nginx allow/deny over `rules`: the first rule that matches decides.
pub fn allowed(rules: &[AccessRule], ip: IpAddr) -> bool {
    rules
        .iter()
        .find(|r| r.cidr.is_none_or(|c| c.contains(ip)))
        .is_none_or(|r| r.allow)
}

pub(crate) fn access(
    a: &ir::Access,
    rate_zones: usize,
    conn_zones: usize,
    upstreams: usize,
    wasm_modules: usize,
    names: &[Box<str>],
) -> Result<Access, Invalid> {
    if let Some(i) = a.rate_limits.iter().position(|&z| z as usize >= rate_zones) {
        return Err((format!("rate_limits[{i}]"), "no such rate zone".into()));
    }
    if let Some(i) = a.conn_limits.iter().position(|&z| z as usize >= conn_zones) {
        return Err((
            format!("conn_limits[{i}]"),
            "no such connection zone".into(),
        ));
    }
    let rules = rules(&a.rules)?;
    let basic_auth = a.basic_auth.as_ref().map(|b| {
        let mut challenge = b"Basic realm=\"".to_vec();
        challenge.extend(
            b.realm
                .bytes()
                .filter(|&c| c >= b' ' && c != 0x7f && c != b'"'),
        );
        challenge.push(b'"');
        BasicAuth {
            challenge: challenge.into(),
            users: b
                .users
                .iter()
                .map(|u| BasicUser {
                    name: u.name.as_bytes().into(),
                    hash: u.hash.as_str().into(),
                })
                .collect(),
        }
    });
    let forward_auth = a
        .forward_auth
        .as_ref()
        .map(|f| forward_auth(f, upstreams, names))
        .transpose()
        .map_err(|(f, e)| (format!("forward_auth.{f}"), e))?;
    let global_rate_limit = match &a.global_rate_limit {
        None => None,
        Some(g) => {
            let bad = |f: &str, e: &str| (format!("global_rate_limit.{f}"), e.to_string());
            if g.upstream as usize >= upstreams {
                return Err(bad("upstream", "no such upstream"));
            }
            if g.domain.is_empty() {
                return Err(bad("domain", "is required"));
            }
            if g.status != 0 && !(400..=599).contains(&g.status) {
                return Err(bad("status", "must be 400 to 599"));
            }
            let mut descriptors = Vec::with_capacity(g.descriptors.len());
            for (i, d) in g.descriptors.iter().enumerate() {
                if d.entries.is_empty() {
                    return Err(bad(&format!("descriptors[{i}]"), "has no entries"));
                }
                let mut entries = Vec::with_capacity(d.entries.len());
                for (j, e) in d.entries.iter().enumerate() {
                    let at = format!("descriptors[{i}].entries[{j}]");
                    if e.key.is_empty() {
                        return Err(bad(&format!("{at}.key"), "is required"));
                    }
                    let v = Template::parse_in(&e.value, names)
                        .map_err(|err| (format!("global_rate_limit.{at}.value"), err))?;
                    entries.push((e.key.as_str().into(), v));
                }
                descriptors.push(entries.into());
            }
            Some(GlobalRateLimit {
                upstream: g.upstream,
                domain: g.domain.as_str().into(),
                descriptors: descriptors.into(),
                timeout: Duration::from_millis(if g.timeout_ms == 0 {
                    20
                } else {
                    g.timeout_ms.into()
                }),
                failure_mode_deny: g.failure_mode_deny,
                status: if g.status == 0 { 429 } else { g.status as u16 },
            })
        }
    };
    Ok(Access {
        rate_limits: a.rate_limits.clone().into(),
        conn_limits: a.conn_limits.clone().into(),
        rules,
        basic_auth,
        jwt: a
            .jwt
            .as_ref()
            .map(|j| match crate::auth::jwt(j, names)? {
                j if j.keys.is_empty() && j.jwks_url.is_none() => {
                    Err(("jwt.jwks".into(), "no signing keys and no jwks_url".into()))
                }
                j => Ok(j),
            })
            .transpose()?,
        jwt_rules: a
            .jwt_rules
            .iter()
            .enumerate()
            .map(|(i, r)| {
                crate::auth::jwt_rule(r, names).map_err(|(p, e)| (format!("jwt_rules[{i}].{p}"), e))
            })
            .collect::<Result<_, _>>()?,
        oidc: a.oidc.as_ref().map(crate::auth::oidc).transpose()?,
        wasm: a
            .wasm
            .iter()
            .enumerate()
            .map(|(i, f)| {
                crate::wasm::filter(f, wasm_modules, upstreams, names)
                    .map_err(|(p, e)| (format!("wasm[{i}].{p}"), e))
            })
            .collect::<Result<_, _>>()?,
        forward_auth,
        global_rate_limit,
        authorizations: a
            .authorizations
            .iter()
            .enumerate()
            .map(|(i, z)| {
                crate::cond::Authorization::build(z)
                    .map_err(|(f, e)| (format!("authorizations[{i}].{f}"), e))
            })
            .collect::<Result<_, _>>()?,
        satisfy_any: a.satisfy_any,
        auth_delay: Duration::from_millis(a.auth_delay_ms.into()),
        limit_except: match &a.limit_except {
            None => None,
            Some(l) => {
                if l.methods.is_empty() {
                    return Err(("limit_except.methods".into(), "must list a method".into()));
                }
                let inner = l
                    .access
                    .as_ref()
                    .map(|a| access(a, rate_zones, conn_zones, upstreams, wasm_modules, names));
                let inner = match inner {
                    None => Access::default(),
                    Some(r) => r.map_err(|(f, e)| (format!("limit_except.access.{f}"), e))?,
                };
                if inner.limit_except.is_some() {
                    return Err((
                        "limit_except.access.limit_except".into(),
                        "cannot nest".into(),
                    ));
                }
                Some(Box::new(LimitExcept {
                    methods: l
                        .methods
                        .iter()
                        .map(|m| m.to_ascii_uppercase().into_bytes().into())
                        .collect(),
                    access: inner,
                }))
            }
        },
    })
}

pub(crate) fn forward_auth(
    f: &ir::ForwardAuth,
    upstreams: usize,
    names: &[Box<str>],
) -> Result<ForwardAuth, Invalid> {
    if f.upstream as usize >= upstreams {
        return Err(("upstream".into(), "no such upstream".into()));
    }
    if f.grpc && !f.sets.is_empty() {
        return Err(("sets".into(), "does not apply with grpc".into()));
    }
    let status_on_error = match f.status_on_error {
        0 => None,
        s @ 400..=599 => Some(s as u16),
        _ => return Err(("status_on_error".into(), "must be 400 to 599".into())),
    };
    let sets = f
        .sets
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let var = names.iter().position(|n| **n == *s.name).ok_or_else(|| {
                (
                    format!("sets[{i}].name"),
                    format!("${} is not a set variable", s.name),
                )
            })?;
            let value =
                Template::parse_in(&s.value, names).map_err(|e| (format!("sets[{i}].value"), e))?;
            Ok((var as u32, value))
        })
        .collect::<Result<_, Invalid>>()?;
    Ok(ForwardAuth {
        upstream: f.upstream,
        uri: Template::parse_in(&f.uri, names).map_err(|e| ("uri".to_string(), e))?,
        timeout: Duration::from_millis(if f.timeout_ms == 0 {
            60_000
        } else {
            f.timeout_ms.into()
        }),
        copy_headers: lowercase(&f.copy_headers),
        grpc: f.grpc,
        request_headers: f.limit_headers.then(|| lowercase(&f.request_headers)),
        max_body: f.max_body,
        failure_mode_allow: f.failure_mode_allow,
        original: f.original,
        pass_denial: f.pass_denial,
        status_on_error,
        sets,
    })
}

/// A byte rate shared by every request that uses it.
#[derive(Debug)]
pub struct BandwidthZone {
    pub id: Box<str>,
    /// Bytes per second, not zero.
    pub rate: u64,
}

/// The bodies of a route that draw from a [`BandwidthZone`].
#[derive(Debug, Clone, Copy)]
pub struct SharedBandwidth {
    /// Index into `Runtime::bandwidth_zones`.
    pub zone: u32,
    pub request: bool,
    pub response: bool,
}

pub(crate) fn bandwidth_zone(z: &ir::BandwidthZone) -> Result<BandwidthZone, Invalid> {
    if z.rate == 0 {
        return Err(("rate".into(), "must be positive".into()));
    }
    Ok(BandwidthZone {
        id: z.id.as_str().into(),
        rate: z.rate,
    })
}

pub(crate) fn shared_bandwidth(
    b: &ir::SharedBandwidth,
    zones: usize,
) -> Result<SharedBandwidth, Invalid> {
    if b.zone as usize >= zones {
        return Err(("zone".into(), "no such bandwidth zone".into()));
    }
    Ok(SharedBandwidth {
        zone: b.zone,
        request: b.request,
        response: b.response,
    })
}

/// Turns requests away while too few of the recent ones succeeded.
#[derive(Debug)]
pub struct AdmissionZone {
    pub id: Box<str>,
    pub window: std::time::Duration,
    /// Success rate below which requests are turned away, in (0, 1].
    pub threshold: f64,
    pub aggression: f64,
    pub min_rps: u32,
    /// Share turned away at most, in [0, 1].
    pub max_rejection: f64,
    pub http_success: Box<[(u16, u16)]>,
    pub grpc_success: Box<[u32]>,
}

pub(crate) fn admission_zone(z: &ir::AdmissionZone) -> Result<AdmissionZone, Invalid> {
    let bad = |f: &str, e: &str| Err((f.into(), e.into()));
    if z.window_ms == 0 {
        return bad("window_ms", "must be positive");
    }
    if !(1..=10_000).contains(&z.threshold_bp) {
        return bad("threshold_bp", "must be 1 to 10000");
    }
    if !z.aggression.is_finite() || z.aggression <= 0.0 {
        return bad("aggression", "must be positive");
    }
    if z.max_rejection_bp > 10_000 {
        return bad("max_rejection_bp", "must be at most 10000");
    }
    let http_success = z
        .http_success
        .iter()
        .map(|r| Some((u16::try_from(r.first).ok()?, u16::try_from(r.last).ok()?)))
        .collect::<Option<_>>();
    let Some(http_success) = http_success else {
        return bad("http_success", "no such status");
    };
    Ok(AdmissionZone {
        id: z.id.as_str().into(),
        window: std::time::Duration::from_millis(z.window_ms.into()),
        threshold: f64::from(z.threshold_bp) / 10_000.0,
        aggression: z.aggression,
        min_rps: z.min_rps,
        max_rejection: f64::from(z.max_rejection_bp) / 10_000.0,
        http_success,
        grpc_success: z.grpc_success.as_slice().into(),
    })
}

pub(crate) fn bandwidth(b: &ir::Bandwidth) -> Option<Bandwidth> {
    (b.rate > 0).then_some(Bandwidth {
        rate: b.rate,
        after: b.after,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_match() {
        let c = Cidr::parse("10.1.0.0/16").unwrap();
        assert!(c.contains("10.1.2.3".parse().unwrap()));
        assert!(!c.contains("10.2.0.1".parse().unwrap()));
        assert!(c.contains("::ffff:10.1.0.9".parse().unwrap()));
        let one = Cidr::parse("2001:db8::1").unwrap();
        assert!(one.contains("2001:db8::1".parse().unwrap()));
        assert!(!one.contains("2001:db8::2".parse().unwrap()));
        assert!(
            Cidr::parse("0.0.0.0/0")
                .unwrap()
                .contains("1.2.3.4".parse().unwrap())
        );
        for bad in ["10.0.0.0/33", "x", "10.0.0.0/"] {
            assert!(Cidr::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn global_rate_limit_checks() {
        let g = |f: &dyn Fn(&mut ir::GlobalRateLimit)| {
            let mut g = ir::GlobalRateLimit {
                upstream: 0,
                domain: "edge".into(),
                descriptors: vec![ir::RateLimitDescriptor {
                    entries: vec![ir::RateLimitEntry {
                        key: "ip".into(),
                        value: "$remote_addr".into(),
                    }],
                }],
                ..Default::default()
            };
            f(&mut g);
            access(
                &ir::Access {
                    global_rate_limit: Some(g),
                    ..Default::default()
                },
                0,
                0,
                1,
                0,
                &[],
            )
        };
        let ok = g(&|_| {}).unwrap();
        let rl = ok.global_rate_limit.as_ref().unwrap();
        assert_eq!((rl.status, rl.timeout), (429, Duration::from_millis(20)));
        assert!(!ok.is_empty());
        let field = |f: &dyn Fn(&mut ir::GlobalRateLimit)| g(f).unwrap_err().0;
        assert_eq!(field(&|g| g.upstream = 1), "global_rate_limit.upstream");
        assert_eq!(field(&|g| g.domain.clear()), "global_rate_limit.domain");
        assert_eq!(field(&|g| g.status = 200), "global_rate_limit.status");
        assert_eq!(
            field(&|g| g.descriptors[0].entries.clear()),
            "global_rate_limit.descriptors[0]"
        );
        assert_eq!(
            field(&|g| g.descriptors[0].entries[0].key.clear()),
            "global_rate_limit.descriptors[0].entries[0].key"
        );
    }

    #[test]
    fn first_rule_decides() {
        let a = access(
            &ir::Access {
                rules: vec![
                    ir::AccessRule {
                        allow: false,
                        cidr: "192.168.1.1".into(),
                    },
                    ir::AccessRule {
                        allow: true,
                        cidr: "192.168.1.0/24".into(),
                    },
                    ir::AccessRule {
                        allow: false,
                        cidr: String::new(),
                    },
                ],
                ..Default::default()
            },
            0,
            0,
            0,
            0,
            &[],
        )
        .unwrap();
        assert!(!a.allows("192.168.1.1".parse().unwrap()));
        assert!(a.allows("192.168.1.2".parse().unwrap()));
        assert!(!a.allows("10.0.0.1".parse().unwrap()));
        assert!(Access::default().allows("10.0.0.1".parse().unwrap()));
    }
}
