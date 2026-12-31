//! nginx post_read and access phases: realip, allow/deny, auth_basic,
//! auth_jwt and OpenID Connect. Limits are in `limits`, auth_request (forward
//! auth) in `extauth`.

use std::net::{IpAddr, SocketAddr};

use proxelo_snapshot::{Access, Auth, Authorization, BasicAuth, RealIp, WasmPhase};

use crate::Active;
use crate::conn::Conn;
use crate::exchange::Exchange;
use crate::proxy_status::Failure;

/// Parses an address as nginx ngx_parse_addr_port: `ip`, `ip:port` or
/// `[ip]:port`.
fn parse_addr(s: &[u8]) -> Option<SocketAddr> {
    let s = std::str::from_utf8(s).ok()?;
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, 0));
    }
    s.parse().ok()
}

enum Found {
    Declined,
    Ok,
    Done,
}

/// nginx ngx_http_get_forwarded_addr_internal over one header value.
fn forwarded_in(addr: &mut SocketAddr, value: &[u8], ri: &RealIp) -> Found {
    let mut found = false;
    let mut len = value.len();
    loop {
        if !ri.trusted(addr.ip()) {
            return if found { Found::Done } else { Found::Declined };
        }
        let mut end = len;
        while end > 1 && matches!(value[end - 1], b' ' | b',') {
            end -= 1;
        }
        let start = value[..end]
            .iter()
            .rposition(|&c| c == b' ' || c == b',')
            .map_or(0, |i| i + 1);
        let Some(a) = parse_addr(&value[start..end]) else {
            return if found { Found::Done } else { Found::Declined };
        };
        *addr = a;
        found = true;
        if !ri.recursive || start == 0 {
            return Found::Ok;
        }
        len = start - 1;
    }
}

/// nginx ngx_http_get_forwarded_addr over the X-Forwarded-For headers,
/// from the last: whether `addr` changed.
pub(crate) fn forwarded_for(x: &Exchange, addr: &mut SocketAddr, ri: &RealIp) -> bool {
    let mut rc = Found::Declined;
    let mut found = false;
    for h in x.req.headers.iter().rev() {
        if !h.name.get(&x.head).eq_ignore_ascii_case(b"x-forwarded-for") {
            continue;
        }
        rc = forwarded_in(addr, h.value.get(&x.head), ri);
        if !ri.recursive {
            break;
        }
        if matches!(rc, Found::Declined) && found {
            rc = Found::Done;
            break;
        }
        if !matches!(rc, Found::Ok) {
            break;
        }
        found = true;
    }
    !matches!(rc, Found::Declined)
}

/// The client X-Forwarded-For gives by Envoy's rules
/// (getLastAddressFromXFF and getLastNonTrustedAddressFromXFF).
fn forwarded_client(x: &Exchange, ri: &RealIp) -> Option<IpAddr> {
    let from_right = || {
        x.req
            .headers
            .iter()
            .rev()
            .filter(|h| h.name.get(&x.head).eq_ignore_ascii_case(b"x-forwarded-for"))
            .flat_map(|h| h.value.get(&x.head).rsplit(|&c| c == b','))
    };
    let parse = |s: &[u8]| std::str::from_utf8(s.trim_ascii()).ok()?.parse().ok();
    if ri.forwarded_from.is_empty() {
        let skip = ri.forwarded_hop.checked_sub(1)?;
        return parse(from_right().nth(skip as usize)?);
    }
    let trusted = |ip| ri.forwarded_from.iter().any(|c| c.contains(ip));
    // Envoy reads no list of more than 20.
    if !trusted(x.peer.ip()) || from_right().nth(20).is_some() {
        return None;
    }
    let mut last = None;
    for s in from_right() {
        let ip = parse(s)?;
        last = Some(ip);
        if !trusted(ip) {
            break;
        }
    }
    last
}

/// nginx realip: replaces the client address with the one the trusted proxy
/// in front reported. X-Forwarded-For headers are read from the last.
pub(crate) fn real_ip(x: &mut Exchange, ri: &RealIp) {
    let mut addr = x.peer;
    let changed = if &*ri.header == b"proxy_protocol" {
        // nginx real_ip_header proxy_protocol: the header's source, port
        // included, when the connection comes from a trusted address.
        match &x.proxy {
            Some(h) if ri.trusted(addr.ip()) => {
                addr = h.src;
                true
            }
            _ => false,
        }
    } else if &*ri.header == b"x-forwarded-for" {
        forwarded_for(x, &mut addr, ri)
    } else {
        match x.request_header(&ri.header) {
            Some(v) => !matches!(forwarded_in(&mut addr, v, ri), Found::Declined),
            None => false,
        }
    };
    if changed {
        x.peer = addr;
    }
    if let Some(ip) = forwarded_client(x, ri) {
        x.peer = SocketAddr::new(ip, 0);
    }
}

/// Decodes base64 into `out`. `None` for bad input.
fn base64_into(s: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let mut acc = 0u32;
    let mut bits = 0;
    for &c in s {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(())
}

/// The `user:password` of a Basic Authorization header, decoded into `out`,
/// as nginx ngx_http_auth_basic_user. Returns the position of the colon.
pub(crate) fn basic_credentials(x: &Exchange, out: &mut Vec<u8>) -> Option<usize> {
    out.clear();
    let v = x.request_header(b"authorization")?;
    if v.len() < 6 || !v[..6].eq_ignore_ascii_case(b"basic ") {
        return None;
    }
    let enc = v[6..].trim_ascii_start();
    if enc.is_empty() {
        return None;
    }
    base64_into(enc, out)?;
    match out.iter().position(|&c| c == b':') {
        Some(0) | None => None,
        Some(i) => Some(i),
    }
}

/// nginx auth_basic. `Err(401)` carries the challenge in `x.auth_header`.
fn basic(x: &mut Exchange, b: &BasicAuth) -> Result<(), u16> {
    let mut creds = std::mem::take(&mut x.scratch);
    let found = basic_credentials(x, &mut creds).filter(|&colon| {
        let (user, pass) = (&creds[..colon], &creds[colon + 1..]);
        b.users
            .iter()
            .find(|u| *u.name == *user)
            .is_some_and(|u| crate::passwd::verify(pass, &u.hash))
    });
    if let Some(colon) = found {
        x.auth_user.extend_from_slice(&creds[..colon]);
    }
    creds.clear();
    x.scratch = creds;
    if found.is_some() {
        return Ok(());
    }
    x.auth_header.clear();
    x.auth_header.extend_from_slice(b"WWW-Authenticate: ");
    x.auth_header.extend_from_slice(&b.challenge);
    x.auth_header.extend_from_slice(b"\r\n");
    Err(401)
}

/// The checks that need no I/O: allow/deny and basic auth.
pub(crate) fn check(x: &mut Exchange, a: &Access) -> Result<(), u16> {
    if !a.allows(x.peer.ip()) {
        return Err(403);
    }
    if let Some(b) = &a.basic_auth {
        basic(x, b)?;
    }
    Ok(())
}

/// What is known of the connection of `x` itself, with its SNI name.
pub(crate) fn connection_auth<'a>(x: &'a Exchange, server_name: &'a [u8]) -> Auth<'a> {
    let h = x.proxy.as_ref();
    Auth {
        principal: h.and_then(|h| h.identity.as_deref()).unwrap_or_default(),
        source: Some(h.map_or(x.conn_peer, |h| h.src)),
        destination: Some(x.destination()),
        server_name,
        ..Auth::default()
    }
}

/// The CEL allow and deny expressions, over what the checks before found.
fn authorize(x: &Exchange, a: &Access) -> Result<(), u16> {
    if a.authorizations.is_empty() {
        return Ok(());
    }
    let request_path = x.received_path();
    let cert = x
        .tls
        .as_ref()
        .filter(|t| matches!(t.verify, crate::tls::ClientVerify::Success));
    let auth = Auth {
        user: &x.auth_user,
        // Without the policy here they are an earlier route's.
        claims: x
            .jwt
            .as_ref()
            .filter(|_| a.jwt.is_some() || !a.jwt_rules.is_empty())
            .map(|v| &v.claims),
        cert_subject: cert.map_or("", |t| &t.client_subject),
        cert_issuer: cert.map_or("", |t| &t.client_issuer),
        oidc_subject: if a.oidc.is_some() { &x.oidc_sub } else { b"" },
        oidc_email: if a.oidc.is_some() { &x.oidc_email } else { b"" },
        request_path: &request_path,
        ..connection_auth(x, x.tls.as_ref().map_or(b"", |t| &t.server_name))
    };
    if Authorization::pass(&a.authorizations, x, &auth) {
        Ok(())
    } else {
        Err(403)
    }
}

impl Conn {
    /// Runs the access phase of `route` in `site`. `Err` is the status to
    /// answer through the error pages.
    pub(crate) async fn access(
        &mut self,
        active: &Active,
        site: u32,
        route: u32,
    ) -> Result<(), u16> {
        let rt = &active.rt;
        let mut a = &rt.sites[site as usize].routes[route as usize].access;
        // The client's versions are dropped even when another check lets the
        // request in and the forward auth is not asked.
        self.x.auth_names.clear();
        self.x.auth_resp.clear();
        let (lines, names) = self.x.auth_out_site;
        self.x.auth_out.truncate(lines);
        self.x.auth_out_names.truncate(names);
        self.x.denied = false;
        self.x.auth_user.clear();
        let inner = a.limit_except.as_ref().map(|l| &l.access);
        for f in [Some(a), inner].into_iter().flatten() {
            for n in f.forward_auth.iter().flat_map(|f| f.copy_headers.iter()) {
                self.x.auth_names.extend_from_slice(n);
                self.x.auth_names.push(b'\n');
            }
        }
        // nginx limit_except: the inner location's settings replace the
        // route's for methods outside the list.
        if let Some(l) = &a.limit_except
            && l.applies(self.x.req.method_span.get(&self.x.head))
        {
            a = &l.access;
        }
        // What a route before an internal redirect found may come from an
        // issuer this route does not trust, and satisfy any can skip the
        // check that would replace it.
        if a.jwt.is_some() || !a.jwt_rules.is_empty() {
            self.x.jwt = None;
        }
        if a.oidc.is_some() {
            self.x.oidc_sub.clear();
            self.x.oidc_email.clear();
        }
        let r = self.checks(active, site, route, a).await;
        if r == Err(401) && !a.auth_delay.is_zero() {
            tokio::time::sleep(a.auth_delay).await;
        }
        r
    }

    /// The access checks of `a` in nginx phase order.
    async fn checks(
        &mut self,
        active: &Active,
        site: u32,
        route: u32,
        a: &Access,
    ) -> Result<(), u16> {
        let rt = &active.rt;
        if !self.x.limited && (!a.rate_limits.is_empty() || !a.conn_limits.is_empty()) {
            self.x.limited = true;
            match crate::limits::rate(&mut self.x, rt, &active.zones, &a.rate_limits) {
                crate::limits::Limited::Pass => {}
                crate::limits::Limited::Delay(d) => tokio::time::sleep(d).await,
                crate::limits::Limited::Reject(s) => {
                    self.x.failure = Some(Failure::RateLimited);
                    return Err(s);
                }
            }
            crate::limits::conn(
                &mut self.x,
                rt,
                &active.zones,
                &a.conn_limits,
                &mut self.holds,
            )?;
        }
        if let Some(g) = &a.global_rate_limit {
            self.global_rate_limit(active, g).await?;
        }
        if a.satisfy_any {
            return self.satisfy_any(active, site, route, a).await;
        }
        check(&mut self.x, a)?;
        // An internal redirect does not run plugins again.
        let plugins = (!a.wasm.is_empty() && self.wasm.is_empty())
            .then(|| &active.wasm[site as usize][route as usize]);
        if let Some(p) = plugins {
            self.wasm_request(p, WasmPhase::Authn, &active.upstreams)
                .await?;
        }
        if let Some(j) = &a.jwt {
            crate::jwt::check(&mut self.x, j).await?;
        }
        if !a.jwt_rules.is_empty() {
            Box::pin(crate::jwt::check_rules(&mut self.x, &a.jwt_rules)).await?;
        }
        if let Some(o) = &a.oidc {
            Box::pin(crate::oidc::check(&mut self.x, o)).await?;
        }
        if let Some(p) = plugins {
            self.wasm_request(p, WasmPhase::Authz, &active.upstreams)
                .await?;
        }
        authorize(&self.x, a)?;
        if let Some(p) = plugins {
            self.wasm_request(p, WasmPhase::Unspecified, &active.upstreams)
                .await?;
        }
        if let Some(f) = &a.forward_auth {
            self.forward_auth(active, f).await?;
        }
        Ok(())
    }

    /// nginx satisfy any over the access modules, in phase order: the first
    /// that allows ends the phase. Denials are remembered, a 401 over a 403,
    /// and answered when none allows. Errors other than 401 and 403 end it
    /// at once.
    async fn satisfy_any(
        &mut self,
        active: &Active,
        site: u32,
        route: u32,
        a: &Access,
    ) -> Result<(), u16> {
        let mut denied = 0u16;
        let tally = |r: Result<(), u16>, denied: &mut u16| -> Result<bool, u16> {
            match r {
                Ok(()) => Ok(true),
                Err(s @ (401 | 403)) => {
                    if *denied != 401 {
                        *denied = s;
                    }
                    Ok(false)
                }
                Err(s) => Err(s),
            }
        };
        let plugins = (!a.wasm.is_empty() && self.wasm.is_empty())
            .then(|| &active.wasm[site as usize][route as usize]);
        if let Some(p) = plugins {
            self.wasm_request(p, WasmPhase::Authn, &active.upstreams)
                .await?;
        }
        let mut allowed = false;
        if !a.rules.is_empty() {
            let r = if a.allows(self.x.peer.ip()) {
                Ok(())
            } else {
                Err(403)
            };
            allowed = tally(r, &mut denied)?;
        }
        if !allowed && let Some(b) = &a.basic_auth {
            allowed = tally(basic(&mut self.x, b), &mut denied)?;
        }
        if !allowed && let Some(j) = &a.jwt {
            allowed = tally(crate::jwt::check(&mut self.x, j).await, &mut denied)?;
        }
        if !allowed && !a.jwt_rules.is_empty() {
            allowed = tally(
                Box::pin(crate::jwt::check_rules(&mut self.x, &a.jwt_rules)).await,
                &mut denied,
            )?;
        }
        if !allowed && let Some(o) = &a.oidc {
            allowed = tally(
                Box::pin(crate::oidc::check(&mut self.x, o)).await,
                &mut denied,
            )?;
        }
        if !allowed && let Some(f) = &a.forward_auth {
            let r = self.forward_auth(active, f).await;
            allowed = tally(r, &mut denied)?;
            // An earlier check's 401 is answered over the service's 403.
            if self.x.denied && r != Err(denied) {
                self.x.denied = false;
                self.wasm_local = None;
            }
        }
        if allowed {
            // nginx drops the challenge of a module that asked before.
            self.x.auth_header.clear();
        } else if denied != 0 {
            return Err(denied);
        }
        if let Some(p) = plugins {
            self.wasm_request(p, WasmPhase::Authz, &active.upstreams)
                .await?;
        }
        authorize(&self.x, a)?;
        if let Some(p) = plugins {
            self.wasm_request(p, WasmPhase::Unspecified, &active.upstreams)
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxelo_snapshot::Cidr;

    fn exchange(peer: &str, headers: &[(&str, &str)]) -> Exchange {
        let mut x = Exchange::new("127.0.0.1:80".parse().unwrap(), peer.parse().unwrap());
        let mut head = String::from("GET / HTTP/1.1\r\nHost: a\r\n");
        for (n, v) in headers {
            head.push_str(&format!("{n}: {v}\r\n"));
        }
        head.push_str("\r\n");
        x.head = head.into_bytes();
        assert!(proxelo_http1::parse_request(&x.head, &mut x.req).unwrap());
        x.begin().unwrap();
        x
    }

    fn ri(from: &[&str], header: &str, recursive: bool) -> RealIp {
        RealIp {
            from: from.iter().map(|c| Cidr::parse(c).unwrap()).collect(),
            header: header.as_bytes().into(),
            recursive,
            forwarded_hop: 0,
            forwarded_from: Box::default(),
        }
    }

    #[test]
    fn forwarded_clients_as_envoy() {
        let peer = "192.0.2.1:5000";
        let client = |hop, from: &[&str], headers: &[&str]| {
            let headers: Vec<_> = headers.iter().map(|v| ("X-Forwarded-For", *v)).collect();
            let mut x = exchange(peer, &headers);
            let mut r = ri(&["127.0.0.1"], "proxy_protocol", false);
            r.forwarded_hop = hop;
            r.forwarded_from = from.iter().map(|c| Cidr::parse(c).unwrap()).collect();
            real_ip(&mut x, &r);
            x.peer.ip().to_string()
        };
        let kept = "192.0.2.1";
        for (hop, headers, want) in [
            (0, &["1.1.1.1"][..], kept),
            (1, &[], kept),
            (1, &["1.1.1.1, 2.2.2.2"], "2.2.2.2"),
            (2, &["1.1.1.1, 2.2.2.2"], "1.1.1.1"),
            (3, &["1.1.1.1, 2.2.2.2"], kept),
            // Several headers are one list.
            (1, &["1.1.1.1", "2001:db8::1"], "2001:db8::1"),
            (2, &["1.1.1.1", "2.2.2.2"], "1.1.1.1"),
            // Only addresses count, without a port.
            (1, &["1.1.1.1,"], kept),
            (1, &["1.1.1.1, unknown"], kept),
            (1, &["1.1.1.1:80"], kept),
        ] {
            assert_eq!(client(hop, &[], headers), want, "{hop} {headers:?}");
        }
        let near = ["192.0.2.0/24", "10.0.0.0/8"];
        for (from, headers, want) in [
            (&near[..], &["1.1.1.1, 2.2.2.2, 10.0.0.1"][..], "2.2.2.2"),
            (&near, &["10.0.0.2, 10.0.0.1"], "10.0.0.2"),
            (&near, &["1.1.1.1, x, 10.0.0.1"], kept),
            (&near, &["1.1.1.1, 10.0.0.1,"], kept),
            (&near, &[&vec!["1.1.1.1"; 20].join(",")], "1.1.1.1"),
            (&near, &[&vec!["1.1.1.1"; 21].join(",")], kept),
            (&near, &[], kept),
            // The client itself is not trusted.
            (&["10.0.0.0/8"], &["1.1.1.1"], kept),
        ] {
            assert_eq!(client(0, from, headers), want, "{from:?} {headers:?}");
        }
    }

    #[test]
    fn real_ip_from_trusted_proxies() {
        let xff = [("X-Forwarded-For", "1.1.1.1, 10.0.0.2, 10.0.0.3")];
        // Not recursive: the last address.
        let mut x = exchange("10.0.0.1:5000", &xff);
        real_ip(&mut x, &ri(&["10.0.0.0/8"], "x-forwarded-for", false));
        assert_eq!(x.peer, "10.0.0.3:0".parse().unwrap());
        // Recursive: the last untrusted one.
        let mut x = exchange("10.0.0.1:5000", &xff);
        real_ip(&mut x, &ri(&["10.0.0.0/8"], "x-forwarded-for", true));
        assert_eq!(x.peer, "1.1.1.1:0".parse().unwrap());
        // An untrusted peer is kept.
        let mut x = exchange("192.0.2.1:5000", &xff);
        real_ip(&mut x, &ri(&["10.0.0.0/8"], "x-forwarded-for", true));
        assert_eq!(x.peer, "192.0.2.1:5000".parse().unwrap());
        let mut x = exchange("10.0.0.1:5000", &[("X-Real-IP", "[2001:db8::1]:443")]);
        real_ip(&mut x, &ri(&["10.0.0.0/8"], "x-real-ip", false));
        assert_eq!(x.peer, "[2001:db8::1]:443".parse().unwrap());
        // begin() restores the connection's address for the next request.
        x.begin().unwrap();
        assert_eq!(x.peer, "10.0.0.1:5000".parse().unwrap());
    }

    #[test]
    fn real_ip_from_proxy_protocol() {
        let header = crate::pp::Header {
            src: "203.0.113.7:4000".parse().unwrap(),
            dst: "10.0.0.9:443".parse().unwrap(),
            identity: None,
            workload: false,
        };
        let mut x = exchange("10.0.0.1:5000", &[("X-Real-IP", "1.1.1.1")]);
        x.proxy = Some(header.clone());
        real_ip(&mut x, &ri(&["10.0.0.0/8"], "proxy_protocol", false));
        assert_eq!(x.peer, header.src);
        // Untrusted, or no header read: kept.
        let mut x = exchange("192.0.2.1:5000", &[]);
        x.proxy = Some(header.clone());
        real_ip(&mut x, &ri(&["10.0.0.0/8"], "proxy_protocol", false));
        assert_eq!(x.peer, "192.0.2.1:5000".parse().unwrap());
        let mut x = exchange("10.0.0.1:5000", &[]);
        real_ip(&mut x, &ri(&["10.0.0.0/8"], "proxy_protocol", false));
        assert_eq!(x.peer, "10.0.0.1:5000".parse().unwrap());
    }

    #[test]
    fn basic_auth() {
        let b = BasicAuth {
            challenge: (*b"Basic realm=\"r\"").into(),
            users: [proxelo_snapshot::BasicUser {
                name: (*b"alice").into(),
                hash: "{PLAIN}secret".into(),
            }]
            .into(),
        };
        // alice:secret
        let mut x = exchange("1.2.3.4:1", &[("Authorization", "Basic YWxpY2U6c2VjcmV0")]);
        assert_eq!(basic(&mut x, &b), Ok(()));
        // alice:wrong
        let mut x = exchange("1.2.3.4:1", &[("Authorization", "basic  YWxpY2U6d3Jvbmc=")]);
        assert_eq!(basic(&mut x, &b), Err(401));
        assert_eq!(x.auth_header, b"WWW-Authenticate: Basic realm=\"r\"\r\n");
        let mut x = exchange("1.2.3.4:1", &[]);
        assert_eq!(basic(&mut x, &b), Err(401));
    }
}
