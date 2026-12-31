//! Proxy targets chosen per request (nginx proxy_pass with variables):
//! the expanded host picks a fixed upstream by its host, or is resolved
//! with the dynamic upstream's resolver into a state of its own, kept as
//! long as the answer is valid.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::ops::Deref;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use proxelo_snapshot::{Runtime, Target, Template};

use crate::Active;
use crate::exchange::Exchange;
use crate::health::{Answer, ResolveName};
use crate::proxy_status::Failure;
use crate::upstream::{Reuse, State};

/// Resolved names kept at most; past it the expired ones go, then all.
const MAX_NAMES: usize = 1024;

/// How long the state of an IP address target is kept.
const LITERAL_FOR: Duration = Duration::from_secs(3600);

/// Resolved states by dynamic upstream and lowercase host:port, with
/// until when they are valid.
type Names = HashMap<(u32, Box<str>), (Arc<State>, Instant)>;

/// The resolved names of one snapshot.
pub(crate) struct Cache {
    shards: usize,
    /// Non-dynamic upstreams by lowercase host; the first of a host wins.
    fixed: HashMap<Box<str>, u32>,
    names: Mutex<Names>,
}

/// The state a proxy goes to.
pub(crate) enum Ups<'a> {
    Fixed(&'a State),
    Dynamic(Arc<State>),
}

impl Deref for Ups<'_> {
    type Target = State;

    fn deref(&self) -> &State {
        match self {
            Self::Fixed(s) => s,
            Self::Dynamic(s) => s,
        }
    }
}

impl Cache {
    pub fn new(rt: &Runtime, shards: usize) -> Self {
        let fixed = rt
            .upstreams
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, u)| !u.dynamic && !u.host.is_empty())
            .map(|(i, u)| (u.host.to_ascii_lowercase().into(), i as u32))
            .collect();
        Self {
            shards,
            fixed,
            names: Mutex::default(),
        }
    }
}

/// A target expanded for a request: $proxy_host and the URI to request
/// (`x.target_uri`, empty for the client's) are set. `Err` is the status.
pub(crate) fn expand(active: &Active, x: &mut Exchange, up: u32, t: &Template) -> Result<(), u16> {
    parse(active, x, up, t, true).map(drop)
}

/// The expanded target: host, port and whether it has a URI. For a
/// request (`http`) the port defaults by scheme and $proxy_host and
/// `x.target_uri` are set.
fn parse(
    active: &Active,
    x: &mut Exchange,
    up: u32,
    t: &Template,
    http: bool,
) -> Result<(String, Box<str>, Option<u16>), u16> {
    crate::vars::expand(x, t);
    let Ok(v) = std::str::from_utf8(&x.tmpl).map(str::to_owned) else {
        return Err(500);
    };
    let Some((host, port, uri)) = split(&v) else {
        eprintln!("invalid proxy target \"{v}\"");
        return Err(500);
    };
    let host: Box<str> = host.into();
    let default = if active.rt.upstreams[up as usize].tls.is_some() {
        443
    } else {
        80
    };
    let port = if http {
        proxy_host(&mut x.proxy_host, &host, port, default);
        x.target_uri.clear();
        if uri.starts_with('?') {
            x.target_uri.push(b'/');
        }
        x.target_uri.extend_from_slice(uri.as_bytes());
        Some(port.unwrap_or(default))
    } else if uri.is_empty() {
        port
    } else {
        eprintln!("invalid proxy target \"{v}\"");
        return Err(500);
    };
    let authority = v[..v.len() - uri.len()].to_ascii_lowercase();
    Ok((authority, host, port))
}

/// The upstream index and state of a proxy to upstream `up`, through
/// `target` when it has one; for a request (`http`) as [`expand`] does.
/// `Err` is the status: 500 for a bad target, 502 when it cannot be
/// resolved.
pub(crate) async fn upstream<'a>(
    active: &'a Active,
    x: &mut Exchange,
    up: u32,
    target: Option<&Template>,
    http: bool,
) -> Result<(u32, Ups<'a>), u16> {
    let Some(t) = target else {
        if http {
            x.target_uri.clear();
        }
        return Ok((up, Ups::Fixed(&active.upstreams[up as usize])));
    };
    let (authority, host, port) = parse(active, x, up, t, http)?;
    let cache = &active.dynamic;
    if let Some(&u) = cache.fixed.get(authority.as_str()) {
        return Ok((u, Ups::Fixed(&active.upstreams[u as usize])));
    }
    let Some(port) = port else {
        eprintln!("no port in upstream \"{authority}\"");
        return Err(500);
    };
    let rt_up = &active.rt.upstreams[up as usize];
    let key = (up, format!("{}:{port}", host.to_ascii_lowercase()).into());
    let now = Instant::now();
    if let Some((s, until)) = cache.lock().get(&key)
        && *until > now
    {
        return Ok((up, Ups::Dynamic(s.clone())));
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(&host);
    let literal = bare.parse::<IpAddr>();
    let (addrs, every) = match literal {
        Ok(ip) => (vec![SocketAddr::new(ip, port)].into(), LITERAL_FOR),
        Err(_) => {
            if rt_up.resolver.is_none() && !rt_up.system_resolver {
                eprintln!("no resolver defined to resolve {host}");
                return Err(502);
            }
            let name = ResolveName {
                address: key.1.to_string(),
                resolver: rt_up.resolver.clone(),
                every: None,
            };
            match crate::health::resolve(&name).await {
                Answer::Found(a, every) => (a, every),
                _ => {
                    eprintln!("{host} could not be resolved");
                    x.failure = Some(Failure::Dns);
                    return Err(502);
                }
            }
        }
    };
    let targets: Vec<Target> = addrs
        .iter()
        .map(|&addr| Target {
            addr: addr.into(),
            name: key.1.clone(),
            weight: 1,
            backup: false,
            down: false,
            max_conns: 0,
            slow_start: Duration::ZERO,
            route: "".into(),
            zone: "".into(),
            service: "".into(),
        })
        .collect();
    let state = State::with_targets(
        rt_up,
        &targets,
        "",
        bare,
        cache.shards,
        &Reuse::default(),
        &active.rt.certificates,
    )
    .map(Arc::new)
    .map_err(|e| {
        eprintln!("proxy target {authority}: {e}");
        500u16
    })?;
    let mut names = cache.lock();
    if names.len() >= MAX_NAMES {
        names.retain(|_, (_, until)| *until > now);
        if names.len() >= MAX_NAMES {
            names.clear();
        }
    }
    names.insert(key, (state.clone(), now + every));
    Ok((up, Ups::Dynamic(state)))
}

impl Cache {
    fn lock(&self) -> std::sync::MutexGuard<'_, Names> {
        self.names.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Splits an expanded target into its host (IPv6 in brackets), port and
/// URI (from the first `/` or `?`); `None` when it is not one.
fn split(v: &str) -> Option<(&str, Option<u16>, &str)> {
    let (authority, uri) = v.split_at(v.find(['/', '?']).unwrap_or(v.len()));
    let (host, port) = match authority.strip_prefix('[') {
        Some(rest) => {
            let close = rest.find(']')? + 2;
            match &authority[close..] {
                "" => (&authority[..close], None),
                p => (&authority[..close], Some(port(p.strip_prefix(':')?)?)),
            }
        }
        None => match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(port(p)?)),
            None => (authority, None),
        },
    };
    (!host.is_empty() && !host.contains(':') || host.starts_with('[')).then_some((host, port, uri))
}

/// $proxy_host of a target: its host, with the port unless it is the
/// scheme's.
fn proxy_host(out: &mut Vec<u8>, host: &str, port: Option<u16>, default: u16) {
    out.clear();
    out.extend_from_slice(host.as_bytes());
    if let Some(p) = port.filter(|p| *p != default) {
        out.push(b':');
        out.extend_from_slice(p.to_string().as_bytes());
    }
}

/// A port number: digits only, 1 to 65535.
fn port(p: &str) -> Option<u16> {
    if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    p.parse().ok().filter(|p| *p != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_host_drops_the_default_port() {
        let mut out = b"old".to_vec();
        for (port, want) in [(None, "h"), (Some(443), "h"), (Some(80), "h:80")] {
            proxy_host(&mut out, "h", port, 443);
            assert_eq!(out, want.as_bytes());
        }
    }

    #[test]
    fn splits_targets() {
        assert_eq!(split("a.test"), Some(("a.test", None, "")));
        assert_eq!(
            split("a.test:8080/x?y"),
            Some(("a.test", Some(8080), "/x?y"))
        );
        assert_eq!(split("a.test?y"), Some(("a.test", None, "?y")));
        assert_eq!(split("[::1]:81/p"), Some(("[::1]", Some(81), "/p")));
        assert_eq!(split("[::1]"), Some(("[::1]", None, "")));
        for bad in [
            "", ":80", "a:", "a:+80", "a:0", "a:65536", "[::1", "[::1]x", "a:b:80", "/p",
        ] {
            assert_eq!(split(bad), None, "{bad}");
        }
    }
}
