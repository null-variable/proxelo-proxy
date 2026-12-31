//! Active health checks and DNS re-resolution of upstream targets: tasks
//! that run beside traffic and change only shared state, never the snapshot.

use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::Duration;

use proxelo_http1::{Response, parse_response};
use proxelo_snapshot::{CheckKind, HealthCheck, Resolved, TargetAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::Active;

/// The most of a probe response that is read; the body pattern sees only
/// this much.
const PROBE_MAX: usize = 64 * 1024;

/// A probe's connection.
trait Probe: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send> Probe for T {}

/// Probes `addr` once.
async fn probe(
    addr: &TargetAddr,
    host: &str,
    h: &HealthCheck,
    proxy_protocol: u8,
) -> Result<(), String> {
    let addr = match addr {
        TargetAddr::Inet(a) if h.port != 0 => SocketAddr::new(a.ip(), h.port).into(),
        a => a.clone(),
    };
    let run = async {
        let mut own = None;
        let mut s: std::pin::Pin<Box<dyn Probe>> = match &addr {
            TargetAddr::Inet(a) => TcpStream::connect(a).await.map(|s| {
                own = s.local_addr().ok().map(|l| (l, *a));
                Box::pin(s) as _
            }),
            TargetAddr::Unix(p) => tokio::net::UnixStream::connect(p)
                .await
                .map(|s| Box::pin(s) as _),
        }
        .map_err(|e| format!("connect: {e}"))?;
        crate::upstream::send_proxy_header(&mut s, proxy_protocol, None, own)
            .await
            .map_err(|e| format!("send: {e}"))?;
        if h.kind == CheckKind::Tcp {
            return Ok(());
        }
        let host = match (&addr, host.is_empty()) {
            (_, false) => host.to_owned(),
            (TargetAddr::Inet(a), true) => a.to_string(),
            (TargetAddr::Unix(_), true) => "localhost".into(),
        };
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: proxelo-health\r\nConnection: close\r\n\r\n",
            h.path
        );
        s.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("send: {e}"))?;
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        while buf.len() < PROBE_MAX {
            match s.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(e) => return Err(format!("read: {e}")),
            }
        }
        let mut resp = Response::default();
        if !parse_response(&buf, false, &mut resp).unwrap_or(false) {
            return Err("invalid response".into());
        }
        let st = resp.status;
        if !h.statuses.iter().any(|&(a, b)| (a..=b).contains(&st)) {
            return Err(format!("status {st}"));
        }
        if let Some(re) = &h.body
            && !re.is_match(&buf[resp.head_len..]).unwrap_or(false)
        {
            return Err("body does not match".into());
        }
        Ok(())
    };
    match timeout(h.timeout, run).await {
        Ok(r) => r,
        Err(_) => Err("timed out".into()),
    }
}

/// Runs the active health checks of `active` until it is replaced: one
/// task per target with a check.
pub(crate) fn start_checks(active: &Arc<Active>, rt: &tokio::runtime::Handle) {
    for (u, up) in active.rt.upstreams.iter().enumerate() {
        if up.health_check.is_none() {
            continue;
        }
        for i in 0..up.targets.len() {
            let weak = Arc::downgrade(active);
            rt.spawn(check_loop(weak, u, i));
        }
    }
}

async fn check_loop(weak: Weak<Active>, u: usize, i: usize) {
    loop {
        // The snapshot is held only while probing, so a replaced one goes.
        let interval = {
            let Some(active) = weak.upgrade() else {
                return;
            };
            let up = &active.rt.upstreams[u];
            let Some(h) = &up.health_check else {
                return;
            };
            let r = probe(&up.targets[i].addr, &up.host, h, up.proxy_protocol).await;
            active.upstreams[u].probed(i, r, h.fails, h.passes);
            h.interval
        };
        tokio::time::sleep(interval).await;
    }
}

/// A host name of targets marked `resolve`: where to look it up and how
/// often.
#[derive(Clone, Debug, PartialEq)]
pub struct ResolveName {
    /// host:port, as the targets give it.
    pub address: String,
    /// The upstream's nginx resolver; `None` is the system resolver.
    pub resolver: Option<proxelo_api::snapshot::v1::Resolver>,
    /// The target's resolve interval; `None` follows the resolver's valid=
    /// or the answer's TTL.
    pub every: Option<Duration>,
}

/// The `resolve` names of `snap`, each once per resolver.
pub fn resolve_names(snap: &proxelo_api::snapshot::v1::Snapshot) -> Vec<ResolveName> {
    let mut out: Vec<ResolveName> = Vec::new();
    for up in &snap.upstreams {
        for t in up.targets.iter().filter(|t| t.resolve) {
            let n = ResolveName {
                address: t.address.clone(),
                resolver: up.resolver.clone(),
                every: (t.resolve_interval_ms != 0)
                    .then(|| Duration::from_millis(t.resolve_interval_ms.into())),
            };
            if !out.contains(&n) {
                out.push(n);
            }
        }
    }
    out
}

/// Without valid= or a TTL (the system resolver), names are looked up again
/// this often.
const DEFAULT_EVERY: Duration = Duration::from_secs(30);

/// The outcome of one lookup.
#[derive(Clone, Debug, PartialEq)]
pub enum Answer {
    /// The addresses, sorted, and when to look again.
    Found(Box<[SocketAddr]>, Duration),
    /// The name does not exist or has no addresses: its targets go, and it
    /// is looked up again after this long.
    Gone(Duration),
    /// The lookup failed (timeout, refused): the last addresses stay, and
    /// it is tried again after this long.
    Failed(Duration),
}

impl ResolveName {
    /// The key of its addresses in [`Resolved`].
    pub fn key(&self) -> String {
        proxelo_snapshot::resolve_key(&self.address, self.resolver.as_ref())
    }

    /// After a failure, nginx tries again after resolver_timeout, at
    /// least 1 s.
    fn retry(&self) -> Duration {
        let t = self.resolver.as_ref().map_or(0, |r| r.timeout_ms);
        Duration::from_millis(t.into())
            .max(Duration::from_secs(1))
            .min(DEFAULT_EVERY)
    }
}

/// One lookup of `n`.
pub async fn resolve(n: &ResolveName) -> Answer {
    let found = match &n.resolver {
        None => match tokio::net::lookup_host(n.address.as_str()).await {
            Ok(a) => Ok((a.collect::<Vec<_>>(), None)),
            Err(e) => {
                eprintln!("resolve {}: {e}", n.address);
                // The system resolver does not tell a missing name apart.
                return Answer::Failed(n.retry());
            }
        },
        Some(r) => lookup(n, r).await,
    };
    let valid = n.resolver.as_ref().map_or(0, |r| r.valid_ms);
    let every = |ttl: Option<Duration>| {
        n.every
            .or_else(|| (valid != 0).then(|| Duration::from_millis(valid.into())))
            .or(ttl)
            .unwrap_or(DEFAULT_EVERY)
            .max(Duration::from_secs(1))
    };
    match found {
        Ok((mut v, ttl)) => {
            v.sort();
            v.dedup();
            if v.is_empty() {
                Answer::Gone(every(ttl))
            } else {
                Answer::Found(v.into(), every(ttl))
            }
        }
        Err(Lookup::Gone) => Answer::Gone(every(None)),
        Err(Lookup::Failed(e)) => {
            eprintln!("resolve {}: {e}", n.address);
            Answer::Failed(n.retry())
        }
    }
}

/// A resolver asking the name servers of `r` (nginx resolver), and the
/// time a lookup may take. A name server given by name is looked up with
/// the system resolver, as nginx does when it reads its configuration.
pub(crate) async fn resolver(
    r: &proxelo_api::snapshot::v1::Resolver,
) -> Result<
    (
        hickory_resolver::Resolver<hickory_resolver::net::runtime::TokioRuntimeProvider>,
        Duration,
    ),
    String,
> {
    use hickory_resolver::Resolver;
    use hickory_resolver::config::{
        ConnectionConfig, LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig,
    };
    use hickory_resolver::net::runtime::TokioRuntimeProvider;
    let mut servers = Vec::new();
    for s in r.servers.iter() {
        for a in name_server(s).await? {
            let mut udp = ConnectionConfig::udp();
            let mut tcp = ConnectionConfig::tcp();
            udp.port = a.port();
            tcp.port = a.port();
            servers.push(NameServerConfig::new(a.ip(), true, vec![udp, tcp]));
        }
    }
    let mut b = Resolver::builder_with_config(
        ResolverConfig::from_parts(None, vec![], servers),
        TokioRuntimeProvider::default(),
    );
    let limit = if r.timeout_ms == 0 {
        Duration::from_secs(30)
    } else {
        Duration::from_millis(r.timeout_ms.into())
    };
    let o = b.options_mut();
    o.timeout = limit;
    o.use_hosts_file = ResolveHosts::Never;
    o.ip_strategy = match (r.no_ipv4, r.no_ipv6) {
        (false, true) => LookupIpStrategy::Ipv4Only,
        (true, false) => LookupIpStrategy::Ipv6Only,
        _ => LookupIpStrategy::Ipv4AndIpv6,
    };
    Ok((b.build().map_err(|e| e.to_string())?, limit))
}

/// The addresses of name server `s`: "ip", "ip:port", "[ipv6]:port",
/// "name" or "name:port", port 53 by default.
async fn name_server(s: &str) -> Result<Vec<SocketAddr>, String> {
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Ok(vec![a]);
    }
    if let Ok(ip) = s.parse::<std::net::IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, 53)]);
    }
    let with_port = match s.rsplit_once(':') {
        Some((_, p)) if p.parse::<u16>().is_ok() => s.to_owned(),
        _ => format!("{s}:53"),
    };
    let found: Vec<_> = tokio::net::lookup_host(with_port.as_str())
        .await
        .map_err(|e| format!("resolver {s}: {e}"))?
        .collect();
    if found.is_empty() {
        return Err(format!("resolver {s}: no addresses"));
    }
    Ok(found)
}

enum Lookup {
    Gone,
    Failed(String),
}

/// Looks `n` up with the name servers of `r` (nginx resolver).
async fn lookup(
    n: &ResolveName,
    r: &proxelo_api::snapshot::v1::Resolver,
) -> Result<(Vec<SocketAddr>, Option<Duration>), Lookup> {
    let fail = |e: String| Lookup::Failed(e);
    let (host, port) = n
        .address
        .rsplit_once(':')
        .and_then(|(h, p)| Some((h, p.parse::<u16>().ok()?)))
        .ok_or_else(|| fail("not host:port".into()))?;
    let (resolver, limit) = resolver(r).await.map_err(fail)?;
    // An absolute name: no search domains.
    let fqdn = format!("{host}.");
    let found = match timeout(limit, resolver.lookup_ip(fqdn.as_str())).await {
        Err(_) => return Err(fail("timed out".into())),
        Ok(Err(e)) if e.is_nx_domain() || e.is_no_records_found() => return Err(Lookup::Gone),
        Ok(Err(e)) => return Err(fail(e.to_string())),
        Ok(Ok(f)) => f,
    };
    // Whole seconds, as DNS TTLs are; rounded up.
    let left = found
        .valid_until()
        .saturating_duration_since(std::time::Instant::now());
    let ttl = Duration::from_secs(left.as_millis().div_ceil(1000) as u64);
    let addrs = found
        .iter()
        .filter(|ip| !(r.no_ipv4 && ip.is_ipv4() || r.no_ipv6 && ip.is_ipv6()))
        .map(|ip| SocketAddr::new(ip, port))
        .collect();
    Ok((addrs, Some(ttl)))
}

/// Resolves `names` now, concurrently.
pub async fn resolve_all(names: &[ResolveName]) -> Vec<Answer> {
    let mut tasks = tokio::task::JoinSet::new();
    for (i, n) in names.iter().enumerate() {
        let n = n.clone();
        tasks.spawn(async move { (i, resolve(&n).await) });
    }
    let mut out: Vec<Answer> = names.iter().map(|n| Answer::Failed(n.retry())).collect();
    while let Some(Ok((i, a))) = tasks.join_next().await {
        out[i] = a;
    }
    out
}

/// The answers of [`resolve_all`] as a [`Resolved`] map; a name that is
/// gone has no addresses, a failed one no entry.
pub fn resolved_map(names: &[ResolveName], answers: &[Answer]) -> Resolved {
    let mut out = Resolved::new();
    for (n, a) in names.iter().zip(answers) {
        match a {
            Answer::Found(v, _) => {
                out.insert(n.key(), v.clone());
            }
            Answer::Gone(_) => {
                out.insert(n.key(), Box::default());
            }
            Answer::Failed(_) => {}
        }
    }
    out
}

impl Answer {
    /// When to look again.
    pub fn every(&self) -> Duration {
        match self {
            Self::Found(_, d) | Self::Gone(d) | Self::Failed(d) => *d,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, UdpSocket};
    use std::sync::Mutex;

    use proxelo_api::snapshot::v1::{Resolver, Snapshot, Target, Upstream};

    use super::*;

    /// A DNS server on loopback answering A queries for `app.test` with
    /// the addresses in the returned cell (TTL 7), NXDOMAIN for others,
    /// and nothing for `slow.test`. Counts queries.
    /// The fake server: its address, the answer for app.test and the
    /// query count.
    struct Dns {
        addr: SocketAddr,
        ips: Arc<Mutex<Vec<Ipv4Addr>>>,
        seen: Arc<Mutex<u32>>,
    }

    fn dns() -> Dns {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = s.local_addr().unwrap();
        let ips = Arc::new(Mutex::new(vec![Ipv4Addr::new(10, 0, 0, 1)]));
        let seen = Arc::new(Mutex::new(0));
        let (ips2, seen2) = (ips.clone(), seen.clone());
        std::thread::spawn(move || {
            let mut b = [0u8; 512];
            loop {
                let (n, from) = s.recv_from(&mut b).unwrap();
                *seen2.lock().unwrap() += 1;
                let q = &b[..n];
                // The question: labels from byte 12 to the root label,
                // then type and class.
                let mut i = 12;
                let mut name = Vec::new();
                while q[i] != 0 {
                    let l = q[i] as usize;
                    name.push(String::from_utf8_lossy(&q[i + 1..i + 1 + l]).into_owned());
                    i += 1 + l;
                }
                let qend = i + 5;
                let qtype = u16::from_be_bytes([q[i + 1], q[i + 2]]);
                let name = name.join(".");
                if name == "slow.test" {
                    continue;
                }
                let mut r = q[..qend].to_vec();
                // QR, RD and RA; NXDOMAIN for unknown names.
                r[2] = 0x81;
                r[3] = if name == "app.test" { 0x80 } else { 0x83 };
                r[6..12].copy_from_slice(&[0, 0, 0, 0, 0, 0]);
                if name == "app.test" && qtype == 1 {
                    let ips = ips2.lock().unwrap().clone();
                    r[7] = ips.len() as u8;
                    for ip in ips {
                        r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 7, 0, 4]);
                        r.extend_from_slice(&ip.octets());
                    }
                }
                s.send_to(&r, from).unwrap();
            }
        });
        Dns { addr, ips, seen }
    }

    fn name(host: &str, server: SocketAddr, timeout_ms: u32) -> ResolveName {
        ResolveName {
            address: format!("{host}:8080"),
            resolver: Some(Resolver {
                servers: vec![server.to_string()],
                no_ipv6: true,
                timeout_ms,
                ..Default::default()
            }),
            every: None,
        }
    }

    #[tokio::test]
    async fn resolver_answers() {
        let Dns {
            addr: server,
            ips,
            seen,
        } = dns();
        let app = name("app.test", server, 1000);
        // The TTL sets when to look again.
        assert_eq!(
            resolve(&app).await,
            Answer::Found(
                vec!["10.0.0.1:8080".parse().unwrap()].into(),
                Duration::from_secs(7)
            )
        );
        // Not cached: a changed answer is seen at once.
        *ips.lock().unwrap() = vec![Ipv4Addr::new(10, 0, 0, 3), Ipv4Addr::new(10, 0, 0, 2)];
        let mut valid = app.clone();
        valid.resolver.as_mut().unwrap().valid_ms = 2000;
        assert_eq!(
            resolve(&valid).await,
            Answer::Found(
                vec![
                    "10.0.0.2:8080".parse().unwrap(),
                    "10.0.0.3:8080".parse().unwrap()
                ]
                .into(),
                Duration::from_secs(2)
            )
        );
        // A missing name is gone; a server that does not answer fails
        // after resolver_timeout and is tried again after it (1 s at
        // least).
        assert!(matches!(
            resolve(&name("none.test", server, 1000)).await,
            Answer::Gone(_)
        ));
        let before = *seen.lock().unwrap();
        let t = std::time::Instant::now();
        assert_eq!(
            resolve(&name("slow.test", server, 300)).await,
            Answer::Failed(Duration::from_secs(1))
        );
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        assert!(*seen.lock().unwrap() > before);
    }

    #[test]
    fn names_per_resolver() {
        let target = |address: &str, ms| Target {
            address: address.into(),
            resolve: true,
            resolve_interval_ms: ms,
            ..Default::default()
        };
        let r = Resolver {
            servers: vec!["10.0.0.53".into()],
            ..Default::default()
        };
        let snap = Snapshot {
            upstreams: vec![
                Upstream {
                    targets: vec![target("a:80", 0), target("a:80", 0), target("b:80", 5000)],
                    ..Default::default()
                },
                Upstream {
                    targets: vec![target("a:80", 0)],
                    resolver: Some(r.clone()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let names = resolve_names(&snap);
        assert_eq!(names.len(), 3);
        assert_eq!(names[1].every, Some(Duration::from_secs(5)));
        // The same name through two resolvers is kept apart.
        assert_ne!(names[0].key(), names[2].key());
        assert_eq!(names[2].resolver, Some(r));
    }
}
