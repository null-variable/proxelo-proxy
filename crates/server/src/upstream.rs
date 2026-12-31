//! Upstream state that outlives a request: load balancing, target limits,
//! passive and active health, sticky sessions, the request queue and idle
//! keepalive connections.

use std::cell::Cell;
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use proxelo_snapshot::{
    Adaptive, Balancing, Circuit, Outlier, Target, TargetAddr, TimeMetric, Upstream,
};
use tokio::net::TcpStream;
use tokio::sync::Notify;

use crate::proxy_status::Failure;
use crate::worker;

/// Health and load of one target, shared by every worker and carried over
/// snapshot swaps by upstream ID and address.
#[derive(Default)]
pub(crate) struct Peer {
    /// Requests in progress, for least_conn, random two and max_conns.
    active: AtomicU32,
    /// Connections open to it.
    connections: AtomicU32,
    /// Failures counted in the current fail_timeout window.
    fails: AtomicU32,
    /// Milliseconds since [`EPOCH`] of the last failure.
    failed_at: AtomicU64,
    /// Failing the active health check.
    check_down: AtomicBool,
    /// Probe results in a row that disagree with the current state.
    streak: AtomicU32,
    /// The last failed probe, while it is failing.
    check_error: Mutex<String>,
    /// Milliseconds since [`EPOCH`] when the target last came back from
    /// being down; slow start counts from here. 0: never.
    up_since: AtomicU64,
    /// least_time's averages.
    timing: Mutex<Timing>,
    /// Outlier detection: errors and gateway errors in a row.
    errors: AtomicU32,
    gateway_errors: AtomicU32,
    /// Milliseconds since [`EPOCH`] until which the target is ejected; 0:
    /// never ejected.
    ejected_until: AtomicU64,
    /// Ejections in a row, which lengthen the next one.
    ejections: AtomicU32,
    /// Ejections since start.
    ejected_total: AtomicU64,
    /// Tries that did and did not err in the current outlier interval.
    window_ok: AtomicU32,
    window_err: AtomicU32,
}

/// least_time state of a target, in milliseconds (since [`EPOCH`] for
/// instants), as nginx keeps it per peer.
#[derive(Default)]
struct Timing {
    /// Average of the metric over successful attempts.
    avg: u64,
    /// When the target was last picked or failed, at most once per
    /// fail_timeout; the average decays from here.
    checked: u64,
    /// Attempts still waiting for the metric (inflight).
    reqs: u32,
    /// Time those attempts spent until `changed`.
    last: u64,
    changed: u64,
    /// Average time of the attempts in flight.
    inflight: u64,
}

/// nginx ngx_http_upstream_response_time_avg: an exponentially weighted
/// average, the first value taken as is.
fn average(avg: &mut u64, v: u64) {
    *avg = if *avg == 0 {
        v
    } else {
        (0.5 + v as f64 * 0.05 + *avg as f64 * 0.95) as u64
    };
}

impl Peer {
    fn timing(&self) -> std::sync::MutexGuard<'_, Timing> {
        self.timing.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Timing {
    /// Updates the average time of the attempts in flight.
    fn refresh(&mut self, now: u64) {
        if self.reqs > 0 {
            let t = self.last / u64::from(self.reqs) + now.saturating_sub(self.changed);
            average(&mut self.inflight, t);
        }
    }

    /// An attempt in flight got its metric after `took`.
    fn landed(&mut self, now: u64, took: u64) {
        if self.reqs <= 1 {
            self.last = 0;
        } else {
            self.last = (self.last + now.saturating_sub(self.changed) * u64::from(self.reqs))
                .saturating_sub(took);
            self.changed = now;
        }
        self.reqs = self.reqs.saturating_sub(1);
    }
}

/// Targets that an outlier interval's successes and errors, `counts`, put
/// out: by success rate below the mean minus stdev_factor standard
/// deviations, or by failure percentage at least threshold, each among the
/// targets in and with enough requests, when there are enough of them.
fn judge(od: Outlier, counts: &[(u32, u32)], ejected: impl Fn(usize) -> bool) -> Vec<usize> {
    let mut out = Vec::new();
    let rates = |volume: u32| -> Vec<(usize, f64)> {
        counts
            .iter()
            .enumerate()
            .filter(|&(i, &(ok, err))| !ejected(i) && ok + err >= volume)
            .map(|(i, &(ok, err))| (i, f64::from(ok) * 100.0 / f64::from(ok + err)))
            .collect()
    };
    if let Some(sr) = od.success_rate {
        let hosts = rates(sr.request_volume);
        if hosts.len() >= sr.minimum_hosts as usize && !hosts.is_empty() {
            let n = hosts.len() as f64;
            let mean = hosts.iter().map(|h| h.1).sum::<f64>() / n;
            let var = hosts.iter().map(|h| (h.1 - mean).powi(2)).sum::<f64>() / n;
            let floor = mean - var.sqrt() * f64::from(sr.stdev_factor) / 1000.0;
            out.extend(hosts.iter().filter(|h| h.1 < floor).map(|h| h.0));
        }
    }
    if let Some(fp) = od.failure_percentage {
        let hosts = rates(fp.request_volume);
        if hosts.len() >= fp.minimum_hosts as usize {
            let most = 100.0 - f64::from(fp.threshold);
            for &(i, rate) in &hosts {
                if rate <= most && !out.contains(&i) {
                    out.push(i);
                }
            }
        }
    }
    out
}

static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

fn now_ms() -> u64 {
    EPOCH.elapsed().as_millis() as u64
}

pub(crate) struct State {
    pub id: Box<str>,
    pools: Box<[Arc<Pool>]>,
    peers: Box<[Arc<Peer>]>,
    weights: Box<[i64]>,
    backup: Box<[bool]>,
    down: Box<[bool]>,
    max_conns: Box<[u32]>,
    slow_start_ms: Box<[u64]>,
    /// With it the weights are [`WARMUP_SCALE`] times the configured ones.
    warmup: Option<proxelo_snapshot::Warmup>,
    /// Index of each target's configured name among the distinct names;
    /// the addresses of one name share it.
    name_id: Box<[u32]>,
    /// Sticky route values.
    routes: Box<[Box<str>]>,
    /// How far each target is from the proxy; round robin takes the nearest
    /// that may. Empty: all alike.
    distance: Box<[u8]>,
    /// Sticky cookie values: the target address's CRC-32 in hex.
    cookies: Box<[[u8; 8]]>,
    learn: Option<Learn>,
    balancing: Balancing,
    /// Sum of the primary targets' weights, for the hash methods.
    total: i64,
    /// Consistent hash ring: point hash and name ID, sorted by hash.
    ring: Box<[(u32, u32)]>,
    max_fails: u32,
    fail_timeout_ms: u64,
    circuit: Option<Circuit>,
    outlier: Option<Outlier>,
    /// Requests and retries in progress, for the circuit breaker; shared
    /// across a snapshot swap like the peers.
    load: Arc<Load>,
    /// Smooth weighted round robin positions, one set per worker like nginx
    /// without a shared zone.
    current: Box<[Mutex<Box<[i64]>>]>,
    pub keepalive: bool,
    pub keepalive_requests: u32,
    pub keepalive_time: Duration,
    tcp_keepalive: Option<proxelo_snapshot::TcpKeepalive>,
    proxy_protocol: u8,
    pub host: Box<str>,
    queue_size: u32,
    queue_timeout: Duration,
    /// Requests waiting in the queue.
    queued: AtomicU32,
    /// Signalled when a request releases a target with max_conns.
    freed: Notify,
    limited: bool,
    /// TLS to the targets: the connector, the name for SNI and verification,
    /// and whether SNI is sent.
    tls: Option<(openssl::ssl::SslConnector, Box<str>, bool)>,
    /// The names its certificate is checked for in place of that one.
    alt_names: Option<crate::tls::AltNames>,
    /// Each target's last TLS session, resumed by the next connection
    /// (proxy_ssl_session_reuse); empty when reuse is off. Sessions belong
    /// to this upstream's connector, so they go with the snapshot.
    sessions: Box<[crate::tls::SessionSlot]>,
}

/// State from the previous snapshot, so warm connections and health survive
/// a swap.
/// What a pool's connections have in common: the target address, the idle
/// limit and timeout, how TLS was set up (`tls_key`; `None`: plain), and the
/// version of the PROXY protocol header they started with.
pub(crate) type PoolKey = (TargetAddr, u32, Duration, Option<[u8; 32]>, u8);

/// The client's address and the one it called, which a PROXY protocol
/// header names.
pub(crate) type Client = (SocketAddr, SocketAddr);

/// A digest of all that decides whom a TLS connection was made to and as
/// whom. A connection checked under other settings must not carry requests
/// after a reload.
fn tls_key(
    t: &proxelo_snapshot::UpstreamTls,
    name: &str,
    cert: Option<&proxelo_snapshot::Certificate>,
) -> [u8; 32] {
    // The certificate goes in by content: its index moves between snapshots.
    let settings = proxelo_snapshot::UpstreamTls {
        certificate: None,
        ..t.clone()
    };
    let mut h = openssl::sha::Sha256::new();
    h.update(format!("{name:?} {settings:?}").as_bytes());
    for c in cert.iter().flat_map(|c| c.chain.iter()) {
        h.update(&c.to_der().unwrap_or_default());
    }
    h.finish()
}

#[derive(Default)]
pub(crate) struct Reuse {
    pub pools: HashMap<PoolKey, Arc<Pool>>,
    /// By upstream ID and target address.
    pub peers: HashMap<(Box<str>, TargetAddr), Arc<Peer>>,
    /// Learned sticky sessions by upstream ID.
    pub sessions: HashMap<Box<str>, Arc<Sessions>>,
    /// Circuit breaker counts by upstream ID.
    pub loads: HashMap<Box<str>, Arc<Load>>,
}

/// Requests and retries in progress on an upstream.
#[derive(Default)]
pub(crate) struct Load {
    requests: AtomicU32,
    retries: AtomicU32,
    /// Milliseconds since [`EPOCH`] when the current outlier interval
    /// began; 0: none yet.
    interval_start: AtomicU64,
    /// Adaptive concurrency: the limit now (0: not yet set) and the
    /// latencies it learns from.
    adaptive_limit: AtomicU32,
    gradient: Mutex<Gradient>,
    /// Connections open, and requests waiting for one under
    /// max_connections.
    connections: AtomicU32,
    connection_waiters: AtomicU32,
    connection_free: Notify,
    /// Requests refused with 503 by max_requests, for metrics.
    pub open: AtomicU64,
    /// Hedged requests sent, for metrics.
    pub hedges: AtomicU64,
}

/// What a try got, for outlier detection.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Outcome {
    /// A connection failure or a timeout.
    Failed,
    /// A connection made, for actions without a response status.
    Connected,
    /// A response with this status.
    Status(u16),
}

/// Latencies that adaptive concurrency learns from, in microseconds.
#[derive(Default)]
struct Gradient {
    /// The settings all of this was learned under.
    settings: Option<Adaptive>,
    /// The interval's latencies.
    samples: Vec<u32>,
    interval_start: Option<Instant>,
    /// The lowest latency in the current window and when it began.
    min_rtt: u32,
    window_start: Option<Instant>,
}

/// Envoy's gradient: the new limit from the old one and the interval's
/// latencies, which are sorted for the percentile.
fn next_limit(a: &Adaptive, limit: u32, min_rtt: u32, samples: &mut [u32]) -> u32 {
    samples.sort_unstable();
    let at = (samples.len() * a.percentile as usize).div_ceil(100).max(1) - 1;
    let sample = f64::from(samples[at].max(1));
    let tolerated = f64::from(min_rtt.max(1)) * (1.0 + f64::from(a.tolerance_percent) / 100.0);
    // Faster than tolerated grows the limit by at most twice; slower
    // shrinks it, but not below half.
    let gradient = (tolerated / sample).clamp(0.5, 2.0);
    let limit = f64::from(limit) * gradient;
    // Envoy's headroom: the square root of the new limit.
    let next = limit + limit.sqrt();
    (next as u32).clamp(a.min_limit, a.max_limit)
}

/// A request admitted by the circuit breaker, counted until dropped; with
/// adaptive concurrency, its latency is learned then.
pub(crate) struct Admitted(Option<(Arc<Load>, Option<Timed>)>);

/// Adaptive concurrency's settings and when the request was admitted.
type Timed = (Adaptive, Instant);

impl Drop for Admitted {
    fn drop(&mut self) {
        let Some((l, adaptive)) = &self.0 else { return };
        l.requests.fetch_sub(1, Ordering::Relaxed);
        if let Some((a, started)) = adaptive {
            l.learn(a, started.elapsed());
        }
    }
}

impl Load {
    /// Wakes the requests waiting for a connection: one closed or is idle.
    fn connection_freed(&self) {
        if self.connection_waiters.load(Ordering::SeqCst) > 0 {
            self.connection_free.notify_waiters();
        }
    }

    /// Starts learning anew when the settings are not those of before a
    /// reload: a latency or limit learned under others says nothing now.
    fn adapt(&self, a: Option<Adaptive>) {
        let mut g = self.gradient.lock().unwrap_or_else(|e| e.into_inner());
        if g.settings != a {
            *g = Gradient {
                settings: a,
                ..Gradient::default()
            };
            self.adaptive_limit.store(0, Ordering::Relaxed);
        }
    }

    /// Records a request's latency and, once an interval is over, moves
    /// the adaptive limit.
    fn learn(&self, a: &Adaptive, took: Duration) {
        let now = Instant::now();
        let us = took.as_micros().min(u128::from(u32::MAX)) as u32;
        let mut g = self.gradient.lock().unwrap_or_else(|e| e.into_inner());
        if g.settings.as_ref() != Some(a) {
            return; // Admitted before a reload changed them.
        }
        if g.window_start.is_none_or(|w| now - w >= a.min_rtt_window) {
            g.window_start = Some(now);
            g.min_rtt = us;
        }
        g.min_rtt = g.min_rtt.min(us);
        g.samples.push(us);
        let start = *g.interval_start.get_or_insert(now);
        if now - start < a.interval || g.samples.is_empty() {
            return;
        }
        let limit = self.limit_now(a);
        let min_rtt = a.fixed_min_rtt.map_or(g.min_rtt, |d| {
            d.as_micros().min(u128::from(u32::MAX)) as u32
        });
        let mut samples = std::mem::take(&mut g.samples);
        let next = next_limit(a, limit, min_rtt, &mut samples);
        samples.clear();
        g.samples = samples;
        g.interval_start = Some(now);
        self.adaptive_limit.store(next, Ordering::Relaxed);
    }

    /// The adaptive limit now: until the first interval ends, 100 within
    /// the bounds.
    pub fn limit_now(&self, a: &Adaptive) -> u32 {
        match self.adaptive_limit.load(Ordering::Relaxed) {
            0 => 100u32.clamp(a.min_limit, a.max_limit),
            n => n,
        }
    }
}

/// A retry admitted by the circuit breaker, counted until dropped.
pub(crate) struct RetrySlot(Option<Arc<Load>>);

impl Drop for RetrySlot {
    fn drop(&mut self) {
        if let Some(l) = &self.0 {
            l.retries.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Learned sticky sessions (nginx sticky learn's zone): the session ID's
/// target address and when it was last used, in `now_ms` time.
#[derive(Default)]
pub(crate) struct Sessions(Mutex<HashMap<Box<[u8]>, Session>>);

/// A learned session's target address and last use.
type Session = (TargetAddr, u64);

/// An upstream's sticky learn sessions and their limits.
struct Learn {
    sessions: Arc<Sessions>,
    timeout_ms: u64,
    max: usize,
}

/// The target picked for one attempt. Counts as active until dropped.
pub(crate) struct Picked<'a> {
    pub index: usize,
    state: &'a State,
    started: Instant,
    /// Counted among least_time's attempts in flight.
    inflight: bool,
}

impl Picked<'_> {
    /// The attempt reached `at` (least_time's metric): a successful one
    /// counts its time since the pick.
    pub fn reached(&mut self, at: TimeMetric) {
        let Balancing::LeastTime(lt) = self.state.balancing else {
            return;
        };
        if lt.metric != at {
            return;
        }
        let took = self.started.elapsed().as_millis() as u64;
        let mut t = self.state.peers[self.index].timing();
        average(&mut t.avg, took);
        if std::mem::take(&mut self.inflight) {
            t.landed(now_ms(), took);
        }
    }
}

impl Drop for Picked<'_> {
    fn drop(&mut self) {
        if self.inflight {
            let took = self.started.elapsed().as_millis() as u64;
            self.state.peers[self.index].timing().landed(now_ms(), took);
        }
        self.state.peers[self.index]
            .active
            .fetch_sub(1, Ordering::Relaxed);
        if self.state.limited {
            self.state.freed.notify_one();
        }
    }
}

/// Target selection of one request across its attempts.
#[derive(Default)]
pub(crate) struct Choice {
    /// Targets already tried: bit i for target i < 64.
    pub tried: u64,
    /// The target a sticky session names, tried first.
    pub prefer: Option<usize>,
    /// Hash methods: the running hash, or the ring position.
    pub(crate) hash: u32,
    /// Hash: rehash count.
    pub(crate) rehash: u32,
    /// Hash and random methods: picks that hit an unavailable target; after
    /// 20 they fall back to round robin, as in nginx.
    pub(crate) tries: u32,
    pub(crate) started: bool,
    /// The circuit breaker's count of this request's retry in progress.
    pub(crate) retry: Option<RetrySlot>,
    /// Retries made, for the backoff.
    pub(crate) retries: u32,
    /// Tries already past the retry gate.
    pub(crate) gated: u32,
}

const CRC_TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

/// CRC-32 (IEEE), as nginx's ngx_crc32 and zlib.
#[derive(Clone, Copy)]
struct Crc(u32);

impl Crc {
    fn new() -> Self {
        Self(0xffff_ffff)
    }

    fn update(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = CRC_TABLE[((self.0 ^ u32::from(b)) & 0xff) as usize] ^ (self.0 >> 8);
        }
    }

    fn finish(self) -> u32 {
        self.0 ^ 0xffff_ffff
    }
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut c = Crc::new();
    c.update(bytes);
    c.finish()
}

thread_local! {
    static RNG: Cell<u64> = Cell::new(std::collections::hash_map::RandomState::new().hash_one(0u8) | 1);
}

/// xorshift64: the random methods need spread, not secrecy.
pub(crate) fn rand() -> u64 {
    RNG.with(|r| {
        let mut x = r.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        r.set(x);
        x
    })
}

/// Splits `host:port` as nginx's consistent hash does: the port is the
/// digits after the last colon.
fn host_port(name: &str) -> (&[u8], &[u8]) {
    let b = name.as_bytes();
    let digits = b.iter().rev().take_while(|c| c.is_ascii_digit()).count();
    if digits > 0 && digits < b.len() && b[b.len() - digits - 1] == b':' {
        (&b[..b.len() - digits - 1], &b[b.len() - digits..])
    } else {
        (b, &[])
    }
}

/// 160 points per weight unit and target address, each the CRC-32 of
/// `host \0 port` and the previous point, as Cache::Memcached::Fast and
/// nginx `hash ... consistent`. Equal points keep the first.
fn ring(targets: &[Target], name_id: &[u32]) -> Box<[(u32, u32)]> {
    let mut points = Vec::new();
    for (i, t) in targets.iter().enumerate() {
        if t.backup {
            continue;
        }
        let (host, port) = host_port(&t.name);
        let mut base = Crc::new();
        base.update(host);
        base.update(&[0]);
        base.update(port);
        let mut prev = 0u32;
        for _ in 0..t.weight.max(1) * 160 {
            let mut h = base;
            h.update(&prev.to_le_bytes());
            prev = h.finish();
            points.push((prev, name_id[i]));
        }
    }
    points.sort_by_key(|p| p.0);
    points.dedup_by_key(|p| p.0);
    points.into()
}

/// Leaves room below a target's weight for its share while it warms up.
const WARMUP_SCALE: i64 = 1000;

impl State {
    /// `certs` are the snapshot's, for a client certificate. Fails when
    /// OpenSSL rejects the TLS settings.
    pub fn new(
        up: &Upstream,
        shards: usize,
        reuse: &Reuse,
        certs: &[proxelo_snapshot::Certificate],
    ) -> Result<Self, String> {
        let name = up.host.rsplit_once(':').map_or(&*up.host, |(h, _)| h);
        Self::with_targets(up, &up.targets, &up.host, name, shards, reuse, certs)
    }

    /// `new` with `targets`, Host `host` and TLS name `name` in place of
    /// the upstream's (a dynamic upstream's resolved addresses).
    #[allow(clippy::too_many_arguments)]
    pub fn with_targets(
        up: &Upstream,
        targets: &[Target],
        host: &str,
        name: &str,
        shards: usize,
        reuse: &Reuse,
        certs: &[proxelo_snapshot::Certificate],
    ) -> Result<Self, String> {
        let mut secured = None;
        let tls = match &up.tls {
            None => None,
            Some(t) => {
                let cert = t.certificate.map(|c| &certs[c as usize]);
                let c =
                    crate::tls::connector(t, cert).map_err(|e| format!("{}.tls: {e}", up.id))?;
                let name = if t.server_name.is_empty() {
                    name.into()
                } else {
                    t.server_name.clone()
                };
                secured = Some(tls_key(t, &name, cert));
                Some((c, name, t.sni))
            }
        };
        let sessions = match &up.tls {
            Some(t) if t.session_reuse => targets.iter().map(|_| Arc::default()).collect(),
            _ => Box::default(),
        };
        let pools = targets
            .iter()
            .map(|t| {
                let key = (
                    t.addr.clone(),
                    up.keepalive_idle,
                    up.keepalive_timeout,
                    secured,
                    up.proxy_protocol,
                );
                reuse.pools.get(&key).cloned().unwrap_or_else(|| {
                    Arc::new(Pool::new(
                        t.addr.clone(),
                        up.keepalive_idle,
                        up.keepalive_timeout,
                        secured,
                        up.proxy_protocol,
                        shards,
                    ))
                })
            })
            .collect();
        let peers = targets
            .iter()
            .map(|t| {
                reuse
                    .peers
                    .get(&(up.id.clone(), t.addr.clone()))
                    .cloned()
                    .unwrap_or_else(|| {
                        let p = Peer::default();
                        if up.warmup.is_some() {
                            p.up_since.store(now_ms().max(1), Ordering::Relaxed);
                        }
                        Arc::new(p)
                    })
            })
            .collect();
        let scale = if up.warmup.is_some() { WARMUP_SCALE } else { 1 };
        let weights: Box<[i64]> = targets
            .iter()
            .map(|t| i64::from(t.weight) * scale)
            .collect();
        let current = (0..shards)
            .map(|_| Mutex::new(vec![0; weights.len()].into()))
            .collect();
        let mut names: Vec<&str> = Vec::new();
        let name_id: Box<[u32]> = targets
            .iter()
            .map(|t| match names.iter().position(|n| **n == *t.name) {
                Some(i) => i as u32,
                None => {
                    names.push(&t.name);
                    names.len() as u32 - 1
                }
            })
            .collect();
        let ring = if up.balancing == Balancing::HashConsistent {
            ring(targets, &name_id)
        } else {
            Box::default()
        };
        let cookies = targets
            .iter()
            .map(|t| {
                let mut v = [0u8; 8];
                let h = crc32(t.addr.to_string().as_bytes());
                for (i, b) in v.iter_mut().enumerate() {
                    *b = b"0123456789abcdef"[(h >> (28 - 4 * i) & 15) as usize];
                }
                v
            })
            .collect();
        let learn = match &up.sticky {
            Some(proxelo_snapshot::Sticky::Learn(l)) => Some(Learn {
                sessions: reuse.sessions.get(&up.id).cloned().unwrap_or_default(),
                timeout_ms: l.timeout.as_millis() as u64,
                max: l.max_sessions,
            }),
            _ => None,
        };
        // nginx does not track the health of a single server.
        let single = targets.len() == 1;
        let load = reuse.loads.get(&up.id).cloned().unwrap_or_default();
        load.adapt(up.circuit.as_ref().and_then(|c| c.adaptive));
        Ok(Self {
            id: up.id.clone(),
            sessions,
            pools,
            peers,
            total: targets
                .iter()
                .filter(|t| !t.backup)
                .map(|t| i64::from(t.weight) * scale)
                .sum(),
            weights,
            backup: targets.iter().map(|t| t.backup).collect(),
            down: targets.iter().map(|t| t.down).collect(),
            max_conns: targets.iter().map(|t| t.max_conns).collect(),
            slow_start_ms: targets
                .iter()
                .map(|t| t.slow_start.as_millis() as u64)
                .collect(),
            warmup: up.warmup,
            limited: targets.iter().any(|t| t.max_conns > 0),
            distance: if up.zone.is_empty() {
                Box::default()
            } else {
                targets
                    .iter()
                    .map(|t| match &up.locality_failover {
                        _ if t.zone == up.zone => 0,
                        Some(l) => l.distance(&up.zone, &t.zone),
                        None => 1,
                    })
                    .collect()
            },
            name_id,
            routes: targets.iter().map(|t| t.route.clone()).collect(),
            cookies,
            learn,
            balancing: up.balancing,
            ring,
            max_fails: if single { 0 } else { up.max_fails },
            fail_timeout_ms: up.fail_timeout.as_millis() as u64,
            circuit: up.circuit,
            outlier: up.outlier,
            load,
            current,
            keepalive: up.keepalive_idle > 0,
            keepalive_requests: up.keepalive_requests,
            keepalive_time: up.keepalive_time,
            tcp_keepalive: up.tcp_keepalive,
            proxy_protocol: up.proxy_protocol,
            host: host.into(),
            queue_size: up.queue_size,
            queue_timeout: up.queue_timeout,
            queued: AtomicU32::new(0),
            freed: Notify::new(),
            tls,
            alt_names: up.tls.as_ref().and_then(crate::tls::AltNames::of),
        })
    }

    /// Whether connections to the targets use TLS.
    pub fn has_tls(&self) -> bool {
        self.tls.is_some()
    }

    /// Whom a connection for `x` is for: the client and where it connected to,
    /// when the PROXY protocol header has to name them.
    pub fn client(&self, x: &crate::exchange::Exchange) -> Option<Client> {
        (self.proxy_protocol != 0).then(|| (x.peer, x.destination()))
    }

    /// Whether connections serve one client each.
    pub fn per_client(&self) -> bool {
        self.proxy_protocol != 0
    }

    pub fn pools(&self) -> &[Arc<Pool>] {
        &self.pools
    }

    /// The circuit breaker counts, kept across a reload.
    pub fn load(&self) -> &Arc<Load> {
        &self.load
    }

    /// Admits a request under max_requests and the adaptive limit, or says
    /// what status it gets instead, and why when Envoy has a response flag
    /// for it: it has none for the adaptive limit.
    pub fn admit(&self) -> Result<Admitted, (u16, Option<Failure>)> {
        let Some(c) = self.circuit else {
            return Ok(Admitted(None));
        };
        // A retry budget counts the requests even without max_requests.
        let n = self.load.requests.fetch_add(1, Ordering::Relaxed);
        let refused = if c.max_requests != 0 && n >= c.max_requests {
            Some((503, Some(Failure::Overflow)))
        } else {
            c.adaptive
                .filter(|a| n >= self.load.limit_now(a))
                .map(|a| (a.status, None))
        };
        if let Some(refused) = refused {
            self.load.requests.fetch_sub(1, Ordering::Relaxed);
            self.load.open.fetch_add(1, Ordering::Relaxed);
            return Err(refused);
        }
        Ok(Admitted(Some((
            self.load.clone(),
            c.adaptive.map(|a| (a, Instant::now())),
        ))))
    }

    /// Admits a retry under the retry budget or max_retries; `None`: no
    /// retry now.
    pub fn admit_retry(&self) -> Option<RetrySlot> {
        let Some(max) = self.circuit.and_then(|c| match c.retry_budget {
            Some((percent, min)) => {
                let requests = u64::from(self.load.requests.load(Ordering::Relaxed));
                Some((requests * u64::from(percent) / 100).max(u64::from(min)) as u32)
            }
            None => (c.max_retries != 0).then_some(c.max_retries),
        }) else {
            return Some(RetrySlot(None));
        };
        if self.load.retries.fetch_add(1, Ordering::Relaxed) >= max {
            self.load.retries.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        Some(RetrySlot(Some(self.load.clone())))
    }

    /// Whether outlier detection has target `i` out now.
    fn ejected(&self, i: usize, now: u64) -> bool {
        self.outlier.is_some() && self.peers[i].ejected_until.load(Ordering::Relaxed) > now
    }

    /// Times outlier detection took target `i` out, for metrics.
    pub fn ejections(&self, i: usize) -> u64 {
        self.peers[i].ejected_total.load(Ordering::Relaxed)
    }

    /// Records what a try of target `i` got for outlier detection, which
    /// may eject it.
    pub fn outcome(&self, i: usize, o: Outcome) {
        let Some(od) = self.outlier else { return };
        let p = &self.peers[i];
        let (error, gateway) = match o {
            Outcome::Failed => (true, true),
            Outcome::Connected => (false, false),
            Outcome::Status(s) => (s >= 500, matches!(s, 502..=504)),
        };
        let errors = if error {
            p.errors.fetch_add(1, Ordering::Relaxed) + 1
        } else {
            p.errors.store(0, Ordering::Relaxed);
            0
        };
        let gateway_errors = if gateway {
            p.gateway_errors.fetch_add(1, Ordering::Relaxed) + 1
        } else {
            p.gateway_errors.store(0, Ordering::Relaxed);
            0
        };
        let trip = (od.errors != 0 && errors >= od.errors)
            || (od.gateway_errors != 0 && gateway_errors >= od.gateway_errors);
        let now = now_ms();
        if trip {
            self.eject(i, od, now);
        }
        if od.success_rate.is_some() || od.failure_percentage.is_some() {
            if error {
                p.window_err.fetch_add(1, Ordering::Relaxed);
            } else {
                p.window_ok.fetch_add(1, Ordering::Relaxed);
            }
            self.maybe_judge(od, now);
        }
    }

    /// Judges the targets once the outlier interval is over; the try that
    /// ends it does the work, so an idle upstream is never judged.
    fn maybe_judge(&self, od: Outlier, now: u64) {
        let start = &self.load.interval_start;
        let began = start.load(Ordering::Relaxed);
        if began == 0 {
            let _ = start.compare_exchange(0, now.max(1), Ordering::Relaxed, Ordering::Relaxed);
            return;
        }
        if now.saturating_sub(began) < od.interval.as_millis() as u64
            || start
                .compare_exchange(began, now.max(1), Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        let counts: Vec<(u32, u32)> = self
            .peers
            .iter()
            .map(|p| {
                (
                    p.window_ok.swap(0, Ordering::Relaxed),
                    p.window_err.swap(0, Ordering::Relaxed),
                )
            })
            .collect();
        for i in judge(od, &counts, |i| self.ejected(i, now)) {
            self.eject(i, od, now);
        }
    }

    /// Takes target `i` out unless that would put more than max_percent of
    /// the targets out; at least one may always be.
    fn eject(&self, i: usize, od: Outlier, now: u64) {
        let p = &self.peers[i];
        if p.ejected_until.load(Ordering::Relaxed) > now {
            return;
        }
        let out = (0..self.len()).filter(|&j| self.ejected(j, now)).count();
        let allowed = (self.len() * od.max_percent as usize / 100).max(1);
        if out >= allowed {
            return;
        }
        let max = od.max_ejection.as_millis() as u64;
        let until = p.ejected_until.load(Ordering::Relaxed);
        // Back for longer than the longest ejection: count afresh.
        if until != 0 && now.saturating_sub(until) > max {
            p.ejections.store(0, Ordering::Relaxed);
        }
        let n = u64::from(p.ejections.fetch_add(1, Ordering::Relaxed)) + 1;
        let time = (od.base_ejection.as_millis() as u64)
            .saturating_mul(n)
            .min(max);
        p.ejected_until.store(now + time, Ordering::Relaxed);
        p.ejected_total.fetch_add(1, Ordering::Relaxed);
        p.errors.store(0, Ordering::Relaxed);
        p.gateway_errors.store(0, Ordering::Relaxed);
        p.up_since.store((now + time).max(1), Ordering::Relaxed);
    }

    pub fn peers(&self) -> impl Iterator<Item = (TargetAddr, &Arc<Peer>)> {
        self.pools
            .iter()
            .map(|p| p.addr.clone())
            .zip(self.peers.iter())
    }

    pub fn len(&self) -> usize {
        self.weights.len()
    }

    /// Not taking requests: marked down, failing the active check, ejected
    /// by outlier detection or down after max_fails failures, for fail_timeout after the last one (nginx
    /// max_fails, fail_timeout).
    fn available(&self, i: usize, now: u64) -> bool {
        let p = &self.peers[i];
        if self.down[i] || p.check_down.load(Ordering::Relaxed) || self.ejected(i, now) {
            return false;
        }
        self.max_fails == 0
            || p.fails.load(Ordering::Relaxed) < self.max_fails
            || now.saturating_sub(p.failed_at.load(Ordering::Relaxed)) >= self.fail_timeout_ms
    }

    fn below_max_conns(&self, i: usize) -> bool {
        let m = self.max_conns[i];
        m == 0 || self.peers[i].active.load(Ordering::Relaxed) < m
    }

    fn untried(i: usize, tried: u64) -> bool {
        i >= 64 || tried >> i & 1 == 0
    }

    fn candidate(&self, i: usize, tried: u64, backup: bool, now: u64) -> bool {
        self.backup[i] == backup
            && Self::untried(i, tried)
            && self.available(i, now)
            && self.below_max_conns(i)
    }

    /// The weight now: during slow start it grows linearly from 1, while
    /// warming up as [`proxelo_snapshot::Warmup`] says.
    fn weight(&self, i: usize, now: u64) -> i64 {
        let w = self.weights[i];
        let ss = self.slow_start_ms[i];
        let since = self.peers[i].up_since.load(Ordering::Relaxed);
        if let (Some(u), 1..) = (&self.warmup, since) {
            let t = Duration::from_millis(now.saturating_sub(since));
            return ((w as f64 * u.share(t)) as i64).max(1);
        }
        if ss == 0 || since == 0 {
            return w;
        }
        let t = now.saturating_sub(since);
        if t >= ss {
            w
        } else {
            (w * t as i64 / ss as i64).max(1)
        }
    }

    /// Whether a request of `p` could try again after the targets in
    /// `tried`: with a backoff any target may be tried again.
    pub fn can_retry(&self, p: &proxelo_snapshot::Proxy, tried: u64) -> bool {
        let again = p.backoff.is_some() && p.tries != 0;
        self.has_next(if again { 0 } else { tried })
            && self.circuit.is_none_or(|c| {
                c.max_retries == 0 || self.load.retries.load(Ordering::Relaxed) < c.max_retries
            })
    }

    /// Whether another target could be tried after those in `tried`.
    pub fn has_next(&self, tried: u64) -> bool {
        let now = now_ms();
        (0..self.len())
            .any(|i| self.candidate(i, tried, false, now) || self.candidate(i, tried, true, now))
    }

    /// Whether a target would be free but for max_conns, so a request may
    /// wait in the queue.
    pub fn full(&self, tried: u64) -> bool {
        let now = now_ms();
        self.queue_size > 0
            && (0..self.len()).any(|i| Self::untried(i, tried) && self.available(i, now))
    }

    /// Waits in the queue until a target frees up or `deadline`. False when
    /// the queue is full or the wait timed out.
    pub async fn wait(&self, deadline: Option<tokio::time::Instant>) -> bool {
        if self.queued.fetch_add(1, Ordering::Relaxed) >= self.queue_size {
            self.queued.fetch_sub(1, Ordering::Relaxed);
            return false;
        }
        let deadline = deadline.unwrap_or_else(|| tokio::time::Instant::now() + self.queue_timeout);
        let ok = tokio::time::timeout_at(deadline, self.freed.notified())
            .await
            .is_ok();
        self.queued.fetch_sub(1, Ordering::Relaxed);
        ok
    }

    pub fn queue_deadline(&self) -> tokio::time::Instant {
        tokio::time::Instant::now() + self.queue_timeout
    }

    /// The target whose sticky cookie value is `v`.
    pub fn by_cookie(&self, v: &[u8]) -> Option<usize> {
        self.cookies.iter().position(|c| c == v)
    }

    pub fn cookie(&self, i: usize) -> &[u8; 8] {
        &self.cookies[i]
    }

    /// The learned sticky sessions, kept across a reload.
    pub fn sessions(&self) -> Option<&Arc<Sessions>> {
        self.learn.as_ref().map(|l| &l.sessions)
    }

    /// The target of learned session `id`, unless it expired.
    pub fn by_session(&self, id: &[u8]) -> Option<usize> {
        let l = self.learn.as_ref()?;
        let map = l.sessions.0.lock().unwrap_or_else(|e| e.into_inner());
        let (addr, last) = map.get(id)?;
        if now_ms().saturating_sub(*last) >= l.timeout_ms {
            return None;
        }
        self.pools.iter().position(|p| p.addr == *addr)
    }

    /// Learns that session `id` is on target `i`, as nginx's learn_peer: a
    /// live session moves to `i` and is refreshed; otherwise a `create`d ID
    /// starts one, in place of the session used longest ago when the store
    /// is full. Expired sessions are the oldest, so they go first.
    pub fn learn(&self, id: &[u8], i: usize, create: bool) {
        let Some(l) = &self.learn else { return };
        let now = now_ms();
        let addr = &self.pools[i].addr;
        let mut map = l.sessions.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = map.get_mut(id) {
            if create || now.saturating_sub(s.1) < l.timeout_ms {
                *s = (addr.clone(), now);
            }
            return;
        }
        if !create {
            return;
        }
        if map.len() >= l.max
            && let Some(oldest) = map.iter().min_by_key(|(_, s)| s.1).map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
        map.insert(id.into(), (addr.clone(), now));
    }

    /// The first target with sticky route `v`.
    pub fn by_route(&self, v: &[u8]) -> Option<usize> {
        self.routes.iter().position(|r| r.as_bytes() == v)
    }

    /// Picks the next target. `key` is the client address bytes for
    /// ip_hash and the expanded hash key for the hash methods.
    pub fn pick(&self, c: &mut Choice, key: &[u8]) -> Option<Picked<'_>> {
        let now = now_ms();
        let i = self.choose(c, key, now)?;
        if i < 64 {
            c.tried |= 1 << i;
        }
        let mut inflight = false;
        if let Balancing::LeastTime(lt) = self.balancing {
            let mut t = self.peers[i].timing();
            if lt.inflight {
                if t.reqs > 0 {
                    t.last += now.saturating_sub(t.changed) * u64::from(t.reqs);
                }
                t.changed = now;
                t.reqs += 1;
                inflight = true;
            }
            if now.saturating_sub(t.checked) > self.fail_timeout_ms {
                t.checked = now;
            }
        }
        self.peers[i].active.fetch_add(1, Ordering::Relaxed);
        Some(Picked {
            index: i,
            state: self,
            started: Instant::now(),
            inflight,
        })
    }

    fn choose(&self, c: &mut Choice, key: &[u8], now: u64) -> Option<usize> {
        if let Some(i) = c.prefer.take()
            && i < self.len()
            && self.candidate(i, c.tried, self.backup[i], now)
        {
            // nginx's round robin takes a sticky peer as its pick, so the
            // weights move as for one; the other methods take it directly.
            if self.balancing == Balancing::RoundRobin && !self.backup[i] {
                return self.rr(c.tried, false, now, None, Some(i));
            }
            return Some(i);
        }
        if self.len() > 1 && self.total > 0 && c.tries <= 20 {
            let hashed = match self.balancing {
                Balancing::IpHash => self.ip_hash(c, key, now),
                Balancing::Hash if !key.is_empty() => self.hash(c, key, now),
                Balancing::HashConsistent if !key.is_empty() && !self.ring.is_empty() => {
                    self.chash(c, key, now)
                }
                Balancing::Random => self.random(c, now, false),
                Balancing::RandomTwo => self.random(c, now, true),
                _ => None,
            };
            if hashed.is_some() {
                return hashed;
            }
        }
        // Round robin, also what the hash methods fall back to.
        self.rr(c.tried, false, now, None, None)
            .or_else(|| self.rr(c.tried, true, now, None, None))
    }

    /// The primary target at `w` in the cumulative weights.
    fn walk(&self, mut w: i64) -> usize {
        for i in 0..self.len() {
            if self.backup[i] {
                continue;
            }
            if w < self.weights[i] {
                return i;
            }
            w -= self.weights[i];
        }
        0
    }

    /// Counts a pick of an unavailable target; false after 20.
    fn retry(c: &mut Choice) -> bool {
        c.tries += 1;
        c.tries <= 20
    }

    /// nginx ip_hash: the first three octets of IPv4 or all of IPv6.
    fn ip_hash(&self, c: &mut Choice, key: &[u8], now: u64) -> Option<usize> {
        if !c.started {
            c.hash = 89;
            c.started = true;
        }
        loop {
            for &b in key {
                c.hash = (c.hash * 113 + u32::from(b)) % 6271;
            }
            let i = self.walk(i64::from(c.hash) % self.total);
            if self.candidate(i, c.tried, false, now) {
                return Some(i);
            }
            if !Self::retry(c) {
                return None;
            }
        }
    }

    /// nginx hash: compatible with Cache::Memcached, the hash of the key
    /// (prefixed with the rehash count after the first pick) accumulates.
    fn hash(&self, c: &mut Choice, key: &[u8], now: u64) -> Option<usize> {
        loop {
            let mut crc = Crc::new();
            if c.rehash > 0 {
                let mut buf = [0u8; 10];
                let mut n = c.rehash;
                let mut at = buf.len();
                while n > 0 || at == buf.len() {
                    at -= 1;
                    buf[at] = b'0' + (n % 10) as u8;
                    n /= 10;
                }
                crc.update(&buf[at..]);
            }
            crc.update(key);
            c.hash = c.hash.wrapping_add((crc.finish() >> 16) & 0x7fff);
            c.rehash += 1;
            let i = self.walk(i64::from(c.hash) % self.total);
            if self.candidate(i, c.tried, false, now) {
                return Some(i);
            }
            if !Self::retry(c) {
                return None;
            }
        }
    }

    /// nginx hash consistent: the first ring point at or after the key's
    /// hash, then the following points; the addresses of the point's name
    /// share it by round robin.
    fn chash(&self, c: &mut Choice, key: &[u8], now: u64) -> Option<usize> {
        if !c.started {
            let h = crc32(key);
            c.hash = self.ring.partition_point(|p| p.0 < h) as u32;
            c.started = true;
        }
        loop {
            let name = self.ring[c.hash as usize % self.ring.len()].1;
            if let Some(i) = self.rr(c.tried, false, now, Some(name), None) {
                return Some(i);
            }
            c.hash = c.hash.wrapping_add(1);
            if !Self::retry(c) {
                return None;
            }
        }
    }

    /// nginx random: a weighted random target; with `two`, the less loaded
    /// of two different ones (random two least_conn).
    fn random(&self, c: &mut Choice, now: u64, two: bool) -> Option<usize> {
        let one = |c: &mut Choice| loop {
            let i = self.walk((rand() % self.total as u64) as i64);
            if self.candidate(i, c.tried, false, now) {
                return Some(i);
            }
            if !Self::retry(c) {
                return None;
            }
        };
        let a = one(c)?;
        if !two {
            return Some(a);
        }
        let b = loop {
            match one(c) {
                Some(b) if b != a => break b,
                Some(_) => {
                    if !Self::retry(c) {
                        return Some(a);
                    }
                }
                None => return Some(a),
            }
        };
        let load = |i: usize| i64::from(self.peers[i].active.load(Ordering::Relaxed));
        // a/w(a) <= b/w(b) without division.
        if load(a) * self.weight(b, now) <= load(b) * self.weight(a, now) {
            Some(a)
        } else {
            Some(b)
        }
    }

    /// Smooth weighted round robin among the available primary or backup
    /// targets, only those of name `only` when set; with least_conn, among
    /// the ones with the fewest active requests per weight.
    /// `sticky` is a target a sticky session names, taken instead of the
    /// best: without moving the weights when it already ran ahead of its
    /// share by a whole round, as nginx's get_peer with a hint.
    fn rr(
        &self,
        tried: u64,
        backup: bool,
        now: u64,
        only: Option<u32>,
        sticky: Option<usize>,
    ) -> Option<usize> {
        let n = self.len();
        let ok = |i: usize| {
            self.candidate(i, tried, backup, now) && only.is_none_or(|id| self.name_id[i] == id)
        };
        // Zone preference: the nearest targets that may take this.
        let near = (0..self.distance.len())
            .filter(|&i| ok(i))
            .map(|i| self.distance[i])
            .min();
        let ok = |i: usize| ok(i) && near.is_none_or(|d| self.distance[i] == d);
        if n == 1 {
            return ok(0).then_some(0);
        }
        // Load a/w compared as a * w' against a' * w, without division:
        // active requests (least_conn) or the estimated time to serve them
        // (least_time, against the configured weight as nginx does).
        let load = |i: usize| match self.balancing {
            Balancing::LeastTime(_) => (self.eta(i, now) as i64, self.weights[i]),
            _ => (
                i64::from(self.peers[i].active.load(Ordering::Relaxed)),
                self.weight(i, now),
            ),
        };
        let less = |(a, w): (i64, i64), (b, v): (i64, i64)| a * v < b * w;
        let mut least: Option<(i64, i64)> = None;
        if matches!(
            self.balancing,
            Balancing::LeastConn | Balancing::LeastTime(_)
        ) {
            for i in (0..n).filter(|&i| ok(i)) {
                if matches!(self.balancing, Balancing::LeastTime(_)) {
                    self.peers[i].timing().refresh(now);
                }
                let l = load(i);
                if least.is_none_or(|m| less(l, m)) {
                    least = Some(l);
                }
            }
        }
        let shard = worker::id() % self.current.len();
        let mut cur = self.current[shard]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(s) = sticky
            && cur[s] <= self.weights[s] - self.total
        {
            return sticky;
        }
        let mut total = 0;
        let mut best: Option<usize> = None;
        for i in 0..n {
            if !ok(i) {
                continue;
            }
            if let Some(m) = least
                && less(m, load(i))
            {
                continue;
            }
            let w = self.weight(i, now);
            cur[i] += w;
            total += w;
            if best.is_none_or(|b| cur[i] > cur[b]) {
                best = Some(i);
            }
        }
        let best = sticky.or(best);
        if let Some(b) = best {
            cur[b] -= total;
        }
        best
    }

    /// least_time's estimate for target `i`: its average, decayed when it
    /// was not picked for a while and raised by requests in flight, rounded
    /// up to 20 ms or capped at 5 s, times its requests plus one.
    fn eta(&self, i: usize, now: u64) -> u64 {
        let Balancing::LeastTime(lt) = self.balancing else {
            return 0;
        };
        let t = self.peers[i].timing();
        let mut rt = t.avg;
        let idle = now.saturating_sub(t.checked);
        if idle > self.fail_timeout_ms {
            // Halved once per fail_timeout + 1 s, in whole seconds as nginx.
            let halvings = (idle / 1000) / (self.fail_timeout_ms / 1000 + 1);
            rt = rt.checked_shr(halvings.min(64) as u32).unwrap_or(0);
        }
        if lt.inflight && t.reqs > 0 {
            rt = rt.max(t.inflight);
        }
        rt = if rt > 5000 { 5000 } else { rt + 20 - rt % 20 };
        rt * (1 + u64::from(self.peers[i].active.load(Ordering::Relaxed)))
    }

    /// A connection failure or timeout of target `i`: passive health and
    /// outlier detection both count it.
    pub fn errored(&self, i: usize) {
        self.failed(i);
        self.outcome(i, Outcome::Failed);
    }

    /// Records a failed attempt (nginx: an error, a timeout or a status
    /// listed in proxy_next_upstream other than 403 and 404).
    pub fn failed(&self, i: usize) {
        let p = &self.peers[i];
        let now = now_ms();
        if matches!(self.balancing, Balancing::LeastTime(_)) {
            p.timing().checked = now;
        }
        if self.max_fails == 0 {
            return;
        }
        let last = p.failed_at.swap(now, Ordering::Relaxed);
        if now.saturating_sub(last) >= self.fail_timeout_ms {
            p.fails.store(1, Ordering::Relaxed);
        } else {
            p.fails.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A successful response makes the target fully available again; one
    /// that was down starts its slow start.
    pub fn succeeded(&self, i: usize) {
        if self.max_fails != 0 {
            let p = &self.peers[i];
            if p.fails.swap(0, Ordering::Relaxed) >= self.max_fails {
                p.up_since.store(now_ms().max(1), Ordering::Relaxed);
            }
        }
    }

    /// Records an active health check probe of target `i`.
    pub fn probed(&self, i: usize, result: Result<(), String>, fails: u32, passes: u32) {
        let p = &self.peers[i];
        let down = p.check_down.load(Ordering::Relaxed);
        let mut error = p.check_error.lock().unwrap_or_else(|e| e.into_inner());
        match result {
            Ok(()) if down => {
                if p.streak.fetch_add(1, Ordering::Relaxed) + 1 >= passes {
                    p.streak.store(0, Ordering::Relaxed);
                    p.up_since.store(now_ms().max(1), Ordering::Relaxed);
                    p.check_down.store(false, Ordering::Relaxed);
                    error.clear();
                }
            }
            Ok(()) => {
                p.streak.store(0, Ordering::Relaxed);
                error.clear();
            }
            Err(e) => {
                if !down && p.streak.fetch_add(1, Ordering::Relaxed) + 1 >= fails {
                    p.streak.store(0, Ordering::Relaxed);
                    p.check_down.store(true, Ordering::Relaxed);
                } else if down {
                    p.streak.store(0, Ordering::Relaxed);
                }
                *error = e;
            }
        }
    }

    /// Whether target `i` takes requests, and why the active check fails it.
    pub fn health(&self, i: usize) -> (bool, String) {
        let p = &self.peers[i];
        let error = if p.check_down.load(Ordering::Relaxed) {
            p.check_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        } else {
            String::new()
        };
        (self.available(i, now_ms()), error)
    }

    /// Targets currently down, for metrics.
    pub fn down(&self, i: usize) -> bool {
        !self.available(i, now_ms())
    }
}

struct Idle {
    stream: UpStream,
    client: Option<Client>,
    since: Instant,
    opened: Instant,
    used: u32,
}

/// An upstream connection taken from or returned to a pool.
pub(crate) struct Conn {
    pub stream: UpStream,
    /// Whose requests it may carry; `None`: anyone's.
    pub client: Option<Client>,
    /// Requests it served.
    pub used: u32,
    pub opened: Instant,
}

/// Idle connections to one target, one LIFO stack per worker.
pub(crate) struct Pool {
    pub addr: TargetAddr,
    /// The HTTP/2 connection grpc requests to this target share.
    pub h2: tokio::sync::Mutex<Option<h2::client::SendRequest<bytes::Bytes>>>,
    max_idle: usize,
    timeout: Duration,
    tls: Option<[u8; 32]>,
    proxy_protocol: u8,
    shards: Box<[Mutex<Vec<Idle>>]>,
}

impl Pool {
    fn new(
        addr: TargetAddr,
        max_idle: u32,
        timeout: Duration,
        tls: Option<[u8; 32]>,
        proxy_protocol: u8,
        shards: usize,
    ) -> Self {
        let max_idle = max_idle as usize;
        Self {
            addr,
            h2: tokio::sync::Mutex::new(None),
            max_idle,
            timeout,
            tls,
            proxy_protocol,
            shards: (0..shards)
                .map(|_| Mutex::new(Vec::with_capacity(max_idle)))
                .collect(),
        }
    }

    pub fn key(&self) -> PoolKey {
        (
            self.addr.clone(),
            self.max_idle as u32,
            self.timeout,
            self.tls,
            self.proxy_protocol,
        )
    }

    fn shard(&self) -> std::sync::MutexGuard<'_, Vec<Idle>> {
        self.shards[worker::id() % self.shards.len()]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Returns the most recently used idle connection for `client` that is
    /// still open.
    pub fn take(&self, client: Option<Client>) -> Option<Conn> {
        self.take_from(self.shard(), client)
    }

    /// `take` from any worker's connections.
    fn take_any(&self, client: Option<Client>) -> Option<Conn> {
        self.shards
            .iter()
            .find_map(|s| self.take_from(s.lock().unwrap_or_else(|e| e.into_inner()), client))
    }

    fn take_from(
        &self,
        mut idle: std::sync::MutexGuard<'_, Vec<Idle>>,
        client: Option<Client>,
    ) -> Option<Conn> {
        while let Some(at) = idle.iter().rposition(|c| c.client == client) {
            let c = idle.remove(at);
            if c.since.elapsed() < self.timeout && open(&c.stream) {
                return Some(Conn {
                    stream: c.stream,
                    client: c.client,
                    used: c.used,
                    opened: c.opened,
                });
            }
        }
        None
    }

    /// Keeps `c` for reuse, closing the oldest idle connection when the
    /// worker already holds `max_idle`.
    pub fn put(&self, c: Conn) {
        if self.max_idle == 0 {
            return;
        }
        let mut idle = self.shard();
        if idle.len() == self.max_idle {
            idle.remove(0);
        }
        let load = Arc::clone(&c.stream.slot.load);
        idle.push(Idle {
            stream: c.stream,
            client: c.client,
            since: Instant::now(),
            opened: c.opened,
            used: c.used,
        });
        drop(idle);
        load.connection_freed();
    }
}

/// An upstream connection: plain TCP, TLS (proxy_pass https://), or a
/// Unix socket (nginx `server unix:/path`).
enum Wire {
    Tcp(TcpStream),
    Tls(Box<tokio_openssl::SslStream<TcpStream>>),
    Unix(tokio::net::UnixStream),
}

pub(crate) struct UpStream {
    wire: Wire,
    slot: Slot,
}

/// An open connection's place in the counts of its upstream and target.
pub(crate) struct Slot {
    load: Arc<Load>,
    peer: Arc<Peer>,
    /// The target's index.
    target: usize,
}

/// How a request gets its connection.
pub(crate) enum Place {
    Ready(Conn),
    /// By opening one in this place.
    Open(Slot),
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.load.connections.fetch_sub(1, Ordering::SeqCst);
        self.peer.connections.fetch_sub(1, Ordering::SeqCst);
        self.load.connection_freed();
    }
}

impl UpStream {
    fn try_read(&self, b: &mut [u8]) -> std::io::Result<usize> {
        match &self.wire {
            Wire::Tcp(s) => s.try_read(b),
            Wire::Tls(s) => s.get_ref().try_read(b),
            Wire::Unix(s) => s.try_read(b),
        }
    }
}

impl tokio::io::AsyncRead for UpStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut self.get_mut().wire {
            Wire::Tcp(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Wire::Tls(s) => std::pin::Pin::new(&mut **s).poll_read(cx, buf),
            Wire::Unix(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for UpStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut self.get_mut().wire {
            Wire::Tcp(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Wire::Tls(s) => std::pin::Pin::new(&mut **s).poll_write(cx, buf),
            Wire::Unix(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut self.get_mut().wire {
            Wire::Tcp(s) => std::pin::Pin::new(s).poll_flush(cx),
            Wire::Tls(s) => std::pin::Pin::new(&mut **s).poll_flush(cx),
            Wire::Unix(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut self.get_mut().wire {
            Wire::Tcp(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Wire::Tls(s) => std::pin::Pin::new(&mut **s).poll_shutdown(cx),
            Wire::Unix(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Why a new upstream connection could not be made.
pub(crate) enum ConnectError {
    Failed,
    TimedOut,
}

impl State {
    /// A place for a connection to target `i`, whatever max_connections says.
    pub fn slot(&self, i: usize) -> Slot {
        self.load.connections.fetch_add(1, Ordering::SeqCst);
        self.peers[i].connections.fetch_add(1, Ordering::SeqCst);
        self.counted(i)
    }

    /// A place under max_connections; `None` when there is none left. It is
    /// taken in the same step as the limit is looked at, so requests at the
    /// same time cannot go over it together.
    pub fn reserve(&self, i: usize) -> Option<Slot> {
        let max = self.circuit.map_or(0, |c| c.max_connections);
        if max == 0 {
            return Some(self.slot(i));
        }
        self.load
            .connections
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()?;
        self.peers[i].connections.fetch_add(1, Ordering::SeqCst);
        Some(self.counted(i))
    }

    /// The first place of target `i`, over max_connections too; `None` when
    /// it has a connection.
    fn reserve_first(&self, i: usize) -> Option<Slot> {
        self.peers[i]
            .connections
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            .ok()?;
        self.load.connections.fetch_add(1, Ordering::SeqCst);
        Some(self.counted(i))
    }

    /// The place of a connection to target `i` that is already counted.
    fn counted(&self, i: usize) -> Slot {
        Slot {
            load: Arc::clone(&self.load),
            peer: Arc::clone(&self.peers[i]),
            target: i,
        }
    }

    /// An idle connection to target `i` for `client`, or the place to open one
    /// in. At max_connections it waits for either until `deadline`,
    /// or else the queue timeout, and fails then. A target without a
    /// connection may always get one, or nothing would free it one; so may a
    /// client that needs its own.
    pub async fn idle(
        &self,
        i: usize,
        client: Option<Client>,
        deadline: Option<Instant>,
    ) -> Result<Place, ()> {
        let pool = &self.pools[i];
        let ready = || {
            if let Some(c) = pool.take(client) {
                return Some(Place::Ready(c));
            }
            let slot = if self.per_client() {
                Some(self.slot(i))
            } else {
                // A target's first place goes first: taken after the others
                // it could be given to two requests.
                self.reserve_first(i).or_else(|| self.reserve(i))
            };
            slot.map(Place::Open)
                .or_else(|| pool.take_any(client).map(Place::Ready))
        };
        if let Some(r) = ready() {
            return Ok(r);
        }
        struct Waiting<'a>(&'a AtomicU32);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        self.load.connection_waiters.fetch_add(1, Ordering::SeqCst);
        let _waiting = Waiting(&self.load.connection_waiters);
        let deadline = deadline.unwrap_or_else(|| Instant::now() + self.queue_timeout);
        loop {
            // Listens before it looks, so that no wake-up is lost.
            let mut freed = std::pin::pin!(self.load.connection_free.notified());
            freed.as_mut().enable();
            if let Some(r) = ready() {
                return Ok(r);
            }
            if tokio::time::timeout_at(deadline.into(), freed)
                .await
                .is_err()
            {
                return Err(());
            }
        }
    }

    /// Opens a connection in `slot` for `client` (see [`State::client`]),
    /// with TLS when the upstream has it; `limit` bounds the TCP connect and
    /// the handshake together.
    pub async fn connect(
        &self,
        slot: Slot,
        client: Option<Client>,
        limit: Duration,
        local: Option<crate::edits::Local>,
        keepalive: bool,
        buffers: proxelo_snapshot::Buffers,
    ) -> Result<UpStream, ConnectError> {
        self.open(slot, client, limit, local, keepalive, buffers, false)
            .await
    }

    /// `connect` for HTTP/2 (grpc_pass): a TLS handshake offers h2 by ALPN.
    pub async fn connect_h2(
        &self,
        slot: Slot,
        client: Option<Client>,
        limit: Duration,
        local: Option<crate::edits::Local>,
        keepalive: bool,
        buffers: proxelo_snapshot::Buffers,
    ) -> Result<UpStream, ConnectError> {
        self.open(slot, client, limit, local, keepalive, buffers, true)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn open(
        &self,
        slot: Slot,
        client: Option<Client>,
        limit: Duration,
        local: Option<crate::edits::Local>,
        keepalive: bool,
        buffers: proxelo_snapshot::Buffers,
        h2: bool,
    ) -> Result<UpStream, ConnectError> {
        let i = slot.target;
        let addr = match &self.pools[i].addr {
            TargetAddr::Inet(a) => *a,
            // A local socket: no bind, keepalive or TLS apply.
            TargetAddr::Unix(path) => {
                let run = async {
                    let mut s = tokio::net::UnixStream::connect(path).await?;
                    send_proxy_header(&mut s, self.proxy_protocol, client, None).await?;
                    std::io::Result::Ok(s)
                };
                return match tokio::time::timeout(limit, run).await {
                    Ok(Ok(s)) => Ok(UpStream {
                        wire: Wire::Unix(s),
                        slot,
                    }),
                    Ok(Err(_)) => Err(ConnectError::Failed),
                    Err(_) => Err(ConnectError::TimedOut),
                };
            }
        };
        let run = async {
            let mut s = tcp_connect(addr, local, keepalive, buffers)
                .await
                .map_err(|_| ConnectError::Failed)?;
            let _ = s.set_nodelay(true);
            if let Some(k) = self.tcp_keepalive {
                let _ = socket2::SockRef::from(&s).set_tcp_keepalive(&crate::probes(k));
            }
            let own = s.local_addr().ok().map(|l| (l, addr));
            send_proxy_header(&mut s, self.proxy_protocol, client, own)
                .await
                .map_err(|_| ConnectError::Failed)?;
            let Some((connector, name, sni)) = &self.tls else {
                return Ok(Wire::Tcp(s));
            };
            let mut cfg = connector.configure().map_err(|_| ConnectError::Failed)?;
            cfg.set_use_server_name_indication(*sni);
            if self.alt_names.is_some() {
                cfg.set_verify_hostname(false);
            }
            let name = if name.is_empty() {
                addr.ip().to_string()
            } else {
                name.to_string()
            };
            let mut ssl = cfg.into_ssl(&name).map_err(|_| ConnectError::Failed)?;
            if h2 {
                // nginx grpcs:// offers only h2.
                ssl.set_alpn_protos(b"\x02h2")
                    .map_err(|_| ConnectError::Failed)?;
            }
            if let Some(slot) = self.sessions.get(i) {
                let last = slot.lock().unwrap_or_else(|e| e.into_inner()).clone();
                if let Some(session) =
                    last.and_then(|d| openssl::ssl::SslSession::from_der(&d).ok())
                {
                    proxelo_ossl::set_session(&mut ssl, &session)
                        .map_err(|_| ConnectError::Failed)?;
                }
                ssl.set_ex_data(*crate::tls::SESSION_SLOT, Arc::clone(slot));
            }
            let mut tls =
                tokio_openssl::SslStream::new(ssl, s).map_err(|_| ConnectError::Failed)?;
            std::pin::Pin::new(&mut tls)
                .connect()
                .await
                .map_err(|_| ConnectError::Failed)?;
            if self.alt_names.as_ref().is_some_and(|n| !n.hold(tls.ssl())) {
                return Err(ConnectError::Failed);
            }
            Ok(Wire::Tls(Box::new(tls)))
        };
        match tokio::time::timeout(limit, run).await {
            Ok(r) => r.map(|wire| UpStream { wire, slot }),
            Err(_) => Err(ConnectError::TimedOut),
        }
    }
}

/// Starts a connection with the PROXY protocol header of `version` (0: none)
/// naming `client`. One of our own names itself (`own`) in v1 and is LOCAL in
/// v2, as Envoy's health checks do.
pub(crate) async fn send_proxy_header(
    s: &mut (impl tokio::io::AsyncWrite + Unpin),
    version: u8,
    client: Option<Client>,
    own: Option<Client>,
) -> std::io::Result<()> {
    let mut h = Vec::new();
    match (version, client) {
        (0, _) => return Ok(()),
        (1, c) => match c.or(own) {
            Some((src, dst)) => crate::stream::proxy_header(&mut h, src, dst),
            None => h.extend_from_slice(b"PROXY UNKNOWN\r\n"),
        },
        (_, Some((src, dst))) => crate::stream::proxy_header_v2(&mut h, src, dst, None),
        (_, None) => h.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n\x20\0\0\0"),
    }
    tokio::io::AsyncWriteExt::write_all(s, &h).await
}

/// The default Host of a request to `target`: its address, or localhost
/// for a Unix socket, as nginx sends.
pub(crate) fn push_host(out: &mut Vec<u8>, target: &TargetAddr) {
    use std::io::Write as _;
    match target {
        TargetAddr::Inet(a) => _ = write!(out, "Host: {a}\r\n"),
        TargetAddr::Unix(_) => out.extend_from_slice(b"Host: localhost\r\n"),
    }
}

/// Connects to `addr` from `local` (nginx proxy_bind), or from an address
/// the system chooses, with SO_KEEPALIVE when `keepalive` (nginx
/// proxy_socket_keepalive) and the buffer sizes of `buffers`
/// (proxy_socket_rcvbuf, proxy_socket_sndbuf), set before connecting as
/// nginx does.
pub(crate) async fn tcp_connect(
    addr: SocketAddr,
    local: Option<crate::edits::Local>,
    keepalive: bool,
    buffers: proxelo_snapshot::Buffers,
) -> std::io::Result<TcpStream> {
    if local.is_none() && !keepalive && buffers.is_empty() {
        return TcpStream::connect(addr).await;
    }
    let s = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    if keepalive {
        s.set_keepalive(true)?;
    }
    crate::set_buffers(&s, buffers);
    if let Some(local) = local {
        if local.transparent {
            set_transparent(&s, addr.is_ipv4())?;
        }
        // A fixed port is shared by connections to different targets.
        if local.addr.port() != 0 {
            s.set_reuseaddr(true)?;
        }
        s.bind(local.addr)?;
    }
    s.connect(addr).await
}

/// nginx proxy_bind transparent: IP_TRANSPARENT (IPV6_TRANSPARENT), so
/// the socket may bind an address the host does not own. It needs
/// CAP_NET_ADMIN; without it, or off Linux, the connection fails as
/// nginx's does.
pub(crate) fn set_transparent(s: &impl std::os::fd::AsFd, v4: bool) -> std::io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let s = socket2::SockRef::from(s);
        if v4 {
            s.set_ip_transparent_v4(true)
        } else {
            s.set_ip_transparent_v6(true)
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (s, v4);
        Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
    }
}

/// When a try that starts now must have its whole response: the earlier of
/// the response timeout from now and the request timeout from `arrived`.
pub(crate) fn deadline(p: &proxelo_snapshot::Proxy, arrived: Instant) -> Option<Instant> {
    let now = Instant::now();
    match (
        p.response_timeout.map(|t| now + t),
        p.request_timeout.map(|t| arrived + t),
    ) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Runs `f` until `deadline`; `None` when it passed first.
pub(crate) async fn until<F: std::future::Future>(
    deadline: Option<Instant>,
    f: F,
) -> Option<F::Output> {
    match deadline {
        Some(d) => tokio::time::timeout_at(d.into(), f).await.ok(),
        None => Some(f.await),
    }
}

/// Before a retry of a request of `p` that arrived at `arrived`: takes a
/// retry from the circuit breaker, then waits the backoff, after which the
/// targets tried may be tried again. `Err(None)`: no retry, the request ends
/// with what its last try got; `Err(Some(504))`: the request timeout passed
/// while waiting.
pub(crate) async fn retry(
    p: &proxelo_snapshot::Proxy,
    ups: &State,
    c: &mut Choice,
    tries: u32,
    arrived: Instant,
) -> Result<(), Option<u16>> {
    // Only once per try made: a try started again on a fresh connection,
    // or a wait in the queue, is no retry.
    if tries <= c.gated {
        return Ok(());
    }
    c.gated = tries;
    c.retry = None;
    c.retry = Some(ups.admit_retry().ok_or(None)?);
    let Some(backoff) = p.backoff else {
        return Ok(());
    };
    let wait = backoff_wait(backoff, c.retries);
    c.retries += 1;
    let until = Instant::now() + wait;
    match p.request_timeout.map(|t| arrived + t) {
        Some(d) if d <= until => {
            tokio::time::sleep_until(d.into()).await;
            return Err(Some(504));
        }
        _ => tokio::time::sleep_until(until.into()).await,
    }
    if p.tries != 0 && !ups.has_next(c.tried) {
        c.tried = 0;
    }
    Ok(())
}

/// The wait before retry `n` (from 0): the first backoff doubled per retry,
/// at most the longest, plus up to half again at random.
fn backoff_wait((base, max): (Duration, Duration), n: u32) -> Duration {
    let wait = base.saturating_mul(1u32 << n.min(16)).min(max);
    let half = wait.as_millis() as u64 / 2;
    wait + Duration::from_millis(if half == 0 { 0 } else { rand() % (half + 1) })
}

/// Whether nginx's next_upstream_timeout forbids another target after
/// trying began at `started`.
pub(crate) fn next_expired(limit: Option<Duration>, started: std::time::Instant) -> bool {
    limit.is_some_and(|l| started.elapsed() >= l)
}

/// An idle connection has nothing to read. EOF means the upstream closed it,
/// and unsolicited bytes mean it can no longer be framed.
fn open(stream: &UpStream) -> bool {
    let mut b = [0u8; 1];
    matches!(stream.try_read(&mut b), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxelo_snapshot::{FailurePercentage, SuccessRate, Target, Template};

    fn upstream(weights: &[u32], balancing: Balancing) -> Upstream {
        Upstream {
            id: "up".into(),
            targets: weights
                .iter()
                .enumerate()
                .map(|(i, &weight)| {
                    let addr = SocketAddr::from(([127, 0, 0, 1], 1000 + i as u16));
                    Target {
                        addr: addr.into(),
                        name: addr.to_string().into(),
                        weight,
                        backup: false,
                        down: false,
                        max_conns: 0,
                        slow_start: Duration::ZERO,
                        route: "".into(),
                        zone: "".into(),
                        service: "".into(),
                    }
                })
                .collect(),
            balancing,
            hash_key: Template::default(),
            health_check: None,
            sticky: None,
            queue_size: 0,
            queue_timeout: Duration::from_secs(60),
            keepalive_time: Duration::from_secs(3600),
            tls: None,
            keepalive_idle: 0,
            keepalive_timeout: Duration::from_secs(60),
            keepalive_requests: 1000,
            host: "".into(),
            max_fails: 1,
            fail_timeout: Duration::from_secs(10),
            circuit: None,
            outlier: None,
            dynamic: false,
            system_resolver: false,
            tcp_keepalive: None,
            proxy_protocol: 0,
            warmup: None,
            locality_failover: None,
            resolver: None,
            zone: "".into(),
        }
    }

    fn outlier(errors: u32, gateway_errors: u32, max_percent: u32) -> Option<Outlier> {
        Some(Outlier {
            errors,
            gateway_errors,
            base_ejection: Duration::from_secs(30),
            max_ejection: Duration::from_secs(300),
            max_percent,
            success_rate: None,
            failure_percentage: None,
            interval: Duration::from_secs(10),
        })
    }

    fn state(weights: &[u32], balancing: Balancing) -> State {
        State::new(&upstream(weights, balancing), 1, &Reuse::default(), &[]).unwrap()
    }

    fn learn_upstream(timeout_ms: u64, max: usize) -> Upstream {
        let mut up = upstream(&[1, 1], Balancing::RoundRobin);
        up.sticky = Some(proxelo_snapshot::Sticky::Learn(
            proxelo_snapshot::StickyLearn {
                lookup: Box::default(),
                create: Box::default(),
                timeout: Duration::from_millis(timeout_ms),
                after_header: false,
                max_sessions: max,
            },
        ));
        up
    }

    fn learning(timeout_ms: u64, max: usize) -> State {
        State::new(&learn_upstream(timeout_ms, max), 1, &Reuse::default(), &[]).unwrap()
    }

    #[test]
    fn learned_sessions() {
        let s = learning(60_000, 2);
        // Without create, nothing unknown is learned.
        s.learn(b"x", 1, false);
        assert_eq!(s.by_session(b"x"), None);
        s.learn(b"x", 1, true);
        assert_eq!(s.by_session(b"x"), Some(1));
        // A known session moves to the target that answered.
        s.learn(b"x", 0, false);
        assert_eq!(s.by_session(b"x"), Some(0));
        // Full: the session used longest ago gives way.
        s.learn(b"y", 1, true);
        std::thread::sleep(Duration::from_millis(5));
        s.learn(b"x", 0, false);
        s.learn(b"z", 1, true);
        assert_eq!(
            (s.by_session(b"x"), s.by_session(b"y"), s.by_session(b"z")),
            (Some(0), None, Some(1))
        );
        // Sessions carry over a reload through Reuse.
        let mut reuse = Reuse::default();
        reuse
            .sessions
            .insert(s.id.clone(), s.sessions().unwrap().clone());
        let next = State::new(&learn_upstream(60_000, 2), 1, &reuse, &[]).unwrap();
        assert_eq!(next.by_session(b"z"), Some(1));
    }

    #[test]
    fn sticky_picks_move_round_robin_weights() {
        let s = state(&[1, 1, 1], Balancing::RoundRobin);
        let pick = |prefer| {
            let mut c = Choice {
                prefer,
                ..Default::default()
            };
            s.pick(&mut c, b"").unwrap().index
        };
        // A sticky pick of 0 counts as round robin's turn for 0 ...
        assert_eq!(pick(Some(0)), 0);
        assert_eq!((pick(None), pick(None), pick(None)), (1, 2, 0));
        // ... while one past a whole round ahead leaves the weights alone,
        // as nginx's low_limit.
        assert_eq!((pick(Some(0)), pick(Some(0)), pick(Some(0))), (0, 0, 0));
        // Without that rule 0 would fall behind by three turns: (1, 2, 1).
        assert_eq!((pick(None), pick(None), pick(None)), (1, 2, 0));
        // A sticky target that is not round robin's best still wins, and
        // owes the turns: the next picks go to the others first.
        let s = state(&[1, 1, 1], Balancing::RoundRobin);
        let mut c = Choice {
            prefer: Some(2),
            ..Default::default()
        };
        assert_eq!(s.pick(&mut c, b"").unwrap().index, 2);
        let next: Vec<usize> = (0..3)
            .map(|_| s.pick(&mut Choice::default(), b"").unwrap().index)
            .collect();
        assert_eq!(next, [0, 1, 0]);
    }

    #[test]
    fn learned_sessions_expire() {
        let s = learning(30, 10);
        s.learn(b"x", 1, true);
        assert_eq!(s.by_session(b"x"), Some(1));
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(s.by_session(b"x"), None);
        // An expired session is not revived without a create value.
        s.learn(b"x", 0, false);
        assert_eq!(s.by_session(b"x"), None);
        s.learn(b"x", 0, true);
        assert_eq!(s.by_session(b"x"), Some(0));
    }

    fn pick(s: &State, tried: u64) -> Option<usize> {
        let mut c = Choice {
            tried,
            ..Default::default()
        };
        s.pick(&mut c, b"").map(|p| p.index)
    }

    fn pick_key(s: &State, key: &[u8]) -> usize {
        s.pick(&mut Choice::default(), key).unwrap().index
    }

    fn least_time(metric: TimeMetric, inflight: bool) -> Balancing {
        Balancing::LeastTime(proxelo_snapshot::LeastTime { metric, inflight })
    }

    #[test]
    fn least_time_prefers_the_faster_target() {
        let s = state(&[1, 1, 1], least_time(TimeMetric::Header, false));
        let now = now_ms();
        for (i, avg) in [(0, 300), (1, 100), (2, 105)] {
            let mut t = s.peers[i].timing();
            t.avg = avg;
            t.checked = now;
        }
        // 100 and 105 fall in one 20 ms cluster: round robin between them.
        let picks: Vec<_> = (0..4).map(|_| pick(&s, 0).unwrap()).collect();
        assert!(!picks.contains(&0), "{picks:?}");
        assert!(picks.contains(&1) && picks.contains(&2), "{picks:?}");
        // A busy fast target: 120 * 3 against 300.
        let held: Vec<_> = (0..2)
            .map(|_| {
                s.pick(
                    &mut Choice {
                        tried: 0b101,
                        ..Default::default()
                    },
                    b"",
                )
                .unwrap()
            })
            .collect();
        assert!(held.iter().all(|p| p.index == 1));
        assert_eq!(pick(&s, 0b100), Some(0));
        // Weight divides the estimate: 300/4 beats 120.
        let w = state(&[4, 1], least_time(TimeMetric::Header, false));
        for (i, avg) in [(0, 300), (1, 100)] {
            let mut t = w.peers[i].timing();
            t.avg = avg;
            t.checked = now;
        }
        assert_eq!(pick(&w, 0), Some(0));
    }

    #[test]
    fn least_time_averages_and_decays() {
        let mut a = 0;
        average(&mut a, 100);
        assert_eq!(a, 100);
        average(&mut a, 300);
        assert_eq!(a, 110);
        let s = state(&[1, 1], least_time(TimeMetric::Header, false));
        let now = now_ms() + 100_000;
        // fail_timeout 10 s: 25 s without a pick halves twice (25 / 11).
        let mut t = s.peers[0].timing();
        t.avg = 400;
        t.checked = now - 25_000;
        drop(t);
        assert_eq!(s.eta(0, now), 120);
        s.peers[0].timing().checked = now;
        assert_eq!(s.eta(0, now), 420);
        // Over 5 s is capped and not clustered.
        s.peers[0].timing().avg = 9000;
        assert_eq!(s.eta(0, now), 5000);
        // Only the configured metric is averaged, on the pick's target.
        let mut p = s
            .pick(
                &mut Choice {
                    tried: 0b10,
                    ..Default::default()
                },
                b"",
            )
            .unwrap();
        s.peers[0].timing().avg = 0;
        std::thread::sleep(Duration::from_millis(30));
        p.reached(TimeMetric::LastByte);
        assert_eq!(s.peers[0].timing().avg, 0);
        p.reached(TimeMetric::Header);
        let avg = s.peers[0].timing().avg;
        assert!((30..1000).contains(&avg), "{avg}");
        // Other methods keep no timing.
        let rr = state(&[1, 1], Balancing::RoundRobin);
        rr.pick(&mut Choice::default(), b"")
            .unwrap()
            .reached(TimeMetric::Header);
        assert!(
            rr.peers
                .iter()
                .all(|p| p.timing().avg == 0 && p.timing().checked == 0)
        );
    }

    #[test]
    fn least_time_inflight_counts_waiting_requests() {
        let s = state(&[1, 1], least_time(TimeMetric::Header, true));
        let mut p = s
            .pick(
                &mut Choice {
                    tried: 0b10,
                    ..Default::default()
                },
                b"",
            )
            .unwrap();
        assert_eq!(s.peers[0].timing().reqs, 1);
        let q = s
            .pick(
                &mut Choice {
                    tried: 0b10,
                    ..Default::default()
                },
                b"",
            )
            .unwrap();
        assert_eq!(s.peers[0].timing().reqs, 2);
        p.reached(TimeMetric::Header);
        assert_eq!(s.peers[0].timing().reqs, 1);
        // Reaching it again does not count twice; dropping does not either.
        p.reached(TimeMetric::Header);
        drop(p);
        assert_eq!(s.peers[0].timing().reqs, 1);
        // An attempt dropped before its metric leaves the flight.
        drop(q);
        assert_eq!(s.peers[0].timing().reqs, 0);
        // A request waiting 2 s on the faster target sends the next pick to
        // the other.
        let now = now_ms();
        s.peers[0].timing().avg = 100;
        s.peers[0].timing().checked = now;
        {
            let mut t = s.peers[1].timing();
            t.avg = 20;
            t.checked = now;
            t.reqs = 1;
            t.changed = now;
            t.last = 0;
        }
        std::thread::sleep(Duration::from_millis(150));
        assert_eq!(pick(&s, 0), Some(0));
        // A slow request still waiting raises the estimate.
        let now = now_ms() + 100_000;
        let mut t = s.peers[1].timing();
        t.avg = 100;
        t.checked = now;
        t.reqs = 1;
        t.changed = now.saturating_sub(2000);
        t.inflight = 0;
        t.refresh(now);
        assert!(t.inflight >= 2000);
        drop(t);
        assert!(s.eta(1, now) >= 2000);
    }

    #[test]
    fn smooth_weighted_order() {
        // nginx's documented sequence for weights 5, 1, 1.
        let s = state(&[5, 1, 1], Balancing::RoundRobin);
        let seq: Vec<_> = (0..7).map(|_| pick(&s, 0).unwrap()).collect();
        assert_eq!(seq, [0, 0, 1, 0, 2, 0, 0]);
    }

    #[test]
    fn skips_tried() {
        let s = state(&[1, 1, 1], Balancing::RoundRobin);
        assert_eq!(pick(&s, 0b011), Some(2));
        assert_eq!(pick(&s, 0b111), None);
        let one = state(&[1], Balancing::RoundRobin);
        assert_eq!(pick(&one, 0), Some(0));
        assert_eq!(pick(&one, 1), None);
    }

    #[test]
    fn least_conn_prefers_idle_targets() {
        let s = state(&[1, 1, 1], Balancing::LeastConn);
        let mut c = Choice::default();
        let a = s.pick(&mut c, b"").unwrap();
        let b = s.pick(&mut Choice::default(), b"").unwrap();
        assert_ne!(a.index, b.index);
        let c = s.pick(&mut Choice::default(), b"").unwrap();
        assert!(c.index != a.index && c.index != b.index);
        // Only b's target is idle now.
        let freed = b.index;
        drop(b);
        assert_eq!(pick(&s, 0), Some(freed));
        drop((a, c));
    }

    #[test]
    fn failed_target_is_skipped() {
        let s = state(&[1, 1], Balancing::RoundRobin);
        s.failed(0);
        assert!((0..4).all(|_| pick(&s, 0) == Some(1)));
        s.succeeded(0);
        assert!((0..4).any(|_| pick(&s, 0) == Some(0)));
    }

    #[test]
    fn crc32_matches_zlib() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn ip_hash_is_stable_per_network() {
        let s = state(&[1, 1, 1, 1], Balancing::IpHash);
        let a = pick_key(&s, &[10, 0, 0]);
        assert!((0..8).all(|_| pick_key(&s, &[10, 0, 0]) == a));
        let spread: std::collections::HashSet<_> =
            (0..=255u8).map(|n| pick_key(&s, &[10, n, 0])).collect();
        assert!(spread.len() > 1);
        // The next pick of the same request moves on to another target.
        let mut c = Choice::default();
        let first = s.pick(&mut c, &[10, 0, 0]).unwrap().index;
        assert_ne!(s.pick(&mut c, &[10, 0, 0]).unwrap().index, first);
    }

    #[test]
    fn hash_follows_the_key_and_skips_down_targets() {
        let s = state(&[1, 1, 1], Balancing::Hash);
        let a = pick_key(&s, b"/user/42");
        assert!((0..8).all(|_| pick_key(&s, b"/user/42") == a));
        s.failed(a);
        let b = pick_key(&s, b"/user/42");
        assert_ne!(a, b);
        assert!((0..8).all(|_| pick_key(&s, b"/user/42") == b));
    }

    #[test]
    fn consistent_hash_moves_few_keys() {
        let three = state(&[1, 1, 1], Balancing::HashConsistent);
        let four = state(&[1, 1, 1, 1], Balancing::HashConsistent);
        let keys: Vec<String> = (0..1000).map(|i| format!("key{i}")).collect();
        let moved = keys
            .iter()
            .filter(|k| pick_key(&three, k.as_bytes()) != pick_key(&four, k.as_bytes()))
            .count();
        // About a quarter of the keys go to the new target; none move
        // between the old ones.
        assert!((150..400).contains(&moved), "moved {moved}");
        assert!(keys.iter().all(|k| {
            let b = pick_key(&four, k.as_bytes());
            b == 3 || b == pick_key(&three, k.as_bytes())
        }));
    }

    #[test]
    fn random_spreads_by_weight() {
        let s = state(&[3, 1], Balancing::Random);
        let first = (0..4000).filter(|_| pick(&s, 0) == Some(0)).count();
        assert!((2700..3300).contains(&first), "first {first}");
    }

    #[test]
    fn random_two_prefers_the_less_loaded() {
        let s = state(&[1, 1], Balancing::RandomTwo);
        let busy = s.pick(&mut Choice::default(), b"").unwrap();
        assert!((0..20).all(|_| pick(&s, 0) != Some(busy.index)));
    }

    #[test]
    fn max_conns_limits_and_queue_signals() {
        let mut up = upstream(&[1], Balancing::RoundRobin);
        up.targets[0].max_conns = 1;
        up.queue_size = 1;
        let s = State::new(&up, 1, &Reuse::default(), &[]).unwrap();
        let held = s.pick(&mut Choice::default(), b"").unwrap();
        assert!(s.pick(&mut Choice::default(), b"").is_none());
        assert!(s.full(0));
        drop(held);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        // The release stored a wakeup for the next waiter.
        assert!(rt.block_on(s.wait(None)));
        assert!(s.pick(&mut Choice::default(), b"").is_some());
    }

    #[test]
    fn down_and_sticky_preference() {
        let mut up = upstream(&[1, 1, 1], Balancing::RoundRobin);
        up.targets[1].down = true;
        up.targets[2].route = "c".into();
        let s = State::new(&up, 1, &Reuse::default(), &[]).unwrap();
        assert!((0..6).all(|_| pick(&s, 0) != Some(1)));
        let mut c = Choice {
            prefer: s.by_route(b"c"),
            ..Default::default()
        };
        assert_eq!(s.pick(&mut c, b"").map(|p| p.index), Some(2));
        let mut c = Choice {
            prefer: s.by_cookie(s.cookie(0)),
            ..Default::default()
        };
        assert_eq!(s.pick(&mut c, b"").map(|p| p.index), Some(0));
    }

    #[test]
    fn active_check_takes_a_target_out_and_slow_start_brings_it_back() {
        let mut up = upstream(&[4, 4], Balancing::RoundRobin);
        up.targets[0].slow_start = Duration::from_secs(60);
        let s = State::new(&up, 1, &Reuse::default(), &[]).unwrap();
        s.probed(0, Err("refused".into()), 2, 1);
        assert!(s.health(0).0);
        s.probed(0, Err("refused".into()), 2, 1);
        assert_eq!(s.health(0), (false, "refused".into()));
        assert!((0..4).all(|_| pick(&s, 0) == Some(1)));
        s.probed(0, Ok(()), 2, 1);
        assert!(s.health(0).0);
        // Back with weight 1 of 4: the other target takes most requests.
        let first = (0..40).filter(|_| pick(&s, 0) == Some(0)).count();
        assert!(first <= 10, "first {first}");
    }

    #[test]
    fn outlier_ejects_after_errors_in_a_row() {
        let mut up = upstream(&[1, 1], Balancing::RoundRobin);
        up.max_fails = 0;
        up.outlier = outlier(3, 0, 50);
        let s = State::new(&up, 1, &Reuse::default(), &[]).unwrap();
        s.outcome(0, Outcome::Status(500));
        s.outcome(0, Outcome::Failed);
        // A good response clears the count.
        s.outcome(0, Outcome::Status(200));
        s.outcome(0, Outcome::Status(503));
        s.outcome(0, Outcome::Status(500));
        assert!(!s.down(0));
        s.outcome(0, Outcome::Status(502));
        assert!(s.down(0));
        assert_eq!(s.ejections(0), 1);
        assert!((0..4).all(|_| pick(&s, 0) == Some(1)));
        // The second ejection in a row lasts twice as long.
        let p = &s.peers[0];
        let first = p.ejected_until.load(Ordering::Relaxed);
        // Back again (the clock may still be at 0 ms here).
        p.ejected_until.store(0, Ordering::Relaxed);
        for _ in 0..3 {
            s.outcome(0, Outcome::Failed);
        }
        let now = now_ms();
        let second = p.ejected_until.load(Ordering::Relaxed) - now;
        assert!((59_000..=60_000).contains(&second), "second {second}");
        assert!(first >= 30_000);
    }

    #[test]
    fn gateway_errors_count_502_to_504_and_failures() {
        let mut up = upstream(&[1, 1], Balancing::RoundRobin);
        up.max_fails = 0;
        up.outlier = outlier(0, 2, 50);
        let s = State::new(&up, 1, &Reuse::default(), &[]).unwrap();
        s.outcome(0, Outcome::Status(500));
        s.outcome(0, Outcome::Status(500));
        assert!(!s.down(0));
        s.outcome(0, Outcome::Failed);
        // A 500 between them breaks the run of gateway errors.
        s.outcome(0, Outcome::Status(500));
        s.outcome(0, Outcome::Status(504));
        assert!(!s.down(0));
        s.outcome(0, Outcome::Status(503));
        assert!(s.down(0));
    }

    #[test]
    fn outlier_keeps_targets_within_max_percent() {
        let mut up = upstream(&[1, 1, 1, 1], Balancing::RoundRobin);
        up.outlier = outlier(1, 0, 50);
        let s = State::new(&up, 1, &Reuse::default(), &[]).unwrap();
        for i in 0..4 {
            s.outcome(i, Outcome::Failed);
        }
        assert_eq!((0..4).filter(|&i| s.down(i)).count(), 2);
        // At least one may go out, even of a single target.
        let mut one = upstream(&[1], Balancing::RoundRobin);
        one.outlier = outlier(1, 0, 10);
        let s = State::new(&one, 1, &Reuse::default(), &[]).unwrap();
        s.outcome(0, Outcome::Failed);
        assert!(s.down(0));
        assert!(pick(&s, 0).is_none());
    }

    fn rates(sr: Option<SuccessRate>, fp: Option<FailurePercentage>) -> Outlier {
        Outlier {
            success_rate: sr,
            failure_percentage: fp,
            ..outlier(0, 0, 100).unwrap()
        }
    }

    #[test]
    fn success_rate_ejects_the_target_far_below_the_mean() {
        let od = rates(
            Some(SuccessRate {
                minimum_hosts: 5,
                request_volume: 100,
                stdev_factor: 1900,
            }),
            None,
        );
        // Ten targets at 98-100% and one at 50%.
        let mut counts = vec![(100, 0); 5];
        counts.extend([(99, 1); 3]);
        counts.extend([(98, 2); 2]);
        counts.push((50, 50));
        assert_eq!(judge(od, &counts, |_| false), vec![10]);
        // Too few requests: not judged, and the rest are close enough.
        counts[10] = (40, 50);
        assert!(judge(od, &counts, |_| false).is_empty());
        // Too few hosts with enough requests: not judged.
        let few = vec![(100, 0), (100, 0), (100, 0), (0, 100)];
        assert!(judge(od, &few, |_| false).is_empty());
        // All alike: nobody is below the mean.
        assert!(judge(od, &[(90, 10); 6], |_| false).is_empty());
        // An ejected target does not count.
        counts[10] = (50, 50);
        assert!(judge(od, &counts, |i| i == 10).is_empty());
    }

    #[test]
    fn failure_percentage_ejects_targets_over_the_threshold() {
        let od = rates(
            None,
            Some(FailurePercentage {
                threshold: 85,
                minimum_hosts: 2,
                request_volume: 50,
            }),
        );
        let counts = [(100, 0), (15, 85), (16, 84), (5, 40)];
        // 85% errors is out, 84% is not, and 45 requests are too few.
        assert_eq!(judge(od, &counts, |_| false), vec![1]);
        assert!(judge(od, &counts[1..2], |_| false).is_empty());
    }

    #[test]
    fn outcomes_are_judged_each_interval() {
        let mut up = upstream(&[1, 1, 1, 1, 1], Balancing::RoundRobin);
        up.outlier = Some(Outlier {
            interval: Duration::from_millis(30),
            ..rates(
                None,
                Some(FailurePercentage {
                    threshold: 50,
                    minimum_hosts: 1,
                    request_volume: 10,
                }),
            )
        });
        let s = State::new(&up, 1, &Reuse::default(), &[]).unwrap();
        s.outcome(0, Outcome::Status(200));
        for _ in 0..10 {
            s.outcome(1, Outcome::Status(500));
            s.outcome(2, Outcome::Status(200));
        }
        assert!(!s.down(1), "not before the interval ends");
        std::thread::sleep(Duration::from_millis(40));
        s.outcome(2, Outcome::Status(200));
        assert!(s.down(1));
        assert!(!s.down(2));
        assert_eq!(s.ejections(1), 1);
        // The counts start afresh.
        assert_eq!(s.peers[2].window_ok.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn retry_budget_follows_the_requests_in_progress() {
        let mut up = upstream(&[1, 1], Balancing::RoundRobin);
        up.circuit = Some(Circuit {
            max_requests: 0,
            max_retries: 1,
            max_connections: 0,
            retry_budget: Some((20, 3)),
            adaptive: None,
        });
        let s = State::new(&up, 1, &Reuse::default(), &[]).unwrap();
        // The floor of three with few requests, over max_retries.
        let reqs: Vec<_> = (0..5).map(|_| s.admit().unwrap()).collect();
        let r: Vec<_> = (0..3).map(|_| s.admit_retry().unwrap()).collect();
        assert!(s.admit_retry().is_none());
        // 20% of 30 requests.
        let more: Vec<_> = (0..25).map(|_| s.admit().unwrap()).collect();
        let r2: Vec<_> = (0..3).map(|_| s.admit_retry().unwrap()).collect();
        assert!(s.admit_retry().is_none());
        drop((reqs, more, r, r2));
        assert_eq!(s.load().requests.load(Ordering::Relaxed), 0);
        assert_eq!(s.load().retries.load(Ordering::Relaxed), 0);
    }

    fn adaptive() -> Adaptive {
        Adaptive {
            interval: Duration::from_millis(100),
            min_rtt_window: Duration::from_secs(30),
            percentile: 90,
            min_limit: 3,
            max_limit: 1000,
            tolerance_percent: 10,
            fixed_min_rtt: None,
            status: 503,
        }
    }

    #[test]
    fn gradient_grows_when_fast_and_shrinks_when_slow() {
        let a = adaptive();
        // At the minimum latency the limit grows by the tolerance plus
        // headroom: 110 + sqrt(110).
        assert_eq!(next_limit(&a, 100, 1000, &mut [1000; 10]), 120);
        // Much faster than ever: at most twice, plus headroom.
        assert_eq!(next_limit(&a, 100, 1000, &mut [100; 10]), 214);
        // Within the tolerance it still grows a little.
        let grown = next_limit(&a, 100, 1000, &mut [1100; 10]);
        assert!((100..=115).contains(&grown), "{grown}");
        // Twice as slow: about half, not below min_limit.
        assert_eq!(next_limit(&a, 100, 1000, &mut [2000; 10]), 62);
        assert_eq!(next_limit(&a, 4, 1000, &mut [9000; 10]), 3);
        // The percentile ignores a few slow outliers.
        let mut s = [1000; 20];
        s[19] = 50_000;
        assert!(next_limit(&a, 100, 1000, &mut s) > 100);
        // Bounded by max_limit.
        assert_eq!(next_limit(&a, 900, 10, &mut [10; 5]), 1000);
    }

    #[test]
    fn adaptive_limit_refuses_over_it_and_learns() {
        let mut up = upstream(&[1], Balancing::RoundRobin);
        up.circuit = Some(Circuit {
            max_requests: 0,
            max_retries: 0,
            max_connections: 0,
            retry_budget: None,
            adaptive: Some(Adaptive {
                interval: Duration::from_millis(20),
                max_limit: 5,
                ..adaptive()
            }),
        });
        let s = State::new(&up, 1, &Reuse::default(), &[]).unwrap();
        // Until the first interval ends: 100 within the bounds.
        let held: Vec<_> = (0..5).map(|_| s.admit().unwrap()).collect();
        assert!(s.admit().is_err());
        assert_eq!(s.load().open.load(Ordering::Relaxed), 1);
        drop(held);
        // Fast requests over an interval keep it at max_limit.
        let t = Instant::now();
        while t.elapsed() < Duration::from_millis(30) {
            drop(s.admit().unwrap());
        }
        assert_eq!(s.load().adaptive_limit.load(Ordering::Relaxed), 5);
    }

    #[test]
    fn adaptive_limit_with_a_fixed_latency() {
        let mut up = upstream(&[1], Balancing::RoundRobin);
        up.circuit = Some(Circuit {
            max_requests: 0,
            max_retries: 0,
            max_connections: 0,
            retry_budget: None,
            adaptive: Some(Adaptive {
                interval: Duration::from_millis(5),
                min_limit: 1,
                fixed_min_rtt: Some(Duration::from_millis(1)),
                status: 429,
                ..adaptive()
            }),
        });
        let s = State::new(&up, 1, &Reuse::default(), &[]).unwrap();
        // Always as slow, but far from the fixed latency: down to the limit
        // that half of it plus its root stays at, 2.
        for _ in 0..12 {
            let a = s.admit().unwrap();
            std::thread::sleep(Duration::from_millis(10));
            drop(a);
        }
        let n = s.load().adaptive_limit.load(Ordering::Relaxed);
        assert!((1..=4).contains(&n), "{n}");
        let _held: Vec<_> = (0..n).map(|_| s.admit().unwrap()).collect();
        assert_eq!(s.admit().err(), Some((429, None)));
    }

    #[test]
    fn adaptive_limit_starts_anew_with_other_settings() {
        let mut up = upstream(&[1], Balancing::RoundRobin);
        let mut circuit = |a: Adaptive, reuse: &Reuse| {
            up.circuit = Some(Circuit {
                max_requests: 0,
                max_retries: 0,
                max_connections: 0,
                retry_budget: None,
                adaptive: Some(a),
            });
            State::new(&up, 1, reuse, &[]).unwrap()
        };
        let a = adaptive();
        let s = circuit(a, &Reuse::default());
        let limit = |s: &State| s.load().adaptive_limit.load(Ordering::Relaxed);
        s.load().adaptive_limit.store(7, Ordering::Relaxed);
        let mut reuse = Reuse::default();
        reuse.loads.insert(s.id.clone(), s.load().clone());
        // The same settings keep it over a reload.
        let same = circuit(a, &reuse);
        assert_eq!(limit(&same), 7);
        let before = same.admit().unwrap();
        let other = circuit(
            Adaptive {
                interval: Duration::from_nanos(1),
                ..a
            },
            &reuse,
        );
        assert_eq!(limit(&other), 0);
        // Of the old settings, so nothing to learn from.
        drop(before);
        assert!(other.load().gradient.lock().unwrap().samples.is_empty());
        assert_eq!(other.load().requests.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn prefer_zone_keeps_to_local_targets_while_one_is_available() {
        let mut up = upstream(&[1, 1, 1], Balancing::RoundRobin);
        up.zone = "a".into();
        up.targets[1].zone = "a".into();
        up.targets[2].zone = "b".into();
        let s = State::new(&up, 1, &Reuse::default(), &[]).unwrap();
        let pick = |s: &State| s.pick(&mut Choice::default(), b"").unwrap().index;
        assert!((0..6).all(|_| pick(&s) == 1));
        // A retry leaves the zone once its targets were tried.
        let mut c = Choice::default();
        assert_eq!(s.pick(&mut c, b"").unwrap().index, 1);
        assert_ne!(s.pick(&mut c, b"").unwrap().index, 1);
        // The local target down: the others share the requests.
        s.failed(1);
        let mut seen: Vec<usize> = (0..6).map(|_| pick(&s)).collect();
        seen.sort();
        seen.dedup();
        assert_eq!(seen, [0, 2]);
        // No zone on the upstream: plain round robin.
        up.zone = "".into();
        let s = State::new(&up, 1, &Reuse::default(), &[]).unwrap();
        let mut seen: Vec<usize> = (0..3).map(|_| pick(&s)).collect();
        seen.sort();
        assert_eq!(seen, [0, 1, 2]);
    }

    #[test]
    fn locality_failover_orders_the_zones() {
        let mut up = upstream(&[1, 1, 1, 1], Balancing::RoundRobin);
        up.zone = "a1".into();
        for (t, z) in up.targets.iter_mut().zip(["c1", "b1", "a2", "a1"]) {
            t.zone = z.into();
        }
        let map = |l: &[(&str, &str)]| {
            l.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        up.locality_failover = Some(proxelo_snapshot::LocalityFailover {
            regions: map(&[("a1", "a"), ("a2", "a"), ("b1", "b"), ("c1", "c")]),
            failover: map(&[("a", "b")]),
        });
        let s = State::new(&up, 1, &Reuse::default(), &[]).unwrap();
        // Its own zone, its region, the region it fails over to, the rest.
        for want in [3, 2, 1, 0] {
            for _ in 0..3 {
                assert_eq!(pick(&s, 0), Some(want));
            }
            s.failed(want);
        }
    }

    #[test]
    fn max_connections_is_never_passed_by_requests_at_once() {
        let mut up = upstream(&[1, 1], Balancing::RoundRobin);
        up.circuit = Some(Circuit {
            max_requests: 0,
            max_retries: 0,
            max_connections: 3,
            retry_budget: None,
            adaptive: None,
        });
        let s = State::new(&up, 1, &Reuse::default(), &[]).unwrap();
        // A target's first place goes to one request only.
        for _ in 0..200 {
            let got: Vec<_> = std::thread::scope(|t| {
                let all: Vec<_> = (0..8).map(|_| t.spawn(|| s.reserve_first(0))).collect();
                all.into_iter().filter_map(|h| h.join().unwrap()).collect()
            });
            assert_eq!(got.len(), 1);
        }
        for _ in 0..200 {
            let got: Vec<_> = std::thread::scope(|t| {
                let all: Vec<_> = (0..8).map(|_| t.spawn(|| s.reserve(0))).collect();
                all.into_iter().filter_map(|h| h.join().unwrap()).collect()
            });
            assert_eq!(got.len(), 3);
            // One without a connection gets its first over the limit.
            assert!(s.reserve(1).is_none());
            assert!(s.reserve_first(1).is_some());
        }
        assert_eq!(s.load.connections.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn warmup_gives_new_targets_a_growing_share() {
        let w = |aggression_inverse| proxelo_snapshot::Warmup {
            duration: Duration::from_secs(100),
            exponent: aggression_inverse,
            min: 0.1,
        };
        for (t, exponent, share) in [
            (0, 1.0, 0.1),
            (5, 1.0, 0.1),
            (50, 1.0, 0.5),
            (25, 0.5, 0.5),
            (100, 1.0, 1.0),
        ] {
            let got = w(exponent).share(Duration::from_secs(t));
            assert!((got - share).abs() < 1e-9, "{t}: {got}");
        }
        let mut up = upstream(&[1, 1], Balancing::RoundRobin);
        up.warmup = Some(w(1.0));
        let old = State::new(&up, 1, &Reuse::default(), &[]).unwrap();
        // The first target has been there for long, the second is new.
        old.peers[0].up_since.store(0, Ordering::Relaxed);
        old.peers[1]
            .up_since
            .store(now_ms().max(1), Ordering::Relaxed);
        let picks = (0..110).filter(|_| pick(&old, 0) == Some(1)).count();
        assert_eq!(picks, 10);
        // Without warmup nothing is scaled.
        up.warmup = None;
        let s = State::new(&up, 1, &Reuse::default(), &[]).unwrap();
        assert_eq!((s.total, &*s.weights), (2, &[1, 1][..]));
    }

    #[tokio::test]
    async fn tcp_keepalive_sets_the_probes() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut up = upstream(&[1], Balancing::RoundRobin);
        up.targets[0].addr = l.local_addr().unwrap().into();
        up.tcp_keepalive = Some(proxelo_snapshot::TcpKeepalive {
            idle: Some(Duration::from_secs(77)),
            interval: Some(Duration::from_secs(11)),
            count: Some(3),
        });
        let s = State::new(&up, 1, &Reuse::default(), &[]).unwrap();
        let c = s
            .connect(
                s.slot(0),
                None,
                Duration::from_secs(5),
                None,
                false,
                Default::default(),
            )
            .await;
        let Ok(UpStream {
            wire: Wire::Tcp(c), ..
        }) = &c
        else {
            panic!("no connection");
        };
        let r = socket2::SockRef::from(c);
        assert!(r.keepalive().unwrap());
        assert_eq!(r.tcp_keepalive_time().unwrap(), Duration::from_secs(77));
        assert_eq!(r.tcp_keepalive_interval().unwrap(), Duration::from_secs(11));
        assert_eq!(r.tcp_keepalive_retries().unwrap(), 3);
    }

    #[test]
    fn circuit_breaker_caps_requests_and_retries() {
        let mut up = upstream(&[1, 1], Balancing::RoundRobin);
        up.circuit = Some(Circuit {
            max_requests: 2,
            max_retries: 1,
            max_connections: 0,
            retry_budget: None,
            adaptive: None,
        });
        let s = State::new(&up, 1, &Reuse::default(), &[]).unwrap();
        let a = s.admit().unwrap();
        let b = s.admit().unwrap();
        assert!(s.admit().is_err());
        assert_eq!(s.load().open.load(Ordering::Relaxed), 1);
        drop(a);
        assert!(s.admit().is_ok());
        drop(b);
        let r = s.admit_retry().unwrap();
        assert!(s.admit_retry().is_none());
        drop(r);
        assert!(s.admit_retry().is_some());
        // Without limits every request passes.
        let free = state(&[1], Balancing::RoundRobin);
        let held: Vec<_> = (0..100).map(|_| free.admit().unwrap()).collect();
        assert_eq!(held.len(), 100);
    }

    #[test]
    fn retry_backs_off_and_tries_targets_again() {
        let mut up = upstream(&[1, 1], Balancing::RoundRobin);
        up.max_fails = 0;
        let s = State::new(&up, 1, &Reuse::default(), &[]).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let mut p = test_proxy();
        p.backoff = Some((Duration::from_millis(20), Duration::from_millis(50)));
        p.tries = 4;
        let mut c = Choice {
            tried: 0b11,
            ..Default::default()
        };
        let arrived = Instant::now();
        rt.block_on(async {
            // Each retry waits at least its backoff (timers may fire late).
            for (n, lo) in [20, 40, 50].into_iter().enumerate() {
                let t = tokio::time::Instant::now();
                retry(&p, &s, &mut c, n as u32 + 1, arrived).await.unwrap();
                let took = t.elapsed().as_millis() as u64;
                assert!(took >= lo, "retry {n}: {took} ms");
                // Every target was tried: they may be again.
                assert_eq!(c.tried, 0);
                c.tried = 0b11;
            }
            // The same try passes the gate once.
            let t = tokio::time::Instant::now();
            retry(&p, &s, &mut c, 3, arrived).await.unwrap();
            assert!(t.elapsed() < Duration::from_millis(5));
        });
        // The request timeout ends the wait with 504.
        p.request_timeout = Some(Duration::from_millis(10));
        let mut c = Choice::default();
        let r = rt.block_on(retry(&p, &s, &mut c, 1, Instant::now()));
        assert_eq!(r, Err(Some(504)));
        // Over max_retries the request does not retry.
        let mut up = upstream(&[1, 1], Balancing::RoundRobin);
        up.circuit = Some(Circuit {
            max_requests: 0,
            max_retries: 1,
            max_connections: 0,
            retry_budget: None,
            adaptive: None,
        });
        let s = State::new(&up, 1, &Reuse::default(), &[]).unwrap();
        let p = test_proxy();
        let mut a = Choice::default();
        let mut b = Choice::default();
        rt.block_on(async {
            assert_eq!(retry(&p, &s, &mut a, 1, Instant::now()).await, Ok(()));
            assert_eq!(retry(&p, &s, &mut b, 1, Instant::now()).await, Err(None));
            drop(a);
            assert_eq!(retry(&p, &s, &mut b, 2, Instant::now()).await, Ok(()));
        });
    }

    #[test]
    fn backoff_doubles_to_the_cap_with_jitter() {
        let b = (Duration::from_millis(100), Duration::from_millis(250));
        for (n, (lo, hi)) in [(100, 150), (200, 300), (250, 375), (250, 375)]
            .into_iter()
            .enumerate()
        {
            let waits: Vec<u64> = (0..200)
                .map(|_| backoff_wait(b, n as u32).as_millis() as u64)
                .collect();
            assert!(
                waits.iter().all(|w| (lo..=hi).contains(w)),
                "retry {n}: {waits:?}"
            );
            // The jitter spreads the waits.
            assert!(waits.iter().any(|&w| w > lo + (hi - lo) / 2), "retry {n}");
        }
        // Huge retry counts saturate rather than overflow.
        assert_eq!(
            backoff_wait((Duration::from_millis(1), Duration::from_millis(1)), 99),
            Duration::from_millis(1)
        );
    }

    fn test_proxy() -> proxelo_snapshot::Proxy {
        proxelo_snapshot::Proxy {
            upstream: 0,
            connect_timeout: Duration::from_secs(60),
            send_timeout: Duration::from_secs(60),
            read_timeout: Duration::from_secs(60),
            next: proxelo_snapshot::NextOn::default(),
            tries: 0,
            intercept: false,
            limit_rate: 0,
            next_timeout: None,
            response_timeout: None,
            request_timeout: None,
            backoff: None,
            hedge: None,
            socket_keepalive: false,
            socket: Default::default(),
            force_ranges: false,
            ignore_client_abort: false,
            stream_body: false,
            unbuffered: false,
            pass_trailers: false,
            grpc_web: false,
            transcoder: None,
            http1_bridge: None,
            target: None,
        }
    }

    #[test]
    fn host_port_split() {
        assert_eq!(
            host_port("a.example:8080"),
            (&b"a.example"[..], &b"8080"[..])
        );
        assert_eq!(host_port("[::1]:80"), (&b"[::1]"[..], &b"80"[..]));
        assert_eq!(host_port("a.example"), (&b"a.example"[..], &b""[..]));
    }
}
