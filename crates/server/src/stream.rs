//! L4 proxying (nginx stream): TCP connections and UDP sessions relayed to
//! an upstream, with TLS termination or a ClientHello preread.
//!
//! A session runs on the snapshot it started with to the end, and its end is
//! logged with the nginx stream variables ($status, $bytes_sent,
//! $bytes_received, $session_time, $upstream_*).

use std::collections::HashMap;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use proxelo_snapshot::{Stream, StreamContent, Template, TimeMetric, WasmPhase};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::exchange::Exchange;
use crate::io::Stream as Client;
use crate::limits::Hold;
use crate::upstream::{Choice, Picked, State, UpStream};
use crate::wasm::{Chain, Tap, Way};
use crate::{Active, HANDSHAKE_TIMEOUT, Server, log, metrics, tls};

/// nginx preread_timeout and preread_buffer_size.
const PREREAD_TIMEOUT: Duration = Duration::from_secs(30);
const PREREAD_MAX: usize = 16 * 1024;
/// nginx proxy_buffer_size.
const COPY_BUF: usize = 16 * 1024;
/// nginx NGX_STREAM_PASS_MAX_PASSES.
const MAX_PASSES: u8 = 10;
const DATAGRAM: usize = 65_535;
/// Client datagrams queued for a UDP session before new ones are dropped.
const UDP_QUEUE: usize = 64;

/// UDP sessions of one socket, by client address.
type Sessions = Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>>;

/// What the stream variables know about a session.
#[derive(Debug, Default)]
pub(crate) struct Session {
    pub udp: bool,
    /// Bytes from the client.
    pub received: u64,
    pub upstream_sent: u64,
    pub upstream_received: u64,
    /// Counted as opened in Istio's metrics.
    pub opened: bool,
    pub preread_server_name: Vec<u8>,
    /// Comma separated, as nginx.
    pub preread_alpn: Vec<u8>,
    /// SSL_get_version() style; empty when the preread saw no TLS.
    pub preread_protocol: &'static str,
}

/// The ClientHello fields ssl_preread reports.
#[derive(Debug, PartialEq, Eq)]
enum Hello {
    /// More bytes are needed.
    Partial,
    /// Not a TLS ClientHello, or a malformed one: nothing to report.
    NotTls,
    Done {
        name: Vec<u8>,
        alpn: Vec<u8>,
        version: &'static str,
    },
}

fn version_name(major: u8, minor: u8) -> &'static str {
    match (major, minor) {
        (3, 0) => "SSLv3",
        (3, 1) => "TLSv1",
        (3, 2) => "TLSv1.1",
        (3, 3) => "TLSv1.2",
        (3, 4) => "TLSv1.3",
        _ => "",
    }
}

/// Reads a ClientHello from the start of a TCP stream, possibly split over
/// several records, as nginx ssl_preread does.
fn client_hello(buf: &[u8]) -> Hello {
    // Handshake bytes of the complete records so far.
    let mut hs = Vec::new();
    let mut p = buf;
    loop {
        if p.len() < 5 {
            break;
        }
        if p[0] != 0x16 || p[1] != 3 {
            return Hello::NotTls;
        }
        let len = usize::from(u16::from_be_bytes([p[3], p[4]]));
        if p.len() < 5 + len {
            break;
        }
        hs.extend_from_slice(&p[5..5 + len]);
        p = &p[5 + len..];
        if hs.len() >= 4 {
            let need =
                4 + (usize::from(hs[1]) << 16 | usize::from(hs[2]) << 8 | usize::from(hs[3]));
            if hs.len() >= need {
                return parse_hello(&hs[..need]).unwrap_or(Hello::NotTls);
            }
        }
    }
    if buf.len() >= 5 && (buf[0] != 0x16 || buf[1] != 3) {
        return Hello::NotTls;
    }
    Hello::Partial
}

/// A cursor over handshake bytes; `None` on truncation.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }

    fn u8(&mut self) -> Option<usize> {
        self.take(1).map(|b| usize::from(b[0]))
    }

    fn u16(&mut self) -> Option<usize> {
        self.take(2)
            .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
    }

    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(n)
    }

    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(n)
    }
}

fn parse_hello(hs: &[u8]) -> Option<Hello> {
    let mut r = Reader(hs);
    if r.u8()? != 1 {
        return None;
    }
    r.take(3)?;
    let v = r.take(2)?;
    let mut version = version_name(v[0], v[1]);
    r.take(32)?;
    r.vec8()?;
    r.vec16()?;
    r.vec8()?;
    let mut name = Vec::new();
    let mut alpn = Vec::new();
    if !r.0.is_empty() {
        let mut ext = Reader(r.vec16()?);
        while !ext.0.is_empty() {
            let kind = ext.u16()?;
            let mut data = Reader(ext.vec16()?);
            match kind {
                0 => {
                    let mut list = Reader(data.vec16()?);
                    while !list.0.is_empty() {
                        let t = list.u8()?;
                        let n = list.vec16()?;
                        if t == 0 && name.is_empty() {
                            name = n.to_ascii_lowercase();
                        }
                    }
                }
                16 => {
                    let mut list = Reader(data.vec16()?);
                    while !list.0.is_empty() {
                        let p = list.vec8()?;
                        if !alpn.is_empty() {
                            alpn.push(b',');
                        }
                        alpn.extend_from_slice(p);
                    }
                }
                43 => {
                    let list = data.vec8()?;
                    if list.as_chunks::<2>().0.contains(&[3, 4]) {
                        version = "TLSv1.3";
                    }
                }
                _ => {}
            }
        }
    }
    Some(Hello::Done {
        name,
        alpn,
        version,
    })
}

/// The PROXY protocol v1 header for a session from `src` to `dst`.
pub(crate) fn proxy_header(out: &mut Vec<u8>, src: SocketAddr, dst: SocketAddr) {
    let canon = |a: SocketAddr| SocketAddr::new(a.ip().to_canonical(), a.port());
    let (src, dst) = (canon(src), canon(dst));
    let family = match (src.ip(), dst.ip()) {
        (IpAddr::V4(_), IpAddr::V4(_)) => "TCP4",
        (IpAddr::V6(_), IpAddr::V6(_)) => "TCP6",
        _ => {
            out.extend_from_slice(b"PROXY UNKNOWN\r\n");
            return;
        }
    };
    _ = write!(
        out,
        "PROXY {family} {} {} {} {}\r\n",
        src.ip(),
        dst.ip(),
        src.port(),
        dst.port()
    );
}

/// The PROXY protocol v2 header for a session from `src` to `dst`, as nginx
/// writes it: the client's TLS details as TLVs, then a CRC32C over it all.
pub(crate) fn proxy_header_v2(
    out: &mut Vec<u8>,
    src: SocketAddr,
    dst: SocketAddr,
    tls: Option<&V2Tls>,
) {
    let start = out.len();
    out.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
    // Both sides v4 (or v4-mapped) is AF_INET, otherwise AF_INET6.
    let v4 = |a: IpAddr| match a {
        IpAddr::V4(v) => Some(v),
        IpAddr::V6(v) => v.to_ipv4_mapped(),
    };
    let v6 = |a: IpAddr| match a {
        IpAddr::V4(v) => v.to_ipv6_mapped(),
        IpAddr::V6(v) => v,
    };
    match (v4(src.ip()), v4(dst.ip())) {
        (Some(s), Some(d)) => {
            out.extend_from_slice(&[0x21, 0x11, 0, 0]);
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
        }
        _ => {
            out.extend_from_slice(&[0x21, 0x21, 0, 0]);
            out.extend_from_slice(&v6(src.ip()).octets());
            out.extend_from_slice(&v6(dst.ip()).octets());
        }
    }
    out.extend_from_slice(&src.port().to_be_bytes());
    out.extend_from_slice(&dst.port().to_be_bytes());
    if let Some(t) = tls {
        if !t.authority.is_empty() {
            tlv(out, 0x02, &t.authority);
        }
        if !t.alpn.is_empty() {
            tlv(out, 0x01, &t.alpn);
        }
        let ssl = out.len();
        out.extend_from_slice(&[0x20, 0, 0, t.client]);
        out.extend_from_slice(&t.verify.to_be_bytes());
        tlv(out, 0x21, t.version.as_bytes());
        if !t.cn.is_empty() {
            tlv(out, 0x22, &t.cn);
        }
        tlv(out, 0x23, t.cipher.as_bytes());
        if !t.sig_alg.is_empty() {
            tlv(out, 0x24, t.sig_alg.as_bytes());
        }
        if !t.key_alg.is_empty() {
            tlv(out, 0x25, t.key_alg.as_bytes());
        }
        let n = (out.len() - ssl - 3) as u16;
        out[ssl + 1..ssl + 3].copy_from_slice(&n.to_be_bytes());
    }
    out.extend_from_slice(&[0x03, 0, 4, 0, 0, 0, 0]);
    let n = (out.len() - start - 16) as u16;
    out[start + 14..start + 16].copy_from_slice(&n.to_be_bytes());
    let crc = crc32c(&out[start..]);
    let end = out.len();
    out[end - 4..].copy_from_slice(&crc.to_be_bytes());
}

fn tlv(out: &mut Vec<u8>, kind: u8, value: &[u8]) {
    out.push(kind);
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
}

/// CRC-32C (Castagnoli), the checksum of the PROXY protocol v2 TLV.
fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82F6_3B78 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

/// What PROXY protocol v2 tells the upstream of the client's TLS session.
#[derive(Debug, Default)]
pub(crate) struct V2Tls {
    /// SNI name and selected ALPN protocol, empty without one.
    pub authority: Vec<u8>,
    pub alpn: Vec<u8>,
    /// PP2_CLIENT_SSL, CERT_CONN and CERT_SESS bits.
    pub client: u8,
    /// The verify result: 0 when a sent certificate passed, else nonzero.
    pub verify: u32,
    pub version: &'static str,
    pub cipher: &'static str,
    /// The client certificate's CN, empty without one.
    pub cn: Vec<u8>,
    /// The server certificate's signature and key algorithms.
    pub sig_alg: &'static str,
    pub key_alg: String,
}

impl V2Tls {
    fn of(ssl: &openssl::ssl::SslRef) -> Self {
        use openssl::nid::Nid;
        use openssl::pkey::Id;
        let mut t = Self {
            authority: ssl
                .servername_raw(openssl::ssl::NameType::HOST_NAME)
                .map(<[u8]>::to_vec)
                .unwrap_or_default(),
            alpn: ssl
                .selected_alpn_protocol()
                .map(<[u8]>::to_vec)
                .unwrap_or_default(),
            client: 0x01,
            verify: 1,
            version: ssl.version_str(),
            cipher: ssl.current_cipher().map(|c| c.name()).unwrap_or(""),
            ..Self::default()
        };
        if let Some(cert) = ssl.peer_certificate() {
            t.client |= 0x04;
            if !ssl.session_reused() {
                t.client |= 0x02;
            }
            t.verify = ssl.verify_result().as_raw() as u32;
            if let Some(cn) = cert.subject_name().entries_by_nid(Nid::COMMONNAME).next() {
                t.cn = cn
                    .data()
                    .to_string()
                    .map(String::into_bytes)
                    .unwrap_or_default();
            }
        }
        if let Some(cert) = ssl.certificate() {
            t.sig_alg = cert
                .signature_algorithm()
                .object()
                .nid()
                .short_name()
                .unwrap_or("");
            if let Ok(key) = cert.public_key() {
                let alg = match key.id() {
                    Id::RSA | Id::RSA_PSS => "RSA",
                    Id::EC => "EC",
                    Id::DSA => "DSA",
                    _ => "",
                };
                if !alg.is_empty() {
                    t.key_alg = format!("{alg}{}", key.bits());
                }
            }
        }
        t
    }
}

/// A session's exchange: the stream variables over the snapshot's lookups.
pub(crate) fn exchange(
    active: &Active,
    local: SocketAddr,
    peer: SocketAddr,
    udp: bool,
) -> Exchange {
    let mut x = Exchange::new(local, peer);
    x.conn_id = crate::conn::next_id();
    x.lookups = Arc::clone(&active.rt.lookups);
    x.lookup_vals.resize(x.lookups.len(), None);
    x.session = Some(Session {
        udp,
        ..Session::default()
    });
    x
}

fn session(x: &mut Exchange) -> &mut Session {
    x.session.get_or_insert_with(Session::default)
}

/// Access rules and connection limits; `Err` is the $status to end with.
fn admit(x: &mut Exchange, active: &Active, s: &Stream, holds: &mut Vec<Hold>) -> Result<(), u16> {
    if !proxelo_snapshot::allowed(&s.rules, x.peer.ip()) {
        return Err(403);
    }
    crate::limits::conn(x, &active.rt, &active.zones, &s.conn_limits, holds)
}

/// Counts the session as opened in Istio's metrics, once.
fn opened(s: &Stream, x: &mut Exchange) {
    if s.routes.iter().all(|r| r.istio_metrics.is_none()) || session(x).opened {
        return;
    }
    let to = x.proxy.as_ref().map(|h| h.dst);
    if let Ok(Some(r)) = s.route_index(server_name(x), to)
        && let Some(m) = &s.routes[r].istio_metrics
    {
        session(x).opened = true;
        crate::istio::opened(x, m);
    }
}

fn finish(active: &Active, s: &Stream, x: &mut Exchange, status: u16) {
    x.sent.status = status;
    if let Some(i) = s.access_log {
        log::write(&active.logs, &active.rt.access_logs, i, x, "end");
    }
    if s.routes
        .iter()
        .all(|r| r.access_logs.is_empty() && r.istio_metrics.is_none())
    {
        return;
    }
    let to = x.proxy.as_ref().map(|h| h.dst);
    if let Ok(Some(r)) = s.route_index(server_name(x), to) {
        for &i in &s.routes[r].access_logs {
            log::write(&active.logs, &active.rt.access_logs, i, x, "end");
        }
        if let Some(m) = &s.routes[r].istio_metrics {
            opened(s, x);
            let (received, sent) = (session(x).received, x.sent.bytes);
            crate::istio::closed(x, m, received, sent);
        }
    }
}

/// Writes the lines of a connection to an HTTP site when it is dropped.
pub(crate) struct ConnLog {
    active: Arc<Active>,
    site: usize,
    x: Exchange,
}

impl ConnLog {
    /// None when the site logs no connections. Boxed: few connections have
    /// one, and all of them would carry its size.
    pub fn new(
        active: &Arc<Active>,
        site: usize,
        local: SocketAddr,
        proxy: &crate::pp::Header,
    ) -> Option<Box<Self>> {
        if active.rt.sites[site].conn_access_logs.is_empty() {
            return None;
        }
        let mut x = exchange(active, local, proxy.src, false);
        x.proxy = Some(proxy.clone());
        Some(Box::new(Self {
            active: Arc::clone(active),
            site,
            x,
        }))
    }
}

impl Drop for ConnLog {
    fn drop(&mut self) {
        let a = &self.active;
        for &i in &a.rt.sites[self.site].conn_access_logs {
            log::write(&a.logs, &a.rt.access_logs, i, &mut self.x, "end");
        }
    }
}

/// The name the client sent in SNI, read by the handshake or ssl_preread.
fn server_name(x: &Exchange) -> Option<&[u8]> {
    x.tls
        .as_ref()
        .map(|t| &*t.server_name)
        .filter(|n| !n.is_empty())
        .or_else(|| {
            x.session
                .as_ref()
                .map(|s| &s.preread_server_name[..])
                .filter(|n| !n.is_empty())
        })
}

/// What a route makes of its session.
enum Routed<'a> {
    /// The upstream and its state, through the route's target when it has
    /// one, the route's plugins and its shared bandwidth.
    Upstream(u32, crate::dynamic::Ups<'a>, Chain, Rates),
    /// Bytes to answer with.
    Answer(&'a [u8]),
}

/// The route of the session's SNI name, with its plugins of `plugins` by
/// route; `Err` is the status, 500 when no route matches. The route's
/// limits count the session, in `holds` until it ends.
async fn route<'a>(
    active: &'a Active,
    s: &'a Stream,
    plugins: &[crate::wasm::Plugins],
    x: &mut Exchange,
    holds: &mut Vec<Hold>,
) -> Result<Routed<'a>, u16> {
    let mut rates = Rates::default();
    let to = x.proxy.as_ref().map(|h| h.dst);
    let mut chain = Chain::default();
    let (upstream, target) = match s.route_index(server_name(x), to) {
        Ok(Some(i)) => {
            let r = &s.routes[i];
            let (zones, limits) = (&r.rate_limits, &r.conn_limits);
            if !crate::limits::connection(x, &active.rt, &active.zones, zones, limits, holds).await
            {
                return Err(503);
            }
            let name = server_name(x);
            let plugins = plugins.get(i).map_or(&[][..], |p| p);
            let sni = name.unwrap_or_default();
            chain
                .open(
                    plugins,
                    &[WasmPhase::Authn, WasmPhase::Authz],
                    x,
                    sni,
                    &active.upstreams,
                )
                .await?;
            if !r.authorizations.is_empty() {
                let auth = crate::access::connection_auth(x, name.unwrap_or_default());
                if !proxelo_snapshot::Authorization::pass(&r.authorizations, x, &auth) {
                    return Err(403);
                }
            }
            if let Some(d) = &r.direct_response {
                return Ok(Routed::Answer(d));
            }
            for b in &r.shared_bandwidths {
                let zone = active.zones.shared(&active.rt, b.zone);
                if b.request {
                    rates.shared_up.push(zone.clone());
                }
                if b.response {
                    rates.shared_down.push(zone);
                }
            }
            chain
                .open(
                    plugins,
                    &[WasmPhase::Unspecified],
                    x,
                    sni,
                    &active.upstreams,
                )
                .await?;
            (r.upstream, r.target.as_ref())
        }
        _ => return Err(500),
    };
    let (upstream, ups) = crate::dynamic::upstream(active, x, upstream, target, false).await?;
    Ok(Routed::Upstream(upstream, ups, chain, rates))
}

/// Picks a target of `upstream` and connects, trying the next one on
/// failure as nginx proxy_next_upstream does.
async fn connect<'a>(
    x: &mut Exchange,
    active: &Active,
    s: &Stream,
    upstream: u32,
    ups: &'a State,
) -> Result<(UpStream, Picked<'a>), u16> {
    crate::proxy::balancing_key(x, &active.rt.upstreams[upstream as usize]);
    let local = s
        .bind
        .as_ref()
        .and_then(|t| crate::edits::local(x, t, s.bind_transparent));
    let mut choice = Choice::default();
    let mut tries = 0;
    let first = Instant::now();
    loop {
        if s.tries != 0 && tries >= s.tries
            || tries > 0 && crate::upstream::next_expired(s.next_timeout, first)
        {
            return Err(502);
        }
        let Some(mut picked) = ups.pick(&mut choice, &x.tmpl) else {
            return Err(502);
        };
        tries += 1;
        let i = picked.index;
        x.sent.upstream_addr = Some(ups.pools()[i].addr.clone());
        // As Envoy's TCP proxy: over the limit there is no waiting.
        let Some(slot) = ups.reserve(i) else {
            return Err(503);
        };
        let started = Instant::now();
        match ups
            .connect(
                slot,
                ups.client(x),
                s.connect_timeout,
                local,
                s.socket_keepalive,
                s.upstream_socket,
            )
            .await
        {
            Ok(up) => {
                x.sent.upstream_connect = Some(started.elapsed().as_secs_f64());
                ups.succeeded(i);
                ups.outcome(i, crate::upstream::Outcome::Connected);
                picked.reached(TimeMetric::Connect);
                return Ok((up, picked));
            }
            Err(_) => {
                ups.errored(i);
                active.metrics.upstream_failure(upstream, i);
                if !s.next_upstream {
                    return Err(502);
                }
            }
        }
    }
}

/// The bandwidth of a relay, each way.
#[derive(Default)]
pub(crate) struct Rates {
    /// Bytes per second of this session. 0: no limit.
    upload: u64,
    download: u64,
    /// Shared with other sessions.
    shared_up: Vec<crate::limits::Shared>,
    shared_down: Vec<crate::limits::Shared>,
}

/// Per-direction pacing of a relay (proxy_upload_rate,
/// proxy_download_rate): at most a second's worth over `rate` bytes per
/// second since the session started, as nginx counts them.
#[derive(Clone, Copy)]
struct Pace {
    rate: u64,
    started: Instant,
}

impl Pace {
    /// How much may be read now, after `done` bytes; `Err` is how long to
    /// wait first. `None` rate: unlimited.
    fn allowance(&self, done: u64, max: usize) -> Result<usize, Duration> {
        if self.rate == 0 {
            return Ok(max);
        }
        let allowed = (self.started.elapsed().as_secs() + 1).saturating_mul(self.rate);
        if done >= allowed {
            let ms = (done - allowed).saturating_mul(1000) / self.rate + 1;
            return Err(Duration::from_millis(ms));
        }
        Ok(max.min(usize::try_from(allowed - done).unwrap_or(max)))
    }

    /// The wait nginx adds after reading `n` bytes.
    fn after(&self, n: usize) -> Duration {
        if self.rate == 0 {
            return Duration::ZERO;
        }
        Duration::from_millis(n as u64 * 1000 / self.rate)
    }
}

/// The timeouts of a relay. Each counts from the last byte moved in either
/// direction, as nginx restarts its timers on every event of the pair.
#[derive(Clone, Copy)]
pub(crate) struct Idle {
    /// Waiting for the client's data. None: no limit of its own, as with
    /// nginx's upgraded connections, where the upstream's covers both.
    pub client_read: Option<Duration>,
    pub upstream_read: Duration,
    pub client_send: Duration,
    pub upstream_send: Duration,
}

impl Idle {
    /// One timeout for everything (nginx stream proxy_timeout).
    pub(crate) fn all(d: Duration) -> Idle {
        Idle {
            client_read: Some(d),
            upstream_read: d,
            client_send: d,
            upstream_send: d,
        }
    }
}

/// When a relay last moved data, in milliseconds since it started.
struct Activity {
    started: Instant,
    last: std::sync::atomic::AtomicU64,
}

impl Activity {
    /// Counts as active until `after` from now: a paced wait is not idle.
    fn touch(&self, after: Duration) {
        let at = (self.started.elapsed() + after).as_millis();
        self.last.fetch_max(
            u64::try_from(at).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// Runs `f` until the relay has been idle for `limit`: None.
    async fn within<F: Future>(&self, limit: Option<Duration>, f: F) -> Option<F::Output> {
        let Some(limit) = limit else {
            return Some(f.await);
        };
        tokio::pin!(f);
        // The operation itself starts now, whatever happened before.
        let begun = self.started.elapsed();
        loop {
            let last = Duration::from_millis(self.last.load(std::sync::atomic::Ordering::Relaxed));
            let left = (last.max(begun) + limit).saturating_sub(self.started.elapsed());
            if left.is_zero() {
                return None;
            }
            if let Ok(v) = timeout(left, &mut f).await {
                return Some(v);
            }
        }
    }
}

/// One direction of a relay: reads from `from`, writes to `to`, paced, what
/// the plugins of `tap` make of it.
/// Returns at its end of data (Ok) or on an error or idle timeout (Err).
async fn pump<R, W>(
    from: &mut R,
    to: &mut W,
    (read, send): (Option<Duration>, Duration),
    activity: &Activity,
    (pace, shared, done): (
        Pace,
        &[crate::limits::Shared],
        &std::sync::atomic::AtomicU64,
    ),
    tap: Option<(&Tap, Way)>,
    mut first: impl FnMut(),
) -> Result<(), ()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    use std::sync::atomic::Ordering::Relaxed;
    let mut buf = vec![0u8; COPY_BUF];
    loop {
        let max = loop {
            match pace.allowance(done.load(Relaxed), buf.len()) {
                Ok(m) => break m,
                Err(wait) => {
                    activity.touch(wait);
                    tokio::time::sleep(wait).await;
                }
            }
        };
        let reading = activity.within(read, from.read(&mut buf[..max]));
        // None: no bytes came, but a plugin let go of some.
        let got = match tap {
            None => reading.await.map(|r| r.map(Some)),
            Some((t, way)) => tokio::select! {
                r = reading => r.map(|r| r.map(Some)),
                () = t.woken(way) => Some(Ok(None)),
            },
        };
        let Some(Ok(got)) = got else {
            return Err(());
        };
        let (n, end) = (got.unwrap_or(0), got == Some(0));
        if end && tap.is_none() {
            return Ok(());
        }
        activity.touch(Duration::ZERO);
        if n > 0 && done.load(Relaxed) == 0 {
            first();
        }
        let wait = crate::limits::take(shared, n as u64);
        if !wait.is_zero() {
            activity.touch(wait);
            tokio::time::sleep(wait).await;
        }
        let changed;
        let out = match tap {
            None => &buf[..n],
            Some((t, way)) => {
                t.count(way, n);
                changed = t.data(way, &buf[..n], end).await?;
                &changed[..]
            }
        };
        let mut at = 0;
        while at < out.len() {
            match activity.within(Some(send), to.write(&out[at..])).await {
                Some(Ok(w)) if w > 0 => at += w,
                _ => return Err(()),
            }
            activity.touch(Duration::ZERO);
        }
        done.fetch_add(out.len() as u64, Relaxed);
        if end {
            return Ok(());
        }
        let wait = pace.after(n);
        if !wait.is_zero() {
            activity.touch(wait);
            tokio::time::sleep(wait).await;
        }
    }
}

/// Relays bytes both ways. Without half_close it ends when either side
/// ends; with it a side's end is passed on (a write shutdown) and it ends
/// when both have, as nginx proxy_half_close. Either way an error or an
/// `idle` timeout without data in either direction ends it.
/// Returns the bytes sent up and down.
pub(crate) async fn relay<C, U>(
    client: C,
    up: U,
    idle: Idle,
    half_close: bool,
    rates: &Rates,
    picked: &mut Picked<'_>,
    tap: Option<&Tap>,
) -> (u64, u64)
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut ur, mut uw) = tokio::io::split(up);
    let started = Instant::now();
    let (sent_up, sent_down) = (AtomicU64::new(0), AtomicU64::new(0));
    let header = AtomicBool::new(false);
    let activity = Activity {
        started,
        last: AtomicU64::new(0),
    };
    let (up_limits, down_limits) = (
        (idle.client_read, idle.upstream_send),
        (Some(idle.upstream_read), idle.client_send),
    );
    let up_pace = Pace {
        rate: rates.upload,
        started,
    };
    let down_pace = Pace {
        rate: rates.download,
        started,
    };
    {
        let to_up = async {
            let r = pump(
                &mut cr,
                &mut uw,
                up_limits,
                &activity,
                (up_pace, &rates.shared_up, &sent_up),
                tap.map(|t| (t, Way::Up)),
                || {},
            )
            .await;
            if r.is_ok() && half_close {
                let _ = timeout(idle.upstream_send, uw.shutdown()).await;
            }
            r
        };
        let to_client = async {
            let r = pump(
                &mut ur,
                &mut cw,
                down_limits,
                &activity,
                (down_pace, &rates.shared_down, &sent_down),
                tap.map(|t| (t, Way::Down)),
                || header.store(true, Relaxed),
            )
            .await;
            if r.is_ok() && half_close {
                let _ = timeout(idle.client_send, cw.shutdown()).await;
            }
            r
        };
        tokio::pin!(to_up, to_client);
        if half_close {
            // Both directions run to their end; an error in either ends both.
            let (mut up_done, mut down_done) = (false, false);
            while !(up_done && down_done) {
                tokio::select! {
                    r = &mut to_up, if !up_done => {
                        if r.is_err() { break; }
                        up_done = true;
                    }
                    r = &mut to_client, if !down_done => {
                        if r.is_err() { break; }
                        down_done = true;
                    }
                }
            }
        } else {
            tokio::select! {
                _ = &mut to_up => {}
                _ = &mut to_client => {}
            }
        }
    }
    let (up_n, down_n) = (sent_up.load(Relaxed), sent_down.load(Relaxed));
    if header.load(Relaxed) {
        picked.reached(TimeMetric::Header);
    }
    let _ = timeout(idle.client_send, cw.shutdown()).await;
    let _ = timeout(idle.upstream_send, uw.shutdown()).await;
    picked.reached(TimeMetric::LastByte);
    (up_n, down_n)
}

/// A rate template's value: a size (nginx ngx_parse_size); an invalid one
/// is no limit, as nginx logs and uses its default.
fn rate(x: &mut Exchange, t: Option<&Template>) -> u64 {
    let Some(t) = t else { return 0 };
    let mut out = std::mem::take(&mut x.tmpl);
    out.clear();
    crate::vars::expand_into(x, t, &mut out, None);
    let v = proxelo_snapshot::parse_size(&out);
    if v.is_none() && !out.is_empty() {
        eprintln!("invalid size \"{}\"", String::from_utf8_lossy(&out));
    }
    x.tmpl = out;
    v.unwrap_or(0)
}

/// A UDP socket for `target`, bound to `local` (nginx proxy_bind, with
/// SO_REUSEADDR for a fixed port as nginx sets on Linux) or to any address.
fn udp_socket(
    target: SocketAddr,
    local: Option<crate::edits::Local>,
) -> std::io::Result<UdpSocket> {
    let domain = if target.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    let addr = match local {
        Some(l) => {
            if l.transparent {
                crate::upstream::set_transparent(&sock, target.is_ipv4())?;
            }
            if l.addr.port() != 0 {
                sock.set_reuse_address(true)?;
            }
            l.addr
        }
        None if target.is_ipv4() => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        None => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    sock.bind(&addr.into())?;
    UdpSocket::from_std(sock.into())
}

/// The stream's set steps, in order.
fn run_sets(x: &mut Exchange, s: &Stream) {
    for (var, value) in &s.sets {
        crate::vars::set_var(x, *var, value);
    }
}

impl Server {
    /// Accepts connections of a TCP stream on `listener` forever.
    pub(crate) async fn accept_stream(
        self: Arc<Self>,
        addr: SocketAddr,
        listener: std::net::TcpListener,
    ) -> std::io::Result<()> {
        let listener = tokio::net::TcpListener::from_std(listener)?;
        loop {
            match listener.accept().await {
                Ok(_) if !self.admits() => crate::metrics::connection_refused(),
                Ok((stream, peer)) => {
                    tokio::spawn(self.clone().stream_connection(addr, stream, peer));
                }
                // Out of descriptors or memory: back off instead of spinning.
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    }

    async fn stream_connection(
        self: Arc<Self>,
        addr: SocketAddr,
        stream: TcpStream,
        peer: SocketAddr,
    ) {
        metrics::connection_opened();
        let _closed = crate::scopeguard(metrics::connection_closed);
        let _ = stream.set_nodelay(true);
        self.stream_session(addr, stream, peer, None, 0).await;
    }

    /// Serves one connection of the TCP stream at `addr`. A passed one has
    /// the pass address as its local address and counts the hand-offs it
    /// came through.
    async fn stream_session(
        self: Arc<Self>,
        addr: SocketAddr,
        stream: TcpStream,
        peer: SocketAddr,
        passed_to: Option<SocketAddr>,
        passes: u8,
    ) {
        let Some(local) = passed_to.or_else(|| stream.local_addr().ok()) else {
            return;
        };
        let active = self.active();
        let Some(si) = active
            .rt
            .streams
            .iter()
            .position(|s| !s.udp && s.addrs.contains(&addr))
        else {
            return;
        };
        let s = &active.rt.streams[si];
        let mut x = exchange(&active, local, peer, false);
        let mut stream = stream;
        crate::set_keepalive(&stream, &s.socket);
        if s.accept_proxy_protocol {
            match crate::pp::read(&mut stream, s.proxy_protocol_timeout).await {
                Ok(h) => x.proxy = h,
                Err(()) => {
                    finish(&active, s, &mut x, 400);
                    return;
                }
            }
        }
        self.serve_stream(active, si, stream, x, passes).await;
    }

    /// Serves a connection an HTTP listener left to its stream `si`, with the PROXY protocol header the listener read.
    pub(crate) async fn passthrough(
        self: Arc<Self>,
        active: Arc<Active>,
        si: usize,
        stream: TcpStream,
        local: SocketAddr,
        peer: SocketAddr,
        proxy: Option<crate::pp::Header>,
    ) {
        let mut x = exchange(&active, local, peer, false);
        x.proxy = proxy;
        self.serve_stream(active, si, stream, x, 0).await;
    }

    async fn serve_stream(
        self: Arc<Self>,
        active: Arc<Active>,
        si: usize,
        stream: TcpStream,
        mut x: Exchange,
        passes: u8,
    ) {
        let s = &active.rt.streams[si];
        let peer = x.peer;
        // nginx stream realip.
        if let Some(h) = &x.proxy
            && s.real_ip_from.iter().any(|c| c.contains(peer.ip()))
        {
            x.peer = h.src;
        }
        match tcp_session(&active, si, stream, &mut x).await {
            Ended::Status(status) => finish(&active, s, &mut x, status),
            Ended::Pass(stream, to) => {
                // nginx finalizes the session with 200 and serves the
                // connection on the matching listener.
                finish(&active, s, &mut x, 200);
                drop(active);
                Box::pin(self.pass(stream, peer, to, passes + 1)).await;
            }
        }
    }

    /// Hands a connection to the TCP stream or HTTP listener of `to`: one
    /// bound to exactly it, else one on a wildcard address with its port
    /// and family, as nginx ngx_stream_pass_match.
    async fn pass(
        self: Arc<Self>,
        stream: TcpStream,
        peer: SocketAddr,
        to: SocketAddr,
        passes: u8,
    ) {
        if passes > MAX_PASSES {
            eprintln!("stream pass cycle");
            return;
        }
        let matches = |a: &SocketAddr| {
            *a == to
                || a.ip().is_unspecified() && a.port() == to.port() && a.is_ipv4() == to.is_ipv4()
        };
        let active = self.active();
        let exact = |a: &SocketAddr| *a == to;
        let stream_at = |m: &dyn Fn(&SocketAddr) -> bool| {
            active
                .rt
                .streams
                .iter()
                .filter(|s| !s.udp)
                .flat_map(|s| s.addrs.iter())
                .find(|a| m(a))
                .copied()
        };
        let http_at = |m: &dyn Fn(&SocketAddr) -> bool| {
            active
                .rt
                .listeners
                .iter()
                .flat_map(|l| l.addrs.iter())
                .find(|a| m(a))
                .copied()
        };
        let target = stream_at(&exact)
            .map(|a| (a, true))
            .or_else(|| http_at(&exact).map(|a| (a, false)))
            .or_else(|| stream_at(&matches).map(|a| (a, true)))
            .or_else(|| http_at(&matches).map(|a| (a, false)));
        drop(active);
        match target {
            Some((addr, true)) => {
                Box::pin(self.stream_session(addr, stream, peer, Some(to), passes)).await;
            }
            Some((addr, false)) => self.http_connection(addr, stream, peer, Some(to)).await,
            None => eprintln!("port not found for \"{to}\""),
        }
    }

    /// Serves the UDP stream bound to `socket` forever.
    pub(crate) async fn serve_udp(
        self: Arc<Self>,
        addr: SocketAddr,
        socket: std::net::UdpSocket,
    ) -> std::io::Result<()> {
        let socket = Arc::new(UdpSocket::from_std(socket)?);
        let local = socket.local_addr()?;
        let sessions: Sessions = Arc::default();
        let mut buf = vec![0u8; DATAGRAM];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                continue;
            };
            let data = buf[..n].to_vec();
            let mut map = sessions.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(tx) = map.get(&peer) {
                match tx.try_send(data) {
                    // Over the queue: dropped, as a full socket buffer would.
                    Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                    // The session is ending: start a new one.
                    Err(mpsc::error::TrySendError::Closed(d)) => {
                        map.remove(&peer);
                        let tx = self
                            .clone()
                            .udp_session(addr, local, peer, &socket, &sessions);
                        let _ = tx.try_send(d);
                        map.insert(peer, tx);
                    }
                }
                continue;
            }
            let tx = self
                .clone()
                .udp_session(addr, local, peer, &socket, &sessions);
            let _ = tx.try_send(data);
            map.insert(peer, tx);
        }
    }

    /// Starts the session of `peer` and returns where its datagrams go.
    fn udp_session(
        self: Arc<Self>,
        addr: SocketAddr,
        local: SocketAddr,
        peer: SocketAddr,
        socket: &Arc<UdpSocket>,
        sessions: &Sessions,
    ) -> mpsc::Sender<Vec<u8>> {
        let (tx, rx) = mpsc::channel(UDP_QUEUE);
        let socket = Arc::clone(socket);
        let sessions = Arc::clone(sessions);
        let me = tx.clone();
        tokio::spawn(async move {
            let active = self.active();
            if let Some(si) = active
                .rt
                .streams
                .iter()
                .position(|s| s.udp && s.addrs.contains(&addr))
            {
                let s = &active.rt.streams[si];
                let mut x = exchange(&active, local, peer, true);
                let next = |rest: Vec<Vec<u8>>| {
                    // A new session for the client; datagrams queued past
                    // proxy_requests go to it.
                    let mut map = sessions.lock().unwrap_or_else(|e| e.into_inner());
                    if map.get(&peer).is_some_and(|t| t.same_channel(&me)) {
                        map.remove(&peer);
                    }
                    if !rest.is_empty() {
                        let tx = self
                            .clone()
                            .udp_session(addr, local, peer, &socket, &sessions);
                        for d in rest {
                            let _ = tx.try_send(d);
                        }
                        map.insert(peer, tx);
                    }
                };
                let status = udp_session(&active, s, &socket, rx, &mut x, next).await;
                finish(&active, s, &mut x, status);
            }
            // Forget this session unless a new one took the address.
            let mut map = sessions.lock().unwrap_or_else(|e| e.into_inner());
            if map.get(&peer).is_some_and(|t| t.same_channel(&me)) {
                map.remove(&peer);
            }
        });
        tx
    }
}

/// How a TCP session ended: with a $status, or handed to the listener at
/// an address (pass) with the socket as accepted.
enum Ended {
    Status(u16),
    Pass(TcpStream, SocketAddr),
}

/// Sends `out` to the client and closes.
async fn answer(mut client: Client, out: &[u8], limit: Duration, x: &mut Exchange) -> Ended {
    if !out.is_empty() {
        if !matches!(timeout(limit, client.write_all(out)).await, Ok(Ok(()))) {
            return Ended::Status(200);
        }
        x.sent.bytes += out.len() as u64;
    }
    let _ = timeout(limit, client.shutdown()).await;
    Ended::Status(200)
}

async fn tcp_session(active: &Active, si: usize, stream: TcpStream, x: &mut Exchange) -> Ended {
    let s = &active.rt.streams[si];
    let mut holds = Vec::new();
    if let Err(status) = admit(x, active, s, &mut holds) {
        return Ended::Status(status);
    }
    let mut early = Vec::new();
    // A route of an ssl_preread stream may terminate TLS: its ClientHello is
    // only peeked, for the handshake here to read.
    let mut own = None;
    if active.stream_route_tls[si].iter().any(Option::is_some) {
        let name = peek_server_name(&stream, PREREAD_TIMEOUT).await;
        if let Ok(Some(r)) = s.route_index(name.as_deref(), x.proxy.as_ref().map(|h| h.dst)) {
            own = active.stream_route_tls[si][r].as_ref().map(|c| (c, r));
        }
    }
    let terminate = own.map(|(c, _)| c).or(active.stream_tls[si].as_ref());
    let client = if let Some(ctx) = terminate {
        let Ok(ssl) = openssl::ssl::Ssl::new(ctx) else {
            return Ended::Status(500);
        };
        let Ok(mut tls) = tokio_openssl::SslStream::new(ssl, stream) else {
            return Ended::Status(500);
        };
        let ok = matches!(
            timeout(HANDSHAKE_TIMEOUT, std::pin::Pin::new(&mut tls).accept()).await,
            Ok(Ok(()))
        );
        if !ok {
            metrics::tls_handshake_error();
            return Ended::Status(400);
        }
        let settings = match own {
            Some((_, r)) => s.routes[r].tls.as_ref(),
            None => s.tls.as_ref(),
        };
        let mode = settings
            .and_then(|t| t.client_auth.as_ref())
            .map(|c| c.mode);
        let mut info = tls::TlsInfo::of(tls.ssl(), mode);
        info.check_ocsp(crate::ocsp::client_query(tls.ssl())).await;
        // nginx stream ssl_verify_client closes the session.
        let rejected = info.client_error().is_some();
        x.tls = Some(Arc::new(info));
        if rejected {
            return Ended::Status(400);
        }
        Client::tls(tls)
    } else {
        let mut stream = stream;
        if s.prereads(x.proxy.as_ref().map(|h| h.dst)) {
            match preread(&mut stream, &mut early).await {
                Ok(Hello::Done {
                    name,
                    alpn,
                    version,
                }) => {
                    let sess = session(x);
                    sess.preread_server_name = name;
                    sess.preread_alpn = alpn;
                    sess.preread_protocol = version;
                }
                Ok(_) => {}
                Err(status) => return Ended::Status(status),
            }
            session(x).received = early.len() as u64;
        }
        Client::tcp(stream)
    };
    // nginx set runs in the preaccess phase, after the preread.
    run_sets(x, s);
    match &s.content {
        StreamContent::Return(t) => {
            let mut out = Vec::new();
            crate::vars::expand_into(x, t, &mut out, None);
            return answer(client, &out, s.timeout, x).await;
        }
        StreamContent::Pass(t) => {
            // nginx cannot pass a TLS connection or one with preread data.
            if !early.is_empty() || x.tls.is_some() {
                eprintln!("cannot pass connection with preread data");
                return Ended::Status(500);
            }
            let mut out = Vec::new();
            crate::vars::expand_into(x, t, &mut out, None);
            let Some(to) = pass_addr(&out) else {
                eprintln!("invalid pass address \"{}\"", String::from_utf8_lossy(&out));
                return Ended::Status(500);
            };
            let crate::io::Io::Tcp(stream) = client.io else {
                return Ended::Status(500);
            };
            return Ended::Pass(stream, to);
        }
        StreamContent::Proxy => {}
    }
    let (upstream, ups, mut chain, mut rates) =
        match route(active, s, &active.stream_wasm[si], x, &mut holds).await {
            Ok(Routed::Upstream(u, ups, chain, rates)) => (u, ups, chain, rates),
            Ok(Routed::Answer(d)) => return answer(client, d, s.timeout, x).await,
            Err(status) => return Ended::Status(status),
        };
    let (mut up, mut picked) = match connect(x, active, s, upstream, &ups).await {
        Ok(c) => c,
        Err(status) => return Ended::Status(status),
    };
    chain.connected = true;
    opened(s, x);
    crate::limits::draw(&rates.shared_up, early.len() as u64).await;
    let tap = (!chain.is_empty()).then(|| Tap::new(chain));
    if let Some(t) = &tap
        && !early.is_empty()
    {
        match t.data(Way::Up, &early, false).await {
            Ok(d) => early = d,
            Err(()) => return Ended::Status(200),
        }
    }
    let mut first = Vec::new();
    if s.proxy_protocol_v2 {
        let tls = match &client.io {
            crate::io::Io::Tls(t) => Some(V2Tls::of(t.ssl())),
            _ => None,
        };
        proxy_header_v2(&mut first, x.peer, x.local, tls.as_ref());
    } else if s.proxy_protocol {
        proxy_header(&mut first, x.peer, x.local);
    }
    first.extend_from_slice(&early);
    if !first.is_empty() {
        if !matches!(timeout(s.timeout, up.write_all(&first)).await, Ok(Ok(()))) {
            return Ended::Status(502);
        }
        session(x).upstream_sent += early.len() as u64;
    }
    rates.upload = rate(x, s.upload_rate.as_ref());
    rates.download = rate(x, s.download_rate.as_ref());
    let (up_n, down_n) = relay(
        client,
        up,
        Idle::all(s.timeout),
        s.half_close,
        &rates,
        &mut picked,
        tap.as_ref(),
    )
    .await;
    let came = |way, n| tap.as_ref().map_or(n, |t| t.came(way));
    let ss = session(x);
    ss.received += came(Way::Up, up_n);
    ss.upstream_sent += up_n;
    ss.upstream_received += came(Way::Down, down_n);
    x.sent.bytes += down_n;
    Ended::Status(200)
}

/// The SNI name of the ClientHello `stream` starts with, peeked so the
/// bytes stay for whoever serves it. None: not TLS, no name, or nothing
/// complete within `limit`.
pub(crate) async fn peek_server_name(stream: &TcpStream, limit: Duration) -> Option<Vec<u8>> {
    let check = async {
        let mut buf = vec![0u8; PREREAD_MAX];
        loop {
            let n = stream.peek(&mut buf).await.ok()?;
            if n == 0 {
                return None;
            }
            match client_hello(&buf[..n]) {
                Hello::Partial if n < PREREAD_MAX => {}
                Hello::Done { name, .. } if !name.is_empty() => return Some(name),
                _ => return None,
            }
            // peek leaves the socket readable: wait a moment for more.
            stream.readable().await.ok()?;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    timeout(limit, check).await.ok().flatten()
}

/// Whether `stream` starts as HTTP, peeked so the bytes stay for whoever
/// serves it. None: closed, or not enough within `limit` to tell. That is no
/// answer to act on: what follows could be a request, and its rules would not
/// be asked.
pub(crate) async fn peek_http(stream: &TcpStream, limit: Duration) -> Option<bool> {
    let check = async {
        let mut buf = vec![0u8; PREREAD_MAX];
        let (mut seen, mut pause) = (0, 1);
        loop {
            let n = stream.peek(&mut buf).await.ok()?;
            if n == 0 {
                return None;
            }
            if let Some(http) = starts_http(&buf[..n]) {
                return Some(http);
            }
            if n == PREREAD_MAX {
                // A request line this long is the HTTP side's to refuse.
                return Some(true);
            }
            // peek leaves the socket readable: wait a moment for more.
            pause = if n > seen { 1 } else { (pause * 2).min(64) };
            seen = n;
            tokio::time::sleep(Duration::from_millis(pause)).await;
        }
    };
    timeout(limit, check).await.ok().flatten()
}

/// Whether `b` starts with a request line, of any HTTP version: a method, a
/// blank and, before the line ends, ` HTTP/`. None: too short to tell. Empty
/// lines before it are skipped, as servers do.
fn starts_http(b: &[u8]) -> Option<bool> {
    let b = &b[b.iter().position(|c| !matches!(c, b'\r' | b'\n'))?..];
    let token = |c: &u8| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(c);
    let method = b.iter().position(|c| !token(c))?;
    if method == 0 || !matches!(b[method], b' ' | b'\t') {
        return Some(false);
    }
    let end = b.iter().position(|&c| c == b'\n')?;
    Some(
        b[method..end]
            .windows(6)
            .any(|w| matches!(w[0], b' ' | b'\t') && &w[1..] == b"HTTP/"),
    )
}

/// A pass address: an IP address and port, IPv6 in brackets.
fn pass_addr(v: &[u8]) -> Option<SocketAddr> {
    std::str::from_utf8(v).ok()?.parse().ok()
}

/// Reads until the ClientHello is complete or is not one. The bytes stay
/// in `buf` for the upstream. `Err` is the $status to end with.
async fn preread(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<Hello, u16> {
    let deadline = tokio::time::Instant::now() + PREREAD_TIMEOUT;
    let mut chunk = [0u8; 4096];
    loop {
        match client_hello(buf) {
            Hello::Partial => {}
            done => return Ok(done),
        }
        if buf.len() >= PREREAD_MAX {
            return Err(400);
        }
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            // nginx goes on without the preread result.
            Err(_) => return Ok(Hello::NotTls),
            Ok(Ok(0) | Err(_)) => return Err(400),
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

/// Relays the datagrams of one client until the session times out or got
/// the responses it expects (nginx proxy_responses). With proxy_requests it
/// takes that many datagrams, then closes its queue so the client's next
/// one starts a new session, as nginx deletes the UDP connection.
async fn udp_session(
    active: &Active,
    s: &Stream,
    socket: &UdpSocket,
    rx: mpsc::Receiver<Vec<u8>>,
    x: &mut Exchange,
    requeue: impl FnOnce(Vec<Vec<u8>>),
) -> u16 {
    let mut requeue = Some(requeue);
    let mut rx = Some(rx);
    let mut holds = Vec::new();
    if let Err(status) = admit(x, active, s, &mut holds) {
        return status;
    }
    run_sets(x, s);
    match &s.content {
        StreamContent::Return(t) => {
            // nginx answers the first datagram with the text.
            if let Some(r) = rx.as_mut()
                && r.recv().await.is_none()
            {
                return 200;
            }
            let mut out = Vec::new();
            crate::vars::expand_into(x, t, &mut out, None);
            if !out.is_empty() && socket.send_to(&out, x.peer).await.is_ok() {
                x.sent.bytes += out.len() as u64;
            }
            return 200;
        }
        // validate() refuses pass for UDP.
        StreamContent::Pass(_) => return 500,
        StreamContent::Proxy => {}
    }
    // validate() refuses plugins, answers and shared bandwidth for UDP.
    let (upstream, ups) = match route(active, s, &[], x, &mut holds).await {
        Ok(Routed::Upstream(u, ups, ..)) => (u, ups),
        Ok(Routed::Answer(_)) => return 500,
        Err(status) => return status,
    };
    crate::proxy::balancing_key(x, &active.rt.upstreams[upstream as usize]);
    let mut choice = Choice::default();
    let Some(picked) = ups.pick(&mut choice, &x.tmpl) else {
        return 502;
    };
    let target = match &ups.pools()[picked.index].addr {
        proxelo_snapshot::TargetAddr::Inet(a) => *a,
        // A datagram stream has no Unix socket peer.
        proxelo_snapshot::TargetAddr::Unix(_) => {
            ups.failed(picked.index);
            return 502;
        }
    };
    x.sent.upstream_addr = Some(target.into());
    let local = s
        .bind
        .as_ref()
        .and_then(|t| crate::edits::local(x, t, s.bind_transparent));
    let up = match udp_socket(target, local) {
        Ok(u) if u.connect(target).await.is_ok() => u,
        _ => {
            ups.failed(picked.index);
            return 502;
        }
    };
    x.sent.upstream_connect = Some(0.0);
    let mut buf = vec![0u8; DATAGRAM];
    let (mut requests, mut responses) = (0u64, 0u64);
    loop {
        let all_in = s.requests != 0 && requests >= u64::from(s.requests);
        if let Some(r) = s.responses
            && requests > 0
            && responses >= u64::from(r) * requests
            && (s.requests == 0 || all_in)
        {
            return 200;
        }
        if all_in && let Some(mut r) = rx.take() {
            // Queued datagrams beyond the count start the next session.
            r.close();
            let mut rest = Vec::new();
            while let Ok(d) = r.try_recv() {
                rest.push(d);
            }
            if let Some(f) = requeue.take() {
                f(rest);
            }
        }
        let next = timeout(s.timeout, async {
            tokio::select! {
                d = async { rx.as_mut()?.recv().await }, if rx.is_some() => Ok(d),
                r = up.recv(&mut buf) => Err(r),
            }
        })
        .await;
        match next {
            // Idle: nginx ends a UDP session with 200 too.
            Err(_) | Ok(Ok(None)) => return 200,
            Ok(Ok(Some(d))) => {
                if up.send(&d).await.is_err() {
                    ups.failed(picked.index);
                    return 502;
                }
                requests += 1;
                let sess = session(x);
                sess.received += d.len() as u64;
                sess.upstream_sent += d.len() as u64;
            }
            Ok(Err(Ok(n))) => {
                let peer = x.peer;
                let _ = socket.send_to(&buf[..n], peer).await;
                session(x).upstream_received += n as u64;
                x.sent.bytes += n as u64;
                responses += 1;
            }
            // ICMP unreachable and the like.
            Ok(Err(Err(_))) => {
                ups.errored(picked.index);
                active.metrics.upstream_failure(upstream, picked.index);
                return 502;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_is_told_by_its_request_line() {
        let is = super::starts_http;
        for b in [
            "GET / HTTP/1.1\r\n",
            "\r\nM-SEARCH * HTTP/1.0\n",
            "PRI * HTTP/2.0\r\n",
        ] {
            assert_eq!(is(b.as_bytes()), Some(true), "{b:?}");
        }
        for b in [
            "\x16\x03\x01",
            "HELLO there\r\n",
            "GET /\r\n",
            " / HTTP/1.1\r\n",
        ] {
            assert_eq!(is(b.as_bytes()), Some(false), "{b:?}");
        }
        for b in ["", "\r\n", "GE", "GET / HTTP/1.1"] {
            assert_eq!(is(b.as_bytes()), None, "{b:?}");
        }
    }

    /// nginx's pacing: a second's worth ahead of the rate, then waits
    /// until the bytes read are back within it.
    #[test]
    fn pace_allowance() {
        let started = Instant::now();
        let p = Pace {
            rate: 1000,
            started,
        };
        // Nothing read: up to a second's worth.
        assert_eq!(p.allowance(0, 16 * 1024), Ok(1000));
        assert_eq!(p.allowance(400, 16 * 1024), Ok(600));
        assert_eq!(p.allowance(400, 100), Ok(100));
        // At or over the allowance: wait for the excess at the rate.
        assert_eq!(p.allowance(1000, 100), Err(Duration::from_millis(1)));
        assert_eq!(p.allowance(1500, 100), Err(Duration::from_millis(501)));
        assert_eq!(p.after(250), Duration::from_millis(250));
        let free = Pace { rate: 0, started };
        assert_eq!(free.allowance(u64::MAX, 7), Ok(7));
        assert_eq!(free.after(1 << 20), Duration::ZERO);
    }

    /// A ClientHello with SNI "Example.COM", ALPN h2,http/1.1 and
    /// supported_versions 1.3, split over two records.
    fn hello() -> Vec<u8> {
        let mut ext = Vec::new();
        let name = b"Example.COM";
        let mut sni = Vec::new();
        sni.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);
        ext.extend_from_slice(&[0, 0]);
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sni);
        let alpn = b"\x02h2\x08http/1.1";
        ext.extend_from_slice(&[0, 16]);
        ext.extend_from_slice(&((alpn.len() + 2) as u16).to_be_bytes());
        ext.extend_from_slice(&(alpn.len() as u16).to_be_bytes());
        ext.extend_from_slice(alpn);
        ext.extend_from_slice(&[0, 43, 0, 5, 4, 3, 4, 3, 3]);
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0; 32]);
        body.push(0);
        body.extend_from_slice(&[0, 2, 0x13, 0x01]);
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hs = vec![1];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        let (a, b) = hs.split_at(10);
        let mut out = Vec::new();
        for part in [a, b] {
            out.extend_from_slice(&[0x16, 3, 1]);
            out.extend_from_slice(&(part.len() as u16).to_be_bytes());
            out.extend_from_slice(part);
        }
        out
    }

    #[test]
    fn reads_client_hello() {
        let h = hello();
        assert_eq!(
            client_hello(&h),
            Hello::Done {
                name: b"example.com".to_vec(),
                alpn: b"h2,http/1.1".to_vec(),
                version: "TLSv1.3",
            }
        );
        for cut in [0, 3, 5, 14, h.len() - 1] {
            assert_eq!(client_hello(&h[..cut]), Hello::Partial, "cut {cut}");
        }
        assert_eq!(client_hello(b"GET / HTTP/1.1\r\n"), Hello::NotTls);
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // The headers nginx 1.31.10 proxy_protocol v2 wrote for the same sessions.
    #[test]
    fn proxy_protocol_v2() {
        let v4 = |p: u16| SocketAddr::new([127, 0, 0, 1].into(), p);
        let mut out = b"x".to_vec();
        proxy_header_v2(&mut out, v4(0xb5e8), v4(18720), None);
        assert_eq!(
            out[1..],
            hex("0d0a0d0a000d0a515549540a211100137f0000017f000001b5e84920030004ff787f60")
        );
        out.clear();
        let lo6 = |p: u16| SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), p);
        proxy_header_v2(&mut out, lo6(0xad70), lo6(18722), None);
        assert_eq!(
            out,
            hex(concat!(
                "0d0a0d0a000d0a515549540a2121002b0000000000000000000000000000000100000000",
                "000000000000000000000001ad704922030004621105f1"
            ))
        );
        out.clear();
        let mut tls = V2Tls {
            client: 1,
            verify: 1,
            version: "TLSv1.3",
            cipher: "TLS_AES_256_GCM_SHA384",
            sig_alg: "ecdsa-with-SHA256",
            key_alg: "EC256".into(),
            ..V2Tls::default()
        };
        proxy_header_v2(&mut out, v4(0xdb62), v4(18721), Some(&tls));
        assert_eq!(
            out,
            hex(concat!(
                "0d0a0d0a000d0a515549540a2111005a7f0000017f000001db6249212000440100000001",
                "210007544c5376312e33230016544c535f4145535f3235365f47434d5f5348413338342400",
                "1165636473612d776974682d534841323536250005454332353603000471032c9a"
            ))
        );
        out.clear();
        tls.authority = b"sni.test".to_vec();
        tls.client = 7;
        tls.verify = 18;
        tls.cn = b"client one".to_vec();
        proxy_header_v2(&mut out, v4(0xdb54), v4(18721), Some(&tls));
        assert_eq!(
            out,
            hex(concat!(
                "0d0a0d0a000d0a515549540a211100727f0000017f000001db544921020008736e692e74",
                "6573742000510700000012210007544c5376312e3322000a636c69656e74206f6e652300",
                "16544c535f4145535f3235365f47434d5f53484133383424001165636473612d77697468",
                "2d53484132353625000545433235360300041eed6c80"
            ))
        );
    }

    #[test]
    fn proxy_protocol_v1() {
        let mut out = Vec::new();
        proxy_header(
            &mut out,
            "192.0.2.1:5000".parse().unwrap(),
            "198.51.100.2:443".parse().unwrap(),
        );
        assert_eq!(out, b"PROXY TCP4 192.0.2.1 198.51.100.2 5000 443\r\n");
        out.clear();
        proxy_header(
            &mut out,
            "[::ffff:192.0.2.1]:1".parse().unwrap(),
            "[2001:db8::1]:2".parse().unwrap(),
        );
        assert_eq!(out, b"PROXY UNKNOWN\r\n");
    }
}
