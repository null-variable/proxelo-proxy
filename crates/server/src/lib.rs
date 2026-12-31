//! Serves HTTP/1.1, HTTP/2 and TLS traffic from the active snapshot.
//!
//! Each request loads the newest snapshot once and uses it to the end, so a
//! swap never mixes two configurations in one request. Upstream connection
//! pools, target health and metrics are carried over a swap by stable keys.

#![forbid(unsafe_code)]

mod access;
mod acme;
mod autoindex;
mod buf;
mod cache;
mod cache_serve;
mod compress;
mod conn;
mod cors;
mod dav;
mod decompress;
pub mod drain;
mod dynamic;
mod edits;
mod exchange;
mod extauth;
mod fetch;
mod filter;
mod gateway;
mod grpc;
mod grpcweb;
mod h2;
mod h2_early;
mod h3;
mod handoff;
mod headers;
mod health;
mod image;
mod io;
mod istio;
mod jwt;
mod limits;
mod listeners;
mod local_reply;
mod log;
mod mail;
pub mod metrics;
mod mp4;
mod ocsp;
mod oidc;
mod passwd;
mod phases;
mod pp;
mod proxy;
mod proxy_status;
mod quic_tls;
mod range;
mod ratelimit;
mod reply;
mod sessions;
mod sim;
mod special;
mod ssi;
mod static_file;
mod store;
mod stream;
mod subrequest;
mod symlinks;
mod tap;
mod tls;
mod trace;
mod transcode;
mod tunnel;
mod upstream;
mod vars;
mod wasm;
mod worker;
mod xslt;

use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use proxelo_snapshot::Runtime;
use socket2::{Domain, Protocol, Socket, Type};

pub use acme::set_http_challenges;
pub use cache::set_dir as set_cache_dir;
pub use handoff::{
    Handoff, Inherited, Predecessor, Successor, UpgradeListener, listen as listen_upgrade,
    take_over,
};
pub use health::{Answer, ResolveName, resolve, resolve_all, resolve_names, resolved_map};
pub use istio::{Workload, set_workloads};
pub use listeners::{BindError, Listeners};
pub use log::{flush as flush_logs, reopen as reopen_logs};
pub use sim::simulate;
pub use tap::{set_filter as set_tap_filter, take as take_tap_events};
pub use tls::set_tls_challenges;
pub use wasm::{
    set_dir as set_wasm_dir, store_module as store_wasm_module,
    stored_modules as stored_wasm_modules,
};
pub use worker::set_id as set_worker_id;

/// nginx's client_header_timeout bounds the TLS handshake too.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

/// A snapshot with the state built for it.
pub struct Active {
    pub rt: Arc<Runtime>,
    upstreams: Box<[Arc<upstream::State>]>,
    /// Per-request proxy targets and their resolved states.
    dynamic: dynamic::Cache,
    /// Indexed like `rt.listeners`.
    tls: Box<[Option<tls::Acceptor>]>,
    /// TLS of streams that terminate it, indexed like `rt.streams`.
    stream_tls: Box<[Option<openssl::ssl::SslContext>]>,
    stream_route_tls: tls::RouteTls,
    mail_tls: Box<[Option<openssl::ssl::SslContext>]>,
    metrics: metrics::Table,
    logs: log::Logs,
    /// Span queues, indexed like `rt.tracers`.
    tracers: Box<[Arc<trace::Exporter>]>,
    zones: limits::Zones,
    /// Indexed like `rt.cache_zones`.
    caches: Box<[std::sync::Arc<cache::Zone>]>,
    /// QUIC settings of HTTP/3 listeners, indexed like `rt.listeners`.
    quic: Box<[Option<quinn::ServerConfig>]>,
    /// proxy-wasm plugins of route filters, by site and route.
    wasm: wasm::Table,
    /// Those of stream routes, by stream and route.
    stream_wasm: wasm::Table,
    /// XSLT stylesheets and entity DTDs of route filters, by path.
    xslt: xslt::Table,
}

pub struct Server {
    active: ArcSwap<Active>,
    /// Number of workers; per-worker state is sharded this many ways.
    shards: usize,
    /// Runtime for background tasks such as active health checks.
    background: std::sync::OnceLock<tokio::runtime::Handle>,
    /// Client connections open at most (nginx worker_connections over all
    /// workers); 0 is unlimited.
    max_connections: std::sync::atomic::AtomicU64,
}

impl Server {
    pub fn new(rt: Runtime, workers: usize) -> Arc<Self> {
        let shards = workers.max(1);
        let active = build(rt, shards, &upstream::Reuse::default(), None).expect("empty runtime");
        Arc::new(Self {
            active: ArcSwap::from_pointee(active),
            shards,
            background: std::sync::OnceLock::new(),
            max_connections: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// Sets how many client connections may be open at once; 0 is
    /// unlimited. Beyond it new connections are closed as they are
    /// accepted, as nginx does when worker_connections are not enough.
    pub fn set_max_connections(&self, n: u64) {
        self.max_connections
            .store(n, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether another client connection may be served.
    pub(crate) fn admits(&self) -> bool {
        let max = self
            .max_connections
            .load(std::sync::atomic::Ordering::Relaxed);
        max == 0 || metrics::connections_active() < max
    }

    /// Sets the runtime background tasks run on when a snapshot is
    /// installed outside one.
    pub fn set_background(&self, h: tokio::runtime::Handle) {
        let _ = self.background.set(h);
    }

    /// Removes cached responses of the active snapshot's zone `p.zone_id`.
    /// Blocks on the disk.
    pub fn purge(
        &self,
        p: &proxelo_api::distrib::v1::Purge,
    ) -> proxelo_api::distrib::v1::PurgeDone {
        cache::purge(&self.active(), p)
    }

    pub fn active(&self) -> Arc<Active> {
        self.active.load_full()
    }

    /// Builds what `rt` needs to serve, including its TLS contexts. Fails,
    /// changing nothing, when OpenSSL rejects a setting or certificate.
    pub(crate) fn prepare(&self, rt: Runtime) -> Result<Active, String> {
        let old = self.active.load();
        let mut reuse = upstream::Reuse::default();
        for state in old.upstreams.iter() {
            for pool in state.pools() {
                reuse
                    .pools
                    .entry(pool.key())
                    .or_insert_with(|| pool.clone());
            }
            if let Some(s) = state.sessions() {
                reuse.sessions.insert(state.id.clone(), s.clone());
            }
            reuse
                .loads
                .entry(state.id.clone())
                .or_insert_with(|| state.load().clone());
            for (addr, peer) in state.peers() {
                reuse
                    .peers
                    .entry((state.id.clone(), addr))
                    .or_insert_with(|| peer.clone());
            }
        }
        build(rt, self.shards, &reuse, Some(&old))
    }

    /// Makes `next` active. Requests in progress finish on the old snapshot,
    /// which is freed on a separate thread so a large one does not stall a
    /// worker.
    pub(crate) fn install(&self, next: Active) {
        let started = Instant::now();
        let next = Arc::new(next);
        // Checks run on the caller's runtime, or on the one set with
        // `set_background`; without either there is nothing to run them on.
        if let Some(h) = tokio::runtime::Handle::try_current()
            .ok()
            .or_else(|| self.background.get().cloned())
        {
            health::start_checks(&next, &h);
            trace::start(&next, &h);
        }
        let old = self.active.swap(next);
        metrics::swapped(started.elapsed());
        std::thread::spawn(move || drop(old));
    }

    /// Replaces the active snapshot; see [`Self::prepare`].
    pub fn swap(&self, rt: Runtime) -> Result<(), String> {
        let next = self.prepare(rt)?;
        self.install(next);
        Ok(())
    }

    /// Accepts connections on `listener` forever. `addr` is the address the
    /// socket was bound for; each connection is served by the snapshot
    /// listener with that address. Must run inside a Tokio runtime.
    pub async fn accept(
        self: Arc<Self>,
        addr: SocketAddr,
        listener: TcpListener,
    ) -> std::io::Result<()> {
        let nodelay = inherits_nodelay(&listener);
        let listener = Arc::new(tokio::net::TcpListener::from_std(listener)?);
        // One loop per worker thread: a single one feeds new connections to
        // the thread it runs on, and the others wait to steal them. The set
        // ends its loops when this future is dropped.
        let mut loops = tokio::task::JoinSet::new();
        for _ in 0..tokio::runtime::Handle::current().metrics().num_workers() {
            loops.spawn(self.clone().accept_loop(addr, listener.clone(), nodelay));
        }
        while loops.join_next().await.is_some() {}
        Ok(())
    }

    async fn accept_loop(
        self: Arc<Self>,
        addr: SocketAddr,
        listener: Arc<tokio::net::TcpListener>,
        nodelay: bool,
    ) {
        loop {
            match listener.accept().await {
                // Over the limit: closed at once (the stream drops).
                Ok(_) if !self.admits() => metrics::connection_refused(),
                Ok((stream, peer)) => {
                    if !nodelay {
                        let _ = stream.set_nodelay(true);
                    }
                    tokio::spawn(self.clone().connection(addr, stream, peer));
                    // A TLS listener takes one connection per turn, as nginx
                    // with multi_accept off: handshakes cost enough that a
                    // burst of them would hold up the connections already
                    // open. Plain connections are cheap to take in a row.
                    if self
                        .active()
                        .rt
                        .listener(addr)
                        .is_some_and(|l| l.tls.is_some())
                    {
                        tokio::task::yield_now().await;
                    }
                }
                // Out of descriptors or memory: back off instead of spinning.
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    }

    async fn connection(
        self: Arc<Self>,
        addr: SocketAddr,
        stream: tokio::net::TcpStream,
        peer: SocketAddr,
    ) {
        metrics::connection_opened();
        let _closed = scopeguard(metrics::connection_closed);
        // Boxed: the task then stays small, and tokio's moves of it on
        // spawn and completion do not copy the connection's whole state.
        boxed(|| self.http_connection(addr, stream, peer, None)).await;
    }

    /// Serves one connection of the HTTP listener at `addr`; one a stream
    /// passed (nginx pass) has the pass address as its local address.
    pub(crate) async fn http_connection(
        self: Arc<Self>,
        addr: SocketAddr,
        stream: tokio::net::TcpStream,
        peer: SocketAddr,
        passed_to: Option<SocketAddr>,
    ) {
        let mut stream = stream;
        // A socket bound to one address was accepted on it; only a
        // wildcard one needs asking which.
        let Some(local) = passed_to
            .or_else(|| (!addr.ip().is_unspecified()).then_some(addr))
            .or_else(|| stream.local_addr().ok())
        else {
            return;
        };
        let active = self.active();
        let find = |a: &Active| a.rt.listeners.iter().position(|l| l.addrs.contains(&addr));
        let mut index = find(&active);
        let mut proxy = None;
        let mut active = active;
        if let Some(l) = index.map(|i| &active.rt.listeners[i]) {
            set_keepalive(&stream, &l.socket);
            if l.proxy_protocol {
                // nginx reads it within client_header_timeout, before TLS.
                let limit = l.head.timeout;
                drop(active);
                match pp::read(&mut stream, limit).await {
                    Ok(h) => proxy = h,
                    Err(()) => return,
                }
                active = self.active();
                index = find(&active);
            }
        }
        // A destination that is not HTTP: the client may wait for the server
        // to speak first, so nothing is read here.
        if let Some(to) = proxy.as_ref().map(|h: &pp::Header| h.dst)
            && let Some(l) = index.map(|i| &active.rt.listeners[i])
            && let Some(si) = l.destination_stream
            && l.streams(&active.rt.streams[si as usize], to)
        {
            self.passthrough(active, si as usize, stream, local, peer, proxy)
                .await;
            return;
        }
        // The address of a workload instead of a Service's: its protocol is
        // not known, so the first bytes tell.
        if let Some(h) = &mut proxy
            && let Some(l) = index.map(|i| &active.rt.listeners[i])
            && l.takes_workload(h.dst)
            && istio::bound(h.dst.ip(), &l.waypoint)
        {
            let limit = l.head.timeout;
            drop(active);
            let http = stream::peek_http(&stream, limit).await;
            active = self.active();
            index = find(&active);
            match http {
                Some(true) => h.workload = true,
                Some(false) => {
                    let l = index.map(|i| &active.rt.listeners[i]);
                    if let Some(si) = l.and_then(|l| l.workload_stream) {
                        self.passthrough(active, si as usize, stream, local, peer, proxy)
                            .await;
                    }
                    return;
                }
                None => return,
            }
        }
        // TLS passthrough: a ClientHello whose SNI name a route of the
        // listener's passthrough stream matches is that stream's to serve.
        if let Some(si) = index.and_then(|i| active.rt.listeners[i].passthrough) {
            let si = si as usize;
            drop(active);
            let name = stream::peek_server_name(&stream, HANDSHAKE_TIMEOUT).await;
            active = self.active();
            index = find(&active);
            let still = active.rt.listener(addr).and_then(|l| l.passthrough);
            if let Some(name) = name
                && still == Some(si as u32)
                && matches!(
                    active.rt.streams[si].route(Some(&name), proxy.as_ref().map(|h| h.dst)),
                    Ok(Some(_))
                )
            {
                self.passthrough(active, si, stream, local, peer, proxy)
                    .await;
                return;
            }
        }
        let _log = proxy.as_ref().and_then(|h| {
            let l = &active.rt.listeners[index?];
            let site = h.site(l)?;
            stream::ConnLog::new(&active, site as usize, local, h)
        });
        // Held until the connection ends.
        let mut holds = Vec::new();
        if let Some(h) = &proxy
            && let Some(site) = index.and_then(|i| h.site(&active.rt.listeners[i]))
            && let site = &active.rt.sites[site as usize]
            && let (rates, limits, auths) = (
                &site.conn_rate_limits,
                &site.conn_limits,
                &site.conn_authorizations,
            )
            && !(rates.is_empty() && limits.is_empty() && auths.is_empty())
        {
            let (rt, zones) = (&active.rt, &active.zones);
            // The client is the header's, as the destination is.
            let mut x = stream::exchange(&active, local, h.src, false);
            x.proxy = proxy.clone();
            if !limits::connection(&mut x, rt, zones, rates, limits, &mut holds).await
                || !proxelo_snapshot::Authorization::pass(
                    auths,
                    &x,
                    &access::connection_auth(&x, b""),
                )
            {
                return;
            }
        }
        let acceptor = index.and_then(|i| active.tls[i].as_ref());
        let listener_tls = index.and_then(|i| active.rt.listeners[i].tls.as_ref());
        let client_auth = listener_tls
            .and_then(|t| t.client_auth.as_ref())
            .map(|c| c.mode);
        let early_data = listener_tls.is_some_and(|t| t.early_data);
        let Some(acceptor) = acceptor else {
            let head = index.map(|i| {
                let l = &active.rt.listeners[i];
                let site = proxy.as_ref().and_then(|h| h.site(l));
                active.rt.head(l, site).clone()
            });
            drop(active);
            // A client that opens with the HTTP/2 preface speaks HTTP/2
            // without TLS (h2c prior knowledge, as gRPC clients do).
            let mut buf = buf::Buf::new();
            if let Some(h) = head {
                match h2c_preface(&mut stream, &mut buf, h.buffer_size, h.timeout).await {
                    Some(true) => {
                        buf.data.truncate(buf.end);
                        let stream = io::Prefixed::new(buf.data, stream);
                        h2::serve(self, addr, stream, local, peer, None, proxy).await;
                        return;
                    }
                    Some(false) => {}
                    // Nothing within client_header_timeout: closed, as
                    // the HTTP/1.1 head read would have.
                    None => return,
                }
            }
            let me = self.clone();
            let mut c = conn::Conn::new(io::Stream::tcp(stream), addr, local, peer);
            c.buf = buf;
            c.x.proxy = proxy;
            c.serve(move || me.active()).await;
            return;
        };
        let Ok(ssl) = acceptor.ssl() else {
            return;
        };
        drop(active);
        let Ok(mut tls) = tokio_openssl::SslStream::new(ssl, stream) else {
            return;
        };
        let handshake = async {
            let early = if early_data {
                tls::read_early_data(&mut tls).await?
            } else {
                Vec::new()
            };
            std::pin::Pin::new(&mut tls).accept().await?;
            Ok::<_, openssl::ssl::Error>(early)
        };
        let Ok(Ok(early)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await else {
            metrics::tls_handshake_error();
            return;
        };
        let mut info = tls::TlsInfo::of(tls.ssl(), client_auth);
        info.check_ocsp(crate::ocsp::client_query(tls.ssl())).await;
        let info = Arc::new(info);
        match tls.ssl().selected_alpn_protocol() {
            Some(b"h2") => {
                let tls = io::Prefixed::new(early, tls);
                h2::serve(self, addr, tls, local, peer, Some(info), proxy).await;
            }
            // A TLS-ALPN-01 validation only needs the handshake.
            Some(b"acme-tls/1") => {}
            _ => {
                let me = self.clone();
                let mut c = conn::Conn::new(io::Stream::tls(tls), addr, local, peer);
                c.buf = buf::Buf::with_early(early);
                c.x.tls = Some(info);
                c.x.proxy = proxy;
                c.serve(move || me.active()).await;
            }
        }
    }
}

/// The client preface of HTTP/2 (RFC 9113 3.4).
use h2_early::H2_PREFACE;

/// Reads the first bytes of a plain connection into `buf`, until they tell
/// whether the client opens with the HTTP/2 preface. An HTTP/1.x request
/// differs within its first bytes, so its head is read once, as without the
/// check. None: the client sent nothing to tell by within `limit`, closed
/// without a byte, or the socket failed.
async fn h2c_preface(
    stream: &mut tokio::net::TcpStream,
    buf: &mut buf::Buf,
    initial: usize,
    limit: Duration,
) -> Option<bool> {
    let check = async {
        loop {
            // Room for the whole preface, however small the head buffer.
            let size = initial.max(H2_PREFACE.len());
            let n = buf.fill(stream, size, size).await.ok()?;
            if n == 0 {
                // The end of the stream after a part of the preface is for
                // the HTTP/1.1 head read to find.
                return (buf.end > 0).then_some(false);
            }
            let seen = buf.end.min(H2_PREFACE.len());
            if buf.filled()[..seen] != H2_PREFACE[..seen] {
                return Some(false);
            }
            if seen == H2_PREFACE.len() {
                return Some(true);
            }
        }
    };
    io::timed(limit, check).await.ok().flatten()
}

/// nginx listen so_keepalive on an accepted connection.
pub(crate) fn set_keepalive(stream: &tokio::net::TcpStream, o: &proxelo_snapshot::SocketOpts) {
    let Some(on) = o.keepalive else {
        return;
    };
    let s = socket2::SockRef::from(stream);
    if !on {
        let _ = s.set_keepalive(false);
        return;
    }
    let k = proxelo_snapshot::TcpKeepalive {
        idle: o.keep_idle,
        interval: o.keep_interval,
        count: o.keep_count,
    };
    let _ = s.set_tcp_keepalive(&probes(k));
}

pub(crate) fn probes(o: proxelo_snapshot::TcpKeepalive) -> socket2::TcpKeepalive {
    let mut k = socket2::TcpKeepalive::new();
    if let Some(t) = o.idle {
        k = k.with_time(t);
    }
    if let Some(t) = o.interval {
        k = k.with_interval(t);
    }
    if let Some(n) = o.count {
        k = k.with_retries(n);
    }
    k
}

/// Sets SO_RCVBUF and SO_SNDBUF where they are not 0 on a socket. A size
/// the system refuses is ignored, as nginx logs and ignores it.
pub(crate) fn set_buffers<'a>(s: impl Into<socket2::SockRef<'a>>, b: proxelo_snapshot::Buffers) {
    if b.is_empty() {
        return;
    }
    let s = s.into();
    if b.rcvbuf != 0 {
        let _ = s.set_recv_buffer_size(b.rcvbuf as usize);
    }
    if b.sndbuf != 0 {
        let _ = s.set_send_buffer_size(b.sndbuf as usize);
    }
}

/// `f()` on the heap, built there: the space is allocated first, so the
/// future is written in place instead of built on the stack and copied
/// whole, as `Box::pin(f())` does.
#[inline(always)]
pub(crate) fn boxed<F>(f: impl FnOnce() -> F) -> std::pin::Pin<Box<F>> {
    Box::into_pin(Box::write(Box::new_uninit(), f()))
}

/// Runs `f` when dropped.
pub(crate) fn scopeguard(f: fn()) -> impl Drop {
    struct Guard(fn());
    impl Drop for Guard {
        fn drop(&mut self) {
            (self.0)();
        }
    }
    Guard(f)
}

fn build(
    rt: Runtime,
    shards: usize,
    reuse: &upstream::Reuse,
    old: Option<&Active>,
) -> Result<Active, String> {
    let rt = Arc::new(rt);
    let zones = limits::Zones::new(&rt, old.map(|o| (&*o.rt, &o.zones)));
    let caches = cache::zones(&rt, old.map(|o| (&*o.rt, &*o.caches)));
    let tls = tls::build(&rt)?;
    let stream_tls = tls::build_streams(&rt)?;
    let stream_route_tls = tls::build_stream_routes(&rt)?;
    let mail_tls = tls::build_mails(&rt)?;
    let quic = rt
        .listeners
        .iter()
        .enumerate()
        .map(|(i, l)| l.http3.then(|| h3::config(&rt, i)).transpose())
        .collect::<Result<_, _>>()?;
    let (wasm, stream_wasm) = wasm::build(&rt, old.map(|o| [&o.wasm, &o.stream_wasm]))?;
    let xslt = xslt::build(&rt)?;
    let upstreams = rt
        .upstreams
        .iter()
        .enumerate()
        .map(|(i, u)| {
            upstream::State::new(u, shards, reuse, &rt.certificates)
                .map(Arc::new)
                .map_err(|e| format!("upstreams[{i}]: {e}"))
        })
        .collect::<Result<_, _>>()?;
    Ok(Active {
        metrics: metrics::Table::new(&rt),
        logs: log::Logs::new(&rt.access_logs),
        tracers: rt
            .tracers
            .iter()
            .map(|_| Arc::new(trace::Exporter::new()))
            .collect(),
        zones,
        caches,
        upstreams,
        dynamic: dynamic::Cache::new(&rt, shards),
        tls,
        stream_tls,
        stream_route_tls,
        mail_tls,
        quic,
        wasm,
        stream_wasm,
        xslt,
        rt,
    })
}

/// Builds the TLS contexts of `rt` without serving it, for checks and the
/// dry-load helper.
pub fn check_tls(rt: &Runtime) -> Result<(), String> {
    tls::check(rt)
}

/// Opens a non-blocking UDP socket for a stream.
pub fn bind_udp(
    addr: SocketAddr,
    reuse_port: bool,
    dual_stack: bool,
) -> std::io::Result<std::net::UdpSocket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    if reuse_port {
        socket.set_reuse_port(true)?;
    }
    if addr.is_ipv6() {
        socket.set_only_v6(!dual_stack)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

/// Opens a non-blocking listening socket. `backlog` 0 means 511, the nginx
/// default. An IPv6 socket takes IPv4 connections only with `dual_stack`
/// (nginx ipv6only=off). `buffers` (listen rcvbuf=, sndbuf=) are set on it,
/// so accepted connections inherit them.
pub fn bind(
    addr: SocketAddr,
    reuse_port: bool,
    backlog: u32,
    opts: &proxelo_snapshot::SocketOpts,
) -> std::io::Result<TcpListener> {
    let socket = Socket::new(
        Domain::for_address(addr),
        Type::STREAM,
        Some(protocol(opts)),
    )?;
    set_buffers(&socket, opts.buffers);
    socket.set_reuse_address(true)?;
    if reuse_port {
        socket.set_reuse_port(true)?;
    }
    if addr.is_ipv6() {
        socket.set_only_v6(!opts.dual_stack)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    let backlog = if backlog == 0 { 511 } else { backlog };
    socket.listen(i32::try_from(backlog).unwrap_or(i32::MAX))?;
    // nginx sets both after listen(), and only warns when they fail.
    if opts.fast_open != 0
        && let Err(e) = proxelo_sockopt::set_fast_open(&socket, opts.fast_open)
    {
        eprintln!("setsockopt(TCP_FASTOPEN) for {addr} failed, ignored: {e}");
    }
    if opts.deferred
        && let Err(e) = proxelo_sockopt::set_deferred(&socket, true)
    {
        eprintln!("setsockopt(TCP_DEFER_ACCEPT) for {addr} failed, ignored: {e}");
    }
    Ok(socket.into())
}

/// Sets TCP_NODELAY on a listening socket, whose accepted connections then
/// start with it, and returns whether they do. Sockets taken over from another
/// process get it here too. An MPTCP listener is not relied on for this.
fn inherits_nodelay(listener: &TcpListener) -> bool {
    let socket = socket2::SockRef::from(listener);
    #[cfg(target_os = "linux")]
    if !matches!(socket.protocol(), Ok(Some(Protocol::TCP))) {
        return false;
    }
    socket.set_tcp_nodelay(true).is_ok()
}

/// MPTCP for listen multipath on Linux; plain TCP otherwise, which nginx
/// refuses to configure where IPPROTO_MPTCP is missing.
fn protocol(opts: &proxelo_snapshot::SocketOpts) -> Protocol {
    #[cfg(target_os = "linux")]
    if opts.multipath {
        return Protocol::MPTCP;
    }
    let _ = opts;
    Protocol::TCP
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn listen_so_keepalive() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (c, s) = tokio::join!(tokio::net::TcpStream::connect(addr), l.accept());
        let (_c, (s, _)) = (c.unwrap(), s.unwrap());
        let opts = proxelo_snapshot::SocketOpts {
            keepalive: Some(true),
            keep_idle: Some(Duration::from_secs(30)),
            keep_interval: Some(Duration::from_secs(5)),
            keep_count: Some(3),
            ..Default::default()
        };
        set_keepalive(&s, &opts);
        let r = socket2::SockRef::from(&s);
        assert!(r.keepalive().unwrap());
        assert_eq!(r.tcp_keepalive_time().unwrap(), Duration::from_secs(30));
        assert_eq!(r.tcp_keepalive_interval().unwrap(), Duration::from_secs(5));
        assert_eq!(r.tcp_keepalive_retries().unwrap(), 3);

        set_keepalive(
            &s,
            &proxelo_snapshot::SocketOpts {
                keepalive: Some(false),
                ..opts
            },
        );
        assert!(!r.keepalive().unwrap());
    }

    #[test]
    fn listen_buffers() {
        let b = proxelo_snapshot::Buffers {
            rcvbuf: 32768,
            sndbuf: 49152,
        };
        let opts = proxelo_snapshot::SocketOpts {
            buffers: b,
            ..Default::default()
        };
        let l = bind("127.0.0.1:0".parse().unwrap(), false, 0, &opts).unwrap();
        let r = socket2::SockRef::from(&l);
        // Linux doubles the size it is given.
        let (rcv, snd) = (r.recv_buffer_size().unwrap(), r.send_buffer_size().unwrap());
        assert!(rcv == 32768 || rcv == 65536, "{rcv}");
        assert!(snd == 49152 || snd == 98304, "{snd}");
    }

    #[tokio::test]
    async fn upstream_buffers() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let sizes = |c: &tokio::net::TcpStream| {
            let r = socket2::SockRef::from(c);
            (r.recv_buffer_size().unwrap(), r.send_buffer_size().unwrap())
        };
        let set = proxelo_snapshot::Buffers {
            rcvbuf: 32768,
            sndbuf: 49152,
        };
        let (c, s) = tokio::join!(
            crate::upstream::tcp_connect(addr, None, false, set),
            l.accept()
        );
        let (c, _s) = (c.unwrap(), s.unwrap());
        let none = proxelo_snapshot::Buffers::default();
        let (d, s) = tokio::join!(
            crate::upstream::tcp_connect(addr, None, false, none),
            l.accept()
        );
        let (d, _s) = (d.unwrap(), s.unwrap());
        // The system scales the sizes on connect (macOS, loopback), so the
        // set ones are compared with a connection left at the default.
        let ((rcv, snd), (drcv, dsnd)) = (sizes(&c), sizes(&d));
        assert!(rcv < drcv && snd < dsnd, "{rcv} {snd} vs {drcv} {dsnd}");
    }

    #[test]
    fn ipv6only() {
        let dual = proxelo_snapshot::SocketOpts {
            dual_stack: true,
            ..Default::default()
        };
        let Ok(s) = bind("[::]:0".parse().unwrap(), false, 0, &dual) else {
            return; // No IPv6 here.
        };
        assert!(!Socket::from(s).only_v6().unwrap());
        let s = bind("[::]:0".parse().unwrap(), false, 0, &Default::default()).unwrap();
        assert!(Socket::from(s).only_v6().unwrap());
    }

    #[test]
    fn fast_open_and_deferred() {
        let opts = proxelo_snapshot::SocketOpts {
            fast_open: 16,
            deferred: true,
            ..Default::default()
        };
        let l = bind("127.0.0.1:0".parse().unwrap(), false, 0, &opts).unwrap();
        assert!(proxelo_sockopt::fast_open(&l).unwrap() != 0);
        #[cfg(target_os = "linux")]
        assert!(proxelo_sockopt::deferred(&l).unwrap() >= 1);
        let l = bind(
            "127.0.0.1:0".parse().unwrap(),
            false,
            0,
            &Default::default(),
        )
        .unwrap();
        assert_eq!(proxelo_sockopt::fast_open(&l).unwrap(), 0);
    }

    /// Connections start with TCP_NODELAY from their listener.
    #[tokio::test]
    async fn nodelay_from_the_listener() {
        let l = bind(
            "127.0.0.1:0".parse().unwrap(),
            false,
            0,
            &Default::default(),
        )
        .unwrap();
        assert!(inherits_nodelay(&l));
        let l = tokio::net::TcpListener::from_std(l).unwrap();
        let addr = l.local_addr().unwrap();
        let (c, s) = tokio::join!(tokio::net::TcpStream::connect(addr), l.accept());
        let (_c, (s, _)) = (c.unwrap(), s.unwrap());
        assert!(s.nodelay().unwrap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn multipath() {
        let opts = proxelo_snapshot::SocketOpts {
            multipath: true,
            ..Default::default()
        };
        // Kernels without MPTCP refuse the socket.
        let Ok(l) = bind("127.0.0.1:0".parse().unwrap(), false, 0, &opts) else {
            return;
        };
        assert_eq!(Socket::from(l).protocol().unwrap(), Some(Protocol::MPTCP));
    }
}
