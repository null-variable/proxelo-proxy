//! One client connection: read a request, route it, answer, repeat.
//!
//! Every buffer lives in [`Conn`] and is reused for the next request, so a warm
//! keepalive connection serves requests without allocating. The connection is
//! plain TCP, TLS, or one HTTP/2 stream bridged as HTTP/1.1 (see `h2`); the
//! code here does not tell them apart.

use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use proxelo_http1::{
    Body, ChunkedDecoder, Error as ParseError, HeadRules, Method, Response, Version,
    parse_request_with, push_u64, request_line_complete,
};
use proxelo_snapshot::{Action, HeaderOps, Http, LingeringClose, MatchError, PostAction};

use crate::buf::Buf;
use crate::exchange::Exchange;
use crate::io::{Stream, write_timeout};
use crate::metrics::Phase;
use crate::phases::{Outcome, Phases};
use crate::{Active, acme, drain, headers, log, reply};

/// Unread part of the request body.
pub(crate) enum BodyLeft {
    None,
    Length(u64),
    /// Decoder and data bytes seen so far.
    Chunked(ChunkedDecoder, u64),
}

/// Why reading the request body stopped.
pub(crate) enum Fail {
    Client,
    BadBody,
    TooLarge,
    /// Past the request timeout.
    Late,
    Upstream,
    UpstreamTimeout,
    /// An external processor answered the client, with this status.
    Answered(u16),
}

impl Fail {
    /// The answer when the client is at fault and still there.
    pub(crate) fn client_status(&self) -> Option<u16> {
        match self {
            Fail::BadBody => Some(400),
            Fail::Late => Some(408),
            Fail::TooLarge => Some(413),
            Fail::Answered(s) => Some(*s),
            Fail::Client | Fail::Upstream | Fail::UpstreamTimeout => None,
        }
    }
}

pub(crate) fn upstream_fail(e: io::Error) -> Fail {
    if e.kind() == io::ErrorKind::TimedOut {
        Fail::UpstreamTimeout
    } else {
        Fail::Upstream
    }
}

/// Where [`Conn::pump_body`] puts the request body.
pub(crate) enum Sink<'a> {
    Drop,
    Upstream(&'a mut crate::upstream::UpStream, Duration),
    /// The body without framing, at most `client_max_body_size` bytes.
    /// Past the given size it is too large as well.
    Collect(&'a mut Vec<u8>, u64),
    /// The body without framing, into the exchange's spool.
    Spool,
    /// The body without framing to an application server as it arrives,
    /// in FastCGI stdin records when the flag is set.
    Gateway(&'a mut crate::upstream::UpStream, Duration, bool),
}

/// Bytes of a spooled request body kept in memory; the rest goes to a
/// temporary file (nginx client_body_buffer_size on 64-bit systems).
const SPOOL_MEM: usize = 16 * 1024;

/// A request body read in full: the first `SPOOL_MEM` bytes in memory, the
/// rest in an unlinked temporary file.
#[derive(Debug, Default)]
pub(crate) struct Spool {
    /// The request body is spooled rather than streamed.
    pub active: bool,
    pub mem: Vec<u8>,
    pub file: Option<std::fs::File>,
    pub len: u64,
    /// Writing the file failed.
    pub failed: bool,
    /// client_body_in_file_only: the whole body goes to a file with this
    /// path, `$request_body_file`.
    pub named: Option<std::path::PathBuf>,
    /// The named file is removed when the request ends.
    pub clean: bool,
}

impl Drop for Spool {
    fn drop(&mut self) {
        self.remove_named();
    }
}

impl Spool {
    pub fn clear(&mut self) {
        self.remove_named();
        self.active = false;
        self.mem.clear();
        self.file = None;
        self.len = 0;
        self.failed = false;
    }

    /// Starts a spool whose body goes to a named file, created now, so an
    /// empty body has one too (nginx client_body_in_file_only).
    pub fn begin_named(&mut self, clean: bool) {
        match named_file() {
            Ok((f, p)) => {
                self.file = Some(f);
                self.named = Some(p);
                self.clean = clean;
            }
            Err(_) => self.failed = true,
        }
    }

    fn remove_named(&mut self) {
        if let Some(p) = self.named.take()
            && self.clean
        {
            let _ = std::fs::remove_file(p);
        }
    }

    pub(crate) fn push(&mut self, data: &[u8]) {
        use std::io::Write as _;
        self.len += data.len() as u64;
        if self.file.is_none() && self.mem.len() + data.len() <= SPOOL_MEM {
            self.mem.extend_from_slice(data);
            return;
        }
        if self.file.is_none() {
            match spool_file() {
                Ok(f) => self.file = Some(f),
                Err(_) => {
                    self.failed = true;
                    return;
                }
            }
        }
        if let Some(f) = &mut self.file
            && f.write_all(data).is_err()
        {
            self.failed = true;
        }
    }
}

/// A new temporary file, removed from its directory at once so it goes away
/// with the handle.
fn spool_file() -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "proxelo-body-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    std::fs::remove_file(&path)?;
    Ok(f)
}

/// A new temporary file that keeps its name, $request_body_file.
fn named_file() -> io::Result<(std::fs::File, std::path::PathBuf)> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let path = std::env::temp_dir().join(format!(
        "proxelo-body-{}-{:016x}",
        std::process::id(),
        crate::upstream::rand()
    ));
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    Ok((f, path))
}

/// Whether the client connection stays open for another request.
pub(crate) type KeepAlive = bool;

pub(crate) struct Conn {
    pub client: Stream,
    served: bool,
    /// How stub_status counts the connection; off for subrequests.
    stat: crate::metrics::Stat,
    /// How request heads are read: the listener's limits, nginx's defaults
    /// until the first request finds the listener.
    pub head: proxelo_snapshot::RequestHead,
    /// Idle time allowed before the next request: the last route's
    /// keepalive_timeout.
    keepalive_timeout: Duration,
    pub buf: Buf,
    pub ubuf: Buf,
    pub resp: Response,
    pub body: BodyLeft,
    pub out: Vec<u8>,
    /// The request being handled.
    pub x: Exchange,
    /// Connection zone counts the request holds until it ends.
    pub holds: Vec<crate::limits::Hold>,
    /// Compression input and output buffers.
    pub zin: Vec<u8>,
    pub zout: Vec<u8>,
    /// Gateway request body and request or response head scratch.
    pub gw_body: Vec<u8>,
    pub gw_buf: Vec<u8>,
    /// The cache side of a proxied request, while it goes upstream.
    pub fill: Option<Box<crate::cache_serve::Fill>>,
    /// The body of a response being stored arrived complete.
    pub fill_done: bool,
    /// The response being saved by proxy_store and the like.
    pub store: Option<Box<crate::store::Storing>>,
    /// Stream contexts of the route's proxy-wasm filters, open until the
    /// request is logged.
    pub wasm: Vec<crate::wasm::Session>,
    /// The request headers before and after the filters changed them.
    pub wasm_req: Option<(crate::wasm::Pairs, crate::wasm::Pairs)>,
    /// A response a filter sends instead.
    pub wasm_local: Option<crate::wasm::Local>,
    /// Decodes what is left of the request body.
    pub decode: Option<Box<crate::decompress::Decode>>,
    /// Set while external processors take the request body in pieces.
    pub streaming: Option<Box<crate::wasm::Streaming>>,
}

/// Bytes after the head in a response built in one buffer.
/// True for `bp` hundredths of a percent of calls.
fn chance(bp: u32) -> bool {
    let mut r = [0u8; 4];
    if openssl::rand::rand_bytes(&mut r).is_err() {
        return true;
    }
    u32::from_le_bytes(r) % 10_000 < bp
}

pub(crate) fn body_len(out: &[u8]) -> usize {
    out.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(0, |i| out.len() - i - 4)
}

/// nginx keeps the connection after an error page except for these.
pub(crate) fn keeps_alive(status: u16) -> bool {
    !matches!(status, 400 | 413 | 414 | 500 | 501)
}

static CONN_IDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The next $connection serial number.
pub(crate) fn next_id() -> u64 {
    CONN_IDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
}

/// What the phases decided, for logging and metrics after the response.
struct Done {
    site: Option<u32>,
    route: Option<u32>,
}

/// The tracer of `route`, or of `site` before a route is chosen.
fn tracer(site: &proxelo_snapshot::Site, route: Option<u32>) -> Option<u32> {
    match route {
        Some(r) => site.routes[r as usize].tracer,
        None => site.tracer,
    }
}

/// The access logs of a request to `site` that `route` answers.
fn site_logs(site: &proxelo_snapshot::Site, route: Option<u32>) -> impl Iterator<Item = u32> + '_ {
    let own = match route {
        Some(r) => site.routes[r as usize].access_log,
        None => site.access_log,
    };
    own.into_iter().chain(site.more_access_logs.iter().copied())
}

impl Conn {
    pub fn new(client: Stream, listener: SocketAddr, local: SocketAddr, peer: SocketAddr) -> Self {
        let mut x = Exchange::new(local, peer);
        x.conn_id = next_id();
        x.listener = listener;
        Self {
            client,
            served: false,
            stat: crate::metrics::Stat::new(),
            head: proxelo_snapshot::RequestHead::default(),
            keepalive_timeout: Duration::from_secs(75),
            buf: Buf::new(),
            ubuf: Buf::new(),
            resp: Response::default(),
            body: BodyLeft::None,
            out: Vec::new(),
            x,
            holds: Vec::new(),
            zin: Vec::new(),
            zout: Vec::new(),
            gw_body: Vec::new(),
            gw_buf: Vec::new(),
            fill: None,
            fill_done: false,
            store: None,
            wasm: Vec::new(),
            wasm_req: None,
            wasm_local: None,
            decode: None,
            streaming: None,
        }
    }

    /// Serves requests until the connection ends. `active` gives the newest
    /// snapshot, read once per request. Borrowed rather than taken: the
    /// connection then stays where its caller built it instead of being
    /// copied into this future.
    pub async fn serve(&mut self, active: impl Fn() -> std::sync::Arc<Active>) {
        let answered = self.requests(active).await;
        self.stat.enter(Phase::Off);
        let h = std::sync::Arc::clone(&self.x.http);
        // An hq-interop stream ends its answer with the stream's FIN. One
        // that ends otherwise is reset as nginx resets it: a timeout with
        // H3_GENERAL_PROTOCOL_ERROR, no answer with H3_INTERNAL_ERROR.
        if let crate::io::Io::Quic(s) = &mut self.client.io {
            let _ = match (self.client.timed_out, answered) {
                (true, _) => s.0.reset(0x101u32.into()),
                (false, true) => s.0.finish(),
                (false, false) => s.0.reset(0x102u32.into()),
            };
            return;
        }
        // A client that timed out, or return 444: closed at once, reset
        // with reset_timedout_connection, and without close_notify.
        if self.client.timed_out {
            if h.reset_timedout_connection
                && let Some(s) = self.client.tcp_ref()
            {
                let _ = s.set_zero_linger();
            }
            return;
        }
        // nginx sends close_notify on a normal close. Without it OpenSSL
        // drops the session from the cache, so the client cannot resume.
        if let crate::io::Io::Tls(tls) = &mut self.client.io {
            use tokio::io::AsyncWriteExt;
            let _ = tokio::time::timeout(Duration::from_secs(1), tls.shutdown()).await;
        }
        if answered && self.lingers(&h) {
            Box::pin(self.linger(&h)).await;
        }
    }

    /// Whether closing after a response first drains what the client
    /// still sends (lingering_close): always, or with "on" when the request
    /// body was not read, more requests are buffered or data is waiting.
    fn lingers(&self, h: &Http) -> bool {
        match h.lingering_close {
            LingeringClose::Off => false,
            LingeringClose::Always => true,
            LingeringClose::On => {
                !matches!(self.body, BodyLeft::None)
                    || self.buf.end > 0
                    || self.client.tcp_ref().is_some_and(|s| {
                        // tokio clears read readiness on a short read, so
                        // not ready means nothing arrived since the request
                        // (nginx's read->ready): no peek syscall needed.
                        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                        if s.poll_read_ready(&mut cx).is_pending() {
                            return false;
                        }
                        // Data, not the client's FIN (0) and not "nothing
                        // yet" (WouldBlock): only data unread would turn
                        // the close into a reset.
                        let mut b = [std::mem::MaybeUninit::uninit()];
                        socket2::SockRef::from(s).peek(&mut b).is_ok_and(|n| n > 0)
                    })
            }
        }
    }

    /// Shuts the sending side, then reads and drops what arrives until the
    /// client closes, is quiet for lingering_timeout or lingering_time
    /// passed, so unread data does not turn the close into a reset that
    /// could destroy the response before the client read it.
    async fn linger(&mut self, h: &Http) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let tcp = match &mut self.client.io {
            crate::io::Io::Tcp(s) => s,
            crate::io::Io::Tls(s) => s.get_mut(),
            crate::io::Io::H2(_)
            | crate::io::Io::H3(_)
            | crate::io::Io::Pipe(_)
            | crate::io::Io::Quic(_) => return,
        };
        if tcp.shutdown().await.is_err() {
            return;
        }
        let end = Instant::now() + h.lingering_time;
        let mut b = [0u8; 4096];
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            match tokio::time::timeout(left.min(h.lingering_timeout), tcp.read(&mut b)).await {
                Ok(Ok(n)) if n > 0 => {}
                _ => return,
            }
        }
    }

    /// Returns whether the connection ends after a response, rather than
    /// idle or closed by the client.
    async fn requests(&mut self, active: impl Fn() -> std::sync::Arc<Active>) -> bool {
        loop {
            // The listener's head limits of the newest snapshot, for the
            // head about to be read.
            let now = active();
            if let Some(l) = now.rt.listener(self.x.listener) {
                let to = self.x.proxy.as_ref();
                self.head
                    .clone_from(now.rt.head(l, to.map(|h| (h.dst, h.source_namespace()))));
                self.x.keep_slashes = self.head.keep_slashes;
                self.x.generate_request_id = self.head.generate_request_id;
                self.x.drop_forwarded_client_cert = self.head.drop_forwarded_client_cert;
                self.x
                    .keep_client_cert
                    .clone_from(&self.head.keep_client_cert);
                self.x
                    .forwarded_client_cert_by
                    .clone_from(&self.head.forwarded_client_cert_by);
                self.x.set_https = self.head.https.or_else(|| {
                    let port = u32::from(self.x.proxy.as_ref()?.dst.port());
                    if self.head.https_ports.contains(&port) {
                        Some(true)
                    } else {
                        self.head.http_ports.contains(&port).then_some(false)
                    }
                });
                self.x
                    .refused_upgrades
                    .clone_from(&self.head.refused_upgrades);
                self.x.forward_expect = self.head.forward_expect;
                self.x.keep_invalid = self.head.keep_invalid;
                self.x.early_headers.clone_from(&self.head.early_headers);
                self.x.host_rules = self.head.host;
                self.x.target_rules = proxelo_http1::TargetRules {
                    normalize: self.head.normalize_path,
                    merge_slashes: self.head.merge_target_slashes,
                    unescape_slashes: self.head.unescape_slashes,
                    redirect_unescaped: self.head.redirect_unescaped_slashes,
                    reject_escaped: self.head.reject_escaped_slashes,
                };
            }
            drop(now);
            self.stat.enter(if self.buf.end > 0 {
                Phase::Reading
            } else {
                Phase::Waiting
            });
            // nginx $pipe: bytes of this request came with the previous one.
            self.x.pipelined = self.served && self.buf.end > 0;
            let head = self.read_head().await;
            if !matches!(head, Ok(false)) {
                self.stat.enter(Phase::Writing);
            }
            match head {
                Ok(true) => {}
                Ok(false) => return false,
                Err(e) => {
                    self.error(&active(), e.status()).await;
                    return true;
                }
            }
            // HTTP/0.9: the answer is the body alone, then the connection
            // closes; a method other than GET is refused so.
            if self.x.req.version == Version::Http09 {
                self.client.strip_head = Some(0);
                if self.x.req.method != Method::Get {
                    self.error(&active(), 400).await;
                    return true;
                }
            }
            let active = active();
            self.x.requests += 1;
            if proxelo_snapshot::uses_tcpinfo()
                && self.x.tcp_sock.is_none()
                && let Some(s) = self.client.tcp_ref()
            {
                self.x.tcp_sock = socket2::SockRef::from(s)
                    .try_clone()
                    .ok()
                    .map(|s| std::sync::Arc::new(std::net::TcpStream::from(s)));
            }
            self.client.tap_head();
            self.client.failed = false;
            if drain::draining() {
                self.x.req.keep_alive = false;
            }
            self.x.active = Some(std::sync::Arc::clone(&active));
            let keep = self.handle(&active).await;
            self.x.active = None;
            // An hq-interop stream carries one request, whatever its
            // Connection header said (nginx ngx_http_finalize_connection).
            if !keep || self.x.hq {
                return true;
            }
            self.keepalive_timeout = self
                .x
                .http
                .keepalive_timeout
                .unwrap_or(Duration::from_secs(75));
            self.served = true;
        }
    }

    /// Serves the one request of a subrequest (see `subrequest`). Returns
    /// whether the answer was a generated error page. The future is boxed
    /// with its type spelled out: filters that make subrequests run inside
    /// it, so its `Send` bound cannot be inferred through the recursion.
    pub(crate) fn serve_sub(
        mut self,
        active: std::sync::Arc<Active>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>> {
        Box::pin(async move {
            match self.read_head().await {
                Ok(true) => {}
                Ok(false) => return false,
                Err(e) => {
                    self.error(&active, e.status()).await;
                    return true;
                }
            }
            self.x.req.keep_alive = false;
            self.x.active = Some(std::sync::Arc::clone(&active));
            self.handle(&active).await;
            self.x.paged
        })
    }

    /// nginx mirror: a background subrequest to each mirror URI of the
    /// routes `due`, with the method, arguments and (unless turned off) body
    /// of the request; the answers are dropped. `Err` is the status to
    /// answer when the body cannot be read.
    async fn mirror(&mut self, site: &proxelo_snapshot::Site, due: &[u32]) -> Result<(), u16> {
        // Read once, kept in front of the connection for the request itself.
        let mut body: Option<Option<Vec<u8>>> = None;
        for &r in due {
            let Some(m) = &site.routes[r as usize].mirror else {
                continue;
            };
            if m.request_body && body.is_none() {
                body = Some(self.peek_body(self.x.http.max_body).await?);
            }
            let method = self.x.req.method_span.get(&self.x.head).to_vec();
            let b = || {
                if m.request_body {
                    body.clone().flatten()
                } else {
                    None
                }
            };
            for uri in &m.uris {
                tokio::spawn(crate::subrequest::run(
                    &self.x,
                    &method,
                    uri,
                    &self.x.args,
                    b(),
                ));
            }
            for &(start, share) in &m.routes {
                if share.is_some_and(|bp| !chance(bp)) {
                    continue;
                }
                tokio::spawn(crate::subrequest::run_from(
                    &self.x,
                    &method,
                    &self.x.path,
                    &self.x.args,
                    Some(start),
                    b(),
                ));
            }
        }
        Ok(())
    }

    /// Reads until a full request head is buffered. `Ok(false)` means the
    /// connection ended or timed out; nginx closes silently then.
    async fn read_head(&mut self) -> Result<bool, ParseError> {
        let rules = HeadRules {
            max_headers: self.head.max_headers,
            line_size: self.head.line_size,
            buffer_size: self.head.buffer_size,
            underscores: self.head.underscores,
            token_names: self.head.token_names,
            strict_names: self.head.strict_names,
            chunked_length: self.head.chunked_length,
        };
        loop {
            if self.buf.end > 0 && parse_request_with(self.buf.filled(), &mut self.x.req, &rules)? {
                self.x.started = Instant::now();
                // nginx: a request read before the handshake ended.
                self.x.early_data = self.x.tls.is_some() && self.x.req.head_len <= self.buf.early;
                return Ok(true);
            }
            if self.buf.end >= self.head.max_size {
                return Err(if request_line_complete(self.buf.filled()) {
                    ParseError::HeaderTooLarge
                } else {
                    ParseError::UriTooLong
                });
            }
            let idle = self.buf.end == 0 && self.served;
            let wait = if idle {
                self.keepalive_timeout
            } else {
                self.head.timeout
            };
            let read = crate::io::timed(
                wait,
                self.buf
                    .fill(&mut self.client, self.head.buffer_size, self.head.max_size),
            );
            // An idle keepalive connection closes when draining starts, but
            // not before keepalive_min_timeout after the response.
            let r = if idle {
                let min = self.x.http.keepalive_min_timeout;
                tokio::select! {
                    r = read => r,
                    () = async {
                        // No timer for the default of zero: one per idle
                        // wait costs a timer wheel insert and a driver wakeup.
                        if !min.is_zero() {
                            tokio::time::sleep(min).await;
                        }
                        drain::started().await;
                    } => return Ok(false),
                }
            } else {
                read.await
            };
            match r {
                // Subrequests (serve_sub) are never counted.
                Ok(Ok(n)) if n > 0 => self.stat.to(Phase::Reading),
                Err(_) if self.buf.end > 0 => {
                    // client_header_timeout in a request that began; nginx
                    // closes a connection that sent nothing without a reset.
                    self.client.timed_out = true;
                    return Ok(false);
                }
                _ => return Ok(false),
            }
        }
    }

    /// Answers a request that could not be parsed and closes.
    async fn error(&mut self, active: &Active, status: u16) {
        // A head that failed to parse leaves spans into `buf`, not `x.head`,
        // which still holds the request before: neither is used.
        self.x.req = proxelo_http1::Request {
            version: self.x.req.version,
            ..Default::default()
        };
        self.x.head.clear();
        self.x.path.clear();
        self.x.args.clear();
        self.x.lookups = std::sync::Arc::clone(&active.rt.lookups);
        // Without a path this fails after it reset the rest.
        let _ = self.x.begin();
        let wire = if status == 494 { 400 } else { status };
        // nginx answers with the default server's settings: server_tokens,
        // send_timeout, and the headers it adds to every response.
        if let Some(Ok(Some(i))) = active.rt.listener(self.x.listener).map(|l| l.site(None)) {
            let site = &active.rt.sites[i as usize];
            self.x.http = std::sync::Arc::clone(&site.http);
            self.x.local_replies = site.local_replies.clone();
            self.x.proxy_status = site.proxy_status.clone();
            headers::response(&mut self.x, &site.response_headers, wire, None, |_| false);
        }
        self.out.clear();
        reply::start(&mut self.out, self.x.server_tokens(), wire, b"");
        reply::page(
            &mut self.out,
            &self.x,
            status,
            false,
            false,
            &self.x.resp_extra,
        );
        let body = body_len(&self.out);
        self.x.no_custom = true;
        self.local_reply(wire, body, None);
        let _ = self.client.send(&self.out, self.x.http.send_timeout).await;
    }

    async fn handle(&mut self, active: &Active) -> KeepAlive {
        let mut done = Done {
            site: None,
            route: None,
        };
        let keep = self.handle_in(active, &mut done).await;
        self.holds.clear();
        // What the log phase knows of the response: its head as sent, and
        // whether it went out whole (nginx $request_completion).
        if self.client.tap_done
            && let Some(h) = &self.client.head_tap
        {
            self.x.sent_head.extend_from_slice(h);
        }
        self.x.complete = !self.client.failed && !self.client.timed_out && !self.x.cut_short;
        // The filters' log phase first: what they matched goes to the tap.
        if !self.wasm.is_empty() || self.wasm_local.is_some() {
            self.wasm_done();
        }
        self.finish(active, &done);
        if !self.x.is_sub() {
            self.post_action(active, &done).await;
        }
        // client_body_in_file_only clean: the file goes with the request.
        self.x.spool.clear();
        keep
    }

    /// nginx post_action of the route the request ended in, or of the site:
    /// the request is made again for its URI or named route, even when the
    /// client left, and the answer is dropped. Not after return 444.
    async fn post_action(&mut self, active: &Active, done: &Done) {
        let Some(site) = done.site else {
            return;
        };
        let s = &active.rt.sites[site as usize];
        let p = match done.route {
            Some(r) => s.routes[r as usize].post_action.as_ref(),
            None => s.post_action.as_ref(),
        };
        let Some(p) = p else {
            return;
        };
        if self.x.sent.status == 444 {
            return;
        }
        // Boxed: the subrequest's state is large and rare; unboxed it
        // would sit in every connection's future.
        Box::pin(self.post_action_to(p)).await;
    }

    async fn post_action_to(&mut self, p: &PostAction) {
        let method = if self.x.as_get {
            &b"GET"[..]
        } else {
            self.x.req.method_span.get(&self.x.head)
        };
        // The body goes along when it was read and is all in memory.
        let spool = &self.x.spool;
        let body = match &self.x.early_body {
            Some(b) if !b.is_empty() => Some(b.clone()),
            _ if spool.active && spool.file.is_none() && spool.mem.len() as u64 == spool.len => {
                Some(spool.mem.clone())
            }
            _ => None,
        };
        let run = match p {
            PostAction::Uri(u) => {
                crate::subrequest::post_action(&self.x, method, u, b"", None, body)
            }
            PostAction::Route(r) => crate::subrequest::post_action(
                &self.x,
                method,
                &self.x.path,
                &self.x.args,
                Some(*r),
                body,
            ),
        };
        run.await;
    }

    /// Whether a client_body_early_read predicate of `site` holds: one
    /// expands to neither empty nor "0".
    fn early_read(&mut self, site: &proxelo_snapshot::Site) -> bool {
        site.early_read.iter().any(|t| {
            crate::vars::expand(&mut self.x, t);
            !self.x.tmpl.is_empty() && self.x.tmpl != b"0"
        })
    }

    /// Logs the request and counts it.
    fn finish(&mut self, active: &Active, done: &Done) {
        // nginx log_subrequest off.
        if self.x.is_sub() {
            return;
        }
        let Some(site) = done.site else {
            return;
        };
        let rt = &active.rt;
        let s = &rt.sites[site as usize];
        for i in site_logs(s, done.route) {
            log::write(&active.logs, &rt.access_logs, i, &mut self.x, "end");
        }
        if let Some(z) = self.x.admission.take() {
            active
                .zones
                .admitted(rt, z, self.x.sent.status, self.x.grpc_status);
        }
        active.metrics.request(
            site,
            done.route,
            self.x.sent.status,
            self.x.started.elapsed(),
        );
        if let Some(m) = &s.istio_metrics {
            crate::istio::request(&mut self.x, m);
        }
        crate::tap::record(
            &self.x,
            &s.id,
            done.route.map(|r| &*s.routes[r as usize].id),
        );
        if let Some(t) = tracer(s, done.route)
            && let Some(c) = self.x.trace.filter(|c| c.sampled)
        {
            let conf = &rt.tracers[t as usize];
            let route = done.route.map(|r| &s.routes[r as usize]);
            let mut span = crate::trace::span(&self.x, c, &s.id, route, conf.max_path);
            span.add(&mut self.x, &conf.attributes);
            active.tracers[t as usize].push(span, conf.queue_size);
        }
    }

    async fn handle_in(&mut self, active: &Active, done: &mut Done) -> KeepAlive {
        let head_len = self.x.req.head_len;
        self.x.head.clear();
        self.x.head.extend_from_slice(&self.buf.data[..head_len]);
        self.buf.consume(head_len);
        self.decode = None;
        self.streaming = None;
        self.body = match self.x.req.body {
            Body::Length(n) => BodyLeft::Length(n),
            Body::Chunked => BodyLeft::Chunked(ChunkedDecoder::new(), 0),
            Body::None | Body::Close => BodyLeft::None,
        };

        if !std::sync::Arc::ptr_eq(&self.x.lookups, &active.rt.lookups) {
            self.x.lookups = std::sync::Arc::clone(&active.rt.lookups);
        }
        if !std::sync::Arc::ptr_eq(&self.x.compressions, &active.rt.compressions) {
            self.x.compressions = std::sync::Arc::clone(&active.rt.compressions);
        }
        if let Err(status) = self.x.begin() {
            return self.page(status).await;
        }
        // ACME HTTP-01 is answered on plain listeners before any site, so a
        // certificate can be issued for a site that redirects to https.
        if !self.x.https()
            && matches!(self.x.req.method, Method::Get | Method::Head)
            && acme::http_answer(&self.x.path, &mut self.x.tmpl)
        {
            return self.send_text(200, None).await;
        }
        // The listener was removed by a swap after this connection was
        // accepted. Its socket is closed; close the connection too.
        let Some(listener) = active.rt.listener(self.x.listener) else {
            return false;
        };
        // nginx add_header Alt-Svc 'h3=":port"' for listen ... quic.
        if listener.http3 && self.x.tls.is_some() && !self.x.h3 && self.x.alt_svc.is_empty() {
            self.x.alt_svc.extend_from_slice(b"Alt-Svc: h3=\":");
            proxelo_http1::push_u64(&mut self.x.alt_svc, self.x.local.port().into());
            self.x.alt_svc.extend_from_slice(b"\"; ma=86400\r\n");
            self.x.reset_extra();
        }
        if let (Some(t), Some(tls), Some(host)) = (&listener.tls, &self.x.tls, self.x.host())
            && t.misdirected(&tls.server_name, host)
        {
            return self.page(421).await;
        }
        let site_index = match self.x.site(listener) {
            Ok(Some(site)) => site,
            Ok(None) => return self.page(404).await,
            Err(MatchError) => return self.page(500).await,
        };
        done.site = Some(site_index);
        let site = &active.rt.sites[site_index as usize];
        self.x.http = std::sync::Arc::clone(&site.http);
        if !self.x.is_sub() {
            self.x.local_replies = site.local_replies.clone();
            self.x.proxy_status = site.proxy_status.clone();
            self.x.envoy_failure_status = site.envoy_failure_status;
        }
        // For answers made before a route's rules apply.
        self.x.no_server = headers::clears_server(&site.response_headers, false);
        // nginx allow_connect: CONNECT over HTTP/1.1 to a server that
        // tunnels, without a body; HTTP/2 and HTTP/3 refuse it.
        if self.x.req.method == Method::Connect {
            self.x.req.keep_alive = false;
            if self.x.req.version != Version::Http11
                || self.x.h2
                || self.x.h3 && !self.x.hq
                || !site.allow_connect
            {
                return self.page(405).await;
            }
            if self.x.req.body != Body::None {
                return self.page(400).await;
            }
        }
        if !self.x.refused_upgrades.is_empty()
            && let Some(to) = self.upgrade_request()
        {
            let to = to.get(&self.x.head);
            let all = &self.x.refused_upgrades;
            if all.iter().any(|u| to.eq_ignore_ascii_case(u.as_bytes())) {
                return self.page(403).await;
            }
        }
        // ssl_verify_client: a missing or bad certificate answers 400,
        // which error pages see as 496 or 495, with the server's settings.
        if let Some(code) = self.x.tls.as_ref().and_then(|t| t.client_error()) {
            self.x.req.keep_alive = false;
            return self.page(code).await;
        }
        self.x.server_name.clear();
        self.x.server_name.extend_from_slice(&site.server_name);
        if site.redirect_https && !self.x.https() {
            return self.redirect_https().await;
        }
        if let Some(ri) = &site.real_ip {
            crate::access::real_ip(&mut self.x, ri);
        }
        // nginx client_body_early_read: the body is read before the server's
        // rewrites, against the server's client_max_body_size.
        if !matches!(self.body, BodyLeft::None) && self.early_read(site) {
            if let Body::Length(n) = self.x.req.body
                && n > self.x.http.max_body
            {
                self.x.req.keep_alive = false;
                return self.page(413).await;
            }
            match self.peek_body(self.x.http.max_body).await {
                // $request_body: nginx keeps a body past its buffer in a
                // file, and the variable is then empty.
                Ok(b) => {
                    self.x.early_body =
                        Some(b.filter(|b| b.len() <= SPOOL_MEM).unwrap_or_default());
                }
                Err(status) => return self.page(status).await,
            }
        }
        let mut phases = Phases::new(site, false);
        if let Some(r) = self.x.start {
            phases.named(r);
        }
        // As for the access phase, not again for subrequests.
        if !site.forward_auths.is_empty()
            && (!self.x.is_sub() || self.x.post)
            && let Err(status) = Box::pin(self.site_auth(active, site)).await
        {
            if self.x.denied {
                self.extra(&site.response_headers, status, None);
                return self.page(status).await;
            }
            phases.refused(status);
        }
        // client_max_body_size is checked once, against the first location
        // found (nginx's find_config phase); error_page redirects do not
        // check it again.
        let mut body_checked = false;
        let mut admission_checked = false;
        let mut arrival_logged = false;
        let mut image = None;
        let mut xslt = None;
        loop {
            // A handler that went on to an error page left its capture.
            if let Some(p) = image.take() {
                self.image_abort(p);
            }
            if let Some(p) = xslt.take() {
                self.xslt_abort(p);
            }
            let outcome = phases.run(&mut self.x);
            done.route = phases.route;
            if !self.x.is_sub() {
                self.x.event_logs.clear();
                for i in site_logs(site, done.route) {
                    let l = &active.rt.access_logs[i as usize];
                    if l.on_request && !arrival_logged {
                        log::write(
                            &active.logs,
                            &active.rt.access_logs,
                            i,
                            &mut self.x,
                            "start",
                        );
                    }
                    if l.on_upgrade || l.interval.is_some() {
                        let due = l.interval.map(|t| tokio::time::Instant::now() + t);
                        self.x.event_logs.push((i, due));
                    }
                }
                // An internal redirect is still the same request.
                arrival_logged = true;
            }
            if !admission_checked
                && !self.x.is_sub()
                && matches!(outcome, Outcome::Proxy(_) | Outcome::Pass(_))
            {
                // Error pages do not decide again.
                admission_checked = true;
                if let Some(z) = phases.route.and_then(|r| site.routes[r as usize].admission) {
                    if active.zones.turns_away(&active.rt, z) {
                        phases.mirrors.clear();
                        phases.refused(503);
                        continue;
                    }
                    self.x.admission = Some(z);
                }
            }
            self.x.shared_request.clear();
            self.x.shared_response.clear();
            if let Some(r) = phases.route {
                for b in &site.routes[r as usize].shared_bandwidths {
                    let s = active.zones.shared(&active.rt, b.zone);
                    if b.request {
                        self.x.shared_request.push(s.clone());
                    }
                    if b.response {
                        self.x.shared_response.push(s);
                    }
                }
            }
            if self.x.trace.is_none()
                && let Some(t) = tracer(site, phases.route)
            {
                let header = self.x.request_header(b"traceparent");
                let client = self.x.request_header(b"x-client-trace-id").is_some();
                let t = &active.rt.tracers[t as usize];
                self.x.trace = Some(crate::trace::Context::start(t, header, client));
            }
            if let Some(d) = phases.delay.take() {
                tokio::time::sleep(d).await;
            }
            // The route's core settings, for the body it reads and the
            // response it makes.
            let http = match phases.route {
                Some(r) => &site.routes[r as usize].http,
                None => &site.http,
            };
            if !std::sync::Arc::ptr_eq(&self.x.http, http) {
                self.x.http = std::sync::Arc::clone(http);
            }
            if !body_checked && phases.route.is_some() {
                body_checked = true;
                if let Body::Length(n) = self.x.req.body
                    && n > self.x.http.max_body
                {
                    phases.fail(413);
                    continue;
                }
                let r = phases.route.expect("checked") as usize;
                let list = &site.routes[r].decompressors;
                if !list.is_empty() && !self.x.is_sub() && self.decode_request(list).is_err() {
                    phases.fail(500);
                    continue;
                }
            }
            if !phases.mirrors.is_empty() {
                let due = std::mem::take(&mut phases.mirrors);
                if let Err(status) = self.mirror(site, &due).await {
                    return self.page(status).await;
                }
            }
            // userid runs for the main request only.
            if !self.x.is_sub() {
                crate::filter::userid_lines(&mut self.x);
                if !self.x.uid_lines.is_empty() {
                    self.x.reset_extra();
                }
            }
            let ops = match phases.route {
                Some(r) => &site.routes[r as usize].response_headers,
                None => &site.response_headers,
            };
            // image_filter holds the whole response back to rework it, as
            // the route found last (after error_page) says.
            image = self.image_begin(&outcome);
            // So does the XSLT filter, but for a body image_filter keeps.
            if image.is_none() {
                xslt = self.xslt_begin(&outcome);
            }
            let keep = match outcome {
                Outcome::Proxy(p) => {
                    // An error page made this a GET; its body is not sent on.
                    if self.x.as_get && self.pump_body(Sink::Drop).await.is_err() {
                        return false;
                    }
                    let route = &site.routes[phases.route.expect("proxy has a route") as usize];
                    let r = match &route.cache {
                        Some(c) => {
                            let o = crate::cache_serve::Origin::Proxy(&p);
                            Box::pin(self.proxy_cached(active, o, route, c)).await
                        }
                        None => self.proxy(active, &p, route).await,
                    };
                    match r {
                        Ok(keep) => keep,
                        Err(status) => {
                            phases.fail(status);
                            continue;
                        }
                    }
                }
                Outcome::Pass(_) => {
                    let route = &site.routes[phases.route.expect("pass has a route") as usize];
                    let r = match &route.action {
                        Action::Gateway(g) => match &route.cache {
                            Some(c) => {
                                let o = crate::cache_serve::Origin::Gateway(g);
                                Box::pin(self.proxy_cached(active, o, route, c)).await
                            }
                            None => self.gateway(active, g, route).await,
                        },
                        Action::Memcached(m) => self.memcached(active, m, route).await,
                        Action::Grpc(p) => self.grpc(active, p, route).await,
                        Action::Tunnel(p) => self.tunnel(active, p, route).await,
                        _ => unreachable!("pass outcomes come from these actions"),
                    };
                    match r {
                        Ok(keep) => keep,
                        Err(status) => {
                            phases.fail(status);
                            continue;
                        }
                    }
                }
                Outcome::Text(status) => {
                    let st = self.x.status(status);
                    self.extra(ops, st, None);
                    self.send_text(status, None).await
                }
                Outcome::StubStatus => {
                    self.x.tmpl.clear();
                    crate::metrics::status().render(&mut self.x.tmpl);
                    self.extra(ops, 200, None);
                    self.send_text(200, Some(b"text/plain")).await
                }
                Outcome::EmptyGif(not_modified) => self.send_empty_gif(ops, not_modified).await,
                Outcome::Redirect(status) => {
                    let st = self.x.status(status);
                    self.extra(ops, st, None);
                    self.send_redirect(status).await
                }
                Outcome::Page(status) => {
                    self.extra(ops, status, None);
                    self.page(status).await
                }
                Outcome::File(f, m, gz) => self.send_file(f, &m, gz, ops).await,
                Outcome::Directory => {
                    self.extra(ops, 301, None);
                    self.redirect_dir().await
                }
                Outcome::Autoindex(ai) => {
                    self.extra(ops, 200, None);
                    match self.send_autoindex(ai).await {
                        Ok(keep) => keep,
                        Err(status) => {
                            phases.fail(status);
                            continue;
                        }
                    }
                }
                Outcome::Dav => {
                    let route = &site.routes[phases.route.expect("dav has a route") as usize];
                    self.extra(ops, 204, None);
                    match self.dav(&route.action).await {
                        Ok(keep) => keep,
                        Err(status) => {
                            phases.fail(status);
                            continue;
                        }
                    }
                }
                Outcome::Flv(f, m, start) => self.send_flv(f, &m, start, ops).await,
                Outcome::Mp4(f, m, cut) => match *cut {
                    crate::mp4::Outcome::Cut(cut) => self.send_mp4(f, &m, cut, ops).await,
                    _ => self.send_file(f, &m, false, ops).await,
                },
                Outcome::Close => {
                    self.client.timed_out = true;
                    self.x.sent.status = 444;
                    false
                }
                // nginx skips the access phase for subrequests.
                Outcome::Access(r) if self.x.is_sub() && !self.x.post => {
                    phases.accessed(r, Ok(()));
                    continue;
                }
                Outcome::Access(r) => {
                    let result = self.access(active, site_index, r).await;
                    match result {
                        Err(status) if self.x.denied => {
                            self.extra(ops, status, None);
                            self.page(status).await
                        }
                        _ => {
                            phases.accessed(r, result);
                            continue;
                        }
                    }
                }
            };
            if let Some(p) = xslt.take() {
                match self.xslt_end(&active.xslt, p, keep).await {
                    Ok(keep) => return keep,
                    Err(status) => {
                        phases.fail(status);
                        continue;
                    }
                }
            }
            let Some(p) = image.take() else {
                // nginx ends the connection after a body a filter could not
                // take, whatever the response it got instead.
                return keep && !self.x.filter_close;
            };
            match self.image_end(p, keep).await {
                Ok(keep) => return keep,
                Err(status) => phases.fail(status),
            }
        }
    }

    /// Expands the configured response headers for `status`, for a
    /// response last modified at `modified` (seconds since the epoch).
    pub(crate) fn extra(&mut self, ops: &HeaderOps, status: u16, modified: Option<u64>) {
        headers::response(&mut self.x, ops, status, modified, |_| false);
    }

    /// [`extra`](Self::extra) for a stored response with the lines `head`.
    pub(crate) fn extra_stored(
        &mut self,
        ops: &HeaderOps,
        status: u16,
        modified: Option<u64>,
        head: &[u8],
    ) {
        headers::response(&mut self.x, ops, status, modified, |n| {
            crate::compress::head_value(head, n).is_some()
        });
    }

    /// Writes `out` and records what was sent, encoded when the response
    /// is to be compressed.
    pub(crate) async fn send(&mut self, keep: KeepAlive, status: u16, body: usize) -> KeepAlive {
        let (body, frame, filter_close) = self.filter_buffered(status, body).await;
        let head = self.out.len() - body;
        // Encode first: `&&` would skip it for responses that close anyway.
        let (close, encoded) = self.encode_buffered(status, body);
        // Trailers make the response chunked (nginx expect_trailers).
        if (frame || self.x.trailer_status != 0) && !encoded {
            self.frame_buffered(body);
        }
        let keep = keep && !close && !filter_close;
        self.x.sent.status = status;
        self.x.sent.bytes = self.out.len() as u64;
        self.x.sent.body_bytes = (self.out.len() - head.min(self.out.len())) as u64;
        self.respond(keep).await
    }

    /// Answers `status` with the body in `tmpl`.
    /// Sends `tmpl` as the body, typed `ctype` or else like a file of the
    /// URI.
    pub async fn send_text(&mut self, status: u16, ctype: Option<&[u8]>) -> KeepAlive {
        let status = self.x.status(status);
        let keep = self.x.keeps_alive();
        let out = &mut self.out;
        out.clear();
        reply::start(out, self.x.server_tokens(), status, b"");
        // A 204 has neither a body nor its headers.
        let empty = status == 204;
        if !empty && !self.x.tmpl.is_empty() {
            // nginx types the body by the URI's extension, like a file,
            // falling back to default_type.
            out.extend_from_slice(b"Content-Type: ");
            out.extend_from_slice(
                ctype.unwrap_or_else(|| reply::mime_for(&self.x.http, &self.x.path)),
            );
            out.extend_from_slice(b"\r\n");
        }
        if !empty {
            out.extend_from_slice(b"Content-Length: ");
            push_u64(out, self.x.tmpl.len() as u64);
            out.extend_from_slice(b"\r\n");
        }
        reply::connection(out, keep, &self.x.resp_extra, self.x.http.keepalive_header);
        out.extend_from_slice(b"\r\n");
        let mut body = 0;
        if !empty && self.x.req.method != Method::Head {
            out.extend_from_slice(&self.x.tmpl);
            body = self.x.tmpl.len();
        }
        let text = self.x.local_replies.is_some().then(|| self.x.tmpl.clone());
        let (status, body) = self.local_reply(status, body, text.as_deref());
        self.send(keep, status, body).await
    }

    /// Redirects to the Location in `tmpl`, made absolute with the request
    /// scheme, host and port when it is a path (nginx `absolute_redirect on`).
    async fn send_redirect(&mut self, status: u16) -> KeepAlive {
        let status = self.x.status(status);
        // nginx refreshes to the Location as given, before it is made
        // absolute.
        if self.refreshes(status) {
            let location = std::mem::take(&mut self.x.tmpl);
            let r = self.send_refresh(&location).await;
            return r;
        }
        let keep = self.x.keeps_alive() && keeps_alive(status);
        let out = &mut self.out;
        out.clear();
        reply::start(out, self.x.server_tokens(), status, b"");
        out.extend_from_slice(b"Location: ");
        if self.x.tmpl.starts_with(b"/") {
            reply::push_location_origin(out, &self.x);
        }
        reply::push_header_value(out, &self.x.tmpl);
        out.extend_from_slice(b"\r\n");
        let head = self.x.req.method == Method::Head;
        reply::page(out, &self.x, status, keep, head, &self.x.resp_extra);
        let body = body_len(out);
        let (status, body) = self.local_reply(status, body, None);
        self.send(keep, status, body).await
    }

    /// 301 to the same URI over https on the default port, like the nginx
    /// idiom `return 301 https://$host$request_uri`.
    async fn redirect_https(&mut self) -> KeepAlive {
        let keep = self.x.keeps_alive();
        let mut location = b"https://".to_vec();
        if self.x.host.is_empty() {
            let _ = std::io::Write::write_fmt(&mut location, format_args!("{}", self.x.local.ip()));
        } else {
            location.extend_from_slice(&self.x.host);
        }
        location.extend_from_slice(self.x.req.target.get(&self.x.head));
        if self.refreshes(301) {
            return self.send_refresh(&location).await;
        }
        let out = &mut self.out;
        out.clear();
        reply::start(out, self.x.server_tokens(), 301, b"");
        out.extend_from_slice(b"Location: ");
        out.extend_from_slice(&location);
        out.extend_from_slice(b"\r\n");
        let head = self.x.req.method == Method::Head;
        reply::page(out, &self.x, 301, keep, head, b"");
        let body = body_len(out);
        let (status, body) = self.local_reply(301, body, None);
        self.send(keep, status, body).await
    }

    /// Reads the rest of the request body. With `up` the bytes are forwarded
    /// as framed and `client_max_body_size` applies; without it they are
    /// discarded.
    pub async fn pump_body(&mut self, sink: Sink<'_>) -> Result<(), Fail> {
        let mut spool = std::mem::take(&mut self.x.spool);
        let r = self.pump_body_into(sink, &mut spool).await;
        self.x.spool = spool;
        r
    }

    async fn pump_body_into(&mut self, mut sink: Sink<'_>, spool: &mut Spool) -> Result<(), Fail> {
        loop {
            if matches!(self.body, BodyLeft::None) {
                return Ok(());
            }
            if self.buf.end == 0 {
                let mut limit = self.x.http.body_timeout;
                let mut last = false;
                if let Some(t) = self.head.request_timeout {
                    let left = t.saturating_sub(self.x.started.elapsed());
                    // Also with data there: one that never pauses is late too.
                    if left.is_zero() {
                        return Err(Fail::Late);
                    }
                    last = left < limit;
                    limit = limit.min(left);
                }
                match crate::io::timed(
                    limit,
                    self.buf
                        .fill(&mut self.client, self.head.buffer_size, self.head.max_size),
                )
                .await
                {
                    Ok(Ok(n)) if n > 0 => {}
                    Err(_) if last => return Err(Fail::Late),
                    Err(_) => {
                        // client_body_timeout.
                        self.client.timed_out = true;
                        return Err(Fail::Client);
                    }
                    _ => return Err(Fail::Client),
                }
            }
            if !matches!(sink, Sink::Drop)
                && let Some(d) = self.decode.take()
            {
                Box::pin(self.pump_decoded(d, &mut sink, spool)).await?;
                continue;
            }
            if !matches!(sink, Sink::Drop)
                && let Some(s) = self.streaming.take()
            {
                Box::pin(self.pump_streamed(s, &mut sink, spool)).await?;
                continue;
            }
            let (take, bytes, done) = match &mut self.body {
                BodyLeft::None => unreachable!(),
                BodyLeft::Length(n) => {
                    let take = (*n).min(self.buf.end as u64);
                    *n -= take;
                    (take as usize, take, *n == 0)
                }
                BodyLeft::Chunked(dec, total) => {
                    let mut data = 0;
                    let filled = &self.buf.data[..self.buf.end];
                    let keep = matches!(sink, Sink::Collect(..));
                    let trailer = &mut self.x.body_trailer;
                    let take = dec
                        .advance_full(
                            filled,
                            |r| {
                                data += r.len() as u64;
                                match &mut sink {
                                    Sink::Collect(v, _) => v.extend_from_slice(&filled[r]),
                                    Sink::Spool => spool.push(&filled[r]),
                                    Sink::Gateway(..) => self.gw_buf.extend_from_slice(&filled[r]),
                                    _ => {}
                                }
                            },
                            |c| {
                                if keep {
                                    trailer.push(c);
                                }
                            },
                        )
                        .map_err(|_| Fail::BadBody)?;
                    if trailer.len() > crate::decompress::TRAILER_MAX {
                        return Err(Fail::BadBody);
                    }
                    *total += data;
                    let max = match sink {
                        Sink::Drop => u64::MAX,
                        Sink::Collect(_, max) => max.min(self.x.http.max_body),
                        _ => self.x.http.max_body,
                    };
                    if *total > max {
                        return Err(Fail::TooLarge);
                    }
                    (take, data, dec.is_done())
                }
            };
            self.x.body_received += bytes;
            if !matches!(sink, Sink::Drop) {
                crate::limits::draw(&self.x.shared_request, bytes).await;
            }
            match &mut sink {
                Sink::Drop => {}
                Sink::Upstream(u, t) => {
                    write_timeout(*u, &self.buf.data[..take], *t)
                        .await
                        .map_err(upstream_fail)?;
                }
                Sink::Collect(v, _) => {
                    if matches!(self.body, BodyLeft::Length(_)) {
                        v.extend_from_slice(&self.buf.data[..take]);
                    }
                }
                Sink::Spool => {
                    if matches!(self.body, BodyLeft::Length(_)) {
                        spool.push(&self.buf.data[..take]);
                    }
                }
                Sink::Gateway(s, t, fcgi) => {
                    if matches!(self.body, BodyLeft::Length(_)) {
                        self.gw_buf.extend_from_slice(&self.buf.data[..take]);
                    }
                    self.gateway_send(s, *t, *fcgi).await?;
                }
            }
            self.buf.consume(take);
            if done {
                self.body = BodyLeft::None;
            }
        }
    }

    /// Sends the request body bytes in `gw_buf` to a gateway.
    pub(crate) async fn gateway_send(
        &mut self,
        s: &mut crate::upstream::UpStream,
        t: Duration,
        fcgi: bool,
    ) -> Result<(), Fail> {
        let data = std::mem::take(&mut self.gw_buf);
        let r = if data.is_empty() {
            Ok(())
        } else if fcgi {
            let mut framed = std::mem::take(&mut self.gw_body);
            framed.clear();
            crate::gateway::fcgi_stdin(&mut framed, &data);
            let r = write_timeout(s, &framed, t).await;
            self.gw_body = framed;
            r
        } else {
            write_timeout(s, &data, t).await
        };
        self.gw_buf = data;
        self.gw_buf.clear();
        r.map_err(upstream_fail)
    }

    /// Writes `out` after draining the request body, so the connection is at
    /// the next request when `keep` holds.
    pub async fn respond(&mut self, keep: KeepAlive) -> KeepAlive {
        if keep && !self.discard_body().await {
            return false;
        }
        self.client
            .send(&self.out, self.x.http.flush_timeout)
            .await
            .is_ok()
            && keep
    }

    /// Reads and drops the rest of the request body before a response that
    /// keeps the connection; false when the response must not go out. A
    /// closed client gets nothing; a body that does not parse gets nginx's
    /// (ngx_http_discard_request_body) 400 instead, or the error page being
    /// sent made again to close the connection.
    pub(crate) async fn discard_body(&mut self) -> bool {
        match self.pump_body(Sink::Drop).await {
            Ok(()) => true,
            Err(f @ (Fail::BadBody | Fail::Late)) => {
                self.x.req.keep_alive = false;
                let status = match f.client_status() {
                    Some(s) if !self.x.paged => s,
                    _ if self.x.local_from != 0 => self.x.local_from,
                    _ => self.x.sent.status,
                };
                Box::pin(self.page(status)).await;
                false
            }
            Err(_) => false,
        }
    }

    pub async fn page(&mut self, status: u16) -> KeepAlive {
        let status = self.x.failure_status(status);
        self.x.paged = true;
        let keep =
            self.x.keeps_alive() && (keeps_alive(status) || status == 400 && self.x.keep_invalid);
        self.out.clear();
        // 495 and 496 are nginx's internal codes; the client sees 400.
        let wire = if matches!(status, 495 | 496) {
            400
        } else {
            status
        };
        reply::start(&mut self.out, self.x.server_tokens(), wire, b"");
        // The access phase's challenge, or the cookies and Location of a
        // sign-in redirect, or the Location of a rewritten target.
        if matches!(status, 401 | 302 | 307) {
            self.out.extend_from_slice(&self.x.auth_header);
        }
        // An over-limit answer of the global rate limit service.
        self.out.extend_from_slice(&self.x.rate_headers);
        let head = self.x.req.method == Method::Head;
        // A filter's response, as it is: also one without a body.
        if self.wasm_local.is_some()
            && let Some(body) = self.wasm_local_head(wire)
        {
            // These have no body, and a 204 no length either.
            let head = head || matches!(wire, 204 | 304);
            if !matches!(wire, 204 | 304) {
                self.out.extend_from_slice(b"Content-Length: ");
                push_u64(&mut self.out, body.len() as u64);
                self.out.extend_from_slice(b"\r\n");
            }
            reply::connection(
                &mut self.out,
                keep,
                &self.x.resp_extra,
                self.x.http.keepalive_header,
            );
            self.out.extend_from_slice(b"\r\n");
            let n = if head { 0 } else { body.len() };
            if !head {
                self.out.extend_from_slice(&body);
            }
            let (wire, n) = self.local_reply(wire, n, Some(&body));
            return self.send(keep, wire, n).await;
        }
        reply::page(
            &mut self.out,
            &self.x,
            status,
            keep,
            head,
            &self.x.resp_extra,
        );
        let body = body_len(&self.out);
        let (wire, body) = self.local_reply(wire, body, None);
        self.send(keep, wire, body).await
    }
}
