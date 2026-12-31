//! `proxy_pass` to an upstream over HTTP/1.1 with keepalive connections.

use std::time::{Duration, Instant};

use proxelo_http1::{
    Body, ChunkedDecoder, HeaderKind, Method, Response, Version, parse_response, push_hex,
};
use proxelo_snapshot::{
    Balancing, BodyInFile, Proxy, ProxyEdits, Route, Sticky, TargetAddr, TimeMetric,
};
use tokio::io::AsyncRead;

use crate::conn::{BodyLeft, Conn, Fail, KeepAlive, upstream_fail};
use crate::exchange::Exchange;
use crate::io::write_timeout;
use crate::proxy_status::Failure;
use crate::upstream::{Choice, Conn as UpConn, ConnectError, Place, State, UpStream, push_host};
use crate::{Active, compress, headers, reply};

/// `proxy_buffer_size`: the upstream response head must fit.
pub(crate) const HEAD_BUF: usize = 16 * 1024;
/// Upstream body bytes read per client write.
const BODY_BUF: usize = 64 * 1024;

/// How the response body is framed toward the client.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    None,
    Length(u64),
    /// Chunked both ways; forwarded as is.
    Chunked,
    /// Chunked upstream, HTTP/1.0 client: framing removed, close at end.
    Dechunk,
    /// Upstream body ends at close, HTTP/1.1 client: chunked framing added.
    Encode,
    /// Upstream body ends at close, HTTP/1.0 client: close at end too.
    Raw,
}

pub(crate) fn idempotent(m: Method) -> bool {
    !matches!(
        m,
        Method::Post | Method::Patch | Method::Connect | Method::Other
    )
}

pub(crate) async fn read<S: AsyncRead + Unpin>(
    s: &mut S,
    buf: &mut crate::buf::Buf,
    max: usize,
    t: Duration,
) -> Result<usize, Fail> {
    match crate::io::timed(t, buf.fill(s, HEAD_BUF, max)).await {
        Ok(Ok(n)) => Ok(n),
        Ok(Err(e)) => Err(upstream_fail(e)),
        Err(_) => Err(Fail::UpstreamTimeout),
    }
}

/// Reads the final response head from `s` into `buf`, skipping interim
/// responses; `buf` comes back with it.
async fn final_head<S: AsyncRead + Unpin>(
    s: &mut S,
    mut buf: crate::buf::Buf,
    head: bool,
    t: Duration,
) -> (Result<Response, Fail>, crate::buf::Buf) {
    let mut resp = Response::default();
    loop {
        if buf.end > 0 {
            match parse_response(buf.filled(), head, &mut resp) {
                Err(_) => return (Err(Fail::Upstream), buf),
                // No upgrade was asked for.
                Ok(true) if resp.status == 101 => return (Err(Fail::Upstream), buf),
                Ok(true) if resp.status >= 200 => return (Ok(resp), buf),
                Ok(true) => {
                    buf.consume(resp.head_len);
                    continue;
                }
                Ok(false) => {}
            }
        }
        if buf.end >= HEAD_BUF {
            return (Err(Fail::Upstream), buf);
        }
        match read(s, &mut buf, HEAD_BUF, t).await {
            Ok(0) => return (Err(Fail::Upstream), buf),
            Ok(_) => {}
            Err(f) => return (Err(f), buf),
        }
    }
}

/// An attempt that got a response head the route wants to retry on.
struct Retry;

/// A coder chosen before the head is written, built when the body starts.
enum PendingCoder {
    /// The encoding and the index of its settings in `x.compressions`.
    Encode(proxelo_snapshot::Encoding, u32),
    Decode(proxelo_snapshot::Encoding),
}

impl PendingCoder {
    fn token(&self) -> &'static [u8] {
        match self {
            Self::Encode(e, _) => e.token(),
            Self::Decode(_) => b"",
        }
    }

    fn into_coder(self, all: &[proxelo_snapshot::Compression]) -> std::io::Result<compress::Coder> {
        match self {
            Self::Encode(e, i) => compress::Coder::new(e, &all[i as usize]),
            Self::Decode(e) => compress::Coder::decode(e),
        }
    }
}

/// Puts the key of `up`'s hash methods in `x.tmpl`; empty for the others.
pub(crate) fn balancing_key(x: &mut Exchange, up: &proxelo_snapshot::Upstream) {
    x.tmpl.clear();
    match up.balancing {
        Balancing::IpHash => match x.peer.ip() {
            std::net::IpAddr::V4(a) => x.tmpl.extend_from_slice(&a.octets()[..3]),
            std::net::IpAddr::V6(a) => x.tmpl.extend_from_slice(&a.octets()),
        },
        Balancing::Hash | Balancing::HashConsistent => crate::vars::expand(x, &up.hash_key),
        _ => {}
    }
}

impl Conn {
    /// Proxies the request. `Err` carries the 502 or 504 to answer, which an
    /// error page may replace.
    pub async fn proxy(
        &mut self,
        active: &Active,
        p: &Proxy,
        route: &Route,
    ) -> Result<KeepAlive, u16> {
        let edits = route.edits.as_deref();
        let client_body = self.x.req.body != Body::None
            && !self.x.as_get
            && !edits.is_some_and(ProxyEdits::replaces_body);
        // nginx proxy_request_buffering on: the body is read in full first,
        // so a slow client holds no upstream connection and a retry can
        // send it again.
        if client_body
            && !p.stream_body
            && !self.forwards_expect(edits)
            && let Some(keep) = self.spool_body().await
        {
            return Ok(keep);
        }
        // nginx client_body_in_file_only names a file for an empty body too.
        if !client_body && self.x.http.body_in_file != BodyInFile::Off {
            self.x.spool.clear();
            self.x
                .spool
                .begin_named(self.x.http.body_in_file == BodyInFile::Clean);
        }
        self.x.unbuffered = p.unbuffered;
        self.x.ignore_abort = p.ignore_client_abort;
        self.x.pass_trailers = p.pass_trailers;
        // Not while proxy_store saves the response.
        self.x.force_ranges = p.force_ranges && !stores(route);
        // After the request went out, a retry is only safe when it can be
        // replayed: a body that is spooled or not sent, and a method that
        // tolerates repetition, unless the route allows non_idempotent.
        let replayable = (!client_body || self.x.spool.active)
            && (p.next.non_idempotent || idempotent(self.x.req.method));
        // nginx resolves a target with variables once the body is read.
        let (upstream, ups) =
            crate::dynamic::upstream(active, &mut self.x, p.upstream, p.target.as_deref(), true)
                .await?;
        self.x.failure = None;
        let _admitted = ups.admit().map_err(|(status, why)| {
            self.x.failure = why;
            status
        })?;
        let started = Instant::now();
        let mut choice = Choice {
            prefer: self.sticky(active, upstream),
            ..Default::default()
        };
        // The key of the hash methods, in `tmpl`.
        self.balancing_key(active, upstream);
        let mut queue_deadline = None;
        let mut tries = 0u32;
        let mut status = 502;
        let upgrade = self.upgrade_request();
        loop {
            if p.tries != 0 && tries >= p.tries
                || tries > 0 && crate::upstream::next_expired(p.next_timeout, started)
            {
                break;
            }
            if tries > 0 {
                match crate::upstream::retry(p, &ups, &mut choice, tries, self.x.started).await {
                    Ok(()) => {}
                    Err(None) => break,
                    Err(Some(st)) => {
                        self.x.failure = Some(Failure::Timeout);
                        status = st;
                        break;
                    }
                }
            }
            let Some(mut picked) = ups.pick(&mut choice, &self.x.tmpl) else {
                // Every target that could take it is at max_conns: wait in
                // the queue (nginx queue), then pick again.
                if ups.full(choice.tried) {
                    let deadline = *queue_deadline.get_or_insert_with(|| ups.queue_deadline());
                    if ups.wait(Some(deadline)).await {
                        continue;
                    }
                    self.x.failure = Some(Failure::Overflow);
                }
                self.x.failure.get_or_insert(Failure::NoTarget);
                break;
            };
            let deadline = crate::upstream::deadline(p, self.x.started);
            if deadline.is_some_and(|d| d <= Instant::now()) {
                self.x.failure = Some(Failure::Timeout);
                status = 504;
                break;
            }
            tries += 1;
            let i = picked.index;
            let pool = &ups.pools()[i];
            self.x.sent.upstream_addr = Some(pool.addr.clone());
            let connect = Instant::now();
            let client = ups.client(&self.x);
            let Ok(idle) = ups.idle(i, client, deadline).await else {
                self.x.failure = Some(Failure::Overflow);
                status = 503;
                break;
            };
            let mut up = match idle {
                Place::Ready(c) => c,
                Place::Open(slot) => match ups
                    .connect(
                        slot,
                        client,
                        p.connect_timeout,
                        crate::edits::bind(&mut self.x, route.edits.as_deref()),
                        p.socket_keepalive,
                        p.socket,
                    )
                    .await
                {
                    Ok(s) => UpConn {
                        stream: s,
                        client,
                        used: 0,
                        opened: Instant::now(),
                    },
                    // Nothing was sent, so any request may move on.
                    Err(ConnectError::Failed) => {
                        self.x.failure = Some(Failure::Connect);
                        ups.errored(i);
                        active.metrics.upstream_failure(upstream, i);
                        status = 502;
                        if !p.next.error {
                            break;
                        }
                        continue;
                    }
                    Err(ConnectError::TimedOut) => {
                        self.x.failure = Some(Failure::ConnectTimeout);
                        ups.errored(i);
                        active.metrics.upstream_failure(upstream, i);
                        status = 504;
                        if !p.next.timeout {
                            break;
                        }
                        continue;
                    }
                },
            };
            let reused = up.used > 0;
            self.x.sent.upstream_connect = Some(connect.elapsed().as_secs_f64());
            // A target with variables sends its own host, as nginx
            // $proxy_host.
            let host = match &p.target {
                Some(_) => String::from_utf8_lossy(&self.x.proxy_host)
                    .into_owned()
                    .into(),
                None => std::borrow::Cow::Borrowed(&*ups.host),
            };
            let head = self.upstream_head(&pool.addr, &host, ups.keepalive, upgrade, route);
            let last = !replayable
                || !ups.can_retry(p, choice.tried)
                || (p.tries != 0 && tries >= p.tries);
            // Hedging: the first try of a request without a body goes to
            // a second target too when its answer is slow.
            let hedge = p.hedge.filter(|_| {
                tries == 1 && replayable && !client_body && upgrade.is_none() && ups.len() > 1
            });
            let exchanged = match hedge {
                Some(delay) => {
                    let h = crate::upstream::until(
                        deadline,
                        self.hedged(&ups, &mut choice, i, &mut up, p, route, &host, head, delay),
                    )
                    .await;
                    // The hedge answered first: it is this try's target.
                    h.map(|(r, won)| {
                        if let Some((hp, hc)) = won {
                            picked = hp;
                            up = hc;
                        }
                        r.and_then(|()| {
                            let last =
                                last || crate::upstream::next_expired(p.next_timeout, started);
                            if !last && p.next.on_status(self.resp.status) {
                                Err(Ok(Retry))
                            } else {
                                Ok(())
                            }
                        })
                    })
                }
                None => {
                    crate::upstream::until(
                        deadline,
                        self.exchange(
                            &mut up.stream,
                            p,
                            route.edits.as_deref(),
                            head,
                            last,
                            started,
                        ),
                    )
                    .await
                }
            };
            let i = picked.index;
            let pool = &ups.pools()[i];
            self.x.sent.upstream_addr = Some(pool.addr.clone());
            // The deadline is the request's, not the target's fault: no
            // failure counts against it, and no other target is tried.
            let Some(exchanged) = exchanged else {
                self.x.req.keep_alive = false;
                self.x.failure = Some(Failure::Timeout);
                return Err(504);
            };
            match exchanged {
                Ok(()) => {
                    self.x.failure = None;
                    let st = self.resp.status;
                    self.x.sent.upstream_status = st;
                    self.x.sent.upstream_header = Some(connect.elapsed().as_secs_f64());
                    let failure = p.next.on_status(st) && !matches!(st, 403 | 404);
                    ups.outcome(i, crate::upstream::Outcome::Status(st));
                    if failure {
                        ups.failed(i);
                    } else {
                        ups.succeeded(i);
                        picked.reached(TimeMetric::Header);
                    }
                    self.keep_up_head();
                    self.sticky_learn(active, upstream, i, true);
                    if self.intercepts(p, route, st) {
                        self.sticky_learn(active, upstream, i, false);
                        active
                            .metrics
                            .upstream_response(upstream, i, st, started.elapsed());
                        return Err(st);
                    }
                    self.sticky_cookie(active, upstream, i);
                    if st == 101 {
                        self.x.sent.upstream_response = Some(connect.elapsed().as_secs_f64());
                        active
                            .metrics
                            .upstream_response(upstream, i, st, started.elapsed());
                        self.sticky_learn(active, upstream, i, false);
                        self.upgraded(&mut up.stream, p, route, &mut picked).await;
                        return Ok(false);
                    }
                    up.used += 1;
                    let keep_up = ups.keepalive
                        && up.used < ups.keepalive_requests
                        && up.opened.elapsed() < ups.keepalive_time;
                    let (relay, quiet) = match (route.cache.as_deref(), self.fill.as_deref()) {
                        (Some(c), Some(f)) => {
                            let silent = f.silent;
                            (self.cache_head(c, route), silent)
                        }
                        _ => (true, false),
                    };
                    if !relay {
                        self.sticky_learn(active, upstream, i, false);
                        // A stored entry answers; the upstream body is left.
                        self.x.sent.upstream_response = Some(connect.elapsed().as_secs_f64());
                        active
                            .metrics
                            .upstream_response(upstream, i, st, started.elapsed());
                        return Ok(self.x.keeps_alive());
                    }
                    let relayed = if quiet {
                        crate::upstream::until(
                            deadline,
                            self.body_store(&mut up.stream, p.read_timeout),
                        )
                        .await
                        .map(|r| (self.x.keeps_alive(), r))
                    } else {
                        self.pace_upstream(p.limit_rate);
                        let r = crate::upstream::until(
                            deadline,
                            self.relay(&mut up.stream, route, p.read_timeout),
                        )
                        .await;
                        self.pace_upstream(0);
                        r
                    };
                    // Past the deadline: a 504 while nothing went to the
                    // client, else the response is cut off.
                    let Some((keep, complete)) = relayed else {
                        self.x.cut_short = true;
                        if self.x.sent.bytes == 0 {
                            self.x.req.keep_alive = false;
                            self.x.failure = Some(Failure::Timeout);
                            return Err(504);
                        }
                        return Ok(false);
                    };
                    self.x.cut_short = !complete;
                    if complete && self.resp.keep_alive && keep_up && self.ubuf.end == 0 {
                        pool.put(up);
                    }
                    if complete && !failure {
                        picked.reached(TimeMetric::LastByte);
                    }
                    let took = started.elapsed();
                    self.x.sent.upstream_response = Some(connect.elapsed().as_secs_f64());
                    active.metrics.upstream_response(upstream, i, st, took);
                    self.sticky_learn(active, upstream, i, false);
                    return Ok(keep);
                }
                Err(Ok(Retry)) => {
                    // A status listed in next_upstream: try the next target.
                    self.x.failure = None;
                    let st = self.resp.status;
                    ups.outcome(i, crate::upstream::Outcome::Status(st));
                    if !matches!(st, 403 | 404) {
                        ups.failed(i);
                    }
                    active
                        .metrics
                        .upstream_response(upstream, i, st, connect.elapsed());
                    self.x.sent.upstream_status = st;
                    status = 502;
                }
                Err(Err(Fail::Client)) => return Ok(false),
                Err(Err(f)) => {
                    if let Some(s) = f.client_status() {
                        self.x.req.keep_alive = false;
                        return Ok(self.page(s).await);
                    }
                    let timed_out = matches!(f, Fail::UpstreamTimeout);
                    status = if timed_out { 504 } else { 502 };
                    self.x.failure = Some(Failure::exchanging(status));
                    // A pooled connection the upstream closed while idle says
                    // nothing about the target; allow it again on a fresh one.
                    // It may also have closed after it acted on the request,
                    // so only one that can be replayed goes again.
                    if reused && replayable && matches!(f, Fail::Upstream) {
                        if i < 64 {
                            choice.tried &= !(1 << i);
                        }
                        tries -= 1;
                        continue;
                    }
                    ups.errored(i);
                    active.metrics.upstream_failure(upstream, i);
                    let allowed = if timed_out {
                        p.next.timeout
                    } else {
                        p.next.error
                    };
                    if !replayable || !allowed {
                        break;
                    }
                }
            }
        }
        if !matches!(self.body, BodyLeft::None) {
            // Part of the body went to a failed upstream; what is left cannot
            // be told apart from a next request.
            self.x.req.keep_alive = false;
        }
        Err(status)
    }

    /// The range nginx proxy_force_ranges answers for a body of `len` bytes:
    /// `None` without a usable Range (the whole body), `Some(None)` for 416,
    /// otherwise the one range. Several ranges answer the whole body, as
    /// nginx's single_range does.
    fn forced_range(&self, len: u64) -> Option<Option<crate::range::Span>> {
        use crate::range::Answer;
        if self.x.http.max_ranges == Some(0) {
            return None;
        }
        let v = self.x.main_header(b"range")?;
        if !self.upstream_if_range() {
            return None;
        }
        let r = crate::range::parse(v, len, Some(1));
        match r.answer {
            Answer::Whole => None,
            Answer::Unsatisfiable => Some(None),
            Answer::Partial => Some(r.parts().first().copied()),
        }
    }

    /// nginx If-Range against the upstream response: a quoted value must
    /// equal its ETag, a date its Last-Modified.
    fn upstream_if_range(&self) -> bool {
        let Some(want) = self.x.main_header(b"if-range") else {
            return true;
        };
        let data = &self.ubuf.data;
        let get = |n: &[u8]| {
            self.resp
                .headers
                .iter()
                .find(|h| h.name.get(data).eq_ignore_ascii_case(n))
                .map(|h| h.value.get(data))
        };
        if want.len() >= 2 && want.ends_with(b"\"") {
            get(b"etag") == Some(want)
        } else {
            get(b"last-modified") == Some(want)
        }
    }

    /// 416 for a range of a proxied response of `len` bytes, with the
    /// `kept` header lines of that response.
    pub(crate) async fn unsatisfiable_kept(
        &mut self,
        len: u64,
        kept: &[u8],
        keep: KeepAlive,
    ) -> KeepAlive {
        let out = &mut self.out;
        out.clear();
        reply::start(out, self.x.server_tokens(), 416, b"");
        out.extend_from_slice(kept);
        out.extend_from_slice(b"Content-Range: bytes */");
        proxelo_http1::push_u64(out, len);
        out.extend_from_slice(b"\r\n");
        let head = self.x.req.method == Method::Head;
        reply::page(out, &self.x, 416, keep, head, &self.x.resp_extra);
        self.x.sent.status = 416;
        self.x.sent.bytes = out.len() as u64;
        self.respond(keep).await
    }

    /// Sends bytes `span` of an upstream body of `Mode::Length`, reading the
    /// rest so the upstream connection stays at a message boundary.
    async fn body_window<S: AsyncRead + Unpin>(
        &mut self,
        up: &mut S,
        mode: Mode,
        t: Duration,
        span: crate::range::Span,
    ) -> Result<bool, ()> {
        let Mode::Length(len) = mode else {
            return Err(());
        };
        let mut at = 0u64;
        loop {
            let take = (len - at).min(self.ubuf.end as u64) as usize;
            let (from, to) = (at.max(span.start), (at + take as u64).min(span.end));
            if from < to {
                let (a, b) = ((from - at) as usize, (to - at) as usize);
                self.out.extend_from_slice(&self.ubuf.data[a..b]);
            }
            if let Some(f) = &mut self.fill {
                f.tee(&self.ubuf.data[..take]);
            }
            self.ubuf.consume(take);
            at += take as u64;
            if at >= span.end
                || self.out.len() >= BODY_BUF
                || self.x.unbuffered && !self.out.is_empty()
            {
                self.flush().await?;
            }
            if at == len {
                return Ok(true);
            }
            match self.read_upstream(up, BODY_BUF, t).await {
                Ok(0) | Err(_) => return Err(()),
                Ok(_) => {}
            }
        }
    }

    /// Reads the request body into `x.spool`. `Some` when the request was
    /// answered instead: 400 for a bad chunked body, 413 past
    /// client_max_body_size, 500 when the temporary file fails.
    async fn spool_body(&mut self) -> Option<KeepAlive> {
        self.x.spool.clear();
        match self.x.http.body_in_file {
            BodyInFile::Off => {}
            BodyInFile::On => self.x.spool.begin_named(false),
            BodyInFile::Clean => self.x.spool.begin_named(true),
        }
        if self.x.req.expect_continue && !matches!(self.body, BodyLeft::None) && self.buf.end == 0 {
            if self
                .client
                .send(b"HTTP/1.1 100 Continue\r\n\r\n", self.x.http.body_timeout)
                .await
                .is_err()
            {
                return Some(false);
            }
            self.x.req.expect_continue = false;
        }
        let r = self.pump_body(crate::conn::Sink::Spool).await;
        self.x.spool.active = true;
        if matches!(self.x.req.body, Body::Chunked) {
            self.x.body_len = Some(self.x.spool.len);
        }
        let status = match r {
            Ok(()) if self.x.spool.failed => 500,
            Ok(()) => return None,
            Err(f) => match f.client_status() {
                Some(s) => s,
                None => return Some(false),
            },
        };
        self.x.req.keep_alive = false;
        Some(self.page(status).await)
    }

    /// Whether the upstream is to answer the request's
    /// `Expect: 100-continue`: its body is still to come, and goes on.
    fn forwards_expect(&self, edits: Option<&ProxyEdits>) -> bool {
        self.x.forward_expect
            && self.x.req.expect_continue
            && !self.x.as_get
            && !self.x.spool.active
            && !matches!(self.body, BodyLeft::None)
            && self.buf.end == 0
            && !edits.is_some_and(ProxyEdits::replaces_body)
    }

    /// Waits until the upstream asks for the body, which the client is then
    /// told, or the client sends it unasked. True when the upstream answered
    /// instead; the answer is in `ubuf`.
    async fn await_continue(
        &mut self,
        up: &mut UpStream,
        p: &Proxy,
        edits: Option<&ProxyEdits>,
    ) -> Result<bool, Fail> {
        loop {
            if self.ubuf.end > 0
                && parse_response(self.ubuf.filled(), false, &mut self.resp)
                    .map_err(|_| Fail::Upstream)?
            {
                if self.resp.status >= 200 || self.resp.status == 101 {
                    return Ok(true);
                }
                if self.resp.status != 100 {
                    if self.resp.status == 103 {
                        self.early_hints(edits).await.map_err(|()| Fail::Client)?;
                    }
                    self.ubuf.consume(self.resp.head_len);
                    continue;
                }
                self.ubuf.consume(self.resp.head_len);
                self.client
                    .send(b"HTTP/1.1 100 Continue\r\n\r\n", self.x.http.send_timeout)
                    .await
                    .map_err(|_| Fail::Client)?;
                return Ok(false);
            }
            if self.ubuf.end >= HEAD_BUF {
                return Err(Fail::Upstream);
            }
            let size = self.head.buffer_size;
            tokio::select! {
                n = read(up, &mut self.ubuf, HEAD_BUF, p.read_timeout) => {
                    if n? == 0 {
                        return Err(Fail::Upstream);
                    }
                }
                n = self.buf.fill(&mut self.client, size, size) => {
                    return match n {
                        Ok(n) if n > 0 => Ok(false),
                        _ => Err(Fail::Client),
                    };
                }
            }
        }
    }

    /// Sends the request in `out` and the client's body. True when the
    /// upstream answered before it was sent the body.
    async fn send_request(
        &mut self,
        up: &mut UpStream,
        p: &Proxy,
        edits: Option<&ProxyEdits>,
    ) -> Result<bool, Fail> {
        write_timeout(up, &self.out, p.send_timeout)
            .await
            .map_err(upstream_fail)?;
        if self.forwards_expect(edits) {
            if self.await_continue(up, p, edits).await? {
                return Ok(true);
            }
            self.x.req.expect_continue = false;
        } else if self.x.req.expect_continue
            && !matches!(self.body, BodyLeft::None)
            && self.buf.end == 0
        {
            self.client
                .send(b"HTTP/1.1 100 Continue\r\n\r\n", self.x.http.send_timeout)
                .await
                .map_err(|_| Fail::Client)?;
            self.x.req.expect_continue = false;
        }
        if self.x.spool.active {
            self.send_spool(up, p.send_timeout).await?;
        } else {
            // A body the route replaces is read and dropped.
            let sink = if edits.is_some_and(ProxyEdits::replaces_body) {
                crate::conn::Sink::Drop
            } else {
                crate::conn::Sink::Upstream(up, p.send_timeout)
            };
            self.pump_body(sink).await?;
        }
        Ok(false)
    }

    /// Sends the spooled request body.
    async fn send_spool(&mut self, up: &mut UpStream, t: Duration) -> Result<(), Fail> {
        use std::io::{Read as _, Seek as _};
        write_timeout(up, &self.x.spool.mem, t)
            .await
            .map_err(upstream_fail)?;
        let Some(mut f) = self.x.spool.file.take() else {
            return Ok(());
        };
        let mut chunk = std::mem::take(&mut self.zin);
        chunk.resize(BODY_BUF, 0);
        let failed = &mut self.x.spool.failed;
        let r = async {
            f.rewind()
                .inspect_err(|_| *failed = true)
                .map_err(|_| Fail::Upstream)?;
            loop {
                let n = f
                    .read(&mut chunk)
                    .inspect_err(|_| *failed = true)
                    .map_err(|_| Fail::Upstream)?;
                if n == 0 {
                    return Ok(());
                }
                write_timeout(up, &chunk[..n], t)
                    .await
                    .map_err(upstream_fail)?;
            }
        }
        .await;
        chunk.clear();
        self.zin = chunk;
        self.x.spool.file = Some(f);
        r
    }

    /// nginx proxy_intercept_errors: an upstream status of 300 or more that
    /// the route has an error page for is answered by the page instead; the
    /// upstream body is not read. A 401 keeps its WWW-Authenticate.
    pub(crate) fn intercepts(&mut self, p: &Proxy, route: &Route, status: u16) -> bool {
        if !p.intercept
            || status < 300
            || !route.error_pages.iter().any(|e| e.codes.contains(&status))
        {
            return false;
        }
        // The upstream answered before the request body was all sent.
        if !matches!(self.body, BodyLeft::None) {
            self.x.req.keep_alive = false;
        }
        self.x.err_lines.clear();
        if status == 401 {
            for h in self.resp.headers.iter() {
                let name = h.name.get(&self.ubuf.data);
                if name.eq_ignore_ascii_case(b"www-authenticate") {
                    let out = &mut self.x.err_lines;
                    out.extend_from_slice(name);
                    out.extend_from_slice(b": ");
                    out.extend_from_slice(h.value.get(&self.ubuf.data));
                    out.extend_from_slice(b"\r\n");
                }
            }
        }
        true
    }

    /// The target a sticky session names: the sticky cookie's value, or the
    /// first non-empty route template matched against target routes.
    pub(crate) fn sticky(&mut self, active: &Active, upstream: u32) -> Option<usize> {
        let ups: &State = &active.upstreams[upstream as usize];
        match &active.rt.upstreams[upstream as usize].sticky {
            None => None,
            Some(Sticky::Cookie(c)) => ups.by_cookie(self.x.cookie(c.name.as_bytes())?),
            Some(Sticky::Route(ts)) => ts.iter().find_map(|t| {
                crate::vars::expand(&mut self.x, t);
                (!self.x.tmpl.is_empty())
                    .then(|| ups.by_route(&self.x.tmpl))
                    .flatten()
            }),
            Some(Sticky::Learn(l)) => {
                let x = &mut self.x;
                x.sticky_id.clear();
                for t in &l.lookup {
                    crate::vars::expand(x, t);
                    if !x.tmpl.is_empty() {
                        x.sticky_id.extend_from_slice(&x.tmpl);
                        break;
                    }
                }
                ups.by_session(&x.sticky_id)
            }
        }
    }

    /// Keeps the upstream response's header lines for `$upstream_http_*`
    /// and `$upstream_cookie_*`.
    pub(crate) fn keep_up_head(&mut self) {
        let x = &mut self.x;
        x.up_head.clear();
        for h in self.resp.headers.iter() {
            x.up_head.extend_from_slice(h.name.get(&self.ubuf.data));
            x.up_head.extend_from_slice(b": ");
            x.up_head.extend_from_slice(h.value.get(&self.ubuf.data));
            x.up_head.push(b'\n');
        }
    }

    /// Sticky learn: records the session the response names on target `i`,
    /// at the response head with `header` or after the response without,
    /// as configured. A create value starts or moves a session; without one
    /// the request's lookup session is refreshed.
    pub(crate) fn sticky_learn(&mut self, active: &Active, upstream: u32, i: usize, header: bool) {
        let Some(Sticky::Learn(l)) = &active.rt.upstreams[upstream as usize].sticky else {
            return;
        };
        if l.after_header != header {
            return;
        }
        let ups = &active.upstreams[upstream as usize];
        for t in &l.create {
            crate::vars::expand(&mut self.x, t);
            if !self.x.tmpl.is_empty() {
                ups.learn(&self.x.tmpl, i, true);
                return;
            }
        }
        if !self.x.sticky_id.is_empty() {
            ups.learn(&self.x.sticky_id, i, false);
        }
    }

    /// Leaves the balancing key in `tmpl`: the client network for ip_hash,
    /// the expanded hash key for the hash methods, nothing otherwise.
    pub(crate) fn balancing_key(&mut self, active: &Active, upstream: u32) {
        balancing_key(&mut self.x, &active.rt.upstreams[upstream as usize]);
    }

    /// Sets the sticky cookie naming target `i` unless the request already
    /// carries it.
    pub(crate) fn sticky_cookie(&mut self, active: &Active, upstream: u32, i: usize) {
        let Some(Sticky::Cookie(c)) = &active.rt.upstreams[upstream as usize].sticky else {
            return;
        };
        let value = active.upstreams[upstream as usize].cookie(i);
        if self.x.cookie(c.name.as_bytes()) == Some(&value[..]) {
            return;
        }
        self.x.sticky_cookie.clear();
        self.x.sticky_cookie.extend_from_slice(b"Set-Cookie: ");
        self.x.sticky_cookie.extend_from_slice(c.name.as_bytes());
        self.x.sticky_cookie.push(b'=');
        self.x.sticky_cookie.extend_from_slice(value);
        self.x
            .sticky_cookie
            .extend_from_slice(c.attributes.as_bytes());
        self.x.sticky_cookie.extend_from_slice(b"\r\n");
    }

    /// The Upgrade value of a request asking to switch protocols
    /// (`Connection: upgrade`, as WebSocket does) that can be passed on: a
    /// main HTTP/1.1 request on its own connection, without a body, not
    /// filling a cache. Over HTTP/2 only a WebSocket's extended CONNECT
    /// arrives with these fields; the stream layer wrote them.
    pub(crate) fn upgrade_request(&self) -> Option<proxelo_http1::Span> {
        let x = &self.x;
        if x.req.version != Version::Http11
            || x.h3
            || x.is_sub()
            || x.req.body != Body::None
            || self.fill.is_some()
        {
            return None;
        }
        let head = &x.head;
        let asked = x.req.headers.iter().any(|h| {
            h.kind == HeaderKind::Connection
                && h.value
                    .get(head)
                    .split(|&c| c == b',')
                    .any(|t| t.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
        });
        let value = x
            .req
            .headers
            .iter()
            .find(|h| h.kind == HeaderKind::Upgrade)?
            .value;
        (asked && !value.get(head).is_empty()).then_some(value)
    }

    /// Passes on the upstream's 101 in `resp` and relays bytes both ways
    /// until either side ends or `read_timeout` passes without data. The
    /// client connection is not reused.
    async fn upgraded(
        &mut self,
        up: &mut UpStream,
        p: &Proxy,
        route: &Route,
        picked: &mut crate::upstream::Picked<'_>,
    ) {
        let ops = &route.response_headers;
        let edits = route.edits.as_deref();
        let (resp, data) = (&self.resp, &self.ubuf.data);
        headers::response(&mut self.x, ops, 101, None, |n| {
            resp.headers
                .iter()
                .any(|h| h.name.get(data).eq_ignore_ascii_case(n))
        });
        let mut out = std::mem::take(&mut self.out);
        out.clear();
        reply::start(
            &mut out,
            self.x.server_tokens(),
            101,
            self.resp.reason.get(&self.ubuf.data),
        );
        let mut upgrade = None;
        for h in self.resp.headers.iter() {
            let name = h.name.get(&self.ubuf.data);
            if h.kind == HeaderKind::Upgrade {
                upgrade = Some(h.value.get(&self.ubuf.data));
            }
            if h.kind.is_hop_by_hop()
                || matches!(
                    h.kind,
                    HeaderKind::Date | HeaderKind::Server | HeaderKind::Internal
                )
                || edits.is_some_and(|e| e.hides(name) && !e.passes(name))
                || headers::drops(ops, name, 101)
                || self.x.replaces(name)
            {
                continue;
            }
            out.extend_from_slice(name);
            out.extend_from_slice(b": ");
            out.extend_from_slice(h.value.get(&self.ubuf.data));
            out.extend_from_slice(b"\r\n");
        }
        if let Some(v) = upgrade {
            out.extend_from_slice(b"Upgrade: ");
            out.extend_from_slice(v);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(&self.x.sticky_cookie);
        out.extend_from_slice(&self.x.resp_extra);
        out.extend_from_slice(b"Connection: upgrade\r\n\r\n");
        self.ubuf.consume(self.resp.head_len);
        // What the upstream sent after its head follows it.
        out.extend_from_slice(self.ubuf.filled());
        let early_down = self.ubuf.filled().len();
        self.ubuf.consume(early_down);
        self.x.sent.status = 101;
        self.x.sent.bytes = out.len() as u64;
        let sent = self.client.send(&out, self.x.http.send_timeout).await;
        self.out = out;
        if sent.is_err() {
            return;
        }
        // What the client sent after its head goes first.
        let early_up = self.buf.filled().len();
        if early_up > 0 {
            if write_timeout(up, self.buf.filled(), p.send_timeout)
                .await
                .is_err()
            {
                return;
            }
            self.buf.consume(early_up);
        }
        crate::log::upgraded(&mut self.x);
        let idle = crate::stream::Idle {
            client_read: None,
            upstream_read: p.read_timeout,
            client_send: self.x.http.send_timeout,
            upstream_send: p.send_timeout,
        };
        let rates = crate::stream::Rates::default();
        let work = crate::stream::relay(&mut self.client, up, idle, false, &rates, picked, None);
        let (_, down) = crate::log::during(&mut self.x, work).await;
        self.x.sent.bytes += down;
    }

    /// Builds the upstream request head into `out`: the original target, or
    /// the changed URI after a rewrite or internal redirect, as `proxy_pass`
    /// without a URI part does. Host is the upstream's ($proxy_host) unless a
    /// header operation sets it, as nginx's default `proxy_set_header Host
    /// $proxy_host`. The route's request headers are applied.
    pub(crate) fn upstream_head(
        &mut self,
        target: &TargetAddr,
        host: &str,
        keepalive: bool,
        upgrade: Option<proxelo_http1::Span>,
        route: &Route,
    ) -> bool {
        let edits = route.edits.as_deref();
        let mut out = std::mem::take(&mut self.out);
        out.clear();
        // A cached HEAD goes as GET; otherwise the route's method (nginx
        // proxy_method), GET after an error page made it one, or the
        // client's. A HEAD answered by a body-carrying method has its body
        // dropped.
        if self.x.as_get_upstream {
            out.extend_from_slice(b"GET");
        } else if !crate::edits::method(&mut self.x, edits, &mut out) {
            if self.x.as_get {
                out.extend_from_slice(b"GET");
            } else {
                out.extend_from_slice(self.x.req.method_span.get(&self.x.head));
            }
        }
        let head = out == b"HEAD";
        self.x.drop_upstream_body =
            !head && !self.x.as_get_upstream && self.x.req.method == Method::Head;
        out.push(b' ');
        if !self.x.target_uri.is_empty() {
            out.extend_from_slice(&self.x.target_uri);
        } else if self.x.uri_changed {
            reply::push_uri_path(&mut out, &self.x.path);
            if !self.x.args.is_empty() {
                out.push(b'?');
                out.extend_from_slice(&self.x.args);
            }
        } else {
            out.extend_from_slice(self.x.req.target.get(&self.x.head));
        }
        out.extend_from_slice(b" HTTP/1.1\r\n");
        let ops = &route.request_headers;
        let has_host = ops.drops(b"host");
        let wasm = self.wasm_req.take();
        // The client's body goes on unless the route replaces it or an
        // error page made the request a GET.
        let set_body = edits.and_then(|e| e.body.as_ref());
        let client_body = !self.x.as_get && !edits.is_some_and(ProxyEdits::replaces_body);
        // nginx proxy_pass_request_headers off sends none of the client's.
        let client_headers = !edits.is_some_and(|e| e.no_request_headers);
        for h in self.x.req.headers.iter().filter(|_| client_headers) {
            // Expect is answered here, not by the upstream. A request an
            // error page turned into a GET has no body any more.
            let name = h.name.get(&self.x.head);
            if h.kind.is_hop_by_hop()
                || wasm
                    .as_ref()
                    .is_some_and(|(_, now)| !crate::wasm::has(now, name, h.value.get(&self.x.head)))
                || h.kind == HeaderKind::Host
                || (h.kind == HeaderKind::Expect && !self.forwards_expect(edits))
                || ((!client_body || self.x.spool.active) && h.kind == HeaderKind::ContentLength)
                || (!ops.is_empty() && ops.drops(name))
                || self.x.auth_owns(name)
                || (self.fill.is_some() && crate::cache_serve::dropped_on_fill(name))
                || (self.x.trace.is_some_and(|t| !t.detached)
                    && name.eq_ignore_ascii_case(b"traceparent"))
            {
                continue;
            }
            out.extend_from_slice(name);
            out.extend_from_slice(b": ");
            out.extend_from_slice(h.value.get(&self.x.head));
            out.extend_from_slice(b"\r\n");
        }
        if !has_host {
            if host.is_empty() {
                push_host(&mut out, target);
            } else {
                out.extend_from_slice(b"Host: ");
                out.extend_from_slice(host.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
        }
        if !ops.is_empty() {
            let now = wasm.as_ref().map(|(_, now)| now);
            headers::request(&mut self.x, ops, now, &mut out);
        }
        if let Some((before, now)) = &wasm {
            crate::wasm::push_added(&mut out, now, before);
        }
        self.wasm_req = wasm;
        out.extend_from_slice(&self.x.auth_resp);
        if let Some(t) = self.x.trace.filter(|t| !t.detached) {
            out.extend_from_slice(b"traceparent: ");
            t.traceparent(&mut out);
            out.extend_from_slice(b"\r\n");
        }
        // What the client accepts stays as it is for the response's encoder.
        if !ops.drops(b"accept-encoding") {
            crate::decompress::advertise(&route.decompressors, &mut out);
        }
        out.extend_from_slice(&self.x.cache_cond);
        if self.fill.is_some() && !self.x.slice_range.is_empty() {
            out.extend_from_slice(b"Range: ");
            out.extend_from_slice(&self.x.slice_range);
            out.extend_from_slice(b"\r\n");
        }
        if client_body && self.x.spool.active {
            // A spooled body goes with its length, as nginx sends a body it
            // read in full.
            out.extend_from_slice(b"Content-Length: ");
            proxelo_http1::push_u64(&mut out, self.x.spool.len);
            out.extend_from_slice(b"\r\n");
        } else if client_body {
            match self.x.req.body {
                Body::Chunked => out.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
                // Without the client's headers its length still frames the
                // body that follows.
                Body::Length(n) if !client_headers => {
                    out.extend_from_slice(b"Content-Length: ");
                    proxelo_http1::push_u64(&mut out, n);
                    out.extend_from_slice(b"\r\n");
                }
                _ => {}
            }
        }
        if let Some(v) = upgrade {
            // The client's protocol switch goes on, unless the route sets
            // the headers itself.
            if !ops.drops(b"upgrade") {
                out.extend_from_slice(b"Upgrade: ");
                out.extend_from_slice(v.get(&self.x.head));
                out.extend_from_slice(b"\r\n");
            }
            if !ops.drops(b"connection") {
                out.extend_from_slice(b"Connection: upgrade\r\n");
            }
        } else if !keepalive {
            out.extend_from_slice(b"Connection: close\r\n");
        }
        // nginx proxy_set_body: the expansion with its length.
        let mut body = Vec::new();
        if let Some(t) = set_body {
            crate::vars::expand_into(&mut self.x, t, &mut body, None);
            out.extend_from_slice(b"Content-Length: ");
            proxelo_http1::push_u64(&mut out, body.len() as u64);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&body);
        self.out = out;
        head
    }

    /// Sends the request head in `out`, which has no body, to target `i`
    /// on `up`, and reads the final response head into `ubuf` and `resp`.
    /// When none came within `delay`, the request also goes to another
    /// target, and the first final head wins; the hedge's target and
    /// connection come back when it won. The other connection is dropped;
    /// a try that failed counts against its target. Interim responses are
    /// skipped.
    #[allow(clippy::too_many_arguments)]
    async fn hedged<'s>(
        &mut self,
        ups: &'s State,
        choice: &mut Choice,
        i: usize,
        up: &mut UpConn,
        p: &Proxy,
        route: &Route,
        host: &str,
        head: bool,
        delay: Duration,
    ) -> (
        Result<(), Result<Retry, Fail>>,
        Option<(crate::upstream::Picked<'s>, UpConn)>,
    ) {
        if let Err(e) = write_timeout(&mut up.stream, &self.out, p.send_timeout).await {
            return (Err(Err(upstream_fail(e))), None);
        }
        let mut buf = std::mem::replace(&mut self.ubuf, crate::buf::Buf::new());
        buf.end = 0;
        let mut primary = Box::pin(final_head(&mut up.stream, buf, head, p.read_timeout));
        let (got, won) = match tokio::time::timeout(delay, &mut primary).await {
            Ok(got) => (got, None),
            Err(_) => match self.hedge(ups, choice, p, route, host).await {
                None => ((&mut primary).await, None),
                Some((hp, mut hc)) => {
                    let mut second = Box::pin(final_head(
                        &mut hc.stream,
                        crate::buf::Buf::new(),
                        head,
                        p.read_timeout,
                    ));
                    let first_done = tokio::select! {
                        a = &mut primary => Ok(a),
                        b = &mut second => Err(b),
                    };
                    // The first good head wins; a failed one waits for the
                    // other.
                    let (got, hedge_won) = match first_done {
                        Ok(a) if a.0.is_ok() => (a, false),
                        // The first try failed: the caller counts it
                        // unless the hedge answers.
                        Ok(a) => {
                            drop(a);
                            // Both failed: the caller counts the first;
                            // this counts the hedge.
                            let b = (&mut second).await;
                            if b.0.is_ok() {
                                ups.errored(i);
                                (b, true)
                            } else {
                                ups.errored(hp.index);
                                (b, false)
                            }
                        }
                        Err(b) if b.0.is_ok() => (b, true),
                        Err(b) => {
                            ups.errored(hp.index);
                            drop(b);
                            ((&mut primary).await, false)
                        }
                    };
                    drop(second);
                    (got, hedge_won.then_some((hp, hc)))
                }
            },
        };
        drop(primary);
        let ((resp, buf), won) = ((got.0, got.1), won);
        self.ubuf = buf;
        match resp {
            Ok(r) => {
                self.resp = r;
                (Ok(()), won)
            }
            Err(f) => (Err(Err(f)), None),
        }
    }

    /// Starts a hedge of the request in `out`: another target under the
    /// circuit breaker's retry limit, a connection to it and the request,
    /// with that target's Host when the upstream sets none.
    async fn hedge<'s>(
        &mut self,
        ups: &'s State,
        choice: &mut Choice,
        p: &Proxy,
        route: &Route,
        host: &str,
    ) -> Option<(crate::upstream::Picked<'s>, UpConn)> {
        let slot = ups.admit_retry()?;
        let hp = ups.pick(choice, &self.x.tmpl)?;
        let hi = hp.index;
        let pool = &ups.pools()[hi];
        let client = ups.client(&self.x);
        let mut hc = match pool.take(client) {
            Some(c) => c,
            None => {
                let place = ups.reserve(hi)?;
                let local = crate::edits::bind(&mut self.x, route.edits.as_deref());
                match ups
                    .connect(
                        place,
                        client,
                        p.connect_timeout,
                        local,
                        p.socket_keepalive,
                        p.socket,
                    )
                    .await
                {
                    Ok(s) => UpConn {
                        stream: s,
                        client,
                        used: 0,
                        opened: Instant::now(),
                    },
                    Err(_) => {
                        ups.errored(hi);
                        return None;
                    }
                }
            }
        };
        let first = std::mem::take(&mut self.out);
        self.upstream_head(&pool.addr, host, ups.keepalive, None, route);
        let sent = write_timeout(&mut hc.stream, &self.out, p.send_timeout).await;
        self.out = first;
        if sent.is_err() {
            ups.errored(hi);
            return None;
        }
        ups.load()
            .hedges
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        drop(slot);
        Some((hp, hc))
    }

    /// Sends the head in `out` and the body, then reads the response head
    /// into `resp`, skipping interim responses. `Err(Ok(Retry))` means the
    /// status is one to move on from and `last` is false; its body is not
    /// read.
    async fn exchange(
        &mut self,
        up: &mut UpStream,
        p: &Proxy,
        edits: Option<&ProxyEdits>,
        head: bool,
        last: bool,
        first: Instant,
    ) -> Result<(), Result<Retry, Fail>> {
        // An upstream may answer and close before it has read the whole
        // request: the write fails, but the answer is there to read.
        self.ubuf.end = 0;
        let early = match self.send_request(up, p, edits).await {
            Ok(answered) => answered,
            Err(Fail::Upstream) if !self.x.spool.failed => true,
            Err(f) => return Err(Err(f)),
        };

        loop {
            if self.ubuf.end > 0
                && parse_response(self.ubuf.filled(), head, &mut self.resp)
                    .map_err(|_| Err(Fail::Upstream))?
            {
                // 101 answers a requested Upgrade; unasked it is a protocol
                // error.
                if self.resp.status == 101 {
                    return if self.upgrade_request().is_some() {
                        Ok(())
                    } else {
                        Err(Err(Fail::Upstream))
                    };
                }
                if self.resp.status >= 200 {
                    // The rest of the request never went out.
                    self.resp.keep_alive &= !early;
                    // nginx proxy_next_upstream_timeout counts from the first
                    // try to this answer.
                    let last = last || crate::upstream::next_expired(p.next_timeout, first);
                    if !last && p.next.on_status(self.resp.status) {
                        return Err(Ok(Retry));
                    }
                    return Ok(());
                }
                if self.resp.status == 103 {
                    self.early_hints(edits)
                        .await
                        .map_err(|()| Err(Fail::Client))?;
                }
                self.ubuf.consume(self.resp.head_len);
                continue;
            }
            if self.ubuf.end >= HEAD_BUF {
                return Err(Err(Fail::Upstream));
            }
            let next = read(up, &mut self.ubuf, HEAD_BUF, p.read_timeout);
            if crate::log::during(&mut self.x, next).await.map_err(Err)? == 0 {
                return Err(Err(Fail::Upstream));
            }
        }
    }

    /// Sends the upstream response head in `resp` and its body to the
    /// client. Returns whether the client connection stays and whether the
    /// upstream is at a message boundary afterwards.
    pub(crate) async fn relay<S: AsyncRead + Unpin>(
        &mut self,
        up: &mut S,
        route: &Route,
        read_timeout: Duration,
    ) -> (KeepAlive, bool) {
        let client11 = self.x.req.version == Version::Http11;
        let mut keep = self.x.keeps_alive();
        let mode = match self.resp.body {
            Body::None => Mode::None,
            Body::Length(n) => Mode::Length(n),
            Body::Chunked if client11 => Mode::Chunked,
            Body::Close if client11 => Mode::Encode,
            Body::Chunked => Mode::Dechunk,
            Body::Close => Mode::Raw,
        };
        if matches!(mode, Mode::Dechunk | Mode::Raw) {
            keep = false;
        }
        // An unread request body means the upstream answered early; the
        // client connection cannot be resynchronized cheaply.
        if !matches!(self.body, BodyLeft::None) {
            keep = false;
        }

        let status = if self.x.err_status != 0 {
            self.x.err_status
        } else {
            self.resp.status
        };
        let mut wasm = match self.wasm_response(status, up, mode, read_timeout).await {
            Ok(w) => w,
            Err(st) => {
                self.x.no_custom = true;
                return (self.page(st).await, false);
            }
        };
        // A plugin may have changed the status and the length.
        let status = if self.x.err_status != 0 {
            status
        } else {
            self.resp.status
        };
        let mode = match (mode, self.resp.body) {
            (Mode::Length(_), Body::Length(n)) => Mode::Length(n),
            _ => mode,
        };
        let ops = &route.response_headers;
        let edits = route.edits.as_deref();
        let passed = |name: &[u8]| edits.is_some_and(|e| e.passes(name));
        let modified = self
            .resp
            .headers
            .iter()
            .find(|h| {
                h.name
                    .get(&self.ubuf.data)
                    .eq_ignore_ascii_case(b"last-modified")
            })
            .and_then(|h| crate::headers::http_secs(h.value.get(&self.ubuf.data)));
        let (resp, data) = (&self.resp, &self.ubuf.data);
        headers::response(&mut self.x, ops, status, modified, |n| match &wasm {
            Some((_, now)) => now.iter().any(|(k, _)| k.eq_ignore_ascii_case(n)),
            None => resp
                .headers
                .iter()
                .any(|h| h.name.get(data).eq_ignore_ascii_case(n)),
        });
        // A part of an encoded body cannot be decoded.
        let undo = if matches!(mode, Mode::None | Mode::Length(0)) || self.resp.status == 206 {
            None
        } else if let Some((_, now)) = &wasm {
            let now = now.iter().map(|(n, v)| (&n[..], &v[..]));
            crate::decompress::undo(&route.decompressors, false, now)
        } else {
            let data = &self.ubuf.data;
            let headers = self.resp.headers.iter();
            let headers = headers.map(|h| (h.name.get(data), h.value.get(data)));
            crate::decompress::undo(&route.decompressors, false, headers)
        };
        if undo.is_some()
            && let Some((_, now)) = &mut wasm
        {
            now.retain(|(n, _)| !n.eq_ignore_ascii_case(b"content-encoding"));
        }
        let plain = undo.as_ref().is_some_and(|u| u.rest.is_empty());
        let mut plan = self.filter_plan(status, mode, plain);
        let pieces = self.streams_response();
        // Compression, gunzip or a filter that changes the body changes its
        // framing: it goes out chunked to HTTP/1.1 clients and ends with the
        // connection for HTTP/1.0 ones.
        let (mut coder, vary) = self.response_coder(
            status,
            mode,
            plan.reframe || undo.is_some() || pieces,
            plain,
        );
        let coded = coder.as_ref().map(|(_, gunzip)| *gunzip);
        // add_trailer's trailers need a chunked body.
        let reframe = coded.is_some()
            || undo.is_some()
            || plan.reframe
            || pieces
            || (self.x.trailer_status != 0 && matches!(mode, Mode::Length(_)));
        if reframe && mode != Mode::None && !compress::chunked_for(&self.x) {
            keep = false;
        }
        // nginx proxy_force_ranges, or a response being cached: one range of
        // a whole body answered here.
        let ranged = self.x.force_ranges || self.fill.as_deref().is_some_and(|f| f.ranges);
        let window = match mode {
            Mode::Length(len) if ranged && !reframe && status == 200 => self.forced_range(len),
            _ => None,
        };
        if window == Some(None) {
            let len = match mode {
                Mode::Length(n) => n,
                _ => 0,
            };
            // nginx's error page keeps the upstream headers, less the body
            // and validator ones.
            let mut kept = Vec::new();
            for h in self.resp.headers.iter() {
                let name = h.name.get(&self.ubuf.data);
                if h.kind.is_hop_by_hop()
                    || matches!(
                        h.kind,
                        HeaderKind::Date
                            | HeaderKind::Server
                            | HeaderKind::ContentLength
                            | HeaderKind::Internal
                    )
                    || headers::drops(ops, name, status)
                    || self.x.replaces(name)
                    || [
                        &b"content-type"[..],
                        b"accept-ranges",
                        b"last-modified",
                        b"etag",
                        b"content-range",
                    ]
                    .iter()
                    .any(|n| name.eq_ignore_ascii_case(n))
                {
                    continue;
                }
                crate::edits::push_line(
                    &mut self.x,
                    edits,
                    name,
                    h.value.get(&self.ubuf.data),
                    &mut kept,
                );
            }
            // The upstream body is left unread and nothing is stored.
            self.x.req.keep_alive = false;
            return (self.unsatisfiable_kept(len, &kept, false).await, false);
        }
        let window = window.flatten();
        let etag = plan.etag(coded.is_some() || undo.is_some());
        let ctype = plan.ctype.take();
        let out = &mut self.out;
        out.clear();
        let reason = self
            .wasm
            .iter_mut()
            .rev()
            .find_map(|s| s.stream().reason.take());
        let status_line = if self.x.err_status != 0 {
            (self.x.err_status, &b""[..])
        } else if window.is_some() {
            (206, &b""[..])
        } else {
            let upstream = self.resp.reason.get(&self.ubuf.data);
            (self.resp.status, reason.as_deref().unwrap_or(upstream))
        };
        // A passed Date or Server replaces the proxy's own.
        let own = |kind: HeaderKind, name: &[u8]| {
            if !passed(name) {
                return None;
            }
            let h = self.resp.headers.iter().find(|h| h.kind == kind)?;
            Some(h.value.get(&self.ubuf.data))
        };
        reply::start_with(
            out,
            self.x.server_tokens(),
            status_line.0,
            status_line.1,
            own(HeaderKind::Server, b"server"),
            own(HeaderKind::Date, b"date"),
        );
        for h in self.resp.headers.iter() {
            // nginx hides Date, Server, X-Pad and X-Accel-* by default and
            // sets its own Date and Server.
            let name = h.name.get(&self.ubuf.data);
            // X-Accel-Buffering: yes or no switches proxy_buffering for this
            // response.
            if name.eq_ignore_ascii_case(b"x-accel-buffering") {
                match h.value.get(&self.ubuf.data) {
                    v if v.eq_ignore_ascii_case(b"no") => self.x.unbuffered = true,
                    v if v.eq_ignore_ascii_case(b"yes") => self.x.unbuffered = false,
                    _ => {}
                }
            }
            if h.kind.is_hop_by_hop()
                || matches!(h.kind, HeaderKind::Date | HeaderKind::Server)
                || (h.kind == HeaderKind::Internal && !passed(name))
                || edits.is_some_and(|e| e.hides(name) && !e.passes(name))
                || headers::drops(ops, name, status)
                || self.x.replaces(name)
                || (self.x.expires_sent && crate::headers::expires_header(name))
                || wasm.as_ref().is_some_and(|(_, now)| {
                    !crate::wasm::has(now, name, h.value.get(&self.ubuf.data))
                })
            {
                continue;
            }
            let value = h.value.get(&self.ubuf.data);
            if ((reframe || window.is_some()) && h.kind == HeaderKind::ContentLength)
                || ((reframe || ranged) && name.eq_ignore_ascii_case(b"accept-ranges"))
            {
                continue;
            }
            if (coded == Some(true) || undo.is_some())
                && name.eq_ignore_ascii_case(b"content-encoding")
            {
                continue;
            }
            if plan.drop_validators && name.eq_ignore_ascii_case(b"last-modified") {
                continue;
            }
            if let Some(ct) = &ctype
                && name.eq_ignore_ascii_case(b"content-type")
            {
                out.extend_from_slice(name);
                out.extend_from_slice(b": ");
                out.extend_from_slice(ct);
                out.extend_from_slice(b"\r\n");
                continue;
            }
            if etag != crate::filter::Etag::Keep && name.eq_ignore_ascii_case(b"etag") {
                if etag == crate::filter::Etag::Weak {
                    // nginx ngx_http_weak_etag.
                    let v = value.trim_ascii();
                    if v.starts_with(b"\"") {
                        out.extend_from_slice(name);
                        out.extend_from_slice(b": W/");
                        out.extend_from_slice(v);
                        out.extend_from_slice(b"\r\n");
                    } else if v.starts_with(b"W/") {
                        out.extend_from_slice(name);
                        out.extend_from_slice(b": ");
                        out.extend_from_slice(value);
                        out.extend_from_slice(b"\r\n");
                    }
                }
                continue;
            }
            crate::edits::push_line(&mut self.x, route.edits.as_deref(), name, value, out);
        }
        if vary {
            out.extend_from_slice(b"Vary: Accept-Encoding\r\n");
        }
        if let Some(u) = undo.as_ref().filter(|u| !u.rest.is_empty()) {
            out.extend_from_slice(b"Content-Encoding: ");
            out.extend_from_slice(&u.rest);
            out.extend_from_slice(b"\r\n");
        }
        if let Some((k, false)) = &coder {
            out.extend_from_slice(b"Content-Encoding: ");
            out.extend_from_slice(k.token());
            out.extend_from_slice(b"\r\n");
        }
        let client_chunked = if reframe {
            mode != Mode::None && compress::chunked_for(&self.x)
        } else {
            matches!(mode, Mode::Chunked | Mode::Encode)
        };
        if client_chunked {
            out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
        }
        if let (Some(span), Mode::Length(len)) = (window, mode) {
            out.extend_from_slice(b"Content-Length: ");
            proxelo_http1::push_u64(out, span.end - span.start);
            out.extend_from_slice(b"\r\nContent-Range: bytes ");
            crate::range::push_span(out, span, len);
            out.extend_from_slice(b"\r\n");
        } else if ranged
            && self.x.http.max_ranges != Some(0)
            && status == 200
            && !reframe
            && matches!(mode, Mode::Length(_))
        {
            out.extend_from_slice(b"Accept-Ranges: bytes\r\n");
        }
        out.extend_from_slice(&self.x.sticky_cookie);
        if let Some((before, now)) = &wasm {
            crate::wasm::push_added(out, now, before);
        }
        reply::connection(out, keep, &self.x.resp_extra, self.x.http.keepalive_header);
        out.extend_from_slice(b"\r\n");
        self.x.sent.status = if window.is_some() { 206 } else { status };
        // `out` holds the head; flushes count it with the body.
        self.x.sent.bytes = 0;
        let head_bytes = out.len() as u64;

        self.store_head(route);
        let head_only =
            self.x.drop_upstream_body || self.fill.as_deref().is_some_and(|f| f.head_only);
        let coded = reframe && mode != Mode::None;
        // Dropping the head moves the body behind it to the front of the
        // buffer; the plain relay copies the body from where it is instead.
        let mut skip = self.resp.head_len;
        if head_only || coded || window.is_some() {
            self.ubuf.consume(skip);
            skip = 0;
        }
        let complete = match coder.take() {
            // A HEAD fetched as GET: the client gets the head, the store
            // the body.
            _ if head_only => match self.flush().await {
                Ok(()) => self.store_body(up, mode, read_timeout).await,
                Err(()) => Err(()),
            },
            k if coded => {
                let k = match k {
                    Some((k, _)) => k
                        .into_coder(&std::sync::Arc::clone(&self.x.compressions))
                        .map(Some),
                    None => Ok(None),
                };
                let chain = k.and_then(|k| {
                    let chain = plan.chain(k);
                    Ok(match &undo {
                        Some(u) => chain.decoding(
                            compress::Coder::decode(u.encoding)?,
                            crate::decompress::Ratio::new(u.max_ratio),
                        ),
                        None => chain,
                    })
                });
                Box::pin(self.body_coded(up, mode, read_timeout, chain, client_chunked, edits))
                    .await
            }
            _ => match window {
                Some(span) => self.body_window(up, mode, read_timeout, span).await,
                None => {
                    self.body_out(up, mode, read_timeout, plan.table(), edits, skip)
                        .await
                }
            },
        };
        self.x.sent.body_bytes = self.x.sent.bytes.saturating_sub(head_bytes);
        self.fill_done = complete.is_ok();
        self.store_end(complete.is_ok());
        match complete {
            Ok(complete) => (keep, complete),
            Err(()) => (false, false),
        }
    }

    /// The response filters for the upstream response.
    /// Reads the response body into the upstream buffer for the plugins that
    /// take it. `None` when there is none, it is longer than they take or it
    /// is a stream; what was read is then relayed as usual. `Err` is the
    /// status to answer instead.
    pub(crate) async fn hold_body<S: AsyncRead + Unpin>(
        &mut self,
        up: &mut S,
        mode: Mode,
        t: Duration,
    ) -> Result<Option<crate::wasm::Held>, u16> {
        let Some(max) = self.wasm_body_max() else {
            return Ok(None);
        };
        let stream = self.resp.headers.iter().any(|h| {
            let value = h.value.get(&self.ubuf.data);
            let starts = |p: &[u8]| {
                value
                    .get(..p.len())
                    .is_some_and(|v| v.eq_ignore_ascii_case(p))
            };
            h.name
                .get(&self.ubuf.data)
                .eq_ignore_ascii_case(b"content-type")
                && (starts(b"text/event-stream") || starts(b"application/grpc"))
        });
        let whole = self.external_body();
        let over = || {
            if whole {
                eprintln!("ext_proc: the response body is too large");
                return Err(500);
            }
            Ok(None)
        };
        match mode {
            Mode::None | Mode::Length(0) => return Ok(None),
            _ if self.body_unread() || (stream && !whole) => return Ok(None),
            Mode::Length(n) if n > max => return over(),
            _ => {}
        }
        let max = usize::try_from(max).unwrap_or(usize::MAX);
        // Chunks may be mostly framing.
        let most = max.saturating_mul(8).saturating_add(BODY_BUF);
        let head = self.resp.head_len;
        let mut held = crate::wasm::Held {
            body: Vec::new(),
            trailer: Vec::new(),
            end: head,
        };
        let mut dec = ChunkedDecoder::new();
        loop {
            let data = &self.ubuf.data[held.end..self.ubuf.end];
            let done = match mode {
                Mode::Length(n) => {
                    let take = data.len().min(n as usize - held.body.len());
                    held.body.extend_from_slice(&data[..take]);
                    held.end += take;
                    held.body.len() as u64 == n
                }
                Mode::Chunked | Mode::Dechunk => {
                    let (body, trailer) = (&mut held.body, &mut held.trailer);
                    let take = dec
                        .advance_full(
                            data,
                            |r| body.extend_from_slice(&data[r]),
                            |c| trailer.push(c),
                        )
                        .map_err(|_| 502u16)?;
                    held.end += take;
                    dec.is_done()
                }
                _ => {
                    held.body.extend_from_slice(data);
                    held.end = self.ubuf.end;
                    false
                }
            };
            if held.body.len() > max || held.trailer.len() > HEAD_BUF || held.end - head > most {
                return over();
            }
            if done {
                return Ok(Some(held));
            }
            match self.read_upstream(up, usize::MAX, t).await {
                Ok(0) if matches!(mode, Mode::Encode | Mode::Raw) => return Ok(Some(held)),
                Ok(0) => return Err(502),
                Ok(_) => {}
                Err(Fail::UpstreamTimeout) => return Err(504),
                Err(_) => return Err(502),
            }
        }
    }

    /// Whether the client gets nothing of the response body there is.
    pub(crate) fn body_unread(&self) -> bool {
        let fill = self.fill.as_deref();
        self.x.drop_upstream_body || fill.is_some_and(|f| f.head_only || f.silent)
    }

    fn filter_plan(&mut self, status: u16, mode: Mode, decoded: bool) -> crate::filter::Plan {
        if self.x.filters.is_none() {
            return crate::filter::Plan::default();
        }
        let data = &self.ubuf.data;
        let get = |want: &[u8]| {
            self.resp
                .headers
                .iter()
                .find(|h| h.name.get(data).eq_ignore_ascii_case(want))
                .map(|h| h.value.get(data))
        };
        let ctype = get(b"content-type").unwrap_or_default().to_vec();
        let encoded = !decoded && get(b"content-encoding").is_some_and(|v| !v.is_empty());
        let length = match mode {
            Mode::Length(n) => Some(n),
            _ => None,
        };
        crate::filter::plan(&mut self.x, status, &ctype, length, encoded)
    }

    /// The encoder for the upstream response, `(coder, gunzip)`, and whether
    /// Vary: Accept-Encoding is added, as nginx's gzip and gunzip header
    /// filters decide.
    fn response_coder(
        &self,
        status: u16,
        mode: Mode,
        filtered: bool,
        decoded: bool,
    ) -> (Option<(PendingCoder, bool)>, bool) {
        let Some(c) = self
            .x
            .compression
            .and_then(|i| self.x.compressions.get(i as usize))
        else {
            return (None, false);
        };
        let data = &self.ubuf.data;
        let get = |want: &[u8]| {
            self.resp
                .headers
                .iter()
                .find(|h| h.name.get(data).eq_ignore_ascii_case(want))
                .map(|h| h.value.get(data))
        };
        let encoding = get(b"content-encoding")
            .filter(|_| !decoded)
            .unwrap_or_default();
        let mut vary = false;
        if !encoding.is_empty() {
            if compress::must_gunzip(&self.x, c, encoding) && mode != Mode::None {
                return (
                    Some((PendingCoder::Decode(proxelo_snapshot::Encoding::Gzip), true)),
                    c.vary,
                );
            }
            // gunzip sets gzip_vary for any gzip response it looks at.
            return (
                None,
                c.gunzip && encoding.eq_ignore_ascii_case(b"gzip") && c.vary,
            );
        }
        let length = match mode {
            _ if filtered => None,
            Mode::Length(n) => Some(n),
            Mode::None => Some(0),
            _ => None,
        };
        let facts = compress::RespFacts {
            status,
            content_type: get(b"content-type").unwrap_or_default(),
            length,
            encoded: false,
            expires: get(b"expires"),
            cache_control: get(b"cache-control"),
            last_modified: get(b"last-modified").is_some(),
            etag: get(b"etag").is_some(),
        };
        let enc = compress::choose(&self.x, c, &facts, &mut vary);
        // HEAD responses and empty bodies carry the encoding headers too.
        let i = self.x.compression.unwrap_or(0);
        (enc.map(|e| (PendingCoder::Encode(e, i), false)), vary)
    }

    /// Streams the response body through an encoder or decoder. The
    /// upstream framing is removed first; the result goes out chunked when
    /// `chunked`, raw otherwise (the connection then ends with it).
    async fn body_coded<S: AsyncRead + Unpin>(
        &mut self,
        up: &mut S,
        mode: Mode,
        t: Duration,
        coder: std::io::Result<crate::filter::Chain>,
        chunked: bool,
        edits: Option<&ProxyEdits>,
    ) -> Result<bool, ()> {
        let mut coder = coder.map_err(|_| ())?;
        let mut left = match mode {
            Mode::Length(n) => n,
            _ => 0,
        };
        let mut dec = ChunkedDecoder::new();
        let mut trailer = Vec::new();
        let mut plain = std::mem::take(&mut self.zin);
        let mut coded = std::mem::take(&mut self.zout);
        let pieces = self.streams_response();
        // What an external processor added when the upstream closed.
        let mut rest = Vec::new();
        let result = loop {
            plain.clear();
            let done = match mode {
                Mode::None => true,
                Mode::Length(_) => {
                    let take = left.min(self.ubuf.end as u64) as usize;
                    plain.extend_from_slice(&self.ubuf.data[..take]);
                    self.ubuf.consume(take);
                    left -= take as u64;
                    left == 0
                }
                Mode::Chunked | Mode::Dechunk => {
                    let data = &self.ubuf.data[..self.ubuf.end];
                    let Ok(take) = dec.advance_full(
                        data,
                        |r| plain.extend_from_slice(&data[r]),
                        |c| trailer.push(c),
                    ) else {
                        break Err(());
                    };
                    if trailer.len() > HEAD_BUF {
                        break Err(());
                    }
                    self.ubuf.consume(take);
                    dec.is_done()
                }
                Mode::Encode | Mode::Raw => {
                    plain.extend_from_slice(self.ubuf.filled());
                    self.ubuf.end = 0;
                    false
                }
            };
            if let Some(f) = &mut self.fill {
                f.tee(&plain);
            }
            if pieces {
                let last = done && (trailer.is_empty() || !self.x.pass_trailers);
                let data = std::mem::take(&mut plain);
                match Box::pin(self.stream_response(data, last)).await {
                    Ok(d) => plain = d,
                    Err(_) => {
                        // Too late for its answer: the client sees the cut.
                        self.wasm_local = None;
                        let _ = self.flush().await;
                        break Err(());
                    }
                }
            }
            if let Some(s) = &mut self.store {
                s.write(&plain);
            }
            coded.clear();
            if coder.write(&mut self.x, &plain, &mut coded).await.is_err() {
                break Err(());
            }
            if chunked {
                compress::push_chunk(&mut self.out, &coded);
            } else {
                self.out.extend_from_slice(&coded);
            }
            if done {
                break Ok(true);
            }
            if (self.out.len() >= BODY_BUF || self.x.unbuffered && !self.out.is_empty())
                && self.flush().await.is_err()
            {
                break Err(());
            }
            match self.read_upstream(up, BODY_BUF, t).await {
                Ok(0) if matches!(mode, Mode::Encode | Mode::Raw) => {
                    if pieces {
                        match Box::pin(self.stream_response(Vec::new(), true)).await {
                            Ok(d) => rest = d,
                            Err(_) => {
                                self.wasm_local = None;
                                let _ = self.flush().await;
                                break Err(());
                            }
                        }
                        if let Some(s) = &mut self.store {
                            s.write(&rest);
                        }
                    }
                    break Ok(false);
                }
                Ok(0) | Err(_) => {
                    let _ = self.flush().await;
                    break Err(());
                }
                Ok(_) => {}
            }
        };
        let result = match result {
            Ok(complete) => {
                coded.clear();
                if (!rest.is_empty() && coder.write(&mut self.x, &rest, &mut coded).await.is_err())
                    || coder.finish(&mut self.x, &mut coded).await.is_err()
                    || !pass_trailers(&mut self.x, edits, &trailer)
                {
                    Err(())
                } else {
                    self.wasm_trailers().await;
                    if chunked {
                        compress::push_chunk(&mut self.out, &coded);
                        headers::last_chunk(&mut self.x, &mut self.out);
                    } else {
                        self.out.extend_from_slice(&coded);
                    }
                    self.flush_last().await.map(|()| complete)
                }
            }
            Err(()) => Err(()),
        };
        self.zin = plain;
        self.zout = coded;
        result
    }

    /// Writes `out` to the client and counts it. With proxy_ignore_client_abort
    /// a client that went away does not stop the caller: what follows is
    /// read and dropped.
    pub(crate) async fn flush(&mut self) -> Result<(), ()> {
        self.flush_within(self.x.http.send_timeout).await
    }

    /// [`Self::flush`] with the end of a response.
    async fn flush_last(&mut self) -> Result<(), ()> {
        self.flush_within(self.x.http.flush_timeout).await
    }

    async fn flush_within(&mut self, t: Duration) -> Result<(), ()> {
        if self.x.client_gone {
            self.out.clear();
            return Ok(());
        }
        self.x.sent.bytes += self.out.len() as u64;
        self.draw_response().await;
        let mut r = self.client.send(&self.out, t).await.map_err(|_| ());
        if r.is_err() && self.x.ignore_abort {
            self.x.client_gone = true;
            r = Ok(());
        }
        if let Some(b) = self.x.bandwidth {
            let before = self.x.paced;
            self.x.paced += self.out.len() as u64;
            crate::static_file::throttle(b, before, self.x.paced, self.x.started).await;
        }
        self.out.clear();
        r
    }

    /// Streams the response body. Returns whether the upstream connection is
    /// at a message boundary afterwards. `Err` means the client connection
    /// must close.
    /// A body of known length is mapped through the charset byte table
    /// `map` (the plan maps no other).
    async fn body_out<S: AsyncRead + Unpin>(
        &mut self,
        up: &mut S,
        mode: Mode,
        t: Duration,
        map: Option<&[u8; 256]>,
        edits: Option<&ProxyEdits>,
        // Bytes of `ubuf` before the body: the response head.
        mut skip: usize,
    ) -> Result<bool, ()> {
        let mut left = match mode {
            Mode::Length(n) => n,
            _ => 0,
        };
        let mut dec = ChunkedDecoder::new();
        let mut trailer = Vec::new();
        loop {
            // Move what is buffered into `out`, framed for the client.
            let done = match mode {
                Mode::None => {
                    self.ubuf.consume(skip);
                    true
                }
                Mode::Length(_) => {
                    let take = left.min((self.ubuf.end - skip) as u64) as usize;
                    let at = self.out.len();
                    let data = &self.ubuf.data[skip..skip + take];
                    self.out.extend_from_slice(data);
                    crate::filter::map_bytes(map, &mut self.out[at..]);
                    if let Some(f) = &mut self.fill {
                        f.tee(data);
                    }
                    if let Some(s) = &mut self.store {
                        s.write(data);
                    }
                    self.ubuf.consume(skip + take);
                    left -= take as u64;
                    left == 0
                }
                Mode::Chunked | Mode::Dechunk => {
                    let data = &self.ubuf.data[skip..self.ubuf.end];
                    let out = &mut self.out;
                    let mut fill = self.fill.as_deref_mut();
                    let mut store = self.store.as_deref_mut();
                    let chunked = mode == Mode::Chunked;
                    // Framed anew: the upstream's trailer goes on only as
                    // proxy_pass_trailers says, and add_trailer's are added.
                    let take = dec
                        .advance_full(
                            data,
                            |r| {
                                if r.is_empty() {
                                    return;
                                }
                                if let Some(f) = &mut fill {
                                    f.tee(&data[r.clone()]);
                                }
                                if let Some(s) = &mut store {
                                    s.write(&data[r.clone()]);
                                }
                                if chunked {
                                    push_hex(out, r.len() as u64);
                                    out.extend_from_slice(b"\r\n");
                                    out.extend_from_slice(&data[r]);
                                    out.extend_from_slice(b"\r\n");
                                } else {
                                    out.extend_from_slice(&data[r]);
                                }
                            },
                            |c| trailer.push(c),
                        )
                        .map_err(|_| ())?;
                    self.ubuf.consume(skip + take);
                    if trailer.len() > HEAD_BUF {
                        return Err(());
                    }
                    let done = dec.is_done();
                    if done && chunked {
                        if !pass_trailers(&mut self.x, edits, &trailer) {
                            return Err(());
                        }
                        self.wasm_trailers().await;
                        headers::last_chunk(&mut self.x, &mut self.out);
                    }
                    done
                }
                Mode::Encode | Mode::Raw => {
                    let data = &self.ubuf.data[skip..self.ubuf.end];
                    let n = data.len();
                    if n > 0 {
                        if mode == Mode::Encode {
                            push_hex(&mut self.out, n as u64);
                            self.out.extend_from_slice(b"\r\n");
                        }
                        self.out.extend_from_slice(data);
                        if let Some(f) = &mut self.fill {
                            f.tee(data);
                        }
                        if let Some(s) = &mut self.store {
                            s.write(data);
                        }
                        if mode == Mode::Encode {
                            self.out.extend_from_slice(b"\r\n");
                        }
                    }
                    self.ubuf.consume(skip + n);
                    false
                }
            };
            skip = 0;
            if done {
                self.flush_last().await?;
                return Ok(true);
            }
            if self.out.len() >= BODY_BUF || self.x.unbuffered && !self.out.is_empty() {
                self.flush().await?;
            }
            // Throttled responses read at most a second's worth at a time.
            let max = match self.x.bandwidth {
                Some(b) if self.x.paced >= b.after => {
                    (b.rate as usize).clamp(HEAD_BUF.min(BODY_BUF), BODY_BUF)
                }
                _ => BODY_BUF,
            };
            let max = self.x.shared_chunk(max as u64) as usize;
            match self.read_upstream(up, max, t).await {
                Ok(0) if matches!(mode, Mode::Encode | Mode::Raw) => {
                    if mode == Mode::Encode {
                        headers::last_chunk(&mut self.x, &mut self.out);
                    }
                    self.flush_last().await?;
                    return Ok(false);
                }
                // Truncated upstream response: nginx closes the client
                // connection so the client sees the truncation.
                Ok(0) | Err(_) => {
                    let _ = self.flush().await;
                    return Err(());
                }
                Ok(_) => {}
            }
        }
    }

    /// Reads more of the upstream body into `ubuf`, then waits as long as
    /// the route's limit_rate asks: the bytes read so far may be at most a
    /// second's worth more than the time since the body started allows, as
    /// nginx's event pipe counts them.
    async fn read_upstream<S: AsyncRead + Unpin>(
        &mut self,
        up: &mut S,
        max: usize,
        t: Duration,
    ) -> Result<usize, Fail> {
        let next = read(up, &mut self.ubuf, max, t);
        let n = crate::log::during(&mut self.x, next).await?;
        let pace = self.x.upstream_pace;
        if pace.rate != 0 {
            let before = self.x.upstream_read;
            self.x.upstream_read += n as u64;
            crate::static_file::throttle(pace, before, self.x.upstream_read, self.x.upstream_since)
                .await;
        }
        Ok(n)
    }

    /// Starts counting upstream body reads for proxy_limit_rate.
    pub(crate) fn pace_upstream(&mut self, rate: u64) {
        self.x.upstream_pace.rate = rate;
        self.x.upstream_read = 0;
        self.x.upstream_since = Instant::now();
    }

    /// Reads the upstream response body into the cache only: a background
    /// update, whose client was answered from the stale entry.
    pub(crate) async fn body_store<S: AsyncRead + Unpin>(
        &mut self,
        up: &mut S,
        t: Duration,
    ) -> bool {
        let mode = match self.resp.body {
            Body::None => Mode::None,
            Body::Length(n) => Mode::Length(n),
            Body::Chunked => Mode::Dechunk,
            Body::Close => Mode::Raw,
        };
        self.ubuf.consume(self.resp.head_len);
        let r = self.store_body(up, mode, t).await;
        self.fill_done = r.is_ok();
        r == Ok(true)
    }

    /// Reads the upstream body in `mode` into the cache without sending it.
    /// Returns whether the upstream is at a message boundary afterwards.
    async fn store_body<S: AsyncRead + Unpin>(
        &mut self,
        up: &mut S,
        mode: Mode,
        t: Duration,
    ) -> Result<bool, ()> {
        let mut left = match mode {
            Mode::Length(n) => n,
            _ => 0,
        };
        let mut dec = ChunkedDecoder::new();
        loop {
            let data = &self.ubuf.data[..self.ubuf.end];
            let mut fill = self.fill.as_deref_mut();
            let mut store = self.store.as_deref_mut();
            let done = match mode {
                Mode::None => true,
                Mode::Length(_) => {
                    let take = left.min(data.len() as u64) as usize;
                    if let Some(f) = &mut fill {
                        f.tee(&data[..take]);
                    }
                    if let Some(s) = &mut store {
                        s.write(&data[..take]);
                    }
                    self.ubuf.consume(take);
                    left -= take as u64;
                    left == 0
                }
                Mode::Chunked | Mode::Dechunk => {
                    let take = dec
                        .advance_with(data, |r| {
                            if let Some(f) = &mut fill {
                                f.tee(&data[r.clone()]);
                            }
                            if let Some(s) = &mut store {
                                s.write(&data[r]);
                            }
                        })
                        .map_err(|_| ())?;
                    self.ubuf.consume(take);
                    dec.is_done()
                }
                Mode::Encode | Mode::Raw => {
                    if let Some(f) = &mut fill {
                        f.tee(data);
                    }
                    if let Some(s) = &mut store {
                        s.write(data);
                    }
                    self.ubuf.end = 0;
                    false
                }
            };
            if done {
                return Ok(true);
            }
            match self.read_upstream(up, BODY_BUF, t).await {
                Ok(0) if matches!(mode, Mode::Encode | Mode::Raw) => return Ok(false),
                Ok(0) | Err(_) => return Err(()),
                Ok(_) => {}
            }
        }
    }
}

impl Conn {
    /// nginx early_hints: the upstream 103 in `resp` goes on to the client,
    /// less the headers hidden from the final response, when a template of
    /// the route holds. Only for the main request of an HTTP/1.1 client;
    /// HTTP/2 and HTTP/3 streams get it through their pipe.
    async fn early_hints(&mut self, edits: Option<&ProxyEdits>) -> Result<(), ()> {
        if self.x.is_sub() || self.x.req.version != Version::Http11 || !self.hints_wanted() {
            return Ok(());
        }
        let data = &self.ubuf.data;
        let mut out = Vec::with_capacity(256);
        for h in self.resp.headers.iter() {
            let name = h.name.get(data);
            if h.kind.is_hop_by_hop() || hidden(name, edits) {
                continue;
            }
            out.extend_from_slice(name);
            out.extend_from_slice(b": ");
            out.extend_from_slice(h.value.get(data));
            out.extend_from_slice(b"\r\n");
        }
        // nginx sends nothing for a 103 without fields.
        if out.is_empty() {
            return Ok(());
        }
        let mut msg = Vec::with_capacity(out.len() + 32);
        msg.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\n");
        msg.extend_from_slice(&out);
        msg.extend_from_slice(b"\r\n");
        self.client
            .send(&msg, self.x.http.send_timeout)
            .await
            .map_err(|_| ())
    }

    fn hints_wanted(&mut self) -> bool {
        let http = std::sync::Arc::clone(&self.x.http);
        http.early_hints.iter().any(|t| {
            crate::vars::expand(&mut self.x, t);
            !self.x.tmpl.is_empty() && self.x.tmpl != b"0"
        })
    }
}

/// Whether the upstream header `name` stays from the client: hidden by
/// default (Date, Server, X-Pad, X-Accel-*) or by the route, and not passed.
fn hidden(name: &[u8], edits: Option<&ProxyEdits>) -> bool {
    let hidden = [&b"date"[..], b"server", b"x-pad"]
        .iter()
        .any(|n| name.eq_ignore_ascii_case(n))
        || (name.len() > 8 && name[..8].eq_ignore_ascii_case(b"x-accel-"))
        || edits.is_some_and(|e| e.hides(name));
    hidden && !edits.is_some_and(|e| e.passes(name))
}

/// Whether the route saves upstream responses (proxy_store): the body is
/// then relayed whole, not as a forced range.
pub(crate) fn stores(route: &Route) -> bool {
    route.cache.is_none() && route.edits.as_deref().is_some_and(|e| e.store.is_some())
}

/// Keeps the field lines of the upstream trailer `raw` that go on to the
/// client in `x.up_trailers` (nginx proxy_pass_trailers): none when it is
/// off, otherwise all but the hidden headers. False for an invalid field
/// line, which nginx treats as an upstream error.
fn pass_trailers(x: &mut Exchange, edits: Option<&ProxyEdits>, raw: &[u8]) -> bool {
    x.up_trailers.clear();
    if !x.pass_trailers {
        return true;
    }
    for line in raw.split_inclusive(|&c| c == b'\n') {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(colon) = line.iter().position(|&c| c == b':') else {
            return false;
        };
        let name = &line[..colon];
        if !proxelo_http1::is_token(name) {
            return false;
        }
        if hidden(name, edits) {
            continue;
        }
        x.up_trailers.extend_from_slice(name);
        x.up_trailers.extend_from_slice(b": ");
        x.up_trailers
            .extend_from_slice(line[colon + 1..].trim_ascii());
        x.up_trailers.extend_from_slice(b"\r\n");
    }
    true
}
