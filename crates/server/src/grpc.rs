//! grpc_pass over HTTP/2 without TLS.
//!
//! Requests to a target share one HTTP/2 connection. The request body is
//! read first (as nginx limits it with client_max_body_size), then the
//! response streams back as an HTTP/1.1 chunked message whose trailer
//! section carries the gRPC trailers, so the HTTP/2 front end can send them
//! as trailers again. gRPC-Web requests are translated on the way
//! ([`crate::grpcweb`]), and so are HTTP requests with JSON
//! ([`crate::transcode`]). A call over HTTP/1.x may get its trailers as
//! headers ([`Bridge`]).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Instant;

use bytes::{BufMut, Bytes, BytesMut};
use h2::RecvStream;
use h2::client::SendRequest;
use http::{HeaderMap, HeaderName, HeaderValue, Request};
use proxelo_http1::{HeaderKind, Method, parse_response, push_hex, push_u64};
use proxelo_snapshot::{Proxy, Route, TimeMetric, TranscodeRule};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::time::timeout;

use crate::conn::{Conn, KeepAlive};
use crate::grpcweb::Web;
use crate::proxy_status::Failure;
use crate::transcode::{self, Lines};
use crate::upstream::{Choice, ConnectError, Pool, State};
use crate::{Active, headers, reply};

/// Frames an HTTP/2 response body as HTTP/1.1 chunked data, ending with
/// the trailers.
struct Chunked<'a> {
    body: RecvStream,
    pending: Vec<u8>,
    at: usize,
    trailers: bool,
    done: bool,
    /// The response is gRPC-Web: the trailers are a frame of the body.
    web: Option<Web>,
    /// The response is a stream of JSON lines.
    lines: Option<Lines<'a>>,
    /// grpc-status of the trailers.
    status: Option<u32>,
}

/// A gRPC call made over HTTP/1.x, answered in one piece.
#[derive(Clone, Copy)]
struct Bridge {
    /// The bodies are messages without their gRPC frame.
    bare: bool,
    ignore_query: bool,
}

impl Bridge {
    fn of(p: &Proxy, x: &crate::exchange::Exchange) -> Option<Self> {
        let conf = p.http1_bridge.as_ref()?;
        if x.h2 || x.h3 {
            return None;
        }
        let t = x.request_header(b"content-type")?;
        let bare = conf.upgrade_protobuf
            && [&b"application/protobuf"[..], b"application/x-protobuf"]
                .iter()
                .any(|p| t.trim_ascii().eq_ignore_ascii_case(p));
        let call = crate::grpcweb::is_grpc(t) && Web::of(x).is_none();
        (bare || call).then_some(Self {
            bare,
            ignore_query: conf.ignore_query,
        })
    }
}

fn grpc_status(map: &HeaderMap) -> Option<u32> {
    map.get("grpc-status")?.to_str().ok()?.parse().ok()
}

fn push_chunk(out: &mut Vec<u8>, data: &[u8]) {
    push_hex(out, data.len() as u64);
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
}

/// The upstream's stream is not gRPC of the rule's message.
fn bad() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn push_fields(out: &mut Vec<u8>, map: &HeaderMap) {
    for (name, value) in map {
        out.extend_from_slice(name.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
}

impl AsyncRead for Chunked<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        loop {
            if me.at < me.pending.len() {
                let n = (me.pending.len() - me.at).min(buf.remaining());
                buf.put_slice(&me.pending[me.at..me.at + n]);
                me.at += n;
                return Poll::Ready(Ok(()));
            }
            if me.done {
                return Poll::Ready(Ok(()));
            }
            me.pending.clear();
            me.at = 0;
            if me.trailers {
                let t = ready!(me.body.poll_trailers(cx)).map_err(io::Error::other)?;
                me.status = t.as_ref().and_then(grpc_status);
                if let Some(l) = &me.lines {
                    let t = t.unwrap_or_default();
                    let last = l.end(&t).map_err(|()| bad())?;
                    if !last.is_empty() {
                        push_chunk(&mut me.pending, &last);
                    }
                    me.pending.extend_from_slice(b"0\r\n");
                    if l.status_in_trailers() {
                        push_fields(&mut me.pending, &t);
                    }
                    me.pending.extend_from_slice(b"\r\n");
                    me.done = true;
                    continue;
                }
                match (me.web, t) {
                    (Some(web), t) => {
                        let frame = Web::trailers(&t.unwrap_or_default());
                        push_chunk(&mut me.pending, &web.encode(&frame));
                        me.pending.extend_from_slice(b"0\r\n");
                    }
                    (None, t) => {
                        me.pending.extend_from_slice(b"0\r\n");
                        if let Some(t) = t {
                            push_fields(&mut me.pending, &t);
                        }
                    }
                }
                me.pending.extend_from_slice(b"\r\n");
                me.done = true;
                continue;
            }
            match ready!(me.body.poll_data(cx)) {
                Some(Ok(data)) => {
                    let _ = me.body.flow_control().release_capacity(data.len());
                    if let Some(l) = &mut me.lines {
                        let lines = l.push(&data).map_err(|()| bad())?;
                        if !lines.is_empty() {
                            push_chunk(&mut me.pending, &lines);
                        }
                    } else if !data.is_empty() {
                        match me.web {
                            Some(web) => push_chunk(&mut me.pending, &web.encode(&data)),
                            None => push_chunk(&mut me.pending, &data),
                        }
                    }
                }
                Some(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
                None => me.trailers = true,
            }
        }
    }
}

/// The shared connection to target `i`, made when missing or closed, from
/// `local` (grpc_bind; as with nginx keepalive, a live connection is used
/// whatever it was bound to); over TLS when the upstream has it (nginx
/// grpcs://).
pub(crate) async fn sender(
    ups: &State,
    i: usize,
    client: Option<crate::upstream::Client>,
    p: &Proxy,
    local: Option<crate::edits::Local>,
) -> Result<SendRequest<Bytes>, u16> {
    connection(
        ups,
        i,
        client,
        p.connect_timeout,
        local,
        p.socket_keepalive,
        p.socket,
    )
    .await
}

/// [`sender`] with the connection settings given one by one. When connections
/// serve one client each, every call makes its own.
pub(crate) async fn connection(
    ups: &State,
    i: usize,
    client: Option<crate::upstream::Client>,
    connect_timeout: std::time::Duration,
    local: Option<crate::edits::Local>,
    keepalive: bool,
    socket: proxelo_snapshot::Buffers,
) -> Result<SendRequest<Bytes>, u16> {
    let pool = &ups.pools()[i];
    if ups.per_client() {
        return handshake(ups, i, client, connect_timeout, local, keepalive, socket).await;
    }
    let mut slot = pool.h2.lock().await;
    if let Some(s) = slot.as_ref() {
        let mut s = s.clone();
        if std::future::poll_fn(|cx| s.poll_ready(cx)).await.is_ok() {
            return Ok(s);
        }
        *slot = None;
    }
    let send = handshake(ups, i, client, connect_timeout, local, keepalive, socket).await?;
    *slot = Some(send.clone());
    Ok(send)
}

/// A new HTTP/2 connection to target `i`; it closes with its last handle and
/// stream.
async fn handshake(
    ups: &State,
    i: usize,
    client: Option<crate::upstream::Client>,
    connect_timeout: std::time::Duration,
    local: Option<crate::edits::Local>,
    keepalive: bool,
    socket: proxelo_snapshot::Buffers,
) -> Result<SendRequest<Bytes>, u16> {
    let up = match ups
        .connect_h2(
            ups.slot(i),
            client,
            connect_timeout,
            local,
            keepalive,
            socket,
        )
        .await
    {
        Ok(s) => s,
        Err(ConnectError::Failed) => return Err(502),
        Err(ConnectError::TimedOut) => return Err(504),
    };
    let (send, conn) = match timeout(connect_timeout, h2::client::handshake(up)).await {
        Ok(Ok(h)) => h,
        Ok(Err(_)) => return Err(502),
        Err(_) => return Err(504),
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(send)
}

/// The gRPC frame of `m`: uncompressed, with its length.
pub(crate) fn frame(m: &impl prost::Message) -> Bytes {
    let mut b = BytesMut::with_capacity(5 + m.encoded_len());
    b.put_u8(0);
    b.put_u32(m.encoded_len() as u32);
    m.encode(&mut b).expect("BytesMut grows");
    b.freeze()
}

/// The message in a gRPC response body of one uncompressed frame.
pub(crate) fn unframe(data: &[u8]) -> Option<&[u8]> {
    let (&flag, rest) = data.split_first()?;
    let len = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize;
    (flag == 0).then_some(())?;
    rest.get(4..4 + len)
}

/// The head of a call of `path` on target `i`.
pub(crate) fn call_head(ups: &State, i: usize, path: &str) -> Option<Request<()>> {
    let authority = if ups.host.is_empty() {
        ups.pools()[i].addr.to_string()
    } else {
        ups.host.to_string()
    };
    let scheme = if ups.has_tls() { "https" } else { "http" };
    Request::builder()
        .method(http::Method::POST)
        .uri(format!("{scheme}://{authority}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .ok()
}

/// One unary call of `path` on target `i`: the response message, at most
/// `max` bytes. `None` for a failed call or a status other than OK.
pub(crate) async fn unary<R: prost::Message + Default>(
    ups: &State,
    i: usize,
    connect_timeout: std::time::Duration,
    path: &str,
    req: &impl prost::Message,
    max: usize,
) -> Option<R> {
    let mut send = connection(
        ups,
        i,
        None,
        connect_timeout,
        None,
        false,
        Default::default(),
    )
    .await
    .ok()?;
    let head = call_head(ups, i, path)?;
    let (resp, mut stream) = send.send_request(head, false).ok()?;
    stream.send_data(frame(req), true).ok()?;
    let resp = resp.await.ok()?;
    if resp.status() != 200 {
        return None;
    }
    // A Trailers-Only answer carries grpc-status in the head.
    let head_status = resp.headers().get("grpc-status").cloned();
    let mut body = resp.into_body();
    let mut data = BytesMut::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.ok()?;
        let _ = body.flow_control().release_capacity(chunk.len());
        data.extend_from_slice(&chunk);
        if data.len() > 5 + max {
            return None;
        }
    }
    let trailers = body.trailers().await.ok()?;
    let status = head_status.or_else(|| trailers.and_then(|t| t.get("grpc-status").cloned()));
    if status.as_ref().map(|s| s.as_bytes()) != Some(b"0") {
        return None;
    }
    R::decode(unframe(&data)?).ok()
}

impl Conn {
    /// grpc_pass. `Err` carries the status to answer, which an error page
    /// may replace.
    pub async fn grpc(
        &mut self,
        active: &Active,
        p: &Proxy,
        route: &Route,
    ) -> Result<KeepAlive, u16> {
        if let Some(keep) = self.read_body().await {
            return Ok(keep);
        }
        let web = p.grpc_web.then(|| Web::of(&self.x)).flatten();
        if web.is_some_and(|w| w.text_body) {
            self.gw_body = crate::grpcweb::decode(&self.gw_body).ok_or(400u16)?;
        }
        let bridge = Bridge::of(p, &self.x);
        let bare = bridge.is_some_and(|b| b.bare);
        if bare {
            self.gw_body = transcode::framed(&self.gw_body).ok_or(413u16)?;
        }
        let mut rule = None;
        if let Some(t) = &p.transcoder
            && !bare
            && !self
                .x
                .request_header(b"content-type")
                .is_some_and(crate::grpcweb::is_grpc)
        {
            let method = self.x.req.method_span.get(&self.x.head);
            match t.find(method, &self.x.path, &self.x.args) {
                Some(m) if m.unknown_query && t.pass_unmatched => {}
                Some(m) if m.unknown_query => return Err(400),
                Some(m) => {
                    let message = m.request(&self.x.args, &self.gw_body).ok_or(400u16)?;
                    self.gw_body = transcode::framed(&message).ok_or(413u16)?;
                    rule = Some(m.rule);
                }
                None if t.pass_unmatched => {}
                None => return Err(404),
            }
        }
        // nginx grpc_pass passes the upstream's trailers (grpc-status).
        self.x.pass_trailers = true;
        let (upstream, ups) =
            crate::dynamic::upstream(active, &mut self.x, p.upstream, p.target.as_deref(), true)
                .await?;
        self.x.failure = None;
        let _admitted = ups.admit().map_err(|(status, why)| {
            self.x.failure = why;
            status
        })?;
        let mut choice = Choice {
            prefer: self.sticky(active, upstream),
            ..Default::default()
        };
        self.balancing_key(active, upstream);
        let mut tries = 0u32;
        let mut status = 502;
        let first = Instant::now();
        loop {
            if p.tries != 0 && tries >= p.tries
                || tries > 0 && crate::upstream::next_expired(p.next_timeout, first)
            {
                return Err(status);
            }
            if tries > 0 {
                crate::upstream::retry(p, &ups, &mut choice, tries, self.x.started)
                    .await
                    .map_err(|e| self.x.no_retry(e, status))?;
            }
            let Some(mut picked) = ups.pick(&mut choice, &self.x.tmpl) else {
                self.x.failure.get_or_insert(Failure::NoTarget);
                return Err(status);
            };
            let deadline = crate::upstream::deadline(p, self.x.started);
            if deadline.is_some_and(|d| d <= Instant::now()) {
                self.x.failure = Some(Failure::Timeout);
                return Err(504);
            }
            tries += 1;
            let i = picked.index;
            let pool = &ups.pools()[i];
            self.x.sent.upstream_addr = Some(pool.addr.clone());
            let started = Instant::now();
            let local = crate::edits::bind(&mut self.x, route.edits.as_deref());
            let send = match sender(&ups, i, ups.client(&self.x), p, local).await {
                Ok(s) => s,
                Err(st) => {
                    ups.errored(i);
                    active.metrics.upstream_failure(upstream, i);
                    self.x.failure = Some(Failure::connecting(st));
                    status = st;
                    let allowed = if st == 504 {
                        p.next.timeout
                    } else {
                        p.next.error
                    };
                    if !allowed {
                        return Err(status);
                    }
                    continue;
                }
            };
            self.x.sent.upstream_connect = Some(started.elapsed().as_secs_f64());
            let req = self
                .grpc_request(&ups, pool, route, web.is_some(), rule, bridge)
                .map_err(|()| 500u16)?;
            // The body was read in full, so the request can go again; once it
            // went out only when the method allows (grpc_next_upstream
            // non_idempotent).
            let replayable = p.next.non_idempotent || crate::proxy::idempotent(self.x.req.method);
            let last = !replayable
                || !ups.can_retry(p, choice.tried)
                || (p.tries != 0 && tries >= p.tries)
                || crate::upstream::next_expired(p.next_timeout, first);
            let exchanged =
                crate::upstream::until(deadline, self.grpc_exchange(send, req, p)).await;
            // The deadline is the request's, not the target's fault.
            let Some(exchanged) = exchanged else {
                self.x.failure = Some(Failure::Timeout);
                return Err(504);
            };
            let resp = match exchanged {
                Ok(r) => r,
                Err(st) => {
                    ups.errored(i);
                    active.metrics.upstream_failure(upstream, i);
                    self.x.failure = Some(Failure::exchanging(st));
                    status = st;
                    let allowed = if st == 504 {
                        p.next.timeout
                    } else {
                        p.next.error
                    };
                    if last || !allowed {
                        return Err(st);
                    }
                    continue;
                }
            };
            self.x.failure = None;
            let st = resp.status().as_u16();
            ups.outcome(i, crate::upstream::Outcome::Status(st));
            if p.next.on_status(st) {
                if !matches!(st, 403 | 404) {
                    ups.failed(i);
                }
                if !last {
                    active
                        .metrics
                        .upstream_response(upstream, i, st, started.elapsed());
                    self.x.sent.upstream_status = st;
                    status = 502;
                    continue;
                }
            } else {
                ups.succeeded(i);
                picked.reached(TimeMetric::Header);
            }
            let (parts, mut body) = resp.into_parts();
            self.x.sent.upstream_status = st;
            self.x.sent.upstream_header = Some(started.elapsed().as_secs_f64());
            self.sticky_cookie(active, upstream, i);
            // The response as an HTTP/1.1 head in `ubuf`.
            let end = body.is_end_stream();
            // Only a gRPC answer is translated: another one, such as a load
            // balancer's error page, goes on as it is.
            let ctype = parts.headers.get(http::header::CONTENT_TYPE);
            let web = web.and_then(|w| Some((w, w.content_type(ctype?.as_bytes())?)));
            let rule =
                rule.filter(|_| ctype.is_some_and(|t| crate::grpcweb::is_grpc(t.as_bytes())));
            // One turned into JSON is told by its HTTP status.
            if rule.is_none() && ctype.is_some_and(|t| crate::grpcweb::is_grpc(t.as_bytes())) {
                self.x.grpc_status = Some(grpc_status(&parts.headers));
            }
            // A stream that failed at once has an HTTP status too.
            let stream = rule.filter(|r| r.server_streaming && !end);
            // The answer when it is read in full first.
            let mut json = None;
            if bridge.is_some() && self.x.grpc_status.is_some() && !end {
                let read = transcode::bridged(&mut body, bare, p.read_timeout);
                match crate::upstream::until(deadline, read)
                    .await
                    .unwrap_or(Err(504))
                {
                    Ok(mut answer) => {
                        if answer.status == 200 {
                            answer.status = st;
                        }
                        if let Some((_, v)) =
                            answer.fields.iter().find(|(n, _)| *n == "grpc-status")
                        {
                            let code = v.to_str().ok().and_then(|v| v.parse().ok());
                            self.x.grpc_status = Some(code);
                        }
                        json = Some(answer);
                    }
                    Err(e) => {
                        active.metrics.upstream_failure(upstream, i);
                        self.x.failure = Some(Failure::exchanging(e));
                        return Err(e);
                    }
                }
            }
            if let Some(r) = rule
                && stream.is_none()
            {
                let read = transcode::unary(r, &parts.headers, &mut body, p.read_timeout);
                match crate::upstream::until(deadline, read)
                    .await
                    .unwrap_or(Err(504))
                {
                    Ok(answer) => json = Some(answer),
                    Err(e) => {
                        active.metrics.upstream_failure(upstream, i);
                        self.x.failure = Some(Failure::exchanging(e));
                        return Err(e);
                    }
                }
            }
            // The client's status; `st` stays the upstream's.
            let answer = json.as_ref().map_or(st, |a| a.status);
            let head = &mut self.gw_body;
            head.clear();
            head.extend_from_slice(b"HTTP/1.1 ");
            push_u64(head, u64::from(answer));
            head.extend_from_slice(b" ");
            head.extend_from_slice(proxelo_http1::reason(answer).as_bytes());
            head.extend_from_slice(b"\r\n");
            for (name, value) in &parts.headers {
                if name == http::header::CONTENT_LENGTH && !end
                    || rule.is_some() && transcode::drops_response(name)
                    || json
                        .as_ref()
                        .is_some_and(|a| a.fields.iter().any(|(n, _)| name == n))
                {
                    continue;
                }
                let value = match &web {
                    Some((_, t)) if name == http::header::CONTENT_TYPE => t,
                    _ => value.as_bytes(),
                };
                head.extend_from_slice(name.as_str().as_bytes());
                head.extend_from_slice(b": ");
                head.extend_from_slice(value);
                head.extend_from_slice(b"\r\n");
            }
            if let Some(r) = rule {
                head.extend_from_slice(b"Content-Type: ");
                head.extend_from_slice(transcode::content_type(r));
                head.extend_from_slice(b"\r\n");
            }
            if let Some(a) = &json {
                for (name, value) in &a.fields {
                    head.extend_from_slice(name.as_bytes());
                    head.extend_from_slice(b": ");
                    head.extend_from_slice(value.as_bytes());
                    head.extend_from_slice(b"\r\n");
                }
                head.extend_from_slice(b"Content-Length: ");
                push_u64(head, a.body.len() as u64);
                head.extend_from_slice(b"\r\n\r\n");
            } else if end {
                head.extend_from_slice(b"Content-Length: 0\r\n\r\n");
            } else {
                head.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
            }
            std::mem::swap(&mut self.ubuf.data, head);
            self.ubuf.end = self.ubuf.data.len();
            let is_head = self.x.req.method == Method::Head;
            if !matches!(
                parse_response(self.ubuf.filled(), is_head, &mut self.resp),
                Ok(true)
            ) {
                return Err(502);
            }
            self.keep_up_head();
            self.sticky_learn(active, upstream, i, true);
            if self.intercepts(p, route, answer) {
                self.sticky_learn(active, upstream, i, false);
                active
                    .metrics
                    .upstream_response(upstream, i, st, started.elapsed());
                return Err(answer);
            }
            let mut rd = Chunked {
                body,
                done: end || json.is_some(),
                pending: json.map(|a| a.body).unwrap_or_default(),
                at: 0,
                trailers: false,
                web: web.map(|(w, _)| w),
                lines: stream.map(Lines::new),
                status: None,
            };
            let relayed =
                crate::upstream::until(deadline, self.relay(&mut rd, route, p.read_timeout)).await;
            if let (Some(None), Some(s)) = (self.x.grpc_status, rd.status) {
                self.x.grpc_status = Some(Some(s));
            }
            // Past the deadline: a 504 while nothing went to the client,
            // else the response is cut off.
            let Some((keep, complete)) = relayed else {
                if self.x.sent.bytes == 0 {
                    self.x.req.keep_alive = false;
                    return Err(504);
                }
                return Ok(false);
            };
            if complete && !p.next.on_status(st) {
                picked.reached(TimeMetric::LastByte);
            }
            self.x.sent.upstream_response = Some(started.elapsed().as_secs_f64());
            active
                .metrics
                .upstream_response(upstream, i, st, started.elapsed());
            self.sticky_learn(active, upstream, i, false);
            return Ok(keep);
        }
    }

    /// The request for the upstream: the client's headers without
    /// connection-specific ones, the route's request headers, and TE:
    /// trailers, as nginx's grpc module sends. With `web` the client's
    /// Content-Type is gRPC-Web's and becomes gRPC's; with `rule` the request
    /// is a call of its method. With `bridge` it came over HTTP/1.x.
    fn grpc_request(
        &mut self,
        ups: &crate::upstream::State,
        pool: &Pool,
        route: &Route,
        web: bool,
        rule: Option<&TranscodeRule>,
        bridge: Option<Bridge>,
    ) -> Result<Request<()>, ()> {
        let mut path = std::mem::take(&mut self.x.scratch);
        path.clear();
        if let Some(r) = rule {
            path.extend_from_slice(r.path.as_bytes());
        } else if self.x.uri_changed {
            reply::push_uri_path(&mut path, &self.x.path);
            if !self.x.args.is_empty() {
                path.push(b'?');
                path.extend_from_slice(&self.x.args);
            }
        } else {
            path.extend_from_slice(self.x.req.target.get(&self.x.head));
        }
        if bridge.is_some_and(|b| b.ignore_query)
            && let Some(q) = path.iter().position(|&c| c == b'?')
        {
            path.truncate(q);
        }
        let authority = if ups.host.is_empty() {
            match &pool.addr {
                proxelo_snapshot::TargetAddr::Inet(a) => a.to_string(),
                proxelo_snapshot::TargetAddr::Unix(_) => "localhost".into(),
            }
        } else {
            ups.host.to_string()
        };
        // Of the upstream's connection, as in nginx, unless it is set.
        let https = self.x.set_https.unwrap_or(ups.has_tls());
        let uri = http::Uri::builder()
            .scheme(if https { "https" } else { "http" })
            .authority(authority)
            .path_and_query(path.as_slice())
            .build();
        self.x.scratch = path;
        let method = match rule {
            Some(_) => http::Method::POST,
            None => http::Method::from_bytes(self.x.req.method_span.get(&self.x.head))
                .map_err(|_| ())?,
        };
        let mut req = Request::builder()
            .method(method)
            .uri(uri.map_err(|_| ())?)
            .body(())
            .map_err(|_| ())?;
        let ops = &route.request_headers;
        let map = req.headers_mut();
        for h in self.x.req.headers.iter() {
            let name = h.name.get(&self.x.head);
            if h.kind.is_hop_by_hop()
                || matches!(
                    h.kind,
                    HeaderKind::Host | HeaderKind::Expect | HeaderKind::ContentLength
                )
                || (!ops.is_empty() && ops.drops(name))
                || self.x.auth_owns(name)
                || rule.is_some() && transcode::drops_request(name)
            {
                continue;
            }
            let mut value = std::borrow::Cow::Borrowed(h.value.get(&self.x.head));
            if web {
                // Accept names a format only this hop speaks.
                if name.eq_ignore_ascii_case(b"accept") {
                    continue;
                }
                if name.eq_ignore_ascii_case(b"content-type") {
                    value = crate::grpcweb::upstream_type(&value).into();
                }
            }
            let (Ok(n), Ok(v)) = (
                HeaderName::from_bytes(name),
                HeaderValue::from_bytes(&value),
            ) else {
                continue;
            };
            map.append(n, v);
        }
        if rule.is_some() || bridge.is_some_and(|b| b.bare) {
            map.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/grpc"),
            );
        }
        if !ops.is_empty() || !self.x.auth_resp.is_empty() {
            let mut lines = std::mem::take(&mut self.out);
            lines.clear();
            headers::request(&mut self.x, ops, None, &mut lines);
            lines.extend_from_slice(&self.x.auth_resp);
            for line in lines.split(|&c| c == b'\n') {
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                let Some(colon) = line.iter().position(|&c| c == b':') else {
                    continue;
                };
                if let (Ok(n), Ok(v)) = (
                    HeaderName::from_bytes(&line[..colon]),
                    HeaderValue::from_bytes(line[colon + 1..].trim_ascii()),
                ) {
                    map.append(n, v);
                }
            }
            self.out = lines;
        }
        map.insert(http::header::TE, HeaderValue::from_static("trailers"));
        if let Some(t) = self.x.trace.filter(|t| !t.detached) {
            let mut v = Vec::with_capacity(55);
            t.traceparent(&mut v);
            if let Ok(v) = HeaderValue::from_bytes(&v) {
                map.insert(HeaderName::from_static("traceparent"), v);
            }
        }
        if !self.gw_body.is_empty() {
            map.insert(
                http::header::CONTENT_LENGTH,
                HeaderValue::from(self.gw_body.len()),
            );
        }
        Ok(req)
    }

    /// Sends `req` with the body in `gw_body` and waits for the response
    /// head.
    async fn grpc_exchange(
        &mut self,
        mut send: SendRequest<Bytes>,
        req: Request<()>,
        p: &Proxy,
    ) -> Result<http::Response<RecvStream>, u16> {
        let empty = self.gw_body.is_empty();
        let (resp, mut body) = send.send_request(req, empty).map_err(|_| 502u16)?;
        if !empty {
            let data = Bytes::copy_from_slice(&self.gw_body);
            let sent = timeout(p.send_timeout, crate::h2::data(&mut body, data, true)).await;
            match sent {
                Ok(Ok(())) => {}
                Ok(Err(())) => return Err(502),
                Err(_) => return Err(504),
            }
        }
        match timeout(p.read_timeout, resp).await {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(_)) => Err(502),
            Err(_) => Err(504),
        }
    }
}
