//! Application server protocols: FastCGI, uwsgi and SCGI (nginx
//! fastcgi_pass, uwsgi_pass, scgi_pass) and memcached lookups
//! (memcached_pass).
//!
//! The request body is read in full first, as nginx buffers it for these
//! modules, so a failed attempt can be replayed and CONTENT_LENGTH is
//! known; with request buffering off it goes on as it arrives instead. The response is turned into an HTTP/1.1 head in `ubuf` and then
//! sent like a proxied one, so header operations, compression and limits
//! apply alike.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use proxelo_http1::{HeaderKind, Method, parse_response, push_u64};
use proxelo_snapshot::{Gateway, GatewayProtocol, Memcached, Proxy, ProxyEdits, Route, TimeMetric};
use tokio::io::{AsyncRead, ReadBuf};

use crate::conn::{BodyLeft, Conn, Fail, KeepAlive, Sink, upstream_fail};
use crate::io::write_timeout;
use crate::proxy::{HEAD_BUF, idempotent, read};
use crate::proxy_status::Failure;
use crate::upstream::{Choice, ConnectError, Picked, UpStream};
use crate::vars::expand;
use crate::{Active, reply};

const FCGI_BEGIN_REQUEST: u8 = 1;
const FCGI_END_REQUEST: u8 = 3;
const FCGI_PARAMS: u8 = 4;
const FCGI_STDIN: u8 = 5;
const FCGI_STDOUT: u8 = 6;
const FCGI_STDERR: u8 = 7;
/// Content bytes per record, as nginx writes them.
const FCGI_RECORD: usize = 32 * 1024;

/// The response stream of an attempt: the socket, or the FastCGI stdout
/// records read from it.
enum Up<'a> {
    Plain(&'a mut UpStream),
    Fcgi(Fcgi<'a>),
}

/// Yields the content of FCGI_STDOUT records and ends at FCGI_END_REQUEST;
/// other records, such as stderr, are skipped. A stderr record holding one
/// of `catch` fails the read (nginx fastcgi_catch_stderr); the caller
/// empties `catch` once the response head is in.
struct Fcgi<'a> {
    s: &'a mut UpStream,
    hdr: [u8; 8],
    have: usize,
    left: usize,
    pad: usize,
    kind: u8,
    done: bool,
    catch: &'a [Box<[u8]>],
    /// The stderr record being read, while `catch` is not empty.
    err: Vec<u8>,
}

impl<'a> Fcgi<'a> {
    fn new(s: &'a mut UpStream, catch: &'a [Box<[u8]>]) -> Self {
        Fcgi {
            s,
            hdr: [0; 8],
            have: 0,
            left: 0,
            pad: 0,
            kind: 0,
            done: false,
            catch,
            err: Vec::new(),
        }
    }

    /// Whether the stderr record read so far holds a caught string.
    fn caught(&self) -> bool {
        self.catch
            .iter()
            .any(|c| !c.is_empty() && self.err.windows(c.len()).any(|w| w == &c[..]))
    }
}

impl AsyncRead for Up<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Up::Plain(s) => Pin::new(&mut **s).poll_read(cx, buf),
            Up::Fcgi(f) => f.poll_read(cx, buf),
        }
    }
}

fn eof() -> io::Error {
    io::ErrorKind::UnexpectedEof.into()
}

impl Fcgi<'_> {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.done || buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if self.left > 0 && self.kind == FCGI_STDOUT {
                let n = self.left.min(buf.remaining());
                let mut part = ReadBuf::new(buf.initialize_unfilled_to(n));
                ready!(Pin::new(&mut *self.s).poll_read(cx, &mut part))?;
                let k = part.filled().len();
                if k == 0 {
                    return Poll::Ready(Err(eof()));
                }
                buf.advance(k);
                self.left -= k;
                return Poll::Ready(Ok(()));
            }
            if self.left > 0 || self.pad > 0 {
                let mut skip = [0u8; 512];
                let want = if self.left > 0 { self.left } else { self.pad };
                let mut part = ReadBuf::new(&mut skip[..want.min(512)]);
                ready!(Pin::new(&mut *self.s).poll_read(cx, &mut part))?;
                let k = part.filled().len();
                if k == 0 {
                    return Poll::Ready(Err(eof()));
                }
                if self.left > 0 {
                    self.left -= k;
                    if self.kind == FCGI_STDERR && !self.catch.is_empty() {
                        self.err.extend_from_slice(&skip[..k]);
                        if self.left == 0 && self.caught() {
                            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                        }
                    }
                } else {
                    self.pad -= k;
                }
                continue;
            }
            let mut part = ReadBuf::new(&mut self.hdr[self.have..]);
            ready!(Pin::new(&mut *self.s).poll_read(cx, &mut part))?;
            let k = part.filled().len();
            if k == 0 {
                return Poll::Ready(Err(eof()));
            }
            self.have += k;
            if self.have == 8 {
                self.have = 0;
                let h = self.hdr;
                if h[0] != 1 {
                    return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                }
                self.left = usize::from(u16::from_be_bytes([h[4], h[5]]));
                self.pad = usize::from(h[6]);
                self.kind = h[1];
                self.done = h[1] == FCGI_END_REQUEST;
                self.err.clear();
            }
        }
    }
}

fn fcgi_record(out: &mut Vec<u8>, kind: u8, content: &[u8]) {
    let pad = (8 - content.len() % 8) % 8;
    let len = content.len() as u16;
    out.extend_from_slice(&[1, kind, 0, 1]);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&[pad as u8, 0]);
    out.extend_from_slice(content);
    out.extend_from_slice(&[0; 8][..pad]);
}

fn fcgi_stream(out: &mut Vec<u8>, kind: u8, data: &[u8]) {
    for part in data.chunks(FCGI_RECORD) {
        fcgi_record(out, kind, part);
    }
    fcgi_record(out, kind, b"");
}

/// Request body bytes as FCGI_STDIN records, without the empty record that
/// ends the stream.
pub(crate) fn fcgi_stdin(out: &mut Vec<u8>, data: &[u8]) {
    for part in data.chunks(FCGI_RECORD) {
        fcgi_record(out, FCGI_STDIN, part);
    }
}

fn fcgi_len(out: &mut Vec<u8>, n: usize) {
    if n < 128 {
        out.push(n as u8);
    } else {
        out.extend_from_slice(&(n as u32 | 0x8000_0000).to_be_bytes());
    }
}

/// Appends one name-value pair in the protocol's encoding. `false` when it
/// does not fit (uwsgi lengths are 16 bits).
fn pair(proto: GatewayProtocol, out: &mut Vec<u8>, name: &[u8], value: &[u8]) -> bool {
    match proto {
        GatewayProtocol::FastCgi => {
            fcgi_len(out, name.len());
            fcgi_len(out, value.len());
            out.extend_from_slice(name);
            out.extend_from_slice(value);
        }
        GatewayProtocol::Scgi => {
            out.extend_from_slice(name);
            out.push(0);
            out.extend_from_slice(value);
            out.push(0);
        }
        GatewayProtocol::Uwsgi => {
            let (Ok(n), Ok(v)) = (u16::try_from(name.len()), u16::try_from(value.len())) else {
                return false;
            };
            out.extend_from_slice(&n.to_le_bytes());
            out.extend_from_slice(name);
            out.extend_from_slice(&v.to_le_bytes());
            out.extend_from_slice(value);
        }
    }
    true
}

/// The end of a CGI or HTTP response head, after its empty line; lines may
/// end in LF alone.
fn head_end(buf: &[u8]) -> Option<usize> {
    let mut i = 0;
    while let Some(n) = buf[i..].iter().position(|&c| c == b'\n') {
        let line = &buf[i..i + n];
        i += n + 1;
        if line.is_empty() || line == b"\r" {
            return Some(i);
        }
    }
    None
}

/// Rewrites the CGI or HTTP head `raw` as an HTTP/1.1 head with CRLF line
/// ends: a Status header gives the status, a Location without one 302,
/// otherwise 200 (RFC 3875 §6.2).
fn normalize_head(raw: &[u8], out: &mut Vec<u8>) -> Result<(), ()> {
    let mut lines = raw
        .split(|&c| c == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .filter(|l| !l.is_empty());
    out.clear();
    let mut first = lines.clone();
    if first.next().is_some_and(|l| l.starts_with(b"HTTP/")) {
        out.extend_from_slice(lines.next().unwrap_or_default());
        out.extend_from_slice(b"\r\n");
    } else {
        let mut status = None;
        let mut location = false;
        for l in lines.clone() {
            let (name, value) = header(l)?;
            if name.eq_ignore_ascii_case(b"status") {
                status = Some(value);
            } else if name.eq_ignore_ascii_case(b"location") {
                location = true;
            }
        }
        match status {
            Some(v) => {
                if v.len() < 3 || !v[..3].iter().all(u8::is_ascii_digit) {
                    return Err(());
                }
                out.extend_from_slice(b"HTTP/1.1 ");
                out.extend_from_slice(v);
            }
            None if location => out.extend_from_slice(b"HTTP/1.1 302 Moved Temporarily"),
            None => out.extend_from_slice(b"HTTP/1.1 200 OK"),
        }
        out.extend_from_slice(b"\r\n");
    }
    for l in lines {
        let (name, _) = header(l)?;
        if name.eq_ignore_ascii_case(b"status") {
            continue;
        }
        out.extend_from_slice(l);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    Ok(())
}

fn header(l: &[u8]) -> Result<(&[u8], &[u8]), ()> {
    let colon = l.iter().position(|&c| c == b':').ok_or(())?;
    Ok((&l[..colon], l[colon + 1..].trim_ascii()))
}

/// nginx NGX_ESCAPE_MEMCACHED: controls, space and `%`.
fn push_memcached_key(out: &mut Vec<u8>, key: &[u8]) {
    for &c in key {
        if c <= 0x20 || c == b'%' {
            out.push(b'%');
            out.push(b"0123456789ABCDEF"[usize::from(c >> 4)]);
            out.push(b"0123456789ABCDEF"[usize::from(c & 15)]);
        } else {
            out.push(c);
        }
    }
}

impl Conn {
    /// Reads the request body into `gw_body`. `Some` when the request was
    /// answered instead.
    pub(crate) async fn read_body(&mut self) -> Option<KeepAlive> {
        self.gw_body.clear();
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
        let mut body = std::mem::take(&mut self.gw_body);
        let r = self.pump_body(Sink::Collect(&mut body, u64::MAX)).await;
        // nginx sets $content_length for a chunked body once it is read;
        // without a body it stays empty.
        if matches!(self.x.req.body, proxelo_http1::Body::Chunked) {
            self.x.body_len = Some(body.len() as u64);
        }
        // nginx client_body_in_file_only: the body is also in a named file,
        // $request_body_file; the request is built from memory.
        let in_file = self.x.http.body_in_file;
        if r.is_ok() && in_file != proxelo_snapshot::BodyInFile::Off {
            self.x.spool.clear();
            self.x
                .spool
                .begin_named(in_file == proxelo_snapshot::BodyInFile::Clean);
            self.x.spool.push(&body);
            if let Some(f) = &mut self.x.spool.file
                && std::io::Write::flush(f).is_err()
            {
                self.x.spool.failed = true;
            }
            if self.x.spool.failed {
                self.gw_body = body;
                return Some(self.page(500).await);
            }
        }
        self.gw_body = body;
        match r {
            Ok(()) => None,
            Err(f) => {
                let Some(status) = f.client_status() else {
                    return Some(false);
                };
                self.x.req.keep_alive = false;
                Some(self.page(status).await)
            }
        }
    }

    /// Picks a target and connects to it, moving on to the next target as
    /// `p` allows. `Err` carries the status to answer.
    async fn connect<'a>(
        &mut self,
        active: &'a Active,
        p: &Proxy,
        choice: &mut Choice,
        tries: &mut u32,
        mut status: u16,
        edits: Option<&ProxyEdits>,
    ) -> Result<(Picked<'a>, UpStream, Instant), u16> {
        let ups = &active.upstreams[p.upstream as usize];
        let mut queue_deadline = None;
        let first = Instant::now();
        loop {
            if p.tries != 0 && *tries >= p.tries
                || *tries > 0 && crate::upstream::next_expired(p.next_timeout, first)
            {
                return Err(status);
            }
            if *tries > 0 {
                crate::upstream::retry(p, ups, choice, *tries, self.x.started)
                    .await
                    .map_err(|e| self.x.no_retry(e, status))?;
            }
            let Some(picked) = ups.pick(choice, &self.x.tmpl) else {
                if ups.full(choice.tried) {
                    let deadline = *queue_deadline.get_or_insert_with(|| ups.queue_deadline());
                    if ups.wait(Some(deadline)).await {
                        continue;
                    }
                    self.x.failure = Some(Failure::Overflow);
                }
                self.x.failure.get_or_insert(Failure::NoTarget);
                return Err(status);
            };
            *tries += 1;
            let i = picked.index;
            self.x.sent.upstream_addr = Some(ups.pools()[i].addr.clone());
            let Some(slot) = ups.reserve(i) else {
                self.x.failure = Some(Failure::Overflow);
                return Err(503);
            };
            let started = Instant::now();
            let local = crate::edits::bind(&mut self.x, edits);
            // TLS when the upstream has it (nginx uwsgis://, grpcs://).
            match ups
                .connect(
                    slot,
                    ups.client(&self.x),
                    p.connect_timeout,
                    local,
                    p.socket_keepalive,
                    p.socket,
                )
                .await
            {
                Ok(s) => {
                    self.x.sent.upstream_connect = Some(started.elapsed().as_secs_f64());
                    return Ok((picked, s, started));
                }
                Err(ConnectError::Failed) => {
                    self.x.failure = Some(Failure::Connect);
                    ups.errored(i);
                    active.metrics.upstream_failure(p.upstream, i);
                    status = 502;
                    if !p.next.error {
                        return Err(status);
                    }
                }
                Err(ConnectError::TimedOut) => {
                    self.x.failure = Some(Failure::ConnectTimeout);
                    ups.errored(i);
                    active.metrics.upstream_failure(p.upstream, i);
                    status = 504;
                    if !p.next.timeout {
                        return Err(status);
                    }
                }
            }
        }
    }

    /// Builds the request for `g` into `gw_buf` from the body in `gw_body`;
    /// without the body when `streamed` is its length. `Err` carries the
    /// status to answer.
    fn gateway_request(&mut self, g: &Gateway, streamed: Option<u64>) -> Result<(), u16> {
        let proto = g.protocol;
        // The application would look for the script outside its root.
        if proxelo_snapshot::climbs(&self.x.path) {
            return Err(404);
        }
        // $document_root, $fastcgi_script_name and $fastcgi_path_info.
        self.x.doc_root.clear();
        self.x.doc_root.extend_from_slice(&g.document_root);
        let mut caps = std::mem::take(&mut self.x.gw_caps);
        let split = match &g.split_path_info {
            Some(re) => re.captures(&self.x.path, &mut caps).map_err(|_| 500u16)?,
            None => false,
        };
        self.x.script_name.clear();
        self.x.path_info.clear();
        if split {
            self.x
                .script_name
                .extend_from_slice(caps.get(1).unwrap_or_default());
            self.x
                .path_info
                .extend_from_slice(caps.get(2).unwrap_or_default());
        } else {
            self.x.script_name.extend_from_slice(&self.x.path);
        }
        self.x.gw_caps = caps;
        if self.x.script_name.ends_with(b"/") {
            self.x.script_name.extend_from_slice(&g.index);
        }

        let mut params = std::mem::take(&mut self.out);
        params.clear();
        let mut fits = true;
        if proto == GatewayProtocol::Scgi {
            // SCGI requires CONTENT_LENGTH first.
            let mut n = Vec::with_capacity(20);
            push_u64(&mut n, streamed.unwrap_or(self.gw_body.len() as u64));
            pair(proto, &mut params, b"CONTENT_LENGTH", &n);
        }
        for p in &g.params {
            expand(&mut self.x, &p.value);
            if p.if_not_empty && self.x.tmpl.is_empty() {
                continue;
            }
            fits &= pair(proto, &mut params, &p.name, &self.x.tmpl);
        }
        if g.pass_request_headers {
            let mut name = std::mem::take(&mut self.x.scratch);
            let mut value = std::mem::take(&mut self.x.tmpl);
            let headers = &self.x.req.headers;
            let head = &self.x.head;
            for (k, h) in headers.iter().enumerate() {
                let raw = h.name.get(head);
                // Repeated headers go out once, joined.
                if headers
                    .iter()
                    .take(k)
                    .any(|o| o.name.get(head).eq_ignore_ascii_case(raw))
                {
                    continue;
                }
                name.clear();
                name.extend_from_slice(b"HTTP_");
                name.extend(raw.iter().map(|&c| match c {
                    b'-' => b'_',
                    c => c.to_ascii_uppercase(),
                }));
                // A response being stored is the whole one, unconditional
                // but for the revalidation below (nginx's cache params).
                if g.params.iter().any(|p| *p.name == *name)
                    || self.x.auth_owns(raw)
                    || (self.fill.is_some() && crate::cache_serve::dropped_on_fill(raw))
                {
                    continue;
                }
                let sep: &[u8] =
                    if h.kind == HeaderKind::Other && raw.eq_ignore_ascii_case(b"cookie") {
                        b"; "
                    } else {
                        b", "
                    };
                value.clear();
                for o in headers.iter().skip(k) {
                    if o.name.get(head).eq_ignore_ascii_case(raw) {
                        if !value.is_empty() {
                            value.extend_from_slice(sep);
                        }
                        value.extend_from_slice(o.value.get(head));
                    }
                }
                fits &= pair(proto, &mut params, &name, &value);
            }
            self.x.scratch = name;
            self.x.tmpl = value;
        }
        // Revalidation of a stale entry and the forward auth's headers:
        // "Name: value\r\n" lines.
        let mut name = std::mem::take(&mut self.x.scratch);
        let lines = [&self.x.cache_cond, &self.x.auth_resp];
        for line in lines.into_iter().flat_map(|l| l.split(|&c| c == b'\n')) {
            let Some(i) = line.iter().position(|&c| c == b':') else {
                continue;
            };
            name.clear();
            name.extend_from_slice(b"HTTP_");
            name.extend(line[..i].iter().map(|&c| match c {
                b'-' => b'_',
                c => c.to_ascii_uppercase(),
            }));
            fits &= pair(proto, &mut params, &name, line[i + 1..].trim_ascii());
        }
        self.x.scratch = name;

        let out = &mut self.gw_buf;
        out.clear();
        let body = &self.gw_body;
        match proto {
            GatewayProtocol::FastCgi => {
                fcgi_record(out, FCGI_BEGIN_REQUEST, &[0, 1, 0, 0, 0, 0, 0, 0]);
                fcgi_stream(out, FCGI_PARAMS, &params);
                if streamed.is_none() {
                    fcgi_stream(out, FCGI_STDIN, body);
                }
            }
            GatewayProtocol::Scgi => {
                push_u64(out, params.len() as u64);
                out.push(b':');
                out.extend_from_slice(&params);
                out.push(b',');
                out.extend_from_slice(body);
            }
            // uwsgi_string counts in the packet size, after the parameters.
            GatewayProtocol::Uwsgi => match u16::try_from(params.len() + g.uwsgi_string.len()) {
                Ok(n) => {
                    out.push(0);
                    out.extend_from_slice(&n.to_le_bytes());
                    out.push(0);
                    out.extend_from_slice(&params);
                    out.extend_from_slice(&g.uwsgi_string);
                    out.extend_from_slice(body);
                }
                Err(_) => fits = false,
            },
        }
        params.clear();
        self.out = params;
        // nginx: "uwsgi request is too big".
        if fits { Ok(()) } else { Err(500) }
    }

    /// Sends the client's body as it arrives, after the request head went.
    async fn stream_body(
        &mut self,
        s: &mut UpStream,
        proto: GatewayProtocol,
        t: Duration,
    ) -> Result<(), Fail> {
        if self.x.req.expect_continue && self.buf.end == 0 {
            self.client
                .send(b"HTTP/1.1 100 Continue\r\n\r\n", self.x.http.send_timeout)
                .await
                .map_err(|_| Fail::Client)?;
            self.x.req.expect_continue = false;
        }
        let fcgi = proto == GatewayProtocol::FastCgi;
        self.gw_buf.clear();
        self.pump_body(Sink::Gateway(s, t, fcgi)).await?;
        if fcgi {
            let mut end = std::mem::take(&mut self.gw_buf);
            end.clear();
            fcgi_record(&mut end, FCGI_STDIN, b"");
            let r = write_timeout(s, &end, t).await.map_err(upstream_fail);
            self.gw_buf = end;
            r?;
        }
        Ok(())
    }

    /// Reads the response head of an attempt and leaves it in `ubuf` and
    /// `resp` as an HTTP/1.1 response.
    async fn gateway_head(&mut self, up: &mut Up<'_>, t: Duration) -> Result<(), Fail> {
        self.ubuf.end = 0;
        let end = loop {
            if let Some(end) = head_end(self.ubuf.filled()) {
                break end;
            }
            if self.ubuf.end >= HEAD_BUF || read(up, &mut self.ubuf, HEAD_BUF, t).await? == 0 {
                return Err(Fail::Upstream);
            }
        };
        let mut head = std::mem::take(&mut self.gw_body);
        let r = normalize_head(&self.ubuf.data[..end], &mut head);
        head.extend_from_slice(&self.ubuf.data[end..self.ubuf.end]);
        std::mem::swap(&mut self.ubuf.data, &mut head);
        self.ubuf.end = self.ubuf.data.len();
        self.gw_body = head;
        r.map_err(|()| Fail::Upstream)?;
        let is_head = self.x.req.method == Method::Head;
        match parse_response(self.ubuf.filled(), is_head, &mut self.resp) {
            Ok(true) => Ok(()),
            _ => Err(Fail::Upstream),
        }
    }

    /// FastCGI, uwsgi or SCGI. `Err` carries the status to answer, which an
    /// error page may replace.
    pub async fn gateway(
        &mut self,
        active: &Active,
        g: &Gateway,
        route: &Route,
    ) -> Result<KeepAlive, u16> {
        let p = &g.proxy;
        // nginx *_request_buffering off: the body goes on as it arrives;
        // uwsgi and SCGI carry its length in the head, so only a body of
        // known length.
        let streamed = match self.x.req.body {
            _ if !p.stream_body || matches!(self.body, BodyLeft::None) => None,
            proxelo_http1::Body::Length(n) => Some(n),
            proxelo_http1::Body::Chunked if g.protocol == GatewayProtocol::FastCgi => Some(0),
            _ => None,
        };
        if streamed.is_none() {
            if let Some(keep) = self.read_body().await {
                return Ok(keep);
            }
        } else {
            self.gw_body.clear();
        }
        self.gateway_request(g, streamed)?;
        self.x.ignore_abort = p.ignore_client_abort;
        self.x.unbuffered = p.unbuffered;
        // Not while proxy_store saves the response.
        self.x.force_ranges = p.force_ranges && !crate::proxy::stores(route);
        let ups = &active.upstreams[p.upstream as usize];
        self.x.failure = None;
        let _admitted = ups.admit().map_err(|(status, why)| {
            self.x.failure = why;
            status
        })?;
        let replayable =
            streamed.is_none() && (p.next.non_idempotent || idempotent(self.x.req.method));
        let mut choice = Choice {
            prefer: self.sticky(active, p.upstream),
            ..Default::default()
        };
        self.balancing_key(active, p.upstream);
        let mut tries = 0;
        let mut status = 502;
        loop {
            let (mut picked, mut stream, started) = self
                .connect(
                    active,
                    p,
                    &mut choice,
                    &mut tries,
                    status,
                    route.edits.as_deref(),
                )
                .await?;
            let i = picked.index;
            let last = !replayable
                || !ups.can_retry(p, choice.tried)
                || (p.tries != 0 && tries >= p.tries);
            let mut sent = write_timeout(&mut stream, &self.gw_buf, p.send_timeout)
                .await
                .map_err(upstream_fail);
            if sent.is_ok() && streamed.is_some() {
                sent = self
                    .stream_body(&mut stream, g.protocol, p.send_timeout)
                    .await;
                if let Err(f) = &sent {
                    let status = f.client_status();
                    if status.is_some() || matches!(f, Fail::Client) {
                        self.x.req.keep_alive = false;
                        return Ok(match status {
                            Some(s) => self.page(s).await,
                            None => false,
                        });
                    }
                }
            }
            let mut up = match g.protocol {
                GatewayProtocol::FastCgi => Up::Fcgi(Fcgi::new(&mut stream, &g.catch_stderr)),
                _ => Up::Plain(&mut stream),
            };
            let head = match sent {
                // One that closed before it read the whole request may have
                // answered first.
                Ok(()) | Err(Fail::Upstream) => self.gateway_head(&mut up, p.read_timeout).await,
                Err(f) => Err(f),
            };
            if let Up::Fcgi(f) = &mut up {
                f.catch = &[];
            }
            match head {
                Ok(()) => {
                    self.x.failure = None;
                    let st = self.resp.status;
                    self.x.sent.upstream_status = st;
                    self.x.sent.upstream_header = Some(started.elapsed().as_secs_f64());
                    let failure = p.next.on_status(st) && !matches!(st, 403 | 404);
                    ups.outcome(i, crate::upstream::Outcome::Status(st));
                    if failure {
                        ups.failed(i);
                    } else {
                        ups.succeeded(i);
                        picked.reached(TimeMetric::Header);
                    }
                    if !last && p.next.on_status(st) {
                        active
                            .metrics
                            .upstream_response(p.upstream, i, st, started.elapsed());
                        status = 502;
                        continue;
                    }
                    self.keep_up_head();
                    self.sticky_learn(active, p.upstream, i, true);
                    if self.intercepts(p, route, st) {
                        self.sticky_learn(active, p.upstream, i, false);
                        active
                            .metrics
                            .upstream_response(p.upstream, i, st, started.elapsed());
                        return Err(st);
                    }
                    self.sticky_cookie(active, p.upstream, i);
                    let (relay, quiet) = match (route.cache.as_deref(), self.fill.as_deref()) {
                        (Some(c), Some(f)) => {
                            let silent = f.silent;
                            (self.cache_head(c, route), silent)
                        }
                        _ => (true, false),
                    };
                    if !relay {
                        // A stored entry answers; the upstream body is left.
                        self.x.sent.upstream_response = Some(started.elapsed().as_secs_f64());
                        active
                            .metrics
                            .upstream_response(p.upstream, i, st, started.elapsed());
                        self.sticky_learn(active, p.upstream, i, false);
                        return Ok(self.x.keeps_alive());
                    }
                    let keep = if quiet {
                        self.body_store(&mut up, p.read_timeout).await;
                        self.x.keeps_alive()
                    } else {
                        self.pace_upstream(p.limit_rate);
                        let (keep, complete) = self.relay(&mut up, route, p.read_timeout).await;
                        self.pace_upstream(0);
                        if complete && !failure {
                            picked.reached(TimeMetric::LastByte);
                        }
                        keep
                    };
                    self.x.sent.upstream_response = Some(started.elapsed().as_secs_f64());
                    active
                        .metrics
                        .upstream_response(p.upstream, i, st, started.elapsed());
                    self.sticky_learn(active, p.upstream, i, false);
                    return Ok(keep);
                }
                Err(f) => {
                    let timed_out = matches!(f, Fail::UpstreamTimeout);
                    status = if timed_out { 504 } else { 502 };
                    self.x.failure = Some(Failure::exchanging(status));
                    ups.errored(i);
                    active.metrics.upstream_failure(p.upstream, i);
                    let allowed = if timed_out {
                        p.next.timeout
                    } else {
                        p.next.error
                    };
                    if last || !allowed {
                        return Err(status);
                    }
                }
            }
        }
    }

    /// memcached_pass: GET and HEAD only; a missing key is 404.
    pub async fn memcached(
        &mut self,
        active: &Active,
        m: &Memcached,
        route: &Route,
    ) -> Result<KeepAlive, u16> {
        if !matches!(self.x.req.method, Method::Get | Method::Head) {
            return Err(405);
        }
        match &m.key {
            Some(t) => expand(&mut self.x, t),
            None => self.x.tmpl.clone_from(&self.x.path),
        }
        if self.x.tmpl.is_empty() {
            return Err(500);
        }
        let key = &mut self.gw_body;
        key.clear();
        push_memcached_key(key, &self.x.tmpl);
        let req = &mut self.gw_buf;
        req.clear();
        req.extend_from_slice(b"get ");
        req.extend_from_slice(key);
        req.extend_from_slice(b"\r\n");

        let p = &m.proxy;
        let ups = &active.upstreams[p.upstream as usize];
        self.x.failure = None;
        let _admitted = ups.admit().map_err(|(status, why)| {
            self.x.failure = why;
            status
        })?;
        let mut choice = Choice {
            prefer: self.sticky(active, p.upstream),
            ..Default::default()
        };
        self.balancing_key(active, p.upstream);
        let mut tries = 0;
        let mut status = 502;
        loop {
            let (mut picked, mut stream, started) = self
                .connect(
                    active,
                    p,
                    &mut choice,
                    &mut tries,
                    status,
                    route.edits.as_deref(),
                )
                .await?;
            let i = picked.index;
            let last = !ups.can_retry(p, choice.tried) || (p.tries != 0 && tries >= p.tries);
            let r = match write_timeout(&mut stream, &self.gw_buf, p.send_timeout).await {
                Ok(()) => {
                    self.memcached_value(&mut stream, p.read_timeout, m.gzip_flag)
                        .await
                }
                Err(e) => Err(upstream_fail(e)),
            };
            match r {
                Ok(found) => {
                    ups.succeeded(i);
                    ups.outcome(i, crate::upstream::Outcome::Connected);
                    picked.reached(TimeMetric::Header);
                    self.x.sent.upstream_header = Some(started.elapsed().as_secs_f64());
                    self.x.failure = None;
                    let st = if found { 200 } else { 404 };
                    self.x.sent.upstream_status = st;
                    active
                        .metrics
                        .upstream_response(p.upstream, i, st, started.elapsed());
                    if !found {
                        return Err(404);
                    }
                    let (keep, complete) = self
                        .relay(&mut tokio::io::empty(), route, p.read_timeout)
                        .await;
                    if complete {
                        picked.reached(TimeMetric::LastByte);
                    }
                    self.x.sent.upstream_response = Some(started.elapsed().as_secs_f64());
                    return Ok(keep);
                }
                Err(f) => {
                    let timed_out = matches!(f, Fail::UpstreamTimeout);
                    status = if timed_out { 504 } else { 502 };
                    self.x.failure = Some(Failure::exchanging(status));
                    ups.errored(i);
                    active.metrics.upstream_failure(p.upstream, i);
                    let allowed = if timed_out {
                        p.next.timeout
                    } else {
                        p.next.error
                    };
                    if last || !allowed {
                        return Err(status);
                    }
                }
            }
        }
    }

    /// Reads a `get` reply. On a hit the whole response is left in `ubuf`
    /// and `resp`; `false` means the key is missing.
    /// A value whose flags share a bit with `gzip_flag` is marked
    /// Content-Encoding: gzip.
    async fn memcached_value(
        &mut self,
        s: &mut UpStream,
        t: Duration,
        gzip_flag: u32,
    ) -> Result<bool, Fail> {
        self.ubuf.end = 0;
        let line = loop {
            if let Some(n) = self.ubuf.filled().windows(2).position(|w| w == b"\r\n") {
                break n;
            }
            if self.ubuf.end >= HEAD_BUF || read(s, &mut self.ubuf, HEAD_BUF, t).await? == 0 {
                return Err(Fail::Upstream);
            }
        };
        let first = &self.ubuf.data[..line];
        if first == b"END" {
            return Ok(false);
        }
        // VALUE <key> <flags> <bytes>
        let mut f = first.split(|&c| c == b' ');
        let (Some(b"VALUE"), Some(key), Some(flags), Some(len)) =
            (f.next(), f.next(), f.next(), f.next())
        else {
            return Err(Fail::Upstream);
        };
        if key != self.gw_body.as_slice() {
            return Err(Fail::Upstream);
        }
        let len: usize = std::str::from_utf8(len)
            .ok()
            .and_then(|l| l.parse().ok())
            .ok_or(Fail::Upstream)?;
        // nginx reads the flags only with memcached_gzip_flag set.
        let gzip = gzip_flag != 0
            && std::str::from_utf8(flags)
                .ok()
                .and_then(|f| f.parse::<u32>().ok())
                .ok_or(Fail::Upstream)?
                & gzip_flag
                != 0;
        let start = line + 2;
        let need = start + len + b"\r\nEND\r\n".len();
        while self.ubuf.end < need {
            if read(s, &mut self.ubuf, need, t).await? == 0 {
                return Err(Fail::Upstream);
            }
        }
        if &self.ubuf.data[start + len..need] != b"\r\nEND\r\n" {
            return Err(Fail::Upstream);
        }
        let mut out = std::mem::take(&mut self.gw_body);
        out.clear();
        out.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Type: ");
        out.extend_from_slice(reply::mime_for(&self.x.http, &self.x.path));
        out.extend_from_slice(b"\r\nContent-Length: ");
        push_u64(&mut out, len as u64);
        if gzip {
            out.extend_from_slice(b"\r\nContent-Encoding: gzip");
        }
        out.extend_from_slice(b"\r\n\r\n");
        out.extend_from_slice(&self.ubuf.data[start..start + len]);
        std::mem::swap(&mut self.ubuf.data, &mut out);
        self.ubuf.end = self.ubuf.data.len();
        self.gw_body = out;
        let is_head = self.x.req.method == Method::Head;
        match parse_response(self.ubuf.filled(), is_head, &mut self.resp) {
            Ok(true) => Ok(true),
            _ => Err(Fail::Upstream),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgi_heads() {
        let mut out = Vec::new();
        normalize_head(
            b"Status: 404 Not Found\nContent-Type: text/plain\n\n",
            &mut out,
        )
        .unwrap();
        assert_eq!(
            out,
            b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n\r\n"
        );
        normalize_head(b"Location: /x\r\n\r\n", &mut out).unwrap();
        assert_eq!(
            out,
            b"HTTP/1.1 302 Moved Temporarily\r\nLocation: /x\r\n\r\n"
        );
        normalize_head(b"X: 1\r\n\r\n", &mut out).unwrap();
        assert_eq!(out, b"HTTP/1.1 200 OK\r\nX: 1\r\n\r\n");
        normalize_head(b"HTTP/1.0 201 Created\nA: b\n\n", &mut out).unwrap();
        assert_eq!(out, b"HTTP/1.0 201 Created\r\nA: b\r\n\r\n");
        assert!(normalize_head(b"no colon\n\n", &mut out).is_err());
        assert!(normalize_head(b"Status: abc\n\n", &mut out).is_err());
        assert_eq!(head_end(b"A: 1\n\nbody"), Some(6));
        assert_eq!(head_end(b"A: 1\r\n\r\nbody"), Some(8));
        assert_eq!(head_end(b"A: 1\r\n"), None);
    }

    #[test]
    fn encodings() {
        let mut out = Vec::new();
        pair(GatewayProtocol::FastCgi, &mut out, b"A", &[b'x'; 200]);
        assert_eq!(&out[..6], &[1, 0x80, 0, 0, 200, b'A']);
        out.clear();
        pair(GatewayProtocol::Uwsgi, &mut out, b"AB", b"c");
        assert_eq!(out, [2, 0, b'A', b'B', 1, 0, b'c']);
        out.clear();
        fcgi_record(&mut out, FCGI_STDIN, b"abc");
        assert_eq!(
            out,
            [1, 5, 0, 1, 0, 3, 5, 0, b'a', b'b', b'c', 0, 0, 0, 0, 0]
        );
        out.clear();
        push_memcached_key(&mut out, b"/a b%\x01");
        assert_eq!(out, b"/a%20b%25%01");
    }
}
