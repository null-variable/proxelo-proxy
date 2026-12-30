//! OpenTelemetry tracing: a span per request, W3C trace context propagated
//! upstream, and spans exported to a collector over OTLP/HTTP as JSON.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use proxelo_snapshot::{SpanAttribute, Tracer};

use crate::Active;

/// A request's place in a trace: the trace, this span, its parent and
/// whether it is recorded.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(crate) struct Context {
    pub trace: [u8; 16],
    pub span: [u8; 8],
    /// Zero: none, a new trace.
    pub parent: [u8; 8],
    pub sampled: bool,
    /// The upstream is not told of this span.
    pub detached: bool,
}

/// Whether one of `share` in 10000 requests is this one.
fn chosen(share: u32) -> bool {
    share >= 10_000 || crate::upstream::rand() % 10_000 < u64::from(share)
}

impl Context {
    /// The context `t` gives a request with traceparent header `header`;
    /// `client`: it has an X-Client-Trace-Id.
    pub fn start(t: &Tracer, header: Option<&[u8]>, client: bool) -> Self {
        let mut c = Self::new(header, t.sample);
        c.sampled = (c.sampled || client && chosen(t.client)) && chosen(t.overall);
        c.detached = t.no_propagation;
        c
    }

    /// The context for a request with traceparent header `header`, or a new
    /// trace sampled at `sample` basis points.
    pub fn new(header: Option<&[u8]>, sample: u32) -> Self {
        let mut c = Self::default();
        let mut span = [0u8; 8];
        random(&mut span);
        c.span = span;
        if let Some((trace, parent, flags)) = header.and_then(parse) {
            c.trace = trace;
            c.parent = parent;
            c.sampled = flags & 1 == 1;
        } else {
            random(&mut c.trace);
            c.sampled = chosen(sample);
        }
        c
    }

    /// The traceparent header value naming this span as the parent.
    pub fn traceparent(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"00-");
        hex(out, &self.trace);
        out.push(b'-');
        hex(out, &self.span);
        out.extend_from_slice(if self.sampled { b"-01" } else { b"-00" });
    }
}

fn random(b: &mut [u8]) {
    if openssl::rand::rand_bytes(b).is_err() || b.iter().all(|&x| x == 0) {
        for chunk in b.chunks_mut(8) {
            let r = crate::upstream::rand().max(1).to_le_bytes();
            chunk.copy_from_slice(&r[..chunk.len()]);
        }
    }
}

fn hex(out: &mut Vec<u8>, b: &[u8]) {
    for &x in b {
        out.push(b"0123456789abcdef"[usize::from(x >> 4)]);
        out.push(b"0123456789abcdef"[usize::from(x & 15)]);
    }
}

fn unhex<const N: usize>(s: &[u8]) -> Option<[u8; N]> {
    if s.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for (i, pair) in s.chunks(2).enumerate() {
        let d = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        out[i] = d(pair[0])? << 4 | d(pair[1])?;
    }
    Some(out)
}

/// The trace ID, parent span ID and flags of a W3C traceparent value;
/// `None` when it is malformed or all zeros.
fn parse(v: &[u8]) -> Option<([u8; 16], [u8; 8], u8)> {
    let v = v.trim_ascii();
    let mut parts = v.split(|&c| c == b'-');
    let version = parts.next()?;
    let (trace, parent, flags) = (parts.next()?, parts.next()?, parts.next()?);
    // Version ff is invalid; version 00 has exactly four parts, later
    // versions may add more.
    if version.len() != 2 || version == b"ff" || (version == b"00" && parts.next().is_some()) {
        return None;
    }
    unhex::<1>(version)?;
    let trace = unhex::<16>(trace)?;
    let parent = unhex::<8>(parent)?;
    let flags = unhex::<1>(flags)?[0];
    if trace == [0; 16] || parent == [0; 8] {
        return None;
    }
    Some((trace, parent, flags))
}

/// A finished request's span.
pub(crate) struct Span {
    pub context: Context,
    pub name: String,
    /// Unix nanoseconds.
    pub start: u64,
    pub end: u64,
    pub attributes: Vec<(&'static str, Value)>,
    /// Those the tracer's configuration adds.
    pub custom: Vec<(Box<str>, Value)>,
    /// The response was a server error.
    pub error: bool,
}

impl Span {
    /// Adds the attributes `list` expands to for the request in `x`.
    pub fn add(&mut self, x: &mut crate::exchange::Exchange, list: &[SpanAttribute]) {
        for a in list {
            crate::vars::expand(x, &a.value);
            let value = if x.tmpl.is_empty() {
                a.default.to_string()
            } else {
                String::from_utf8_lossy(&x.tmpl).into_owned()
            };
            if !value.is_empty() {
                self.custom.push((a.name.clone(), Value::Str(value)));
            }
        }
    }
}

pub(crate) enum Value {
    Str(String),
    Int(i64),
}

/// Unix time in nanoseconds of `elapsed` before now.
pub(crate) fn unix_nanos_ago(elapsed: std::time::Duration) -> (u64, u64) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    (now.saturating_sub(elapsed.as_nanos() as u64), now)
}

/// The span of the finished request in `x`, with OpenTelemetry HTTP server
/// attributes.
pub(crate) fn span(
    x: &crate::exchange::Exchange,
    context: Context,
    site: &str,
    route: Option<&proxelo_snapshot::Route>,
    max_path: usize,
) -> Span {
    let (start, end) = unix_nanos_ago(x.started.elapsed());
    let method = String::from_utf8_lossy(x.req.method_span.get(&x.head)).into_owned();
    let status = x.sent.status;
    let mut attributes = vec![
        ("http.request.method", Value::Str(method.clone())),
        (
            "url.path",
            Value::Str(String::from_utf8_lossy(&x.path[..x.path.len().min(max_path)]).into_owned()),
        ),
        (
            "server.address",
            Value::Str(String::from_utf8_lossy(&x.host).into_owned()),
        ),
        ("client.address", Value::Str(x.peer.ip().to_string())),
        ("http.response.status_code", Value::Int(i64::from(status))),
        ("proxelo.site", Value::Str(site.into())),
    ];
    if let Some(r) = route {
        attributes.push(("proxelo.route", Value::Str(r.id.to_string())));
    }
    if let Some(a) = &x.sent.upstream_addr {
        attributes.push(("upstream.address", Value::Str(a.to_string())));
        attributes.push((
            "upstream.status_code",
            Value::Int(i64::from(x.sent.upstream_status)),
        ));
    }
    Span {
        context,
        name: match route {
            Some(r) => format!("{method} {}", r.id),
            None => method,
        },
        start,
        end,
        attributes,
        custom: Vec::new(),
        error: status >= 500,
    }
}

/// Spans waiting for export, one queue per tracer of the active snapshot.
pub(crate) struct Exporter {
    pending: Mutex<VecDeque<Span>>,
    /// Spans dropped because the queue was full or the collector failed.
    pub dropped: AtomicU64,
    pub exported: AtomicU64,
}

impl Exporter {
    pub fn new() -> Self {
        Self {
            pending: Mutex::new(VecDeque::new()),
            dropped: AtomicU64::new(0),
            exported: AtomicU64::new(0),
        }
    }

    /// Queues `span` unless `max` are waiting.
    pub fn push(&self, span: Span, max: usize) {
        let mut q = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= max {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        q.push_back(span);
    }

    fn take(&self) -> Vec<Span> {
        let mut q = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        q.drain(..).collect()
    }
}

/// Starts a loop per tracer of `active` that sends its spans every flush
/// interval, until the snapshot is replaced.
pub(crate) fn start(active: &Arc<Active>, rt: &tokio::runtime::Handle) {
    for i in 0..active.rt.tracers.len() {
        rt.spawn(export_loop(Arc::downgrade(active), i));
    }
}

async fn export_loop(weak: Weak<Active>, i: usize) {
    loop {
        let (tracer, exporter) = {
            let Some(active) = weak.upgrade() else { return };
            (active.rt.tracers[i].clone(), Arc::clone(&active.tracers[i]))
        };
        tokio::time::sleep(tracer.flush).await;
        // Spans left when the snapshot goes are sent by this last round.
        let spans = exporter.take();
        if spans.is_empty() {
            if weak.strong_count() == 0 {
                return;
            }
            continue;
        }
        let n = spans.len() as u64;
        let body = otlp_json(&tracer, &spans);
        let auth = tracer
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| &**v);
        let extra: Vec<(&str, &str)> = tracer
            .headers
            .iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("authorization"))
            .map(|(k, v)| (&**k, &**v))
            .collect();
        match crate::fetch::fetch_with(
            &tracer.endpoint,
            Some(("application/json", body.as_bytes())),
            auth,
            &extra,
        )
        .await
        {
            Ok(r) if (200..300).contains(&r.status) => {
                exporter.exported.fetch_add(n, Ordering::Relaxed);
            }
            Ok(r) => {
                exporter.dropped.fetch_add(n, Ordering::Relaxed);
                eprintln!("trace export to {}: status {}", tracer.endpoint, r.status);
            }
            Err(e) => {
                exporter.dropped.fetch_add(n, Ordering::Relaxed);
                eprintln!("trace export: {e}");
            }
        }
    }
}

/// The OTLP/HTTP JSON ExportTraceServiceRequest for `spans`.
fn otlp_json(t: &Tracer, spans: &[Span]) -> String {
    let mut out = String::with_capacity(256 + spans.len() * 512);
    out.push_str(r#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"#);
    json_str(&mut out, &t.service_name);
    out.push_str(r#"}}]},"scopeSpans":[{"scope":{"name":"proxelo","version":"#);
    json_str(&mut out, env!("CARGO_PKG_VERSION"));
    out.push_str(r#"},"spans":["#);
    for (n, s) in spans.iter().enumerate() {
        if n > 0 {
            out.push(',');
        }
        let mut id = Vec::with_capacity(32);
        out.push_str(r#"{"traceId":""#);
        hex(&mut id, &s.context.trace);
        out.push_str(std::str::from_utf8(&id).unwrap_or_default());
        id.clear();
        out.push_str(r#"","spanId":""#);
        hex(&mut id, &s.context.span);
        out.push_str(std::str::from_utf8(&id).unwrap_or_default());
        out.push('"');
        if s.context.parent != [0; 8] {
            id.clear();
            hex(&mut id, &s.context.parent);
            out.push_str(r#","parentSpanId":""#);
            out.push_str(std::str::from_utf8(&id).unwrap_or_default());
            out.push('"');
        }
        out.push_str(r#","name":"#);
        json_str(&mut out, &s.name);
        // SPAN_KIND_SERVER.
        let _ = write!(
            out,
            r#","kind":2,"startTimeUnixNano":"{}","endTimeUnixNano":"{}","attributes":["#,
            s.start, s.end
        );
        let own = s.attributes.iter().map(|(key, v)| (*key, v));
        let custom = s.custom.iter().map(|(key, v)| (&**key, v));
        for (k, (key, v)) in own.chain(custom).enumerate() {
            if k > 0 {
                out.push(',');
            }
            out.push_str(r#"{"key":"#);
            json_str(&mut out, key);
            out.push_str(r#","value":{"#);
            match v {
                Value::Str(v) => {
                    out.push_str(r#""stringValue":"#);
                    json_str(&mut out, v);
                }
                Value::Int(v) => {
                    let _ = write!(out, r#""intValue":"{v}""#);
                }
            }
            out.push_str("}}");
        }
        // STATUS_CODE_ERROR for server errors; unset otherwise.
        out.push_str(if s.error {
            r#"],"status":{"code":2}}"#
        } else {
            r#"],"status":{}}"#
        });
    }
    out.push_str("]}]}]}");
    out
}

fn json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c < ' ' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traceparent_parses_and_continues() {
        let h = b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let c = Context::new(Some(h), 0);
        assert!(c.sampled);
        assert_eq!(c.parent, [0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7]);
        let mut out = Vec::new();
        c.traceparent(&mut out);
        let out = String::from_utf8(out).unwrap();
        assert!(
            out.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"),
            "{out}"
        );
        assert!(out.ends_with("-01"));
        assert_ne!(&out[36..52], "00f067aa0ba902b7", "a new span ID");
        // Not sampled upstream: not sampled here.
        let c = Context::new(
            Some(b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"),
            10_000,
        );
        assert!(!c.sampled);
    }

    #[test]
    fn bad_traceparent_starts_a_new_trace() {
        for h in [
            &b"00-00000000000000000000000000000000-00f067aa0ba902b7-01"[..],
            b"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            b"ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            b"00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-x",
            b"00-4bf92f35-00f067aa0ba902b7-01",
            b"garbage",
        ] {
            assert!(parse(h).is_none(), "{}", String::from_utf8_lossy(h));
            let c = Context::new(Some(h), 10_000);
            assert_eq!(c.parent, [0; 8]);
            assert!(c.sampled);
            assert_ne!(c.trace, [0; 16]);
        }
        // A later version may add fields.
        assert!(parse(b"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-x").is_some());
        // No header and no sampling: not recorded.
        assert!(!Context::new(None, 0).sampled);
    }

    #[test]
    fn shares_of_client_and_overall_sampling() {
        let mut t = Tracer {
            endpoint: proxelo_snapshot::Url::parse("http://c:4318/v1/traces").unwrap(),
            service_name: "edge".into(),
            sample: 0,
            headers: Box::default(),
            queue_size: 10,
            flush: std::time::Duration::from_secs(1),
            attributes: Box::default(),
            no_propagation: true,
            overall: 10_000,
            client: 10_000,
            max_path: usize::MAX,
        };
        let parent = Some(&b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"[..]);
        assert!(!Context::start(&t, None, false).sampled);
        let c = Context::start(&t, None, true);
        assert!(c.sampled && c.detached);
        // The overall share bounds the others, a sampled parent too.
        t.overall = 0;
        assert!(!Context::start(&t, None, true).sampled);
        assert!(!Context::start(&t, parent, false).sampled);
    }

    #[test]
    fn otlp_json_shape() {
        let t = Tracer {
            endpoint: proxelo_snapshot::Url::parse("http://c:4318/v1/traces").unwrap(),
            service_name: "edge \"1\"".into(),
            sample: 10_000,
            headers: Box::default(),
            queue_size: 10,
            flush: std::time::Duration::from_secs(1),
            attributes: Box::default(),
            no_propagation: false,
            overall: 10_000,
            client: 0,
            max_path: usize::MAX,
        };
        let c = Context::new(
            Some(b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            0,
        );
        let s = Span {
            context: c,
            name: "GET /x".into(),
            start: 1,
            end: 2,
            custom: vec![("team".into(), Value::Str("a\"b".into()))],
            attributes: vec![
                ("http.request.method", Value::Str("GET".into())),
                ("http.response.status_code", Value::Int(502)),
            ],
            error: true,
        };
        let json = otlp_json(&t, &[s]);
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        let rs = &v["resourceSpans"][0];
        assert_eq!(
            rs["resource"]["attributes"][0]["value"]["stringValue"],
            "edge \"1\""
        );
        let span = &rs["scopeSpans"][0]["spans"][0];
        assert_eq!(span["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(span["parentSpanId"], "00f067aa0ba902b7");
        assert_eq!(span["name"], "GET /x");
        assert_eq!(span["kind"], 2);
        assert_eq!(span["startTimeUnixNano"], "1");
        assert_eq!(span["attributes"][1]["value"]["intValue"], "502");
        assert_eq!(span["attributes"][2]["key"], "team");
        assert_eq!(span["attributes"][2]["value"]["stringValue"], "a\"b");
        assert_eq!(span["status"]["code"], 2);
    }

    #[test]
    fn exporter_queue_is_bounded() {
        let e = Exporter::new();
        for _ in 0..3 {
            e.push(
                Span {
                    context: Context::default(),
                    name: String::new(),
                    start: 0,
                    end: 0,
                    attributes: Vec::new(),
                    custom: Vec::new(),
                    error: false,
                },
                2,
            );
        }
        assert_eq!(e.dropped.load(Ordering::Relaxed), 1);
        assert_eq!(e.take().len(), 2);
        assert!(e.take().is_empty());
    }
}
