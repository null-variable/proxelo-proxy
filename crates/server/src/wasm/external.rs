//! Envoy external processing (envoy.service.ext_proc.v3.ExternalProcessor)
//! in the place of a plugin: one gRPC stream for each request, with a message
//! and its answer for each step.

use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use h2::client::ResponseFuture;
use h2::{RecvStream, SendStream};
use prost::Message;
use proxelo_http1::is_token;
use proxelo_snapshot::ExternalProcessor;

use super::{Local, Pairs, Plugin, Step, Stream};
use crate::upstream::{Choice, State};

const PATH: &str = "/envoy.service.ext_proc.v3.ExternalProcessor/Process";

/// What an answer may take beside a body.
const MESSAGE_MAX: u64 = 1 << 20;

/// How long the service may take to end the stream once we have.
const CLOSE: Duration = Duration::from_secs(5);

#[derive(Clone, PartialEq, Message)]
struct ProcessingRequest {
    #[prost(message, optional, tag = "2")]
    request_headers: Option<HttpHeaders>,
    #[prost(message, optional, tag = "3")]
    response_headers: Option<HttpHeaders>,
    #[prost(message, optional, tag = "4")]
    request_body: Option<HttpBody>,
    #[prost(message, optional, tag = "5")]
    response_body: Option<HttpBody>,
    #[prost(message, optional, tag = "7")]
    response_trailers: Option<HttpTrailers>,
    #[prost(message, optional, tag = "11")]
    protocol: Option<Protocol>,
}

/// ProtocolConfiguration: the body modes, in the first message.
#[derive(Clone, PartialEq, Message)]
struct Protocol {
    #[prost(int32, tag = "1")]
    request_body: i32,
    #[prost(int32, tag = "2")]
    response_body: i32,
}

/// ProcessingMode.BodySendMode.
const BUFFERED: i32 = 2;

#[derive(Clone, PartialEq, Message)]
struct HeaderMap {
    #[prost(message, repeated, tag = "1")]
    headers: Vec<HeaderValue>,
}

#[derive(Clone, PartialEq, Message)]
struct HeaderValue {
    #[prost(string, tag = "1")]
    key: String,
    #[prost(string, tag = "2")]
    value: String,
    #[prost(bytes = "vec", tag = "3")]
    raw_value: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
struct HttpHeaders {
    #[prost(message, optional, tag = "1")]
    headers: Option<HeaderMap>,
    #[prost(bool, tag = "3")]
    end_of_stream: bool,
}

#[derive(Clone, PartialEq, Message)]
struct HttpBody {
    #[prost(bytes = "vec", tag = "1")]
    body: Vec<u8>,
    #[prost(bool, tag = "2")]
    end_of_stream: bool,
}

#[derive(Clone, PartialEq, Message)]
struct HttpTrailers {
    #[prost(message, optional, tag = "1")]
    trailers: Option<HeaderMap>,
}

#[derive(Clone, PartialEq, Message)]
struct ProcessingResponse {
    #[prost(message, optional, tag = "1")]
    request_headers: Option<Answer>,
    #[prost(message, optional, tag = "2")]
    response_headers: Option<Answer>,
    #[prost(message, optional, tag = "3")]
    request_body: Option<Answer>,
    #[prost(message, optional, tag = "4")]
    response_body: Option<Answer>,
    #[prost(message, optional, tag = "6")]
    response_trailers: Option<TrailersAnswer>,
    #[prost(message, optional, tag = "7")]
    immediate: Option<Immediate>,
    /// override_message_timeout, which comes alone. Envoy ignores it without
    /// max_message_timeout.
    #[prost(message, optional, tag = "10")]
    timeout: Option<()>,
}

/// HeadersResponse and BodyResponse.
#[derive(Clone, PartialEq, Message)]
struct Answer {
    #[prost(message, optional, tag = "1")]
    common: Option<Common>,
}

#[derive(Clone, PartialEq, Message)]
struct TrailersAnswer {
    #[prost(message, optional, tag = "1")]
    headers: Option<HeaderMutation>,
}

/// CommonResponse.
#[derive(Clone, PartialEq, Message)]
struct Common {
    /// 1: CONTINUE_AND_REPLACE.
    #[prost(int32, tag = "1")]
    status: i32,
    #[prost(message, optional, tag = "2")]
    headers: Option<HeaderMutation>,
    #[prost(message, optional, tag = "3")]
    body: Option<BodyMutation>,
}

#[derive(Clone, PartialEq, Message)]
struct HeaderMutation {
    #[prost(message, repeated, tag = "1")]
    set: Vec<HeaderOption>,
    #[prost(string, repeated, tag = "2")]
    remove: Vec<String>,
}

#[derive(Clone, PartialEq, Message)]
struct HeaderOption {
    #[prost(message, optional, tag = "1")]
    header: Option<HeaderValue>,
    /// google.protobuf.BoolValue. Envoy does not read append_action here.
    #[prost(message, optional, tag = "2")]
    append: Option<bool>,
}

#[derive(Clone, PartialEq, Message)]
struct BodyMutation {
    #[prost(bytes = "vec", optional, tag = "1")]
    body: Option<Vec<u8>>,
    #[prost(bool, optional, tag = "2")]
    clear: Option<bool>,
}

#[derive(Clone, PartialEq, Message)]
struct Immediate {
    #[prost(message, optional, tag = "1")]
    status: Option<Code>,
    #[prost(message, optional, tag = "2")]
    headers: Option<HeaderMutation>,
    #[prost(bytes = "vec", tag = "3")]
    body: Vec<u8>,
    #[prost(message, optional, tag = "4")]
    grpc: Option<Code>,
}

/// HttpStatus and GrpcStatus.
#[derive(Clone, PartialEq, Message)]
struct Code {
    #[prost(uint32, tag = "1")]
    code: u32,
}

/// Why no answer came.
enum Fault {
    Late,
    /// The service ended the stream well: the rest goes on without it.
    Closed,
    Failed(String),
}

/// The open stream to the service.
struct Call {
    send: SendStream<Bytes>,
    head: Option<ResponseFuture>,
    body: Option<RecvStream>,
    data: BytesMut,
}

#[derive(Clone, Copy, PartialEq)]
enum Way {
    Request,
    Response,
}

/// The service for one request.
pub(crate) struct External {
    pub stream: Stream,
    /// The body of the step is in the stream.
    pub given: bool,
    /// There is no body at all.
    pub end: bool,
    conf: ExternalProcessor,
    plugin: Arc<Plugin>,
    ups: Arc<State>,
    call: Option<Call>,
    /// Nothing more is sent on this request.
    pub done: bool,
    /// The headers' answer replaced the message, so its body is not sent.
    replaced: bool,
}

impl External {
    pub(crate) fn new(
        conf: ExternalProcessor,
        plugin: Arc<Plugin>,
        ups: Arc<State>,
        stream: Stream,
    ) -> Self {
        Self {
            stream,
            given: false,
            end: false,
            conf,
            plugin,
            ups,
            call: None,
            done: false,
            replaced: false,
        }
    }

    pub(crate) async fn request_headers(&mut self) -> Step {
        if !self.conf.request_headers {
            return Step::Continue;
        }
        let m = ProcessingRequest {
            request_headers: Some(self.headers(&self.stream.request_headers)),
            ..Default::default()
        };
        self.step(m, Way::Request, true, |r| r.request_headers)
            .await
    }

    pub(crate) async fn request_body(&mut self) -> Step {
        if std::mem::take(&mut self.replaced) {
            return Step::Continue;
        }
        let m = ProcessingRequest {
            request_body: Some(HttpBody {
                body: self.stream.request_body.clone(),
                end_of_stream: true,
            }),
            ..Default::default()
        };
        self.step(m, Way::Request, false, |r| r.request_body).await
    }

    pub(crate) async fn response_headers(&mut self) -> Step {
        if !self.conf.response_headers {
            return Step::Continue;
        }
        let m = ProcessingRequest {
            response_headers: Some(self.headers(&self.stream.response_headers)),
            ..Default::default()
        };
        self.step(m, Way::Response, true, |r| r.response_headers)
            .await
    }

    pub(crate) async fn response_body(&mut self) -> Step {
        if std::mem::take(&mut self.replaced) {
            return Step::Continue;
        }
        let m = ProcessingRequest {
            response_body: Some(HttpBody {
                body: self.stream.response_body.clone(),
                end_of_stream: true,
            }),
            ..Default::default()
        };
        self.step(m, Way::Response, false, |r| r.response_body)
            .await
    }

    pub(crate) async fn response_trailers(&mut self) -> Step {
        if !self.conf.response_trailers || self.done {
            return Step::Continue;
        }
        let m = ProcessingRequest {
            response_trailers: Some(HttpTrailers {
                trailers: Some(header_map(&self.stream.response_trailers)),
            }),
            ..Default::default()
        };
        let r = match self.ask(m).await {
            Ok(Some(r)) => r,
            Ok(None) => return Step::Continue,
            Err(()) => return Step::Respond,
        };
        let changed = match r.response_trailers {
            Some(t) => t.headers.map_or(Ok(()), |h| {
                mutate(&mut self.stream.response_trailers, &h, None)
            }),
            None => Err("an answer to something else".into()),
        };
        self.checked(changed)
    }

    /// Ends the stream and leaves the service some time to do the same.
    pub(crate) fn finish(mut self) {
        let Some(mut c) = self.call.take() else {
            return;
        };
        if c.send.send_data(Bytes::new(), true).is_err() {
            return;
        }
        tokio::spawn(tokio::time::timeout(CLOSE, async move {
            if let Some(head) = c.head.take() {
                c.body = head.await.ok().map(|r| r.into_body());
            }
            if let Some(b) = &mut c.body {
                while let Some(Ok(d)) = b.data().await {
                    let _ = b.flow_control().release_capacity(d.len());
                }
                let _ = b.trailers().await;
            }
        }));
    }

    fn headers(&self, pairs: &Pairs) -> HttpHeaders {
        HttpHeaders {
            headers: Some(header_map(pairs)),
            end_of_stream: self.end,
        }
    }

    /// Sends `m` and applies the answer to it, which `pick` takes.
    async fn step(
        &mut self,
        m: ProcessingRequest,
        way: Way,
        head: bool,
        pick: impl FnOnce(ProcessingResponse) -> Option<Answer>,
    ) -> Step {
        if self.done {
            return Step::Continue;
        }
        let r = match self.ask(m).await {
            Ok(Some(r)) => r,
            Ok(None) => return Step::Continue,
            Err(()) => return Step::Respond,
        };
        let changed = match pick(r) {
            Some(a) => self.apply(a.common.unwrap_or_default(), way, head),
            None => Err("an answer to something else".into()),
        };
        self.checked(changed)
    }

    fn checked(&mut self, r: Result<(), String>) -> Step {
        match r {
            Ok(()) => Step::Continue,
            Err(e) => match self.fail(500, &e) {
                Ok(()) => Step::Continue,
                Err(()) => Step::Respond,
            },
        }
    }

    fn apply(&mut self, c: Common, way: Way, head: bool) -> Result<(), String> {
        let st = &mut self.stream;
        let (headers, body) = match way {
            Way::Request => (&mut st.request_headers, &mut st.request_body),
            Way::Response => (&mut st.response_headers, &mut st.response_body),
        };
        if let Some(h) = &c.headers {
            let own: &[u8] = match way {
                Way::Request => b":path",
                Way::Response => b":status",
            };
            mutate(headers, h, Some(own))?;
        }
        let replace = c.status == 1;
        if head {
            self.replaced = replace;
            if !replace {
                return Ok(()); // Envoy takes a body only with it.
            }
        }
        let new = match c.body {
            Some(BodyMutation { body: Some(b), .. }) => b,
            Some(BodyMutation {
                clear: Some(true), ..
            }) => Vec::new(),
            _ => return Ok(()),
        };
        if !self.given {
            if self.end && new.is_empty() {
                return Ok(());
            }
            return Err("replaces a body it is not sent".into());
        }
        *body = new;
        Ok(())
    }

    /// The answer to `m`. `Ok(None)`: go on without the service; `Err`: the
    /// answer to the client is in the stream.
    async fn ask(&mut self, m: ProcessingRequest) -> Result<Option<ProcessingResponse>, ()> {
        let t = Duration::from_millis(self.plugin.filter.timeout_ms.into());
        let r = tokio::time::timeout(t, self.exchange(m))
            .await
            .unwrap_or(Err(Fault::Late));
        match r {
            Ok(ProcessingResponse {
                immediate: Some(i), ..
            }) => {
                self.done = true;
                self.stream.local = Some(immediate(i, &self.stream.request_headers));
                Err(())
            }
            Ok(r) => Ok(Some(r)),
            Err(Fault::Closed) => {
                self.done = true;
                self.call = None;
                Ok(None)
            }
            Err(Fault::Late) => self.fail(504, "no answer in time").map(|()| None),
            Err(Fault::Failed(e)) => self.fail(500, &e).map(|()| None),
        }
    }

    /// Gives the service up. `Err` unless the request goes on without it.
    fn fail(&mut self, status: u16, why: &str) -> Result<(), ()> {
        eprintln!("ext_proc {}: {why}", self.plugin.name);
        self.done = true;
        self.call = None;
        if self.plugin.fail_open {
            return Ok(());
        }
        // Envoy answers 504 to a late one whatever status_on_error is.
        let status = match self.conf.status_on_error {
            Some(s) if status != 504 => s,
            _ => status,
        };
        self.stream.local = Some(Local {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        });
        Err(())
    }

    async fn exchange(&mut self, mut m: ProcessingRequest) -> Result<ProcessingResponse, Fault> {
        if self.call.is_none() {
            let mode = |max: Option<u64>| if max.is_some() { BUFFERED } else { 0 };
            m.protocol = Some(Protocol {
                request_body: mode(self.plugin.request_body),
                response_body: mode(self.plugin.response_body),
            });
            self.call = Some(self.open().await?);
        }
        let max = MESSAGE_MAX
            + self
                .plugin
                .request_body
                .max(self.plugin.response_body)
                .unwrap_or(0);
        let c = self.call.as_mut().expect("opened above");
        // One that ended the stream says why in what is read next.
        let _ = c.send.send_data(crate::grpc::frame(&m), false);
        loop {
            let r = c.read(max).await?;
            let alone = r.timeout.is_some()
                && r == ProcessingResponse {
                    timeout: r.timeout,
                    ..Default::default()
                };
            if !alone {
                return Ok(r);
            }
        }
    }

    async fn open(&self) -> Result<Call, Fault> {
        let failed = |e: &str| Fault::Failed(e.into());
        let picked = self
            .ups
            .pick(&mut Choice::default(), b"")
            .ok_or_else(|| failed("no target"))?;
        let i = picked.index;
        let t = Duration::from_millis(self.plugin.filter.timeout_ms.into());
        let opened = async {
            let mut send =
                crate::grpc::connection(&self.ups, i, t, None, false, Default::default())
                    .await
                    .ok()?;
            let head = crate::grpc::call_head(&self.ups, i, PATH)?;
            send.send_request(head, false).ok()
        }
        .await;
        let Some((head, send)) = opened else {
            self.ups.errored(i);
            return Err(failed("cannot connect"));
        };
        self.ups.succeeded(i);
        Ok(Call {
            send,
            head: Some(head),
            body: None,
            data: BytesMut::new(),
        })
    }
}

impl Call {
    /// The next message, at most `max` bytes.
    async fn read(&mut self, max: u64) -> Result<ProcessingResponse, Fault> {
        let failed = |e: String| Fault::Failed(e);
        let ended = |status: Option<&http::HeaderValue>| match status.map(|s| s.as_bytes()) {
            Some(b"0") => Fault::Closed,
            Some(s) => Fault::Failed(format!("grpc-status {}", String::from_utf8_lossy(s))),
            None => Fault::Failed("the stream ended without a grpc-status".into()),
        };
        if let Some(head) = self.head.take() {
            let r = head.await.map_err(|e| failed(e.to_string()))?;
            if r.status() != 200 {
                return Err(failed(format!("HTTP status {}", r.status().as_u16())));
            }
            // A Trailers-Only answer carries it in the head.
            if let Some(s) = r.headers().get("grpc-status") {
                return Err(ended(Some(s)));
            }
            self.body = Some(r.into_body());
        }
        let Some(body) = &mut self.body else {
            return Err(failed("no stream".into()));
        };
        loop {
            if let Some(&[flag, a, b, c, d]) = self.data.first_chunk::<5>() {
                let len = u32::from_be_bytes([a, b, c, d]);
                if flag != 0 {
                    return Err(failed("a compressed message".into()));
                }
                if u64::from(len) > max {
                    return Err(failed(format!("a message of {len} bytes")));
                }
                if self.data.len() - 5 >= len as usize {
                    self.data.advance(5);
                    let m = self.data.split_to(len as usize);
                    return ProcessingResponse::decode(m).map_err(|e| failed(e.to_string()));
                }
            }
            match body.data().await {
                Some(Ok(d)) => {
                    let _ = body.flow_control().release_capacity(d.len());
                    self.data.extend_from_slice(&d);
                }
                Some(Err(e)) => return Err(failed(e.to_string())),
                None => {
                    let t = body.trailers().await.map_err(|e| failed(e.to_string()))?;
                    return Err(ended(t.as_ref().and_then(|t| t.get("grpc-status"))));
                }
            }
        }
    }
}

fn header_map(pairs: &Pairs) -> HeaderMap {
    HeaderMap {
        headers: pairs
            .iter()
            .map(|(n, v)| HeaderValue {
                key: String::from_utf8_lossy(n).to_ascii_lowercase(),
                value: String::new(),
                raw_value: v.clone(),
            })
            .collect(),
    }
}

/// Applies `m` as Envoy does without mutation_rules: the host, the method and
/// x-envoy headers stay, and so do those that frame the message. `own` is the
/// pseudo-header that may be set. What is no header fails.
fn mutate(pairs: &mut Pairs, m: &HeaderMutation, own: Option<&[u8]>) -> Result<(), String> {
    let allowed = |n: &[u8]| {
        crate::extauth::settable(n)
            && !n
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"x-envoy-"))
    };
    for n in &m.remove {
        let n = n.as_bytes();
        if n.starts_with(b":") {
            continue;
        }
        if !is_token(n) {
            return Err("removes what is no header".into());
        }
        if allowed(n) {
            pairs.retain(|(k, _)| !k.eq_ignore_ascii_case(n));
        }
    }
    for o in &m.set {
        let Some(h) = &o.header else { continue };
        let n = h.key.to_ascii_lowercase().into_bytes();
        let v = if h.raw_value.is_empty() {
            h.value.as_bytes()
        } else {
            &h.raw_value
        };
        let append = o.append == Some(true);
        if n.starts_with(b":") {
            if own != Some(&n) || append {
                continue;
            }
        } else if !is_token(&n) || v.iter().any(|c| matches!(c, b'\r' | b'\n' | 0)) {
            return Err(format!("sets the header {:?} to what is none", h.key));
        } else if !allowed(&n) {
            continue;
        }
        if !append {
            pairs.retain(|(k, _)| !k.eq_ignore_ascii_case(&n));
        }
        pairs.push((n, v.to_vec()));
    }
    Ok(())
}

/// The answer the service gives itself. A gRPC client gets the gRPC status
/// in the head, with the body as its message.
fn immediate(i: Immediate, request: &Pairs) -> Local {
    let status = match i.status.map_or(200, |s| s.code) {
        s @ 200..=599 => s as u16,
        _ => 200,
    };
    let mut headers = Pairs::new();
    if let Some(m) = &i.headers
        && let Err(e) = mutate(&mut headers, m, None)
    {
        eprintln!("ext_proc: an immediate response {e}");
    }
    let grpc = request.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case(b"content-type") && v.starts_with(b"application/grpc")
    });
    if let (true, Some(g)) = (grpc, &i.grpc) {
        headers.retain(|(n, _)| n != b"content-type");
        headers.push((b"content-type".to_vec(), b"application/grpc".to_vec()));
        headers.push((b"grpc-status".to_vec(), g.code.to_string().into_bytes()));
        if !i.body.is_empty() {
            let mut text = Vec::with_capacity(i.body.len());
            for &c in &i.body {
                if matches!(c, b' '..=b'~') && c != b'%' {
                    text.push(c);
                } else {
                    text.extend_from_slice(format!("%{c:02X}").as_bytes());
                }
            }
            headers.push((b"grpc-message".to_vec(), text));
        }
        return Local {
            status: 200,
            headers,
            body: Vec::new(),
        };
    }
    if !i.body.is_empty() && !headers.iter().any(|(n, _)| n == b"content-type") {
        headers.push((b"content-type".to_vec(), b"text/plain".to_vec()));
    }
    Local {
        status,
        headers,
        body: i.body,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(name: &str, value: &str, append: Option<bool>) -> HeaderOption {
        HeaderOption {
            header: Some(HeaderValue {
                key: name.into(),
                value: String::new(),
                raw_value: value.into(),
            }),
            append,
        }
    }

    fn pairs(l: &[(&str, &str)]) -> Pairs {
        l.iter().map(|(n, v)| ((*n).into(), (*v).into())).collect()
    }

    #[test]
    fn mutations_keep_to_what_a_service_may_change() {
        let mut p = pairs(&[
            (":path", "/a"),
            (":method", "GET"),
            ("X-A", "1"),
            ("x-b", "2"),
        ]);
        let m = HeaderMutation {
            set: vec![
                set("x-a", "9", None),
                set("x-b", "3", Some(true)),
                set(":path", "/b", None),
                set(":method", "PUT", None),
                set("Host", "evil", None),
                set("content-length", "1", None),
                set("X-Envoy-Any", "1", None),
            ],
            remove: vec![":path".into(), "host".into(), "x-none".into()],
        };
        mutate(&mut p, &m, Some(b":path")).unwrap();
        let want = [
            (":method", "GET"),
            ("x-b", "2"),
            ("x-a", "9"),
            ("x-b", "3"),
            (":path", "/b"),
        ];
        assert_eq!(p, pairs(&want));
        for bad in [set("a b", "1", None), set("a", "1\r\nx: 2", None)] {
            let m = HeaderMutation {
                set: vec![bad],
                remove: vec![],
            };
            assert!(mutate(&mut p, &m, None).is_err());
        }
    }

    #[test]
    fn immediate_answers() {
        let i = Immediate {
            status: Some(Code { code: 403 }),
            headers: None,
            body: b"no 100%".to_vec(),
            grpc: Some(Code { code: 7 }),
        };
        let l = immediate(i.clone(), &pairs(&[]));
        assert_eq!((l.status, l.body.as_slice()), (403, &b"no 100%"[..]));
        assert_eq!(l.headers, pairs(&[("content-type", "text/plain")]));
        let l = immediate(i, &pairs(&[("Content-Type", "application/grpc+proto")]));
        assert_eq!((l.status, l.body.len()), (200, 0));
        let want = [
            ("content-type", "application/grpc"),
            ("grpc-status", "7"),
            ("grpc-message", "no 100%25"),
        ];
        assert_eq!(l.headers, pairs(&want));
    }
}
