//! Envoy external processing (envoy.service.ext_proc.v3.ExternalProcessor)
//! in the place of a plugin: one gRPC stream for each request, with a message
//! and its answer for each step.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use h2::client::ResponseFuture;
use h2::{RecvStream, SendStream};
use prost::Message;
use proxelo_http1::is_token;
use proxelo_snapshot::{
    Attribute, BodyMode, ExternalProcessor, MutationRules, NamePattern, ProcessingMode,
};
use serde_json::Value as Json;
use tokio::time::Instant;

use super::{DYNAMIC_METADATA, Local, MAX_DYNAMIC_METADATA, Pairs, Plugin, Step, Stream};
use crate::upstream::{Choice, State};

const PATH: &str = "/envoy.service.ext_proc.v3.ExternalProcessor/Process";

/// The name attributes go under.
const FILTER: &str = "envoy.filters.http.ext_proc";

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
    #[prost(message, optional, tag = "6")]
    request_trailers: Option<HttpTrailers>,
    #[prost(message, optional, tag = "7")]
    response_trailers: Option<HttpTrailers>,
    #[prost(message, optional, tag = "8")]
    metadata: Option<Metadata>,
    #[prost(map = "string, message", tag = "9")]
    attributes: HashMap<String, Struct>,
    #[prost(message, optional, tag = "11")]
    protocol: Option<Protocol>,
}

/// envoy.config.core.v3.Metadata.
#[derive(Clone, PartialEq, Message)]
struct Metadata {
    #[prost(map = "string, message", tag = "1")]
    filters: HashMap<String, Struct>,
}

/// google.protobuf.Struct.
#[derive(Clone, PartialEq, Message)]
struct Struct {
    #[prost(map = "string, message", tag = "1")]
    fields: HashMap<String, Value>,
}

/// google.protobuf.Value, one of these.
#[derive(Clone, PartialEq, Message)]
struct Value {
    #[prost(int32, optional, tag = "1")]
    null: Option<i32>,
    #[prost(double, optional, tag = "2")]
    number: Option<f64>,
    #[prost(string, optional, tag = "3")]
    string: Option<String>,
    #[prost(bool, optional, tag = "4")]
    bool: Option<bool>,
    #[prost(message, optional, tag = "5")]
    object: Option<Struct>,
    #[prost(message, optional, tag = "6")]
    list: Option<List>,
}

/// google.protobuf.ListValue.
#[derive(Clone, PartialEq, Message)]
struct List {
    #[prost(message, repeated, tag = "1")]
    values: Vec<Value>,
}

impl From<serde_json::Map<String, Json>> for Struct {
    fn from(m: serde_json::Map<String, Json>) -> Self {
        Self {
            fields: m.into_iter().map(|(k, v)| (k, v.into())).collect(),
        }
    }
}

impl From<Struct> for serde_json::Map<String, Json> {
    fn from(s: Struct) -> Self {
        s.fields.into_iter().map(|(k, v)| (k, v.into())).collect()
    }
}

impl From<Json> for Value {
    fn from(j: Json) -> Self {
        let mut v = Self::default();
        match j {
            Json::Null => v.null = Some(0),
            Json::Bool(b) => v.bool = Some(b),
            Json::Number(n) => v.number = n.as_f64(),
            Json::String(s) => v.string = Some(s),
            Json::Array(l) => {
                v.list = Some(List {
                    values: l.into_iter().map(Into::into).collect(),
                });
            }
            Json::Object(m) => v.object = Some(m.into()),
        }
        v
    }
}

impl From<Value> for Json {
    fn from(v: Value) -> Self {
        match v {
            Value {
                number: Some(n), ..
            } => n.into(),
            Value {
                string: Some(s), ..
            } => s.into(),
            Value { bool: Some(b), .. } => b.into(),
            Value {
                object: Some(o), ..
            } => Json::Object(o.into()),
            Value { list: Some(l), .. } => l.values.into_iter().map(Json::from).collect(),
            _ => Json::Null,
        }
    }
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
const STREAMED: i32 = 1;
const BUFFERED: i32 = 2;

/// ProcessingMode. Headers and trailers: 0 leaves the setting, 1 sends, 2
/// does not. Bodies: a BodySendMode.
#[derive(Clone, PartialEq, Message)]
struct ModeOverride {
    #[prost(int32, tag = "1")]
    request_headers: i32,
    #[prost(int32, tag = "2")]
    response_headers: i32,
    #[prost(int32, tag = "3")]
    request_body: i32,
    #[prost(int32, tag = "4")]
    response_body: i32,
    #[prost(int32, tag = "5")]
    request_trailers: i32,
    #[prost(int32, tag = "6")]
    response_trailers: i32,
}

impl ModeOverride {
    /// `conf` with the changes. `None` for a body mode there is none of here.
    fn over(&self, conf: ProcessingMode) -> Option<ProcessingMode> {
        let send = |v: i32, conf: bool| match v {
            0 => conf,
            v => v == 1,
        };
        let body = |v: i32| match v {
            0 => Some(BodyMode::None),
            STREAMED => Some(BodyMode::Streamed),
            BUFFERED => Some(BodyMode::Buffered),
            _ => None,
        };
        Some(ProcessingMode {
            request_headers: send(self.request_headers, conf.request_headers),
            response_headers: send(self.response_headers, conf.response_headers),
            request_body: body(self.request_body)?,
            response_body: body(self.response_body)?,
            request_trailers: send(self.request_trailers, conf.request_trailers),
            response_trailers: send(self.response_trailers, conf.response_trailers),
        })
    }
}

/// google.protobuf.Duration.
#[derive(Clone, Copy, PartialEq, Message)]
struct Span {
    #[prost(int64, tag = "1")]
    seconds: i64,
    #[prost(int32, tag = "2")]
    nanos: i32,
}

impl Span {
    /// Whole milliseconds, when they are 1 to `max`.
    fn within(self, max: u32) -> Option<Duration> {
        let ms = self
            .seconds
            .checked_mul(1000)?
            .checked_add(i64::from(self.nanos) / 1_000_000)?;
        (1..=i64::from(max))
            .contains(&ms)
            .then(|| Duration::from_millis(ms as u64))
    }
}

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
    #[prost(message, optional, tag = "5")]
    request_trailers: Option<TrailersAnswer>,
    #[prost(message, optional, tag = "6")]
    response_trailers: Option<TrailersAnswer>,
    #[prost(message, optional, tag = "7")]
    immediate: Option<Immediate>,
    #[prost(message, optional, tag = "8")]
    metadata: Option<Struct>,
    #[prost(message, optional, tag = "9")]
    mode: Option<ModeOverride>,
    /// override_message_timeout: only this counts in a message that has it.
    #[prost(message, optional, tag = "10")]
    timeout: Option<Span>,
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

impl BodyMutation {
    /// The body in the place of the one sent, if it changes.
    fn into_body(self) -> Option<Vec<u8>> {
        match self.clear {
            Some(true) => Some(Vec::new()),
            _ => self.body,
        }
    }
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

/// How a body goes past the service while it is relayed.
enum Flow {
    /// Not at all, or it had the whole one before.
    Past,
    /// Piece by piece.
    Pieces,
    /// This goes on in its place, once.
    Replaced(Vec<u8>),
}

impl Flow {
    /// Whether the body changes on its way, which it does with `pieces`.
    fn start(&mut self, pieces: bool) -> bool {
        if pieces && matches!(self, Flow::Past) {
            *self = Flow::Pieces;
        }
        !matches!(self, Flow::Past)
    }
}

/// The service for one request.
pub(crate) struct External {
    pub stream: Stream,
    /// The body of the step is in the stream.
    pub given: bool,
    /// There is no body at all.
    pub end: bool,
    pub conf: Arc<ExternalProcessor>,
    /// What it is sent of this request.
    pub mode: ProcessingMode,
    request_flow: Flow,
    response_flow: Flow,
    /// Values for the next message about the request and the response.
    request_attributes: Option<Struct>,
    response_attributes: Option<Struct>,
    plugin: Arc<Plugin>,
    ups: Arc<State>,
    call: Option<Call>,
    /// Nothing more is sent on this request.
    pub done: bool,
}

impl External {
    pub(crate) fn new(
        conf: Arc<ExternalProcessor>,
        plugin: Arc<Plugin>,
        ups: Arc<State>,
        stream: Stream,
    ) -> Self {
        Self {
            stream,
            given: false,
            end: false,
            mode: conf.mode,
            request_flow: Flow::Past,
            response_flow: Flow::Past,
            request_attributes: None,
            response_attributes: None,
            conf,
            plugin,
            ups,
            call: None,
            done: false,
        }
    }

    /// The largest request body to read for it now. Only a chunked one has
    /// trailers.
    pub(crate) fn request_max(&self, chunked: bool) -> Option<u64> {
        (!self.done && holds_request(&self.mode, chunked)).then_some(self.conf.max_body)
    }

    /// The largest response body it takes now.
    pub(crate) fn response_max(&self) -> Option<u64> {
        (!self.done && self.mode.response_body == BodyMode::Buffered).then_some(self.conf.max_body)
    }

    /// Whether [`request_piece`](Self::request_piece) is to have the body,
    /// which was not held for it.
    pub(crate) fn stream_request(&mut self) -> bool {
        let pieces = !self.done && self.mode.request_body == BodyMode::Streamed;
        self.request_flow.start(pieces)
    }

    pub(crate) fn stream_response(&mut self) -> bool {
        let pieces = !self.done && self.mode.response_body == BodyMode::Streamed;
        self.response_flow.start(pieces)
    }

    pub(crate) fn streams_response(&self) -> bool {
        !matches!(self.response_flow, Flow::Past)
    }

    /// The body went past.
    pub(crate) fn end_request(&mut self) {
        self.request_flow = Flow::Past;
    }

    pub(crate) fn end_response(&mut self) {
        self.response_flow = Flow::Past;
    }

    /// What goes on in the place of the next bytes of the request body.
    /// `Err`: the answer to the client is in the stream.
    pub(crate) async fn request_piece(&mut self, data: Vec<u8>, end: bool) -> Result<Vec<u8>, ()> {
        self.piece(Way::Request, data, end).await
    }

    pub(crate) async fn response_piece(&mut self, data: Vec<u8>, end: bool) -> Result<Vec<u8>, ()> {
        self.piece(Way::Response, data, end).await
    }

    async fn piece(&mut self, way: Way, data: Vec<u8>, end: bool) -> Result<Vec<u8>, ()> {
        let flow = match way {
            Way::Request => &mut self.request_flow,
            Way::Response => &mut self.response_flow,
        };
        match flow {
            Flow::Past => return Ok(data),
            Flow::Replaced(new) => return Ok(std::mem::take(new)),
            Flow::Pieces if self.done => return Ok(data),
            Flow::Pieces => {}
        }
        let body = Some(HttpBody {
            body: data.clone(),
            end_of_stream: end,
        });
        let m = match way {
            Way::Request => ProcessingRequest {
                request_body: body,
                ..Default::default()
            },
            Way::Response => ProcessingRequest {
                response_body: body,
                ..Default::default()
            },
        };
        let Some(r) = self.ask(m, way).await? else {
            return Ok(data);
        };
        let answer = match way {
            Way::Request => r.request_body,
            Way::Response => r.response_body,
        };
        let Some(a) = answer else {
            return self.fail(500, "an answer to something else").map(|()| data);
        };
        // The headers went on before; Envoy ignores changes to them too.
        let new = a
            .common
            .and_then(|c| c.body)
            .and_then(BodyMutation::into_body);
        Ok(new.unwrap_or(data))
    }

    /// Sets the values that go with the first message about the request.
    pub(crate) fn describe_request(&mut self, value: impl FnMut(&Attribute) -> Vec<u8>) {
        self.request_attributes = values(&self.conf.request_attributes, value);
    }

    /// Sets the values that go with the first message about the response.
    pub(crate) fn describe_response(&mut self, value: impl FnMut(&Attribute) -> Vec<u8>) {
        self.response_attributes = values(&self.conf.response_attributes, value);
    }

    pub(crate) async fn request_headers(&mut self) -> Step {
        if !self.mode.request_headers {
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
        if self.mode.request_body == BodyMode::None {
            return Step::Continue;
        }
        let m = ProcessingRequest {
            request_body: Some(HttpBody {
                body: self.stream.request_body.clone(),
                end_of_stream: self.stream.request_trailers.is_empty(),
            }),
            ..Default::default()
        };
        self.step(m, Way::Request, false, |r| r.request_body).await
    }

    pub(crate) async fn request_trailers(&mut self) -> Step {
        if !self.mode.request_trailers || self.done || self.stream.request_trailers.is_empty() {
            return Step::Continue;
        }
        let m = ProcessingRequest {
            request_trailers: Some(self.trailers(&self.stream.request_trailers)),
            ..Default::default()
        };
        let r = match self.ask(m, Way::Request).await {
            Ok(Some(r)) => r,
            Ok(None) => return Step::Continue,
            Err(()) => return Step::Respond,
        };
        let changed = trailers_changed(
            &mut self.stream.request_trailers,
            r.request_trailers,
            &self.conf.rules,
        );
        self.checked(changed)
    }

    pub(crate) async fn response_headers(&mut self) -> Step {
        if !self.mode.response_headers {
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
        if self.mode.response_body == BodyMode::None {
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
        if !self.mode.response_trailers || self.done {
            return Step::Continue;
        }
        let m = ProcessingRequest {
            response_trailers: Some(self.trailers(&self.stream.response_trailers)),
            ..Default::default()
        };
        let r = match self.ask(m, Way::Response).await {
            Ok(Some(r)) => r,
            Ok(None) => return Step::Continue,
            Err(()) => return Step::Respond,
        };
        let changed = trailers_changed(
            &mut self.stream.response_trailers,
            r.response_trailers,
            &self.conf.rules,
        );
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
            headers: Some(header_map(pairs, &self.conf)),
            end_of_stream: self.end,
        }
    }

    fn trailers(&self, pairs: &Pairs) -> HttpTrailers {
        HttpTrailers {
            trailers: Some(header_map(pairs, &self.conf)),
        }
    }

    /// Takes the mode the service asks for in its answer to headers.
    fn change_mode(&mut self, m: &ModeOverride) {
        let Some(allowed) = &self.conf.overrides else {
            return;
        };
        let Some(mode) = m.over(self.conf.mode) else {
            eprintln!(
                "ext_proc {}: asks for a body mode that is not supported",
                self.plugin.name
            );
            return;
        };
        // As in Envoy, whatever they say of the request's headers.
        let same = |a: &ProcessingMode| {
            *a == ProcessingMode {
                request_headers: a.request_headers,
                ..mode
            }
        };
        if allowed.is_empty() || allowed.iter().any(same) {
            self.mode = mode;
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
        let r = match self.ask(m, way).await {
            Ok(Some(r)) => r,
            Ok(None) => return Step::Continue,
            Err(()) => return Step::Respond,
        };
        if let (true, Some(m)) = (head, &r.mode) {
            self.change_mode(m);
        }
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
            mutate(headers, h, Some(way), &self.conf.rules)?;
        }
        let replace = c.status == 1;
        if head {
            if !replace {
                return Ok(()); // Envoy takes a body only with it.
            }
            // The rest of the message is not sent.
            let m = &mut self.mode;
            match way {
                Way::Request => (m.request_body, m.request_trailers) = (BodyMode::None, false),
                Way::Response => (m.response_body, m.response_trailers) = (BodyMode::None, false),
            }
        }
        let Some(new) = c.body.and_then(BodyMutation::into_body) else {
            return Ok(());
        };
        if self.given {
            *body = new;
        } else if !self.end {
            let flow = match way {
                Way::Request => &mut self.request_flow,
                Way::Response => &mut self.response_flow,
            };
            *flow = Flow::Replaced(new);
        } else if !new.is_empty() {
            return Err("replaces a body where there is none".into());
        }
        Ok(())
    }

    /// The answer to `m`. `Ok(None)`: go on without the service; `Err`: the
    /// answer to the client is in the stream.
    async fn ask(
        &mut self,
        mut m: ProcessingRequest,
        way: Way,
    ) -> Result<Option<ProcessingResponse>, ()> {
        let attributes = match way {
            Way::Request => self.request_attributes.take(),
            Way::Response => self.response_attributes.take(),
        };
        if let Some(a) = attributes {
            m.attributes.insert(FILTER.into(), a);
        }
        m.metadata = self.metadata();
        let mut r = self.exchange(m).await;
        if let Ok(r) = &mut r
            && let Some(new) = r.metadata.take()
            && !(r.immediate.is_some() && self.conf.disable_immediate_response)
        {
            self.receive(new);
        }
        match r {
            Ok(ProcessingResponse {
                immediate: Some(_), ..
            }) if self.conf.disable_immediate_response => self
                .fail(500, "an immediate response, which is disabled")
                .map(|()| None),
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

    /// What the filters share, by namespace.
    fn shared(&self) -> serde_json::Map<String, Json> {
        self.stream
            .properties
            .get(DYNAMIC_METADATA)
            .and_then(|v| serde_json::from_slice(v).ok())
            .unwrap_or_default()
    }

    /// The part of it the service is sent.
    fn metadata(&self) -> Option<Metadata> {
        if self.conf.forward_metadata.is_empty() {
            return None;
        }
        let mut all = self.shared();
        let mut filters = HashMap::new();
        for n in &self.conf.forward_metadata {
            if let Some(Json::Object(m)) = all.remove(&**n) {
                filters.insert(n.to_string(), m.into());
            }
        }
        Some(Metadata { filters })
    }

    /// Sets the keys the service answered with, in the namespaces it may set.
    fn receive(&mut self, new: Struct) {
        let new: Vec<_> = new
            .fields
            .into_iter()
            .filter(|(n, _)| self.conf.receive_metadata.iter().any(|r| **r == **n))
            .collect();
        if new.is_empty() {
            return;
        }
        let mut all = self.shared();
        for (n, v) in new {
            let add: serde_json::Map<_, _> = v.object.unwrap_or_default().into();
            match all.get_mut(&n) {
                Some(Json::Object(m)) => m.extend(add),
                _ => {
                    all.insert(n, Json::Object(add));
                }
            }
        }
        let all = Json::Object(all).to_string().into_bytes();
        if all.len() > MAX_DYNAMIC_METADATA {
            eprintln!("ext_proc {}: too much metadata, ignored", self.plugin.name);
            return;
        }
        self.stream
            .properties
            .insert(DYNAMIC_METADATA.to_vec(), all);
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
        let t = Duration::from_millis(self.plugin.filter.timeout_ms.into());
        let mut deadline = Instant::now() + t;
        if self.call.is_none() {
            let mode = |m: BodyMode| match m {
                BodyMode::None => 0,
                BodyMode::Streamed => STREAMED,
                BodyMode::Buffered => BUFFERED,
            };
            m.protocol = Some(Protocol {
                request_body: mode(self.mode.request_body),
                response_body: mode(self.mode.response_body),
            });
            let opened = tokio::time::timeout_at(deadline, self.open()).await;
            self.call = Some(opened.unwrap_or(Err(Fault::Late))?);
        }
        let max = MESSAGE_MAX.saturating_add(self.conf.max_body);
        let c = self.call.as_mut().expect("opened above");
        // One that ended the stream says why in what is read next.
        let _ = c.send.send_data(crate::grpc::frame(&m), false);
        loop {
            let r = tokio::time::timeout_at(deadline, c.read(max))
                .await
                .unwrap_or(Err(Fault::Late))?;
            let Some(more) = r.timeout else {
                return Ok(r);
            };
            // Envoy ignores one out of range.
            if let Some(t) = more.within(self.conf.max_timeout_ms) {
                deadline = Instant::now() + t;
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
                crate::grpc::connection(&self.ups, i, None, t, None, false, Default::default())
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

/// Whether a request is held for `m`. Only a chunked one has trailers, and
/// those of a streamed body follow it.
pub(super) fn holds_request(m: &ProcessingMode, chunked: bool) -> bool {
    match m.request_body {
        BodyMode::Buffered => true,
        BodyMode::Streamed => false,
        BodyMode::None => m.request_trailers && chunked,
    }
}

/// `None` when there are none.
fn values(l: &[Attribute], mut value: impl FnMut(&Attribute) -> Vec<u8>) -> Option<Struct> {
    let mut fields = HashMap::new();
    for a in l {
        let v = String::from_utf8_lossy(&value(a)).into_owned();
        let v = match a.number {
            _ if v.is_empty() => continue,
            true => match v.parse() {
                Ok(n) => Value {
                    number: Some(n),
                    ..Default::default()
                },
                Err(_) => continue,
            },
            false => Value {
                string: Some(v),
                ..Default::default()
            },
        };
        fields.insert(a.name.to_string(), v);
    }
    (!l.is_empty()).then_some(Struct { fields })
}

fn trailers_changed(
    pairs: &mut Pairs,
    answer: Option<TrailersAnswer>,
    rules: &MutationRules,
) -> Result<(), String> {
    match answer {
        Some(TrailersAnswer { headers: Some(h) }) => mutate(pairs, &h, None, rules),
        Some(_) => Ok(()),
        None => Err("an answer to something else".into()),
    }
}

/// Whether the service is sent the header `name`, which is lowercase. One
/// whose match gave up stays here.
fn forwarded(name: &[u8], conf: &ExternalProcessor) -> bool {
    let any = |l: &[NamePattern], failed| l.iter().any(|p| p.is_match(name).unwrap_or(failed));
    !any(&conf.withheld, true) && (conf.forward.is_empty() || any(&conf.forward, false))
}

fn header_map(pairs: &Pairs, conf: &ExternalProcessor) -> HeaderMap {
    HeaderMap {
        headers: pairs
            .iter()
            .filter(|(n, _)| forwarded(&n.to_ascii_lowercase(), conf))
            .map(|(n, v)| HeaderValue {
                key: String::from_utf8_lossy(n).to_ascii_lowercase(),
                value: String::new(),
                raw_value: v.clone(),
            })
            .collect(),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Change {
    Set,
    Append,
    Remove,
}

/// Whether `rules` let the lowercase header `n` change, as Envoy's checker
/// decides. A match that gave up counts against the change.
fn permitted(rules: &MutationRules, op: Change, n: &[u8]) -> bool {
    let system = n.starts_with(b":");
    if op == Change::Remove && (system || n == b"host") {
        return false;
    }
    let matches = |p: &Option<NamePattern>, failed| {
        p.as_ref().is_some_and(|p| p.is_match(n).unwrap_or(failed))
    };
    if matches(&rules.disallow, true) {
        return false;
    }
    if matches(&rules.allow, false) {
        return true;
    }
    let routing = matches!(n, b"host" | b":authority" | b":method" | b":scheme");
    !(rules.disallow_all
        || (routing && !rules.allow_all_routing)
        || (system && (op == Change::Append || rules.disallow_system))
        || (n.starts_with(b"x-envoy-") && !rules.allow_envoy))
}

/// Whether the pseudo-header `n` of `way` may be `v`.
fn pseudo(way: Option<Way>, n: &[u8], v: &[u8]) -> bool {
    match (way, n) {
        (Some(Way::Request), b":path") | (Some(Way::Response), b":status") => true,
        // The client waits for a body after neither.
        (Some(Way::Request), b":method") => is_token(v) && v != b"HEAD" && v != b"CONNECT",
        (Some(Way::Request), b":scheme") => matches!(v, b"http" | b"https"),
        (Some(Way::Request), b":authority") => {
            !v.is_empty()
                && v.iter()
                    .all(|c| c.is_ascii_graphic() && !b"/?#@\\\"<>".contains(c))
        }
        _ => false,
    }
}

/// Applies `m` to the headers of `way`, or to trailers, as far as `rules`
/// allow. Headers that frame the message stay. What is no header fails.
fn mutate(
    pairs: &mut Pairs,
    m: &HeaderMutation,
    way: Option<Way>,
    rules: &MutationRules,
) -> Result<(), String> {
    let refused = |n: &[u8]| {
        if rules.disallow_is_error {
            return Err(format!(
                "changes {:?}, which is not allowed",
                String::from_utf8_lossy(n)
            ));
        }
        Ok(())
    };
    for n in &m.remove {
        let n = n.to_ascii_lowercase().into_bytes();
        if !n.starts_with(b":") && !is_token(&n) {
            return Err("removes what is no header".into());
        }
        if !permitted(rules, Change::Remove, &n) {
            refused(&n)?;
        } else if crate::extauth::settable(&n) {
            pairs.retain(|(k, _)| !k.eq_ignore_ascii_case(&n));
        }
    }
    for o in &m.set {
        let Some(h) = &o.header else { continue };
        let mut n = h.key.to_ascii_lowercase().into_bytes();
        let v = if h.raw_value.is_empty() {
            h.value.as_bytes()
        } else {
            &h.raw_value
        };
        let mut op = match o.append {
            Some(true) => Change::Append,
            _ => Change::Set,
        };
        if !n.starts_with(b":")
            && (!is_token(&n) || v.iter().any(|c| matches!(c, b'\r' | b'\n' | 0)))
        {
            return Err(format!("sets the header {:?} to what is none", h.key));
        }
        if !permitted(rules, op, &n) {
            refused(&n)?;
            continue;
        }
        if n == b"host" {
            // There is one, and it goes by this name here.
            n = b":authority".to_vec();
            op = Change::Set;
        }
        if n.starts_with(b":") {
            if !pseudo(way, &n, v) {
                refused(&n)?;
                continue;
            }
        } else if !crate::extauth::settable(&n) {
            continue;
        }
        if op == Change::Set {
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
        && let Err(e) = mutate(&mut headers, m, None, &MutationRules::default())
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
        mutate(&mut p, &m, Some(Way::Request), &MutationRules::default()).unwrap();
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
            assert!(mutate(&mut p, &m, None, &MutationRules::default()).is_err());
        }
    }

    #[test]
    fn metadata_keeps_its_types() {
        let j = serde_json::json!({"a": [null, true, 1.5, "x", {"b": []}], "c": {}});
        let v = Value::decode(&*Value::from(j.clone()).encode_to_vec()).unwrap();
        assert_eq!(Json::from(v), j);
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
