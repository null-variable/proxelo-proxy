//! Runtime form of proxy-wasm filters and the modules they run.

use std::sync::Arc;

use proxelo_api::snapshot::v1 as ir;

use crate::runtime::Pattern;
use crate::template::Template;

type Invalid = (String, String);

/// A WebAssembly module, named by the SHA-256 of its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmModule {
    pub sha256: [u8; 32],
}

impl WasmModule {
    /// Lowercase hex, the file name modules are stored under.
    pub fn hex(&self) -> String {
        hex(&self.sha256)
    }
}

pub fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for c in b {
        s.push(char::from(b"0123456789abcdef"[usize::from(c >> 4)]));
        s.push(char::from(b"0123456789abcdef"[usize::from(c & 15)]));
    }
    s
}

pub use ir::wasm_filter::Phase as WasmPhase;

/// The response to a request a filter refuses, in place of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmDenial {
    /// `None`: the filter's.
    pub status: Option<u16>,
    pub content_type: Box<str>,
    pub body: Box<[u8]>,
}

/// A proxy-wasm plugin on a route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmFilter {
    pub denial: Option<Arc<WasmDenial>>,
    /// Index into `Runtime::wasm_modules`.
    pub module: u32,
    pub name: Box<str>,
    pub configuration: Box<[u8]>,
    pub vm_configuration: Box<[u8]>,
    /// Environment variables, each "NAME=value".
    pub environment: Box<[Box<str>]>,
    /// Names of the proxy's own variables the plugin gets too.
    pub host_environment: Box<[Box<str>]>,
    pub root_id: Box<str>,
    pub fail_open: bool,
    /// A plugin that does not start fails its requests, not the snapshot.
    pub fail_late: bool,
    /// Buffer the request body up to this size for the plugin; `None`
    /// passes it through unseen.
    pub request_body: Option<u64>,
    /// Largest response body handed to the plugin; `None`: none is.
    pub response_body: Option<u64>,
    pub max_memory: u64,
    pub timeout_ms: u32,
    pub phase: WasmPhase,
    /// What the plugin may call over HTTP: a name and an index into
    /// `Runtime::upstreams`.
    pub clusters: Box<[(Box<str>, u32)]>,
    /// The service that takes the module's place.
    pub external: Option<Arc<ExternalProcessor>>,
}

/// An Envoy external processing service.
#[derive(Debug, PartialEq, Eq)]
pub struct ExternalProcessor {
    /// Index into `Runtime::upstreams`.
    pub upstream: u32,
    /// What the service is sent unless it asks for something else.
    pub mode: ProcessingMode,
    /// Largest body of a request or response it is sent whole.
    pub max_body: u64,
    /// When the service fails; `None`: 500, or 504 when it is late.
    pub status_on_error: Option<u16>,
    pub rules: MutationRules,
    /// Lowercase names that are sent; empty: all.
    pub forward: Box<[NamePattern]>,
    /// Lowercase names that are not.
    pub withheld: Box<[NamePattern]>,
    pub request_attributes: Box<[Attribute]>,
    pub response_attributes: Box<[Attribute]>,
    /// The longest time the service may ask for; zero: it may not.
    pub max_timeout_ms: u32,
    pub disable_immediate_response: bool,
    /// The modes the service may change to; `None`: it may not, empty: any.
    pub overrides: Option<Box<[ProcessingMode]>>,
    /// Namespaces of the filters' metadata it is sent.
    pub forward_metadata: Box<[Box<str>]>,
    /// Namespaces its answers may set keys of.
    pub receive_metadata: Box<[Box<str>]>,
}

/// How an external processing service is sent a body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyMode {
    None,
    /// Whole.
    Buffered,
    /// In pieces as they arrive.
    Streamed,
}

/// What an external processing service is sent of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessingMode {
    pub request_headers: bool,
    pub response_headers: bool,
    pub request_body: BodyMode,
    pub response_body: BodyMode,
    pub request_trailers: bool,
    pub response_trailers: bool,
}

/// A value an external processing service is sent.
#[derive(Debug, PartialEq, Eq)]
pub struct Attribute {
    pub name: Box<str>,
    pub value: Template,
    pub number: bool,
}

/// Which headers an external processing service may change.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct MutationRules {
    pub allow_all_routing: bool,
    pub allow_envoy: bool,
    pub disallow_system: bool,
    pub disallow_all: bool,
    pub allow: Option<NamePattern>,
    pub disallow: Option<NamePattern>,
    pub disallow_is_error: bool,
}

/// A pattern of lowercase header names, equal to one with the same source.
#[derive(Debug)]
pub struct NamePattern(Pattern);

impl NamePattern {
    /// `None` when the match gave up.
    pub fn is_match(&self, name: &[u8]) -> Option<bool> {
        self.0.is_match(name).ok()
    }
}

impl PartialEq for NamePattern {
    fn eq(&self, other: &Self) -> bool {
        self.0.source() == other.0.source()
    }
}

impl Eq for NamePattern {}

fn pattern(source: &str, field: impl FnOnce() -> String) -> Result<NamePattern, Invalid> {
    Pattern::new(source, false)
        .map(NamePattern)
        .map_err(|e| (field(), e))
}

fn patterns(l: &[String], field: &str) -> Result<Box<[NamePattern]>, Invalid> {
    l.iter()
        .enumerate()
        .map(|(i, p)| pattern(p, || format!("external.{field}[{i}]")))
        .collect()
}

fn rules(r: &ir::external_processor::MutationRules) -> Result<MutationRules, Invalid> {
    let expression = |p: &str, field: &str| {
        (!p.is_empty())
            .then(|| pattern(p, || format!("external.mutation_rules.{field}")))
            .transpose()
    };
    Ok(MutationRules {
        allow_all_routing: r.allow_all_routing,
        allow_envoy: r.allow_envoy,
        disallow_system: r.disallow_system,
        disallow_all: r.disallow_all,
        allow: expression(&r.allow_expression, "allow_expression")?,
        disallow: expression(&r.disallow_expression, "disallow_expression")?,
        disallow_is_error: r.disallow_is_error,
    })
}

fn attributes(
    l: &[ir::external_processor::Attribute],
    field: &str,
    names: &[Box<str>],
) -> Result<Box<[Attribute]>, Invalid> {
    l.iter()
        .enumerate()
        .map(|(i, a)| {
            if a.name.is_empty() {
                return Err((
                    format!("external.{field}[{i}].name"),
                    "must not be empty".into(),
                ));
            }
            Ok(Attribute {
                name: a.name.as_str().into(),
                value: Template::parse_in(&a.value, names)
                    .map_err(|e| (format!("external.{field}[{i}].value"), e))?,
                number: a.number,
            })
        })
        .collect()
}

fn body_mode(sent: bool, mode: i32, field: &str) -> Result<BodyMode, Invalid> {
    use ir::external_processor::BodyMode as Mode;
    match Mode::try_from(mode) {
        Ok(_) if !sent => Ok(BodyMode::None),
        Ok(Mode::Unspecified) => Ok(BodyMode::Buffered),
        Ok(Mode::Streamed) => Ok(BodyMode::Streamed),
        Err(_) => Err((format!("external.{field}"), "unknown body mode".into())),
    }
}

fn external(
    e: &ir::ExternalProcessor,
    f: &ir::WasmFilter,
    upstreams: usize,
    names: &[Box<str>],
) -> Result<ExternalProcessor, Invalid> {
    if e.upstream as usize >= upstreams {
        return Err(("external.upstream".into(), "no such upstream".into()));
    }
    let status_on_error = match e.status_on_error {
        0 => None,
        s @ 400..=599 => Some(s as u16),
        _ => {
            return Err((
                "external.status_on_error".into(),
                "must be 400 to 599".into(),
            ));
        }
    };
    let allowed = |m: &ir::external_processor::Mode| -> Result<ProcessingMode, Invalid> {
        let body = |sent, mode| body_mode(sent, mode, "allowed_modes");
        Ok(ProcessingMode {
            request_headers: !m.skip_request_headers,
            response_headers: !m.skip_response_headers,
            request_body: body(m.request_body, m.request_body_mode)?,
            response_body: body(m.response_body, m.response_body_mode)?,
            request_trailers: m.request_trailers,
            response_trailers: m.response_trailers,
        })
    };
    let overrides = e
        .allow_mode_override
        .then(|| e.allowed_modes.iter().map(allowed).collect())
        .transpose()?;
    Ok(ExternalProcessor {
        upstream: e.upstream,
        mode: ProcessingMode {
            request_headers: !e.skip_request_headers,
            response_headers: !e.skip_response_headers,
            request_body: body_mode(f.request_body, e.request_body_mode, "request_body_mode")?,
            response_body: body_mode(f.response_body, e.response_body_mode, "response_body_mode")?,
            request_trailers: e.request_trailers,
            response_trailers: e.response_trailers,
        },
        max_body: if f.max_body == 0 {
            1024 * 1024
        } else {
            f.max_body
        },
        status_on_error,
        rules: e
            .mutation_rules
            .as_ref()
            .map(rules)
            .transpose()?
            .unwrap_or_default(),
        forward: patterns(&e.forward_headers, "forward_headers")?,
        withheld: patterns(&e.withheld_headers, "withheld_headers")?,
        request_attributes: attributes(&e.request_attributes, "request_attributes", names)?,
        response_attributes: attributes(&e.response_attributes, "response_attributes", names)?,
        max_timeout_ms: e.max_timeout_ms,
        disable_immediate_response: e.disable_immediate_response,
        overrides,
        forward_metadata: e
            .forward_metadata
            .iter()
            .map(|n| n.as_str().into())
            .collect(),
        receive_metadata: e
            .receive_metadata
            .iter()
            .map(|n| n.as_str().into())
            .collect(),
    })
}

pub(crate) fn module(m: &ir::WasmModule) -> Result<WasmModule, String> {
    let s = m.sha256.as_bytes();
    if s.len() != 64 {
        return Err("must be 64 hex digits".into());
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (i, pair) in s.chunks(2).enumerate() {
        let (Some(h), Some(l)) = (digit(pair[0]), digit(pair[1])) else {
            return Err("must be lowercase hex".into());
        };
        out[i] = h << 4 | l;
    }
    Ok(WasmModule { sha256: out })
}

pub(crate) fn filter(
    f: &ir::WasmFilter,
    modules: usize,
    upstreams: usize,
    names: &[Box<str>],
) -> Result<WasmFilter, Invalid> {
    let external = f
        .external
        .as_ref()
        .map(|e| external(e, f, upstreams, names).map(Arc::new))
        .transpose()?;
    if external.is_none() && f.module as usize >= modules {
        return Err(("module".into(), "no such wasm module".into()));
    }
    if let Some(i) = f
        .clusters
        .iter()
        .position(|c| c.upstream as usize >= upstreams)
    {
        return Err((format!("clusters[{i}].upstream"), "no such upstream".into()));
    }
    let phase =
        WasmPhase::try_from(f.phase).map_err(|_| ("phase".into(), "unknown phase".into()))?;
    let max_body = if f.max_body == 0 {
        1024 * 1024
    } else {
        f.max_body
    };
    let denial = match &f.denial {
        None => None,
        Some(d) => {
            let status = match d.status {
                0 => None,
                400..=599 => Some(d.status as u16),
                _ => return Err(("denial.status".into(), "must be 400 to 599".into())),
            };
            if d.content_type.bytes().any(|c| c < b' ' || c == 0x7f) {
                return Err(("denial.content_type".into(), "must be one line".into()));
            }
            Some(Arc::new(WasmDenial {
                status,
                content_type: d.content_type.as_str().into(),
                body: d.body.as_slice().into(),
            }))
        }
    };
    Ok(WasmFilter {
        denial,
        module: f.module,
        name: f.name.as_str().into(),
        configuration: f.configuration.as_slice().into(),
        vm_configuration: f.vm_configuration.as_slice().into(),
        environment: f.environment.iter().map(|e| e.as_str().into()).collect(),
        host_environment: f
            .host_environment
            .iter()
            .map(|e| e.as_str().into())
            .collect(),
        root_id: f.root_id.as_str().into(),
        fail_open: f.fail_open,
        fail_late: f.fail_late,
        request_body: f.request_body.then_some(max_body),
        response_body: f.response_body.then_some(max_body),
        max_memory: if f.max_memory == 0 {
            256 << 20
        } else {
            f.max_memory
        },
        timeout_ms: if f.timeout_ms == 0 {
            1000
        } else {
            f.timeout_ms
        },
        phase,
        clusters: f
            .clusters
            .iter()
            .map(|c| (c.name.as_str().into(), c.upstream))
            .collect(),
        external,
    })
}
