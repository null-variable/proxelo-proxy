//! Runtime form of proxy-wasm filters and the modules they run.

use proxelo_api::snapshot::v1 as ir;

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

/// A proxy-wasm plugin on a route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmFilter {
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
    pub external: Option<ExternalProcessor>,
}

/// An Envoy external processing service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExternalProcessor {
    /// Index into `Runtime::upstreams`.
    pub upstream: u32,
    pub request_headers: bool,
    pub response_headers: bool,
    pub response_trailers: bool,
    /// When the service fails; `None`: 500, or 504 when it is late.
    pub status_on_error: Option<u16>,
}

fn external(e: &ir::ExternalProcessor, upstreams: usize) -> Result<ExternalProcessor, Invalid> {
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
    Ok(ExternalProcessor {
        upstream: e.upstream,
        request_headers: !e.skip_request_headers,
        response_headers: !e.skip_response_headers,
        response_trailers: e.response_trailers,
        status_on_error,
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
) -> Result<WasmFilter, Invalid> {
    let external = f.external.map(|e| external(&e, upstreams)).transpose()?;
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
    Ok(WasmFilter {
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
