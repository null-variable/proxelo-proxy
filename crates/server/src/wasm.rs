//! proxy-wasm host (ABI 0.2) on wasmtime: route filters and the WAF.
//!
//! Modules arrive from the control plane by hash and are stored under the
//! data directory; compiled code is cached there too, so a restart does not
//! compile again. Each filter keeps a pool of instances that have run
//! `_start`, `proxy_on_vm_start` and `proxy_on_configure`; a request takes
//! one, creates a stream context in it and returns it when done. A trap or
//! an exhausted limit discards the instance.
//!
//! The host offers what HTTP filters use: header maps, request and response
//! bodies, properties, local responses, logs and metrics, plus the WASI
//! preview1 calls a TinyGo or Rust build needs (clocks, randomness, args,
//! environment, stdout and stderr). There is no file system, and the only
//! network is proxy_http_call to the upstreams the filter names.

mod external;
mod l4;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncRead;

use proxelo_http1::{
    Body, ChunkedDecoder, HeaderKind, Response, Span, Version, is_token, parse_response, push_hex,
};
use proxelo_snapshot::{WasmFilter, WasmModule, WasmPhase, hex};
use tokio::task::JoinSet;
use wasmtime::{
    Caller, Config, Engine, Extern, Instance, Linker, Memory, Module, Store, StoreLimits,
    StoreLimitsBuilder, TypedFunc,
};

use crate::buf::Buf;
use crate::conn::{BodyLeft, Conn, Fail, Sink};
use crate::exchange::Exchange;
use crate::extauth::read_body;
use crate::upstream::{Choice, Conn as UpConn, State};

/// Epoch ticks per second; callback timeouts are counted in them.
const TICK: Duration = Duration::from_millis(10);
/// Idle instances kept per filter.
const POOL: usize = 8;
/// The largest answer to a plugin's HTTP call, and its head.
const CALL_BODY_MAX: usize = 1024 * 1024;
const CALL_HEAD_MAX: usize = 16 * 1024;
/// Bounds a call the plugin gave no timeout.
const CALL_TIMEOUT: Duration = Duration::from_secs(60);
/// Context ID of the plugin; streams count up from it.
const ROOT: u32 = 1;
/// Plugin logs below error are dropped; the WAF logs matched rules at
/// critical and its own diagnostics at warn.
const LOG_LEVEL: i32 = 4;

// proxy_status_t
const OK: i32 = 0;
const NOT_FOUND: i32 = 1;
const BAD_ARGUMENT: i32 = 2;
const INVALID_MEMORY_ACCESS: i32 = 6;
const UNIMPLEMENTED: i32 = 12;

// map and buffer types
const REQUEST_HEADERS: i32 = 0;
const RESPONSE_HEADERS: i32 = 2;
const RESPONSE_TRAILERS: i32 = 3;
const CALL_HEADERS: i32 = 6;
const REQUEST_BODY: i32 = 0;
const RESPONSE_BODY: i32 = 1;
const DOWNSTREAM_DATA: i32 = 2;
const UPSTREAM_DATA: i32 = 3;
const CALL_BODY: i32 = 4;
const VM_CONFIGURATION: i32 = 6;
const PLUGIN_CONFIGURATION: i32 = 7;

// WASI errno
const ESUCCESS: i32 = 0;
const EBADF: i32 = 8;
const EFAULT: i32 = 21;
const EINVAL: i32 = 28;
const ENOTSUP: i32 = 58;

static ENGINE: OnceLock<Result<Engine, String>> = OnceLock::new();
static DIR: OnceLock<PathBuf> = OnceLock::new();

/// Where modules and compiled code are kept; set once at start.
pub fn set_dir(dir: PathBuf) {
    let _ = DIR.set(dir);
}

fn dir() -> Option<&'static Path> {
    DIR.get().map(PathBuf::as_path)
}

fn engine() -> Result<&'static Engine, String> {
    ENGINE
        .get_or_init(|| {
            let mut c = Config::new();
            c.epoch_interruption(true);
            if let Some(d) = dir() {
                let mut cc = wasmtime::CacheConfig::new();
                cc.with_directory(d.join("compiled"));
                let cache = wasmtime::Cache::new(cc).map_err(|e| e.to_string())?;
                c.cache(Some(cache));
            }
            let e = Engine::new(&c).map_err(|e| e.to_string())?;
            let ticker = e.clone();
            std::thread::Builder::new()
                .name("wasm-epoch".into())
                .spawn(move || {
                    loop {
                        std::thread::sleep(TICK);
                        ticker.increment_epoch();
                    }
                })
                .map_err(|e| e.to_string())?;
            Ok(e)
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// Compiled modules by hash, shared by snapshots.
static MODULES: LazyLock<Mutex<HashMap<[u8; 32], Module>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn module_path(sha: &[u8; 32]) -> Option<PathBuf> {
    dir().map(|d| d.join("modules").join(format!("{}.wasm", hex(sha))))
}

/// The hashes of the modules stored on disk.
pub fn stored_modules() -> Vec<String> {
    let Some(d) = dir() else {
        return Vec::new();
    };
    let Ok(rd) = std::fs::read_dir(d.join("modules")) else {
        return Vec::new();
    };
    rd.filter_map(|e| {
        let name = e.ok()?.file_name().into_string().ok()?;
        let h = name.strip_suffix(".wasm")?;
        (h.len() == 64 && h.bytes().all(|c| c.is_ascii_hexdigit())).then(|| h.to_owned())
    })
    .collect()
}

/// Stores a module received from the control plane once its bytes hash to
/// `sha256` (lowercase hex).
pub fn store_module(sha256: &str, bytes: &[u8]) -> Result<(), String> {
    let got = hex(&openssl::sha::sha256(bytes));
    if got != sha256 {
        return Err(format!("wasm module {sha256}: bytes hash to {got}"));
    }
    let Some(d) = dir() else {
        return Err("no data directory for wasm modules".into());
    };
    let d = d.join("modules");
    std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
    let tmp = d.join(format!("{sha256}.tmp"));
    std::fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, d.join(format!("{sha256}.wasm"))).map_err(|e| e.to_string())
}

/// The compiled module for `m`, compiling it (or loading the cached code)
/// on first use.
fn compiled(m: &WasmModule) -> Result<Module, String> {
    if let Some(module) = MODULES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&m.sha256)
    {
        return Ok(module.clone());
    }
    let path = module_path(&m.sha256).ok_or("no data directory for wasm modules")?;
    let bytes = std::fs::read(&path).map_err(|e| format!("wasm module {}: {e}", m.hex()))?;
    if openssl::sha::sha256(&bytes) != m.sha256 {
        return Err(format!(
            "wasm module {}: stored bytes do not match",
            m.hex()
        ));
    }
    let module =
        Module::new(engine()?, &bytes).map_err(|e| format!("wasm module {}: {e}", m.hex()))?;
    MODULES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(m.sha256, module.clone());
    Ok(module)
}

use external::External;
pub(crate) use l4::{Chain, Tap, Way};

/// The property the plugins of a request share: each finds what the one before
/// it left, from the request to the trailers of the response.
const DYNAMIC_METADATA: &[u8] = b"dynamic_metadata";
const MAX_DYNAMIC_METADATA: usize = 64 << 10;

/// A header map as proxy-wasm passes it.
pub(crate) type Pairs = Vec<(Vec<u8>, Vec<u8>)>;

/// The request as a stream context sees it.
#[derive(Default)]
pub(crate) struct Stream {
    pub request_headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// For an external processor only.
    pub request_trailers: Vec<(Vec<u8>, Vec<u8>)>,
    pub response_headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub response_trailers: Vec<(Vec<u8>, Vec<u8>)>,
    pub request_body: Vec<u8>,
    pub response_body: Vec<u8>,
    /// ("request","path") and the like, joined with NUL.
    pub properties: HashMap<Vec<u8>, Vec<u8>>,
    /// The reason phrase the plugin set for the response.
    pub reason: Option<Vec<u8>>,
    /// A response the plugin asked to send instead.
    pub local: Option<Local>,
    /// Lines the plugin logged at [`LOG_LEVEL`] or above.
    pub logs: Vec<String>,
    /// Rule IDs in those lines, `[id "N"]` as ModSecurity writes them.
    pub rules: Vec<u32>,
    /// HTTP calls to start when the callback returns.
    calls: Vec<HttpCall>,
    /// The answer a call's callback reads.
    call_headers: Pairs,
    call_body: Vec<u8>,
    /// The plugin let a stream it had paused go on.
    resumed: bool,
    /// Bytes of an L4 session on their way to the upstream and to the client.
    downstream: Vec<u8>,
    upstream: Vec<u8>,
    /// Like `resumed`, for those two.
    continued: [bool; 2],
    /// The plugin closed the L4 session.
    closed: bool,
}

/// A call a plugin asked for with proxy_http_call.
struct HttpCall {
    token: u32,
    /// Index into the filter's clusters.
    cluster: usize,
    /// The request as it goes on the wire.
    request: Vec<u8>,
    head: bool,
    timeout: Duration,
}

#[derive(Default)]
struct Answer {
    headers: Pairs,
    body: Vec<u8>,
}

/// The HTTP/1.1 request for the header map and body of a proxy_http_call,
/// and whether it is a HEAD. `None` without a usable method, path or
/// authority.
fn call_request(headers: &Pairs, body: &[u8]) -> Option<(Vec<u8>, bool)> {
    let get = |name: &[u8]| {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    };
    let visible = |v: &[u8]| !v.is_empty() && v.iter().all(|&b| b > b' ' && b != 0x7f);
    let method = get(b":method").filter(|m| is_token(m))?;
    let path = get(b":path").filter(|p| visible(p))?;
    let host = get(b":authority")
        .or_else(|| get(b"host"))
        .filter(|h| visible(h))?;
    let mut out = Vec::with_capacity(256 + body.len());
    for part in [method, b" ", path, b" HTTP/1.1\r\nHost: ", host, b"\r\n"] {
        out.extend_from_slice(part);
    }
    const OWN: &[&[u8]] = &[
        b"host",
        b"content-length",
        b"transfer-encoding",
        b"connection",
        b"keep-alive",
        b"proxy-connection",
        b"te",
        b"trailer",
        b"upgrade",
        b"expect",
    ];
    for (n, v) in headers {
        if !is_token(n) || OWN.iter().any(|o| n.eq_ignore_ascii_case(o)) {
            continue;
        }
        out.extend_from_slice(n);
        out.extend_from_slice(b": ");
        crate::reply::push_header_value_lenient(&mut out, v);
        out.extend_from_slice(b"\r\n");
    }
    if !body.is_empty() || matches!(method, b"POST" | b"PUT" | b"PATCH") {
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    Some((out, method == b"HEAD"))
}

/// Makes a plugin's call. `None` when no whole answer came in time.
async fn http_call(ups: Arc<State>, c: HttpCall) -> (u32, Option<Answer>) {
    let Some(i) = ups.pick(&mut Choice::default(), &[]).map(|p| p.index) else {
        return (c.token, None);
    };
    let answer = tokio::time::timeout(c.timeout, call_target(&ups, i, &c))
        .await
        .ok()
        .flatten();
    match answer {
        Some(_) => ups.succeeded(i),
        None => ups.errored(i),
    }
    (c.token, answer)
}

async fn call_target(ups: &State, i: usize, c: &HttpCall) -> Option<Answer> {
    let pool = &ups.pools()[i];
    let mut up = match pool.take(None) {
        Some(up) => up,
        None => UpConn {
            stream: ups
                .connect(
                    ups.slot(i),
                    None,
                    c.timeout,
                    None,
                    false,
                    Default::default(),
                )
                .await
                .ok()?,
            client: None,
            used: 0,
            opened: std::time::Instant::now(),
        },
    };
    crate::io::write_timeout(&mut up.stream, &c.request, c.timeout)
        .await
        .ok()?;
    let (mut buf, mut resp) = (Buf::new(), Response::default());
    loop {
        match parse_response(buf.filled(), c.head, &mut resp) {
            Ok(true) if resp.status >= 200 => break,
            Ok(true) => {
                buf.consume(resp.head_len);
                continue;
            }
            Ok(false) if buf.end < CALL_HEAD_MAX => {}
            _ => return None,
        }
        if buf.fill(&mut up.stream, 4096, CALL_HEAD_MAX).await.ok()? == 0 {
            return None;
        }
    }
    let mut headers = vec![(b":status".to_vec(), resp.status.to_string().into_bytes())];
    headers.extend(
        resp.headers
            .iter()
            .filter(|h| !h.kind.is_hop_by_hop())
            .map(|h| {
                (
                    h.name.get(&buf.data).to_ascii_lowercase(),
                    h.value.get(&buf.data).to_vec(),
                )
            }),
    );
    let body = read_body(&mut buf, &resp, &mut up, c.timeout, CALL_BODY_MAX).await?;
    if resp.keep_alive && ups.keepalive && resp.body != Body::Close && buf.end == 0 {
        up.used += 1;
        if up.used < ups.keepalive_requests && up.opened.elapsed() < ups.keepalive_time {
            pool.put(up);
        }
    }
    Some(Answer { headers, body })
}

pub(crate) struct Local {
    pub status: u16,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub body: Vec<u8>,
}

struct Host {
    name: Arc<str>,
    vm_config: Arc<[u8]>,
    environment: Arc<[Box<str>]>,
    root_id: Arc<str>,
    plugin_config: Arc<[u8]>,
    /// The filter's clusters; none while it starts, when no request could
    /// wait for a call.
    clusters: Arc<[(Box<str>, u32)]>,
    next_call: u32,
    stream: Stream,
    limits: StoreLimits,
    /// The plugin exited through proc_exit.
    exited: Option<i32>,
}

type CallResponse = TypedFunc<(i32, i32, i32, i32, i32), ()>;

struct Exports {
    context_create: TypedFunc<(i32, i32), ()>,
    request_headers: Option<TypedFunc<(i32, i32, i32), i32>>,
    request_body: Option<TypedFunc<(i32, i32, i32), i32>>,
    response_headers: Option<TypedFunc<(i32, i32, i32), i32>>,
    response_body: Option<TypedFunc<(i32, i32, i32), i32>>,
    response_trailers: Option<TypedFunc<(i32, i32), i32>>,
    call_response: Option<CallResponse>,
    new_connection: Option<TypedFunc<i32, i32>>,
    downstream_data: Option<TypedFunc<(i32, i32, i32), i32>>,
    upstream_data: Option<TypedFunc<(i32, i32, i32), i32>>,
    downstream_close: Option<TypedFunc<(i32, i32), ()>>,
    upstream_close: Option<TypedFunc<(i32, i32), ()>>,
    done: Option<TypedFunc<i32, i32>>,
    log: Option<TypedFunc<i32, ()>>,
    delete: Option<TypedFunc<i32, ()>>,
}

struct Vm {
    store: Store<Host>,
    ex: Exports,
    next_context: u32,
}

/// Instances of one filter.
pub(crate) struct Plugin {
    /// What it was built from: the module's hash and the filter with its
    /// module index cleared, to reuse it in the next snapshot.
    sha256: [u8; 32],
    filter: WasmFilter,
    code: Option<(Module, Linker<Host>)>,
    /// Why it did not start, with `fail_late`.
    broken: Option<String>,
    name: Arc<str>,
    vm_config: Arc<[u8]>,
    environment: Arc<[Box<str>]>,
    root_id: Arc<str>,
    plugin_config: Arc<[u8]>,
    max_memory: usize,
    timeout_ticks: u64,
    pub fail_open: bool,
    pub request_body: Option<u64>,
    pub response_body: Option<u64>,
    idle: Mutex<Vec<Vm>>,
}

/// Plugins indexed like the filters of a route's access settings.
pub(crate) type Plugins = Box<[Arc<Plugin>]>;

/// Why a filter did not run to the end.
#[derive(Debug)]
pub(crate) struct Failed(pub String);

/// What a filter decided at one step.
pub(crate) enum Step {
    Continue,
    /// The plugin answered itself; the response is in the stream.
    Respond,
}

impl Plugin {
    /// Prepares a filter: its module compiled, one instance started to
    /// check the configuration.
    /// An external processor has no module.
    pub(crate) fn new(f: &WasmFilter, m: Option<&WasmModule>) -> Result<Arc<Self>, String> {
        let (code, broken) = match m.map(Self::code).transpose() {
            Ok(c) => (c, None),
            Err(e) if f.fail_late => (None, Some(format!("wasm {}: {e}", f.name))),
            Err(e) => return Err(e),
        };
        let mut p = Self {
            sha256: m.map_or([0; 32], |m| m.sha256),
            filter: WasmFilter {
                module: 0,
                ..f.clone()
            },
            code,
            broken,
            name: f.name.as_ref().into(),
            vm_config: f.vm_configuration.as_ref().into(),
            environment: environment(&f.environment, &f.host_environment, |n| {
                std::env::var(n).ok()
            }),
            root_id: f.root_id.as_ref().into(),
            plugin_config: f.configuration.as_ref().into(),
            max_memory: usize::try_from(f.max_memory).unwrap_or(usize::MAX),
            timeout_ticks: (u64::from(f.timeout_ms) / TICK.as_millis() as u64).max(1),
            fail_open: f.fail_open,
            request_body: f.request_body,
            response_body: f.response_body,
            idle: Mutex::new(Vec::new()),
        };
        if p.broken.is_none() && m.is_some() {
            match p.start() {
                Ok(vm) => p.put(vm),
                Err(e) if f.fail_late => p.broken = Some(e),
                Err(e) => return Err(e),
            }
        }
        if let Some(e) = &p.broken {
            eprintln!("{e}");
        }
        Ok(Arc::new(p))
    }

    /// The compiled module, with what it imports.
    fn code(m: &WasmModule) -> Result<(Module, Linker<Host>), String> {
        let module = compiled(m)?;
        let mut linker = Linker::new(module.engine());
        add_host(&mut linker).map_err(|e| e.to_string())?;
        linker
            .define_unknown_imports_as_traps(&module)
            .map_err(|e| e.to_string())?;
        Ok((module, linker))
    }

    fn start(&self) -> Result<Vm, String> {
        let Some((module, linker)) = &self.code else {
            return Err(format!("wasm {}: no module", self.name));
        };
        let host = Host {
            name: self.name.clone(),
            vm_config: self.vm_config.clone(),
            environment: self.environment.clone(),
            root_id: self.root_id.clone(),
            plugin_config: self.plugin_config.clone(),
            clusters: Arc::default(),
            next_call: 0,
            stream: Stream::default(),
            limits: StoreLimitsBuilder::new()
                .memory_size(self.max_memory)
                .trap_on_grow_failure(true)
                .build(),
            exited: None,
        };
        let mut store = Store::new(module.engine(), host);
        store.limiter(|h| &mut h.limits);
        // Start-up runs Go's runtime and parses rule sets: it gets more time
        // than a request callback.
        store.set_epoch_deadline(self.timeout_ticks.max(30_000 / TICK.as_millis() as u64));
        store.epoch_deadline_trap();
        let inst = linker
            .instantiate(&mut store, module)
            .map_err(|e| format!("wasm {}: {e:#}", self.name))?;
        let ex = exports(&inst, &mut store).map_err(|e| format!("wasm {}: {e:#}", self.name))?;
        let err = |e: wasmtime::Error| format!("wasm {}: {e:#}", self.name);
        if let Some(Extern::Func(f)) = inst.get_export(&mut store, "_initialize") {
            f.typed::<(), ()>(&store)
                .map_err(err)?
                .call(&mut store, ())
                .map_err(err)?;
        } else if let Some(Extern::Func(f)) = inst.get_export(&mut store, "_start") {
            let r = f.typed::<(), ()>(&store).map_err(err)?.call(&mut store, ());
            // TinyGo's _start returns; a proc_exit(0) is a normal end too.
            if let Err(e) = r
                && store.data().exited != Some(0)
            {
                return Err(err(e));
            }
        }
        let vm_start = inst
            .get_typed_func::<(i32, i32), i32>(&mut store, "proxy_on_vm_start")
            .map_err(err)?;
        let configure = inst
            .get_typed_func::<(i32, i32), i32>(&mut store, "proxy_on_configure")
            .map_err(err)?;
        ex.context_create
            .call(&mut store, (ROOT as i32, 0))
            .map_err(err)?;
        let n = self.vm_config.len() as i32;
        if vm_start.call(&mut store, (ROOT as i32, n)).map_err(err)? == 0 {
            return Err(format!("wasm {}: proxy_on_vm_start failed", self.name));
        }
        let n = self.plugin_config.len() as i32;
        if configure.call(&mut store, (ROOT as i32, n)).map_err(err)? == 0 {
            let logs = store.data().stream.logs.join("; ");
            return Err(format!("wasm {}: configuration refused: {logs}", self.name));
        }
        store.data_mut().stream.logs.clear();
        Ok(Vm {
            store,
            ex,
            next_context: ROOT + 1,
        })
    }

    fn take(&self) -> Result<Vm, Failed> {
        if let Some(e) = &self.broken {
            return Err(Failed(e.clone()));
        }
        let vm = self.idle.lock().unwrap_or_else(|e| e.into_inner()).pop();
        match vm {
            Some(vm) => Ok(vm),
            None => self.start().map_err(Failed),
        }
    }

    fn put(&self, vm: Vm) {
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        if idle.len() < POOL {
            idle.push(vm);
        }
    }

    /// The largest request body to read for it.
    fn request_max(&self, chunked: bool) -> Option<u64> {
        match &self.filter.external {
            Some(e) => external::holds_request(&e.mode, chunked).then_some(e.max_body),
            None => self.request_body,
        }
    }

    /// Opens a stream context for one request.
    pub(crate) fn open(
        self: &Arc<Self>,
        stream: Stream,
        upstreams: &[Arc<State>],
    ) -> Result<Session, Failed> {
        if let Some(e) = &self.filter.external {
            let ups = upstreams[e.upstream as usize].clone();
            return Ok(Session {
                plugin: self.clone(),
                vm: None,
                external: Some(Box::new(External::new(
                    e.clone(),
                    self.clone(),
                    ups,
                    stream,
                ))),
                id: 0,
                upstreams: Box::default(),
                calls: JoinSet::new(),
            });
        }
        let mut vm = self.take()?;
        let id = vm.next_context;
        vm.next_context = vm.next_context.wrapping_add(1).max(ROOT + 1);
        let h = vm.store.data_mut();
        h.stream = stream;
        if h.clusters.len() != self.filter.clusters.len() {
            h.clusters = self.filter.clusters.iter().cloned().collect();
        }
        let mut s = Session {
            plugin: self.clone(),
            vm: Some(vm),
            external: None,
            id,
            upstreams: self
                .filter
                .clusters
                .iter()
                .map(|&(_, u)| upstreams[u as usize].clone())
                .collect(),
            calls: JoinSet::new(),
        };
        s.call(|vm, id| {
            vm.ex
                .context_create
                .call(&mut vm.store, (id as i32, ROOT as i32))
                .map(|_| 0)
        })?;
        Ok(s)
    }
}

/// One request's stream context in an instance.
pub(crate) struct Session {
    plugin: Arc<Plugin>,
    vm: Option<Vm>,
    /// The service that takes the instance's place.
    external: Option<Box<External>>,
    id: u32,
    /// Indexed like the filter's clusters.
    upstreams: Box<[Arc<State>]>,
    calls: JoinSet<(u32, Option<Answer>)>,
}

impl Session {
    pub(crate) fn fail_open(&self) -> bool {
        self.plugin.fail_open
    }

    /// The largest response body it takes now.
    fn response_max(&self) -> Option<u64> {
        match &self.external {
            Some(e) => e.response_max(),
            None => self.plugin.response_body,
        }
    }

    pub(crate) fn stream(&mut self) -> &mut Stream {
        if let Some(e) = &mut self.external {
            return &mut e.stream;
        }
        &mut self
            .vm
            .as_mut()
            .expect("session is open")
            .store
            .data_mut()
            .stream
    }

    fn call(
        &mut self,
        f: impl FnOnce(&mut Vm, u32) -> wasmtime::Result<i32>,
    ) -> Result<i32, Failed> {
        let id = self.id;
        let vm = self
            .vm
            .as_mut()
            .ok_or_else(|| Failed("instance lost".into()))?;
        vm.store.set_epoch_deadline(self.plugin.timeout_ticks);
        match f(vm, id) {
            Ok(r) => Ok(r),
            Err(e) => {
                // A trapped instance is in an unknown state.
                self.vm = None;
                Err(Failed(format!("wasm {}: {e:#}", self.plugin.name)))
            }
        }
    }

    /// Ends a step that returned `action`: starts the calls the plugin made
    /// and, while it holds the stream for them, hands it the answers.
    async fn settle(&mut self, action: Result<i32, Failed>) -> Result<Step, Failed> {
        let paused = action? != 0;
        loop {
            self.start_calls();
            let st = self.stream();
            if st.local.is_some() {
                return Ok(Step::Respond);
            }
            if !paused || std::mem::take(&mut st.resumed) || !self.next_answer().await? {
                return Ok(Step::Continue);
            }
        }
    }

    fn start_calls(&mut self) {
        for c in std::mem::take(&mut self.stream().calls) {
            let ups = self.upstreams[c.cluster].clone();
            self.calls.spawn(http_call(ups, c));
        }
    }

    /// Waits for one call and tells the plugin. False when none is open.
    async fn next_answer(&mut self) -> Result<bool, Failed> {
        let Some(r) = self.calls.join_next().await else {
            return Ok(false);
        };
        let (token, answer) = r.map_err(|e| Failed(format!("wasm call: {e}")))?;
        let Some(f) = self.vm.as_ref().and_then(|vm| vm.ex.call_response.clone()) else {
            return Ok(true);
        };
        // A failed call has no headers, as in Envoy.
        let a = answer.unwrap_or_default();
        let (headers, body) = (a.headers.len() as i32, a.body.len() as i32);
        let st = self.stream();
        st.call_headers = a.headers;
        st.call_body = a.body;
        // The plugin context gets it; SDKs find the stream by the token.
        self.call(|vm, _| {
            f.call(&mut vm.store, (ROOT as i32, token as i32, headers, body, 0))
                .map(|_| 0)
        })?;
        let st = self.stream();
        st.call_headers = Vec::new();
        st.call_body = Vec::new();
        Ok(true)
    }

    /// Closes the stream once the calls it did not wait for are answered.
    pub(crate) fn finish(mut self) {
        if self.calls.is_empty() {
            return self.close();
        }
        tokio::spawn(async move {
            loop {
                match self.next_answer().await {
                    Ok(true) => self.start_calls(),
                    Ok(false) => break,
                    Err(Failed(e)) => {
                        eprintln!("{e}");
                        break;
                    }
                }
            }
            self.close();
        });
    }

    pub(crate) async fn request_headers(&mut self, end: bool) -> Result<Step, Failed> {
        if let Some(e) = &mut self.external {
            return Ok(e.request_headers().await);
        }
        self.stream().resumed = false;
        let n = self.stream().request_headers.len() as i32;
        let r = self.call(|vm, id| {
            vm.ex.request_headers.as_ref().map_or(Ok(0), |f| {
                f.call(&mut vm.store, (id as i32, n, i32::from(end)))
            })
        });
        self.settle(r).await
    }

    pub(crate) async fn request_body(&mut self) -> Result<Step, Failed> {
        if let Some(e) = &mut self.external {
            return Ok(e.request_body().await);
        }
        self.stream().resumed = false;
        let n = self.stream().request_body.len() as i32;
        let r = self.call(|vm, id| match &vm.ex.request_body {
            Some(f) => f.call(&mut vm.store, (id as i32, n, 1)),
            None => Ok(0),
        });
        self.settle(r).await
    }

    /// The body and, for an external processor, the trailers.
    async fn request_rest(&mut self) -> Result<Step, Failed> {
        match (self.request_body().await?, &mut self.external) {
            (Step::Continue, Some(e)) => Ok(e.request_trailers().await),
            (step, _) => Ok(step),
        }
    }

    pub(crate) async fn response_headers(&mut self, end: bool) -> Result<Step, Failed> {
        if let Some(e) = &mut self.external {
            return Ok(e.response_headers().await);
        }
        self.stream().resumed = false;
        let n = self.stream().response_headers.len() as i32;
        let r = self.call(|vm, id| {
            vm.ex.response_headers.as_ref().map_or(Ok(0), |f| {
                f.call(&mut vm.store, (id as i32, n, i32::from(end)))
            })
        });
        self.settle(r).await
    }

    pub(crate) async fn response_body(&mut self) -> Result<Step, Failed> {
        if let Some(e) = &mut self.external {
            return Ok(e.response_body().await);
        }
        self.stream().resumed = false;
        let n = self.stream().response_body.len() as i32;
        let r = self.call(|vm, id| match &vm.ex.response_body {
            Some(f) => f.call(&mut vm.store, (id as i32, n, 1)),
            None => Ok(0),
        });
        self.settle(r).await
    }

    async fn response_trailers(&mut self) -> Result<Step, Failed> {
        if let Some(e) = &mut self.external {
            return Ok(e.response_trailers().await);
        }
        self.stream().resumed = false;
        let n = self.stream().response_trailers.len() as i32;
        let r = self.call(|vm, id| match &vm.ex.response_trailers {
            Some(f) => f.call(&mut vm.store, (id as i32, n)),
            None => Ok(0),
        });
        self.settle(r).await
    }

    /// Ends the stream (log, done, delete) and returns the instance.
    pub(crate) fn close(mut self) {
        if let Some(e) = self.external.take() {
            return e.finish();
        }
        let ex = self
            .vm
            .as_ref()
            .map(|vm| (vm.ex.log.clone(), vm.ex.done.clone(), vm.ex.delete.clone()));
        if let Some((log, done, delete)) = ex {
            if let Some(f) = log {
                let _ = self.call(|vm, id| f.call(&mut vm.store, id as i32).map(|_| 0));
            }
            if let Some(f) = done {
                let _ = self.call(|vm, id| f.call(&mut vm.store, id as i32));
            }
            if let Some(f) = delete {
                let _ = self.call(|vm, id| f.call(&mut vm.store, id as i32).map(|_| 0));
            }
        }
        if let Some(mut vm) = self.vm.take() {
            vm.store.data_mut().stream = Stream::default();
            self.plugin.put(vm);
        }
    }
}

fn exports(inst: &Instance, store: &mut Store<Host>) -> wasmtime::Result<Exports> {
    if inst.get_memory(&mut *store, "memory").is_none() {
        return Err(wasmtime::format_err!("no exported memory"));
    }
    if inst
        .get_func(&mut *store, "proxy_on_memory_allocate")
        .is_none()
        && inst.get_func(&mut *store, "malloc").is_none()
    {
        return Err(wasmtime::format_err!("no proxy_on_memory_allocate export"));
    }
    Ok(Exports {
        context_create: inst.get_typed_func(&mut *store, "proxy_on_context_create")?,
        request_headers: inst
            .get_typed_func(&mut *store, "proxy_on_request_headers")
            .ok(),
        request_body: inst
            .get_typed_func(&mut *store, "proxy_on_request_body")
            .ok(),
        response_headers: inst
            .get_typed_func(&mut *store, "proxy_on_response_headers")
            .ok(),
        response_body: inst
            .get_typed_func(&mut *store, "proxy_on_response_body")
            .ok(),
        response_trailers: inst
            .get_typed_func(&mut *store, "proxy_on_response_trailers")
            .ok(),
        call_response: inst
            .get_typed_func(&mut *store, "proxy_on_http_call_response")
            .ok(),
        new_connection: inst
            .get_typed_func(&mut *store, "proxy_on_new_connection")
            .ok(),
        downstream_data: inst
            .get_typed_func(&mut *store, "proxy_on_downstream_data")
            .ok(),
        upstream_data: inst
            .get_typed_func(&mut *store, "proxy_on_upstream_data")
            .ok(),
        downstream_close: inst
            .get_typed_func(&mut *store, "proxy_on_downstream_connection_close")
            .ok(),
        upstream_close: inst
            .get_typed_func(&mut *store, "proxy_on_upstream_connection_close")
            .ok(),
        done: inst.get_typed_func(&mut *store, "proxy_on_done").ok(),
        log: inst.get_typed_func(&mut *store, "proxy_on_log").ok(),
        delete: inst.get_typed_func(&mut *store, "proxy_on_delete").ok(),
    })
}

type C<'a> = Caller<'a, Host>;

fn memory(c: &mut C<'_>) -> Option<Memory> {
    match c.get_export("memory") {
        Some(Extern::Memory(m)) => Some(m),
        _ => None,
    }
}

fn read(c: &mut C<'_>, ptr: i32, len: i32) -> Option<Vec<u8>> {
    let m = memory(c)?;
    let (ptr, len) = (usize::try_from(ptr).ok()?, usize::try_from(len).ok()?);
    m.data(&*c)
        .get(ptr..ptr.checked_add(len)?)
        .map(<[u8]>::to_vec)
}

fn write(c: &mut C<'_>, ptr: i32, bytes: &[u8]) -> bool {
    let Some(m) = memory(c) else { return false };
    let Ok(ptr) = usize::try_from(ptr) else {
        return false;
    };
    m.write(&mut *c, ptr, bytes).is_ok()
}

fn write_u32(c: &mut C<'_>, ptr: i32, v: u32) -> bool {
    write(c, ptr, &v.to_le_bytes())
}

/// Copies `bytes` into memory the plugin allocates and stores the pointer
/// and length at `ret_ptr` and `ret_len`.
fn give(c: &mut C<'_>, bytes: &[u8], ret_ptr: i32, ret_len: i32) -> wasmtime::Result<i32> {
    let malloc = match c
        .get_export("proxy_on_memory_allocate")
        .or_else(|| c.get_export("malloc"))
    {
        Some(Extern::Func(f)) => f.typed::<i32, i32>(&*c)?,
        _ => return Ok(UNIMPLEMENTED),
    };
    let p = if bytes.is_empty() {
        0
    } else {
        let p = malloc.call(&mut *c, bytes.len() as i32)?;
        if p == 0 || !write(c, p, bytes) {
            return Ok(INVALID_MEMORY_ACCESS);
        }
        p
    };
    if !write_u32(c, ret_ptr, p as u32) || !write_u32(c, ret_len, bytes.len() as u32) {
        return Ok(INVALID_MEMORY_ACCESS);
    }
    Ok(OK)
}

/// proxy-wasm map serialization: count, then each key and value size,
/// then the NUL-terminated keys and values.
fn serialize_map(pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(pairs.len() as u32).to_le_bytes());
    for (k, v) in pairs {
        out.extend_from_slice(&(k.len() as u32).to_le_bytes());
        out.extend_from_slice(&(v.len() as u32).to_le_bytes());
    }
    for (k, v) in pairs {
        out.extend_from_slice(k);
        out.push(0);
        out.extend_from_slice(v);
        out.push(0);
    }
    out
}

fn deserialize_map(b: &[u8]) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    let u32_at = |i: usize| -> Option<usize> {
        Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?) as usize)
    };
    if b.is_empty() {
        return Some(Vec::new());
    }
    let n = u32_at(0)?;
    let mut sizes = Vec::with_capacity(n.min(1024));
    for i in 0..n {
        sizes.push((u32_at(4 + i * 8)?, u32_at(8 + i * 8)?));
    }
    let mut at = 4 + n * 8;
    let mut out = Vec::with_capacity(sizes.len());
    for (k, v) in sizes {
        let key = b.get(at..at + k)?.to_vec();
        at += k + 1;
        let val = b.get(at..at + v)?.to_vec();
        at += v + 1;
        out.push((key, val));
    }
    Some(out)
}

fn map(s: &mut Stream, id: i32) -> Option<&mut Vec<(Vec<u8>, Vec<u8>)>> {
    match id {
        REQUEST_HEADERS => Some(&mut s.request_headers),
        RESPONSE_HEADERS => Some(&mut s.response_headers),
        RESPONSE_TRAILERS => Some(&mut s.response_trailers),
        CALL_HEADERS => Some(&mut s.call_headers),
        _ => None,
    }
}

/// The numbers of `[id "N"]` in a log line.
fn rule_ids(line: &[u8]) -> impl Iterator<Item = u32> + '_ {
    line.windows(5)
        .enumerate()
        .filter(|(_, w)| *w == b"[id \"")
        .filter_map(|(i, _)| {
            let rest = &line[i + 5..];
            let end = rest.iter().position(|&c| c == b'"')?;
            std::str::from_utf8(&rest[..end]).ok()?.parse().ok()
        })
}

fn level_name(level: i32) -> &'static str {
    match level {
        0 => "trace",
        1 => "debug",
        2 => "info",
        3 => "warn",
        4 => "error",
        _ => "critical",
    }
}

static METRICS: LazyLock<Mutex<Vec<(String, i64)>>> = LazyLock::new(|| Mutex::new(Vec::new()));
static METRIC_IDS: AtomicU32 = AtomicU32::new(0);

fn add_host(l: &mut Linker<Host>) -> wasmtime::Result<()> {
    let env = "env";
    l.func_wrap(
        env,
        "proxy_log",
        |mut c: C<'_>, level: i32, p: i32, n: i32| -> i32 {
            let Some(msg) = read(&mut c, p, n) else {
                return INVALID_MEMORY_ACCESS;
            };
            if level >= LOG_LEVEL {
                let line = format!(
                    "wasm {} {}: {}",
                    c.data().name,
                    level_name(level),
                    String::from_utf8_lossy(&msg)
                );
                eprintln!("{line}");
                let st = &mut c.data_mut().stream;
                for id in rule_ids(&msg) {
                    if st.rules.len() < 64 && !st.rules.contains(&id) {
                        st.rules.push(id);
                    }
                }
                if st.logs.len() < 64 {
                    st.logs.push(line);
                }
            }
            OK
        },
    )?;
    l.func_wrap(
        env,
        "proxy_get_log_level",
        |mut c: C<'_>, ret: i32| -> i32 {
            if write_u32(&mut c, ret, LOG_LEVEL as u32) {
                OK
            } else {
                INVALID_MEMORY_ACCESS
            }
        },
    )?;
    l.func_wrap(
        env,
        "proxy_set_effective_context",
        |_: C<'_>, _id: i32| -> i32 { OK },
    )?;
    l.func_wrap(env, "proxy_done", |_: C<'_>| -> i32 { OK })?;
    l.func_wrap(
        env,
        "proxy_set_tick_period_milliseconds",
        |_: C<'_>, _ms: i32| -> i32 { OK },
    )?;
    l.func_wrap(
        env,
        "proxy_get_current_time_nanoseconds",
        |mut c: C<'_>, ret: i32| -> i32 {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos() as u64);
            if write(&mut c, ret, &now.to_le_bytes()) {
                OK
            } else {
                INVALID_MEMORY_ACCESS
            }
        },
    )?;
    l.func_wrap(
        env,
        "proxy_get_buffer_bytes",
        |mut c: C<'_>, id: i32, start: i32, max: i32, rp: i32, rl: i32| -> wasmtime::Result<i32> {
            let h = c.data();
            let buf: Vec<u8> = match id {
                REQUEST_BODY => h.stream.request_body.clone(),
                RESPONSE_BODY => h.stream.response_body.clone(),
                DOWNSTREAM_DATA => h.stream.downstream.clone(),
                UPSTREAM_DATA => h.stream.upstream.clone(),
                CALL_BODY => h.stream.call_body.clone(),
                VM_CONFIGURATION => h.vm_config.to_vec(),
                PLUGIN_CONFIGURATION => h.plugin_config.to_vec(),
                _ => return Ok(NOT_FOUND),
            };
            let (Ok(start), Ok(max)) = (usize::try_from(start), usize::try_from(max)) else {
                return Ok(BAD_ARGUMENT);
            };
            if start > buf.len() {
                return Ok(BAD_ARGUMENT);
            }
            let end = start.saturating_add(max).min(buf.len());
            give(&mut c, &buf[start..end], rp, rl)
        },
    )?;
    l.func_wrap(
        env,
        "proxy_get_buffer_status",
        |mut c: C<'_>, id: i32, rl: i32, rf: i32| -> i32 {
            let h = c.data();
            let n = match id {
                REQUEST_BODY => h.stream.request_body.len(),
                RESPONSE_BODY => h.stream.response_body.len(),
                DOWNSTREAM_DATA => h.stream.downstream.len(),
                UPSTREAM_DATA => h.stream.upstream.len(),
                CALL_BODY => h.stream.call_body.len(),
                VM_CONFIGURATION => h.vm_config.len(),
                PLUGIN_CONFIGURATION => h.plugin_config.len(),
                _ => return NOT_FOUND,
            };
            if write_u32(&mut c, rl, n as u32) && write_u32(&mut c, rf, 0) {
                OK
            } else {
                INVALID_MEMORY_ACCESS
            }
        },
    )?;
    l.func_wrap(
        env,
        "proxy_set_buffer_bytes",
        |mut c: C<'_>, id: i32, start: i32, size: i32, p: i32, n: i32| -> i32 {
            let Some(v) = read(&mut c, p, n) else {
                return INVALID_MEMORY_ACCESS;
            };
            let s = &mut c.data_mut().stream;
            let buf = match id {
                REQUEST_BODY => &mut s.request_body,
                RESPONSE_BODY => &mut s.response_body,
                DOWNSTREAM_DATA => &mut s.downstream,
                UPSTREAM_DATA => &mut s.upstream,
                _ => return NOT_FOUND,
            };
            let start = usize::try_from(start).unwrap_or(usize::MAX).min(buf.len());
            let end = start
                .saturating_add(usize::try_from(size).unwrap_or(0))
                .min(buf.len());
            buf.splice(start..end, v);
            OK
        },
    )?;
    l.func_wrap(
        env,
        "proxy_get_header_map_pairs",
        |mut c: C<'_>, id: i32, rp: i32, rl: i32| -> wasmtime::Result<i32> {
            let Some(m) = map(&mut c.data_mut().stream, id) else {
                return Ok(BAD_ARGUMENT);
            };
            let b = serialize_map(m);
            give(&mut c, &b, rp, rl)
        },
    )?;
    l.func_wrap(
        env,
        "proxy_get_header_map_size",
        |mut c: C<'_>, id: i32, ret: i32| -> i32 {
            let Some(m) = map(&mut c.data_mut().stream, id) else {
                return BAD_ARGUMENT;
            };
            let n = serialize_map(m).len() as u32;
            if write_u32(&mut c, ret, n) {
                OK
            } else {
                INVALID_MEMORY_ACCESS
            }
        },
    )?;
    l.func_wrap(
        env,
        "proxy_set_header_map_pairs",
        |mut c: C<'_>, id: i32, p: i32, n: i32| -> i32 {
            let Some(pairs) = read(&mut c, p, n).and_then(|b| deserialize_map(&b)) else {
                return INVALID_MEMORY_ACCESS;
            };
            match map(&mut c.data_mut().stream, id) {
                Some(m) => {
                    *m = pairs;
                    OK
                }
                None => BAD_ARGUMENT,
            }
        },
    )?;
    l.func_wrap(
        env,
        "proxy_get_header_map_value",
        |mut c: C<'_>, id: i32, kp: i32, kn: i32, rp: i32, rl: i32| -> wasmtime::Result<i32> {
            let Some(key) = read(&mut c, kp, kn) else {
                return Ok(INVALID_MEMORY_ACCESS);
            };
            let Some(m) = map(&mut c.data_mut().stream, id) else {
                return Ok(BAD_ARGUMENT);
            };
            let v = m
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(&key))
                .map(|(_, v)| v.clone());
            match v {
                Some(v) => give(&mut c, &v, rp, rl),
                None => Ok(NOT_FOUND),
            }
        },
    )?;
    l.func_wrap(
        env,
        "proxy_add_header_map_value",
        |mut c: C<'_>, id: i32, kp: i32, kn: i32, vp: i32, vn: i32| -> i32 {
            let (Some(k), Some(v)) = (read(&mut c, kp, kn), read(&mut c, vp, vn)) else {
                return INVALID_MEMORY_ACCESS;
            };
            match map(&mut c.data_mut().stream, id) {
                Some(m) => {
                    m.push((k, v));
                    OK
                }
                None => BAD_ARGUMENT,
            }
        },
    )?;
    l.func_wrap(
        env,
        "proxy_replace_header_map_value",
        |mut c: C<'_>, id: i32, kp: i32, kn: i32, vp: i32, vn: i32| -> i32 {
            let (Some(k), Some(v)) = (read(&mut c, kp, kn), read(&mut c, vp, vn)) else {
                return INVALID_MEMORY_ACCESS;
            };
            match map(&mut c.data_mut().stream, id) {
                Some(m) => {
                    m.retain(|(n, _)| !n.eq_ignore_ascii_case(&k));
                    m.push((k, v));
                    OK
                }
                None => BAD_ARGUMENT,
            }
        },
    )?;
    l.func_wrap(
        env,
        "proxy_remove_header_map_value",
        |mut c: C<'_>, id: i32, kp: i32, kn: i32| -> i32 {
            let Some(k) = read(&mut c, kp, kn) else {
                return INVALID_MEMORY_ACCESS;
            };
            match map(&mut c.data_mut().stream, id) {
                Some(m) => {
                    m.retain(|(n, _)| !n.eq_ignore_ascii_case(&k));
                    OK
                }
                None => BAD_ARGUMENT,
            }
        },
    )?;
    l.func_wrap(
        env,
        "proxy_get_property",
        |mut c: C<'_>, p: i32, n: i32, rp: i32, rl: i32| -> wasmtime::Result<i32> {
            let Some(mut path) = read(&mut c, p, n) else {
                return Ok(INVALID_MEMORY_ACCESS);
            };
            while path.last() == Some(&0) {
                path.pop();
            }
            let own = match path.as_slice() {
                b"plugin_name" => Some(c.data().name.clone()),
                b"plugin_root_id" => Some(c.data().root_id.clone()),
                _ => None,
            };
            if let Some(v) = own {
                return give(&mut c, v.as_bytes(), rp, rl);
            }
            match c.data().stream.properties.get(&path).cloned() {
                Some(v) => give(&mut c, &v, rp, rl),
                None => Ok(NOT_FOUND),
            }
        },
    )?;
    l.func_wrap(
        env,
        "proxy_set_property",
        // Only what the ABI has no call for: the reason phrase of the
        // response, which HTTP/1.1 clients get, and DYNAMIC_METADATA.
        |mut c: C<'_>, p: i32, n: i32, vp: i32, vn: i32| -> i32 {
            let (Some(path), Some(value)) = (read(&mut c, p, n), read(&mut c, vp, vn)) else {
                return INVALID_MEMORY_ACCESS;
            };
            let path = path.strip_suffix(b"\0").unwrap_or(&path);
            if path == DYNAMIC_METADATA {
                if value.len() > MAX_DYNAMIC_METADATA {
                    return BAD_ARGUMENT;
                }
                c.data_mut().stream.properties.insert(path.to_vec(), value);
                return OK;
            }
            if path != b"response\0reason" {
                return UNIMPLEMENTED;
            }
            if value.iter().any(|b| b.is_ascii_control() && *b != b'\t') {
                return BAD_ARGUMENT;
            }
            c.data_mut().stream.reason = Some(value);
            OK
        },
    )?;
    l.func_wrap(
        env,
        "proxy_send_local_response",
        |mut c: C<'_>,
         status: i32,
         _dp: i32,
         _dn: i32,
         bp: i32,
         bn: i32,
         hp: i32,
         hn: i32,
         _grpc: i32|
         -> i32 {
            let (Some(body), Some(headers)) = (
                read(&mut c, bp, bn),
                read(&mut c, hp, hn).and_then(|b| deserialize_map(&b)),
            ) else {
                return INVALID_MEMORY_ACCESS;
            };
            let status = u16::try_from(status)
                .ok()
                .filter(|s| (200..600).contains(s))
                .unwrap_or(403);
            c.data_mut().stream.local = Some(Local {
                status,
                headers,
                body,
            });
            OK
        },
    )?;
    l.func_wrap(
        env,
        "proxy_continue_stream",
        |mut c: C<'_>, t: i32| -> i32 {
            let s = &mut c.data_mut().stream;
            match t {
                DOWNSTREAM_DATA => s.continued[0] = true,
                UPSTREAM_DATA => s.continued[1] = true,
                _ => s.resumed = true,
            }
            OK
        },
    )?;
    l.func_wrap(
        env,
        "proxy_http_call",
        |mut c: C<'_>,
         up: i32,
         un: i32,
         hp: i32,
         hn: i32,
         bp: i32,
         bn: i32,
         _tp: i32,
         _tn: i32,
         timeout: i32,
         ret: i32|
         -> i32 {
            let (Some(name), Some(headers), Some(body)) = (
                read(&mut c, up, un),
                read(&mut c, hp, hn).and_then(|b| deserialize_map(&b)),
                read(&mut c, bp, bn),
            ) else {
                return INVALID_MEMORY_ACCESS;
            };
            let h = c.data_mut();
            let cluster = h.clusters.iter().position(|(n, _)| n.as_bytes() == name);
            let (Some(cluster), Some((request, head))) = (cluster, call_request(&headers, &body))
            else {
                return BAD_ARGUMENT;
            };
            h.next_call = h.next_call.wrapping_add(1);
            let token = h.next_call;
            h.stream.calls.push(HttpCall {
                token,
                cluster,
                request,
                head,
                timeout: match u64::try_from(timeout) {
                    Ok(ms) if ms > 0 => Duration::from_millis(ms),
                    _ => CALL_TIMEOUT,
                },
            });
            if write_u32(&mut c, ret, token) {
                OK
            } else {
                INVALID_MEMORY_ACCESS
            }
        },
    )?;
    l.func_wrap(env, "proxy_close_stream", |mut c: C<'_>, t: i32| -> i32 {
        if matches!(t, DOWNSTREAM_DATA | UPSTREAM_DATA) {
            c.data_mut().stream.closed = true;
        }
        OK
    })?;
    l.func_wrap(
        env,
        "proxy_define_metric",
        |mut c: C<'_>, _kind: i32, p: i32, n: i32, ret: i32| -> i32 {
            let Some(name) = read(&mut c, p, n) else {
                return INVALID_MEMORY_ACCESS;
            };
            let name = String::from_utf8_lossy(&name).into_owned();
            let mut m = METRICS.lock().unwrap_or_else(|e| e.into_inner());
            let id = match m.iter().position(|(n, _)| *n == name) {
                Some(i) => i as u32,
                None => {
                    m.push((name, 0));
                    METRIC_IDS.fetch_add(1, Ordering::Relaxed)
                }
            };
            drop(m);
            if write_u32(&mut c, ret, id) {
                OK
            } else {
                INVALID_MEMORY_ACCESS
            }
        },
    )?;
    l.func_wrap(
        env,
        "proxy_increment_metric",
        |_: C<'_>, id: i32, delta: i64| -> i32 {
            let mut m = METRICS.lock().unwrap_or_else(|e| e.into_inner());
            match usize::try_from(id).ok().and_then(|i| m.get_mut(i)) {
                Some((_, v)) => {
                    *v = v.saturating_add(delta);
                    OK
                }
                None => NOT_FOUND,
            }
        },
    )?;
    l.func_wrap(
        env,
        "proxy_record_metric",
        |_: C<'_>, id: i32, value: i64| -> i32 {
            let mut m = METRICS.lock().unwrap_or_else(|e| e.into_inner());
            match usize::try_from(id).ok().and_then(|i| m.get_mut(i)) {
                Some((_, v)) => {
                    *v = value;
                    OK
                }
                None => NOT_FOUND,
            }
        },
    )?;
    l.func_wrap(
        env,
        "proxy_get_metric",
        |mut c: C<'_>, id: i32, ret: i32| -> i32 {
            let v = {
                let m = METRICS.lock().unwrap_or_else(|e| e.into_inner());
                match usize::try_from(id).ok().and_then(|i| m.get(i)) {
                    Some((_, v)) => *v,
                    None => return NOT_FOUND,
                }
            };
            if write(&mut c, ret, &v.to_le_bytes()) {
                OK
            } else {
                INVALID_MEMORY_ACCESS
            }
        },
    )?;
    add_wasi(l)
}

/// WASI preview1, as far as a plugin without files or sockets needs it.
fn add_wasi(l: &mut Linker<Host>) -> wasmtime::Result<()> {
    let w = "wasi_snapshot_preview1";
    // No arguments.
    l.func_wrap(
        w,
        "args_sizes_get",
        |mut c: C<'_>, count: i32, size: i32| -> i32 {
            if write_u32(&mut c, count, 0) && write_u32(&mut c, size, 0) {
                ESUCCESS
            } else {
                EFAULT
            }
        },
    )?;
    l.func_wrap(w, "args_get", |_: C<'_>, _a: i32, _b: i32| -> i32 {
        ESUCCESS
    })?;
    l.func_wrap(
        w,
        "environ_sizes_get",
        |mut c: C<'_>, count: i32, size: i32| -> i32 {
            let env = &c.data().environment;
            let n = env.len() as u32;
            let bytes = env.iter().map(|e| e.len() as u32 + 1).sum();
            if write_u32(&mut c, count, n) && write_u32(&mut c, size, bytes) {
                ESUCCESS
            } else {
                EFAULT
            }
        },
    )?;
    // Pointers to the variables at `ptrs`, the NUL-terminated variables
    // themselves at `buf`.
    l.func_wrap(
        w,
        "environ_get",
        |mut c: C<'_>, mut ptrs: i32, mut buf: i32| -> i32 {
            let env = c.data().environment.clone();
            for e in env.iter() {
                let end = buf.wrapping_add(e.len() as i32);
                if !write_u32(&mut c, ptrs, buf as u32)
                    || !write(&mut c, buf, e.as_bytes())
                    || !write(&mut c, end, &[0])
                {
                    return EFAULT;
                }
                ptrs = ptrs.wrapping_add(4);
                buf = end.wrapping_add(1);
            }
            ESUCCESS
        },
    )?;
    l.func_wrap(
        w,
        "clock_time_get",
        |mut c: C<'_>, id: i32, _precision: i64, ret: i32| -> i32 {
            let ns = match id {
                0 => SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos() as u64),
                1..=3 => monotonic_ns(),
                _ => return EINVAL,
            };
            if write(&mut c, ret, &ns.to_le_bytes()) {
                ESUCCESS
            } else {
                EFAULT
            }
        },
    )?;
    l.func_wrap(
        w,
        "clock_res_get",
        |mut c: C<'_>, _id: i32, ret: i32| -> i32 {
            if write(&mut c, ret, &1u64.to_le_bytes()) {
                ESUCCESS
            } else {
                EFAULT
            }
        },
    )?;
    l.func_wrap(w, "random_get", |mut c: C<'_>, p: i32, n: i32| -> i32 {
        let Ok(n) = usize::try_from(n) else {
            return EINVAL;
        };
        let mut b = vec![0u8; n];
        if openssl::rand::rand_bytes(&mut b).is_err() {
            return EINVAL;
        }
        if write(&mut c, p, &b) {
            ESUCCESS
        } else {
            EFAULT
        }
    })?;
    l.func_wrap(
        w,
        "fd_write",
        |mut c: C<'_>, fd: i32, iovs: i32, n: i32, ret: i32| -> i32 {
            if fd != 1 && fd != 2 {
                return EBADF;
            }
            let mut total = 0u32;
            let mut text = Vec::new();
            for i in 0..n.max(0) {
                let Some(iov) = read(&mut c, iovs + i * 8, 8) else {
                    return EFAULT;
                };
                let p = u32::from_le_bytes([iov[0], iov[1], iov[2], iov[3]]) as i32;
                let len = u32::from_le_bytes([iov[4], iov[5], iov[6], iov[7]]) as i32;
                let Some(b) = read(&mut c, p, len) else {
                    return EFAULT;
                };
                total += b.len() as u32;
                text.extend_from_slice(&b);
            }
            // Plugins write their own diagnostics here; stderr goes to the
            // log, stdout is dropped.
            if fd == 2 && !text.trim_ascii().is_empty() {
                eprintln!(
                    "wasm {}: {}",
                    c.data().name,
                    String::from_utf8_lossy(text.trim_ascii_end())
                );
            }
            if write_u32(&mut c, ret, total) {
                ESUCCESS
            } else {
                EFAULT
            }
        },
    )?;
    l.func_wrap(
        w,
        "fd_fdstat_get",
        |mut c: C<'_>, fd: i32, ret: i32| -> i32 {
            if !(0..=2).contains(&fd) {
                return EBADF;
            }
            // Character device, no flags, no rights restrictions.
            let mut st = [0u8; 24];
            st[0] = 2;
            st[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
            st[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
            if write(&mut c, ret, &st) {
                ESUCCESS
            } else {
                EFAULT
            }
        },
    )?;
    // No preopened directories: the plugin sees an empty file system.
    l.func_wrap(
        w,
        "fd_prestat_get",
        |_: C<'_>, _fd: i32, _ret: i32| -> i32 { EBADF },
    )?;
    l.func_wrap(
        w,
        "fd_prestat_dir_name",
        |_: C<'_>, _fd: i32, _p: i32, _n: i32| -> i32 { EBADF },
    )?;
    l.func_wrap(w, "fd_close", |_: C<'_>, _fd: i32| -> i32 { EBADF })?;
    l.func_wrap(
        w,
        "fd_read",
        |_: C<'_>, _fd: i32, _iovs: i32, _n: i32, _ret: i32| -> i32 { EBADF },
    )?;
    l.func_wrap(
        w,
        "fd_seek",
        |_: C<'_>, _fd: i32, _off: i64, _whence: i32, _ret: i32| -> i32 { EBADF },
    )?;
    l.func_wrap(
        w,
        "path_open",
        |_: C<'_>,
         _fd: i32,
         _flags: i32,
         _p: i32,
         _n: i32,
         _oflags: i32,
         _base: i64,
         _inherit: i64,
         _fdflags: i32,
         _ret: i32|
         -> i32 { ENOTSUP },
    )?;
    // Go waits with it when it has nothing to run. Only clocks can be waited
    // for, and a callback has nothing to gain from it: they are due at once.
    l.func_wrap(
        w,
        "poll_oneoff",
        |mut c: C<'_>, subs: i32, events: i32, n: i32, np: i32| -> i32 {
            if !(1..=1024).contains(&n) {
                return EINVAL;
            }
            for i in 0..n {
                let Some(sub) = read(&mut c, subs.wrapping_add(i * 48), 48) else {
                    return EFAULT;
                };
                let mut event = [0u8; 32];
                event[..8].copy_from_slice(&sub[..8]);
                if sub[8] != 0 {
                    event[8] = EBADF as u8;
                }
                event[10] = sub[8];
                if !write(&mut c, events.wrapping_add(i * 32), &event) {
                    return EFAULT;
                }
            }
            if write_u32(&mut c, np, n as u32) {
                ESUCCESS
            } else {
                EFAULT
            }
        },
    )?;
    // There are no files.
    l.func_wrap(w, "fd_filestat_get", |_: C<'_>, _: i32, _: i32| -> i32 {
        EBADF
    })?;
    l.func_wrap(
        w,
        "fd_fdstat_set_flags",
        |_: C<'_>, _: i32, _: i32| -> i32 { EBADF },
    )?;
    l.func_wrap(
        w,
        "path_filestat_get",
        |_: C<'_>, _: i32, _: i32, _: i32, _: i32, _: i32| -> i32 { EBADF },
    )?;
    for name in ["path_remove_directory", "path_unlink_file"] {
        l.func_wrap(w, name, |_: C<'_>, _: i32, _: i32, _: i32| -> i32 { EBADF })?;
    }
    l.func_wrap(
        w,
        "path_rename",
        |_: C<'_>, _: i32, _: i32, _: i32, _: i32, _: i32, _: i32| -> i32 { EBADF },
    )?;
    l.func_wrap(w, "sched_yield", |_: C<'_>| -> i32 { ESUCCESS })?;
    l.func_wrap(
        w,
        "proc_exit",
        |mut c: C<'_>, code: i32| -> wasmtime::Result<()> {
            c.data_mut().exited = Some(code);
            Err(wasmtime::format_err!("proc_exit({code})"))
        },
    )?;
    Ok(())
}

fn monotonic_ns() -> u64 {
    static START: LazyLock<std::time::Instant> = LazyLock::new(std::time::Instant::now);
    START.elapsed().as_nanos() as u64
}

/// Plugins by site or stream, then route.
pub(crate) type Table = Box<[Box<[Plugins]>]>;

/// Builds the plugins of every route filter of `rt`, for sites and for
/// streams, sharing one per identical filter and taking over those of `old`
/// that did not change, so their started instances carry over.
pub(crate) fn build(
    rt: &proxelo_snapshot::Runtime,
    old: Option<[&Table; 2]>,
) -> Result<(Table, Table), String> {
    let mut made: Vec<Arc<Plugin>> = old
        .into_iter()
        .flatten()
        .flat_map(|t| {
            t.iter()
                .flat_map(|s| s.iter().flat_map(|r| r.iter().cloned()))
        })
        .collect();
    let mut plugins = |filters: &[WasmFilter], at: &dyn Fn() -> String| {
        let mut ps = Vec::with_capacity(filters.len());
        for (fi, f) in filters.iter().enumerate() {
            let m = f
                .external
                .is_none()
                .then(|| &rt.wasm_modules[f.module as usize]);
            let sha = m.map_or([0; 32], |m| m.sha256);
            let key = WasmFilter {
                module: 0,
                ..f.clone()
            };
            let p = match made
                .iter()
                .find(|p| p.sha256 == sha && p.filter == key && p.broken.is_none())
            {
                Some(p) => p.clone(),
                None => {
                    let p = Plugin::new(f, m).map_err(|e| format!("{}[{fi}]: {e}", at()))?;
                    made.push(p.clone());
                    p
                }
            };
            ps.push(p);
        }
        Ok::<Plugins, String>(ps.into_boxed_slice())
    };
    let mut sites = Vec::with_capacity(rt.sites.len());
    for (si, s) in rt.sites.iter().enumerate() {
        let routes = s.routes.iter().enumerate().map(|(ri, r)| {
            plugins(&r.access.wasm, &|| {
                format!("sites[{si}].routes[{ri}].access.wasm")
            })
        });
        sites.push(routes.collect::<Result<_, _>>()?);
    }
    let mut streams = Vec::with_capacity(rt.streams.len());
    for (si, s) in rt.streams.iter().enumerate() {
        let routes = s
            .routes
            .iter()
            .enumerate()
            .map(|(ri, r)| plugins(&r.wasm, &|| format!("streams[{si}].routes[{ri}].wasm")));
        streams.push(routes.collect::<Result<_, _>>()?);
    }
    Ok((sites.into_boxed_slice(), streams.into_boxed_slice()))
}

/// Header lines of `pairs` that `from` lacks, compared with
/// case-insensitive names; pseudo-headers are left out.
fn added<'a>(pairs: &'a Pairs, from: &'a Pairs) -> impl Iterator<Item = &'a (Vec<u8>, Vec<u8>)> {
    pairs
        .iter()
        .filter(move |p| !p.0.starts_with(b":") && !has(from, &p.0, &p.1))
}

pub(crate) fn has(pairs: &Pairs, name: &[u8], value: &[u8]) -> bool {
    pairs
        .iter()
        .any(|(n, v)| n.eq_ignore_ascii_case(name) && v == value)
}

/// Appends the lines a plugin added to `pairs`, compared with `from`.
pub(crate) fn push_added(out: &mut Vec<u8>, pairs: &Pairs, from: &Pairs) {
    for (n, v) in added(pairs, from) {
        out.extend_from_slice(n);
        out.extend_from_slice(b": ");
        crate::reply::push_header_value_lenient(out, v);
        out.extend_from_slice(b"\r\n");
    }
}

fn u64_le(v: u64) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

/// Hands [`DYNAMIC_METADATA`] on to the plugin that runs next.
fn share(shared: &Option<Vec<u8>>, st: &mut Stream) {
    if let Some(v) = shared {
        st.properties.insert(DYNAMIC_METADATA.to_vec(), v.clone());
    }
}

fn shared(st: &Stream) -> Option<Vec<u8>> {
    st.properties.get(DYNAMIC_METADATA).cloned()
}

/// The properties of the request in `x`, as Envoy names them.
fn properties(x: &mut Exchange) -> HashMap<Vec<u8>, Vec<u8>> {
    let mut p = HashMap::new();
    let mut put = |k: &[u8], v: Vec<u8>| {
        p.insert(k.to_vec(), v);
    };
    let target = x.req.target.get(&x.head).to_vec();
    let path_end = target
        .iter()
        .position(|&c| c == b'?')
        .unwrap_or(target.len());
    put(b"request\0path", target.clone());
    put(b"request\0url_path", target[..path_end].to_vec());
    put(
        b"request\0query",
        target.get(path_end + 1..).unwrap_or_default().to_vec(),
    );
    put(b"request\0host", x.host.clone());
    put(b"request\0method", x.req.method_span.get(&x.head).to_vec());
    put(
        b"request\0scheme",
        if x.https_scheme() {
            b"https".to_vec()
        } else {
            b"http".to_vec()
        },
    );
    let protocol: &[u8] = if x.h3 && !x.hq {
        b"HTTP/3"
    } else if x.h2 {
        b"HTTP/2"
    } else {
        match x.req.version {
            Version::Http09 => b"HTTP/0.9",
            Version::Http10 => b"HTTP/1.0",
            Version::Http11 => b"HTTP/1.1",
        }
    };
    put(b"request\0protocol", protocol.to_vec());
    put(b"request\0id", x.request_id().to_vec());
    put(b"source\0address", x.peer.to_string().into_bytes());
    put(b"source\0port", u64_le(x.peer.port().into()));
    let to = x.destination();
    put(b"destination\0address", to.to_string().into_bytes());
    put(b"destination\0port", u64_le(to.port().into()));
    p
}

/// The request headers with the pseudo-headers proxy-wasm filters expect.
fn request_pairs(x: &Exchange) -> Pairs {
    let mut out = Vec::with_capacity(x.req.headers.iter().count() + 4);
    let authority = x
        .request_header(b"host")
        .map_or_else(|| x.host.clone(), <[u8]>::to_vec);
    out.push((b":authority".to_vec(), authority));
    out.push((b":path".to_vec(), x.req.target.get(&x.head).to_vec()));
    out.push((b":method".to_vec(), x.req.method_span.get(&x.head).to_vec()));
    out.push((
        b":scheme".to_vec(),
        if x.https_scheme() {
            b"https".to_vec()
        } else {
            b"http".to_vec()
        },
    ));
    for h in x.req.headers.iter() {
        if h.kind == HeaderKind::Host || h.kind.is_hop_by_hop() {
            continue;
        }
        out.push((h.name.get(&x.head).to_vec(), h.value.get(&x.head).to_vec()));
    }
    out
}

/// Takes the `:path` plugins changed from `before` to `now`. The route stays,
/// as it was chosen already. `Err` when it is no path.
fn replace_path(x: &mut Exchange, before: &Pairs, now: &Pairs) -> Result<(), u16> {
    let path = |pairs: &Pairs| {
        let p = pairs.iter().rfind(|(n, _)| n == b":path");
        p.map(|(_, v)| v.clone())
    };
    let (Some(old), Some(new)) = (path(before), path(now)) else {
        return Ok(());
    };
    if old == new {
        return Ok(());
    }
    if !new.starts_with(b"/") || !new.iter().all(|&c| c > b' ' && c != 0x7f && c != b'#') {
        eprintln!("wasm: a plugin set :path to what is no path");
        return Err(500);
    }
    let split = |t: &[u8]| t.iter().position(|&c| c == b'?').unwrap_or(t.len());
    let (was, end) = (split(&old), split(&new));
    // A rewrite may have changed the path since; it stays unless the
    // plugins changed theirs.
    if old[..was] != new[..end] {
        let mut path = Vec::new();
        proxelo_http1::normalize_path_with(&new[..end], &mut path, !x.keep_slashes)
            .map_err(|_| 500u16)?;
        x.path = path;
    }
    if old.get(was + 1..) != new.get(end + 1..) {
        x.args = new.get(end + 1..).unwrap_or_default().to_vec();
    }
    let start = x.head.len();
    x.head.extend_from_slice(&new);
    x.req.target = Span::new(start, x.head.len());
    x.req.path = Span::new(start, start + end);
    x.lookup_vals.fill(None);
    Ok(())
}

/// Takes the method, host and scheme an external processor changed. A HEAD
/// is still answered as one.
fn replace_routing(x: &mut Exchange, before: &Pairs, now: &Pairs) {
    let changed = |name: &[u8]| {
        let get = |pairs: &Pairs| {
            let p = pairs.iter().rfind(|(n, _)| n == name);
            p.map(|(_, v)| v.clone())
        };
        get(now).filter(|v| get(before).as_ref() != Some(v))
    };
    if let Some(v) = changed(b":method") {
        let start = x.head.len();
        x.head.extend_from_slice(&v);
        x.req.method_span = Span::new(start, x.head.len());
        if x.req.method != proxelo_http1::Method::Head {
            // Caching and retries go by what is sent.
            x.req.method = proxelo_http1::Method::from_bytes(&v);
        }
        x.lookup_vals.fill(None);
    }
    if let Some(v) = changed(b":authority") {
        x.set_host(&v);
        x.lookup_vals.fill(None);
    }
    if let Some(v) = changed(b":scheme") {
        x.set_https = Some(v == b"https");
        x.lookup_vals.fill(None);
    }
}

/// Changes the request headers of `x` from `before` to `now`.
fn replace_headers(x: &mut Exchange, before: &Pairs, now: &Pairs) {
    let mut headers = std::mem::take(&mut x.req.headers);
    headers.retain(|h| {
        h.kind == HeaderKind::Host
            || h.kind.is_hop_by_hop()
            || has(now, h.name.get(&x.head), h.value.get(&x.head))
    });
    for (name, value) in added(now, before) {
        headers.push(&mut x.head, name, value);
    }
    x.req.headers = headers;
    // Lookups may have been computed from the headers there were.
    x.lookup_vals.fill(None);
}

/// An upstream response body read whole, still in the upstream buffer.
pub(crate) struct Held {
    pub body: Vec<u8>,
    /// The trailer lines of a chunked one.
    pub trailer: Vec<u8>,
    /// Where its framed form ends in the buffer.
    pub end: usize,
}

fn is_length(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"content-length") || name.eq_ignore_ascii_case(b"transfer-encoding")
}

/// The headers in `pairs` that frame the body.
fn lengths(pairs: &Pairs) -> Pairs {
    pairs
        .iter()
        .filter(|(n, _)| is_length(n))
        .cloned()
        .collect()
}

/// Makes `framing` the headers in `pairs` that frame the body: a plugin that
/// removes or changes them must not decide where the message ends.
fn set_lengths(pairs: &mut Pairs, framing: &Pairs) {
    pairs.retain(|(n, _)| !is_length(n));
    pairs.extend_from_slice(framing);
}

/// The field lines of a trailer section.
fn field_pairs(raw: &[u8]) -> Pairs {
    raw.split(|&c| c == b'\n')
        .filter_map(|line| {
            let colon = line.iter().position(|&c| c == b':')?;
            Some((
                line[..colon].to_vec(),
                line[colon + 1..].trim_ascii().to_vec(),
            ))
        })
        .collect()
}

fn push_fields(out: &mut Vec<u8>, pairs: &Pairs) {
    for (k, v) in pairs {
        // Anything else would end the line or the message.
        if proxelo_http1::is_token(k) && !v.iter().any(|c| matches!(c, b'\r' | b'\n' | 0)) {
            out.extend_from_slice(k);
            out.extend_from_slice(b": ");
            out.extend_from_slice(v);
            out.extend_from_slice(b"\r\n");
        }
    }
}

/// What `t` expands to.
fn value(x: &mut Exchange, t: &proxelo_snapshot::Template) -> Vec<u8> {
    let mut out = Vec::new();
    crate::vars::expand_into(x, t, &mut out, None);
    out
}

/// The request body on its way past external processors, until its end.
#[derive(Default)]
pub(crate) struct Streaming {
    total: u64,
    /// The trailer lines of a chunked body.
    trailer: Vec<u8>,
}

/// Keeps the answer `e` gave the client and returns its status.
fn answered(local: &mut Option<Local>, e: &mut External) -> u16 {
    *local = e.stream.local.take();
    local.as_ref().map_or(500, |l| l.status)
}

/// `body` as one chunk, with `trailer`.
pub(crate) fn push_chunked(out: &mut Vec<u8>, body: &[u8], trailer: &[u8]) {
    if !body.is_empty() {
        push_hex(out, body.len() as u64);
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(body);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n");
    out.extend_from_slice(trailer);
    out.extend_from_slice(b"\r\n");
}

impl Conn {
    /// Puts `new` where [`peek_body`](Self::peek_body) put `old`, with
    /// `trailer` in the place of the one it came with.
    fn replace_body(&mut self, old: &[u8], new: &[u8], trailer: &[u8]) {
        let mut data = Vec::with_capacity(new.len() + 32 + self.buf.end);
        let framed = if matches!(self.body, BodyLeft::Chunked(..)) {
            let mut was = Vec::new();
            push_chunked(&mut was, old, &self.x.body_trailer);
            push_chunked(&mut data, new, trailer);
            was.len()
        } else {
            data.extend_from_slice(new);
            let n = new.len() as u64;
            self.body = if n == 0 {
                BodyLeft::None
            } else {
                BodyLeft::Length(n)
            };
            self.x.req.body = Body::Length(n);
            let mut headers = std::mem::take(&mut self.x.req.headers);
            headers.retain(|h| h.kind != HeaderKind::ContentLength);
            headers.push(
                &mut self.x.head,
                b"Content-Length",
                n.to_string().as_bytes(),
            );
            self.x.req.headers = headers;
            self.x.lookup_vals.fill(None);
            old.len()
        };
        data.extend_from_slice(&self.buf.filled()[framed..]);
        self.buf.end = data.len();
        self.buf.data = data;
    }

    /// Puts `new` in the place of the body in `held`. The cache keeps the
    /// one that came.
    fn replace_held(&mut self, held: &Held, new: &[u8]) {
        if let Some(f) = &mut self.fill {
            f.tee(&held.body);
            f.teed = true;
        }
        let mut data = self.ubuf.data[..self.resp.head_len].to_vec();
        match self.resp.body {
            Body::Length(_) => {
                let n = new.len() as u64;
                self.resp
                    .headers
                    .retain(|h| h.kind != HeaderKind::ContentLength);
                // Behind the head, as part of what is dropped with it.
                self.resp
                    .headers
                    .push(&mut data, b"Content-Length", n.to_string().as_bytes());
                self.resp.head_len = data.len();
                self.resp.body = Body::Length(n);
                data.extend_from_slice(new);
            }
            Body::Chunked => push_chunked(&mut data, new, &held.trailer),
            _ => data.extend_from_slice(new),
        }
        data.extend_from_slice(&self.ubuf.data[held.end..self.ubuf.end]);
        self.ubuf.end = data.len();
        self.ubuf.data = data;
    }

    /// The largest response body a plugin of this request takes.
    pub(crate) fn wasm_body_max(&self) -> Option<u64> {
        self.wasm.iter().filter_map(Session::response_max).max()
    }

    /// Whether an external processor must have the whole response body, also
    /// that of a stream, as in Envoy.
    pub(crate) fn external_body(&self) -> bool {
        self.wasm
            .iter()
            .any(|s| s.external.is_some() && s.response_max().is_some())
    }

    /// Runs the route's proxy-wasm filters of `phase` on the request head
    /// and, when a filter asks for it, the buffered body. `Err` is the status
    /// to answer; a filter's own response is kept in `wasm_local`.
    pub(crate) async fn wasm_request(
        &mut self,
        plugins: &Plugins,
        phase: WasmPhase,
        upstreams: &[Arc<State>],
    ) -> Result<(), u16> {
        let plugins = || plugins.iter().filter(move |p| p.filter.phase == phase);
        if plugins().next().is_none() {
            return Ok(());
        }
        self.wasm_req = None;
        let end = matches!(self.body, BodyLeft::None);
        let chunked = matches!(self.body, BodyLeft::Chunked(..));
        let max = plugins().filter_map(|p| p.request_max(chunked)).max();
        let mut body = match max {
            Some(max) => self.peek_body(max).await?,
            None => None,
        };
        let mut read = body.clone();
        let mut trailers = match body {
            Some(_) => field_pairs(&self.x.body_trailer),
            None => Pairs::new(),
        };
        let mut read_trailers = trailers.clone();
        let mut headers = request_pairs(&self.x);
        let props = properties(&mut self.x);
        // An earlier phase may have left some.
        let mut meta = self.wasm.last_mut().and_then(|s| shared(s.stream()));
        let mut current = headers.clone();
        for p in plugins() {
            let mut stream = Stream {
                request_headers: current.clone(),
                request_body: body.clone().unwrap_or_default(),
                properties: props.clone(),
                ..Stream::default()
            };
            share(&meta, &mut stream);
            let max = p.request_max(chunked);
            // An external processor finds a body that is held in any mode.
            let mut given = body
                .as_ref()
                .is_some_and(|b| max.map_or(p.filter.external.is_some(), |m| b.len() as u64 <= m));
            if given {
                stream.request_trailers = trailers.clone();
            }
            if p.filter.external.is_some() && max.is_some() && !given && !end {
                self.x.req.keep_alive = false;
                return Err(413);
            }
            let r = match p.open(stream, upstreams) {
                Ok(mut s) => {
                    if let Some(e) = &mut s.external {
                        (e.given, e.end) = (given, end);
                        e.describe_request(|a| value(&mut self.x, &a.value));
                    }
                    let mut r = s.request_headers(!given).await;
                    if let (Ok(Step::Continue), Some(e), false) =
                        (&r, &mut s.external, given || end)
                        && let Some(max) = e.request_max(chunked)
                    {
                        // It asked for the body in its answer.
                        if body.is_none() {
                            body = self.peek_body(max).await?;
                            read = body.clone();
                            if body.is_some() {
                                trailers = field_pairs(&self.x.body_trailer);
                                read_trailers = trailers.clone();
                            }
                        }
                        let Some(b) = body.as_ref().filter(|b| b.len() as u64 <= max) else {
                            self.x.req.keep_alive = false;
                            return Err(413);
                        };
                        e.stream.request_body = b.clone();
                        e.stream.request_trailers = trailers.clone();
                        e.given = true;
                        given = true;
                    }
                    if let (Ok(Step::Continue), Some(e), false) =
                        (&r, &mut s.external, given || end)
                        && e.stream_request()
                        && self.streaming.is_none()
                    {
                        self.streaming = Some(Box::default());
                        self.unsize_request();
                    }
                    if given && matches!(r, Ok(Step::Continue)) {
                        r = s.request_rest().await;
                    }
                    match r {
                        Ok(step) => {
                            let st = s.stream();
                            current = std::mem::take(&mut st.request_headers);
                            meta = shared(st);
                            if given {
                                body = Some(std::mem::take(&mut st.request_body));
                                trailers = std::mem::take(&mut st.request_trailers);
                            }
                            let local = st.local.take();
                            self.wasm.push(s);
                            Ok(matches!(step, Step::Respond).then_some(local).flatten())
                        }
                        Err(e) => Err(e),
                    }
                }
                Err(e) => Err(e),
            };
            match r {
                Ok(None) => {}
                Ok(Some(mut local)) => {
                    if local.status >= 400
                        && let Some(d) = &p.filter.denial
                    {
                        local = Local {
                            status: d.status.unwrap_or(local.status),
                            headers: vec![(
                                b"content-type".to_vec(),
                                d.content_type.as_bytes().to_vec(),
                            )],
                            body: d.body.to_vec(),
                        };
                    }
                    let status = local.status;
                    self.wasm_local = Some(local);
                    return Err(status);
                }
                Err(Failed(e)) => {
                    eprintln!("{e}");
                    if !p.fail_open {
                        return Err(500);
                    }
                }
            }
        }
        if let (Some(old), Some(new)) = (&read, &body)
            && (old != new || trailers != read_trailers)
        {
            let mut trailer = Vec::new();
            push_fields(&mut trailer, &trailers);
            self.replace_body(old, new, &trailer);
            self.x.body_trailer = trailer;
        }
        let framing = lengths(&request_pairs(&self.x));
        for pairs in [&mut headers, &mut current] {
            set_lengths(pairs, &framing);
        }
        if current != headers {
            replace_path(&mut self.x, &headers, &current)?;
            if plugins().any(|p| p.filter.external.is_some()) {
                replace_routing(&mut self.x, &headers, &current);
            }
            if phase == WasmPhase::Unspecified {
                self.wasm_req = Some((headers, current));
            } else {
                // The checks that follow read what the plugins made of it.
                replace_headers(&mut self.x, &headers, &current);
            }
        }
        Ok(())
    }

    /// Reads the request body for the filters or a mirror and puts it back
    /// in front of what follows on the connection, framed as it came, so the
    /// request goes on as if unread. `None` without a body or past `max`.
    pub(crate) async fn peek_body(&mut self, max: u64) -> Result<Option<Vec<u8>>, u16> {
        self.peek(max, u64::MAX).await
    }

    /// [`peek_body`](Self::peek_body), with 413 for a body past `max`.
    pub(crate) async fn peek_within(&mut self, max: u64) -> Result<Option<Vec<u8>>, u16> {
        if let Body::Length(n) = self.x.req.body
            && n > max
        {
            self.x.req.keep_alive = false;
            return Err(413);
        }
        self.peek(max, max).await
    }

    /// Reads at most `limit` bytes, past which a chunked body is 413.
    async fn peek(&mut self, max: u64, limit: u64) -> Result<Option<Vec<u8>>, u16> {
        if matches!(self.body, BodyLeft::None) {
            return Ok(None);
        }
        if let Body::Length(n) = self.x.req.body
            && n > max
        {
            return Ok(None);
        }
        if self.x.req.expect_continue && self.buf.end == 0 {
            if self
                .client
                .send(b"HTTP/1.1 100 Continue\r\n\r\n", self.x.http.send_timeout)
                .await
                .is_err()
            {
                self.x.req.keep_alive = false;
                return Err(400);
            }
            self.x.req.expect_continue = false;
        }
        let chunked = matches!(self.body, BodyLeft::Chunked(..))
            || self.decode.is_some()
            || self.streaming.is_some();
        let mut body = Vec::new();
        self.x.body_trailer.clear();
        match self.pump_body(Sink::Collect(&mut body, limit)).await {
            Ok(()) => {}
            Err(f) => {
                self.x.req.keep_alive = false;
                return Err(f.client_status().unwrap_or(400));
            }
        }
        let mut data = Vec::with_capacity(body.len() + 32 + self.buf.end);
        if chunked {
            push_chunked(&mut data, &body, &self.x.body_trailer);
            self.body = BodyLeft::Chunked(ChunkedDecoder::new(), 0);
        } else if !body.is_empty() {
            data.extend_from_slice(&body);
            self.body = BodyLeft::Length(body.len() as u64);
        }
        data.extend_from_slice(self.buf.filled());
        self.buf.end = data.len();
        self.buf.data = data;
        Ok((body.len() as u64 <= max).then_some(body))
    }

    /// Runs the filters on the upstream response head in `resp`, in reverse,
    /// as Envoy does. Returns the headers as the filters left them when they
    /// changed them, paired with the original ones. `Err` is the status to
    /// answer instead.
    pub(crate) async fn wasm_response<S: AsyncRead + Unpin>(
        &mut self,
        status: u16,
        up: &mut S,
        mode: crate::proxy::Mode,
        t: Duration,
    ) -> Result<Option<(Pairs, Pairs)>, u16> {
        if self.wasm.is_empty() {
            return Ok(None);
        }
        let mut held = self.hold_body(up, mode, t).await?;
        let mut headers: Pairs = Vec::with_capacity(self.resp.headers.iter().count() + 1);
        headers.push((b":status".to_vec(), status.to_string().into_bytes()));
        for h in self.resp.headers.iter() {
            if h.kind.is_hop_by_hop() {
                continue;
            }
            headers.push((
                h.name.get(&self.ubuf.data).to_vec(),
                h.value.get(&self.ubuf.data).to_vec(),
            ));
        }
        // A HEAD's answer has a length but no body.
        let end = matches!(self.resp.body, Body::None | Body::Length(0))
            || mode == crate::proxy::Mode::None
            || self.body_unread();
        let mut body = held.as_ref().map(|h| h.body.clone());
        let mut current = headers.clone();
        let mut meta = self.wasm.last_mut().and_then(|s| shared(s.stream()));
        let mut i = self.wasm.len();
        while i > 0 {
            i -= 1;
            let s = &mut self.wasm[i];
            let max = s.response_max();
            let given = body
                .as_ref()
                .filter(|b| max.map_or(s.external.is_some(), |m| b.len() as u64 <= m))
                .cloned();
            let mut has_body = given.is_some();
            if let Some(e) = &mut s.external {
                if body.is_some() && max.is_some() && !has_body {
                    eprintln!("ext_proc {}: the response body is too large", s.plugin.name);
                    return Err(500);
                }
                (e.given, e.end) = (has_body, end);
                e.end_response();
                e.describe_response(|a| value(&mut self.x, &a.value));
            }
            let st = s.stream();
            st.response_body = given.unwrap_or_default();
            st.response_headers = std::mem::take(&mut current);
            share(&meta, st);
            st.properties
                .insert(b"response\0code".to_vec(), u64_le(status.into()));
            let mut r = s.response_headers(!has_body).await;
            if matches!(r, Ok(Step::Continue))
                && !has_body
                && !end
                && s.external.is_some()
                && let Some(max) = s.response_max()
            {
                // It may have asked for the body in its answer.
                if held.is_none() {
                    held = self.hold_body(up, mode, t).await?;
                    if let Some(h) = &held {
                        // Those before it that take pieces have it first.
                        let (whole, last) = (h.body.clone(), h.trailer.is_empty());
                        body = Some(self.stream_response(whole, last).await?);
                        for s in &mut self.wasm {
                            if let Some(e) = &mut s.external {
                                e.end_response();
                            }
                        }
                    }
                }
                if let (Some(b), Some(e)) = (&body, &mut self.wasm[i].external) {
                    if b.len() as u64 > max {
                        eprintln!("ext_proc: the response body is too large");
                        return Err(500);
                    }
                    e.stream.response_body = b.clone();
                    e.given = true;
                    has_body = true;
                }
            }
            let s = &mut self.wasm[i];
            if let (Ok(Step::Continue), Some(e), false) = (&r, &mut s.external, has_body || end) {
                e.stream_response();
            }
            if has_body && matches!(r, Ok(Step::Continue)) {
                r = s.response_body().await;
            }
            match r {
                Ok(step) => {
                    let st = s.stream();
                    current = std::mem::take(&mut st.response_headers);
                    meta = shared(st);
                    if has_body {
                        body = Some(std::mem::take(&mut st.response_body));
                    }
                    if let (Step::Respond, Some(local)) = (step, st.local.take()) {
                        let status = local.status;
                        self.wasm_local = Some(local);
                        return Err(status);
                    }
                }
                Err(Failed(e)) => {
                    eprintln!("{e}");
                    let s = self.wasm.remove(i);
                    let fail_open = s.fail_open();
                    s.close();
                    if !fail_open {
                        return Err(502);
                    }
                    current = headers.clone();
                }
            }
        }
        let mut framing = lengths(&headers);
        if let (Some(held), Some(new)) = (&held, &body)
            && held.body != *new
        {
            self.replace_held(held, new);
            if !framing.is_empty() {
                framing = vec![(
                    b"content-length".to_vec(),
                    new.len().to_string().into_bytes(),
                )];
            }
        }
        for pairs in [&mut headers, &mut current] {
            set_lengths(pairs, &framing);
        }
        // Only between statuses that have a body, as it is framed already.
        let now = current.iter().find(|(n, _)| n == b":status");
        if let Some(now) = now
            .and_then(|(_, v)| std::str::from_utf8(v).ok()?.parse::<u16>().ok())
            .filter(|s| matches!(s, 200..=203 | 205..=303 | 305..=599))
            && now != status
            && self.x.err_status == 0
            && !matches!(status, 204 | 304)
        {
            self.resp.status = now;
            self.resp.reason = Default::default();
        }
        Ok((current != headers).then_some((headers, current)))
    }

    /// Whether an external processor has the response body in pieces.
    pub(crate) fn streams_response(&self) -> bool {
        let external = self.wasm.iter().filter_map(|s| s.external.as_ref());
        external.into_iter().any(|e| e.streams_response())
    }

    /// Has the external processors that take pieces change the next bytes of
    /// the response body, `last` with nothing after them. `Err` is the status
    /// of the answer one gave instead, in `wasm_local`.
    pub(crate) async fn stream_response(
        &mut self,
        mut data: Vec<u8>,
        last: bool,
    ) -> Result<Vec<u8>, u16> {
        for s in self.wasm.iter_mut().rev() {
            let Some(e) = &mut s.external else { continue };
            if !e.streams_response() || (data.is_empty() && !last) {
                continue;
            }
            data = match e.response_piece(data, last).await {
                Ok(d) => d,
                Err(()) => return Err(answered(&mut self.wasm_local, e)),
            };
        }
        Ok(data)
    }

    /// Reads the part of the request body in the buffer, for the external
    /// processors that take pieces, into `sink`.
    pub(crate) async fn pump_streamed(
        &mut self,
        mut st: Box<Streaming>,
        sink: &mut Sink<'_>,
        spool: &mut crate::conn::Spool,
    ) -> Result<(), Fail> {
        let (data, done) = self.take_body(&mut st.trailer)?;
        self.x.body_received += data.len() as u64;
        crate::limits::draw(&self.x.shared_request, data.len() as u64).await;
        st.total += data.len() as u64;
        let max = match sink {
            Sink::Collect(_, max) => (*max).min(self.x.http.max_body),
            _ => self.x.http.max_body,
        };
        if st.total > max {
            return Err(Fail::TooLarge);
        }
        let trailer = std::mem::take(&mut st.trailer);
        if !done {
            st.trailer = trailer;
            self.streaming = Some(st);
            return self.deliver(sink, spool, &data, None).await;
        }
        self.streaming = Some(st);
        self.deliver(sink, spool, &data, Some(&trailer)).await
    }

    /// Has the external processors that take pieces change the next bytes of
    /// the request body; `end` ends it, with its trailer lines.
    pub(crate) async fn stream_request(
        &mut self,
        data: &[u8],
        end: Option<&[u8]>,
    ) -> Result<(Vec<u8>, Vec<u8>), Fail> {
        let mut data = data.to_vec();
        let mut trailers = end.map(field_pairs).unwrap_or_default();
        for s in &mut self.wasm {
            let Some(e) = &mut s.external else { continue };
            if !e.stream_request() {
                continue;
            }
            // Before trailers an empty piece says nothing.
            let last = end.is_some() && trailers.is_empty();
            if !data.is_empty() || last {
                data = match e.request_piece(data, last).await {
                    Ok(d) => d,
                    Err(()) => {
                        return Err(Fail::Answered(answered(&mut self.wasm_local, e)));
                    }
                };
            }
            if end.is_some() {
                e.stream.request_trailers = trailers;
                if matches!(e.request_trailers().await, Step::Respond) {
                    return Err(Fail::Answered(answered(&mut self.wasm_local, e)));
                }
                trailers = std::mem::take(&mut e.stream.request_trailers);
                e.end_request();
            }
        }
        let mut lines = Vec::new();
        if end.is_some() {
            self.streaming = None;
            push_fields(&mut lines, &trailers);
        }
        Ok((data, lines))
    }

    /// Runs the filters on the upstream trailers that go on to the client.
    /// The response is under way, so a filter that fails is left out and one
    /// that wants to answer itself is too late.
    pub(crate) async fn wasm_trailers(&mut self) {
        if self.wasm.is_empty() || self.x.up_trailers.is_empty() {
            return;
        }
        let mut current = field_pairs(&self.x.up_trailers);
        // The first filter had the response last.
        let mut meta = self.wasm.first_mut().and_then(|s| shared(s.stream()));
        let mut i = self.wasm.len();
        while i > 0 {
            i -= 1;
            let s = &mut self.wasm[i];
            s.stream().response_trailers = current.clone();
            share(&meta, s.stream());
            match s.response_trailers().await {
                Ok(_) => {
                    let st = s.stream();
                    st.local = None;
                    current = std::mem::take(&mut st.response_trailers);
                    meta = shared(st);
                }
                Err(Failed(e)) => {
                    eprintln!("{e}");
                    self.wasm.remove(i).close();
                }
            }
        }
        self.x.up_trailers.clear();
        push_fields(&mut self.x.up_trailers, &current);
    }

    /// A filter's own response for `status`, if one asked for it: its
    /// header lines go to `out`, its body is returned.
    pub(crate) fn wasm_local_head(&mut self, status: u16) -> Option<Vec<u8>> {
        let local = self.wasm_local.take().filter(|l| l.status == status)?;
        const FRAMING: &[&[u8]] = &[
            b"content-length",
            b"transfer-encoding",
            b"connection",
            b"keep-alive",
            b"date",
            b"server",
        ];
        for (n, v) in &local.headers {
            if n.starts_with(b":") || FRAMING.iter().any(|f| n.eq_ignore_ascii_case(f)) {
                continue;
            }
            self.out.extend_from_slice(n);
            self.out.extend_from_slice(b": ");
            crate::reply::push_header_value_lenient(&mut self.out, v);
            self.out.extend_from_slice(b"\r\n");
        }
        Some(local.body)
    }

    /// The log phase of the filters; their instances go back to the pool.
    pub(crate) fn wasm_done(&mut self) {
        self.wasm_req = None;
        self.wasm_local = None;
        let status = self.x.sent.status;
        for mut s in self.wasm.drain(..) {
            let st = s.stream();
            st.properties
                .insert(b"response\0code".to_vec(), u64_le(status.into()));
            for &id in &st.rules {
                if !self.x.waf_rules.contains(&id) {
                    self.x.waf_rules.push(id);
                }
            }
            s.finish();
        }
    }
}

/// The variables of a plugin's VM: its own, then those of the proxy named in
/// `names`, except the proxy's credential.
fn environment(
    own: &[Box<str>],
    names: &[Box<str>],
    host: impl Fn(&str) -> Option<String>,
) -> Arc<[Box<str>]> {
    let mut out = own.to_vec();
    for name in names {
        let set = out
            .iter()
            .any(|e| e.split_once('=').is_some_and(|(n, _)| n == name.as_ref()));
        if set || name.as_ref() == "PROXELO_NODE_TOKEN" {
            continue;
        }
        if let Some(v) = host(name) {
            out.push(format!("{name}={v}").into());
        }
    }
    out.into()
}

#[cfg(test)]
mod tests {
    #[test]
    fn plugins_get_named_host_variables_but_not_the_token() {
        let names = ["A", "B", "MISSING", "PROXELO_NODE_TOKEN"].map(Box::from);
        let got = super::environment(&["A=1".into()], &names, |n| {
            (n != "MISSING").then(|| "host".into())
        });
        let got: Vec<&str> = got.iter().map(|e| e.as_ref()).collect();
        assert_eq!(got, ["A=1", "B=host"]);
    }

    use super::*;

    #[test]
    fn rule_ids_from_logs() {
        let line = br#"Coraza: Access denied [file "x"] [id "949110"] [msg ""] [id "1"] [id "x"]"#;
        assert_eq!(rule_ids(line).collect::<Vec<_>>(), [949110, 1]);
    }

    #[test]
    fn map_serialization_round_trips() {
        let pairs = vec![
            (b":path".to_vec(), b"/x".to_vec()),
            (b"a".to_vec(), Vec::new()),
        ];
        let b = serialize_map(&pairs);
        assert_eq!(deserialize_map(&b).unwrap(), pairs);
        assert_eq!(deserialize_map(&[]).unwrap(), vec![]);
        assert!(deserialize_map(&[1, 0, 0, 0, 9, 0, 0, 0]).is_none());
    }
}
