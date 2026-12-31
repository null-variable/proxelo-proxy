use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use proxelo_api::snapshot::v1::Snapshot;
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;
use proxelo_sync::{Apply, Client};

#[cfg(feature = "jemalloc")]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(feature = "mimalloc")]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

const USAGE: &str = "\
usage: proxelo-proxy <command>

commands:
  run [options]               serve snapshots pushed by the control plane
  serve <file> [options]      serve traffic from a serialized snapshot
  check <file>                validate a serialized snapshot
  sim                         dry-load helper for the control plane: reads
                              length-delimited proxelo.sim.v1.SimRequest
                              messages on stdin, answers SimResponse on stdout
  version                     print the version

run options:
  --data <dir>        data directory; the last-known-good snapshot is kept
                      in <dir>/proxy/lkg.snap (default /var/lib/proxelo)
  --socket <path>     control plane socket on this host
                      (default /run/proxelo/control.sock)
  --control <host:port>
                      control plane on another host: its node port, over
                      TLS; replaces --socket and needs the two below
  --control-fingerprint <sha256>
                      SHA-256 of the control plane's node port certificate,
                      as shown with the node token
  --control-fingerprint-file <path>
                      file holding that SHA-256, read again on each
                      reconnect; replaces --control-fingerprint
  --node-token-file <path>
                      file holding the node token; or set
                      PROXELO_NODE_TOKEN. With --control, --node-id is
                      required and must be the name the token was made for
  --node-id <id>      name reported to the control plane (default: host name)
  --zone <zone>       zone this proxy runs in, such as a Kubernetes
                      topology.kubernetes.io/zone; upstreams with
                      prefer_zone send to targets in it first (default:
                      PROXELO_ZONE, else none)
  --drain <seconds>   how long open connections may finish after a graceful
                      stop or binary upgrade (default 60)

signals (run):
  SIGTERM, SIGINT     stop now
  SIGQUIT             stop accepting, let open connections finish, stop
  SIGUSR1             reopen access log files
  SIGUSR2             binary upgrade: start the binary at this path again;
                      it takes over the listening sockets, then this process
                      stops accepting and finishes its connections. A process
                      started by hand on the same --data does the same.

run and serve options:
  --metrics <addr>    serve Prometheus metrics at http://<addr>/metrics
                      (default 127.0.0.1:9145; \"off\" disables)
  --workers <n>       worker threads (default: number of CPUs)
  --connections <n>   client connections open at most; beyond it new ones
                      are closed as they are accepted (default 0: no limit)
  --runtime <kind>    shared: one multi-threaded runtime (default)
                      per-core: one single-threaded runtime per worker";

#[derive(Clone, Copy, PartialEq)]
enum RuntimeKind {
    Shared,
    PerCore,
}

struct Options {
    metrics: Option<std::net::SocketAddr>,
    workers: usize,
    kind: RuntimeKind,
    data: PathBuf,
    socket: PathBuf,
    control: Option<String>,
    fingerprint: Option<proxelo_sync::Fingerprint>,
    token_file: Option<PathBuf>,
    node_id: Option<String>,
    zone: String,
    drain: std::time::Duration,
    connections: u64,
}

fn main() -> ExitCode {
    // Before anything else: OpenSSL refuses once it has allocated.
    #[cfg(feature = "jemalloc")]
    if !proxelo_ossl::use_jemalloc() {
        eprintln!("OpenSSL keeps the system allocator");
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["version"] => {
            println!("proxelo-proxy {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        ["check", path] => match load(Path::new(path)) {
            Ok((snap, _)) => {
                println!(
                    "ok: revision {}, {} listeners, {} sites, {} upstreams",
                    snap.revision,
                    snap.listeners.len(),
                    snap.sites.len(),
                    snap.upstreams.len()
                );
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e),
        },
        ["serve", path, opts @ ..] => match parse_options(opts, false) {
            Some(o) => exit(serve(Path::new(path), &o)),
            None => usage(),
        },
        ["sim"] => exit(sim()),
        ["run", opts @ ..] => match parse_options(opts, true) {
            Some(o) => exit(run(o)),
            None => usage(),
        },
        _ => usage(),
    }
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

fn fail(e: &str) -> ExitCode {
    eprintln!("{e}");
    ExitCode::FAILURE
}

fn exit(r: Result<(), String>) -> ExitCode {
    // Buffered access log lines are written on the way out, as nginx does.
    proxelo_server::flush_logs(std::time::Duration::from_secs(5));
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&e),
    }
}

fn parse_options(mut opts: &[&str], run: bool) -> Option<Options> {
    let mut o = Options {
        metrics: Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9145))),
        workers: std::thread::available_parallelism().map_or(1, |n| n.get()),
        kind: RuntimeKind::Shared,
        data: PathBuf::from("/var/lib/proxelo"),
        socket: PathBuf::from("/run/proxelo/control.sock"),
        control: None,
        fingerprint: None,
        token_file: None,
        node_id: None,
        zone: std::env::var("PROXELO_ZONE").unwrap_or_default(),
        drain: std::time::Duration::from_secs(60),
        connections: 0,
    };
    while let [flag, value, rest @ ..] = opts {
        match *flag {
            "--metrics" if *value == "off" => o.metrics = None,
            "--metrics" => o.metrics = Some(value.parse().ok()?),
            "--workers" => o.workers = value.parse().ok().filter(|&n| n > 0)?,
            "--runtime" => {
                o.kind = match *value {
                    "shared" => RuntimeKind::Shared,
                    "per-core" => RuntimeKind::PerCore,
                    _ => return None,
                }
            }
            "--data" if run => o.data = PathBuf::from(value),
            "--socket" if run => o.socket = PathBuf::from(value),
            "--control" if run => o.control = Some((*value).to_owned()),
            "--control-fingerprint" if run => {
                o.fingerprint = Some(proxelo_sync::Fingerprint::Fixed(
                    proxelo_sync::parse_fingerprint(value)?,
                ))
            }
            "--control-fingerprint-file" if run => {
                o.fingerprint = Some(proxelo_sync::Fingerprint::File(PathBuf::from(value)))
            }
            "--node-token-file" if run => o.token_file = Some(PathBuf::from(value)),
            "--node-id" if run && !value.is_empty() => o.node_id = Some((*value).to_owned()),
            "--zone" if run => o.zone = (*value).to_owned(),
            "--drain" if run => o.drain = std::time::Duration::from_secs(value.parse().ok()?),
            "--connections" => o.connections = value.parse().ok()?,
            _ => return None,
        }
        opts = rest;
    }
    opts.is_empty().then_some(o)
}

/// Reads, validates and builds a snapshot. Checking a snapshot builds it too,
/// so `check` rejects what `serve` would reject.
fn load(path: &Path) -> Result<(Snapshot, Runtime), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    build(&bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn build(bytes: &[u8]) -> Result<(Snapshot, Runtime), String> {
    let snap = proxelo_snapshot::load(bytes).map_err(|e| e.to_string())?;
    let rt = Runtime::build(&snap).map_err(|e| e.to_string())?;
    // TLS contexts are built here too, so what OpenSSL rejects fails a
    // check or dry-load and not only a live swap.
    proxelo_server::check_tls(&rt)?;
    Ok((snap, rt))
}

/// Runtimes the simulator keeps, by snapshot bytes: the active revision and
/// a draft are compared back and forth without rebuilding either.
const SIM_CACHE: usize = 4;

/// The dry-load helper: loads snapshots exactly as `run` does
/// and runs requests through the serving phases. One response per request
/// message, until stdin closes.
fn sim() -> Result<(), String> {
    use std::io::Write;

    use prost::Message;
    use proxelo_api::sim::v1::{SimRequest, SimResponse};

    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    // Snapshots are small; equal bytes are what makes a cached build reusable.
    let mut cache: Vec<(Vec<u8>, Runtime)> = Vec::new();
    while let Some(msg) = read_frame(&mut input).map_err(|e| e.to_string())? {
        let req = SimRequest::decode(msg.as_slice()).map_err(|e| e.to_string())?;
        let mut resp = SimResponse::default();
        if let Some(i) = cache.iter().position(|(b, _)| *b == req.snapshot) {
            let entry = cache.remove(i);
            cache.push(entry);
        } else {
            match build(&req.snapshot) {
                Ok((_, rt)) => {
                    if cache.len() == SIM_CACHE {
                        cache.remove(0);
                    }
                    cache.push((req.snapshot, rt));
                }
                Err(e) => resp.error = e,
            }
        }
        if resp.error.is_empty()
            && let Some((_, rt)) = cache.last()
        {
            resp.results = req
                .requests
                .iter()
                .map(|r| proxelo_server::simulate(rt, r))
                .collect();
        }
        output
            .write_all(&resp.encode_length_delimited_to_vec())
            .and_then(|()| output.flush())
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Largest simulator message accepted, a bound on what a bad length prefix
/// can make the helper allocate.
const MAX_FRAME: u64 = 64 << 20;

/// Reads one varint length-prefixed message; `None` at end of input.
fn read_frame(r: &mut impl std::io::Read) -> std::io::Result<Option<Vec<u8>>> {
    let mut len = 0u64;
    for shift in (0..64).step_by(7) {
        let mut b = [0u8];
        if r.read(&mut b)? == 0 {
            if shift == 0 {
                return Ok(None);
            }
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        len |= u64::from(b[0] & 0x7f) << shift;
        if b[0] & 0x80 == 0 {
            if len > MAX_FRAME {
                return Err(std::io::Error::other("message too large"));
            }
            let mut msg = vec![0; len as usize];
            r.read_exact(&mut msg)?;
            return Ok(Some(msg));
        }
    }
    Err(std::io::Error::other("bad length prefix"))
}

/// Worker runtimes. Shared: one multi-threaded runtime, sockets accepted on
/// it and connections spread by its scheduler. Per-core: one single-threaded
/// runtime per worker thread, each with its own SO_REUSEPORT sockets, so the
/// kernel spreads connections and each stays on the thread that accepted it.
struct Workers {
    handles: Vec<tokio::runtime::Handle>,
    // Kept alive for the life of the process.
    _shared: Option<tokio::runtime::Runtime>,
}

fn start_workers(n: usize, kind: RuntimeKind) -> std::io::Result<Workers> {
    if kind == RuntimeKind::Shared {
        let next = std::sync::atomic::AtomicUsize::new(0);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(n)
            .on_thread_start(move || {
                proxelo_server::set_worker_id(
                    next.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                );
            })
            .enable_all()
            .build()?;
        return Ok(Workers {
            handles: vec![rt.handle().clone()],
            _shared: Some(rt),
        });
    }
    let mut handles = Vec::with_capacity(n);
    for id in 0..n {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        handles.push(rt.handle().clone());
        std::thread::Builder::new()
            .name(format!("worker-{id}"))
            .spawn(move || {
                proxelo_server::set_worker_id(id);
                // Runs the tasks spawned onto this worker until exit.
                rt.block_on(std::future::pending::<()>());
            })?;
    }
    Ok(Workers {
        handles,
        _shared: None,
    })
}

fn describe(o: &Options) -> String {
    format!(
        "{} workers ({})",
        o.workers,
        if o.kind == RuntimeKind::PerCore {
            "per-core"
        } else {
            "shared"
        }
    )
}

/// Where the control plane is, and the node ID to report. A node token
/// belongs to one node name, so a remote control plane needs --node-id; a
/// local one defaults to the host name.
fn control(o: &Options) -> Result<(proxelo_sync::Control, String), String> {
    let Some(addr) = &o.control else {
        if o.fingerprint.is_some() || o.token_file.is_some() {
            return Err("--control-fingerprint(-file) and --node-token-file need --control".into());
        }
        let node_id = o.node_id.clone().unwrap_or_else(hostname);
        return Ok((proxelo_sync::Control::Socket(o.socket.clone()), node_id));
    };
    let node_id = o
        .node_id
        .clone()
        .ok_or("--control needs --node-id: the name the node token was made for")?;
    let fingerprint = o
        .fingerprint
        .clone()
        .ok_or("--control needs --control-fingerprint or --control-fingerprint-file")?;
    let token = match &o.token_file {
        Some(p) => proxelo_sync::Token::File(p.clone()),
        None => proxelo_sync::Token::Fixed(std::env::var("PROXELO_NODE_TOKEN").map_err(
            |_| "--control needs a node token: --node-token-file or PROXELO_NODE_TOKEN",
        )?),
    };
    // Fail at start on a missing or malformed token; later reads happen on
    // each reconnect.
    token.read()?;
    fingerprint.read()?;
    let remote = proxelo_sync::Remote {
        addr: addr.clone(),
        fingerprint,
        token,
    };
    Ok((proxelo_sync::Control::Remote(remote), node_id))
}

/// Serves one snapshot file until terminated.
fn serve(path: &Path, o: &Options) -> Result<(), String> {
    proxelo_server::set_wasm_dir(o.data.join("proxy").join("wasm"));
    let (_, rt) = load(path)?;
    let workers = start_workers(o.workers, o.kind).map_err(|e| e.to_string())?;
    let revision = rt.revision;
    let server = Server::new(Runtime::empty(), o.workers);
    let mut listeners = Listeners::new(workers.handles, o.kind == RuntimeKind::PerCore);
    server.set_background(listeners.background());
    server.set_max_connections(o.connections);
    listeners.apply(&server, rt).map_err(|e| e.to_string())?;
    eprintln!("serving revision {revision} with {}", describe(o));
    let main = main_runtime()?;
    main.block_on(async {
        let _metrics = start_metrics(&server, o.metrics)?;
        shutdown_signal().await.map_err(|e| e.to_string())
    })
}

/// Serves snapshots pushed by the control plane until terminated. Starts from
/// the last-known-good snapshot when there is one, so traffic is served even
/// while the control plane is down.
fn run(o: Options) -> Result<(), String> {
    let (control, node_id) = control(&o)?;
    let lkg = o.data.join("proxy").join("lkg.snap");
    proxelo_server::set_cache_dir(o.data.join("proxy").join("cache"));
    proxelo_server::set_wasm_dir(o.data.join("proxy").join("wasm"));
    let upgrade = o.data.join("proxy").join("upgrade.sock");
    // A proxy already running on this data directory hands over its
    // listening sockets: this is a binary upgrade.
    let taken = proxelo_server::take_over(&upgrade)
        .map_err(|e| format!("binary upgrade from {}: {e}", upgrade.display()))?;
    let workers = start_workers(o.workers, o.kind).map_err(|e| e.to_string())?;
    let server = Server::new(Runtime::empty(), o.workers);
    let mut node = Node {
        id: node_id.clone(),
        zone: o.zone.clone(),
        zones: proxelo_snapshot::Zones::new(),
        server,
        listeners: Listeners::new(workers.handles, o.kind == RuntimeKind::PerCore),
        lkg,
        revision: 0,
        hash: Vec::new(),
        snap: None,
        resolved: proxelo_snapshot::Resolved::new(),
        names: Vec::new(),
    };
    node.server.set_background(node.listeners.background());
    node.server.set_max_connections(o.connections);
    let predecessor = taken.map(|(p, sockets)| {
        eprintln!("binary upgrade: took over {} sockets", sockets.len());
        node.listeners.inherit(sockets);
        p
    });

    let restored = match std::fs::read(&node.lkg) {
        Ok(bytes) => match proxelo_snapshot::load(&bytes)
            .map_err(|e| e.to_string())
            .and_then(|snap| node.install(snap))
        {
            Ok(()) => {
                eprintln!(
                    "serving last-known-good revision {} from {}",
                    node.revision,
                    node.lkg.display()
                );
                Ok(())
            }
            Err(e) => Err(format!("{}: {e}", node.lkg.display())),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err("no last-known-good snapshot".to_owned())
        }
        Err(e) => Err(format!("{}: {e}", node.lkg.display())),
    };
    match restored {
        Ok(()) => {}
        // The old process keeps serving when this one cannot take over what
        // it serves; dropping the predecessor tells it so.
        Err(e) if predecessor.is_some() => return Err(format!("binary upgrade: {e}")),
        Err(e) => eprintln!("{e}; waiting for the control plane"),
    }
    eprintln!("running with {}", describe(&o));

    let client = Client {
        control,
        node_id,
        version: env!("CARGO_PKG_VERSION").to_owned(),
    };
    let metrics = o.metrics;
    let drain = o.drain;
    main_runtime()?.block_on(async move {
        if let Some(p) = predecessor {
            // Both processes accept until the old one confirms it stopped.
            match tokio::task::spawn_blocking(move || p.ready()).await {
                Ok(Ok(())) => eprintln!("binary upgrade: previous process stopped accepting"),
                Ok(Err(e)) => eprintln!("binary upgrade: previous process: {e}"),
                Err(e) => eprintln!("binary upgrade: {e}"),
            }
        }
        let listener = proxelo_server::listen_upgrade(&upgrade)
            .map_err(|e| format!("{}: {e}", upgrade.display()))?;
        let metrics = start_metrics(&node.server, metrics)?;
        systemd_notify(&format!("READY=1\nMAINPID={}", std::process::id()));
        let handoff = node.listeners.handoff();
        let stop = tokio::select! {
            () = client.run(&mut node, |line| eprintln!("{line}")) => return Ok(()),
            r = signals() => r.map_err(|e| e.to_string())?,
            r = listener.successor(&handoff) => {
                Stop::Upgraded(r.map_err(|e| format!("{}: {e}", upgrade.display()))?)
            }
        };
        let successor = match stop {
            Stop::Upgraded(s) => Some(s),
            // After an upgrade the socket file is the successor's.
            Stop::Now => {
                let _ = std::fs::remove_file(&upgrade);
                return Ok(());
            }
            Stop::Graceful => {
                let _ = std::fs::remove_file(&upgrade);
                None
            }
        };
        systemd_notify("STOPPING=1");
        node.listeners.close();
        if let Some(m) = metrics {
            m.abort();
            let _ = m.await;
        }
        if let Some(s) = successor {
            s.done();
            eprintln!("binary upgrade: the new process serves; finishing connections");
        }
        proxelo_server::drain::start();
        match proxelo_server::drain::wait(drain).await {
            0 => eprintln!("all connections finished"),
            n => eprintln!("closing {n} connections still open"),
        }
        Ok(())
    })
}

/// Why `run` stops.
enum Stop {
    /// SIGINT or SIGTERM.
    Now,
    /// SIGQUIT: stop accepting, let connections finish.
    Graceful,
    /// A new process serves the sockets; finish connections as for SIGQUIT.
    Upgraded(proxelo_server::Successor),
}

/// Waits for a signal that stops `run`. SIGUSR1 reopens access log files;
/// SIGUSR2 starts the binary again for an upgrade.
async fn signals() -> std::io::Result<Stop> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate())?;
    let mut quit = signal(SignalKind::quit())?;
    let mut usr1 = signal(SignalKind::user_defined1())?;
    let mut usr2 = signal(SignalKind::user_defined2())?;
    loop {
        tokio::select! {
            r = tokio::signal::ctrl_c() => return r.map(|()| Stop::Now),
            _ = term.recv() => return Ok(Stop::Now),
            _ = quit.recv() => return Ok(Stop::Graceful),
            _ = usr1.recv() => proxelo_server::reopen_logs(),
            _ = usr2.recv() => start_successor(),
        }
    }
}

/// Starts the binary at this process's path with its arguments, as nginx
/// does on USR2. The new process connects to the upgrade socket itself; if
/// it fails, this one carries on.
fn start_successor() {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("binary upgrade: {e}");
            return;
        }
    };
    match std::process::Command::new(&exe)
        .args(std::env::args_os().skip(1))
        .spawn()
    {
        Ok(mut child) => {
            eprintln!(
                "binary upgrade: started {} (pid {})",
                exe.display(),
                child.id()
            );
            // Reaped here if it exits while this process still runs.
            std::thread::spawn(move || {
                if let Ok(status) = child.wait()
                    && !status.success()
                {
                    eprintln!("binary upgrade: new process exited with {status}");
                }
            });
        }
        Err(e) => eprintln!("binary upgrade: {}: {e}", exe.display()),
    }
}

/// Sends a state to systemd when started as a `Type=notify` unit. After a
/// binary upgrade the new process reports itself as the main process, which
/// needs `NotifyAccess=all`.
fn systemd_notify(state: &str) {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let Ok(socket) = std::os::unix::net::UnixDatagram::unbound() else {
        return;
    };
    let bytes = path.as_encoded_bytes();
    #[cfg(target_os = "linux")]
    if let Some(name) = bytes.strip_prefix(b"@") {
        use std::os::linux::net::SocketAddrExt;
        if let Ok(addr) = std::os::unix::net::SocketAddr::from_abstract_name(name) {
            let _ = socket.send_to_addr(state.as_bytes(), &addr);
        }
        return;
    }
    let _ = bytes;
    let _ = socket.send_to(state.as_bytes(), &path);
}

/// The snapshot state of a running proxy.
struct Node {
    /// --node-id: listeners, streams and mail servers for other nodes are
    /// not served here.
    id: String,
    /// --zone, for upstreams that prefer it.
    zone: String,
    /// Zones of discovered targets.
    zones: proxelo_snapshot::Zones,
    server: Arc<Server>,
    listeners: Listeners,
    lkg: PathBuf,
    revision: u64,
    hash: Vec<u8>,
    /// The active snapshot, kept to rebuild it when a re-resolved host name
    /// of a `resolve` target changes addresses.
    snap: Option<Snapshot>,
    resolved: proxelo_snapshot::Resolved,
    /// Names to re-resolve and when each is next due.
    names: Vec<(proxelo_server::ResolveName, std::time::Instant)>,
}

impl Node {
    /// The runtime of `snap` as this node serves it.
    fn build(
        &self,
        snap: &Snapshot,
        resolved: &proxelo_snapshot::Resolved,
    ) -> Result<Runtime, String> {
        let mut rt = Runtime::build_with(snap, resolved).map_err(|e| e.to_string())?;
        rt.for_node(snap, &self.id);
        rt.for_zone(snap, &self.zone, &self.zones);
        Ok(rt)
    }

    /// Serves `snap`, resolving its `resolve` names now.
    fn install(&mut self, snap: Snapshot) -> Result<(), String> {
        let names = proxelo_server::resolve_names(&snap);
        let answers = if names.is_empty() {
            Vec::new()
        } else {
            block_in_place(proxelo_server::resolve_all(&names))?
        };
        let mut resolved = proxelo_server::resolved_map(&names, &answers);
        // Discovered targets outlive snapshots: they come apart from them.
        for (k, v) in &self.resolved {
            if k.starts_with("discovered:") {
                resolved.insert(k.clone(), v.clone());
            }
        }
        let rt = self.build(&snap, &resolved)?;
        self.listeners
            .apply(&self.server, rt)
            .map_err(|e| e.to_string())?;
        let now = std::time::Instant::now();
        self.names = names
            .into_iter()
            .zip(answers)
            .map(|(n, a)| (n, now + a.every()))
            .collect();
        self.resolved = resolved;
        self.revision = snap.revision;
        self.hash = snap.hash.clone();
        self.snap = Some(snap);
        Ok(())
    }
}

/// Runs `f` to completion from synchronous code that may itself run inside
/// the single-threaded main runtime. Fails when the process has no file
/// descriptors or threads left, which must not end it.
fn block_in_place<F: std::future::Future + Send>(f: F) -> Result<F::Output, String>
where
    F::Output: Send,
{
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .spawn_scoped(s, || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                Ok(rt.block_on(f))
            })?
            .join()
            .expect("resolver thread")
    })
    .map_err(|e: std::io::Error| format!("resolver: {e}"))
}

impl Apply for Node {
    fn active_revision(&self) -> u64 {
        self.revision
    }

    fn active_hash(&self) -> &[u8] {
        &self.hash
    }

    fn tap(&mut self, f: proxelo_sync::TapFilter) {
        proxelo_server::set_tap_filter(f);
    }

    async fn purge(&self, p: proxelo_sync::Purge) -> proxelo_sync::PurgeDone {
        let server = self.server.clone();
        let id = p.id.clone();
        match tokio::task::spawn_blocking(move || server.purge(&p)).await {
            Ok(done) => done,
            Err(e) => proxelo_sync::PurgeDone {
                id,
                removed: 0,
                error: e.to_string(),
            },
        }
    }

    fn tap_events(&mut self) -> Option<proxelo_sync::TapEvents> {
        proxelo_server::take_tap_events()
    }

    fn workloads(&mut self, w: proxelo_sync::Workloads) {
        let ips = |list: &[String]| -> Vec<std::net::IpAddr> {
            list.iter().filter_map(|a| a.parse().ok()).collect()
        };
        let removed = ips(&w.removed);
        let added = w.workloads.into_iter().map(|w| {
            let known = proxelo_server::Workload {
                name: w.name,
                namespace: w.namespace,
                app: w.app,
                version: w.version,
                canonical_name: w.canonical_name,
                canonical_revision: w.canonical_revision,
                principal: w.principal,
                cluster: w.cluster,
                waypoint: w.waypoint,
            };
            (ips(&w.addresses), known)
        });
        proxelo_server::set_workloads(w.replace, added, removed);
    }

    /// Discovered targets apply at once: the snapshot is rebuilt with them,
    /// as for re-resolved names.
    fn discovered(&mut self, d: proxelo_sync::DiscoveredTargets) {
        let key = proxelo_snapshot::discovered_key(&d.upstream_id);
        let mut addrs: Vec<std::net::SocketAddr> = Vec::with_capacity(d.addresses.len());
        for a in &d.addresses {
            match a.parse() {
                Ok(addr) => addrs.push(addr),
                Err(_) => eprintln!("discovered target {a} of {}: not an address", d.upstream_id),
            }
        }
        addrs.sort();
        addrs.dedup();
        let addrs: Box<[std::net::SocketAddr]> = addrs.into();
        let zones: std::collections::HashMap<std::net::SocketAddr, Box<str>> = d
            .zones
            .iter()
            .filter_map(|(a, z)| Some((a.parse().ok()?, z.as_str().into())))
            .collect();
        let old_zones = self.zones.get(&d.upstream_id);
        let same_zones = old_zones.map_or(zones.is_empty(), |z| *z == zones);
        if self.resolved.get(&key) == Some(&addrs) && same_zones {
            return;
        }
        self.resolved.insert(key, addrs);
        if zones.is_empty() {
            self.zones.remove(&d.upstream_id);
        } else {
            self.zones.insert(d.upstream_id.clone(), zones);
        }
        let Some(snap) = &self.snap else {
            return;
        };
        match self.build(snap, &self.resolved) {
            Ok(rt) => {
                if let Err(e) = self.listeners.apply(&self.server, rt) {
                    eprintln!("discovered targets: {e}");
                }
            }
            Err(e) => eprintln!("discovered targets: {e}"),
        }
    }

    fn wasm_modules(&self) -> Vec<String> {
        proxelo_server::stored_wasm_modules()
    }

    fn store_wasm(&mut self, sha256: &str, bytes: &[u8]) -> Result<(), String> {
        proxelo_server::store_wasm_module(sha256, bytes)
    }

    fn challenges(&mut self, c: proxelo_sync::Challenges) {
        proxelo_server::set_http_challenges(
            &c.http01
                .into_iter()
                .map(|h| (h.token, h.key_authorization))
                .collect::<Vec<_>>(),
        );
        let errors = proxelo_server::set_tls_challenges(
            &c.tls_alpn01
                .into_iter()
                .map(|t| (t.name, t.chain_pem, t.key_pem))
                .collect::<Vec<_>>(),
        );
        for e in errors {
            eprintln!("{e}");
        }
    }

    /// Re-resolves the `resolve` names that are due; a changed answer
    /// rebuilds the snapshot with the new addresses (nginx resolve).
    async fn tick(&mut self) {
        let now = std::time::Instant::now();
        let due: Vec<usize> = (0..self.names.len())
            .filter(|&i| self.names[i].1 <= now)
            .collect();
        if due.is_empty() {
            return;
        }
        let names: Vec<_> = due.iter().map(|&i| self.names[i].0.clone()).collect();
        let answers = proxelo_server::resolve_all(&names).await;
        let now = std::time::Instant::now();
        let mut changed = false;
        for (&i, a) in due.iter().zip(answers) {
            let (n, at) = &mut self.names[i];
            *at = now + a.every();
            // A failed lookup keeps the last addresses, as nginx does; a
            // name that is gone loses its targets.
            let addrs = match a {
                proxelo_server::Answer::Found(v, _) => v,
                proxelo_server::Answer::Gone(_) => Box::default(),
                proxelo_server::Answer::Failed(_) => continue,
            };
            let key = n.key();
            if self.resolved.get(&key) != Some(&addrs) {
                self.resolved.insert(key, addrs);
                changed = true;
            }
        }
        let Some(snap) = &self.snap else {
            return;
        };
        if !changed {
            return;
        }
        match self.build(snap, &self.resolved) {
            Ok(rt) => {
                if let Err(e) = self.listeners.apply(&self.server, rt) {
                    eprintln!("re-resolved targets: {e}");
                }
            }
            Err(e) => eprintln!("re-resolved targets: {e}"),
        }
    }

    fn stats(&self) -> proxelo_sync::Stats {
        let t = proxelo_server::metrics::totals();
        let per = proxelo_server::metrics::per_resource(&self.server);
        proxelo_sync::Stats {
            revision: self.revision,
            requests: t.requests,
            server_errors: t.server_errors,
            upstream_attempts: t.upstream_attempts,
            upstream_failures: t.upstream_failures,
            sites: per
                .sites
                .into_iter()
                .map(|(id, c)| proxelo_sync::SiteStats {
                    id,
                    requests: c.requests,
                    server_errors: c.server_errors,
                })
                .collect(),
            routes: per
                .routes
                .into_iter()
                .map(|(site_id, id, c)| proxelo_sync::RouteStats {
                    site_id,
                    id,
                    requests: c.requests,
                    server_errors: c.server_errors,
                })
                .collect(),
            targets: per
                .targets
                .into_iter()
                .map(|t| proxelo_sync::TargetStats {
                    upstream_id: t.upstream,
                    address: t.address,
                    attempts: t.attempts,
                    failures: t.failures,
                    healthy: t.healthy,
                    check_error: t.check_error,
                })
                .collect(),
        }
    }

    fn apply(&mut self, snap: Snapshot, bytes: &[u8]) -> Result<(), String> {
        self.install(snap)?;
        // The snapshot is live either way; a failed write only means a
        // restart without the control plane comes up on an older one.
        if let Err(e) = write_atomic(&self.lkg, bytes) {
            eprintln!("{}: {e}", self.lkg.display());
        }
        Ok(())
    }
}

/// Writes `bytes` to `path` so that a crash leaves either the old file or the
/// new one, never a torn file.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    std::fs::File::open(dir)?.sync_all()
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "proxy".to_owned())
}

fn main_runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
}

/// Waits for SIGINT or SIGTERM, for `serve`. SIGUSR1 reopens access log
/// files, for rotation, as in nginx.
async fn shutdown_signal() -> std::io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate())?;
    let mut usr1 = signal(SignalKind::user_defined1())?;
    loop {
        tokio::select! {
            r = tokio::signal::ctrl_c() => return r,
            _ = term.recv() => return Ok(()),
            _ = usr1.recv() => proxelo_server::reopen_logs(),
        }
    }
}

/// The path a GET request line asks for, without its query: scrapers and the
/// Kubernetes API server's proxy add one.
fn get_path(line: &[u8]) -> Option<&[u8]> {
    let target = line.strip_prefix(b"GET ")?.split(|&c| c == b' ').next()?;
    target.split(|&c| c == b'?').next()
}

/// Serves `GET /metrics` on `addr`, apart from traffic listeners
/// (a separate port, localhost by default).
fn start_metrics(
    server: &Arc<Server>,
    addr: Option<std::net::SocketAddr>,
) -> Result<Option<tokio::task::JoinHandle<()>>, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Some(addr) = addr else {
        return Ok(None);
    };
    let std = std::net::TcpListener::bind(addr).map_err(|e| format!("metrics {addr}: {e}"))?;
    std.set_nonblocking(true).map_err(|e| e.to_string())?;
    let listener = tokio::net::TcpListener::from_std(std).map_err(|e| e.to_string())?;
    let server = server.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                continue;
            };
            let server = server.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let mut n = 0;
                while !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") && n < buf.len() {
                    match s.read(&mut buf[n..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(k) => n += k,
                    }
                }
                let line = buf[..n].split(|&c| c == b'\r').next().unwrap_or_default();
                let path = get_path(line);
                let (status, body) = if path == Some(b"/metrics") {
                    ("200 OK", proxelo_server::metrics::render(&server))
                } else if path == Some(b"/ready") {
                    // Ready once a snapshot from the control plane, or the
                    // last-known-good one, serves.
                    if server.active().rt.revision > 0 {
                        ("200 OK", "ready\n".to_owned())
                    } else {
                        ("503 Service Unavailable", "no snapshot yet\n".to_owned())
                    }
                } else {
                    ("404 Not Found", String::new())
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(body.as_bytes()).await;
            });
        }
    });
    eprintln!("metrics on http://{addr}/metrics");
    Ok(Some(task))
}

#[cfg(test)]
mod tests {
    #[test]
    fn metrics_path_without_query() {
        use super::get_path;
        assert_eq!(get_path(b"GET /metrics HTTP/1.1"), Some(&b"/metrics"[..]));
        assert_eq!(
            get_path(b"GET /ready?timeout=10s HTTP/1.1"),
            Some(&b"/ready"[..])
        );
        assert_eq!(get_path(b"POST /metrics HTTP/1.1"), None);
    }
}
