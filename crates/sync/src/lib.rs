//! The proxy side of the snapshot distribution stream.
//!
//! The proxy dials the control plane, over a Unix socket on the same host or
//! over TLS to the node port with a node token, says Hello with the revision
//! it serves, and then receives snapshots for as long as the stream lasts. Every snapshot is handed to an [`Apply`] and answered with an Ack.
//! When the stream ends the proxy keeps serving what it has and dials again
//! with exponential backoff.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::time::Duration;

use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};

use hyper_util::rt::TokioIo;
use proxelo_api::distrib::v1::{
    Ack, Hello, SyncRequest, distribution_service_client::DistributionServiceClient, sync_request,
    sync_response,
};
pub use proxelo_api::distrib::v1::{
    Challenges, DiscoveredTargets, Purge, PurgeDone, RouteStats, SiteStats, Stats, TapEvents,
    TapFilter, TargetStats, Workload, Workloads,
};
use proxelo_api::snapshot::v1::Snapshot;
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Endpoint, Uri};
use tower::service_fn;

const MIN_BACKOFF: Duration = Duration::from_millis(100);
const MAX_BACKOFF: Duration = Duration::from_secs(5);
/// For TCP and TLS together. The system's own limit is over two minutes,
/// which a control plane that moved to another address would cost.
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// Makes a received snapshot active.
pub trait Apply {
    /// Revision currently served, reported in Hello; 0 if none.
    fn active_revision(&self) -> u64;
    /// Hash of the snapshot currently served, empty if none.
    fn active_hash(&self) -> &[u8];
    /// Validates, builds and swaps in `snap`, decoded and hash-checked from
    /// `bytes`, which are persisted as received. On error the previous
    /// snapshot stays active.
    fn apply(&mut self, snap: Snapshot, bytes: &[u8]) -> Result<(), String>;
    /// Replaces the ACME challenges answered.
    fn challenges(&mut self, c: Challenges);
    /// SHA-256 (lowercase hex) of the WebAssembly modules stored, reported
    /// in Hello so only missing ones are sent.
    fn wasm_modules(&self) -> Vec<String> {
        Vec::new()
    }
    /// Replaces the discovered targets of an upstream.
    fn discovered(&mut self, _d: DiscoveredTargets) {}
    /// Changes the workloads known by address.
    fn workloads(&mut self, _w: Workloads) {}
    /// Stores a WebAssembly module received whole.
    fn store_wasm(&mut self, _sha256: &str, _bytes: &[u8]) -> Result<(), String> {
        Err("no wasm host".into())
    }
    /// Traffic counters since start, sent every [`STATS_INTERVAL`].
    fn stats(&self) -> Stats;
    /// Replaces the Live Tap filter.
    fn tap(&mut self, _f: TapFilter) {}
    /// Tapped requests collected since the last call, polled every
    /// [`TAP_INTERVAL`].
    fn tap_events(&mut self) -> Option<TapEvents> {
        None
    }
    /// Removes cached responses; answered with what was removed.
    fn purge(&self, p: Purge) -> impl std::future::Future<Output = PurgeDone> + Send {
        async move {
            PurgeDone {
                id: p.id,
                removed: 0,
                error: "no response cache".into(),
            }
        }
    }
    /// Periodic work, every [`TICK_INTERVAL`], also while the control plane
    /// is unreachable.
    fn tick(&mut self) -> impl std::future::Future<Output = ()> + Send {
        async {}
    }
}

/// How often [`Apply::tick`] runs.
pub const TICK_INTERVAL: Duration = Duration::from_secs(1);

/// How often [`Apply::stats`] is reported.
pub const STATS_INTERVAL: Duration = Duration::from_secs(5);

/// How often tapped requests are sent.
pub const TAP_INTERVAL: Duration = Duration::from_millis(250);

/// Where the control plane is.
pub enum Control {
    /// A Unix socket on this host; file permissions control access.
    Socket(PathBuf),
    /// The node port of a control plane on another host.
    Remote(Remote),
}

/// A control plane reached over TLS, whose certificate is pinned by its
/// SHA-256 fingerprint rather than checked against a CA.
pub struct Remote {
    /// host:port of the node port.
    pub addr: String,
    /// Lowercase hex SHA-256 of the control plane's certificate.
    pub fingerprint: Fingerprint,
    /// Node token, "id.secret", sent as a bearer token.
    pub token: Token,
}

/// Where the node token comes from.
#[derive(Clone, Debug)]
pub enum Token {
    Fixed(String),
    /// Read on every connect, so a token replaced in the file (as a mounted
    /// Kubernetes Secret is) takes effect on the next reconnect.
    File(std::path::PathBuf),
}

impl Token {
    /// The current token, checked for the "<id>.<secret>" form.
    pub fn read(&self) -> Result<String, String> {
        let t = match self {
            Token::Fixed(t) => t.clone(),
            Token::File(p) => {
                std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?
            }
        };
        let t = t.trim().to_owned();
        if !t.contains('.') {
            return Err("the node token has the form <id>.<secret>".into());
        }
        Ok(t)
    }
}

/// The control plane certificate's SHA-256.
#[derive(Clone, Debug)]
pub enum Fingerprint {
    Fixed([u8; 32]),
    /// Read on every connect, like [`Token::File`], so a node port
    /// certificate replaced together with its Secret is trusted on the next
    /// reconnect without a restart.
    File(std::path::PathBuf),
}

impl Fingerprint {
    pub fn read(&self) -> Result<[u8; 32], String> {
        match self {
            Fingerprint::Fixed(f) => Ok(*f),
            Fingerprint::File(p) => {
                let s = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
                parse_fingerprint(s.trim())
                    .ok_or_else(|| format!("{}: not a SHA-256 fingerprint", p.display()))
            }
        }
    }
}

/// Parses a lowercase or uppercase hex SHA-256 fingerprint, with or without
/// ':' separators.
pub fn parse_fingerprint(s: &str) -> Option<[u8; 32]> {
    let hex: Vec<u8> = s.bytes().filter(|&b| b != b':').collect();
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in hex.chunks(2).enumerate() {
        let pair = std::str::from_utf8(pair).ok()?;
        out[i] = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

pub struct Client {
    pub control: Control,
    pub node_id: String,
    pub version: String,
}

impl Client {
    /// Keeps a stream to the control plane open forever, reconnecting after
    /// failures. `log` receives one line per state change.
    pub async fn run<A: Apply + Send>(&self, target: &mut A, log: impl Fn(&str)) {
        let mut backoff = MIN_BACKOFF;
        let mut last_err = String::new();
        loop {
            match self.session(target, &log).await {
                Ok(()) => {
                    log("control plane closed the stream");
                    backoff = MIN_BACKOFF;
                    last_err.clear();
                }
                Err(Session { established, error }) => {
                    if established {
                        backoff = MIN_BACKOFF;
                    }
                    // Repeated identical failures (control plane down) are
                    // logged once.
                    if error != last_err {
                        log(&format!("control plane: {error}"));
                        last_err = error;
                    }
                }
            }
            // Keep ticking while waiting to reconnect.
            let until = tokio::time::Instant::now() + backoff;
            while tokio::time::Instant::now() < until {
                tokio::time::sleep_until(until.min(tokio::time::Instant::now() + TICK_INTERVAL))
                    .await;
                target.tick().await;
            }
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    }

    async fn channel(&self) -> Result<tonic::transport::Channel, String> {
        // The URI is required by the HTTP/2 layer but never resolved: the
        // connector dials the control plane itself.
        let endpoint = Endpoint::from_static("http://control.local");
        let channel = match &self.control {
            Control::Socket(path) => {
                let path = path.clone();
                endpoint
                    .connect_with_connector(service_fn(move |_: Uri| {
                        let path = path.clone();
                        async move { UnixStream::connect(path).await.map(TokioIo::new) }
                    }))
                    .await
            }
            Control::Remote(r) => {
                let tls = pinned(r.fingerprint.read()?).map_err(|e| e.to_string())?;
                let addr = r.addr.clone();
                endpoint
                    .connect_with_connector(service_fn(move |_: Uri| {
                        let (tls, addr) = (tls.clone(), addr.clone());
                        async move {
                            tokio::time::timeout(DIAL_TIMEOUT, dial_tls(&tls, &addr))
                                .await
                                .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
                                .map(TokioIo::new)
                        }
                    }))
                    .await
            }
        };
        channel.map_err(|e| {
            // tonic's own message hides the cause, such as a fingerprint
            // mismatch.
            let mut msg = e.to_string();
            let mut src = std::error::Error::source(&e);
            while let Some(s) = src {
                let s_msg = s.to_string();
                if !msg.ends_with(&s_msg) {
                    msg = format!("{msg}: {s_msg}");
                }
                src = s.source();
            }
            msg
        })
    }

    async fn session<A: Apply>(&self, target: &mut A, log: &impl Fn(&str)) -> Result<(), Session> {
        let channel = self.channel().await.map_err(Session::before)?;
        // Snapshots with descriptor sets or many certificates pass tonic's
        // default of 4 MiB.
        let mut client =
            DistributionServiceClient::new(channel).max_decoding_message_size(usize::MAX);

        let (tx, rx) = mpsc::channel(4);
        let hello = SyncRequest {
            kind: Some(sync_request::Kind::Hello(Hello {
                node_id: self.node_id.clone(),
                proxy_version: self.version.clone(),
                active_revision: target.active_revision(),
                wasm_modules: target.wasm_modules(),
            })),
        };
        tx.send(hello).await.map_err(Session::before)?;
        let mut request = tonic::Request::new(ReceiverStream::new(rx));
        if let Control::Remote(r) = &self.control {
            let token = r.token.read().map_err(Session::before)?;
            let bearer = format!("Bearer {token}")
                .parse()
                .map_err(|_| Session::before("the node token is not a valid header value"))?;
            request.metadata_mut().insert("authorization", bearer);
        }
        let mut inbound = client
            .sync(request)
            .await
            .map_err(Session::before)?
            .into_inner();
        log("connected to control plane");

        let mut ticker = tokio::time::interval(STATS_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut tick = tokio::time::interval(TICK_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut tap = tokio::time::interval(TAP_INTERVAL);
        tap.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // A tap does not survive a reconnect: the control plane sends the
        // filter again if it is still wanted.
        target.tap(TapFilter::default());
        // The module being received, (sha256, bytes so far).
        let mut wasm: Option<(String, Vec<u8>)> = None;
        loop {
            let msg = tokio::select! {
                _ = tick.tick() => {
                    target.tick().await;
                    continue;
                }
                m = inbound.message() => match m {
                    Ok(Some(m)) => m,
                    Ok(None) => return Ok(()),
                    Err(e) => return Err(Session::after(e)),
                },
                _ = tap.tick() => {
                    if let Some(ev) = target.tap_events() {
                        let req = SyncRequest {
                            kind: Some(sync_request::Kind::TapEvents(ev)),
                        };
                        tx.send(req).await.map_err(Session::after)?;
                    }
                    continue;
                }
                _ = ticker.tick() => {
                    let req = SyncRequest {
                        kind: Some(sync_request::Kind::Stats(target.stats())),
                    };
                    tx.send(req).await.map_err(Session::after)?;
                    continue;
                }
            };
            let bytes = match msg.kind {
                Some(sync_response::Kind::SnapshotData(b)) => b,
                Some(sync_response::Kind::Challenges(c)) => {
                    target.challenges(c);
                    continue;
                }
                Some(sync_response::Kind::Tap(f)) => {
                    target.tap(f);
                    continue;
                }
                Some(sync_response::Kind::Workloads(w)) => {
                    target.workloads(w);
                    continue;
                }
                Some(sync_response::Kind::Discovered(d)) => {
                    target.discovered(d);
                    continue;
                }
                Some(sync_response::Kind::WasmChunk(c)) => {
                    let (sha, bytes) = match wasm.take() {
                        Some((sha, b)) if sha == c.sha256 && b.len() as u64 == c.offset => (sha, b),
                        _ if c.offset == 0 => (c.sha256, Vec::new()),
                        // A chunk out of order: the module is sent again
                        // after the next reconnect.
                        _ => continue,
                    };
                    let mut bytes = bytes;
                    bytes.extend_from_slice(&c.data);
                    if c.last {
                        if let Err(e) = target.store_wasm(&sha, &bytes) {
                            log(&format!("wasm module {sha}: {e}"));
                        }
                    } else {
                        wasm = Some((sha, bytes));
                    }
                    continue;
                }
                Some(sync_response::Kind::Purge(p)) => {
                    let done = target.purge(p).await;
                    let req = SyncRequest {
                        kind: Some(sync_request::Kind::PurgeDone(done)),
                    };
                    tx.send(req).await.map_err(Session::after)?;
                    continue;
                }
                // The deprecated embedded form cannot be verified.
                #[allow(deprecated)]
                Some(sync_response::Kind::Snapshot(_)) | None => continue,
            };
            let (revision, result) = match proxelo_snapshot::load(&bytes) {
                Err(e) => (0, Err(e.to_string())),
                Ok(snap) if !snap.hash.is_empty() && snap.hash == target.active_hash() => {
                    // Already serving it, typically the LKG after a restart.
                    (snap.revision, Ok(()))
                }
                Ok(snap) => {
                    let revision = snap.revision;
                    let r = target.apply(snap, &bytes);
                    match &r {
                        Ok(()) => log(&format!("applied revision {revision}")),
                        Err(e) => log(&format!("rejected revision {revision}: {e}")),
                    }
                    (revision, r)
                }
            };
            let ack = Ack {
                revision,
                applied: result.is_ok(),
                error: result.err().unwrap_or_default(),
            };
            let req = SyncRequest {
                kind: Some(sync_request::Kind::Ack(ack)),
            };
            tx.send(req).await.map_err(Session::after)?;
        }
    }
}

/// A TLS 1.3 connector that accepts exactly the certificate whose SHA-256
/// is `fingerprint`, and offers h2 as gRPC needs.
fn pinned(fingerprint: [u8; 32]) -> Result<SslConnector, openssl::error::ErrorStack> {
    let mut b = SslConnector::builder(SslMethod::tls_client())?;
    b.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    b.set_alpn_protos(b"\x02h2")?;
    b.set_verify_callback(SslVerifyMode::PEER, move |_, ctx| {
        // Only the leaf is pinned; the chain is not looked at.
        if ctx.error_depth() != 0 {
            return true;
        }
        ctx.current_cert()
            .and_then(|c| c.digest(openssl::hash::MessageDigest::sha256()).ok())
            .is_some_and(|d| *d == fingerprint)
    });
    Ok(b.build())
}

async fn dial_tls(
    tls: &SslConnector,
    addr: &str,
) -> std::io::Result<tokio_openssl::SslStream<TcpStream>> {
    let tcp = TcpStream::connect(addr).await?;
    tcp.set_nodelay(true)?;
    let host = addr.rsplit_once(':').map_or(addr, |(h, _)| h);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let mut cfg = tls.configure().map_err(std::io::Error::other)?;
    // The certificate is pinned, so its names do not matter.
    cfg.set_verify_hostname(false);
    let ssl = cfg.into_ssl(host).map_err(std::io::Error::other)?;
    let mut stream = tokio_openssl::SslStream::new(ssl, tcp).map_err(std::io::Error::other)?;
    std::pin::Pin::new(&mut stream)
        .connect()
        .await
        .map_err(|e| {
            let verify = stream.ssl().verify_result();
            if verify == openssl::x509::X509VerifyResult::OK {
                std::io::Error::other(e)
            } else {
                std::io::Error::other(format!(
                    "control plane certificate does not match --control-fingerprint ({verify})"
                ))
            }
        })?;
    Ok(stream)
}

/// Why a session ended, and whether the stream had been established.
struct Session {
    established: bool,
    error: String,
}

impl Session {
    fn before(e: impl std::fmt::Display) -> Self {
        Self {
            established: false,
            error: e.to_string(),
        }
    }

    fn after(e: impl std::fmt::Display) -> Self {
        Self {
            established: true,
            error: e.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Fingerprint, parse_fingerprint};

    #[test]
    fn token_file_is_read_each_time() {
        let path = std::env::temp_dir().join(format!("proxelo-token-{}", std::process::id()));
        std::fs::write(&path, "node_a.one\n").unwrap();
        let t = super::Token::File(path.clone());
        assert_eq!(t.read().unwrap(), "node_a.one");
        std::fs::write(&path, "node_b.two").unwrap();
        assert_eq!(t.read().unwrap(), "node_b.two");
        std::fs::write(&path, "nodot").unwrap();
        assert!(t.read().is_err());
        std::fs::remove_file(&path).unwrap();
        assert!(t.read().is_err());
        assert_eq!(super::Token::Fixed(" x.y ".into()).read().unwrap(), "x.y");
    }

    #[test]
    fn fingerprint_file_is_read_each_time() {
        let path = std::env::temp_dir().join(format!("proxelo-fp-{}", std::process::id()));
        let a = "155e65693a25f79d2e4276ec96e9781531dc8275f9e201b0acf1fb6e4012a6c9";
        let b = "255e65693a25f79d2e4276ec96e9781531dc8275f9e201b0acf1fb6e4012a6c9";
        let f = Fingerprint::File(path.clone());
        std::fs::write(&path, format!("{a}\n")).unwrap();
        assert_eq!(f.read().unwrap(), parse_fingerprint(a).unwrap());
        std::fs::write(&path, b).unwrap();
        assert_eq!(f.read().unwrap(), parse_fingerprint(b).unwrap());
        std::fs::write(&path, "zz").unwrap();
        assert!(f.read().is_err());
        std::fs::remove_file(&path).unwrap();
        assert!(f.read().is_err());
    }

    #[test]
    fn fingerprint_forms() {
        let hex = "155e65693a25f79d2e4276ec96e9781531dc8275f9e201b0acf1fb6e4012a6c9";
        let want = parse_fingerprint(hex).unwrap();
        assert_eq!(want[0], 0x15);
        assert_eq!(want[31], 0xc9);
        // Upper case and colon-separated, as openssl x509 -fingerprint prints.
        let colons: Vec<String> = hex
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap().to_uppercase())
            .collect();
        assert_eq!(parse_fingerprint(&colons.join(":")), Some(want));
        assert_eq!(parse_fingerprint(&hex[..62]), None);
        assert_eq!(parse_fingerprint(&format!("{}zz", &hex[..62])), None);
    }

    /// A control plane that takes the connection but never answers is given
    /// up on, so that the next attempt can reach its successor.
    #[tokio::test]
    async fn dial_gives_up() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = super::Client {
            control: super::Control::Remote(super::Remote {
                addr: l.local_addr().unwrap().to_string(),
                fingerprint: super::Fingerprint::Fixed([0; 32]),
                token: super::Token::Fixed("a.b".into()),
            }),
            node_id: "n".into(),
            version: "v".into(),
        };
        let started = std::time::Instant::now();
        let r = tokio::time::timeout(super::DIAL_TIMEOUT * 2, c.channel()).await;
        assert!(r.expect("no dial timeout").is_err());
        assert!(started.elapsed() >= super::DIAL_TIMEOUT);
    }
}
