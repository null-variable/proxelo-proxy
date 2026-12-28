//! proxy-wasm plugins on the bytes of an L4 session, as Envoy's network
//! filters: the client's bytes pass them in order, the upstream's in reverse.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use proxelo_snapshot::WasmPhase;
use tokio::sync::{Mutex, Notify};

use super::{Failed, Plugin, Session, Stream, u64_le};
use crate::exchange::Exchange;
use crate::upstream::State;

/// Bytes a plugin may hold back in one direction.
const HELD_MAX: usize = 1024 * 1024;

/// proxy-wasm PeerType.
const LOCAL: i32 = 1;
const REMOTE: i32 = 2;

/// Where bytes go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Way {
    Up = 0,
    Down = 1,
}

impl Way {
    fn other(self) -> Self {
        match self {
            Way::Up => Way::Down,
            Way::Down => Way::Up,
        }
    }
}

/// What a plugin decided about the bytes it was shown.
enum Flow {
    Pass,
    Hold,
    Close,
}

impl Session {
    fn bytes(&mut self, way: Way) -> &mut Vec<u8> {
        let st = self.stream();
        match way {
            Way::Up => &mut st.downstream,
            Way::Down => &mut st.upstream,
        }
    }

    /// Ends a callback that returned `action`: while the plugin holds the
    /// bytes, waits for the calls it made.
    async fn flow(&mut self, way: Way, action: Result<i32, Failed>) -> Result<Flow, Failed> {
        let paused = action? != 0;
        loop {
            self.start_calls();
            let st = self.stream();
            if st.closed {
                return Ok(Flow::Close);
            }
            if std::mem::take(&mut st.continued[way as usize]) || !paused {
                return Ok(Flow::Pass);
            }
            if !self.next_answer().await? {
                return Ok(Flow::Hold);
            }
        }
    }
}

/// The plugins of one session.
#[derive(Default)]
pub(crate) struct Chain {
    /// `None`: failed, and lets everything pass.
    sessions: Vec<Option<Session>>,
    /// There is a connection to the upstream.
    pub connected: bool,
    /// The side that ended first.
    ended: Option<Way>,
}

impl Chain {
    pub(crate) fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Shows the connection to the plugins of `phases`. `Err` is the status
    /// it is closed with.
    pub(crate) async fn open(
        &mut self,
        plugins: &[Arc<Plugin>],
        phases: &[WasmPhase],
        x: &Exchange,
        name: &[u8],
        upstreams: &[Arc<State>],
    ) -> Result<(), u16> {
        for p in plugins.iter().filter(|p| phases.contains(&p.filter.phase)) {
            let stream = Stream {
                properties: properties(x, name),
                ..Stream::default()
            };
            let opened = async {
                let mut s = p.open(stream, upstreams)?;
                let r = s.call(|vm, id| match &vm.ex.new_connection {
                    Some(f) => f.call(&mut vm.store, id as i32),
                    None => Ok(0),
                });
                let flow = s.flow(Way::Up, r).await?;
                Ok((s, flow))
            };
            match opened.await {
                Ok((s, flow)) => {
                    self.sessions.push(Some(s));
                    // One still held goes on with the client's first bytes.
                    if matches!(flow, Flow::Close) {
                        return Err(403);
                    }
                }
                Err(Failed(e)) => {
                    eprintln!("{e}");
                    if !p.fail_open {
                        return Err(500);
                    }
                }
            }
        }
        Ok(())
    }

    /// Hands `bytes` to the plugins and returns what goes on. Without bytes
    /// or `end`, returns what plugins let go since. `Err` closes the session.
    async fn data(&mut self, way: Way, bytes: &[u8], end: bool) -> Result<Vec<u8>, ()> {
        if end {
            self.ended.get_or_insert(way);
        }
        let n = self.sessions.len();
        let mut data = bytes.to_vec();
        for k in 0..n {
            let i = match way {
                Way::Up => k,
                Way::Down => n - 1 - k,
            };
            let Some(s) = &mut self.sessions[i] else {
                continue;
            };
            if s.vm.is_none() {
                return Err(());
            }
            let go = std::mem::take(&mut s.stream().continued[way as usize]);
            if data.is_empty() && !end {
                if go {
                    data = std::mem::take(s.bytes(way));
                }
                continue;
            }
            let buf = s.bytes(way);
            buf.append(&mut data);
            let len = buf.len() as i32;
            let kept = buf.clone();
            let other_held = !s.bytes(way.other()).is_empty();
            let r = s.call(|vm, id| {
                let f = match way {
                    Way::Up => &vm.ex.downstream_data,
                    Way::Down => &vm.ex.upstream_data,
                };
                match f {
                    Some(f) => f.call(&mut vm.store, (id as i32, len, i32::from(end))),
                    None => Ok(0),
                }
            });
            match s.flow(way, r).await {
                Ok(Flow::Pass) => data = std::mem::take(s.bytes(way)),
                Ok(Flow::Hold) if s.bytes(way).len() <= HELD_MAX => return Ok(Vec::new()),
                Ok(Flow::Hold) => {
                    eprintln!("wasm {}: holds too many bytes", s.plugin.name);
                    return Err(());
                }
                Ok(Flow::Close) => return Err(()),
                Err(Failed(e)) => {
                    eprintln!("{e}");
                    // What it held the other way is lost with the instance.
                    if !s.fail_open() || other_held {
                        return Err(());
                    }
                    data = kept;
                    self.sessions[i] = None;
                }
            }
        }
        Ok(data)
    }

    /// Whether a plugin let go of bytes it held on their way `way`.
    fn released(&mut self, way: Way) -> bool {
        self.sessions.iter_mut().flatten().any(|s| {
            s.vm.is_some() && s.stream().continued[way as usize] && !s.bytes(way).is_empty()
        })
    }
}

impl Drop for Chain {
    fn drop(&mut self) {
        let ended = self.ended;
        let peer = |way| if ended == Some(way) { REMOTE } else { LOCAL };
        for mut s in self.sessions.drain(..).flatten() {
            let Some(vm) = &s.vm else { continue };
            let (down, up) = (vm.ex.downstream_close.clone(), vm.ex.upstream_close.clone());
            if let Some(f) = down {
                let _ = s.call(|vm, id| {
                    f.call(&mut vm.store, (id as i32, peer(Way::Up)))
                        .map(|()| 0)
                });
            }
            if let Some(f) = up.filter(|_| self.connected) {
                let _ = s.call(|vm, id| {
                    f.call(&mut vm.store, (id as i32, peer(Way::Down)))
                        .map(|()| 0)
                });
            }
            if s.vm.is_some() {
                s.finish();
            }
        }
    }
}

/// A chain both directions of a relay use.
pub(crate) struct Tap {
    chain: Mutex<Chain>,
    wake: [Notify; 2],
    /// Bytes that came, by where they go: plugins may change how many leave.
    came: [AtomicU64; 2],
}

impl Tap {
    pub(crate) fn new(chain: Chain) -> Self {
        Self {
            chain: Mutex::new(chain),
            wake: Default::default(),
            came: Default::default(),
        }
    }

    /// See [`Chain::data`].
    pub(crate) async fn data(&self, way: Way, bytes: &[u8], end: bool) -> Result<Vec<u8>, ()> {
        let mut c = self.chain.lock().await;
        let r = c.data(way, bytes, end).await;
        if c.released(way.other()) {
            self.wake[way.other() as usize].notify_one();
        }
        r
    }

    /// Waits until the other direction's plugins let go of bytes on `way`.
    pub(crate) async fn woken(&self, way: Way) {
        self.wake[way as usize].notified().await;
    }

    pub(crate) fn count(&self, way: Way, n: usize) {
        self.came[way as usize].fetch_add(n as u64, Relaxed);
    }

    pub(crate) fn came(&self, way: Way) -> u64 {
        self.came[way as usize].load(Relaxed)
    }
}

/// The properties of a connection, as Envoy names them.
fn properties(x: &Exchange, name: &[u8]) -> HashMap<Vec<u8>, Vec<u8>> {
    let to = x.proxy.as_ref().map_or(x.local, |h| h.dst);
    let mut p = HashMap::from([
        (b"source\0address".to_vec(), x.peer.to_string().into_bytes()),
        (b"source\0port".to_vec(), u64_le(x.peer.port().into())),
        (
            b"destination\0address".to_vec(),
            to.to_string().into_bytes(),
        ),
        (b"destination\0port".to_vec(), u64_le(to.port().into())),
    ]);
    if !name.is_empty() {
        p.insert(b"connection\0requested_server_name".to_vec(), name.to_vec());
    }
    p
}
