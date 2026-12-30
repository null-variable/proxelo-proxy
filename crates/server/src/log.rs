//! Access logs. Lines are formatted on the request
//! task into a reused buffer and handed to one writer thread per process, so
//! a slow disk never blocks a worker. When the queue is full the line is
//! dropped and counted, nginx's behaviour under a stuck buffer being to
//! block, which a proxy serving traffic should not.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use proxelo_snapshot::AccessLog;

use crate::exchange::Exchange;
use crate::metrics;
use crate::vars::{Escape, expand_into};

/// Lines waiting for the writer thread.
const QUEUE: usize = 64 * 1024;

/// How a log's file is written: nginx access_log buffer=, flush= and gzip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Mode {
    buffer: usize,
    flush: Option<Duration>,
    gzip: u32,
}

impl Mode {
    fn of(l: &AccessLog) -> Self {
        Self {
            buffer: l.buffer,
            flush: l.flush,
            gzip: l.gzip,
        }
    }
}

enum Msg {
    Line {
        path: Arc<str>,
        mode: Mode,
        bytes: Vec<u8>,
    },
    /// Writes the buffers and closes the files, to be opened again.
    Reopen,
    /// Writes the buffers, then answers.
    Flush(SyncSender<()>),
}

/// Whether the writer thread was started, so exit only flushes if so.
static STARTED: AtomicBool = AtomicBool::new(false);

static WRITER: LazyLock<SyncSender<Msg>> = LazyLock::new(|| {
    let (tx, rx) = sync_channel::<Msg>(QUEUE);
    STARTED.store(true, Ordering::Release);
    std::thread::Builder::new()
        .name("access-log".into())
        .spawn(move || serve(&rx))
        .expect("spawn access log thread");
    tx
});

fn serve(rx: &Receiver<Msg>) {
    let mut w = Writer::default();
    loop {
        let msg = match w.next_deadline() {
            Some(at) => match rx.recv_timeout(at.saturating_duration_since(Instant::now())) {
                Ok(m) => m,
                Err(RecvTimeoutError::Timeout) => {
                    w.expire(Instant::now());
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => break,
            },
            None => match rx.recv() {
                Ok(m) => m,
                Err(_) => break,
            },
        };
        // Everything queued meanwhile goes too, so unbuffered lines that
        // arrived together are written together: one write and one wakeup
        // for many lines when requests come faster than the disk takes them.
        let now = Instant::now();
        let mut next = Some(msg);
        while let Some(msg) = next.take().or_else(|| rx.try_recv().ok()) {
            match msg {
                Msg::Line { path, mode, bytes } => {
                    w.line(&path, mode, &bytes, now);
                    RECYCLE
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(bytes);
                }
                Msg::Reopen => {
                    w.flush_all();
                    w.close();
                }
                Msg::Flush(done) => {
                    w.flush_all();
                    let _ = done.send(());
                }
            }
        }
        w.write_unbuffered();
    }
    w.flush_all();
}

/// One log destination and its buffer.
#[derive(Default)]
struct Out {
    file: Option<File>,
    mode: Mode,
    buf: Vec<u8>,
    /// When the buffer must be written (flush=), set by its first line.
    deadline: Option<Instant>,
    /// Lines of an unbuffered log taken from the queue, written once it is
    /// empty.
    queued: Vec<u8>,
}

/// The writer thread's state: what each path has buffered.
#[derive(Default)]
struct Writer {
    outs: HashMap<Arc<str>, Out>,
}

impl Writer {
    fn line(&mut self, path: &Arc<str>, mode: Mode, bytes: &[u8], now: Instant) {
        let out = self.outs.entry(path.clone()).or_default();
        if out.mode != mode {
            // A new snapshot changed how this file is written.
            out.flush(path);
            out.mode = mode;
        }
        if mode.buffer == 0 {
            out.queued.extend_from_slice(bytes);
            return;
        }
        // As nginx: a line that does not fit writes the buffer first; one
        // larger than the whole buffer is written on its own.
        if bytes.len() > mode.buffer - out.buf.len() {
            out.flush(path);
        }
        if bytes.len() <= mode.buffer - out.buf.len() {
            if out.buf.is_empty() {
                out.deadline = mode.flush.map(|d| now + d);
                // Open the file now, as nginx has it open, so a rotation
                // writes these lines to the file they were logged for.
                out.open(path);
            }
            out.buf.extend_from_slice(bytes);
        } else {
            out.write(path, bytes);
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.outs.values().filter_map(|o| o.deadline).min()
    }

    /// Writes the buffers whose flush time has come.
    fn expire(&mut self, now: Instant) {
        for (path, out) in &mut self.outs {
            if out.deadline.is_some_and(|d| d <= now) {
                out.flush(path);
            }
        }
    }

    fn flush_all(&mut self) {
        for (path, out) in &mut self.outs {
            out.flush(path);
        }
    }

    /// Writes the unbuffered logs' lines taken from the queue.
    fn write_unbuffered(&mut self) {
        for (path, out) in &mut self.outs {
            out.write_queued(path);
        }
    }

    fn close(&mut self) {
        for out in self.outs.values_mut() {
            out.file = None;
        }
    }
}

impl Out {
    fn write_queued(&mut self, path: &str) {
        if self.queued.is_empty() {
            return;
        }
        let queued = std::mem::take(&mut self.queued);
        self.write(path, &queued);
        self.queued = queued;
        self.queued.clear();
    }

    /// Writes what is queued and buffered, in that order.
    fn flush(&mut self, path: &str) {
        self.write_queued(path);
        self.deadline = None;
        if self.buf.is_empty() {
            return;
        }
        let buf = std::mem::take(&mut self.buf);
        self.write(path, &buf);
        self.buf = buf;
        self.buf.clear();
    }

    /// Writes `bytes`, as one gzip member when the mode compresses.
    fn write(&mut self, path: &str, bytes: &[u8]) {
        let gz;
        let bytes = if self.mode.gzip > 0 {
            let mut e = flate2::write::GzEncoder::new(
                Vec::with_capacity(bytes.len() / 4 + 32),
                crate::compress::gzip_level(self.mode.gzip),
            );
            let _ = e.write_all(bytes);
            gz = e.finish().unwrap_or_default();
            &gz[..]
        } else {
            bytes
        };
        let _ = match path {
            "stdout" => std::io::stdout().write_all(bytes),
            "stderr" => std::io::stderr().write_all(bytes),
            _ => match self.open(path) {
                Some(f) => f.write_all(bytes),
                None => return,
            },
        };
    }

    /// The file at `path`, opened for appending if it is not yet.
    fn open(&mut self, path: &str) -> Option<&mut File> {
        if path == "stdout" || path == "stderr" {
            return None;
        }
        if self.file.is_none() {
            match OpenOptions::new().create(true).append(true).open(path) {
                Ok(f) => self.file = Some(f),
                Err(e) => eprintln!("access log {path}: {e}"),
            }
        }
        self.file.as_mut()
    }
}

/// Line buffers returned by the writer, reused by requests.
static RECYCLE: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

/// Paths of the current snapshot's logs, so a line carries an `Arc` instead
/// of a copy of the path.
pub(crate) struct Logs {
    paths: Box<[Arc<str>]>,
}

impl Logs {
    pub fn new(logs: &[AccessLog]) -> Self {
        Self {
            paths: logs.iter().map(|l| Arc::from(&*l.path)).collect(),
        }
    }
}

/// Reopens log files, for rotation (SIGUSR1 in nginx). Buffered lines are
/// written to the old files first.
pub fn reopen() {
    let _ = WRITER.try_send(Msg::Reopen);
}

/// Writes buffered lines, as nginx does when it exits; waits at most
/// `limit`. Nothing when no request was logged.
pub fn flush(limit: Duration) {
    if !STARTED.load(Ordering::Acquire) {
        return;
    }
    let (tx, rx) = sync_channel(1);
    if WRITER.send(Msg::Flush(tx)).is_ok() {
        let _ = rx.recv_timeout(limit);
    }
}

/// Writes the lines of a request whose connection switched protocols.
pub(crate) fn upgraded(x: &mut Exchange) {
    let Some(active) = x.active.clone() else {
        return;
    };
    for n in 0..x.event_logs.len() {
        let i = x.event_logs[n].0;
        if active.rt.access_logs[i as usize].on_upgrade {
            write(&active.logs, &active.rt.access_logs, i, x, "upgrade");
        }
    }
}

/// Runs `work`, a part of the request, and writes the periodic lines due
/// meanwhile.
pub(crate) async fn during<F: Future>(x: &mut Exchange, work: F) -> F::Output {
    if x.event_logs.iter().all(|l| l.1.is_none()) {
        return work.await;
    }
    tokio::pin!(work);
    loop {
        let due = x.event_logs.iter().filter_map(|l| l.1).min();
        let Some(due) = due else {
            return work.await;
        };
        tokio::select! {
            biased;
            out = &mut work => return out,
            () = tokio::time::sleep_until(due) => {}
        }
        let Some(active) = x.active.clone() else {
            return work.await;
        };
        let now = tokio::time::Instant::now();
        for n in 0..x.event_logs.len() {
            let (i, at) = x.event_logs[n];
            if at.is_some_and(|t| t <= now) {
                let every = active.rt.access_logs[i as usize].interval;
                x.event_logs[n].1 = every.map(|t| now + t);
                write(&active.logs, &active.rt.access_logs, i, x, "periodic");
            }
        }
    }
}

/// Writes the access log line of a request; `event` is why, as in
/// proxelo.expr.v1.Response.
pub(crate) fn write(
    logs: &Logs,
    cfg: &[AccessLog],
    index: u32,
    x: &mut Exchange,
    event: &'static str,
) {
    let Some(log) = cfg.get(index as usize) else {
        return;
    };
    if let Some(e) = &log.expr
        && !e.eval_response(x, &x.answer(x.sent.status, event))
    {
        return;
    }
    if let Some(c) = &log.condition {
        crate::vars::expand(x, c);
        if x.tmpl.is_empty() || x.tmpl == b"0" {
            return;
        }
    }
    let mut bytes = RECYCLE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .pop()
        .unwrap_or_default();
    bytes.clear();
    expand_into(
        x,
        &log.format,
        &mut bytes,
        match () {
            _ if log.escape_json => Some(Escape::Json),
            _ if log.escape_none => Some(Escape::None),
            _ => Some(Escape::Default),
        },
    );
    bytes.push(b'\n');
    match WRITER.try_send(Msg::Line {
        path: logs.paths[index as usize].clone(),
        mode: Mode::of(log),
        bytes,
    }) {
        Ok(()) => {}
        Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => metrics::log_dropped(),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::{Mode, Writer};
    use crate::vars::{Escape, escape};

    fn file(name: &str) -> (Arc<str>, std::path::PathBuf) {
        let p = std::env::temp_dir().join(format!("proxelo-log-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        (Arc::from(p.to_str().unwrap()), p)
    }

    #[test]
    fn buffer_flush_and_overflow() {
        let (path, p) = file("buf");
        let read = || std::fs::read(&p).unwrap_or_default();
        let mode = Mode {
            buffer: 10,
            flush: Some(Duration::from_secs(1)),
            gzip: 0,
        };
        let mut w = Writer::default();
        let t0 = Instant::now();
        w.line(&path, mode, b"aaaa\n", t0);
        w.line(&path, mode, b"bbbb\n", t0 + Duration::from_millis(500));
        assert_eq!(read(), b"", "buffered");
        // The deadline is set by the first line, not the last.
        assert_eq!(w.next_deadline(), Some(t0 + Duration::from_secs(1)));
        // The next line does not fit: the buffer is written first.
        w.line(&path, mode, b"cc\n", t0);
        assert_eq!(read(), b"aaaa\nbbbb\n");
        w.expire(t0 + Duration::from_millis(999));
        assert_eq!(read(), b"aaaa\nbbbb\n");
        w.expire(t0 + Duration::from_secs(1));
        assert_eq!(read(), b"aaaa\nbbbb\ncc\n");
        assert_eq!(w.next_deadline(), None);
        // A line larger than the buffer is written on its own.
        w.line(&path, mode, b"0123456789AB\n", t0);
        assert_eq!(read(), b"aaaa\nbbbb\ncc\n0123456789AB\n");
        // Unbuffered: once the queue is drained; a mode change writes what
        // was buffered.
        w.line(&path, mode, b"dd\n", t0);
        w.line(&path, Mode::default(), b"ee\n", t0);
        w.line(&path, Mode::default(), b"ff\n", t0);
        assert_eq!(read(), b"aaaa\nbbbb\ncc\n0123456789AB\ndd\n");
        w.write_unbuffered();
        assert_eq!(read(), b"aaaa\nbbbb\ncc\n0123456789AB\ndd\nee\nff\n");
        let _ = std::fs::remove_file(&p);
    }

    /// Lines buffered before a rotation go to the file they were logged
    /// for, as nginx writes its buffer to the open file before reopening.
    #[test]
    fn rotation_keeps_buffered_lines_in_old_file() {
        let (path, p) = file("rot");
        let old = p.with_extension("old");
        let mode = Mode {
            buffer: 64,
            flush: None,
            gzip: 0,
        };
        let mut w = Writer::default();
        w.line(&path, mode, b"one\n", Instant::now());
        std::fs::rename(&p, &old).unwrap();
        w.flush_all();
        w.close();
        w.line(&path, mode, b"two\n", Instant::now());
        w.flush_all();
        assert_eq!(std::fs::read(&old).unwrap(), b"one\n");
        assert_eq!(std::fs::read(&p).unwrap(), b"two\n");
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&old);
    }

    #[test]
    fn gzip_members() {
        let (path, p) = file("gz");
        let mode = Mode {
            buffer: 64,
            flush: None,
            gzip: 1,
        };
        let mut w = Writer::default();
        let now = Instant::now();
        w.line(&path, mode, b"one\n", now);
        w.line(&path, mode, b"two\n", now);
        assert!(std::fs::read(&p).unwrap_or_default().is_empty());
        w.flush_all();
        w.line(&path, mode, b"three\n", now);
        w.close();
        w.flush_all();
        let raw = std::fs::read(&p).unwrap();
        // Two members, read back as one stream, as zcat does.
        assert_eq!(raw.windows(2).filter(|x| x == &[0x1f, 0x8b]).count(), 2);
        let mut out = String::new();
        flate2::read::MultiGzDecoder::new(&raw[..])
            .read_to_string(&mut out)
            .unwrap();
        assert_eq!(out, "one\ntwo\nthree\n");
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn escapes() {
        let mut b = b"ok a\"b\x01\xc3\xa9".to_vec();
        escape(&mut b, 3, Escape::Default);
        assert_eq!(b, b"ok a\\x22b\\x01\\xC3\\xA9");
        let mut b = b"a\"b\\\n\xc3\xa9".to_vec();
        escape(&mut b, 0, Escape::Json);
        assert_eq!(b, b"a\\\"b\\\\\\n\xc3\xa9");
        let mut b = b"a\"b\x01".to_vec();
        escape(&mut b, 0, Escape::None);
        assert_eq!(b, b"a\"b\x01");
    }
}
