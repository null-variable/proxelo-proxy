//! Istio's standard metrics (`istio_requests_total` and so on), written by
//! the sites and stream routes of a mesh waypoint.
//!
//! A series is found by its rendered labels, built in a buffer the thread
//! keeps: counting in a series that exists allocates nothing.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use proxelo_snapshot::{IstioMetrics, TargetAddr};

use crate::exchange::Exchange;

/// Istio's buckets, for milliseconds and bytes alike.
const BUCKETS: [f64; 19] = [
    0.5, 1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0, 30000.0,
    60000.0, 300000.0, 600000.0, 1800000.0, 3600000.0,
];

/// A series nothing was counted in for this long is forgotten: pods come and
/// go, and each has labels of its own.
const IDLE: Duration = Duration::from_secs(3600);

const COUNTERS: [&str; 5] = [
    "requests_total",
    "tcp_connections_opened_total",
    "tcp_connections_closed_total",
    "tcp_received_bytes_total",
    "tcp_sent_bytes_total",
];
const HISTOGRAMS: [&str; 3] = [
    "request_duration_milliseconds",
    "request_bytes",
    "response_bytes",
];

/// The pod behind an address.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Workload {
    pub name: String,
    pub namespace: String,
    pub app: String,
    pub version: String,
    pub canonical_name: String,
    pub canonical_revision: String,
    pub principal: String,
    pub cluster: String,
    /// "namespace/name" of the waypoint its own addresses are behind.
    pub waypoint: String,
}

static WORKLOADS: RwLock<Option<HashMap<IpAddr, Arc<Workload>>>> = RwLock::new(None);

/// Changes the known workloads: with `replace` those before are forgotten,
/// then `removed` go and `added` come.
pub fn set_workloads(
    replace: bool,
    added: impl IntoIterator<Item = (Vec<IpAddr>, Workload)>,
    removed: impl IntoIterator<Item = IpAddr>,
) {
    let mut guard = WORKLOADS.write().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(HashMap::new);
    if replace {
        map.clear();
    }
    for ip in removed {
        map.remove(&ip);
    }
    for (ips, w) in added {
        let w = Arc::new(w);
        for ip in ips {
            map.insert(ip, w.clone());
        }
    }
}

fn workload(ip: IpAddr) -> Option<Arc<Workload>> {
    let guard = WORKLOADS.read().unwrap_or_else(|e| e.into_inner());
    guard.as_ref()?.get(&ip.to_canonical()).cloned()
}

/// Whether `ip` is a workload's whose waypoint is `waypoint`.
pub(crate) fn bound(ip: IpAddr, waypoint: &str) -> bool {
    workload(ip).is_some_and(|w| w.waypoint == waypoint)
}

#[derive(Default)]
struct Histogram {
    buckets: [AtomicU64; BUCKETS.len()],
    count: AtomicU64,
    /// Thousandths.
    sum: AtomicU64,
}

impl Histogram {
    fn observe(&self, v: f64) {
        if let Some(i) = BUCKETS.iter().position(|&b| v <= b) {
            self.buckets[i].fetch_add(1, Ordering::Relaxed);
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum.fetch_add((v * 1000.0) as u64, Ordering::Relaxed);
    }
}

/// What was counted under one set of labels. A metric whose labels differ,
/// by an override, is in another one.
struct Series {
    counters: [AtomicU64; COUNTERS.len()],
    /// Bit i: COUNTERS[i] was counted, if only with 0 bytes.
    counted: AtomicU64,
    histograms: [Histogram; HISTOGRAMS.len()],
    used: Mutex<Instant>,
}

impl Series {
    fn new() -> Self {
        Self {
            counters: Default::default(),
            counted: AtomicU64::new(0),
            histograms: Default::default(),
            used: Mutex::new(Instant::now()),
        }
    }
}

static SERIES: RwLock<Option<HashMap<Box<str>, Arc<Series>>>> = RwLock::new(None);

fn series(labels: &str) -> Arc<Series> {
    {
        let guard = SERIES.read().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = guard.as_ref().and_then(|m| m.get(labels)) {
            return s.clone();
        }
    }
    let mut guard = SERIES.write().unwrap_or_else(|e| e.into_inner());
    guard
        .get_or_insert_with(HashMap::new)
        .entry(labels.into())
        .or_insert_with(|| Arc::new(Series::new()))
        .clone()
}

#[derive(Clone, Copy)]
enum Value {
    /// Index into COUNTERS, and what to add.
    Count(usize, u64),
    /// Index into HISTOGRAMS, and what was seen.
    Seen(usize, f64),
}

impl Value {
    fn metric(self) -> &'static str {
        match self {
            Value::Count(i, _) => COUNTERS[i],
            Value::Seen(i, _) => HISTOGRAMS[i],
        }
    }

    fn record(self, s: &Series) {
        match self {
            Value::Count(i, n) => {
                s.counters[i].fetch_add(n, Ordering::Relaxed);
                s.counted.fetch_or(1 << i, Ordering::Relaxed);
            }
            Value::Seen(i, v) => s.histograms[i].observe(v),
        }
    }
}

/// What the labels of a request or a connection say.
struct Facts<'a> {
    source: Option<&'a Workload>,
    source_principal: &'a str,
    destination: Option<&'a Workload>,
    protocol: &'a str,
    /// The status and the gRPC status; None for a connection.
    response: Option<(u16, Option<u32>)>,
    flags: &'a str,
}

fn escaped(out: &mut String, v: &str) {
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
}

/// Writes the labels `f` and `m` give, without those `skip` takes.
fn labels(out: &mut String, m: &IstioMetrics, f: &Facts<'_>, skip: impl Fn(&str) -> bool) {
    let or = |v: &'static str, s: &str, out: &mut String| {
        escaped(out, if s.is_empty() { v } else { s });
    };
    let mut put = |name: &str, write: &dyn Fn(&mut String)| {
        if skip(name) {
            return;
        }
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(name);
        out.push_str("=\"");
        write(out);
        out.push('"');
    };
    let none = Workload::default();
    let (s, d) = (f.source.unwrap_or(&none), f.destination.unwrap_or(&none));
    // A pod always has a revision; an unknown peer has none.
    let revision = |w: Option<&Workload>| if w.is_some() { "latest" } else { "unknown" };
    let (sr, dr) = (revision(f.source), revision(f.destination));
    put("reporter", &|o| o.push_str("waypoint"));
    put("source_workload", &|o| or("unknown", &s.name, o));
    put("source_canonical_service", &|o| {
        or("unknown", &s.canonical_name, o)
    });
    put("source_canonical_revision", &|o| {
        or(sr, &s.canonical_revision, o)
    });
    put("source_workload_namespace", &|o| {
        or("unknown", &s.namespace, o)
    });
    put("source_principal", &|o| {
        or("unknown", f.source_principal, o)
    });
    put("source_app", &|o| or("unknown", &s.app, o));
    put("source_version", &|o| or(sr, &s.version, o));
    put("source_cluster", &|o| or("unknown", &s.cluster, o));
    put("destination_workload", &|o| or("unknown", &d.name, o));
    put("destination_workload_namespace", &|o| {
        or("unknown", &d.namespace, o)
    });
    put("destination_principal", &|o| or("unknown", &d.principal, o));
    put("destination_app", &|o| or("unknown", &d.app, o));
    put("destination_version", &|o| or(dr, &d.version, o));
    put("destination_service", &|o| or("unknown", &m.service, o));
    put("destination_canonical_service", &|o| {
        or("unknown", &d.canonical_name, o)
    });
    put("destination_canonical_revision", &|o| {
        or(dr, &d.canonical_revision, o)
    });
    put("destination_service_name", &|o| {
        or("unknown", &m.service_name, o)
    });
    put("destination_service_namespace", &|o| {
        or("unknown", &m.service_namespace, o)
    });
    put("destination_cluster", &|o| or("unknown", &d.cluster, o));
    put("request_protocol", &|o| o.push_str(f.protocol));
    if let Some((code, grpc)) = f.response {
        put("response_code", &|o| _ = write!(o, "{code}"));
        put("grpc_response_status", &|o| {
            if let Some(g) = grpc {
                _ = write!(o, "{g}");
            }
        });
    }
    put("response_flags", &|o| or("-", f.flags, o));
    put("connection_security_policy", &|o| {
        o.push_str(if f.source_principal.is_empty() {
            "none"
        } else {
            "mutual_tls"
        });
    });
}

thread_local! {
    static KEY: RefCell<String> = const { RefCell::new(String::new()) };
}

fn record(x: &mut Exchange, m: &IstioMetrics, http: bool, values: &[Value]) {
    // The connection's own client: real_ip may have changed x.peer.
    let from = x.proxy.as_ref().map_or(x.conn_peer, |h| h.src);
    let source = workload(from.ip());
    let destination = match &x.sent.upstream_addr {
        Some(TargetAddr::Inet(a)) => workload(a.ip()),
        _ => None,
    };
    let identity = x.proxy.as_ref().and_then(|h| h.identity.clone());
    let grpc = http
        && x.request_header(b"content-type")
            .is_some_and(|v| v.starts_with(b"application/grpc"));
    let facts = Facts {
        source: source.as_deref(),
        source_principal: identity.as_deref().unwrap_or_default(),
        destination: destination.as_deref(),
        protocol: match (http, grpc) {
            (false, _) => "tcp",
            (true, true) => "grpc",
            (true, false) => "http",
        },
        response: http.then(|| {
            let status = x.sent.status;
            // Without a grpc-status Envoy tells it from the HTTP one.
            let of = || crate::local_reply::http_to_grpc(status);
            (
                status,
                grpc.then(|| x.grpc_status.flatten().unwrap_or_else(of)),
            )
        }),
        flags: x.failure.map_or("", |f| f.flag()),
    };
    let mut key = KEY.take();
    if m.overrides.is_empty() {
        key.clear();
        labels(&mut key, m, &facts, |_| false);
        let s = series(&key);
        values.iter().for_each(|v| v.record(&s));
        *s.used.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
        KEY.set(key);
        return;
    }
    let mut own = Vec::new();
    for v in values {
        let mine = || {
            let name = v.metric();
            m.overrides
                .iter()
                .filter(move |o| o.metric.is_empty() || &*o.metric == name)
        };
        // The last one that says so decides, as istiod merges them.
        if mine().next_back().is_some_and(|o| o.drop) {
            continue;
        }
        key.clear();
        labels(&mut key, m, &facts, |n| {
            mine().any(|o| {
                o.removed.iter().any(|r| &**r == n) || o.labels.iter().any(|(l, _)| &**l == n)
            })
        });
        let all: Vec<_> = mine().collect();
        for (i, o) in all.iter().enumerate() {
            for (name, value) in &o.labels {
                let later = &all[i + 1..];
                if later
                    .iter()
                    .any(|o| o.removed.contains(name) || o.labels.iter().any(|(l, _)| l == name))
                {
                    continue;
                }
                own.clear();
                crate::vars::expand_into(x, value, &mut own, None);
                if !key.is_empty() {
                    key.push(',');
                }
                key.push_str(name);
                key.push_str("=\"");
                let text = String::from_utf8_lossy(&own);
                escaped(&mut key, if text.is_empty() { "unknown" } else { &text });
                key.push('"');
            }
        }
        let s = series(&key);
        v.record(&s);
        *s.used.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }
    KEY.set(key);
}

/// Counts a finished request.
pub(crate) fn request(x: &mut Exchange, m: &IstioMetrics) {
    let values = [
        Value::Count(0, 1),
        Value::Seen(0, x.started.elapsed().as_secs_f64() * 1000.0),
        Value::Seen(1, (x.req.head_len as u64 + x.body_received) as f64),
        Value::Seen(2, x.sent.bytes as f64),
    ];
    record(x, m, true, &values);
}

/// Counts a connection that reached its upstream, or ended without.
pub(crate) fn opened(x: &mut Exchange, m: &IstioMetrics) {
    record(x, m, false, &[Value::Count(1, 1)]);
}

/// Counts a connection that ended, with its bytes from and to the client.
pub(crate) fn closed(x: &mut Exchange, m: &IstioMetrics, received: u64, sent: u64) {
    let values = [
        Value::Count(2, 1),
        Value::Count(3, received),
        Value::Count(4, sent),
    ];
    record(x, m, false, &values);
}

/// Writes every series, and forgets the idle ones.
pub(crate) fn render(out: &mut String) {
    let mut guard = SERIES.write().unwrap_or_else(|e| e.into_inner());
    let Some(map) = guard.as_mut() else {
        return;
    };
    map.retain(|_, s| s.used.lock().unwrap_or_else(|e| e.into_inner()).elapsed() < IDLE);
    let mut all: Vec<_> = map.iter().map(|(k, s)| (k.clone(), s.clone())).collect();
    drop(guard);
    all.sort_by(|a, b| a.0.cmp(&b.0));
    for (i, name) in COUNTERS.iter().enumerate() {
        let mut typed = false;
        for (labels, s) in &all {
            if s.counted.load(Ordering::Relaxed) & (1 << i) == 0 {
                continue;
            }
            if !std::mem::replace(&mut typed, true) {
                let _ = writeln!(out, "# TYPE istio_{name} counter");
            }
            let n = s.counters[i].load(Ordering::Relaxed);
            let _ = writeln!(out, "istio_{name}{{{labels}}} {n}");
        }
    }
    for (i, name) in HISTOGRAMS.iter().enumerate() {
        let mut typed = false;
        for (labels, s) in &all {
            let h = &s.histograms[i];
            let count = h.count.load(Ordering::Relaxed);
            if count == 0 {
                continue;
            }
            if !std::mem::replace(&mut typed, true) {
                let _ = writeln!(out, "# TYPE istio_{name} histogram");
            }
            let comma = if labels.is_empty() { "" } else { "," };
            let mut cum = 0;
            for (b, n) in BUCKETS.iter().zip(&h.buckets) {
                cum += n.load(Ordering::Relaxed);
                let _ = writeln!(
                    out,
                    "istio_{name}_bucket{{{labels}{comma}le=\"{b}\"}} {cum}"
                );
            }
            let _ = writeln!(
                out,
                "istio_{name}_bucket{{{labels}{comma}le=\"+Inf\"}} {count}"
            );
            let sum = h.sum.load(Ordering::Relaxed) as f64 / 1000.0;
            let _ = writeln!(out, "istio_{name}_sum{{{labels}}} {sum}");
            let _ = writeln!(out, "istio_{name}_count{{{labels}}} {count}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The labels of Istio's own waypoint 1.32.2 for the same request.
    #[test]
    fn labels_as_istio() {
        let m = IstioMetrics {
            service: "who.istiocmp.svc.cluster.local".into(),
            service_name: "who".into(),
            service_namespace: "istiocmp".into(),
            overrides: Box::default(),
        };
        let pod = |name: &str, version: &str| Workload {
            name: name.into(),
            namespace: "istiocmp".into(),
            app: name.into(),
            version: version.into(),
            canonical_name: name.into(),
            canonical_revision: version.into(),
            principal: "spiffe://cluster.local/ns/istiocmp/sa/default".into(),
            cluster: "Kubernetes".into(),
            waypoint: String::new(),
        };
        let (client, who) = (pod("client", "v1"), pod("who", ""));
        let mut f = Facts {
            source: Some(&client),
            source_principal: "spiffe://cluster.local/ns/istiocmp/sa/default",
            destination: Some(&who),
            protocol: "http",
            response: Some((200, None)),
            flags: "",
        };
        let mut out = String::new();
        labels(&mut out, &m, &f, |_| false);
        assert_eq!(
            out,
            r#"reporter="waypoint",source_workload="client",source_canonical_service="client",source_canonical_revision="v1",source_workload_namespace="istiocmp",source_principal="spiffe://cluster.local/ns/istiocmp/sa/default",source_app="client",source_version="v1",source_cluster="Kubernetes",destination_workload="who",destination_workload_namespace="istiocmp",destination_principal="spiffe://cluster.local/ns/istiocmp/sa/default",destination_app="who",destination_version="latest",destination_service="who.istiocmp.svc.cluster.local",destination_canonical_service="who",destination_canonical_revision="latest",destination_service_name="who",destination_service_namespace="istiocmp",destination_cluster="Kubernetes",request_protocol="http",response_code="200",grpc_response_status="",response_flags="-",connection_security_policy="mutual_tls""#
        );
        // A connection has no response, and a removed label is gone.
        f.response = None;
        f.protocol = "tcp";
        out.clear();
        labels(&mut out, &m, &f, |n| n == "source_principal");
        assert!(
            out.contains(r#"request_protocol="tcp",response_flags="-""#),
            "{out}"
        );
        assert!(!out.contains("source_principal"), "{out}");
    }

    #[test]
    fn values_are_escaped() {
        let mut out = String::new();
        escaped(&mut out, "a\"b\\c\nd");
        assert_eq!(out, r#"a\"b\\c\nd"#);
    }
}
