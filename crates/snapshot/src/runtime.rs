//! The runtime form of a snapshot: lookup structures the request path reads
//! without parsing, hashing strings into new allocations or resolving names.

pub use proxelo_api::snapshot::v1::header_value::When as HeaderWhen;
use std::collections::HashMap;
use std::fmt;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use foldhash::fast::FixedState;
use openssl::pkey::{PKey, Private};
use openssl::x509::X509;
use pcre2::bytes::{CaptureLocations, Regex, RegexBuilder};
use proxelo_api::snapshot::v1::{
    self as ir, NextUpstream, action, error_page, host_match, least_time, listener_tls, path_match,
    post_action, rewrite, rewrite_if, try_files, upstream,
};

use crate::access::{
    self, Access, Bandwidth, BandwidthZone, ConnZone, RateZone, RealIp, SharedBandwidth,
};
use crate::cache::{self, Cache, CacheZone};
use crate::compression::{self, Compression};
use crate::cond::{Cond, Facts};
use crate::filters::{self, Filters, Mirror};
use crate::http::{Http, RequestHead};
use crate::lookup::{self, Lookup};
use crate::template::Template;

type Map<V> = HashMap<Box<[u8]>, V, FixedState>;

/// A loaded snapshot. Indexes match the IR arrays it was built from.
#[derive(Debug)]
pub struct Runtime {
    pub revision: u64,
    pub listeners: Box<[Listener]>,
    pub sites: Box<[Site]>,
    pub upstreams: Box<[Upstream]>,
    pub certificates: Box<[Certificate]>,
    pub access_logs: Box<[AccessLog]>,
    pub tracers: Box<[Tracer]>,
    pub rate_zones: Box<[RateZone]>,
    pub conn_zones: Box<[ConnZone]>,
    pub bandwidth_zones: Box<[BandwidthZone]>,
    pub admission_zones: Box<[access::AdmissionZone]>,
    pub streams: Box<[Stream]>,
    pub mails: Box<[crate::Mail]>,
    /// Variables of map, geo and split_clients, by `Part::Lookup` index.
    pub lookups: Arc<[Lookup]>,
    /// Compression settings of routes and sites, by their index.
    pub compressions: Arc<[Compression]>,
    pub cache_zones: Box<[CacheZone]>,
    pub wasm_modules: Box<[crate::wasm::WasmModule]>,
}

/// A parsed certificate chain and its private key.
#[derive(Debug)]
pub struct Certificate {
    pub id: Box<str>,
    /// Leaf first.
    pub chain: Box<[X509]>,
    pub key: PKey<Private>,
    /// DER OCSP response to staple; empty: none.
    pub ocsp: Box<[u8]>,
}

impl Certificate {
    /// Parses PEM and checks that the key belongs to the leaf. An encrypted
    /// key is opened with the first of `passwords` that works, as nginx
    /// ssl_password_file.
    pub fn parse(
        id: &str,
        chain_pem: &[u8],
        key_pem: &[u8],
        passwords: &[String],
    ) -> Result<Self, String> {
        let chain = X509::stack_from_pem(chain_pem).map_err(|e| format!("chain: {e}"))?;
        if chain.is_empty() {
            return Err("chain: no certificate".into());
        }
        let key = private_key(key_pem, passwords)?;
        let public = chain[0].public_key().map_err(|e| format!("chain: {e}"))?;
        if !public.public_eq(&key) {
            return Err("key does not match the certificate".into());
        }
        Ok(Self {
            id: id.into(),
            chain: chain.into(),
            key,
            ocsp: Box::default(),
        })
    }
}

/// The key in `pem`, decrypted with the first of `passwords` that opens it.
fn private_key(pem: &[u8], passwords: &[String]) -> Result<PKey<Private>, String> {
    if passwords.is_empty() {
        return PKey::private_key_from_pem(pem).map_err(|e| format!("key: {e}"));
    }
    let mut last = None;
    for p in passwords {
        match PKey::private_key_from_pem_passphrase(pem, p.as_bytes()) {
            Ok(k) => return Ok(k),
            Err(e) => last = Some(e),
        }
    }
    Err(format!(
        "key: no password opens it: {}",
        last.map(|e| e.to_string()).unwrap_or_default()
    ))
}

/// One OpenSSL SSL_CONF_cmd (nginx ssl_conf_command).
pub type ConfCommand = (Box<str>, Box<str>);

fn conf_commands(list: &[ir::ConfCommand]) -> Box<[ConfCommand]> {
    list.iter()
        .map(|c| (c.name.as_str().into(), c.value.as_str().into()))
        .collect()
}

#[derive(Debug)]
pub struct AccessLog {
    /// "stdout", "stderr" or an absolute path.
    pub path: Box<str>,
    pub format: Template,
    pub escape_json: bool,
    /// Values as they are (log_format escape=none).
    pub escape_none: bool,
    /// A request this expands to "" or "0" for is not logged (access_log
    /// if=).
    pub condition: Option<Template>,
    /// A request this is not true for is not logged.
    pub expr: Option<crate::cond::Expr>,
    /// Lines collect in a buffer of this many bytes per file (access_log
    /// buffer=); zero: written one by one.
    pub buffer: usize,
    /// How long a buffered line waits at most (access_log flush=).
    pub flush: Option<Duration>,
    /// Each write is one gzip member at this level (access_log gzip); zero:
    /// plain.
    pub gzip: u32,
    /// Also a line when the request arrives.
    pub on_request: bool,
    /// Also a line when the connection switched protocols.
    pub on_upgrade: bool,
    /// Also a line this often while the request runs.
    pub interval: Option<Duration>,
}

/// OpenTelemetry span export over OTLP/HTTP JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tracer {
    pub endpoint: crate::Url,
    pub service_name: Box<str>,
    /// New traces recorded, in basis points.
    pub sample: u32,
    /// Header name and value for the collector.
    pub headers: Box<[(Box<str>, Box<str>)]>,
    pub queue_size: usize,
    pub flush: Duration,
    /// Added to every span.
    pub attributes: Box<[SpanAttribute]>,
    /// Requests keep the trace headers they came with.
    pub no_propagation: bool,
    /// Requests recorded at most, in basis points.
    pub overall: u32,
    /// Requests with X-Client-Trace-Id recorded for it, in basis points.
    pub client: u32,
    /// Bytes of the path a span keeps.
    pub max_path: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpanAttribute {
    pub name: Box<str>,
    pub value: Template,
    /// For an empty value; when empty too, the attribute is left out.
    pub default: Box<str>,
}

fn tracer(t: &ir::Tracer, at: &str, names: &[Box<str>]) -> Result<Tracer, BuildError> {
    let bad = |field: &str, error: String| BuildError::Field {
        field: format!("{at}.{field}"),
        error,
    };
    if t.sample_basis_points > 10_000 {
        return Err(bad("sample_basis_points", "must be at most 10000".into()));
    }
    let share = |field: &str, v: Option<u32>, unset: u32| match v.unwrap_or(unset) {
        v if v > 10_000 => Err(bad(field, "must be at most 10000".into())),
        v => Ok(v),
    };
    Ok(Tracer {
        endpoint: crate::Url::parse(&t.endpoint).map_err(|e| bad("endpoint", e))?,
        service_name: if t.service_name.is_empty() {
            "proxelo".into()
        } else {
            t.service_name.as_str().into()
        },
        sample: t.sample_basis_points,
        headers: t
            .headers
            .iter()
            .map(|h| (h.name.as_str().into(), h.value.as_str().into()))
            .collect(),
        queue_size: if t.queue_size == 0 {
            2048
        } else {
            t.queue_size as usize
        },
        flush: ms(t.flush_ms, Duration::from_secs(5)),
        no_propagation: t.no_propagation,
        overall: share("overall_basis_points", t.overall_basis_points, 10_000)?,
        client: share("client_basis_points", t.client_basis_points, 0)?,
        max_path: if t.max_path == 0 {
            usize::MAX
        } else {
            t.max_path as usize
        },
        attributes: t
            .attributes
            .iter()
            .enumerate()
            .map(|(i, a)| {
                Ok(SpanAttribute {
                    name: a.name.as_str().into(),
                    value: Template::parse_in(&a.value, names)
                        .map_err(|e| bad(&format!("attributes[{i}].value"), e))?,
                    default: a.default.as_str().into(),
                })
            })
            .collect::<Result<_, _>>()?,
    })
}

/// TLS settings of a listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerTls {
    /// 0x0301 (TLS 1.0) to 0x0304 (TLS 1.3).
    pub min_version: u16,
    pub max_version: u16,
    pub ciphers: Box<str>,
    /// Empty: OpenSSL's.
    pub ciphersuites: Box<str>,
    pub prefer_server_ciphers: bool,
    /// Empty: OpenSSL's.
    pub groups: Box<str>,
    pub session_tickets: bool,
    /// Zero: no session ID cache.
    pub session_cache_size: u32,
    /// PEM; empty: none.
    pub dh_params: Box<str>,
    pub client_auth: Option<ClientAuth>,
    pub default_certificate: Option<u32>,
    /// ssl_session_timeout.
    pub session_timeout: Duration,
    /// 48 or 80 bytes each; the first encrypts. Empty: OpenSSL's key.
    pub ticket_keys: Box<[Box<[u8]>]>,
    /// Applied last, in order (ssl_conf_command).
    pub conf_commands: Box<[ConfCommand]>,
    /// ssl_certificate_compression.
    pub certificate_compression: bool,
    /// ssl_stapling for certificates without an OCSP response.
    pub stapling: Option<Stapling>,
    /// ssl_early_data.
    pub early_data: bool,
    /// ssl_ech_file contents, PEM; the first gives the retry configurations.
    pub ech_keys: Box<[Box<str>]>,
    /// ssl_session_cache shared:NAME; empty: a cache per listener.
    pub session_cache_name: Box<str>,
    /// Lowercase names served apart from each other: exact, `*.name` or ""
    /// for every other name.
    pub separate_names: Box<[Box<str>]>,
}

impl ListenerTls {
    /// Whether `host` belongs to another of the separate names than the
    /// connection's `sni` does. `host` must be lowercase with any port and
    /// trailing dot removed, `sni` lowercase.
    pub fn misdirected(&self, sni: &[u8], host: &[u8]) -> bool {
        if self.separate_names.is_empty() || sni.is_empty() {
            return false;
        }
        let sni = sni.strip_suffix(b".").unwrap_or(sni);
        match self.separate_name(host) {
            Some(n) => self.separate_name(sni) != Some(n),
            // Nothing here serves the host: that is a 404.
            None => false,
        }
    }

    /// The most specific separate name covering `host`.
    fn separate_name(&self, host: &[u8]) -> Option<usize> {
        let rank = |name: &str| match name.strip_prefix('*') {
            _ if name.is_empty() => Some(0),
            Some(suffix) => (host.len() > suffix.len() && host.ends_with(suffix.as_bytes()))
                .then_some(name.len()),
            None => (name.as_bytes() == host).then_some(usize::MAX),
        };
        let names = self.separate_names.iter().enumerate();
        names
            .filter_map(|(i, n)| Some((rank(n)?, i)))
            .max()
            .map(|(_, i)| i)
    }
}

/// ssl_stapling: fetch OCSP responses to staple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stapling {
    /// Host, port and path of an http:// responder (ssl_stapling_responder);
    /// None: the certificate's.
    pub responder: Option<OcspResponder>,
    /// ssl_stapling_verify.
    pub verify: bool,
    /// PEM CA certificates for the issuer and verification.
    pub trusted: Box<str>,
}

/// An http:// OCSP responder URL, split.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcspResponder {
    /// The host as written, with the port when one was given: the Host header.
    pub host: Box<str>,
    /// The host and port to connect to.
    pub addr: Box<str>,
    /// "/" when the URL has no path.
    pub path: Box<str>,
}

impl OcspResponder {
    /// Parses an http:// URL as nginx does for OCSP responders: port 80
    /// unless given, path "/" unless given.
    pub fn parse(url: &str) -> Result<Self, &'static str> {
        let rest = url
            .get(..7)
            .filter(|p| p.eq_ignore_ascii_case("http://"))
            .map(|_| &url[7..])
            .ok_or("invalid URL prefix, want http://")?;
        let (host, path) = rest.find('/').map_or((rest, "/"), |i| rest.split_at(i));
        if host.is_empty() {
            return Err("no host");
        }
        // A bracketed IPv6 address carries its own colons.
        let has_port = host.rfind(':').is_some_and(|i| !host[i..].contains(']'));
        let addr = if has_port {
            host.to_owned()
        } else {
            format!("{host}:80")
        };
        Ok(Self {
            host: host.into(),
            addr: addr.into(),
            path: path.into(),
        })
    }
}

/// ssl_ocsp: client certificates checked with OCSP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientOcsp {
    /// Only the client certificate (ssl_ocsp leaf).
    pub leaf: bool,
    /// ssl_ocsp_responder; None: each certificate's.
    pub responder: Option<OcspResponder>,
    /// ssl_ocsp_cache zone name; empty: no cache.
    pub cache: Box<str>,
    pub cache_size: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuthMode {
    Require,
    Optional,
    OptionalNoCa,
}

/// ssl_verify_client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAuth {
    pub mode: ClientAuthMode,
    /// PEM CA certificates, named in the certificate request.
    pub ca: Box<str>,
    /// PEM CA certificates that verify too but are not named.
    pub trusted: Box<str>,
    pub depth: u32,
    /// PEM CRLs; empty: none.
    pub crl: Box<str>,
    pub ocsp: Option<ClientOcsp>,
    /// Fail the handshake instead of answering 400.
    pub reject: bool,
}

/// proxy_ssl_* settings of an upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamTls {
    /// Empty: the upstream's host, else the target address.
    pub server_name: Box<str>,
    pub sni: bool,
    pub verify: bool,
    /// PEM; empty: the system's trust store.
    pub ca: Box<str>,
    pub depth: u32,
    pub certificate: Option<u32>,
    pub min_version: u16,
    pub max_version: u16,
    pub ciphers: Box<str>,
    pub ciphersuites: Box<str>,
    /// PEM CRLs; empty: none.
    pub crl: Box<str>,
    /// Resume each target's last session (proxy_ssl_session_reuse).
    pub session_reuse: bool,
    /// ALPN wire format, length-prefixed names (stream proxy_ssl_alpn);
    /// empty: none.
    pub alpn: Box<[u8]>,
    /// Applied last, in order (proxy_ssl_conf_command).
    pub conf_commands: Box<[ConfCommand]>,
    /// Subject alternative names of which the certificate must have one, in
    /// place of `server_name`; both empty: `server_name` is checked.
    pub verify_dns_names: Box<[Box<str>]>,
    pub verify_uris: Box<[Box<str>]>,
}

fn tls_version(v: listener_tls::Version, default: u16) -> u16 {
    match v {
        listener_tls::Version::Tls10 => 0x0301,
        listener_tls::Version::Tls11 => 0x0302,
        listener_tls::Version::Tls12 => 0x0303,
        listener_tls::Version::Tls13 => 0x0304,
        listener_tls::Version::Unspecified => default,
    }
}

/// ALPN protocol names in the wire format: each with its length byte.
fn alpn_wire(names: &[String], at: &str) -> Result<Box<[u8]>, BuildError> {
    if let Some(p) = names.iter().find(|p| p.is_empty() || p.len() > 255) {
        return Err(BuildError::Field {
            field: format!("{at}.alpn"),
            error: format!("{p:?} must have 1 to 255 bytes"),
        });
    }
    Ok(names
        .iter()
        .flat_map(|p| std::iter::once(p.len() as u8).chain(p.bytes()))
        .collect())
}

fn upstream_tls(t: &ir::UpstreamTls, at: &str) -> Result<UpstreamTls, BuildError> {
    let alpn = alpn_wire(&t.alpn, at)?;
    Ok(UpstreamTls {
        server_name: t.server_name.as_str().into(),
        sni: t.sni,
        verify_dns_names: t
            .verify_dns_names
            .iter()
            .map(|n| n.to_ascii_lowercase().into())
            .collect(),
        verify_uris: t.verify_uris.iter().map(|u| u.as_str().into()).collect(),
        verify: t.verify,
        ca: t.ca.as_str().into(),
        depth: t.depth.max(1),
        certificate: t.certificate,
        min_version: tls_version(t.min_version(), 0x0303),
        max_version: tls_version(t.max_version(), 0x0304),
        ciphers: if t.ciphers.is_empty() {
            "DEFAULT".into()
        } else {
            t.ciphers.as_str().into()
        },
        ciphersuites: t.ciphersuites.as_str().into(),
        crl: t.crl.as_str().into(),
        session_reuse: !t.no_session_reuse,
        alpn,
        conf_commands: conf_commands(&t.conf_commands),
    })
}

fn trailers(list: Box<[HeaderValue]>) -> Option<Arc<[HeaderValue]>> {
    (!list.is_empty()).then(|| list.into())
}

/// Changes to a header list: remove, then set, then add.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct HeaderOps {
    pub set: Box<[HeaderValue]>,
    pub add: Box<[HeaderValue]>,
    /// Lowercase names.
    pub remove: Box<[Box<[u8]>]>,
}

impl HeaderOps {
    pub fn is_empty(&self) -> bool {
        self.set.is_empty() && self.add.is_empty() && self.remove.is_empty()
    }

    /// Whether the original header `name` is dropped: removed or replaced.
    pub fn drops(&self, name: &[u8]) -> bool {
        self.remove.iter().any(|r| r.eq_ignore_ascii_case(name))
            || self.set.iter().any(|h| h.name.eq_ignore_ascii_case(name))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct HeaderValue {
    pub name: Box<[u8]>,
    pub value: Template,
    pub always: bool,
    pub when: HeaderWhen,
}

impl HeaderValue {
    /// Whether it is sent, given whether the original message has a header
    /// of its name.
    pub fn applies(&self, has: impl FnOnce() -> bool) -> bool {
        match self.when {
            HeaderWhen::Unspecified => true,
            HeaderWhen::Absent => !has(),
            HeaderWhen::Present => has(),
        }
    }
}

#[derive(Debug)]
pub struct Listener {
    pub id: Box<str>,
    /// Every address the configured host:port resolved to.
    pub addrs: Box<[SocketAddr]>,
    pub reuse_port: bool,
    pub backlog: u32,
    /// Socket options set on accepted connections and the listening socket.
    pub socket: SocketOpts,
    /// Connections start with a PROXY protocol header.
    pub proxy_protocol: bool,
    pub tls: Option<ListenerTls>,
    pub http2: bool,
    /// http2_max_concurrent_streams.
    pub h2_streams: u32,
    /// HTTP/3 over QUIC on the same addresses (UDP).
    pub http3: bool,
    /// How QUIC runs on them.
    pub quic: Quic,
    /// How request heads are read on this listener.
    pub head: RequestHead,
    /// Index into `streams` of the TLS passthrough stream: a connection
    /// whose SNI name one of its routes matches goes to it untouched.
    pub passthrough: Option<u32>,
    /// Index into `streams` of the one that serves connections by their
    /// PROXY protocol destination.
    pub destination_stream: Option<u32>,
    /// "namespace/name" of the waypoint this is; empty for none.
    pub waypoint: String,
    /// Index into `sites` of the one for HTTP to the addresses of the
    /// waypoint's workloads.
    pub workload_site: Option<u32>,
    /// Index into `streams` of the one for everything else to them.
    pub workload_stream: Option<u32>,
    /// Sites by the PROXY protocol destination they serve.
    destinations: HashMap<SocketAddr, Destination>,
    /// Those of address blocks, the narrowest first.
    blocks: Vec<(Block, Destination)>,
    hosts: Hosts,
    /// The site answering requests whose host matches no site. nginx uses the
    /// first server of a listen socket when none is marked default.
    default_site: Option<u32>,
}

/// A site's name as nginx's first server_name, for $server_name, $host
/// without a request host and server_name_in_redirect: as written, except
/// that ".example.com" is "example.com" and a regex keeps its "~".
fn server_name(h: &ir::HostMatch) -> Box<[u8]> {
    match h.kind() {
        host_match::Kind::Regex => format!("~{}", h.value).into_bytes().into(),
        _ => h
            .value
            .strip_prefix('.')
            .unwrap_or(&h.value)
            .as_bytes()
            .into(),
    }
}

/// QUIC settings of an HTTP/3 listener (nginx ngx_http_v3_module).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quic {
    /// Also take hq-interop: HTTP/1.x and 0.9 requests, one per stream.
    pub hq: bool,
    /// Flow control credit per stream (http3_stream_buffer_size).
    pub stream_buffer: u64,
    /// Validate addresses with a Retry packet first (quic_retry).
    pub retry: bool,
    /// Segmentation offload (quic_gso).
    pub gso: bool,
    /// The secret tokens derive from (quic_host_key); empty: random.
    pub host_key: Box<[u8]>,
}

impl Quic {
    pub(crate) fn build(q: Option<&ir::Quic>) -> Self {
        let q = q.cloned().unwrap_or_default();
        Self {
            hq: q.hq,
            // nginx's default.
            stream_buffer: if q.stream_buffer_size == 0 {
                64 * 1024
            } else {
                q.stream_buffer_size
            },
            retry: q.retry,
            gso: q.gso,
            host_key: q.host_key.into(),
        }
    }
}

/// Options of a listening socket and the connections it accepts (nginx
/// listen so_keepalive, ipv6only, fastopen, deferred and multipath).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SocketOpts {
    /// `Some(false)` turns SO_KEEPALIVE off; `None` keeps the system's.
    pub keepalive: Option<bool>,
    /// TCP_KEEPIDLE, TCP_KEEPINTVL and TCP_KEEPCNT; `None` keeps the
    /// system's.
    pub keep_idle: Option<Duration>,
    pub keep_interval: Option<Duration>,
    pub keep_count: Option<u32>,
    /// An IPv6 wildcard also accepts IPv4 (ipv6only=off).
    pub dual_stack: bool,
    /// listen rcvbuf= and sndbuf=, set on the listening socket.
    pub buffers: Buffers,
    /// TCP Fast Open queue length; 0: off.
    pub fast_open: u32,
    /// Linux TCP_DEFER_ACCEPT.
    pub deferred: bool,
    /// Linux Multipath TCP.
    pub multipath: bool,
}

impl SocketOpts {
    pub(crate) fn build(
        k: Option<&ir::SoKeepalive>,
        dual_stack: bool,
        b: Option<&ir::SocketBuffers>,
        (fast_open, deferred, multipath): (u32, bool, bool),
    ) -> Self {
        let secs = |s: u32| (s != 0).then(|| Duration::from_secs(u64::from(s)));
        SocketOpts {
            keepalive: k.map(|k| k.on),
            keep_idle: k.and_then(|k| secs(k.idle_s)),
            keep_interval: k.and_then(|k| secs(k.interval_s)),
            keep_count: k.and_then(|k| (k.count != 0).then_some(k.count)),
            dual_stack,
            buffers: Buffers::build(b),
            fast_open,
            deferred,
            multipath,
        }
    }
}

/// SO_RCVBUF and SO_SNDBUF of a socket; 0 keeps the system's.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Buffers {
    pub rcvbuf: u32,
    pub sndbuf: u32,
}

impl Buffers {
    fn build(b: Option<&ir::SocketBuffers>) -> Self {
        b.map_or_else(Buffers::default, |b| Buffers {
            rcvbuf: b.rcvbuf,
            sndbuf: b.sndbuf,
        })
    }

    pub fn is_empty(&self) -> bool {
        *self == Buffers::default()
    }
}

/// The addresses and the port of a PROXY protocol destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Block {
    net: crate::access::Cidr,
    port: u16,
}

impl Block {
    /// `ip:port` or `ip/bits:port`, IPv6 addresses in brackets.
    fn parse(s: &str) -> Result<Self, String> {
        if let Ok(a) = s.parse::<SocketAddr>() {
            let net = crate::access::Cidr::parse(&a.ip().to_string())?;
            return Ok(Self {
                net,
                port: a.port(),
            });
        }
        let bad = || format!("{s:?} is not ip:port or ip/bits:port");
        let (net, port) = s.rsplit_once(':').ok_or_else(bad)?;
        let (ip, bits) = net.split_once('/').ok_or_else(bad)?;
        let v6 = ip.strip_prefix('[').and_then(|i| i.strip_suffix(']'));
        if v6.is_none() && ip.contains(':') {
            return Err(bad());
        }
        Ok(Self {
            net: crate::access::Cidr::parse(&format!("{}/{bits}", v6.unwrap_or(ip)))?,
            port: port.parse().map_err(|_| bad())?,
        })
    }

    fn contains(&self, to: SocketAddr) -> bool {
        self.port == to.port() && self.net.contains(to.ip())
    }

    /// The one address it is, if it is one.
    fn single(&self) -> Option<SocketAddr> {
        let ip = self.net.addr();
        let max = if ip.is_ipv4() { 32 } else { 128 };
        (self.net.bits() == max).then(|| SocketAddr::new(ip, self.port))
    }
}

/// The sites of one PROXY protocol destination.
#[derive(Debug, Default)]
struct Destination {
    /// For clients of a namespace.
    namespaces: HashMap<Box<str>, u32>,
    /// For every other client.
    any: Option<u32>,
}

/// The server names of one listener, in nginx server_name lookup order.
#[derive(Debug, Default)]
struct Hosts {
    exact: Map<u32>,
    /// `*.name` and `.name`, keyed by `name`: match any name under it.
    head: Map<u32>,
    /// `.name`, keyed by `name`: also matches `name` itself.
    head_self: Map<u32>,
    /// `name.*`, keyed by `name`.
    tail: Map<u32>,
    /// Regex names in snapshot order. Shared by every listener of a site.
    regex: Vec<(Arc<Pattern>, u32)>,
}

/// PCRE2 match steps one regex may take per subject. Sane patterns on request
/// paths and hosts stay far below it; catastrophic backtracking hits it in
/// well under a millisecond.
pub const MATCH_LIMIT: u32 = 100_000;

/// A compiled PCRE2 pattern and its source, for errors and debugging.
pub struct Pattern {
    source: Box<str>,
    re: Regex,
    /// Match data for capturing matches, reused so a warm request does not
    /// allocate. One entry per concurrent match at most.
    locs: Mutex<Vec<CaptureLocations>>,
}

impl fmt::Debug for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Pattern({:?})", self.source)
    }
}

impl Pattern {
    /// Compiles like nginx: PCRE2 with JIT where the platform has it, bytes
    /// rather than UTF-8 unless the pattern asks for `(*UTF)`.
    ///
    /// A match that needs more than [`MATCH_LIMIT`] steps fails instead of
    /// running on (ReDoS). PCRE2 takes the lower of this limit
    /// and one the pattern sets itself.
    pub(crate) fn new(source: &str, caseless: bool) -> Result<Self, String> {
        let re = RegexBuilder::new()
            .caseless(caseless)
            .jit_if_available(true)
            .build(&format!("(*LIMIT_MATCH={MATCH_LIMIT}){source}"))
            .map_err(|e| e.to_string())?;
        Ok(Self {
            source: source.into(),
            re,
            locs: Mutex::default(),
        })
    }

    /// Compiles a pattern met while serving, such as an SSI `if` regex.
    pub fn compile(source: &str) -> Result<Self, String> {
        Self::new(source, false)
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    /// Group names by index, `None` for unnamed groups and group 0.
    pub fn names(&self) -> &[Option<String>] {
        self.re.capture_names()
    }

    pub fn is_match(&self, subject: &[u8]) -> Result<bool, MatchError> {
        self.re.is_match(subject).map_err(|_| MatchError)
    }

    /// Matches `subject` and, on a match, replaces `caps` with its groups.
    pub fn captures(&self, subject: &[u8], caps: &mut Captures) -> Result<bool, MatchError> {
        let pooled = self.locs.lock().unwrap_or_else(|e| e.into_inner()).pop();
        let mut locs = pooled.unwrap_or_else(|| self.re.capture_locations());
        let r = self.re.captures_read(&mut locs, subject);
        if let Ok(Some(_)) = r {
            caps.subject.clear();
            caps.subject.extend_from_slice(subject);
            caps.spans.clear();
            caps.spans
                .extend((0..locs.len()).map(|i| locs.get(i).unwrap_or((usize::MAX, 0))));
        }
        self.locs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(locs);
        r.map(|m| m.is_some()).map_err(|_| MatchError)
    }
}

/// Groups of the last regex that matched, for `$0`..`$9` (nginx keeps the
/// captures of the last successful match of a request).
#[derive(Debug, Default)]
pub struct Captures {
    subject: Vec<u8>,
    spans: Vec<(usize, usize)>,
}

impl Captures {
    pub fn clear(&mut self) {
        self.subject.clear();
        self.spans.clear();
    }

    /// How many groups the last match had, group 0 included.
    pub fn len(&self) -> usize {
        self.spans.len()
    }

    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    /// Group `i`, or `None` when it does not exist or did not take part.
    pub fn get(&self, i: usize) -> Option<&[u8]> {
        let &(s, e) = self.spans.get(i)?;
        (s != usize::MAX).then(|| &self.subject[s..e])
    }
}

/// A regex failed to run, for example by hitting the PCRE2 match limit. nginx
/// answers 500 in this case rather than treating it as no match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchError;

/// Routes sharing one path match: those with conditions in definition order,
/// then the first one without.
type Group = Box<[u32]>;

#[derive(Debug)]
struct Prefix {
    path: Box<[u8]>,
    routes: Group,
    /// `^~`: when this is the longest match, regex routes are not checked.
    priority: bool,
}

/// The routes of one nesting level (nginx locations of one block).
#[derive(Debug, Default)]
struct Level {
    exact: Map<Group>,
    /// Prefix and priority prefix routes, longest first.
    prefixes: Box<[Prefix]>,
    /// Regex routes in definition order.
    regex: Box<[(Pattern, u32)]>,
}

/// The Proxy-Status header (RFC 9209) of responses to failed requests.
#[derive(Debug)]
pub struct ProxyStatus {
    pub name: Box<[u8]>,
    pub details: bool,
    /// Envoy's response flags at the end of the details.
    pub flags: bool,
    /// Answer with the status the RFC recommends for the error.
    pub recommended_status: bool,
}

/// Changes to the responses the proxy makes itself (Envoy
/// local_reply_config).
#[derive(Debug)]
pub struct LocalReplies {
    /// The first that matches applies.
    pub mappers: Box<[LocalReplyMapper]>,
    /// For responses whose mapper has no format of its own.
    pub format: Option<LocalReplyFormat>,
    /// Over what those left: the first that matches makes a new response.
    pub custom: Box<[LocalReplyMapper]>,
}

#[derive(Debug)]
pub struct LocalReplyMapper {
    pub expr: crate::cond::Expr,
    pub status: Option<u16>,
    pub body: Option<Box<[u8]>>,
    pub format: Option<LocalReplyFormat>,
    pub headers: HeaderOps,
}

#[derive(Debug)]
pub struct LocalReplyFormat {
    pub text: Template,
    pub escape_json: bool,
    /// Unset values are empty instead of "-".
    pub omit_empty: bool,
    pub content_type: Box<[u8]>,
}

#[derive(Debug)]
pub struct Site {
    pub id: Box<str>,
    /// Indexes into [`Runtime::conn_zones`]; a connection to one of the
    /// site's destinations counts as one.
    pub conn_limits: Box<[u32]>,
    /// Indexes into [`Runtime::rate_zones`]; such a connection is a request.
    pub conn_rate_limits: Box<[u32]>,
    /// Every one must let such a connection pass.
    pub conn_authorizations: Box<[crate::cond::Authorization]>,
    /// Indexes into [`Runtime::access_logs`]; such a connection is a line.
    pub conn_access_logs: Box<[u32]>,
    pub istio_metrics: Option<crate::istio::IstioMetrics>,
    /// In place of the listener's.
    pub head: Option<RequestHead>,
    pub local_replies: Option<Arc<LocalReplies>>,
    pub proxy_status: Option<Arc<ProxyStatus>>,
    /// Failed requests get Envoy's 503 in place of 502 or 504.
    pub envoy_failure_status: bool,
    /// The top-level routes, one level per tier, lowest tier first.
    tiers: Box<[Level]>,
    /// Every route: the tree in pre-order, then the named routes. Route
    /// numbers index this.
    pub routes: Box<[Route]>,
    pub rewrites: Box<[Rewrite]>,
    pub ret: Option<Return>,
    pub error_pages: Box<[ErrorPage]>,
    /// Listener indexes.
    pub listeners: Box<[u32]>,
    pub certificates: Box<[u32]>,
    pub redirect_https: bool,
    pub response_headers: HeaderOps,
    /// add_trailer; `None` without any.
    pub response_trailers: Option<Arc<[HeaderValue]>>,
    pub access_log: Option<u32>,
    /// Written besides `access_log` or the route's.
    pub more_access_logs: Box<[u32]>,
    /// Index into `Runtime::tracers` for requests without a route.
    pub tracer: Option<u32>,
    pub real_ip: Option<RealIp>,
    /// Index into `Runtime::compressions` for responses without a route.
    pub compression: Option<u32>,
    pub filters: Option<Arc<Filters>>,
    /// Core settings of responses made before a route is chosen.
    pub http: Arc<Http>,
    /// nginx's first server_name, for $server_name, $host without a Host
    /// and server_name_in_redirect: `.name` as `name`, a regex as `~re`.
    /// Empty for a site with none.
    pub server_name: Box<[u8]>,
    /// ssl_reject_handshake: TLS handshakes for this site fail.
    pub reject_handshake: bool,
    /// client_body_early_read: the body is read before the site's
    /// rewrites when any expands to neither empty nor "0".
    pub early_read: Box<[Template]>,
    /// Services asked in order before the rewrites and the route.
    pub forward_auths: Box<[access::ForwardAuth]>,
    /// For requests that end outside any route.
    pub post_action: Option<PostAction>,
    /// A route tunnels, so CONNECT is accepted (nginx allow_connect);
    /// otherwise it is answered 405 before any route.
    pub allow_connect: bool,
}

#[derive(Debug)]
pub struct Route {
    pub id: Box<str>,
    pub cond: Option<Cond>,
    pub action: Action,
    pub rewrites: Box<[Rewrite]>,
    pub error_pages: Box<[ErrorPage]>,
    pub response_headers: HeaderOps,
    /// add_trailer; `None` without any.
    pub response_trailers: Option<Arc<[HeaderValue]>>,
    pub request_headers: HeaderOps,
    pub access_log: Option<u32>,
    /// Index into `Runtime::tracers`.
    pub tracer: Option<u32>,
    pub access: Access,
    pub bandwidth: Option<Bandwidth>,
    pub shared_bandwidths: Box<[SharedBandwidth]>,
    /// Index into `Runtime::admission_zones`.
    pub admission: Option<u32>,
    pub decompressors: Box<[crate::Decompressor]>,
    /// Index into `Runtime::compressions`.
    pub compression: Option<u32>,
    pub cache: Option<Box<Cache>>,
    pub filters: Option<Arc<Filters>>,
    /// Reached only by internal redirects and subrequests.
    pub internal: bool,
    pub post_action: Option<PostAction>,
    pub mirror: Option<Box<Mirror>>,
    pub fault: Option<Fault>,
    pub cors: Option<Box<crate::cors::Cors>>,
    /// Upstream request and response edits of the route's action.
    pub edits: Option<Box<crate::ProxyEdits>>,
    /// Core settings of this route's requests.
    pub http: Arc<Http>,
    children: Option<Level>,
}

#[derive(Debug)]
pub enum Action {
    Static {
        /// Root directory as bytes, without a trailing slash.
        root: Box<[u8]>,
        index: Box<[Box<[u8]>]>,
        try_files: Option<TryFiles>,
        /// The content handlers besides the file itself.
        handlers: Box<StaticHandlers>,
        /// nginx alias in a regex location: the root, expanded per request
        /// with the location's captures. It names the file itself.
        root_template: Option<Template>,
    },
    Proxy(Proxy),
    Return(Return),
    /// FastCGI, uwsgi or SCGI.
    Gateway(Box<Gateway>),
    Memcached(Memcached),
    Grpc(Proxy),
    /// nginx tunnel_pass: CONNECT relayed to the upstream.
    Tunnel(Proxy),
    /// nginx stub_status.
    StubStatus,
    /// nginx empty_gif.
    EmptyGif,
}

/// How a gateway frames the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayProtocol {
    FastCgi,
    Uwsgi,
    Scgi,
}

#[derive(Debug)]
pub struct Gateway {
    pub protocol: GatewayProtocol,
    pub proxy: Proxy,
    pub params: Box<[GatewayParam]>,
    pub pass_request_headers: bool,
    pub document_root: Box<[u8]>,
    pub index: Box<[u8]>,
    pub split_path_info: Option<Pattern>,
    /// FastCGI: stderr holding one of these before the response head ends
    /// fails the attempt (nginx fastcgi_catch_stderr).
    pub catch_stderr: Box<[Box<[u8]>]>,
    /// uwsgi: bytes after the parameters, before the body (uwsgi_string).
    pub uwsgi_string: Box<[u8]>,
}

#[derive(Debug)]
pub struct GatewayParam {
    pub name: Box<[u8]>,
    pub value: Template,
    pub if_not_empty: bool,
}

#[derive(Debug)]
pub struct Memcached {
    pub proxy: Proxy,
    /// `None`: `$uri`.
    pub key: Option<Template>,
    /// Flags sharing a bit with this mark a gzipped value; 0: none.
    pub gzip_flag: u32,
}

#[derive(Debug, Clone)]
pub struct Proxy {
    pub upstream: u32,
    pub connect_timeout: Duration,
    pub send_timeout: Duration,
    pub read_timeout: Duration,
    pub next: NextOn,
    /// Zero: no limit.
    pub tries: u32,
    /// An upstream status of 300 or more with an error page of the route
    /// gets the page (nginx proxy_intercept_errors).
    pub intercept: bool,
    /// Upstream bytes read per second for one request. Zero: no limit.
    pub limit_rate: u64,
    /// No other target after this long since the first (nginx
    /// proxy_next_upstream_timeout).
    pub next_timeout: Option<Duration>,
    /// Each try's whole response, from sending the request.
    pub response_timeout: Option<Duration>,
    /// The whole request across tries, from its arrival.
    pub request_timeout: Option<Duration>,
    /// Wait before a retry: the first and the longest; `None`: none.
    pub backoff: Option<(Duration, Duration)>,
    /// Hedging: a second try after this long without a response head.
    pub hedge: Option<Duration>,
    pub socket_keepalive: bool,
    /// proxy_socket_rcvbuf and proxy_socket_sndbuf.
    pub socket: Buffers,
    pub force_ranges: bool,
    pub ignore_client_abort: bool,
    /// The request body streams with the client's framing.
    pub stream_body: bool,
    /// proxy_buffering off.
    pub unbuffered: bool,
    /// proxy_pass_trailers.
    pub pass_trailers: bool,
    /// gRPC-Web requests are translated (grpc actions).
    pub grpc_web: bool,
    /// HTTP requests with JSON are answered from gRPC methods (grpc
    /// actions).
    pub transcoder: Option<Arc<crate::Transcoder>>,
    /// gRPC calls over HTTP/1.x are answered in one piece (grpc actions).
    pub http1_bridge: Option<proxelo_api::snapshot::v1::GrpcHttp1Bridge>,
    /// proxy_pass with variables: the expanded host[:port][/uri]; the
    /// upstream is dynamic.
    pub target: Option<Arc<Template>>,
}

/// proxy_next_upstream conditions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NextOn {
    pub error: bool,
    pub timeout: bool,
    pub non_idempotent: bool,
    /// Upstream statuses that move on: bit i for STATUSES[i].
    statuses: u8,
}

impl NextOn {
    const STATUSES: [u16; 7] = [500, 502, 503, 504, 403, 404, 429];

    pub fn on_status(&self, status: u16) -> bool {
        Self::STATUSES
            .iter()
            .position(|&s| s == status)
            .is_some_and(|i| self.statuses >> i & 1 == 1)
    }

    pub fn any_status(&self) -> bool {
        self.statuses != 0
    }

    fn build(list: &[i32]) -> Self {
        if list.is_empty() {
            return Self {
                error: true,
                timeout: true,
                ..Self::default()
            };
        }
        let mut n = Self::default();
        for &v in list {
            match NextUpstream::try_from(v).unwrap_or(NextUpstream::Unspecified) {
                NextUpstream::Off => return Self::default(),
                NextUpstream::Error => n.error = true,
                NextUpstream::Timeout => n.timeout = true,
                NextUpstream::NonIdempotent => n.non_idempotent = true,
                NextUpstream::Unspecified => {}
                status => {
                    let code = match status {
                        NextUpstream::Http500 => 500,
                        NextUpstream::Http502 => 502,
                        NextUpstream::Http503 => 503,
                        NextUpstream::Http504 => 504,
                        NextUpstream::Http403 => 403,
                        NextUpstream::Http404 => 404,
                        _ => 429,
                    };
                    if let Some(i) = Self::STATUSES.iter().position(|&s| s == code) {
                        n.statuses |= 1 << i;
                    }
                }
            }
        }
        n
    }
}

#[derive(Debug)]
pub struct Return {
    pub status: u16,
    pub text: Template,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RewriteFlag {
    None,
    Last,
    Break,
    Redirect,
    Permanent,
}

/// One nginx rewrite module directive.
#[derive(Debug)]
pub enum Rewrite {
    Rule(RewriteRule),
    If(RewriteIf),
    /// Sets the lookup slot `var` (a set variable) to `value`.
    Set {
        var: u32,
        value: Template,
    },
    Break,
    Return(Return),
}

/// nginx if: `then` runs when `cond` holds (or fails, with `negate`).
#[derive(Debug)]
pub struct RewriteIf {
    pub cond: RewriteCond,
    pub negate: bool,
    pub then: Box<[Rewrite]>,
    /// Index into `Site::routes` of the if block's settings, which take
    /// over when the condition holds.
    pub route: Option<u32>,
}

#[derive(Debug)]
pub enum RewriteCond {
    /// Neither empty nor "0".
    Truth(Template),
    Equal(Template, Template),
    /// The captures of a match replace the request's.
    Regex(Template, Pattern),
    File(Template, FileTest),
}

/// nginx -f, -d, -e and -x.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileTest {
    File,
    Directory,
    Exists,
    Executable,
}

/// nginx rewrite: regex, replacement and flag.
#[derive(Debug)]
pub struct RewriteRule {
    pub regex: Pattern,
    /// Without a trailing `?`.
    pub replacement: Template,
    pub flag: RewriteFlag,
    /// The request arguments are appended; a trailing `?` turns this off.
    pub add_args: bool,
    /// The replacement starts with `http://`, `https://` or `$scheme`, which
    /// makes the rewrite a redirect whatever the flag.
    pub absolute: bool,
}

/// nginx content handlers of a static location other than the file one.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StaticHandlers {
    pub autoindex: Option<Autoindex>,
    pub random_index: bool,
    pub dav: Option<Dav>,
    pub flv: bool,
    pub mp4: Option<Mp4>,
    /// nginx alias: the length of the location prefix the root replaces.
    /// The root is then kept as written, trailing `/` included.
    /// [`ALIAS_ALL`] in a regex location.
    pub alias: u32,
    pub slashes: Slashes,
}

/// How a trailing slash that does not fit the file is treated.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Slashes {
    /// nginx: 301 for a directory without one, 404 for a file with one.
    #[default]
    Nginx,
    /// Caddy `file_server`: 308 to the client's path with or without it.
    Canonical,
    /// Caddy `disable_canonical_uris`: the file is served either way.
    Any,
}

/// [`StaticHandlers::alias`] when the expanded root replaces the whole path.
pub const ALIAS_ALL: u32 = u32::MAX;

/// The part of `uri` that follows the root under `alias`: all of it
/// without alias, none of it with [`ALIAS_ALL`], else what follows the
/// location prefix. Else the status to answer: 500, as nginx, when uri is
/// shorter than that, and 404 when the part would leave the root.
pub fn alias_rest(alias: u32, uri: &[u8]) -> Result<&[u8], u16> {
    let rest = match alias {
        ALIAS_ALL => return Ok(b""),
        a => uri.get(a as usize..).ok_or(500u16)?,
    };
    if climbs(rest) { Err(404) } else { Ok(rest) }
}

/// Whether `path` has a `..` segment. Request paths are normalized, but
/// removing a prefix, by a rewrite or an alias, can make one: `/s../x`
/// without `/s`.
pub fn climbs(path: &[u8]) -> bool {
    path.split(|&c| c == b'/').any(|s| s == b"..")
}

/// nginx mp4 settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mp4 {
    /// Bytes read at a time while looking for the moov atom.
    pub buffer: u64,
    /// Largest moov atom read.
    pub max_buffer: u64,
    pub start_key_frame: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoindexFormat {
    Html,
    Json,
    Jsonp,
    Xml,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Autoindex {
    pub format: AutoindexFormat,
    pub localtime: bool,
    pub exact_size: bool,
}

/// nginx dav_methods and its settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dav {
    pub put: bool,
    pub delete: bool,
    pub mkcol: bool,
    pub copy: bool,
    pub moves: bool,
    pub create_full_put_path: bool,
    pub min_delete_depth: u32,
    /// Mode bits of created files.
    pub access: u32,
}

#[derive(Debug)]
pub struct TryFiles {
    pub files: Box<[Template]>,
    pub fallback: Fallback,
}

#[derive(Debug)]
pub enum Fallback {
    Uri(Template),
    Status(u16),
    /// A named route, as a route number.
    Route(u32),
}

#[derive(Debug)]
pub struct ErrorPage {
    pub codes: Box<[u16]>,
    pub target: ErrorTarget,
    /// `None` keeps the original code, `Some(0)` the redirected request's.
    pub status: Option<u16>,
    /// An error while answering with this page is answered with the original
    /// status.
    pub keep_status: bool,
}

#[derive(Debug)]
pub enum ErrorTarget {
    /// A path (internal redirect) or an absolute URL (redirect).
    Uri(Template),
    /// A named route, as a route number.
    Route(u32),
}

/// nginx post_action: what serves the request again, its answer dropped,
/// once the response is done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostAction {
    /// A path, without arguments.
    Uri(Box<[u8]>),
    /// A named route, as a route number.
    Route(u32),
}

/// How an upstream picks a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Balancing {
    RoundRobin,
    LeastConn,
    IpHash,
    Hash,
    HashConsistent,
    Random,
    RandomTwo,
    /// nginx least_time.
    LeastTime(LeastTime),
}

/// What least_time averages per target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeMetric {
    /// HTTP response head; stream first byte.
    Header,
    LastByte,
    /// Stream connection.
    Connect,
}

/// nginx least_time's arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeastTime {
    pub metric: TimeMetric,
    /// Requests still waiting for the metric count with their time so far.
    pub inflight: bool,
}

#[derive(Debug)]
pub struct Upstream {
    pub id: Box<str>,
    pub targets: Box<[Target]>,
    pub balancing: Balancing,
    /// Key of the hash methods.
    pub hash_key: Template,
    pub health_check: Option<HealthCheck>,
    pub sticky: Option<Sticky>,
    /// Requests that may wait for a target at max_conns; 0: none.
    pub queue_size: u32,
    pub queue_timeout: Duration,
    /// Upstream connections close after being open this long.
    pub keepalive_time: Duration,
    /// Idle connections kept per worker and target.
    pub keepalive_idle: u32,
    pub keepalive_timeout: Duration,
    pub keepalive_requests: u32,
    /// Host header for requests to it unless a header operation sets one;
    /// empty: the target's address.
    pub host: Box<str>,
    /// 0 disables passive health.
    pub max_fails: u32,
    pub fail_timeout: Duration,
    /// Limits across all targets; `None`: none.
    pub circuit: Option<Circuit>,
    /// Ejection after errors in a row; `None`: none.
    pub outlier: Option<Outlier>,
    pub tls: Option<UpstreamTls>,
    /// No fixed targets: proxy targets are resolved per request with
    /// `resolver` (nginx proxy_pass with variables).
    pub dynamic: bool,
    pub resolver: Option<proxelo_api::snapshot::v1::Resolver>,
    /// Without `resolver` the system's looks up the names of a dynamic one.
    pub system_resolver: bool,
    /// Keepalive probes on connections to targets, whatever the action's
    /// `socket_keepalive` says.
    pub tcp_keepalive: Option<TcpKeepalive>,
    /// Version of the PROXY protocol header sent first on a connection to a
    /// target; 0: none.
    pub proxy_protocol: u8,
    /// How targets that are new or back get their share, in place of their
    /// own `slow_start`.
    pub warmup: Option<Warmup>,
    pub locality_failover: Option<LocalityFailover>,
    /// Round robin and the least methods take targets in this zone first,
    /// the proxy's own when the upstream prefers it; empty: none. Set by
    /// [`Runtime::for_zone`].
    pub zone: Box<str>,
}

/// Limits across an upstream's targets (Envoy circuit breakers); 0: no
/// limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Circuit {
    pub max_requests: u32,
    pub max_retries: u32,
    pub max_connections: u32,
    /// Retries in progress at most as a percent of the requests in
    /// progress, and the floor (Envoy retry budget); replaces max_retries.
    pub retry_budget: Option<(u32, u32)>,
    /// A limit on requests in progress found from their latency.
    pub adaptive: Option<Adaptive>,
}

/// Envoy adaptive concurrency's gradient controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Adaptive {
    pub interval: Duration,
    pub min_rtt_window: Duration,
    /// 1 to 100.
    pub percentile: u32,
    pub min_limit: u32,
    pub max_limit: u32,
    pub tolerance_percent: u32,
    /// The latency compared with, instead of the lowest one seen.
    pub fixed_min_rtt: Option<Duration>,
    /// Of a request over the limit.
    pub status: u16,
}

/// Envoy outlier detection by errors in a row (0: not counted) and by
/// success rate or failure percentage over an interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outlier {
    pub errors: u32,
    pub gateway_errors: u32,
    pub base_ejection: Duration,
    pub max_ejection: Duration,
    /// Percent of the targets out at once at most.
    pub max_percent: u32,
    pub success_rate: Option<SuccessRate>,
    pub failure_percentage: Option<FailurePercentage>,
    /// What success_rate and failure_percentage count over.
    pub interval: Duration,
}

/// Ejection of targets whose success rate is below the mean minus
/// `stdev_factor` (in thousandths) standard deviations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuccessRate {
    pub minimum_hosts: u32,
    pub request_volume: u32,
    pub stdev_factor: u32,
}

/// Ejection of targets with at least `threshold` percent errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailurePercentage {
    pub threshold: u32,
    pub minimum_hosts: u32,
    pub request_volume: u32,
}

fn adaptive(a: &ir::AdaptiveConcurrency, at: &str) -> Result<Adaptive, BuildError> {
    let bad = |field: &str, error: &str| BuildError::Field {
        field: format!("{at}.circuit_breaker.adaptive.{field}"),
        error: error.into(),
    };
    if a.percentile > 100 {
        return Err(bad("percentile", "must be at most 100"));
    }
    let min_limit = or(a.min_limit, 3);
    let max_limit = or(a.max_limit, 1000);
    if min_limit > max_limit {
        return Err(bad("min_limit", "must not exceed max_limit"));
    }
    let status = or(a.status, 503);
    if !(400..=599).contains(&status) {
        return Err(bad("status", "must be 400 to 599"));
    }
    Ok(Adaptive {
        interval: ms(a.interval_ms, Duration::from_millis(100)),
        min_rtt_window: ms(a.min_rtt_window_ms, Duration::from_secs(30)),
        percentile: or(a.percentile, 90),
        min_limit,
        max_limit,
        tolerance_percent: or(a.tolerance_percent, 10),
        fixed_min_rtt: (a.fixed_min_rtt_ms != 0)
            .then(|| Duration::from_millis(a.fixed_min_rtt_ms.into())),
        status: status as u16,
    })
}

/// `v`, or `default` when it is zero.
fn or(v: u32, default: u32) -> u32 {
    if v == 0 { default } else { v }
}

fn outlier(o: Option<&ir::OutlierDetection>, at: &str) -> Result<Option<Outlier>, BuildError> {
    let Some(o) = o else { return Ok(None) };
    let bad = |field: &str, error: &str| BuildError::Field {
        field: format!("{at}.outlier_detection.{field}"),
        error: error.into(),
    };
    if o.max_ejection_percent > 100 {
        return Err(bad("max_ejection_percent", "must be at most 100"));
    }
    let failure_percentage = o.failure_percentage.map(|f| FailurePercentage {
        threshold: or(f.threshold, 85),
        minimum_hosts: or(f.minimum_hosts, 5),
        request_volume: or(f.request_volume, 50),
    });
    if failure_percentage.is_some_and(|f| f.threshold > 100) {
        return Err(bad("failure_percentage.threshold", "must be at most 100"));
    }
    let success_rate = o.success_rate.map(|r| SuccessRate {
        minimum_hosts: or(r.minimum_hosts, 5),
        request_volume: or(r.request_volume, 100),
        stdev_factor: or(r.stdev_factor, 1900),
    });
    if o.consecutive_errors == 0
        && o.consecutive_gateway_errors == 0
        && success_rate.is_none()
        && failure_percentage.is_none()
    {
        return Ok(None);
    }
    let base = ms(o.base_ejection_ms, Duration::from_secs(30));
    Ok(Some(Outlier {
        errors: o.consecutive_errors,
        gateway_errors: o.consecutive_gateway_errors,
        base_ejection: base,
        max_ejection: ms(o.max_ejection_ms, Duration::from_secs(300)).max(base),
        max_percent: or(o.max_ejection_percent, 10),
        success_rate,
        failure_percentage,
        interval: ms(o.interval_ms, Duration::from_secs(10)),
    }))
}

/// SO_KEEPALIVE with TCP_KEEPIDLE, TCP_KEEPINTVL and TCP_KEEPCNT; `None`
/// keeps the system's.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpKeepalive {
    pub idle: Option<Duration>,
    pub interval: Option<Duration>,
    pub count: Option<u32>,
}

/// The region of each zone, and where each region fails over to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalityFailover {
    pub regions: HashMap<String, String>,
    pub failover: HashMap<String, String>,
}

impl LocalityFailover {
    /// How far `zone` is from `own`: 1 the same region, 2 the one it fails
    /// over to, 3 any other.
    pub fn distance(&self, own: &str, zone: &str) -> u8 {
        let (Some(own), Some(r)) = (self.regions.get(own), self.regions.get(zone)) else {
            return 3;
        };
        if own == r {
            1
        } else if self.failover.get(own) == Some(r) {
            2
        } else {
            3
        }
    }
}

/// Envoy's slow start: a target's share of its weight `t` after it came is
/// (t / duration)^exponent, at least `min`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Warmup {
    pub duration: Duration,
    pub exponent: f64,
    pub min: f64,
}

impl Warmup {
    fn build(w: &ir::Warmup) -> Self {
        Warmup {
            duration: Duration::from_millis(w.duration_ms.into()),
            exponent: if w.aggression > 0.0 {
                1.0 / w.aggression
            } else {
                1.0
            },
            min: w.min_percent.unwrap_or(10.0).clamp(0.0, 100.0) / 100.0,
        }
    }

    pub fn share(&self, t: Duration) -> f64 {
        if t >= self.duration {
            return 1.0;
        }
        (t.as_secs_f64() / self.duration.as_secs_f64())
            .powf(self.exponent)
            .max(self.min)
    }
}

impl TcpKeepalive {
    fn build(k: &ir::UpstreamKeepalive) -> Self {
        let secs = |s: u32| (s != 0).then(|| Duration::from_secs(u64::from(s)));
        TcpKeepalive {
            idle: secs(k.time_s),
            interval: secs(k.interval_s),
            count: (k.probes != 0).then_some(k.probes),
        }
    }
}

/// Fault injection of a route; shares in basis points.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fault {
    pub delay: Duration,
    pub delay_bp: u32,
    /// 0: no abort.
    pub abort_status: u16,
    pub abort_bp: u32,
}

/// One address of a configured target. A host name with several addresses
/// gives one `Target` per address, all with the same `name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub addr: TargetAddr,
    /// The address as configured, host:port or unix:/path.
    pub name: Box<str>,
    pub weight: u32,
    pub backup: bool,
    pub down: bool,
    /// 0: no limit.
    pub max_conns: u32,
    pub slow_start: Duration,
    /// Sticky route value.
    pub route: Box<str>,
    /// Zone of the target; empty: unknown.
    pub zone: Box<str>,
    /// Kubernetes Service, as namespace/name; empty: none.
    pub service: Box<str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckKind {
    Http,
    Tcp,
}

/// Active health checks of an upstream's targets.
#[derive(Debug)]
pub struct HealthCheck {
    pub kind: CheckKind,
    pub interval: Duration,
    pub timeout: Duration,
    pub fails: u32,
    pub passes: u32,
    /// HTTP request line target.
    pub path: Box<str>,
    /// Host header; empty: the upstream's host or the target's address.
    pub host: Box<str>,
    /// Passing statuses, inclusive ranges.
    pub statuses: Box<[(u16, u16)]>,
    pub body: Option<Pattern>,
    /// 0: the target's port.
    pub port: u16,
}

#[derive(Debug)]
pub enum Sticky {
    Cookie(StickyCookie),
    /// Templates tried in order; the first non-empty value names a target
    /// by its route.
    Route(Box<[Template]>),
    Learn(StickyLearn),
}

/// Sessions learned from the traffic (nginx sticky learn).
#[derive(Debug)]
pub struct StickyLearn {
    /// Tried in order for the ID a request carries.
    pub lookup: Box<[Template]>,
    /// Tried in order after the response for a new session ID.
    pub create: Box<[Template]>,
    /// A session unused this long is forgotten.
    pub timeout: Duration,
    /// Learn at the response head rather than after the whole response.
    pub after_header: bool,
    /// Sessions kept at most.
    pub max_sessions: usize,
}

#[derive(Debug)]
pub struct StickyCookie {
    pub name: Box<str>,
    /// Attributes after the value, starting with "; ".
    pub attributes: Box<str>,
}

/// Where a target is: a TCP address, or a Unix socket path (nginx
/// `server unix:/path`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Inet(SocketAddr),
    Unix(Arc<std::path::Path>),
}

impl TargetAddr {
    /// The Unix socket path of an address written `unix:/path`.
    pub fn unix(address: &str) -> Option<&str> {
        address.strip_prefix("unix:").filter(|p| p.starts_with('/'))
    }
}

impl From<SocketAddr> for TargetAddr {
    fn from(a: SocketAddr) -> Self {
        Self::Inet(a)
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inet(a) => a.fmt(f),
            Self::Unix(p) => write!(f, "unix:{}", p.display()),
        }
    }
}

/// Addresses of host names, from the DNS re-resolution of targets marked
/// `resolve`, by name as configured, and the targets discovery providers
/// found, under [`discovered_key`] of the upstream ID.
pub type Resolved = HashMap<String, Box<[SocketAddr]>>;

/// Zones of discovered target addresses, by upstream ID.
pub type Zones = HashMap<String, HashMap<SocketAddr, Box<str>>>;

/// The [`Resolved`] key of a `resolve` target's address looked up with an
/// upstream's resolver, so the same name through two resolvers stays apart.
pub fn resolve_key(address: &str, resolver: Option<&ir::Resolver>) -> String {
    match resolver {
        None => address.to_owned(),
        Some(r) => format!(
            "{address}@{};{};{};{};{}",
            r.servers.join(","),
            r.valid_ms,
            r.no_ipv4,
            r.no_ipv6,
            r.timeout_ms
        ),
    }
}

/// The [`Resolved`] key of an upstream's discovered targets.
pub fn discovered_key(upstream_id: &str) -> String {
    format!("discovered:{upstream_id}")
}

#[derive(Debug, PartialEq, Eq)]
pub enum BuildError {
    ListenerAddress {
        listener: usize,
        error: String,
    },
    TargetAddress {
        upstream: usize,
        target: usize,
        error: String,
    },
    HostRegex {
        site: usize,
        host: usize,
        error: String,
    },
    /// A top-level field such as `certificates[0].key_pem`.
    Field {
        field: String,
        error: String,
    },
    /// A field of a site or route; `field` is the path below the site, for
    /// example `routes[2].children[0].path.value`.
    Site {
        site: usize,
        field: String,
        error: String,
    },
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ListenerAddress { listener, error } => {
                write!(f, "listeners[{listener}].address: {error}")
            }
            Self::TargetAddress {
                upstream,
                target,
                error,
            } => {
                write!(
                    f,
                    "upstreams[{upstream}].targets[{target}].address: {error}"
                )
            }
            Self::HostRegex { site, host, error } => {
                write!(f, "sites[{site}].hostnames[{host}].value: {error}")
            }
            Self::Site { site, field, error } => write!(f, "sites[{site}].{field}: {error}"),
            Self::Field { field, error } => write!(f, "{field}: {error}"),
        }
    }
}

impl std::error::Error for BuildError {}

fn health_check(h: &ir::HealthCheck, at: &str) -> Result<HealthCheck, BuildError> {
    use ir::health_check::Kind;
    let field = |f: &str, error: String| BuildError::Field {
        field: format!("{at}.{f}"),
        error,
    };
    let body = if h.body.is_empty() {
        None
    } else {
        Some(Pattern::new(&h.body, false).map_err(|e| field("body", e))?)
    };
    let mut statuses: Vec<(u16, u16)> = h
        .statuses
        .iter()
        .map(|r| (r.from.min(999) as u16, r.to.min(999) as u16))
        .collect();
    if statuses.is_empty() {
        statuses.push((200, 399));
    }
    Ok(HealthCheck {
        kind: if h.kind() == Kind::Tcp {
            CheckKind::Tcp
        } else {
            CheckKind::Http
        },
        interval: ms(h.interval_ms, Duration::from_secs(5)),
        timeout: ms(h.timeout_ms, Duration::from_secs(1)),
        fails: h.fails.max(1),
        passes: h.passes.max(1),
        path: if h.path.is_empty() { "/" } else { &h.path }.into(),
        host: h.host.as_str().into(),
        statuses: statuses.into(),
        body,
        port: u16::try_from(h.port).map_err(|_| field("port", "out of range".into()))?,
    })
}

fn sticky(s: &ir::Sticky, at: &str, names: &[Box<str>]) -> Result<Sticky, BuildError> {
    use std::fmt::Write as _;
    let templates = |list: &[String], field: &str| -> Result<Box<[Template]>, BuildError> {
        list.iter()
            .enumerate()
            .map(|(i, r)| {
                Template::parse_in(r, names).map_err(|error| BuildError::Field {
                    field: format!("{at}.{field}[{i}]"),
                    error,
                })
            })
            .collect()
    };
    match s.kind() {
        ir::sticky::Kind::Route => return Ok(Sticky::Route(templates(&s.route, "route")?)),
        ir::sticky::Kind::Learn => {
            let need = |field: &str, ok: bool| {
                if ok {
                    Ok(())
                } else {
                    Err(BuildError::Field {
                        field: format!("{at}.{field}"),
                        error: "is required for learn".into(),
                    })
                }
            };
            need("lookup", !s.lookup.is_empty())?;
            need("create", !s.create.is_empty())?;
            need("timeout_ms", s.timeout_ms > 0)?;
            need("max_sessions", s.max_sessions > 0)?;
            return Ok(Sticky::Learn(StickyLearn {
                lookup: templates(&s.lookup, "lookup")?,
                create: templates(&s.create, "create")?,
                timeout: Duration::from_millis(s.timeout_ms.into()),
                after_header: s.learn_after_header,
                max_sessions: s.max_sessions as usize,
            }));
        }
        _ => {}
    }
    let mut attributes = String::new();
    let _ = write!(
        attributes,
        "; Path={}",
        if s.path.is_empty() { "/" } else { &s.path }
    );
    if !s.domain.is_empty() {
        let _ = write!(attributes, "; Domain={}", s.domain);
    }
    if s.max_age_s > 0 {
        let _ = write!(attributes, "; Max-Age={}", s.max_age_s);
    }
    if s.http_only {
        attributes.push_str("; HttpOnly");
    }
    if s.secure {
        attributes.push_str("; Secure");
    }
    match s.same_site.as_str() {
        "strict" => attributes.push_str("; SameSite=Strict"),
        "lax" => attributes.push_str("; SameSite=Lax"),
        "none" => attributes.push_str("; SameSite=None"),
        _ => {}
    }
    Ok(Sticky::Cookie(StickyCookie {
        name: if s.cookie.is_empty() {
            "route"
        } else {
            &s.cookie
        }
        .into(),
        attributes: attributes.into(),
    }))
}

/// A proxy action; `target` is its parsed target, from [`target`].
fn proxy(p: &ir::ProxyAction, target: Option<Arc<Template>>) -> Proxy {
    Proxy {
        upstream: p.upstream,
        connect_timeout: ms(p.connect_timeout_ms, DEFAULT_TIMEOUT),
        send_timeout: ms(p.send_timeout_ms, DEFAULT_TIMEOUT),
        read_timeout: ms(p.read_timeout_ms, DEFAULT_TIMEOUT),
        next: NextOn::build(&p.next_upstream),
        tries: p.next_upstream_tries,
        intercept: p.intercept_errors,
        limit_rate: p.limit_rate,
        next_timeout: opt_ms(p.next_upstream_timeout_ms),
        response_timeout: opt_ms(p.response_timeout_ms),
        request_timeout: opt_ms(p.request_timeout_ms),
        backoff: opt_ms(p.retry_backoff_ms).map(|b| {
            let max = opt_ms(p.retry_max_backoff_ms).unwrap_or(b * 10);
            (b, max.max(b))
        }),
        hedge: opt_ms(p.hedge_delay_ms),
        socket_keepalive: p.socket_keepalive,
        socket: Buffers::build(p.socket.as_ref()),
        force_ranges: p.force_ranges,
        ignore_client_abort: p.ignore_client_abort,
        stream_body: p.no_request_buffering,
        unbuffered: p.no_buffering,
        pass_trailers: p.pass_trailers,
        grpc_web: false,
        transcoder: None,
        http1_bridge: None,
        target,
    }
}

/// Zero is none.
fn opt_ms(v: u32) -> Option<Duration> {
    (v != 0).then(|| Duration::from_millis(u64::from(v)))
}

fn ms(v: u32, default: Duration) -> Duration {
    if v == 0 {
        default
    } else {
        Duration::from_millis(u64::from(v))
    }
}

/// nginx's default for the proxy timeouts and the upstream keepalive timeout.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

pub(crate) fn resolve(addr: &str) -> Result<Box<[SocketAddr]>, String> {
    let addrs: Vec<_> = addr.to_socket_addrs().map_err(|e| e.to_string())?.collect();
    if addrs.is_empty() {
        return Err("resolved to no addresses".into());
    }
    Ok(addrs.into())
}

/// Checks nginx's ticket key sizes: 48 bytes for AES-128, 80 for AES-256.
fn ticket_keys(keys: &[Vec<u8>]) -> Result<Box<[Box<[u8]>]>, String> {
    keys.iter()
        .enumerate()
        .map(|(i, k)| match k.len() {
            48 | 80 => Ok(k.as_slice().into()),
            n => Err(format!(
                "session_ticket_keys[{i}]: {n} bytes, want 48 or 80"
            )),
        })
        .collect()
}

pub(crate) fn listener_tls(t: &ir::ListenerTls) -> Result<ListenerTls, String> {
    Ok(ListenerTls {
        min_version: tls_version(t.min_version(), 0x0303),
        max_version: tls_version(t.max_version(), 0x0304),
        ciphers: if t.ciphers.is_empty() {
            "HIGH:!aNULL:!MD5".into()
        } else {
            t.ciphers.as_str().into()
        },
        ciphersuites: t.ciphersuites.as_str().into(),
        prefer_server_ciphers: t.prefer_server_ciphers,
        groups: t.groups.as_str().into(),
        session_tickets: !t.no_session_tickets,
        session_cache_size: t.session_cache_size,
        dh_params: t.dh_params.as_str().into(),
        client_auth: t.client_auth.as_ref().and_then(|c| {
            use ir::client_auth::Mode;
            let mode = match c.mode() {
                Mode::Require => ClientAuthMode::Require,
                Mode::Optional => ClientAuthMode::Optional,
                Mode::OptionalNoCa => ClientAuthMode::OptionalNoCa,
                Mode::Unspecified => return None,
            };
            Some(ClientAuth {
                mode,
                ca: c.ca.as_str().into(),
                trusted: c.trusted.as_str().into(),
                depth: c.depth.max(1),
                crl: c.crl.as_str().into(),
                ocsp: c.ocsp.as_ref().map(|o| ClientOcsp {
                    leaf: o.leaf,
                    responder: responder(&o.responder),
                    cache: o.cache.as_str().into(),
                    cache_size: o.cache_size,
                }),
                reject: c.reject,
            })
        }),
        default_certificate: t.default_certificate,
        session_timeout: Duration::from_secs(if t.session_timeout_s == 0 {
            300
        } else {
            u64::from(t.session_timeout_s)
        }),
        ticket_keys: ticket_keys(&t.session_ticket_keys)?,
        conf_commands: conf_commands(&t.conf_commands),
        certificate_compression: t.certificate_compression,
        stapling: t.stapling.as_ref().map(|s| Stapling {
            responder: responder(&s.responder),
            verify: s.verify,
            trusted: s.trusted.as_str().into(),
        }),
        early_data: t.early_data,
        ech_keys: t.ech_keys.iter().map(|k| k.as_str().into()).collect(),
        session_cache_name: t.session_cache_name.as_str().into(),
        separate_names: t
            .separate_names
            .iter()
            .map(|n| n.to_ascii_lowercase().into())
            .collect(),
    })
}

/// A responder URL validate accepted; empty: none.
fn responder(url: &str) -> Option<OcspResponder> {
    (!url.is_empty())
        .then(|| OcspResponder::parse(url).ok())
        .flatten()
}

/// An L4 proxy (nginx stream server).
#[derive(Debug)]
pub struct Stream {
    pub id: Box<str>,
    pub addrs: Box<[SocketAddr]>,
    pub udp: bool,
    pub reuse_port: bool,
    pub backlog: u32,
    pub socket: SocketOpts,
    /// Sessions start with a PROXY protocol header, read within
    /// `proxy_protocol_timeout`.
    pub accept_proxy_protocol: bool,
    pub proxy_protocol_timeout: Duration,
    /// Trusted proxies whose PROXY protocol source becomes the client.
    pub real_ip_from: Box<[crate::Cidr]>,
    pub tls: Option<ListenerTls>,
    pub ssl_preread: bool,
    pub routes: Box<[StreamRoute]>,
    pub rules: Box<[crate::AccessRule]>,
    pub conn_limits: Box<[u32]>,
    pub access_log: Option<u32>,
    pub proxy_protocol: bool,
    /// Send PROXY protocol v2 rather than v1.
    pub proxy_protocol_v2: bool,
    pub connect_timeout: Duration,
    pub timeout: Duration,
    pub responses: Option<u32>,
    pub next_upstream: bool,
    /// 0: every target.
    pub tries: u32,
    pub next_timeout: Option<Duration>,
    pub socket_keepalive: bool,
    /// Upstream proxy_socket_rcvbuf and proxy_socket_sndbuf.
    pub upstream_socket: Buffers,
    /// Local address of upstream connections (proxy_bind).
    pub bind: Option<Template>,
    /// The local address may be one the host does not own (transparent).
    pub bind_transparent: bool,
    /// Bytes per second from the client and from the upstream
    /// (proxy_upload_rate, proxy_download_rate); `None`: unlimited.
    pub upload_rate: Option<Template>,
    pub download_rate: Option<Template>,
    /// UDP datagrams per session (proxy_requests); 0: unlimited.
    pub requests: u32,
    /// TCP: pass on each side's end of data (proxy_half_close).
    pub half_close: bool,
    /// set steps: (set variable index, value), in order.
    pub sets: Box<[(u32, Template)]>,
    /// Content of the session instead of proxying.
    pub content: StreamContent,
    /// With tls: the ALPN protocols accepted, in the wire format
    /// (ssl_alpn); empty: ALPN is not answered.
    pub alpn: Box<[u8]>,
    /// With tls: every handshake fails (ssl_reject_handshake).
    pub reject_handshake: bool,
}

/// What a stream session does once admitted.
#[derive(Debug)]
pub enum StreamContent {
    /// proxy_pass through the routes.
    Proxy,
    /// return: the text, then close.
    Return(Template),
    /// pass: hand the connection to the listener at the address.
    Pass(Template),
}

/// A size as nginx ngx_parse_size reads it: digits with an optional k or m
/// suffix, either case. `None` when it is not one.
pub fn parse_size(v: &[u8]) -> Option<u64> {
    let (digits, scale) = match v.last()? {
        b'k' | b'K' => (&v[..v.len() - 1], 1024),
        b'm' | b'M' => (&v[..v.len() - 1], 1024 * 1024),
        _ => (v, 1),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits)
        .ok()?
        .parse::<u64>()
        .ok()?
        .checked_mul(scale)
}

#[derive(Debug)]
pub struct StreamRoute {
    names: Hosts,
    /// No names: matches every session.
    any: bool,
    /// PROXY protocol destinations it is for; empty: any.
    destinations: Box<[Block]>,
    /// Every one must let the session pass.
    pub authorizations: Box<[crate::cond::Authorization]>,
    /// Plugins run on the session's bytes, in order.
    pub wasm: Box<[crate::wasm::WasmFilter]>,
    /// Indexes into [`Runtime::conn_zones`]; a session counts as one.
    pub conn_limits: Box<[u32]>,
    /// Indexes into [`Runtime::rate_zones`]; a session is a request.
    pub rate_limits: Box<[u32]>,
    pub shared_bandwidths: Box<[SharedBandwidth]>,
    /// Sent instead of proxying.
    pub direct_response: Option<Box<[u8]>>,
    /// Indexes into [`Runtime::access_logs`], next to the stream's.
    pub access_logs: Box<[u32]>,
    pub istio_metrics: Option<crate::istio::IstioMetrics>,
    pub upstream: u32,
    /// proxy_pass with variables: the expanded host:port; the upstream is
    /// dynamic.
    pub target: Option<Template>,
    /// TLS terminates here for this route of an ssl_preread stream.
    pub tls: Option<ListenerTls>,
}

impl Stream {
    /// The first route matching the lowercase SNI name.
    pub fn route(
        &self,
        name: Option<&[u8]>,
        to: Option<SocketAddr>,
    ) -> Result<Option<&StreamRoute>, MatchError> {
        Ok(self.route_index(name, to)?.map(|i| &self.routes[i]))
    }

    /// Whether the ClientHello of a session to `to` is read before its route
    /// is chosen: always with `ssl_preread`, else when a route for that
    /// destination has names. The server may speak first on the others.
    pub fn prereads(&self, to: Option<SocketAddr>) -> bool {
        self.ssl_preread
            || to.is_some_and(|t| {
                let best = self.serves(t);
                best.is_some() && self.routes.iter().any(|r| !r.any && r.narrowest(t) == best)
            })
    }

    /// The prefix length of the narrowest destination of a route that has
    /// `to`; `None` when no route names it.
    pub fn serves(&self, to: SocketAddr) -> Option<u8> {
        self.routes.iter().filter_map(|r| r.narrowest(to)).max()
    }

    /// The index in `routes` of [`Self::route`].
    pub fn route_index(
        &self,
        name: Option<&[u8]>,
        to: Option<SocketAddr>,
    ) -> Result<Option<usize>, MatchError> {
        let best = to.and_then(|t| self.serves(t));
        for (i, r) in self.routes.iter().enumerate() {
            if !r.destinations.is_empty()
                && (best.is_none() || to.and_then(|t| r.narrowest(t)) != best)
            {
                continue;
            }
            if r.any {
                return Ok(Some(i));
            }
            if let Some(n) = name
                && r.names.find(n)?.is_some()
            {
                return Ok(Some(i));
            }
        }
        Ok(None)
    }
}

impl StreamRoute {
    /// The prefix length of the narrowest of its destinations that has `to`.
    fn narrowest(&self, to: SocketAddr) -> Option<u8> {
        self.destinations
            .iter()
            .filter(|d| d.contains(to))
            .map(|d| d.net.bits())
            .max()
    }
}

fn stream(
    s: &ir::Stream,
    at: &str,
    names: &[Box<str>],
    (wasm_modules, upstreams): (usize, usize),
) -> Result<Stream, BuildError> {
    let err = |field: String, error: String| BuildError::Field { field, error };
    let template = |v: &str, field: &str| {
        Template::parse_in(v, names).map_err(|e| err(format!("{at}.{field}"), e))
    };
    let optional = |v: &str, field: &str| -> Result<Option<Template>, BuildError> {
        if v.is_empty() {
            Ok(None)
        } else {
            template(v, field).map(Some)
        }
    };
    let sets = s
        .sets
        .iter()
        .enumerate()
        .map(|(i, set)| {
            // nginx set may also overwrite a map, geo or other lookup.
            let var = names.iter().position(|n| **n == *set.name).ok_or_else(|| {
                err(
                    format!("{at}.sets[{i}].name"),
                    format!("${} is not a set variable", set.name),
                )
            })?;
            Ok((
                var as u32,
                template(&set.value, &format!("sets[{i}].value"))?,
            ))
        })
        .collect::<Result<_, BuildError>>()?;
    // validate() rules out return_text with pass, and pass for UDP.
    let content = if let Some(t) = &s.return_text {
        StreamContent::Return(template(t, "return_text")?)
    } else if !s.pass.is_empty() {
        StreamContent::Pass(template(&s.pass, "pass")?)
    } else {
        StreamContent::Proxy
    };
    // Without an address only a listener's passthrough reaches it.
    let addrs = if s.address.is_empty() {
        Box::default()
    } else {
        resolve(&s.address).map_err(|e| err(format!("{at}.address"), e))?
    };
    let variables = names;
    let routes = s
        .routes
        .iter()
        .enumerate()
        .map(|(r, route)| {
            let mut regex = Vec::new();
            for (h, host) in route.server_names.iter().enumerate() {
                if host.kind() == host_match::Kind::Regex {
                    let p = Pattern::new(&host.value, true)
                        .map_err(|e| err(format!("{at}.routes[{r}].server_names[{h}]"), e))?;
                    regex.push(Arc::new(p));
                }
            }
            let mut names = Hosts::default();
            names.add(&route.server_names, &regex, 0);
            Ok(StreamRoute {
                names,
                any: route.server_names.is_empty(),
                destinations: route
                    .destinations
                    .iter()
                    .enumerate()
                    .map(|(i, d)| {
                        Block::parse(d)
                            .map_err(|e| err(format!("{at}.routes[{r}].destinations[{i}]"), e))
                    })
                    .collect::<Result<_, _>>()?,
                authorizations: route
                    .authorizations
                    .iter()
                    .enumerate()
                    .map(|(i, a)| {
                        crate::cond::Authorization::build(a).map_err(|(f, e)| {
                            err(format!("{at}.routes[{r}].authorizations[{i}].{f}"), e)
                        })
                    })
                    .collect::<Result<_, _>>()?,
                conn_limits: route.conn_limits.clone().into(),
                rate_limits: route.rate_limits.clone().into(),
                // validate() checked the zones.
                shared_bandwidths: route
                    .shared_bandwidths
                    .iter()
                    .map(|b| SharedBandwidth {
                        zone: b.zone,
                        request: b.request,
                        response: b.response,
                    })
                    .collect(),
                direct_response: route.direct_response.as_ref().map(|d| d[..].into()),
                access_logs: route.access_logs.as_slice().into(),
                istio_metrics: route
                    .istio_metrics
                    .as_ref()
                    .map(|m| {
                        crate::istio::build(m, variables)
                            .map_err(|(f, e)| err(format!("{at}.routes[{r}].istio_metrics.{f}"), e))
                    })
                    .transpose()?,
                wasm: route
                    .wasm
                    .iter()
                    .enumerate()
                    .map(|(i, f)| {
                        if f.external.is_some() {
                            return Err(err(
                                format!("{at}.routes[{r}].wasm[{i}].external"),
                                "does not apply to streams".into(),
                            ));
                        }
                        crate::wasm::filter(f, wasm_modules, upstreams, &[])
                            .map_err(|(f, e)| err(format!("{at}.routes[{r}].wasm[{i}].{f}"), e))
                    })
                    .collect::<Result<_, _>>()?,
                upstream: route.upstream,
                target: optional(&route.target, &format!("routes[{r}].target"))?,
                tls: route
                    .tls
                    .as_ref()
                    .map(listener_tls)
                    .transpose()
                    .map_err(|e| err(format!("{at}.routes[{r}].tls"), e))?,
            })
        })
        .collect::<Result<_, BuildError>>()?;
    Ok(Stream {
        id: s.id.as_str().into(),
        addrs,
        udp: s.udp,
        reuse_port: s.reuse_port,
        backlog: s.backlog,
        socket: SocketOpts::build(
            s.so_keepalive.as_ref(),
            s.dual_stack,
            s.socket.as_ref(),
            (s.fast_open, s.deferred, s.multipath),
        ),
        upstream_socket: Buffers::build(s.upstream_socket.as_ref()),
        accept_proxy_protocol: s.accept_proxy_protocol,
        proxy_protocol_timeout: ms(s.proxy_protocol_timeout_ms, Duration::from_secs(30)),
        real_ip_from: s
            .real_ip_from
            .iter()
            .enumerate()
            .map(|(i, c)| {
                crate::Cidr::parse(c).map_err(|e| err(format!("{at}.real_ip_from[{i}]"), e))
            })
            .collect::<Result<_, _>>()?,
        tls: s
            .tls
            .as_ref()
            .map(listener_tls)
            .transpose()
            .map_err(|e| err(format!("{at}.tls"), e))?,
        ssl_preread: s.ssl_preread,
        alpn: alpn_wire(&s.alpn, at)?,
        reject_handshake: s.reject_handshake,
        routes,
        rules: access::rules(&s.rules).map_err(|(f, e)| err(format!("{at}.{f}"), e))?,
        conn_limits: s.conn_limits.clone().into(),
        access_log: s.access_log,
        proxy_protocol: s.proxy_protocol,
        proxy_protocol_v2: s.proxy_protocol_v2,
        connect_timeout: ms(s.connect_timeout_ms, DEFAULT_TIMEOUT),
        timeout: ms(s.timeout_ms, Duration::from_secs(600)),
        responses: s.responses,
        next_upstream: !s.no_next_upstream,
        tries: s.tries,
        next_timeout: opt_ms(s.next_upstream_timeout_ms),
        socket_keepalive: s.socket_keepalive,
        bind: optional(&s.bind, "bind")?,
        bind_transparent: s.bind_transparent && !s.bind.is_empty(),
        upload_rate: optional(&s.upload_rate, "upload_rate")?,
        download_rate: optional(&s.download_rate, "download_rate")?,
        requests: s.requests,
        half_close: s.half_close,
        sets,
        content,
    })
}

impl Runtime {
    /// Builds the runtime form of a snapshot that passed [`crate::validate`].
    ///
    /// Host names in listener and target addresses are resolved here, once,
    /// like nginx resolves them when it reads its configuration.
    pub fn build(snap: &ir::Snapshot) -> Result<Self, BuildError> {
        Self::build_with(snap, &Resolved::new())
    }

    /// Like [`Self::build`], with the addresses of `resolve` targets taken
    /// from `resolved`. A `resolve` target missing there is resolved now; one
    /// that does not resolve has no addresses until it does, as in nginx.
    pub fn build_with(snap: &ir::Snapshot, resolved: &Resolved) -> Result<Self, BuildError> {
        let (lookups, names) = lookup::build(&snap.variables, &snap.lookups)
            .map_err(|(field, error)| BuildError::Field { field, error })?;
        let mut compressions = Vec::new();
        let default_http = Arc::new(Http::default());
        let mut listeners = Vec::with_capacity(snap.listeners.len());
        for (i, l) in snap.listeners.iter().enumerate() {
            let addrs = resolve(&l.address)
                .map_err(|error| BuildError::ListenerAddress { listener: i, error })?;
            let tls = l
                .tls
                .as_ref()
                .map(listener_tls)
                .transpose()
                .map_err(|error| BuildError::Field {
                    field: format!("listeners[{i}].tls"),
                    error,
                })?;
            listeners.push(Listener {
                id: l.id.as_str().into(),
                addrs,
                reuse_port: l.reuse_port,
                backlog: l.backlog,
                socket: SocketOpts::build(
                    l.so_keepalive.as_ref(),
                    l.dual_stack,
                    l.socket.as_ref(),
                    (l.fast_open, l.deferred, l.multipath),
                ),
                proxy_protocol: l.proxy_protocol,
                tls,
                http2: l.http2,
                h2_streams: if l.http2_max_concurrent_streams == 0 {
                    128
                } else {
                    l.http2_max_concurrent_streams
                },
                http3: l.http3,
                quic: Quic::build(l.quic.as_ref()),
                head: request_head(l.head.as_ref(), &names).map_err(|(field, error)| {
                    BuildError::Field {
                        field: format!("listeners[{i}].{field}"),
                        error,
                    }
                })?,
                passthrough: l.passthrough,
                destination_stream: l.destination_stream,
                waypoint: l.waypoint.clone(),
                workload_site: l.workload_site,
                workload_stream: l.workload_stream,
                destinations: HashMap::new(),
                blocks: Vec::new(),
                hosts: Hosts::default(),
                default_site: l.default_site,
            });
        }

        let mut sites = Vec::with_capacity(snap.sites.len());
        for (s, site) in snap.sites.iter().enumerate() {
            let mut regex_hosts = Vec::new();
            for (h, host) in site.hostnames.iter().enumerate() {
                if host.kind() == host_match::Kind::Regex {
                    // server_name regexes are caseless in nginx.
                    let p =
                        Pattern::new(&host.value, true).map_err(|error| BuildError::HostRegex {
                            site: s,
                            host: h,
                            error,
                        })?;
                    regex_hosts.push(Arc::new(p));
                }
            }
            let destinations = site
                .destinations
                .iter()
                .enumerate()
                .map(|(i, d)| {
                    Block::parse(d).map_err(|error| BuildError::Site {
                        site: s,
                        field: format!("destinations[{i}]"),
                        error,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            for &li in &site.listeners {
                let l = &mut listeners[li as usize];
                for to in &destinations {
                    let d = match to.single() {
                        Some(a) => l.destinations.entry(a).or_default(),
                        None => {
                            let i = l.blocks.iter().position(|(b, _)| b == to);
                            let i = i.unwrap_or_else(|| {
                                let bits = to.net.bits();
                                let i = l.blocks.partition_point(|(b, _)| b.net.bits() >= bits);
                                l.blocks.insert(i, (*to, Destination::default()));
                                i
                            });
                            &mut l.blocks[i].1
                        }
                    };
                    if site.source_namespace.is_empty() {
                        d.any.get_or_insert(s as u32);
                    } else {
                        d.namespaces
                            .entry(site.source_namespace.as_str().into())
                            .or_insert(s as u32);
                    }
                }
                // Traffic to one destination must not end at another's site.
                if destinations.is_empty() {
                    l.default_site.get_or_insert(s as u32);
                }
                l.hosts.add(&site.hostnames, &regex_hosts, s as u32);
            }

            let mut b = SiteBuilder {
                site: s,
                routes: Vec::new(),
                named_base: tree_len(&site.routes) as u32,
                rate_zones: snap.rate_zones.len(),
                conn_zones: snap.conn_zones.len(),
                bandwidth_zones: snap.bandwidth_zones.len(),
                admission_zones: snap.admission_zones.len(),
                upstreams: snap.upstreams.len(),
                wasm_modules: snap.wasm_modules.len(),
                cache_zones: snap.cache_zones.len(),
                names: &names,
                compressions: &mut compressions,
                default_http: &default_http,
            };
            let mut numbers: Vec<u32> = site.routes.iter().map(|r| r.tier).collect();
            numbers.sort_unstable();
            numbers.dedup();
            let tiers = numbers
                .into_iter()
                .map(|t| {
                    let routes = site.routes.iter().enumerate();
                    b.level(routes.filter(|(_, r)| r.tier == t), "routes")
                })
                .collect::<Result<_, _>>()?;
            for (n, route) in site.named_routes.iter().enumerate() {
                let r = b.route(route, &format!("named_routes[{n}]"))?;
                b.routes.push(r);
            }
            let post_action = b.post_action(site.post_action.as_ref());
            let early_read = site
                .body_early_read
                .iter()
                .enumerate()
                .map(|(i, t)| b.template(t, &format!("body_early_read[{i}]")))
                .collect::<Result<_, _>>()?;
            let forward_auths = site
                .forward_auths
                .iter()
                .enumerate()
                .map(|(i, f)| {
                    if !f.sets.is_empty() {
                        return Err(b.err(
                            format!("forward_auths[{i}].sets"),
                            "does not apply before routing",
                        ));
                    }
                    access::forward_auth(f, snap.upstreams.len(), b.names)
                        .map_err(|(f, e)| b.err(format!("forward_auths[{i}].{f}"), e))
                })
                .collect::<Result<_, _>>()?;
            sites.push(Site {
                id: site.id.as_str().into(),
                conn_limits: site.conn_limits.clone().into(),
                head: site
                    .head
                    .as_ref()
                    .map(|h| request_head(Some(h), &names).map_err(|(field, e)| b.err(field, e)))
                    .transpose()?,
                local_replies: b.local_replies(site.local_replies.as_ref())?,
                proxy_status: b.proxy_status(site.proxy_status.as_ref())?,
                envoy_failure_status: site.envoy_failure_status,
                conn_rate_limits: site.conn_rate_limits.clone().into(),
                conn_access_logs: site.conn_access_logs.as_slice().into(),
                istio_metrics: site
                    .istio_metrics
                    .as_ref()
                    .map(|m| {
                        crate::istio::build(m, &names)
                            .map_err(|(f, e)| b.err(format!("istio_metrics.{f}"), e))
                    })
                    .transpose()?,
                conn_authorizations: site
                    .conn_authorizations
                    .iter()
                    .enumerate()
                    .map(|(i, a)| {
                        crate::cond::Authorization::build(a)
                            .map_err(|(f, e)| b.err(format!("conn_authorizations[{i}].{f}"), e))
                    })
                    .collect::<Result<_, _>>()?,
                tiers,
                rewrites: b.rewrites(&site.rewrites, "rewrites")?,
                ret: match &site.r#return {
                    Some(r) => Some(b.ret(r, "return")?),
                    None => None,
                },
                error_pages: b.error_pages(&site.error_pages, "error_pages")?,
                listeners: site.listeners.clone().into(),
                certificates: site.certificates.clone().into(),
                redirect_https: site.redirect_https,
                allow_connect: b
                    .routes
                    .iter()
                    .any(|r| matches!(r.action, Action::Tunnel(_))),
                response_headers: b
                    .header_ops(site.response_headers.as_ref(), "response_headers")?,
                response_trailers: trailers(
                    b.header_values(&site.response_trailers, "response_trailers")?,
                ),
                access_log: site.access_log,
                more_access_logs: site.more_access_logs.as_slice().into(),
                tracer: site.tracer,
                real_ip: site
                    .real_ip
                    .as_ref()
                    .map(access::real_ip)
                    .transpose()
                    .map_err(|(f, e)| b.err(format!("real_ip.{f}"), e))?,
                compression: b.compression(site.compression.as_ref(), "compression")?,
                filters: b.filters(site.filters.as_ref(), "filters")?,
                http: Http::build(site.http.as_ref(), &default_http, b.names)
                    .map_err(|(f, e)| b.err(format!("http.{f}"), e))?,
                server_name: site.hostnames.first().map(server_name).unwrap_or_default(),
                routes: b.routes.into(),
                reject_handshake: site.reject_handshake,
                early_read,
                forward_auths,
                post_action,
            });
        }

        let mut upstreams = Vec::with_capacity(snap.upstreams.len());
        for (u, up) in snap.upstreams.iter().enumerate() {
            let mut targets = Vec::new();
            for (t, target) in up.targets.iter().enumerate() {
                let peer = |addr: TargetAddr| Target {
                    addr,
                    name: target.address.as_str().into(),
                    weight: target.weight.max(1),
                    backup: target.backup,
                    down: target.down,
                    max_conns: target.max_conns,
                    slow_start: Duration::from_millis(target.slow_start_ms.into()),
                    route: target.route.as_str().into(),
                    zone: target.zone.as_str().into(),
                    service: target.service.as_str().into(),
                };
                if let Some(path) = TargetAddr::unix(&target.address) {
                    targets.push(peer(TargetAddr::Unix(std::path::Path::new(path).into())));
                    continue;
                }
                let key = resolve_key(&target.address, up.resolver.as_ref());
                let addrs = match resolved.get(&key) {
                    Some(a) if target.resolve => a.clone(),
                    // Not looked up yet with its own resolver: no peers
                    // until it is, rather than the system's answer.
                    None if target.resolve && up.resolver.is_some() => Box::default(),
                    _ => match resolve(&target.address) {
                        Ok(a) => a,
                        Err(_) if target.resolve => Box::default(),
                        Err(error) => {
                            return Err(BuildError::TargetAddress {
                                upstream: u,
                                target: t,
                                error,
                            });
                        }
                    },
                };
                // A name with several addresses becomes one peer per address,
                // each with the configured weight, as in nginx.
                targets.extend(addrs.iter().map(|&addr| peer(addr.into())));
            }
            if up.discovered
                && let Some(addrs) = resolved.get(&discovered_key(&up.id))
            {
                targets.extend(addrs.iter().map(|&addr| Target {
                    addr: addr.into(),
                    name: addr.to_string().into(),
                    weight: 1,
                    backup: false,
                    down: false,
                    max_conns: 0,
                    slow_start: Duration::ZERO,
                    route: "".into(),
                    zone: "".into(),
                    service: up.discovered_service.as_str().into(),
                }));
            }
            let at = format!("upstreams[{u}]");
            let health_check = up
                .health_check
                .as_ref()
                .map(|h| health_check(h, &format!("{at}.health_check")))
                .transpose()?;
            let sticky = up
                .sticky
                .as_ref()
                .map(|s| sticky(s, &format!("{at}.sticky"), &names))
                .transpose()?;
            let tls = up
                .tls
                .as_ref()
                .map(|t| upstream_tls(t, &format!("{at}.tls")))
                .transpose()?;
            upstreams.push(Upstream {
                id: up.id.as_str().into(),
                targets: targets.into(),
                balancing: match up.balancing() {
                    upstream::Balancing::LeastConn => Balancing::LeastConn,
                    upstream::Balancing::IpHash => Balancing::IpHash,
                    upstream::Balancing::Hash => Balancing::Hash,
                    upstream::Balancing::HashConsistent => Balancing::HashConsistent,
                    upstream::Balancing::Random => Balancing::Random,
                    upstream::Balancing::RandomTwo => Balancing::RandomTwo,
                    upstream::Balancing::LeastTime => {
                        let lt = up.least_time.unwrap_or_default();
                        Balancing::LeastTime(LeastTime {
                            metric: match lt.metric() {
                                least_time::Metric::Unspecified => TimeMetric::Header,
                                least_time::Metric::LastByte => TimeMetric::LastByte,
                                least_time::Metric::Connect => TimeMetric::Connect,
                            },
                            inflight: lt.inflight,
                        })
                    }
                    upstream::Balancing::RoundRobin | upstream::Balancing::Unspecified => {
                        Balancing::RoundRobin
                    }
                },
                hash_key: Template::parse_in(&up.hash_key, &names).map_err(|error| {
                    BuildError::Field {
                        field: format!("{at}.hash_key"),
                        error,
                    }
                })?,
                health_check,
                sticky,
                queue_size: up.queue_size,
                queue_timeout: ms(up.queue_timeout_ms, Duration::from_secs(60)),
                keepalive_time: ms(up.keepalive_time_ms, Duration::from_secs(3600)),
                keepalive_idle: up.keepalive_idle,
                keepalive_timeout: ms(up.keepalive_timeout_ms, DEFAULT_TIMEOUT),
                keepalive_requests: if up.keepalive_requests == 0 {
                    1000
                } else {
                    up.keepalive_requests
                },
                host: up.host.as_str().into(),
                tls,
                dynamic: up.dynamic,
                resolver: up.resolver.clone(),
                system_resolver: up.system_resolver,
                tcp_keepalive: up.tcp_keepalive.as_ref().map(TcpKeepalive::build),
                proxy_protocol: up.proxy_protocol as u8,
                warmup: up.warmup.as_ref().map(Warmup::build),
                locality_failover: up.locality_failover.as_ref().map(|l| LocalityFailover {
                    regions: l.regions.clone().into_iter().collect(),
                    failover: l.failover.clone().into_iter().collect(),
                }),
                zone: "".into(),
                max_fails: up.max_fails,
                fail_timeout: ms(up.fail_timeout_ms, Duration::from_secs(10)),
                circuit: up
                    .circuit_breaker
                    .filter(|c| {
                        c.max_requests != 0
                            || c.max_retries != 0
                            || c.max_connections != 0
                            || c.retry_budget_percent != 0
                            || c.adaptive.is_some()
                    })
                    .map(|c| -> Result<Circuit, BuildError> {
                        Ok(Circuit {
                            max_requests: c.max_requests,
                            max_retries: c.max_retries,
                            max_connections: c.max_connections,
                            retry_budget: (c.retry_budget_percent != 0)
                                .then(|| (c.retry_budget_percent, or(c.min_retry_concurrency, 3))),
                            adaptive: c.adaptive.as_ref().map(|a| adaptive(a, &at)).transpose()?,
                        })
                    })
                    .transpose()?,
                outlier: outlier(up.outlier_detection.as_ref(), &at)?,
            });
        }

        let certificates = snap
            .certificates
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let mut cert = Certificate::parse(
                    &c.id,
                    c.chain_pem.as_bytes(),
                    c.key_pem.as_bytes(),
                    &c.key_passwords,
                )
                .map_err(|error| BuildError::Field {
                    field: format!("certificates[{i}]"),
                    error,
                })?;
                if !c.ocsp_response.is_empty() {
                    openssl::ocsp::OcspResponse::from_der(&c.ocsp_response).map_err(|e| {
                        BuildError::Field {
                            field: format!("certificates[{i}].ocsp_response"),
                            error: e.to_string(),
                        }
                    })?;
                    cert.ocsp = c.ocsp_response.as_slice().into();
                }
                Ok(cert)
            })
            .collect::<Result<_, _>>()?;
        let access_logs = snap
            .access_logs
            .iter()
            .enumerate()
            .map(|(i, l)| {
                let at = format!("access_logs[{i}]");
                if l.path != "stdout" && l.path != "stderr" && !l.path.starts_with('/') {
                    return Err(BuildError::Field {
                        field: format!("{at}.path"),
                        error: "must be stdout, stderr or an absolute path".into(),
                    });
                }
                Ok(AccessLog {
                    path: l.path.as_str().into(),
                    format: Template::parse_in(&l.format, &names).map_err(|error| {
                        BuildError::Field {
                            field: format!("{at}.format"),
                            error,
                        }
                    })?,
                    escape_json: l.escape_json,
                    on_request: l.on_request,
                    on_upgrade: l.on_upgrade,
                    interval: (l.interval_ms != 0)
                        .then(|| Duration::from_millis(l.interval_ms.into())),
                    escape_none: l.escape_none && !l.escape_json,
                    condition: if l.condition.is_empty() {
                        None
                    } else {
                        Some(Template::parse_in(&l.condition, &names).map_err(|error| {
                            BuildError::Field {
                                field: format!("{at}.condition"),
                                error,
                            }
                        })?)
                    },
                    expr: if l.expr.is_empty() {
                        None
                    } else {
                        Some(crate::cond::Expr::compile(&l.expr).map_err(|error| {
                            BuildError::Field {
                                field: format!("{at}.expr"),
                                error,
                            }
                        })?)
                    },
                    // gzip without buffer= has nginx's 64k buffer.
                    buffer: match (l.buffer_size, l.gzip_level) {
                        (0, 0) => 0,
                        (0, _) => 64 * 1024,
                        (n, _) => n as usize,
                    },
                    flush: (l.flush_ms > 0).then(|| Duration::from_millis(l.flush_ms.into())),
                    gzip: l.gzip_level,
                })
            })
            .collect::<Result<Vec<AccessLog>, _>>()?;
        // nginx: logs to one file share its buffer, so they must agree.
        for (i, l) in access_logs.iter().enumerate() {
            if l.flush.is_some() && l.buffer == 0 {
                return Err(BuildError::Field {
                    field: format!("access_logs[{i}].flush_ms"),
                    error: "needs buffer_size".into(),
                });
            }
            if l.gzip > 9 {
                return Err(BuildError::Field {
                    field: format!("access_logs[{i}].gzip_level"),
                    error: "must be 1 to 9".into(),
                });
            }
            if access_logs[..i].iter().any(|o| {
                o.path == l.path && (o.buffer, o.flush, o.gzip) != (l.buffer, l.flush, l.gzip)
            }) {
                return Err(BuildError::Field {
                    field: format!("access_logs[{i}]"),
                    error: format!(
                        "{} is already used with other buffer, flush or gzip",
                        l.path
                    ),
                });
            }
        }
        let access_logs: Box<[AccessLog]> = access_logs.into();
        let tracers = snap
            .tracers
            .iter()
            .enumerate()
            .map(|(i, t)| tracer(t, &format!("tracers[{i}]"), &names))
            .collect::<Result<_, _>>()?;
        let rate_zones = snap
            .rate_zones
            .iter()
            .enumerate()
            .map(|(i, z)| {
                access::rate_zone(z, &names).map_err(|(f, error)| BuildError::Field {
                    field: format!("rate_zones[{i}].{f}"),
                    error,
                })
            })
            .collect::<Result<_, _>>()?;
        let conn_zones = snap
            .conn_zones
            .iter()
            .enumerate()
            .map(|(i, z)| {
                access::conn_zone(z, &names).map_err(|(f, error)| BuildError::Field {
                    field: format!("conn_zones[{i}].{f}"),
                    error,
                })
            })
            .collect::<Result<_, _>>()?;
        let admission_zones = snap
            .admission_zones
            .iter()
            .enumerate()
            .map(|(i, z)| {
                access::admission_zone(z).map_err(|(f, error)| BuildError::Field {
                    field: format!("admission_zones[{i}].{f}"),
                    error,
                })
            })
            .collect::<Result<_, _>>()?;
        let bandwidth_zones = snap
            .bandwidth_zones
            .iter()
            .enumerate()
            .map(|(i, z)| {
                access::bandwidth_zone(z).map_err(|(f, error)| BuildError::Field {
                    field: format!("bandwidth_zones[{i}].{f}"),
                    error,
                })
            })
            .collect::<Result<_, _>>()?;

        let streams = snap
            .streams
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let counts = (snap.wasm_modules.len(), snap.upstreams.len());
                stream(s, &format!("streams[{i}]"), &names, counts)
            })
            .collect::<Result<_, _>>()?;
        // nginx greets with the host name when a server has no server_name.
        let hostname = if snap.mails.iter().any(|m| m.server_name.is_empty()) {
            proxelo_sockopt::hostname().unwrap_or_else(|_| "localhost".into())
        } else {
            String::new()
        };
        let mails = snap
            .mails
            .iter()
            .enumerate()
            .map(|(i, m)| crate::mail::build(m, &format!("mails[{i}]"), &hostname))
            .collect::<Result<_, _>>()?;
        let cache_zones = snap
            .cache_zones
            .iter()
            .enumerate()
            .map(|(i, z)| {
                cache::zone(z).map_err(|(f, error)| BuildError::Field {
                    field: format!("cache_zones[{i}].{f}"),
                    error,
                })
            })
            .collect::<Result<_, _>>()?;
        let wasm_modules = snap
            .wasm_modules
            .iter()
            .enumerate()
            .map(|(i, m)| {
                crate::wasm::module(m).map_err(|error| BuildError::Field {
                    field: format!("wasm_modules[{i}].sha256"),
                    error,
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            revision: snap.revision,
            wasm_modules,
            streams,
            mails,
            listeners: listeners.into(),
            sites: sites.into(),
            upstreams: upstreams.into(),
            certificates,
            access_logs,
            tracers,
            rate_zones,
            conn_zones,
            bandwidth_zones,
            admission_zones,
            lookups: lookups.into(),
            compressions: compressions.into(),
            cache_zones,
        })
    }
}

/// An RFC 9110 token.
/// The header changes `ops`; an error comes with the field it is about.
fn header_ops(
    ops: Option<&ir::HeaderOps>,
    names: &[Box<str>],
    at: &str,
) -> Result<HeaderOps, (String, String)> {
    let Some(ops) = ops else {
        return Ok(HeaderOps::default());
    };
    Ok(HeaderOps {
        set: header_values(&ops.set, names, &format!("{at}.set"))?,
        add: header_values(&ops.add, names, &format!("{at}.add"))?,
        remove: ops
            .remove
            .iter()
            .map(|n| n.to_ascii_lowercase().into_bytes().into())
            .collect(),
    })
}

fn header_values(
    list: &[ir::HeaderValue],
    names: &[Box<str>],
    at: &str,
) -> Result<Box<[HeaderValue]>, (String, String)> {
    list.iter()
        .enumerate()
        .map(|(i, h)| {
            if !valid_name(&h.name) {
                return Err((format!("{at}[{i}].name"), "not a header name".into()));
            }
            Ok(HeaderValue {
                name: h.name.as_bytes().into(),
                value: Template::parse_in(&h.value, names)
                    .map_err(|e| (format!("{at}[{i}].value"), e))?,
                always: h.always,
                when: HeaderWhen::try_from(h.when)
                    .map_err(|_| (format!("{at}[{i}].when"), "unknown condition".into()))?,
            })
        })
        .collect()
}

/// How request heads are read, with their early header changes.
fn request_head(
    h: Option<&ir::RequestHead>,
    names: &[Box<str>],
) -> Result<RequestHead, (String, String)> {
    let early = h.map_or(&[][..], |h| &h.early_headers);
    let keep = h.map_or("", |h| &h.keep_client_cert_expr);
    Ok(RequestHead {
        keep_client_cert: if keep.is_empty() {
            None
        } else {
            let e = crate::cond::Expr::compile(keep)
                .map_err(|e| ("head.keep_client_cert_expr".to_string(), e))?;
            Some(Arc::new(e))
        },
        early_headers: early
            .iter()
            .enumerate()
            .map(|(i, ops)| header_ops(Some(ops), names, &format!("head.early_headers[{i}]")))
            .collect::<Result<_, _>>()?,
        ..RequestHead::build(h)
    })
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
}

fn tree_len(routes: &[ir::Route]) -> usize {
    routes.iter().map(|r| 1 + tree_len(&r.children)).sum()
}

/// Builds the routes of one site. Route numbers are assigned in pre-order,
/// with named routes after the tree.
struct SiteBuilder<'a> {
    site: usize,
    routes: Vec<Route>,
    /// Route number of named route 0.
    named_base: u32,
    rate_zones: usize,
    conn_zones: usize,
    bandwidth_zones: usize,
    admission_zones: usize,
    upstreams: usize,
    wasm_modules: usize,
    cache_zones: usize,
    /// Lookup variable names templates may use.
    names: &'a [Box<str>],
    /// Compression settings built so far, shared across sites.
    compressions: &'a mut Vec<Compression>,
    /// nginx's core defaults, shared by every route without its own.
    default_http: &'a Arc<Http>,
}

impl SiteBuilder<'_> {
    fn err(&self, field: impl Into<String>, error: impl Into<String>) -> BuildError {
        BuildError::Site {
            site: self.site,
            field: field.into(),
            error: error.into(),
        }
    }

    fn template(&self, s: &str, field: &str) -> Result<Template, BuildError> {
        Template::parse_in(s, self.names).map_err(|e| self.err(field, e))
    }

    /// A proxy target template; empty: none.
    fn target(&self, s: &str, field: &str) -> Result<Option<Arc<Template>>, BuildError> {
        (!s.is_empty())
            .then(|| self.template(s, field).map(Arc::new))
            .transpose()
    }

    /// Builds `c` into `compressions`; each setting is one entry.
    fn compression(
        &mut self,
        c: Option<&ir::Compression>,
        at: &str,
    ) -> Result<Option<u32>, BuildError> {
        let Some(c) = c else { return Ok(None) };
        let built = compression::build(c).map_err(|(f, e)| self.err(format!("{at}.{f}"), e))?;
        self.compressions.push(built);
        Ok(Some(self.compressions.len() as u32 - 1))
    }

    fn filters(
        &self,
        f: Option<&ir::Filters>,
        at: &str,
    ) -> Result<Option<Arc<Filters>>, BuildError> {
        let Some(f) = f else { return Ok(None) };
        filters::build(f, self.names)
            .map(|f| Some(Arc::new(f)))
            .map_err(|(field, e)| self.err(format!("{at}.{field}"), e))
    }

    fn level<'r>(
        &mut self,
        routes: impl Iterator<Item = (usize, &'r ir::Route)>,
        field: &str,
    ) -> Result<Level, BuildError> {
        let mut exact: Map<Vec<u32>> = Map::default();
        let mut prefixes: Vec<(Prefix, Vec<u32>)> = Vec::new();
        let mut regex = Vec::new();
        for (i, route) in routes {
            let at = format!("{field}[{i}]");
            let r = self.routes.len() as u32;
            let path = route.path.as_ref().expect("validated");
            let key: Box<[u8]> = path.value.as_bytes().into();
            match path.kind() {
                path_match::Kind::Exact => exact.entry(key).or_default().push(r),
                kind @ (path_match::Kind::Prefix | path_match::Kind::PrefixPriority) => {
                    match prefixes.iter_mut().find(|(p, _)| p.path == key) {
                        Some((_, group)) => group.push(r),
                        None => prefixes.push((
                            Prefix {
                                path: key,
                                routes: Box::default(),
                                priority: kind == path_match::Kind::PrefixPriority,
                            },
                            vec![r],
                        )),
                    }
                }
                kind @ (path_match::Kind::Regex | path_match::Kind::RegexCi) => {
                    let p = Pattern::new(&path.value, kind == path_match::Kind::RegexCi)
                        .map_err(|e| self.err(format!("{at}.path.value"), e))?;
                    regex.push((p, r));
                }
                path_match::Kind::Unspecified => unreachable!("validated"),
            }
            let built = self.route(route, &at)?;
            self.routes.push(built);
            if !route.children.is_empty() {
                let children =
                    self.level(route.children.iter().enumerate(), &format!("{at}.children"))?;
                self.routes[r as usize].children = Some(children);
            }
        }
        prefixes.sort_by_key(|(p, _)| std::cmp::Reverse(p.path.len()));
        let group = |g: Vec<u32>| self.group(g);
        Ok(Level {
            exact: exact.into_iter().map(|(k, g)| (k, group(g))).collect(),
            prefixes: prefixes
                .into_iter()
                .map(|(p, g)| Prefix {
                    routes: group(g),
                    ..p
                })
                .collect(),
            regex: regex.into(),
        })
    }

    /// Orders routes sharing a path: conditional ones in definition order,
    /// then the first unconditional one, like a duplicate nginx location
    /// where the first one wins.
    fn group(&self, g: Vec<u32>) -> Group {
        let plain = g
            .iter()
            .copied()
            .find(|&r| self.routes[r as usize].cond.is_none());
        g.iter()
            .copied()
            .filter(|&r| self.routes[r as usize].cond.is_some())
            .chain(plain)
            .collect()
    }

    /// Builds one route without its children.
    fn route(&mut self, route: &ir::Route, at: &str) -> Result<Route, BuildError> {
        let action = match route.action.as_ref().and_then(|a| a.kind.as_ref()) {
            Some(action::Kind::Static(st)) => {
                if !st.root.starts_with('/') {
                    return Err(self.err(
                        format!("{at}.action.static.root"),
                        "must be an absolute path",
                    ));
                }
                let try_files = match &st.try_files {
                    Some(t) => Some(self.try_files(t, &format!("{at}.action.static.try_files"))?),
                    None => None,
                };
                let at = format!("{at}.action.static");
                if st.dav.as_ref().is_some_and(|d| d.access > 0o777) {
                    return Err(self.err(format!("{at}.dav.access"), "must be at most 0777"));
                }
                Action::Static {
                    root: if st.alias != 0 || st.alias_regex {
                        st.root.as_bytes().into()
                    } else {
                        st.root.trim_end_matches('/').as_bytes().into()
                    },
                    index: st.index.iter().map(|i| i.as_bytes().into()).collect(),
                    try_files,
                    handlers: Box::new(StaticHandlers {
                        autoindex: st.autoindex.as_ref().map(|a| Autoindex {
                            format: match a.format() {
                                ir::autoindex::Format::Unspecified => AutoindexFormat::Html,
                                ir::autoindex::Format::Json => AutoindexFormat::Json,
                                ir::autoindex::Format::Jsonp => AutoindexFormat::Jsonp,
                                ir::autoindex::Format::Xml => AutoindexFormat::Xml,
                            },
                            localtime: a.localtime,
                            exact_size: !a.approximate_size,
                        }),
                        random_index: st.random_index,
                        dav: st.dav.as_ref().map(|d| Dav {
                            put: d.put,
                            delete: d.delete,
                            mkcol: d.mkcol,
                            copy: d.copy,
                            moves: d.r#move,
                            create_full_put_path: d.create_full_put_path,
                            min_delete_depth: d.min_delete_depth,
                            access: if d.access == 0 { 0o600 } else { d.access },
                        }),
                        flv: st.flv,
                        mp4: st.mp4.as_ref().map(|m| Mp4 {
                            buffer: if m.buffer_size == 0 {
                                512 << 10
                            } else {
                                m.buffer_size.into()
                            },
                            max_buffer: if m.max_buffer_size == 0 {
                                10 << 20
                            } else {
                                m.max_buffer_size.into()
                            },
                            start_key_frame: m.start_key_frame,
                        }),
                        alias: if st.alias_regex { ALIAS_ALL } else { st.alias },
                        slashes: match st.slashes() {
                            ir::static_action::Slashes::Unspecified => Slashes::Nginx,
                            ir::static_action::Slashes::Canonical => Slashes::Canonical,
                            ir::static_action::Slashes::Any => Slashes::Any,
                        },
                    }),
                    root_template: if st.alias_regex {
                        Some(self.template(&st.root, &format!("{at}.root"))?)
                    } else {
                        None
                    },
                }
            }
            Some(action::Kind::Proxy(p)) => Action::Proxy(proxy(
                p,
                self.target(&p.target, &format!("{at}.action.proxy.target"))?,
            )),
            Some(action::Kind::Gateway(g)) => {
                Action::Gateway(Box::new(self.gateway(g, &format!("{at}.action.gateway"))?))
            }
            Some(action::Kind::Memcached(m)) => Action::Memcached(Memcached {
                proxy: {
                    let p = m.proxy.as_ref().expect("validated");
                    proxy(
                        p,
                        self.target(&p.target, &format!("{at}.action.memcached.proxy.target"))?,
                    )
                },
                key: if m.key.is_empty() {
                    None
                } else {
                    Some(self.template(&m.key, &format!("{at}.action.memcached.key"))?)
                },
                gzip_flag: m.gzip_flag,
            }),
            Some(action::Kind::Grpc(g)) => Action::Grpc({
                let p = g.proxy.as_ref().expect("validated");
                Proxy {
                    grpc_web: g.web,
                    http1_bridge: g.http1_bridge,
                    transcoder: g
                        .transcoder
                        .as_ref()
                        .map(crate::Transcoder::from_snapshot)
                        .transpose()
                        .map_err(|e| self.err(format!("{at}.action.grpc.transcoder"), e))?
                        .map(Arc::new),
                    ..proxy(
                        p,
                        self.target(&p.target, &format!("{at}.action.grpc.proxy.target"))?,
                    )
                }
            }),
            Some(action::Kind::Tunnel(t)) => Action::Tunnel({
                let p = t.proxy.as_ref().expect("validated");
                proxy(
                    p,
                    self.target(&p.target, &format!("{at}.action.tunnel.proxy.target"))?,
                )
            }),
            Some(action::Kind::Return(r)) => {
                Action::Return(self.ret(r, &format!("{at}.action.return"))?)
            }
            Some(action::Kind::StubStatus(_)) => Action::StubStatus,
            Some(action::Kind::EmptyGif(_)) => Action::EmptyGif,
            None => unreachable!("validated"),
        };
        Ok(Route {
            id: route.id.as_str().into(),
            cond: Cond::build(route).map_err(|(f, e)| self.err(format!("{at}.{f}"), e))?,
            action,
            rewrites: self.rewrites(&route.rewrites, &format!("{at}.rewrites"))?,
            error_pages: self.error_pages(&route.error_pages, &format!("{at}.error_pages"))?,
            response_headers: self.header_ops(
                route.response_headers.as_ref(),
                &format!("{at}.response_headers"),
            )?,
            response_trailers: trailers(
                self.header_values(&route.response_trailers, &format!("{at}.response_trailers"))?,
            ),
            request_headers: self.header_ops(
                route.request_headers.as_ref(),
                &format!("{at}.request_headers"),
            )?,
            access_log: route.access_log,
            tracer: route.tracer,
            access: match &route.access {
                Some(a) => access::access(
                    a,
                    self.rate_zones,
                    self.conn_zones,
                    self.upstreams,
                    self.wasm_modules,
                    self.names,
                )
                .map_err(|(f, e)| self.err(format!("{at}.access.{f}"), e))?,
                None => Access::default(),
            },
            bandwidth: route.bandwidth.as_ref().and_then(access::bandwidth),
            admission: match route.admission {
                Some(z) if z as usize >= self.admission_zones => {
                    return Err(self.err(format!("{at}.admission"), "no such admission zone"));
                }
                z => z,
            },
            decompressors: crate::compression::decompressors(&route.decompressors)
                .map_err(|(f, e)| self.err(format!("{at}.decompressors{f}"), e))?,
            shared_bandwidths: route
                .shared_bandwidths
                .iter()
                .enumerate()
                .map(|(i, b)| {
                    access::shared_bandwidth(b, self.bandwidth_zones)
                        .map_err(|(f, e)| self.err(format!("{at}.shared_bandwidths[{i}].{f}"), e))
                })
                .collect::<Result<_, _>>()?,
            compression: self
                .compression(route.compression.as_ref(), &format!("{at}.compression"))?,
            cache: route
                .cache
                .as_ref()
                .map(|c| cache::build(c, self.cache_zones, self.names).map(Box::new))
                .transpose()
                .map_err(|(f, e)| self.err(format!("{at}.cache.{f}"), e))?,
            filters: self.filters(route.filters.as_ref(), &format!("{at}.filters"))?,
            internal: route.internal,
            post_action: self.post_action(route.post_action.as_ref()),
            mirror: route
                .mirror
                .as_ref()
                .map(|m| filters::mirror(m, self.named_base).map(Box::new))
                .transpose()
                .map_err(|(f, e)| self.err(format!("{at}.mirror.{f}"), e))?,
            fault: self.fault(route.fault.as_ref(), &format!("{at}.fault"))?,
            cors: route
                .cors
                .as_ref()
                .map(|c| crate::cors::Cors::build(c).map(Box::new))
                .transpose()
                .map_err(|(f, e)| self.err(format!("{at}.cors.{f}"), e))?,
            edits: match route.action.as_ref().and_then(|a| a.kind.as_ref()) {
                Some(action::Kind::Proxy(p)) => Some((p, "proxy")),
                Some(action::Kind::Gateway(g)) => g.proxy.as_ref().map(|p| (p, "gateway.proxy")),
                Some(action::Kind::Memcached(m)) => {
                    m.proxy.as_ref().map(|p| (p, "memcached.proxy"))
                }
                Some(action::Kind::Grpc(g)) => g.proxy.as_ref().map(|p| (p, "grpc.proxy")),
                Some(action::Kind::Tunnel(t)) => t.proxy.as_ref().map(|p| (p, "tunnel.proxy")),
                _ => None,
            }
            .map(|(p, kind)| {
                crate::edits::build(p, self.names)
                    .map_err(|(f, e)| self.err(format!("{at}.action.{kind}.{f}"), e))
            })
            .transpose()?
            .flatten()
            .map(Box::new),
            http: Http::build(route.http.as_ref(), self.default_http, self.names)
                .map_err(|(f, e)| self.err(format!("{at}.http.{f}"), e))?,
            children: None,
        })
    }

    fn fault(&self, f: Option<&ir::Fault>, at: &str) -> Result<Option<Fault>, BuildError> {
        let Some(f) = f else { return Ok(None) };
        if f.delay_basis_points > 10_000 || f.abort_basis_points > 10_000 {
            return Err(self.err(at, "shares must be at most 10000 basis points"));
        }
        if f.abort_status != 0 && !(400..=599).contains(&f.abort_status) {
            return Err(self.err(format!("{at}.abort_status"), "must be 400 to 599"));
        }
        let delay = f.delay_ms != 0 && f.delay_basis_points != 0;
        let abort = f.abort_status != 0 && f.abort_basis_points != 0;
        Ok((delay || abort).then(|| Fault {
            delay: Duration::from_millis(if delay { u64::from(f.delay_ms) } else { 0 }),
            delay_bp: if delay { f.delay_basis_points } else { 0 },
            abort_status: if abort { f.abort_status as u16 } else { 0 },
            abort_bp: if abort { f.abort_basis_points } else { 0 },
        }))
    }

    fn post_action(&self, p: Option<&ir::PostAction>) -> Option<PostAction> {
        Some(match p?.target.as_ref()? {
            post_action::Target::Uri(u) => PostAction::Uri(u.as_bytes().into()),
            post_action::Target::Named(n) => PostAction::Route(self.named_base + n),
        })
    }

    fn local_replies(
        &self,
        l: Option<&ir::LocalReplies>,
    ) -> Result<Option<Arc<LocalReplies>>, BuildError> {
        let Some(l) = l else { return Ok(None) };
        Ok(Some(Arc::new(LocalReplies {
            mappers: self.local_reply_mappers(&l.mappers, "local_replies.mappers")?,
            format: self.local_reply_format(l.format.as_ref(), "local_replies")?,
            custom: self.local_reply_mappers(&l.custom, "local_replies.custom")?,
        })))
    }

    fn local_reply_mappers(
        &self,
        list: &[ir::LocalReplyMapper],
        at: &str,
    ) -> Result<Box<[LocalReplyMapper]>, BuildError> {
        list.iter()
            .enumerate()
            .map(|(i, m)| {
                let at = format!("{at}[{i}]");
                Ok(LocalReplyMapper {
                    expr: crate::cond::Expr::compile(&m.expr)
                        .map_err(|e| self.err(format!("{at}.expr"), e))?,
                    status: match m.status {
                        0 => None,
                        s @ 200..=599 => Some(s as u16),
                        _ => return Err(self.err(format!("{at}.status"), "must be 200 to 599")),
                    },
                    body: m.body.as_ref().map(|b| b.as_bytes().into()),
                    format: self.local_reply_format(m.format.as_ref(), &at)?,
                    headers: self.header_ops(m.headers.as_ref(), &format!("{at}.headers"))?,
                })
            })
            .collect()
    }

    fn proxy_status(
        &self,
        p: Option<&ir::ProxyStatus>,
    ) -> Result<Option<Arc<ProxyStatus>>, BuildError> {
        let Some(p) = p else { return Ok(None) };
        if p.name.is_empty() || p.name.bytes().any(|c| c < b' ' || c == 0x7f) {
            return Err(self.err("proxy_status.name", "not a header value"));
        }
        Ok(Some(Arc::new(ProxyStatus {
            name: p.name.as_bytes().into(),
            details: !p.no_details,
            flags: !p.no_flags,
            recommended_status: p.recommended_status,
        })))
    }

    fn local_reply_format(
        &self,
        f: Option<&ir::LocalReplyFormat>,
        at: &str,
    ) -> Result<Option<LocalReplyFormat>, BuildError> {
        let Some(f) = f else { return Ok(None) };
        if f.content_type.bytes().any(|c| c < b' ' || c == 0x7f) {
            return Err(self.err(format!("{at}.format.content_type"), "not a header value"));
        }
        if f.omit_empty && f.escape_json {
            return Err(self.err(
                format!("{at}.format.omit_empty"),
                "cannot be used with escape_json",
            ));
        }
        let content_type = match &*f.content_type {
            "" if f.escape_json => "application/json",
            "" => "text/plain",
            t => t,
        };
        Ok(Some(LocalReplyFormat {
            text: self.template(&f.text, &format!("{at}.format.text"))?,
            escape_json: f.escape_json,
            omit_empty: f.omit_empty,
            content_type: content_type.as_bytes().into(),
        }))
    }

    fn header_ops(&self, ops: Option<&ir::HeaderOps>, at: &str) -> Result<HeaderOps, BuildError> {
        header_ops(ops, self.names, at).map_err(|(field, e)| self.err(field, e))
    }

    fn header_values(
        &self,
        list: &[ir::HeaderValue],
        at: &str,
    ) -> Result<Box<[HeaderValue]>, BuildError> {
        header_values(list, self.names, at).map_err(|(field, e)| self.err(field, e))
    }

    fn gateway(&self, g: &ir::GatewayAction, at: &str) -> Result<Gateway, BuildError> {
        use ir::gateway_action::Protocol as P;
        let protocol = match g.protocol() {
            P::Uwsgi => GatewayProtocol::Uwsgi,
            P::Scgi => GatewayProtocol::Scgi,
            P::Fastcgi | P::Unspecified => GatewayProtocol::FastCgi,
        };
        let params = g
            .params
            .iter()
            .enumerate()
            .map(|(i, p)| {
                if p.name.is_empty() || p.name.bytes().any(|c| c == 0) {
                    return Err(self.err(format!("{at}.params[{i}].name"), "must not be empty"));
                }
                Ok(GatewayParam {
                    name: p.name.as_bytes().into(),
                    value: self.template(&p.value, &format!("{at}.params[{i}].value"))?,
                    if_not_empty: p.if_not_empty,
                })
            })
            .collect::<Result<_, _>>()?;
        let split_path_info = if g.split_path_info.is_empty() {
            None
        } else {
            Some(
                Pattern::new(&g.split_path_info, false)
                    .map_err(|e| self.err(format!("{at}.split_path_info"), e))?,
            )
        };
        Ok(Gateway {
            protocol,
            proxy: {
                let p = g.proxy.as_ref().expect("validated");
                proxy(p, self.target(&p.target, &format!("{at}.proxy.target"))?)
            },
            params,
            pass_request_headers: g.pass_request_headers,
            document_root: g.document_root.trim_end_matches('/').as_bytes().into(),
            index: g.index.as_bytes().into(),
            split_path_info,
            catch_stderr: g
                .catch_stderr
                .iter()
                .filter(|s| !s.is_empty())
                .map(|s| s.as_bytes().into())
                .collect(),
            uwsgi_string: g.uwsgi_string.as_bytes().into(),
        })
    }

    fn ret(&self, r: &ir::ReturnAction, at: &str) -> Result<Return, BuildError> {
        Ok(Return {
            status: r.status as u16,
            text: self.template(&r.text, &format!("{at}.text"))?,
        })
    }

    fn try_files(&self, t: &ir::TryFiles, at: &str) -> Result<TryFiles, BuildError> {
        let files = t
            .files
            .iter()
            .enumerate()
            .map(|(i, f)| self.template(f, &format!("{at}.files[{i}]")))
            .collect::<Result<_, _>>()?;
        let fallback = match t.fallback.as_ref().expect("validated") {
            try_files::Fallback::Uri(u) => Fallback::Uri(self.template(u, &format!("{at}.uri"))?),
            try_files::Fallback::Status(s) => Fallback::Status(*s as u16),
            try_files::Fallback::Named(n) => Fallback::Route(self.named_base + n),
        };
        Ok(TryFiles { files, fallback })
    }

    fn rewrites(&self, rs: &[ir::Rewrite], at: &str) -> Result<Box<[Rewrite]>, BuildError> {
        rs.iter()
            .enumerate()
            .map(|(i, r)| self.rewrite(r, &format!("{at}[{i}]")))
            .collect()
    }

    fn rewrite(&self, r: &ir::Rewrite, at: &str) -> Result<Rewrite, BuildError> {
        Ok(match &r.step {
            None => {
                let regex = Pattern::new(&r.regex, false)
                    .map_err(|e| self.err(format!("{at}.regex"), e))?;
                let (repl, add_args) = match r.replacement.strip_suffix('?') {
                    Some(rest) => (rest, false),
                    None => (r.replacement.as_str(), true),
                };
                Rewrite::Rule(RewriteRule {
                    regex,
                    replacement: self.template(repl, &format!("{at}.replacement"))?,
                    flag: match r.flag() {
                        rewrite::Flag::Unspecified => RewriteFlag::None,
                        rewrite::Flag::Last => RewriteFlag::Last,
                        rewrite::Flag::Break => RewriteFlag::Break,
                        rewrite::Flag::Redirect => RewriteFlag::Redirect,
                        rewrite::Flag::Permanent => RewriteFlag::Permanent,
                    },
                    add_args,
                    absolute: ["http://", "https://", "$scheme"]
                        .iter()
                        .any(|p| r.replacement.starts_with(p)),
                })
            }
            Some(rewrite::Step::Break(_)) => Rewrite::Break,
            Some(rewrite::Step::Return(ret)) => {
                Rewrite::Return(self.ret(ret, &format!("{at}.return"))?)
            }
            Some(rewrite::Step::Set(set)) => {
                // nginx set may also overwrite a map, geo or other lookup.
                let var = self
                    .names
                    .iter()
                    .position(|n| **n == *set.name)
                    .ok_or_else(|| {
                        self.err(
                            format!("{at}.set.name"),
                            format!("${} is not a set variable", set.name),
                        )
                    })?;
                Rewrite::Set {
                    var: var as u32,
                    value: self.template(&set.value, &format!("{at}.set.value"))?,
                }
            }
            Some(rewrite::Step::If(c)) => {
                let at = format!("{at}.if");
                let value = self.template(&c.value, &format!("{at}.value"))?;
                let cond = match c.op() {
                    rewrite_if::Op::Unspecified => RewriteCond::Truth(value),
                    rewrite_if::Op::Equal => RewriteCond::Equal(
                        value,
                        self.template(&c.operand, &format!("{at}.operand"))?,
                    ),
                    rewrite_if::Op::Regex => RewriteCond::Regex(
                        value,
                        Pattern::new(&c.operand, c.caseless)
                            .map_err(|e| self.err(format!("{at}.operand"), e))?,
                    ),
                    rewrite_if::Op::File => RewriteCond::File(value, FileTest::File),
                    rewrite_if::Op::Directory => RewriteCond::File(value, FileTest::Directory),
                    rewrite_if::Op::Exists => RewriteCond::File(value, FileTest::Exists),
                    rewrite_if::Op::Executable => RewriteCond::File(value, FileTest::Executable),
                };
                Rewrite::If(RewriteIf {
                    cond,
                    negate: c.negate,
                    then: self.rewrites(&c.then, &format!("{at}.then"))?,
                    route: c.route.map(|n| self.named_base + n),
                })
            }
        })
    }

    fn error_pages(&self, eps: &[ir::ErrorPage], at: &str) -> Result<Box<[ErrorPage]>, BuildError> {
        eps.iter()
            .enumerate()
            .map(|(i, e)| {
                let target = match e.target.as_ref().expect("validated") {
                    error_page::Target::Uri(u) => {
                        ErrorTarget::Uri(self.template(u, &format!("{at}[{i}].uri"))?)
                    }
                    error_page::Target::Named(n) => ErrorTarget::Route(self.named_base + n),
                };
                Ok(ErrorPage {
                    codes: e.codes.iter().map(|&c| c as u16).collect(),
                    target,
                    status: e.status.map(|s| s as u16),
                    keep_status: e.keep_status,
                })
            })
            .collect()
    }
}

impl Runtime {
    /// A runtime with nothing configured: no listeners, so no traffic. The
    /// state of a proxy before its first snapshot.
    pub fn empty() -> Self {
        Self {
            revision: 0,
            listeners: Box::default(),
            sites: Box::default(),
            upstreams: Box::default(),
            certificates: Box::default(),
            access_logs: Box::default(),
            tracers: Box::default(),
            rate_zones: Box::default(),
            conn_zones: Box::default(),
            bandwidth_zones: Box::default(),
            admission_zones: Box::default(),
            streams: Box::default(),
            mails: Box::default(),
            lookups: Arc::from([]),
            compressions: Arc::from([]),
            cache_zones: Box::default(),
            wasm_modules: Box::default(),
        }
    }

    /// Keeps only what `node` serves: listeners, streams and mail servers
    /// that name other nodes lose their addresses, so they are neither
    /// bound nor matched. A node ID "<name>/<member>" is a member of pool
    /// `name` and serves what names `name`, as replicas of one Deployment
    /// do. `snap` is the snapshot this was built from; indexes into it stay
    /// valid.
    /// Gives upstreams that prefer the proxy's zone that `zone`, and their
    /// discovered targets the zones in `zones`. `snap` is the snapshot
    /// this was built from.
    pub fn for_zone(&mut self, snap: &ir::Snapshot, zone: &str, zones: &Zones) {
        for (up, ir) in self.upstreams.iter_mut().zip(&snap.upstreams) {
            if !ir.prefer_zone || zone.is_empty() {
                continue;
            }
            up.zone = zone.into();
            let Some(found) = zones.get(&*up.id) else {
                continue;
            };
            for t in up.targets.iter_mut() {
                if let (TargetAddr::Inet(a), true) = (&t.addr, t.zone.is_empty())
                    && let Some(z) = found.get(a)
                {
                    t.zone = z.clone();
                }
            }
        }
    }

    pub fn for_node(&mut self, snap: &ir::Snapshot, node: &str) {
        let pool = node.split_once('/').map_or(node, |(p, _)| p);
        let other =
            |nodes: &[String]| !nodes.is_empty() && !nodes.iter().any(|n| n == node || n == pool);
        for (l, ir) in self.listeners.iter_mut().zip(&snap.listeners) {
            if other(&ir.nodes) {
                l.addrs = Box::default();
            }
        }
        for (s, ir) in self.streams.iter_mut().zip(&snap.streams) {
            if other(&ir.nodes) {
                s.addrs = Box::default();
            }
        }
        for (m, ir) in self.mails.iter_mut().zip(&snap.mails) {
            if other(&ir.nodes) {
                m.addrs = Box::default();
            }
        }
    }

    /// How request heads on `l` are read: as `site`, the one of the
    /// connection's destination, says, or else `l`.
    pub fn head<'a>(&'a self, l: &'a Listener, site: Option<u32>) -> &'a RequestHead {
        site.and_then(|s| self.sites[s as usize].head.as_ref())
            .unwrap_or(&l.head)
    }

    /// The listener bound to `addr`. Snapshots are small and a connection
    /// looks this up once per request, so a scan beats a map here.
    pub fn listener(&self, addr: SocketAddr) -> Option<&Listener> {
        self.listeners.iter().find(|l| l.addrs.contains(&addr))
    }
}

impl Hosts {
    fn add(&mut self, names: &[ir::HostMatch], regex: &[Arc<Pattern>], site: u32) {
        // The control plane rejects the same name on one listener twice;
        // keep the first in case an older one did not, like nginx keeps the
        // first server with a duplicate name.
        fn put(map: &mut Map<u32>, key: &str, site: u32) {
            map.entry(key.to_ascii_lowercase().into_bytes().into())
                .or_insert(site);
        }
        for h in names {
            let v = h.value.as_str();
            match h.kind() {
                host_match::Kind::Exact => put(&mut self.exact, v, site),
                host_match::Kind::Wildcard => {
                    if let Some(name) = v.strip_prefix("*.") {
                        put(&mut self.head, name, site);
                    } else if let Some(name) = v.strip_suffix(".*") {
                        put(&mut self.tail, name, site);
                    } else if let Some(name) = v.strip_prefix('.') {
                        put(&mut self.head, name, site);
                        put(&mut self.head_self, name, site);
                    }
                    // Any other form never matches, as the control plane
                    // does not produce it.
                }
                host_match::Kind::Regex | host_match::Kind::Unspecified => {}
            }
        }
        self.regex
            .extend(regex.iter().map(|p| (Arc::clone(p), site)));
    }

    /// nginx server_name order: exact, longest `*.name`, longest `name.*`,
    /// first regex.
    fn find(&self, host: &[u8]) -> Result<Option<u32>, MatchError> {
        if let Some(&s) = self.exact.get(host) {
            return Ok(Some(s));
        }
        if !self.head.is_empty() {
            if let Some(&s) = self.head_self.get(host) {
                return Ok(Some(s));
            }
            // Suffixes after each dot, longest first.
            for (i, _) in host.iter().enumerate().filter(|&(_, &b)| b == b'.') {
                if let Some(&s) = self.head.get(&host[i + 1..]) {
                    return Ok(Some(s));
                }
            }
        }
        if !self.tail.is_empty() {
            // Prefixes before each dot, longest first.
            for (i, _) in host.iter().enumerate().rev().filter(|&(_, &b)| b == b'.') {
                if let Some(&s) = self.tail.get(&host[..i]) {
                    return Ok(Some(s));
                }
            }
        }
        for (p, s) in &self.regex {
            if p.is_match(host)? {
                return Ok(Some(*s));
            }
        }
        Ok(None)
    }
}

impl Listener {
    /// Finds the site for a Host value. `host` must be lowercase with any port
    /// and trailing dot removed.
    pub fn site(&self, host: Option<&[u8]>) -> Result<Option<u32>, MatchError> {
        let found = match host {
            Some(h) => self.hosts.find(h)?,
            None => None,
        };
        Ok(found.or(self.default_site))
    }

    /// The sites of the narrowest destination that has `to`, and its prefix
    /// length.
    fn narrowest(&self, to: SocketAddr) -> Option<(u8, &Destination)> {
        if let Some(d) = self.destinations.get(&to) {
            return Some((if to.is_ipv4() { 32 } else { 128 }, d));
        }
        let (b, d) = self.blocks.iter().find(|(b, _)| b.contains(to))?;
        Some((b.net.bits(), d))
    }

    /// Whether `stream`, the listener's `destination_stream`, takes the
    /// connections to `to`: a site with a narrower destination goes first.
    pub fn streams(&self, stream: &Stream, to: SocketAddr) -> bool {
        stream
            .serves(to)
            .is_some_and(|s| self.narrowest(to).is_none_or(|(bits, _)| s >= bits))
    }

    /// Whether connections to `to` are for a workload, if it is one of this
    /// waypoint: no site has the destination.
    pub fn takes_workload(&self, to: SocketAddr) -> bool {
        !self.waypoint.is_empty() && self.narrowest(to).is_none()
    }

    /// The site for connections to `to`, the destination of their PROXY
    /// protocol header, from a client of `namespace`.
    pub fn destination_site(&self, to: SocketAddr, namespace: Option<&str>) -> Option<u32> {
        let (_, d) = self.narrowest(to)?;
        namespace
            .and_then(|n| d.namespaces.get(n))
            .copied()
            .or(d.any)
    }

    /// Finds the site for a request: by its host, or for one without a
    /// host the site named "" (nginx looks the empty name up), else the
    /// default site.
    pub fn request_site(&self, host: Option<&[u8]>) -> Result<Option<u32>, MatchError> {
        match host {
            Some(_) => self.site(host),
            None => Ok(self
                .hosts
                .exact
                .get(&b""[..])
                .copied()
                .or(self.default_site)),
        }
    }
}

enum Found {
    None,
    /// A prefix route; regexes of enclosing levels may still win.
    Prefix(u32),
    /// An exact or regex route.
    Final(u32),
}

impl Site {
    /// Finds the route for a normalized path in nginx location order
    /// (`ngx_http_core_find_location`): an exact match wins; otherwise the
    /// longest prefix is found and its nested routes are searched the same
    /// way, where an exact or regex match wins outright; unless that prefix
    /// is `^~`, the regexes of this level are tried in definition order;
    /// otherwise the deepest prefix found wins. A regex match replaces
    /// `caps`.
    ///
    /// Route conditions are checked once the path selected a route; a route
    /// whose conditions fail is skipped as if its path did not match.
    ///
    /// Each tier is searched this way on its own, and the first with a match
    /// wins.
    pub fn route(&self, f: &dyn Facts, caps: &mut Captures) -> Result<Option<u32>, MatchError> {
        for level in &self.tiers {
            if let Found::Prefix(r) | Found::Final(r) = self.find(level, f, caps)? {
                return Ok(Some(r));
            }
        }
        Ok(None)
    }

    /// The first route of `group` whose conditions hold.
    fn pick(&self, group: &[u32], f: &dyn Facts) -> Result<Option<u32>, MatchError> {
        for &r in group {
            let route = &self.routes[r as usize];
            match &route.cond {
                Some(c) if !c.holds(f, route.cors.is_some())? => {}
                _ => return Ok(Some(r)),
            }
        }
        Ok(None)
    }

    fn find(&self, level: &Level, f: &dyn Facts, caps: &mut Captures) -> Result<Found, MatchError> {
        let path = f.path();
        if let Some(g) = level.exact.get(path)
            && let Some(r) = self.pick(g, f)?
        {
            return Ok(Found::Final(r));
        }
        let mut found = Found::None;
        let mut noregex = false;
        for p in level.prefixes.iter().filter(|p| path.starts_with(&p.path)) {
            let Some(r) = self.pick(&p.routes, f)? else {
                continue;
            };
            found = Found::Prefix(r);
            noregex = p.priority;
            if let Some(children) = &self.routes[r as usize].children {
                match self.find(children, f, caps)? {
                    Found::Final(r) => return Ok(Found::Final(r)),
                    Found::Prefix(r) => found = Found::Prefix(r),
                    Found::None => {}
                }
            }
            break;
        }
        if !noregex {
            for (p, r) in &level.regex {
                if p.captures(path, caps)?
                    && let route = &self.routes[*r as usize]
                    && route
                        .cond
                        .as_ref()
                        .map_or(Ok(true), |c| c.holds(f, route.cors.is_some()))?
                {
                    return Ok(Found::Final(*r));
                }
            }
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A GET for a path, without headers.
    struct Path<'a, P: AsRef<[u8]> + ?Sized>(&'a P);

    impl<P: AsRef<[u8]> + ?Sized> Facts for Path<'_, P> {
        fn method(&self) -> &[u8] {
            b"GET"
        }
        fn path(&self) -> &[u8] {
            self.0.as_ref()
        }
        fn uri(&self) -> &[u8] {
            self.0.as_ref()
        }
        fn args(&self) -> &[u8] {
            b""
        }
        fn host(&self) -> &[u8] {
            b""
        }
        fn scheme(&self) -> &[u8] {
            b"http"
        }
        fn remote_addr(&self) -> std::net::IpAddr {
            std::net::Ipv4Addr::LOCALHOST.into()
        }
        fn find_header(&self, _: &mut dyn FnMut(&[u8], &[u8]) -> bool) -> bool {
            false
        }
    }
    use proxelo_api::snapshot::v1::{
        Action as IrAction, HostMatch, Listener as IrListener, PathMatch, ProxyAction,
        Route as IrRoute, Site as IrSite, StaticAction, Target as IrTarget, Upstream as IrUpstream,
        host_match,
    };

    fn route(kind: path_match::Kind, value: &str, upstream: u32) -> IrRoute {
        IrRoute {
            path: Some(PathMatch {
                kind: kind as i32,
                value: value.into(),
            }),
            action: Some(IrAction {
                kind: Some(action::Kind::Proxy(ProxyAction {
                    upstream,
                    ..Default::default()
                })),
            }),
            ..Default::default()
        }
    }

    fn named(listeners: Vec<u32>, hosts: &[(host_match::Kind, &str)]) -> IrSite {
        IrSite {
            listeners,
            hostnames: hosts
                .iter()
                .map(|&(kind, value)| HostMatch {
                    kind: kind as i32,
                    value: value.into(),
                })
                .collect(),
            ..Default::default()
        }
    }

    fn site(listeners: Vec<u32>, hosts: &[&str], routes: Vec<IrRoute>) -> IrSite {
        IrSite {
            listeners,
            hostnames: hosts
                .iter()
                .map(|h| HostMatch {
                    kind: host_match::Kind::Exact as i32,
                    value: (*h).into(),
                })
                .collect(),
            routes,
            ..Default::default()
        }
    }

    fn snapshot(sites: Vec<IrSite>, default_site: Option<u32>) -> ir::Snapshot {
        ir::Snapshot {
            revision: 7,
            listeners: vec![IrListener {
                address: "127.0.0.1:8080".into(),
                default_site,
                ..Default::default()
            }],
            sites,
            upstreams: vec![IrUpstream {
                targets: vec![IrTarget {
                    address: "127.0.0.1:9000".into(),
                    weight: 0,
                    ..Default::default()
                }],
                keepalive_idle: 4,
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn destination_sites() {
        let to = |addr: &str, namespace: &str| IrSite {
            destinations: vec![addr.into()],
            source_namespace: namespace.into(),
            ..site(vec![0], &[], vec![])
        };
        let snap = snapshot(
            vec![
                to("10.96.0.9:80", ""),
                to("10.96.0.9:80", "shop"),
                to("10.96.0.9:80", ""),
                to("[fd00::9]:80", "shop"),
            ],
            None,
        );
        let rt = Runtime::build(&snap).unwrap();
        let l = &rt.listeners[0];
        let v4 = "10.96.0.9:80".parse().unwrap();
        assert_eq!(l.destination_site(v4, None), Some(0));
        assert_eq!(l.destination_site(v4, Some("other")), Some(0));
        assert_eq!(l.destination_site(v4, Some("shop")), Some(1));
        let v6 = "[fd00::9]:80".parse().unwrap();
        assert_eq!(l.destination_site(v6, Some("shop")), Some(3));
        assert_eq!(l.destination_site(v6, None), None);
        let port = "10.96.0.9:81".parse().unwrap();
        assert_eq!(l.destination_site(port, None), None);
        // Another destination's traffic does not end at one of them.
        assert_eq!(l.request_site(Some(b"other")), Ok(None));

        // The narrowest block, whatever the order.
        let snap = snapshot(
            vec![
                to("10.0.0.0/8:80", ""),
                to("10.96.0.0/16:80", ""),
                to("10.96.0.9:80", ""),
                to("[fd00::]/8:80", ""),
            ],
            None,
        );
        let rt = Runtime::build(&snap).unwrap();
        for (addr, want) in [
            ("10.1.0.1:80", Some(0)),
            ("10.96.0.1:80", Some(1)),
            ("10.96.0.9:80", Some(2)),
            ("[fd12::1]:80", Some(3)),
            ("10.96.0.1:81", None),
            ("11.0.0.1:80", None),
        ] {
            let to = addr.parse().unwrap();
            assert_eq!(rt.listeners[0].destination_site(to, None), want, "{addr}");
        }
        for bad in ["10.96.0.0/33:80", "10.96.0.0/16", "fd00::/8:80", "a/8:80"] {
            assert!(
                Runtime::build(&snapshot(vec![to(bad, "")], None)).is_err(),
                "{bad}"
            );
        }

        let snap = snapshot(vec![to("10.96.0.9", "")], None);
        let error = Runtime::build(&snap).unwrap_err().to_string();
        assert!(error.contains("destinations[0]"), "{error}");
    }

    #[test]
    fn host_lookup_and_default_site() {
        let snap = snapshot(
            vec![
                site(vec![0], &["a.example"], vec![]),
                site(vec![0], &["b.example", "c.example"], vec![]),
            ],
            None,
        );
        let rt = Runtime::build(&snap).unwrap();
        let l = &rt.listeners[0];
        assert_eq!(l.site(Some(b"a.example")), Ok(Some(0)));
        assert_eq!(l.site(Some(b"c.example")), Ok(Some(1)));
        assert_eq!(
            l.site(Some(b"other")),
            Ok(Some(0)),
            "first site is the default"
        );
        assert_eq!(l.site(None), Ok(Some(0)));
        assert_eq!(l.request_site(None), Ok(Some(0)));
        assert_eq!(l.request_site(Some(b"c.example")), Ok(Some(1)));

        // server_name "": a request without a host takes that site, while
        // error pages and a handshake without SNI keep the default.
        let mut named = snap.clone();
        named.sites[1].hostnames.push(HostMatch {
            kind: host_match::Kind::Exact as i32,
            value: String::new(),
        });
        let rt = Runtime::build(&named).unwrap();
        assert_eq!(rt.listeners[0].request_site(None), Ok(Some(1)));
        assert_eq!(rt.listeners[0].site(None), Ok(Some(0)));
        assert_eq!(rt.listeners[0].site(Some(b"")), Ok(Some(1)));

        let snap = snapshot(snap.sites, Some(1));
        let rt = Runtime::build(&snap).unwrap();
        assert_eq!(rt.listeners[0].site(Some(b"other")), Ok(Some(1)));
    }

    #[test]
    fn listener_without_sites_has_no_default() {
        let rt = Runtime::build(&snapshot(vec![], None)).unwrap();
        assert_eq!(rt.listeners[0].site(Some(b"a")), Ok(None));
    }

    #[test]
    fn location_order() {
        use path_match::Kind::{Exact, Prefix};
        let snap = snapshot(
            vec![site(
                vec![0],
                &[],
                vec![
                    route(Prefix, "/", 0),
                    route(Prefix, "/api/", 0),
                    route(Exact, "/api/", 0),
                    route(Prefix, "/api/v1/", 0),
                    route(Prefix, "/api/", 0),
                ],
            )],
            None,
        );
        let rt = Runtime::build(&snap).unwrap();
        let s = &rt.sites[0];
        assert_eq!(s.route(&Path(b"/"), &mut Captures::default()), Ok(Some(0)));
        assert_eq!(
            s.route(&Path(b"/index.html"), &mut Captures::default()),
            Ok(Some(0))
        );
        assert_eq!(
            s.route(&Path(b"/api"), &mut Captures::default()),
            Ok(Some(0))
        );
        assert_eq!(
            s.route(&Path(b"/api/"), &mut Captures::default()),
            Ok(Some(2)),
            "exact wins over prefix"
        );
        assert_eq!(
            s.route(&Path(b"/api/x"), &mut Captures::default()),
            Ok(Some(1)),
            "first duplicate prefix wins"
        );
        assert_eq!(
            s.route(&Path(b"/api/v1/x"), &mut Captures::default()),
            Ok(Some(3)),
            "longest prefix wins"
        );
    }

    #[test]
    fn server_name_order() {
        use host_match::Kind::{Exact, Regex, Wildcard};
        let snap = snapshot(
            vec![
                named(vec![0], &[(Exact, "default.test")]),
                named(vec![0], &[(Wildcard, "*.example.com")]),
                named(vec![0], &[(Wildcard, "*.api.example.com")]),
                named(vec![0], &[(Wildcard, "mail.*")]),
                named(vec![0], &[(Wildcard, "mail.example.*")]),
                named(vec![0], &[(Regex, r"^(www\.)?shop\d+\.")]),
                named(vec![0], &[(Regex, r"^www\.")]),
                named(
                    vec![0],
                    &[(Wildcard, ".dot.test"), (Exact, "exact.example.com")],
                ),
                named(vec![0], &[(Regex, r"^MiXeD\.test$")]),
            ],
            None,
        );
        let rt = Runtime::build(&snap).unwrap();
        let names: Vec<&[u8]> = rt.sites.iter().map(|s| &*s.server_name).collect();
        assert_eq!(names[0], b"default.test");
        assert_eq!(names[1], b"*.example.com");
        assert_eq!(names[5], br"~^(www\.)?shop\d+\.");
        assert_eq!(names[7], b"dot.test", "the first name, without its dot");
        let l = &rt.listeners[0];
        let site = |h: &[u8]| l.site(Some(h)).unwrap();
        assert_eq!(site(b"exact.example.com"), Some(7), "exact before wildcard");
        assert_eq!(site(b"a.example.com"), Some(1));
        assert_eq!(site(b"a.b.example.com"), Some(1), "* covers several labels");
        assert_eq!(
            site(b"x.api.example.com"),
            Some(2),
            "longest leading wildcard"
        );
        assert_eq!(site(b"example.com"), Some(0), "*.name does not match name");
        assert_eq!(
            site(b"mail.example.org"),
            Some(4),
            "longest trailing wildcard"
        );
        assert_eq!(site(b"mail.test"), Some(3));
        assert_eq!(
            site(b"mail.example.com"),
            Some(1),
            "leading before trailing"
        );
        assert_eq!(site(b"www.shop1.test"), Some(5), "first regex in order");
        assert_eq!(site(b"www.other.test"), Some(6));
        assert_eq!(site(b"dot.test"), Some(7), ".name matches name");
        assert_eq!(site(b"a.dot.test"), Some(7), ".name matches subdomains");
        assert_eq!(
            site(b"mixed.test"),
            Some(8),
            "server_name regex is caseless"
        );
        assert_eq!(site(b"nothing.test"), Some(0), "default site");
    }

    #[test]
    fn location_regex_order() {
        use path_match::Kind::{Exact, Prefix, PrefixPriority, Regex, RegexCi};
        let snap = snapshot(
            vec![site(
                vec![0],
                &[],
                vec![
                    route(Prefix, "/", 0),
                    route(PrefixPriority, "/static/", 0),
                    route(Regex, r"\.php$", 0),
                    route(RegexCi, r"\.(png|jpg)$", 0),
                    route(Prefix, "/images/", 0),
                    route(Exact, "/logo.png", 0),
                    route(Regex, r"\.png$", 0),
                    route(Prefix, "/static/deep/", 0),
                ],
            )],
            None,
        );
        let rt = Runtime::build(&snap).unwrap();
        let s = &rt.sites[0];
        assert_eq!(
            s.route(&Path(b"/logo.png"), &mut Captures::default()),
            Ok(Some(5)),
            "exact before regex"
        );
        assert_eq!(
            s.route(&Path(b"/static/a.php"), &mut Captures::default()),
            Ok(Some(1)),
            "^~ skips regex"
        );
        assert_eq!(
            s.route(&Path(b"/static/deep/a.php"), &mut Captures::default()),
            Ok(Some(2)),
            "longer plain prefix does not stop regex"
        );
        assert_eq!(
            s.route(&Path(b"/images/a.PNG"), &mut Captures::default()),
            Ok(Some(3)),
            "regex beats prefix"
        );
        assert_eq!(
            s.route(&Path(b"/a.png"), &mut Captures::default()),
            Ok(Some(3)),
            "first regex in order"
        );
        assert_eq!(
            s.route(&Path(b"/a.Png"), &mut Captures::default()),
            Ok(Some(3))
        );
        assert_eq!(
            s.route(&Path(b"/a.PHP"), &mut Captures::default()),
            Ok(Some(0)),
            "~ is case-sensitive"
        );
        assert_eq!(
            s.route(&Path(b"/images/a.gif"), &mut Captures::default()),
            Ok(Some(4)),
            "longest prefix"
        );
    }

    #[test]
    fn catastrophic_regex_fails_instead_of_running() {
        let snap = snapshot(
            vec![site(
                vec![0],
                &[],
                vec![route(path_match::Kind::Regex, "^/(a+)+$", 0)],
            )],
            None,
        );
        let rt = Runtime::build(&snap).unwrap();
        let mut path = b"/".to_vec();
        path.extend([b'a'; 40]);
        assert_eq!(
            rt.sites[0].route(&Path(&path), &mut Captures::default()),
            Ok(Some(0))
        );
        path.push(b'b');
        let start = std::time::Instant::now();
        assert_eq!(
            rt.sites[0].route(&Path(&path), &mut Captures::default()),
            Err(MatchError)
        );
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn bad_regex() {
        let snap = snapshot(
            vec![site(
                vec![0],
                &[],
                vec![route(path_match::Kind::Regex, "(", 0)],
            )],
            None,
        );
        assert!(matches!(
            Runtime::build(&snap),
            Err(BuildError::Site { site: 0, ref field, .. }) if field == "routes[0].path.value"
        ));
        let snap = snapshot(
            vec![named(vec![0], &[(host_match::Kind::Regex, "[")])],
            None,
        );
        assert!(matches!(
            Runtime::build(&snap),
            Err(BuildError::HostRegex {
                site: 0,
                host: 0,
                ..
            })
        ));
    }

    #[test]
    fn tiers() {
        let tier = |mut r: IrRoute, t| {
            r.tier = t;
            r
        };
        let snap = snapshot(
            vec![site(
                vec![0],
                &[],
                vec![
                    tier(route(path_match::Kind::Exact, "/a/b", 0), 1),
                    tier(route(path_match::Kind::Prefix, "/", 0), 1),
                    tier(route(path_match::Kind::Prefix, "/a", 0), 0),
                ],
            )],
            None,
        );
        let rt = Runtime::build(&snap).unwrap();
        // Numbered tier by tier: /a, /a/b, /.
        let find = |path: &'static str| rt.sites[0].route(&Path(path), &mut Captures::default());
        // A lower tier's prefix beats a higher tier's exact path.
        assert_eq!(find("/a/b"), Ok(Some(0)));
        // Nothing in the lower tier matches: the next one is searched.
        assert_eq!(find("/c"), Ok(Some(2)));
    }

    #[test]
    fn no_route() {
        let snap = snapshot(
            vec![site(
                vec![0],
                &[],
                vec![route(path_match::Kind::Exact, "/x", 0)],
            )],
            None,
        );
        let rt = Runtime::build(&snap).unwrap();
        assert_eq!(
            rt.sites[0].route(&Path(b"/y"), &mut Captures::default()),
            Ok(None)
        );
    }

    #[test]
    fn upstream_targets() {
        let rt = Runtime::build(&snapshot(vec![], None)).unwrap();
        assert_eq!(
            &*rt.upstreams[0].targets,
            &[Target {
                addr: TargetAddr::Inet("127.0.0.1:9000".parse().unwrap()),
                name: "127.0.0.1:9000".into(),
                weight: 1,
                backup: false,
                down: false,
                max_conns: 0,
                slow_start: Duration::ZERO,
                route: "".into(),
                zone: "".into(),
                service: "".into(),
            }]
        );
        assert_eq!(rt.upstreams[0].keepalive_idle, 4);
    }

    #[test]
    fn discovered_targets_join_configured_ones() {
        let mut snap = snapshot(vec![], None);
        snap.upstreams[0].id = "up_a".into();
        let mut resolved = Resolved::new();
        resolved.insert(
            discovered_key("up_a"),
            vec!["10.0.0.9:8080".parse().unwrap()].into(),
        );
        // Not a discovered upstream: ignored.
        let rt = Runtime::build_with(&snap, &resolved).unwrap();
        assert_eq!(rt.upstreams[0].targets.len(), 1);
        snap.upstreams[0].discovered = true;
        let rt = Runtime::build_with(&snap, &resolved).unwrap();
        let addrs: Vec<String> = rt.upstreams[0]
            .targets
            .iter()
            .map(|t| t.addr.to_string())
            .collect();
        assert_eq!(addrs, ["127.0.0.1:9000", "10.0.0.9:8080"]);
        // With no configured targets it loads and waits for some.
        snap.upstreams[0].targets.clear();
        crate::validate(&snap).unwrap();
        assert!(
            Runtime::build(&snap).unwrap().upstreams[0]
                .targets
                .is_empty()
        );
    }

    #[test]
    fn resolve_targets_wait_for_an_address() {
        let mut snap = snapshot(vec![], None);
        snap.upstreams[0].targets[0].address = "no-such-host.invalid:80".into();
        assert!(Runtime::build(&snap).is_err());
        snap.upstreams[0].targets[0].resolve = true;
        let rt = Runtime::build(&snap).unwrap();
        assert!(rt.upstreams[0].targets.is_empty());
        let mut resolved = Resolved::new();
        resolved.insert(
            "no-such-host.invalid:80".into(),
            vec!["10.0.0.7:80".parse().unwrap()].into(),
        );
        let rt = Runtime::build_with(&snap, &resolved).unwrap();
        assert_eq!(rt.upstreams[0].targets[0].addr.to_string(), "10.0.0.7:80");
        // With its own resolver the upstream takes only that resolver's
        // answer, not the system's or another resolver's.
        snap.upstreams[0].targets[0].address = "localhost:80".into();
        let r = ir::Resolver {
            servers: vec!["10.0.0.53".into()],
            ..Default::default()
        };
        snap.upstreams[0].resolver = Some(r.clone());
        resolved.insert(
            "localhost:80".into(),
            vec!["10.0.0.8:80".parse().unwrap()].into(),
        );
        let rt = Runtime::build_with(&snap, &resolved).unwrap();
        assert!(rt.upstreams[0].targets.is_empty());
        resolved.insert(
            resolve_key("localhost:80", Some(&r)),
            vec!["10.0.0.9:80".parse().unwrap()].into(),
        );
        let rt = Runtime::build_with(&snap, &resolved).unwrap();
        assert_eq!(rt.upstreams[0].targets[0].addr.to_string(), "10.0.0.9:80");
    }

    #[test]
    fn sticky_learn() {
        let mut snap = snapshot(vec![], None);
        let learn = ir::Sticky {
            kind: ir::sticky::Kind::Learn.into(),
            lookup: vec!["$cookie_sid".into()],
            create: vec!["$upstream_cookie_sid".into(), "$upstream_http_x_sid".into()],
            timeout_ms: 600_000,
            max_sessions: 8000,
            learn_after_header: true,
            ..Default::default()
        };
        snap.upstreams[0].sticky = Some(learn.clone());
        let rt = Runtime::build(&snap).unwrap();
        let Some(Sticky::Learn(l)) = &rt.upstreams[0].sticky else {
            panic!("no learn");
        };
        assert_eq!(l.create.len(), 2);
        assert_eq!(
            (l.timeout, l.after_header, l.max_sessions),
            (Duration::from_secs(600), true, 8000)
        );
        for (field, f) in [
            (
                "lookup",
                (|s: &mut ir::Sticky| s.lookup.clear()) as fn(&mut ir::Sticky),
            ),
            ("create", |s| s.create.clear()),
            ("timeout_ms", |s| s.timeout_ms = 0),
            ("max_sessions", |s| s.max_sessions = 0),
        ] {
            let mut bad = learn.clone();
            f(&mut bad);
            snap.upstreams[0].sticky = Some(bad);
            let err = Runtime::build(&snap).unwrap_err().to_string();
            assert!(err.contains(&format!("sticky.{field}")), "{field}: {err}");
        }
        let mut bad = learn;
        bad.create = vec!["$nonsense".into()];
        snap.upstreams[0].sticky = Some(bad);
        let err = Runtime::build(&snap).unwrap_err().to_string();
        assert!(err.contains("sticky.create[0]"), "{err}");
    }

    #[test]
    fn sticky_cookie_attributes() {
        let mut snap = snapshot(vec![], None);
        snap.upstreams[0].sticky = Some(ir::Sticky {
            kind: ir::sticky::Kind::Cookie.into(),
            cookie: "srv".into(),
            max_age_s: 60,
            http_only: true,
            same_site: "lax".into(),
            ..Default::default()
        });
        let rt = Runtime::build(&snap).unwrap();
        let Some(Sticky::Cookie(c)) = &rt.upstreams[0].sticky else {
            panic!("no cookie");
        };
        assert_eq!(&*c.name, "srv");
        assert_eq!(
            &*c.attributes,
            "; Path=/; Max-Age=60; HttpOnly; SameSite=Lax"
        );
    }

    #[test]
    fn static_root_trailing_slash() {
        let mut snap = snapshot(vec![site(vec![0], &[], vec![])], None);
        snap.sites[0].routes.push(IrRoute {
            path: Some(PathMatch {
                kind: path_match::Kind::Prefix as i32,
                value: "/".into(),
            }),
            action: Some(IrAction {
                kind: Some(action::Kind::Static(StaticAction {
                    root: "/srv/www/".into(),
                    index: vec!["index.html".into()],
                    ..Default::default()
                })),
            }),
            ..Default::default()
        });
        let rt = Runtime::build(&snap).unwrap();
        match &rt.sites[0].routes[0].action {
            Action::Static { root, index, .. } => {
                assert_eq!(&**root, b"/srv/www");
                assert_eq!(index.len(), 1);
            }
            a => panic!("{a:?}"),
        }
        snap.sites[0].routes[0].action = Some(IrAction {
            kind: Some(action::Kind::Static(StaticAction {
                root: "srv".into(),
                ..Default::default()
            })),
        });
        assert_eq!(
            Runtime::build(&snap).err(),
            Some(BuildError::Site {
                site: 0,
                field: "routes[0].action.static.root".into(),
                error: "must be an absolute path".into()
            })
        );
    }

    #[test]
    fn tracers() {
        let mut snap = snapshot(vec![site(vec![0], &[], vec![])], None);
        snap.tracers = vec![ir::Tracer {
            endpoint: "http://collector:4318/v1/traces".into(),
            sample_basis_points: 2500,
            ..Default::default()
        }];
        snap.sites[0].tracer = Some(0);
        crate::validate(&snap).unwrap();
        let rt = Runtime::build(&snap).unwrap();
        let t = &rt.tracers[0];
        assert_eq!(
            (&*t.service_name, t.sample, t.queue_size),
            ("proxelo", 2500, 2048)
        );
        assert_eq!(t.flush, Duration::from_secs(5));
        assert_eq!(rt.sites[0].tracer, Some(0));
        snap.tracers[0].sample_basis_points = 10_001;
        assert!(
            matches!(Runtime::build(&snap), Err(BuildError::Field { field, .. }) if field == "tracers[0].sample_basis_points")
        );
        snap.tracers[0].sample_basis_points = 0;
        snap.tracers[0].endpoint = "collector:4318".into();
        assert!(
            matches!(Runtime::build(&snap), Err(BuildError::Field { field, .. }) if field == "tracers[0].endpoint")
        );
        snap.tracers.clear();
        assert!(crate::validate(&snap).is_err());
    }

    #[test]
    fn bad_addresses() {
        let mut snap = snapshot(vec![], None);
        snap.listeners[0].address = "nope".into();
        assert!(matches!(
            Runtime::build(&snap),
            Err(BuildError::ListenerAddress { listener: 0, .. })
        ));
        let mut snap = snapshot(vec![], None);
        snap.upstreams[0].targets[0].address = "127.0.0.1".into();
        assert!(matches!(
            Runtime::build(&snap),
            Err(BuildError::TargetAddress {
                upstream: 0,
                target: 0,
                ..
            })
        ));
    }

    #[test]
    fn for_zone_marks_preferring_upstreams_and_discovered_zones() {
        let mut snap = snapshot(vec![], None);
        snap.upstreams[0].prefer_zone = true;
        snap.upstreams[0].targets[0].zone = "b".into();
        let mut rt = Runtime::build(&snap).unwrap();
        let addr = match rt.upstreams[0].targets[0].addr {
            TargetAddr::Inet(a) => a,
            _ => panic!(),
        };
        let zones: Zones = [(
            rt.upstreams[0].id.to_string(),
            [(addr, Box::<str>::from("c"))].into_iter().collect(),
        )]
        .into_iter()
        .collect();
        rt.for_zone(&snap, "a", &zones);
        assert_eq!(&*rt.upstreams[0].zone, "a");
        // A configured zone wins over a discovered one.
        assert_eq!(&*rt.upstreams[0].targets[0].zone, "b");
        snap.upstreams[0].targets[0].zone.clear();
        let mut rt = Runtime::build(&snap).unwrap();
        rt.for_zone(&snap, "a", &zones);
        assert_eq!(&*rt.upstreams[0].targets[0].zone, "c");
        // Without prefer_zone or a proxy zone nothing changes.
        snap.upstreams[0].prefer_zone = false;
        let mut rt = Runtime::build(&snap).unwrap();
        rt.for_zone(&snap, "a", &zones);
        assert_eq!(&*rt.upstreams[0].zone, "");
    }

    /// A node keeps the listeners for it and for every node; the others
    /// lose their addresses, so the same address may serve two nodes.
    #[test]
    fn for_node_drops_other_nodes_addresses() {
        let mut snap = snapshot(vec![site(vec![0, 1, 2], &["a"], vec![])], None);
        let l = snap.listeners[0].clone();
        snap.listeners = vec![
            IrListener {
                nodes: vec!["edge-1".into()],
                ..l.clone()
            },
            IrListener {
                nodes: vec!["edge-2".into(), "edge-3".into()],
                backlog: 7,
                ..l.clone()
            },
            IrListener {
                address: "127.0.0.1:8081".into(),
                ..l
            },
        ];
        let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        for (node, want) in [("edge-1", 0), ("edge-3", 7)] {
            let mut rt = Runtime::build(&snap).unwrap();
            rt.for_node(&snap, node);
            assert_eq!(rt.listener(addr).unwrap().backlog, want, "{node}");
            assert!(rt.listener("127.0.0.1:8081".parse().unwrap()).is_some());
        }
        // A member of pool edge-1 serves edge-1's listener.
        let mut rt = Runtime::build(&snap).unwrap();
        rt.for_node(&snap, "edge-1/7f9c");
        assert_eq!(rt.listener(addr).unwrap().backlog, 0);
        let mut rt = Runtime::build(&snap).unwrap();
        rt.for_node(&snap, "edge-9");
        assert!(rt.listener(addr).is_none());
        assert_eq!(rt.listeners.len(), 3, "indexes stay");
    }
}

#[cfg(test)]
mod access_log_tests {
    use super::*;

    fn build(logs: Vec<ir::AccessLog>) -> Result<Runtime, BuildError> {
        Runtime::build(&ir::Snapshot {
            revision: 1,
            access_logs: logs,
            ..Default::default()
        })
    }

    fn log(buffer: u32, flush: u32, gzip: u32) -> ir::AccessLog {
        ir::AccessLog {
            path: "/var/log/a.log".into(),
            format: "$status".into(),
            buffer_size: buffer,
            flush_ms: flush,
            gzip_level: gzip,
            ..Default::default()
        }
    }

    fn field(r: Result<Runtime, BuildError>) -> String {
        match r {
            Err(BuildError::Field { field, .. }) => field,
            r => panic!("{:?}", r.map(|_| ())),
        }
    }

    #[test]
    fn buffer_flush_gzip() {
        let rt = build(vec![log(0, 0, 1), log(0, 0, 1)]).unwrap();
        // gzip alone has nginx's 64k buffer.
        assert_eq!(
            (rt.access_logs[0].buffer, rt.access_logs[0].gzip),
            (64 * 1024, 1)
        );
        let rt = build(vec![log(4096, 2000, 0)]).unwrap();
        assert_eq!(rt.access_logs[0].flush, Some(Duration::from_secs(2)));
        assert_eq!(rt.access_logs[0].buffer, 4096);
        assert_eq!(
            field(build(vec![log(0, 1000, 0)])),
            "access_logs[0].flush_ms"
        );
        assert_eq!(
            field(build(vec![log(0, 0, 10)])),
            "access_logs[0].gzip_level"
        );
        // Two logs to one file share its buffer, as in nginx.
        assert_eq!(
            field(build(vec![log(4096, 0, 0), log(0, 0, 0)])),
            "access_logs[1]"
        );
        let mut other = log(0, 0, 0);
        other.path = "/var/log/b.log".into();
        build(vec![log(4096, 0, 0), other]).unwrap();
    }
}
