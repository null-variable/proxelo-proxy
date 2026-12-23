//! OCSP: stapling fetched responses (ssl_stapling), checking client
//! certificates (ssl_ocsp) and certificate compression.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use openssl::ssl::{SslConnector, SslFiletype, SslMethod, SslVerifyMode, StatusType};
use proxelo_api::snapshot::v1::{
    self as ir, Action, Certificate, ClientAuth, ClientOcsp, HostMatch, Listener, ListenerTls,
    PathMatch, ReturnAction, Route, Site, Stapling, action, client_auth, host_match, path_match,
};
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;

const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");
const CA: &str = include_str!("data/ocsp-ca.crt");
const SERVER_CERT: &str = include_str!("data/ocsp-server.crt");
const SERVER_KEY: &str = include_str!("data/ocsp-server.key");
const SERVER_OCSP: &[u8] = include_bytes!("data/ocsp-server.der");
const GOOD_OCSP: &[u8] = include_bytes!("data/ocsp-good.der");
const REVOKED_OCSP: &[u8] = include_bytes!("data/ocsp-revoked.der");
const UNKNOWN_OCSP: &[u8] = include_bytes!("data/ocsp-unknown.der");
const FORGED_OCSP: &[u8] = include_bytes!("data/ocsp-forged.der");
const SERVER_REVOKED_OCSP: &[u8] = include_bytes!("data/ocsp-server-revoked.der");
const ROGUE: &str = include_str!("data/ocsp-rogue.crt");

/// A responder answering every request with the response for the client
/// certificate whose name the path holds no clue to, so it answers by
/// serial: the request DER ends with the serial number.
struct Responder {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    paths: Arc<Mutex<Vec<String>>>,
}

fn responder(answers: Vec<(&'static [u8], &'static [u8])>, status: &'static str) -> Responder {
    slow_responder(answers, status, Duration::ZERO)
}

/// A responder that waits `delay` before answering.
fn slow_responder(
    answers: Vec<(&'static [u8], &'static [u8])>,
    status: &'static str,
    delay: Duration,
) -> Responder {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let paths = Arc::new(Mutex::new(Vec::new()));
    let (h, p) = (hits.clone(), paths.clone());
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            h.fetch_add(1, Ordering::SeqCst);
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let path = line.split(' ').nth(1).unwrap_or("").to_string();
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap() <= 2 {
                    break;
                }
            }
            let b64 = path
                .rsplit('/')
                .next()
                .unwrap()
                .replace("%2B", "+")
                .replace("%2F", "/")
                .replace("%3D", "=");
            use base64::Engine;
            let der = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .unwrap_or_default();
            p.lock().unwrap().push(path);
            thread::sleep(delay);
            let body = answers
                .iter()
                .find(|(serial, _)| der.ends_with(serial))
                .map_or(&[][..], |(_, b)| b);
            let _ = write!(
                s,
                "HTTP/1.0 {status}\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(body);
        }
    });
    Responder { addr, hits, paths }
}

// The serials (DER INTEGER bodies) the test certificates were issued with.
const GOOD: &[u8] = &[0x02, 0x02, 0x10, 0x01];
const REVOKED: &[u8] = &[0x02, 0x02, 0x10, 0x02];
const SERVER: &[u8] = &[0x02, 0x02, 0x10, 0x03];
const UNKNOWN: &[u8] = &[0x02, 0x02, 0x10, 0x04];

fn start(tls: ListenerTls) -> SocketAddr {
    start_with(tls, SERVER_CERT, SERVER_KEY)
}

fn start_with(tls: ListenerTls, cert: &str, key: &str) -> SocketAddr {
    let addr = common::free_addr();
    let snap = ir::Snapshot {
        revision: 1,
        listeners: vec![Listener {
            address: addr.to_string(),
            tls: Some(tls),
            ..Default::default()
        }],
        certificates: vec![Certificate {
            id: "server".into(),
            chain_pem: cert.into(),
            key_pem: key.into(),
            ..Default::default()
        }],
        sites: vec![Site {
            listeners: vec![0],
            hostnames: vec![HostMatch {
                kind: host_match::Kind::Exact as i32,
                value: "example.com".into(),
            }],
            certificates: vec![0],
            routes: vec![Route {
                path: Some(PathMatch {
                    kind: path_match::Kind::Prefix as i32,
                    value: "/".into(),
                }),
                action: Some(Action {
                    kind: Some(action::Kind::Return(ReturnAction {
                        status: 200,
                        text: "verify=$ssl_client_verify".into(),
                    })),
                }),
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    };
    proxelo_snapshot::validate(&snap).unwrap();
    let rt = Runtime::build(&snap).unwrap();
    let server = Server::new(Runtime::empty(), 1);
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let mut listeners = Listeners::new(vec![workers.handle().clone()], false);
    listeners.apply(&server, rt).unwrap();
    std::mem::forget(listeners);
    std::mem::forget(workers);
    addr
}

/// The OCSP status the server staples, if any.
fn stapled(addr: SocketAddr) -> Option<Vec<u8>> {
    let mut b = SslConnector::builder(SslMethod::tls_client()).unwrap();
    b.set_verify(SslVerifyMode::NONE);
    let seen = Arc::new(Mutex::new(None));
    let got = seen.clone();
    b.set_status_callback(move |ssl| {
        *got.lock().unwrap() = ssl.ocsp_status().map(<[u8]>::to_vec);
        Ok(true)
    })
    .unwrap();
    let mut ssl = b
        .build()
        .configure()
        .unwrap()
        .into_ssl("example.com")
        .unwrap();
    ssl.set_status_type(StatusType::OCSP).unwrap();
    let _s = ssl.connect(TcpStream::connect(addr).unwrap()).unwrap();
    seen.lock().unwrap().clone()
}

fn stapling(responder: &str, verify: bool) -> ListenerTls {
    ListenerTls {
        default_certificate: Some(0),
        stapling: Some(Stapling {
            responder: responder.into(),
            verify,
            // Another CA first: the issuer is the one that signed.
            trusted: format!("{ROGUE}{CA}"),
        }),
        ..Default::default()
    }
}

/// Polls until the staple arrives: the first handshake only starts the fetch.
fn staple_after_fetch(addr: SocketAddr) -> Option<Vec<u8>> {
    for _ in 0..100 {
        if let Some(s) = stapled(addr) {
            return Some(s);
        }
        thread::sleep(Duration::from_millis(20));
    }
    None
}

#[test]
fn stapling_fetches_and_staples() {
    let r = responder(vec![(SERVER, SERVER_OCSP)], "200 OK");
    let addr = start(stapling(&format!("http://{}/ocsp", r.addr), true));
    // nginx staples nothing until the first fetch ends.
    assert_eq!(stapled(addr), None);
    assert_eq!(staple_after_fetch(addr).as_deref(), Some(SERVER_OCSP));
    // A fresh response is not fetched again.
    let hits = r.hits.load(Ordering::SeqCst);
    assert_eq!(stapled(addr).as_deref(), Some(SERVER_OCSP));
    assert_eq!(r.hits.load(Ordering::SeqCst), hits);
    let path = r.paths.lock().unwrap()[0].clone();
    assert!(
        path.starts_with("/ocsp/ME") && path.contains("%2F"),
        "{path}"
    );
}

#[test]
fn stapling_rejects_bad_responses() {
    // A response about another certificate is not stapled.
    let r = responder(vec![(SERVER, GOOD_OCSP)], "200 OK");
    let addr = start(stapling(&format!("http://{}", r.addr), false));
    assert_eq!(stapled(addr), None);
    thread::sleep(Duration::from_millis(300));
    assert!(r.hits.load(Ordering::SeqCst) >= 1);
    assert_eq!(stapled(addr), None);
    // Nor one from a responder answering an error.
    let r = responder(vec![(SERVER, SERVER_OCSP)], "500 Oops");
    let addr = start(stapling(&format!("http://{}", r.addr), false));
    assert_eq!(stapled(addr), None);
    thread::sleep(Duration::from_millis(300));
    assert!(r.hits.load(Ordering::SeqCst) >= 1);
    assert_eq!(stapled(addr), None);
}

#[test]
fn stapling_skips_revoked_and_fetches_once() {
    // nginx staples only a good status.
    let r = responder(vec![(SERVER, SERVER_REVOKED_OCSP)], "200 OK");
    let addr = start(stapling(&format!("http://{}", r.addr), false));
    assert_eq!(stapled(addr), None);
    thread::sleep(Duration::from_millis(300));
    assert!(r.hits.load(Ordering::SeqCst) >= 1);
    assert_eq!(stapled(addr), None);
    // Handshakes during a fetch do not start another.
    let r = slow_responder(
        vec![(SERVER, SERVER_OCSP)],
        "200 OK",
        Duration::from_millis(300),
    );
    let addr = start(stapling(&format!("http://{}", r.addr), false));
    for _ in 0..5 {
        assert_eq!(stapled(addr), None);
    }
    assert_eq!(staple_after_fetch(addr).as_deref(), Some(SERVER_OCSP));
    assert_eq!(r.hits.load(Ordering::SeqCst), 1);
}

#[test]
fn stapling_verify_checks_the_signer() {
    // Signed by a key the CA never certified.
    let r = responder(vec![(SERVER, FORGED_OCSP)], "200 OK");
    let addr = start(stapling(&format!("http://{}", r.addr), true));
    assert_eq!(stapled(addr), None);
    thread::sleep(Duration::from_millis(300));
    assert!(r.hits.load(Ordering::SeqCst) >= 1);
    assert_eq!(stapled(addr), None);
    // Without ssl_stapling_verify it is stapled as is.
    let addr = start(stapling(&format!("http://{}", r.addr), false));
    assert_eq!(staple_after_fetch(addr).as_deref(), Some(FORGED_OCSP));
}

fn client_ocsp(responder: &str, leaf: bool, cache: &str) -> ListenerTls {
    ListenerTls {
        default_certificate: Some(0),
        client_auth: Some(ClientAuth {
            mode: client_auth::Mode::Optional as i32,
            ca: CA.into(),
            depth: 2,
            ocsp: Some(ClientOcsp {
                leaf,
                responder: responder.into(),
                cache: cache.into(),
                cache_size: if cache.is_empty() { 0 } else { 10 },
            }),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// Sends a request with the client certificate `name` (none when empty)
/// and returns the status line and body.
fn request(addr: SocketAddr, name: &str) -> String {
    let mut b = SslConnector::builder(SslMethod::tls_client()).unwrap();
    b.set_verify(SslVerifyMode::NONE);
    if !name.is_empty() {
        b.set_certificate_file(format!("{DATA}/ocsp-{name}.crt"), SslFiletype::PEM)
            .unwrap();
        b.set_private_key_file(format!("{DATA}/ocsp-{name}.key"), SslFiletype::PEM)
            .unwrap();
    }
    let ssl = b
        .build()
        .configure()
        .unwrap()
        .into_ssl("example.com")
        .unwrap();
    let mut s = ssl.connect(TcpStream::connect(addr).unwrap()).unwrap();
    write!(
        s,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    let status = out.lines().next().unwrap_or("").to_string();
    format!("{status} {}", out.rsplit("\r\n\r\n").next().unwrap_or(""))
}

#[test]
fn client_ocsp_statuses() {
    let r = responder(
        vec![
            (GOOD, GOOD_OCSP),
            (REVOKED, REVOKED_OCSP),
            (UNKNOWN, UNKNOWN_OCSP),
        ],
        "200 OK",
    );
    let addr = start(client_ocsp(&format!("http://{}/", r.addr), false, ""));
    assert_eq!(request(addr, "good"), "HTTP/1.1 200 OK verify=SUCCESS");
    let revoked = request(addr, "revoked");
    assert!(revoked.starts_with("HTTP/1.1 400"), "{revoked}");
    let unknown = request(addr, "unknown");
    assert!(unknown.starts_with("HTTP/1.1 400"), "{unknown}");
    // A certificate that failed verification is not asked about.
    let stranger = request(addr, "stranger");
    assert!(stranger.starts_with("HTTP/1.1 400"), "{stranger}");
    // Without a certificate there is nothing to check.
    assert_eq!(request(addr, ""), "HTTP/1.1 200 OK verify=NONE");
    // Without a cache every connection asks.
    let hits = r.hits.load(Ordering::SeqCst);
    assert_eq!(hits, 3);
    request(addr, "good");
    assert_eq!(r.hits.load(Ordering::SeqCst), 4);
    // With a trailing slash in the URL none is added.
    let path = r.paths.lock().unwrap()[0].clone();
    assert!(path.starts_with("/ME"), "{path}");
}

#[test]
fn client_ocsp_failure_reasons() {
    let r = responder(vec![(REVOKED, REVOKED_OCSP)], "200 OK");
    let mut tls = client_ocsp(&format!("http://{}", r.addr), false, "");
    // Optional verification answers instead of refusing, with the reason.
    tls.client_auth.as_mut().unwrap().mode = client_auth::Mode::Optional as i32;
    let addr = start(tls);
    let revoked = request(addr, "revoked");
    assert!(revoked.starts_with("HTTP/1.1 400"), "{revoked}");
    // A responder that does not answer fails the check.
    let down = common::free_addr();
    let addr = start(client_ocsp(&format!("http://{down}"), false, ""));
    let failed = request(addr, "good");
    assert!(failed.starts_with("HTTP/1.1 400"), "{failed}");
}

/// A session does not have the verdict of ssl_ocsp, so a resumed connection
/// is checked again.
#[test]
fn client_ocsp_of_resumed_sessions() {
    let r = responder(vec![(GOOD, GOOD_OCSP), (REVOKED, REVOKED_OCSP)], "200 OK");
    let addr = start(client_ocsp(&format!("http://{}", r.addr), false, ""));
    for (name, want) in [("good", "HTTP/1.1 200"), ("revoked", "HTTP/1.1 400")] {
        let mut session: Option<Vec<u8>> = None;
        for resumed in [false, true] {
            let mut b = SslConnector::builder(SslMethod::tls_client()).unwrap();
            b.set_verify(SslVerifyMode::NONE);
            b.set_certificate_file(format!("{DATA}/ocsp-{name}.crt"), SslFiletype::PEM)
                .unwrap();
            b.set_private_key_file(format!("{DATA}/ocsp-{name}.key"), SslFiletype::PEM)
                .unwrap();
            let mut ssl = b
                .build()
                .configure()
                .unwrap()
                .into_ssl("example.com")
                .unwrap();
            if let Some(der) = &session {
                let old = openssl::ssl::SslSession::from_der(der).unwrap();
                proxelo_ossl::set_session(&mut ssl, &old).unwrap();
            }
            let mut s = ssl.connect(TcpStream::connect(addr).unwrap()).unwrap();
            write!(
                s,
                "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            assert_eq!(s.ssl().session_reused(), resumed, "{name}");
            assert!(out.starts_with(want), "{name} resumed={resumed}: {out}");
            session = Some(s.ssl().session().unwrap().to_der().unwrap());
        }
    }
}

#[test]
fn client_ocsp_cache_is_shared() {
    let r = responder(vec![(GOOD, GOOD_OCSP), (REVOKED, REVOKED_OCSP)], "200 OK");
    let url = format!("http://{}", r.addr);
    let a = start(client_ocsp(&url, true, "ocsp-test"));
    assert_eq!(request(a, "good"), "HTTP/1.1 200 OK verify=SUCCESS");
    assert_eq!(request(a, "good"), "HTTP/1.1 200 OK verify=SUCCESS");
    assert_eq!(r.hits.load(Ordering::SeqCst), 1);
    // Another listener with the same cache name uses the same answers,
    // revoked ones too.
    let b = start(client_ocsp(&url, true, "ocsp-test"));
    assert_eq!(request(b, "good"), "HTTP/1.1 200 OK verify=SUCCESS");
    assert_eq!(r.hits.load(Ordering::SeqCst), 1);
    assert!(request(b, "revoked").starts_with("HTTP/1.1 400"));
    assert!(request(a, "revoked").starts_with("HTTP/1.1 400"));
    assert_eq!(r.hits.load(Ordering::SeqCst), 2);
}

#[test]
fn ocsp_settings_validated() {
    let mut snap = ir::Snapshot {
        listeners: vec![Listener {
            address: common::free_addr().to_string(),
            tls: Some(client_ocsp("https://ocsp.test", false, "")),
            ..Default::default()
        }],
        ..Default::default()
    };
    snap.certificates.push(Certificate {
        id: "server".into(),
        chain_pem: SERVER_CERT.into(),
        key_pem: SERVER_KEY.into(),
        ..Default::default()
    });
    let err = |s: &ir::Snapshot| proxelo_snapshot::validate(s).unwrap_err().to_string();
    assert!(err(&snap).contains("client_auth.ocsp.responder: invalid URL prefix"));
    let t = snap.listeners[0].tls.as_mut().unwrap();
    let ca = t.client_auth.as_mut().unwrap();
    ca.ocsp.as_mut().unwrap().responder = String::new();
    ca.ocsp.as_mut().unwrap().cache = "c".into();
    assert!(err(&snap).contains("cache_size: required with cache"));
    let t = snap.listeners[0].tls.as_mut().unwrap();
    let ca = t.client_auth.as_mut().unwrap();
    ca.ocsp.as_mut().unwrap().cache = String::new();
    ca.mode = client_auth::Mode::OptionalNoCa as i32;
    assert!(err(&snap).contains("client_auth.ocsp: conflicts with optional_no_ca"));
    let t = snap.listeners[0].tls.as_mut().unwrap();
    t.client_auth = None;
    t.stapling = Some(Stapling {
        responder: "ftp://x".into(),
        ..Default::default()
    });
    assert!(err(&snap).contains("stapling.responder: invalid URL prefix"));
    let t = snap.listeners[0].tls.as_mut().unwrap();
    t.stapling.as_mut().unwrap().responder = "http://x:8080/p".into();
    t.certificate_compression = true;
    assert!(err(&snap).contains("stapling: conflicts with certificate_compression"));
}

/// Counts the bytes read from a stream.
#[derive(Debug)]
struct Counting(TcpStream, usize);

impl Read for Counting {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.0.read(buf)?;
        self.1 += n;
        Ok(n)
    }
}

impl Write for Counting {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

#[test]
fn certificate_compression() {
    // RSA signatures have a fixed size, so without compression both
    // handshakes are the same length; no tickets follow the handshake.
    const CERT: &str = include_str!("data/rsa.crt");
    const KEY: &str = include_str!("data/rsa.key");
    let mut tls = ListenerTls {
        default_certificate: Some(0),
        certificate_compression: true,
        no_session_tickets: true,
        ..Default::default()
    };
    let compressed = start_with(tls.clone(), CERT, KEY);
    tls.certificate_compression = false;
    let plain = start_with(tls, CERT, KEY);
    // The bytes of the server's handshake show whether the certificate
    // went compressed.
    let received = |addr| {
        let mut b = SslConnector::builder(SslMethod::tls_client()).unwrap();
        b.set_verify(SslVerifyMode::NONE);
        let ssl = b
            .build()
            .configure()
            .unwrap()
            .into_ssl("example.com")
            .unwrap();
        let s = ssl
            .connect(Counting(TcpStream::connect(addr).unwrap(), 0))
            .unwrap();
        s.get_ref().1
    };
    // OpenSSL compresses only when built with zlib, brotli or zstd.
    let mut probe = openssl::ssl::SslContextBuilder::new(SslMethod::tls_server()).unwrap();
    let cert = openssl::x509::X509::from_pem(CERT.as_bytes()).unwrap();
    let key = openssl::pkey::PKey::private_key_from_pem(KEY.as_bytes()).unwrap();
    probe.set_certificate(&cert).unwrap();
    probe.set_private_key(&key).unwrap();
    let supported = proxelo_ossl::certificate_compression(&mut probe, true);
    let (c, p) = (received(compressed), received(plain));
    assert_eq!(c < p, supported, "compressed {c} bytes, plain {p}");
    if !supported {
        assert_eq!(c, p);
    }
}
