//! TLS settings: OCSP stapling, ssl_reject_handshake, client certificate
//! revocation, session timeout and ticket keys, and upstream session reuse.

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use openssl::pkey::PKey;
use openssl::ssl::{
    HandshakeError, Ssl, SslAcceptor, SslConnector, SslFiletype, SslMethod, SslSession,
    SslSessionCacheMode, SslStream, SslVerifyMode, SslVersion, StatusType,
};
use openssl::x509::X509;
use proxelo_api::snapshot::v1::{
    self as ir, Action, Certificate, ClientAuth, HostMatch, Listener, ListenerTls, PathMatch,
    ProxyAction, ReturnAction, Route, Site, Target, Upstream, UpstreamTls, action, client_auth,
    host_match, listener_tls, path_match,
};
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;

const CERT: &str = include_str!("data/example.com.crt");
const KEY: &str = include_str!("data/example.com.key");
// A leaf signed by a CA: OpenSSL staples nothing for a self-signed one.
const STAPLED_CERT: &str = include_str!("data/stapled.crt");
const STAPLED_KEY: &str = include_str!("data/stapled.key");
const OCSP: &[u8] = include_bytes!("data/stapled.ocsp");
const CLIENT_CA: &str = include_str!("data/client-ca.crt");
const CLIENT_CRL: &str = include_str!("data/client-ca.crl");

fn hosts(names: &[&str]) -> Vec<HostMatch> {
    names
        .iter()
        .map(|n| HostMatch {
            kind: host_match::Kind::Exact as i32,
            value: (*n).into(),
        })
        .collect()
}

fn ret(text: &str) -> Route {
    Route {
        path: Some(PathMatch {
            kind: path_match::Kind::Prefix as i32,
            value: "/".into(),
        }),
        action: Some(Action {
            kind: Some(action::Kind::Return(ReturnAction {
                status: 200,
                text: text.into(),
            })),
        }),
        ..Default::default()
    }
}

fn certificate() -> Certificate {
    Certificate {
        id: "cert".into(),
        chain_pem: CERT.into(),
        key_pem: KEY.into(),
        ..Default::default()
    }
}

fn stapled() -> Certificate {
    Certificate {
        id: "stapled".into(),
        chain_pem: STAPLED_CERT.into(),
        key_pem: STAPLED_KEY.into(),
        ocsp_response: OCSP.to_vec(),
        ..Default::default()
    }
}

fn start(snap: &ir::Snapshot) {
    proxelo_snapshot::validate(snap).unwrap();
    let rt = Runtime::build(snap).unwrap();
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
}

/// A listener with `tls`, a default site "example.com" and the sites in
/// `more`, each answering with its name.
fn tls_listener(tls: ListenerTls, more: Vec<Site>) -> SocketAddr {
    let addr = common::free_addr();
    let mut sites = vec![Site {
        listeners: vec![0],
        hostnames: hosts(&["example.com"]),
        certificates: vec![0],
        routes: vec![ret("example")],
        ..Default::default()
    }];
    sites.extend(more);
    start(&ir::Snapshot {
        revision: 1,
        listeners: vec![Listener {
            address: addr.to_string(),
            tls: Some(tls),
            ..Default::default()
        }],
        certificates: vec![certificate(), stapled()],
        sites,
        ..Default::default()
    });
    addr
}

fn connector() -> openssl::ssl::SslConnectorBuilder {
    let mut c = SslConnector::builder(SslMethod::tls_client()).unwrap();
    c.set_verify(SslVerifyMode::NONE);
    c
}

/// Handshakes with `ssl`, sends a GET and returns the body.
fn get(addr: SocketAddr, ssl: Ssl, host: &str) -> Result<String, String> {
    let tcp = TcpStream::connect(addr).unwrap();
    let mut s = ssl.connect(tcp).map_err(|e| match e {
        HandshakeError::Failure(m) => m.error().to_string(),
        e => e.to_string(),
    })?;
    write!(
        s,
        "GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    Ok(out.rsplit("\r\n\r\n").next().unwrap_or("").to_string())
}

fn ssl_for(c: &SslConnector, sni: Option<&str>) -> Ssl {
    let mut cfg = c.configure().unwrap();
    cfg.set_verify_hostname(false);
    match sni {
        Some(n) => cfg.into_ssl(n).unwrap(),
        None => {
            cfg.set_use_server_name_indication(false);
            cfg.into_ssl("x").unwrap()
        }
    }
}

#[test]
fn stapling_and_reject_handshake() {
    let addr = tls_listener(
        ListenerTls {
            default_certificate: Some(0),
            ..Default::default()
        },
        vec![
            Site {
                listeners: vec![0],
                hostnames: hosts(&["closed.example.com"]),
                reject_handshake: true,
                ..Default::default()
            },
            Site {
                listeners: vec![0],
                hostnames: hosts(&["stapled.example.com"]),
                certificates: vec![1],
                routes: vec![ret("stapled")],
                ..Default::default()
            },
        ],
    );

    // A client asking for status gets the stapled response.
    let mut b = connector();
    let seen = Arc::new(std::sync::Mutex::new(None));
    let got = seen.clone();
    b.set_status_callback(move |ssl| {
        *got.lock().unwrap() = ssl.ocsp_status().map(<[u8]>::to_vec);
        Ok(true)
    })
    .unwrap();
    let c = b.build();
    let staple = |name: &str| {
        let mut ssl = ssl_for(&c, Some(name));
        ssl.set_status_type(StatusType::OCSP).unwrap();
        *seen.lock().unwrap() = None;
        let tcp = TcpStream::connect(addr).unwrap();
        let _s = ssl.connect(tcp).unwrap();
        seen.lock().unwrap().clone()
    };
    assert_eq!(staple("stapled.example.com").as_deref(), Some(OCSP));
    // A certificate without a response staples nothing.
    assert_eq!(staple("example.com"), None);

    // The rejecting site's name fails with unrecognized_name; the others
    // still work.
    let c = connector().build();
    let err = get(addr, ssl_for(&c, Some("closed.example.com")), "x").unwrap_err();
    assert!(err.contains("unrecognized name"), "{err}");
    assert_eq!(
        get(addr, ssl_for(&c, Some("example.com")), "example.com").unwrap(),
        "example"
    );
}

#[test]
fn reject_handshake_default_site_without_sni() {
    let addr = common::free_addr();
    start(&ir::Snapshot {
        revision: 1,
        listeners: vec![Listener {
            address: addr.to_string(),
            tls: Some(ListenerTls {
                ..Default::default()
            }),
            default_site: Some(0),
            ..Default::default()
        }],
        certificates: vec![certificate()],
        sites: vec![
            Site {
                listeners: vec![0],
                reject_handshake: true,
                ..Default::default()
            },
            Site {
                listeners: vec![0],
                hostnames: hosts(&["example.com"]),
                certificates: vec![0],
                routes: vec![ret("example")],
                ..Default::default()
            },
        ],
        ..Default::default()
    });
    let c = connector().build();
    let err = get(addr, ssl_for(&c, None), "x").unwrap_err();
    assert!(err.contains("unrecognized name"), "{err}");
    let err = get(addr, ssl_for(&c, Some("other.test")), "x").unwrap_err();
    assert!(err.contains("unrecognized name"), "{err}");
    assert_eq!(
        get(addr, ssl_for(&c, Some("example.com")), "example.com").unwrap(),
        "example"
    );
}

#[test]
fn client_certificate_revoked_by_crl() {
    let addr = tls_listener(
        ListenerTls {
            default_certificate: Some(0),
            client_auth: Some(ClientAuth {
                mode: client_auth::Mode::Require as i32,
                ca: CLIENT_CA.into(),
                depth: 2,
                crl: CLIENT_CRL.into(),
                ..Default::default()
            }),
            ..Default::default()
        },
        vec![],
    );
    let as_client = |name: &str| {
        let mut b = connector();
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");
        b.set_certificate_file(format!("{dir}/client-{name}.crt"), SslFiletype::PEM)
            .unwrap();
        b.set_private_key_file(format!("{dir}/client-{name}.key"), SslFiletype::PEM)
            .unwrap();
        // The proxy answers after the handshake, so read the status line.
        let c = b.build();
        let tcp = TcpStream::connect(addr).unwrap();
        let mut s = ssl_for(&c, Some("example.com")).connect(tcp).unwrap();
        write!(
            s,
            "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    };
    assert!(as_client("good").starts_with("HTTP/1.1 200"));
    let bad = as_client("bad");
    assert!(bad.starts_with("HTTP/1.1 400"), "{bad}");
}

/// With `reject` the handshake fails; nothing is answered.
#[test]
fn client_certificate_rejected_in_the_handshake() {
    let listener = |mode: client_auth::Mode| {
        tls_listener(
            ListenerTls {
                default_certificate: Some(0),
                client_auth: Some(ClientAuth {
                    mode: mode as i32,
                    ca: CLIENT_CA.into(),
                    depth: 2,
                    crl: CLIENT_CRL.into(),
                    reject: true,
                    ..Default::default()
                }),
                ..Default::default()
            },
            vec![],
        )
    };
    // TLS 1.3 clients finish before the server has seen the certificate, so
    // the failure may come from the first read.
    let get = |addr: SocketAddr, name: Option<&str>| -> std::io::Result<String> {
        let mut b = connector();
        if let Some(name) = name {
            let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");
            b.set_certificate_file(format!("{dir}/client-{name}.crt"), SslFiletype::PEM)
                .unwrap();
            b.set_private_key_file(format!("{dir}/client-{name}.key"), SslFiletype::PEM)
                .unwrap();
        }
        let tcp = TcpStream::connect(addr)?;
        let mut s = ssl_for(&b.build(), Some("example.com"))
            .connect(tcp)
            .map_err(std::io::Error::other)?;
        write!(
            s,
            "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
        )?;
        let mut out = String::new();
        s.read_to_string(&mut out)?;
        Ok(out)
    };
    let require = listener(client_auth::Mode::Require);
    assert!(
        get(require, Some("good"))
            .unwrap()
            .starts_with("HTTP/1.1 200")
    );
    assert!(get(require, Some("bad")).is_err());
    assert!(get(require, None).is_err());
    let optional = listener(client_auth::Mode::Optional);
    assert!(get(optional, Some("bad")).is_err());
    assert!(get(optional, None).unwrap().starts_with("HTTP/1.1 200"));
}

/// optional_no_ca lets a certificate in that does not verify, but
/// `$ssl_client_verify` says so: nothing may take it for a verified one.
#[test]
fn optional_no_ca_reports_the_verification() {
    let answer = ret("$ssl_client_verify");
    let verify = |ca: &str, cert: bool| {
        let addr = tls_listener(
            ListenerTls {
                default_certificate: Some(0),
                client_auth: Some(ClientAuth {
                    mode: client_auth::Mode::OptionalNoCa as i32,
                    ca: ca.into(),
                    depth: 2,
                    ..Default::default()
                }),
                ..Default::default()
            },
            vec![Site {
                listeners: vec![0],
                hostnames: hosts(&["verify.example.com"]),
                certificates: vec![0],
                routes: vec![answer.clone()],
                ..Default::default()
            }],
        );
        let mut b = connector();
        if cert {
            let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");
            b.set_certificate_file(format!("{dir}/client-good.crt"), SslFiletype::PEM)
                .unwrap();
            b.set_private_key_file(format!("{dir}/client-good.key"), SslFiletype::PEM)
                .unwrap();
        }
        let c = b.build();
        get(
            addr,
            ssl_for(&c, Some("verify.example.com")),
            "verify.example.com",
        )
        .unwrap()
    };
    assert_eq!(verify(CLIENT_CA, true), "SUCCESS");
    assert_eq!(verify(CLIENT_CA, false), "NONE");
    let other = include_str!("data/example.com.crt");
    let failed = verify(other, true);
    assert!(failed.starts_with("FAILED:"), "{failed}");
}

#[test]
fn bad_crl_fails_the_snapshot() {
    let snap = ir::Snapshot {
        revision: 1,
        listeners: vec![Listener {
            address: common::free_addr().to_string(),
            tls: Some(ListenerTls {
                default_certificate: Some(0),
                client_auth: Some(ClientAuth {
                    mode: client_auth::Mode::Require as i32,
                    ca: CLIENT_CA.into(),
                    crl: "not a crl".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }],
        certificates: vec![certificate()],
        ..Default::default()
    };
    let rt = Runtime::build(&snap).unwrap();
    let server = Server::new(Runtime::empty(), 1);
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let mut listeners = Listeners::new(vec![workers.handle().clone()], false);
    assert!(listeners.apply(&server, rt).is_err());

    // A ticket key of the wrong size is refused when the snapshot is built.
    let mut snap = snap;
    let t = snap.listeners[0].tls.as_mut().unwrap();
    t.client_auth = None;
    t.session_ticket_keys = vec![vec![0; 32]];
    let err = Runtime::build(&snap).unwrap_err().to_string();
    assert!(err.contains("48 or 80"), "{err}");
}

/// Connects with TLS 1.2 and returns the session and whether it was a
/// resumption.
fn session_of(addr: SocketAddr, resume: Option<&SslSession>) -> (SslSession, bool) {
    let mut b = connector();
    b.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
    b.set_session_cache_mode(SslSessionCacheMode::CLIENT);
    let c = b.build();
    let mut ssl = ssl_for(&c, Some("example.com"));
    if let Some(s) = resume {
        // A copy each time: a failed resumption spoils the session it used.
        let s = SslSession::from_der(&s.to_der().unwrap()).unwrap();
        proxelo_ossl::set_session(&mut ssl, &s).unwrap();
    }
    let tcp = TcpStream::connect(addr).unwrap();
    let mut s = ssl.connect(tcp).unwrap();
    write!(
        s,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    let reused = s.ssl().session_reused();
    // A copy: the connection ends without close_notify, which marks its own
    // session not resumable.
    let der = s.ssl().session().unwrap().to_der().unwrap();
    (SslSession::from_der(&der).unwrap(), reused)
}

#[test]
fn ticket_keys_are_shared_across_listeners() {
    // Two listeners with the same ticket key resume each other's sessions,
    // as nginx workers sharing an ssl_session_ticket_key file do.
    let key: Vec<u8> = (0..80u8).collect();
    let tls = ListenerTls {
        default_certificate: Some(0),
        session_ticket_keys: vec![key.clone()],
        ..Default::default()
    };
    let a = tls_listener(tls.clone(), vec![]);
    let b = tls_listener(tls, vec![]);
    let (s, reused) = session_of(a, None);
    assert!(!reused);
    assert!(
        session_of(b, Some(&s)).1,
        "the shared key decrypts the ticket"
    );

    // A listener with another key cannot.
    let other = tls_listener(
        ListenerTls {
            default_certificate: Some(0),
            session_ticket_keys: vec![vec![7; 48]],
            ..Default::default()
        },
        vec![],
    );
    assert!(!session_of(other, Some(&s)).1);

    // An old key after the current one still decrypts.
    let rotated = tls_listener(
        ListenerTls {
            default_certificate: Some(0),
            session_ticket_keys: vec![vec![9; 80], key],
            ..Default::default()
        },
        vec![],
    );
    assert!(session_of(rotated, Some(&s)).1);
}

/// A session made under one client certificate check does not get past
/// another, though the listeners share the ticket key.
#[test]
fn sessions_do_not_carry_client_certificates_to_other_checks() {
    let listener = |ca: &str| {
        tls_listener(
            ListenerTls {
                default_certificate: Some(0),
                session_ticket_keys: vec![vec![5; 80]],
                client_auth: Some(ClientAuth {
                    mode: client_auth::Mode::Require as i32,
                    ca: ca.into(),
                    depth: 2,
                    ..Default::default()
                }),
                ..Default::default()
            },
            vec![],
        )
    };
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");
    let get = |addr: SocketAddr, cert: bool, session: Option<&SslSession>| {
        let mut b = connector();
        if cert {
            b.set_certificate_file(format!("{dir}/client-good.crt"), SslFiletype::PEM)
                .unwrap();
            b.set_private_key_file(format!("{dir}/client-good.key"), SslFiletype::PEM)
                .unwrap();
        }
        let mut ssl = ssl_for(&b.build(), Some("example.com"));
        if let Some(s) = session {
            let s = SslSession::from_der(&s.to_der().unwrap()).unwrap();
            proxelo_ossl::set_session(&mut ssl, &s).unwrap();
        }
        let mut s = ssl.connect(TcpStream::connect(addr).unwrap()).unwrap();
        write!(
            s,
            "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        let der = s.ssl().session().unwrap().to_der().unwrap();
        (
            out[..12].to_owned(),
            s.ssl().session_reused(),
            SslSession::from_der(&der).unwrap(),
        )
    };
    let a = listener(CLIENT_CA);
    let same = listener(CLIENT_CA);
    let other = listener(include_str!("data/ocsp-ca.crt"));
    let (status, _, session) = get(a, true, None);
    assert_eq!(status, "HTTP/1.1 200");
    let (status, reused, _) = get(same, false, Some(&session));
    assert_eq!((&*status, reused), ("HTTP/1.1 200", true));
    let (status, reused, _) = get(other, false, Some(&session));
    assert_eq!((&*status, reused), ("HTTP/1.1 400", false));
}

#[test]
fn session_timeout_ends_resumption() {
    let addr = tls_listener(
        ListenerTls {
            default_certificate: Some(0),
            session_timeout_s: 1,
            no_session_tickets: true,
            session_cache_size: 100,
            min_version: listener_tls::Version::Tls12 as i32,
            ..Default::default()
        },
        vec![],
    );
    let (s, _) = session_of(addr, None);
    assert!(session_of(addr, Some(&s)).1);
    thread::sleep(std::time::Duration::from_millis(2100));
    assert!(!session_of(addr, Some(&s)).1, "expired");
}

/// A TLS 1.2 upstream that answers with whether the connection resumed a
/// session; counts handshakes.
fn tls_upstream() -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let mut a = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    a.set_certificate(&X509::from_pem(CERT.as_bytes()).unwrap())
        .unwrap();
    a.set_private_key(&PKey::private_key_from_pem(KEY.as_bytes()).unwrap())
        .unwrap();
    a.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
    a.set_session_id_context(b"up").unwrap();
    a.set_session_cache_mode(SslSessionCacheMode::SERVER);
    let a = a.build();
    let full = Arc::new(AtomicUsize::new(0));
    let count = full.clone();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = a.accept(s.unwrap()) else {
                continue;
            };
            if !s.ssl().session_reused() {
                count.fetch_add(1, Ordering::SeqCst);
            }
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b);
            let body = if s.ssl().session_reused() {
                "reused"
            } else {
                "full"
            };
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.shutdown();
            drop::<SslStream<_>>(s);
        }
    });
    (addr, full)
}

fn proxy_to(up: SocketAddr, reuse: bool) -> SocketAddr {
    let addr = common::free_addr();
    start(&ir::Snapshot {
        revision: 1,
        listeners: vec![Listener {
            address: addr.to_string(),
            ..Default::default()
        }],
        sites: vec![Site {
            listeners: vec![0],
            routes: vec![Route {
                path: Some(PathMatch {
                    kind: path_match::Kind::Prefix as i32,
                    value: "/".into(),
                }),
                action: Some(Action {
                    kind: Some(action::Kind::Proxy(ProxyAction {
                        upstream: 0,
                        ..Default::default()
                    })),
                }),
                ..Default::default()
            }],
            ..Default::default()
        }],
        upstreams: vec![Upstream {
            targets: vec![Target {
                address: up.to_string(),
                weight: 1,
                ..Default::default()
            }],
            tls: Some(UpstreamTls {
                no_session_reuse: !reuse,
                ..Default::default()
            }),
            ..Default::default()
        }],
        ..Default::default()
    });
    addr
}

fn plain_get(addr: SocketAddr) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    write!(s, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out.rsplit("\r\n\r\n").next().unwrap_or("").to_string()
}

#[test]
fn upstream_session_reuse() {
    let (up, full) = tls_upstream();
    let addr = proxy_to(up, true);
    assert_eq!(plain_get(addr), "full");
    assert_eq!(plain_get(addr), "reused");
    assert_eq!(plain_get(addr), "reused");
    assert_eq!(full.load(Ordering::SeqCst), 1);

    let (up, full) = tls_upstream();
    let addr = proxy_to(up, false);
    assert_eq!(plain_get(addr), "full");
    assert_eq!(plain_get(addr), "full");
    assert_eq!(full.load(Ordering::SeqCst), 2);
}

/// ssl_trusted_certificate: its CAs verify a client certificate but are
/// not named in the certificate request; ssl_client_certificate's are.
#[test]
fn trusted_client_ca_is_not_named() {
    let server_crt = include_str!("data/example.com.crt");
    let addr = tls_listener(
        ListenerTls {
            default_certificate: Some(0),
            client_auth: Some(ClientAuth {
                mode: client_auth::Mode::Require as i32,
                ca: server_crt.into(),
                trusted: CLIENT_CA.into(),
                depth: 2,
                ..Default::default()
            }),
            ..Default::default()
        },
        vec![],
    );
    let named = Arc::new(std::sync::Mutex::new(Vec::new()));
    let as_client = |name: Option<&str>| {
        let mut b = connector();
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");
        if let Some(name) = name {
            b.set_certificate_file(format!("{dir}/client-{name}.crt"), SslFiletype::PEM)
                .unwrap();
            b.set_private_key_file(format!("{dir}/client-{name}.key"), SslFiletype::PEM)
                .unwrap();
        }
        let c = b.build();
        let tcp = TcpStream::connect(addr).unwrap();
        let mut s = ssl_for(&c, Some("example.com")).connect(tcp).unwrap();
        write!(
            s,
            "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        *named.lock().unwrap() = proxelo_ossl::client_ca_names(s.ssl());
        out
    };
    let ok = as_client(Some("good"));
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    let names = named.lock().unwrap().clone();
    let ca_subject = |pem: &str| {
        let c = openssl::x509::X509::from_pem(pem.as_bytes()).unwrap();
        c.subject_name().to_der().unwrap()
    };
    assert_eq!(names, vec![ca_subject(server_crt)]);
    assert!(!names.contains(&ca_subject(CLIENT_CA)));
    let none = as_client(None);
    assert!(none.starts_with("HTTP/1.1 400"), "{none}");
}

/// ssl_password_file: an encrypted key opens with the first password that
/// fits; none fitting fails the snapshot.
#[test]
fn encrypted_key_passwords() {
    let enc = include_str!("data/example.com.enc.key");
    let snap = |passwords: &[&str]| ir::Snapshot {
        revision: 1,
        certificates: vec![Certificate {
            id: "enc".into(),
            chain_pem: CERT.into(),
            key_pem: enc.into(),
            key_passwords: passwords.iter().map(|p| (*p).into()).collect(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let err = Runtime::build(&snap(&[])).unwrap_err().to_string();
    assert!(err.contains("certificates[0]"), "{err}");
    let err = Runtime::build(&snap(&["wrong"])).unwrap_err().to_string();
    assert!(err.contains("no password opens it"), "{err}");
    Runtime::build(&snap(&["wrong", "secret"])).unwrap();

    // The decrypted key serves.
    let mut s = snap(&["wrong", "secret"]);
    let addr = common::free_addr();
    s.listeners = vec![Listener {
        address: addr.to_string(),
        tls: Some(ListenerTls {
            default_certificate: Some(0),
            ..Default::default()
        }),
        ..Default::default()
    }];
    s.sites = vec![Site {
        listeners: vec![0],
        hostnames: hosts(&["example.com"]),
        certificates: vec![0],
        routes: vec![ret("encrypted")],
        ..Default::default()
    }];
    start(&s);
    let c = connector().build();
    assert_eq!(
        get(addr, ssl_for(&c, Some("example.com")), "example.com").unwrap(),
        "encrypted"
    );
}

/// ssl_conf_command: commands run after the other settings, so they win;
/// one OpenSSL refuses fails the snapshot.
#[test]
fn listener_conf_commands() {
    let conf = |name: &str, value: &str| ir::ConfCommand {
        name: name.into(),
        value: value.into(),
    };
    // MaxProtocol overrides max_version 1.3.
    let addr = tls_listener(
        ListenerTls {
            default_certificate: Some(0),
            max_version: listener_tls::Version::Tls13 as i32,
            conf_commands: vec![conf("MaxProtocol", "TLSv1.2")],
            ..Default::default()
        },
        vec![],
    );
    let c = connector().build();
    let tcp = TcpStream::connect(addr).unwrap();
    let s = ssl_for(&c, Some("example.com")).connect(tcp).unwrap();
    assert_eq!(s.ssl().version_str(), "TLSv1.2");

    let bad = ir::Snapshot {
        revision: 1,
        listeners: vec![Listener {
            address: common::free_addr().to_string(),
            tls: Some(ListenerTls {
                default_certificate: Some(0),
                conf_commands: vec![conf("NoSuchCommand", "x")],
                ..Default::default()
            }),
            ..Default::default()
        }],
        certificates: vec![certificate()],
        ..Default::default()
    };
    let rt = Runtime::build(&bad).unwrap();
    let server = Server::new(Runtime::empty(), 1);
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let mut listeners = Listeners::new(vec![workers.handle().clone()], false);
    let err = listeners.apply(&server, rt).unwrap_err().to_string();
    assert!(err.contains("NoSuchCommand"), "{err}");
}

/// A TLS backend that answers with the protocol version, the ALPN it
/// chose and its own ALPN list's first match, over a raw stream.
fn alpn_upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let mut a = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    a.set_certificate(&X509::from_pem(CERT.as_bytes()).unwrap())
        .unwrap();
    a.set_private_key(&PKey::private_key_from_pem(KEY.as_bytes()).unwrap())
        .unwrap();
    // Takes the client's first offer, whatever it is.
    a.set_alpn_select_callback(|_, client| {
        let n = usize::from(*client.first().ok_or(openssl::ssl::AlpnError::NOACK)?);
        client.get(1..=n).ok_or(openssl::ssl::AlpnError::NOACK)
    });
    let a = a.build();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = a.accept(s.unwrap()) else {
                continue;
            };
            let alpn = s
                .ssl()
                .selected_alpn_protocol()
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .unwrap_or_else(|| "none".into());
            let v = s.ssl().version_str().to_string();
            let _ = write!(s, "{v} {alpn}");
            let _ = s.shutdown();
        }
    });
    addr
}

fn stream_to(up: SocketAddr, tls: UpstreamTls) -> SocketAddr {
    let addr = common::free_addr();
    start(&ir::Snapshot {
        revision: 1,
        streams: vec![ir::Stream {
            address: addr.to_string(),
            routes: vec![ir::StreamRoute {
                upstream: 0,
                ..Default::default()
            }],
            ..Default::default()
        }],
        upstreams: vec![Upstream {
            targets: vec![Target {
                address: up.to_string(),
                weight: 1,
                ..Default::default()
            }],
            tls: Some(tls),
            ..Default::default()
        }],
        ..Default::default()
    });
    addr
}

fn stream_read(addr: SocketAddr) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// A TLS listener's passthrough: a ClientHello whose SNI name a route of
/// the stream matches reaches the backend untouched, which then does the
/// handshake; other names and none terminate TLS here. A stream route
/// without names would take every connection.
#[test]
fn listener_passthrough() {
    let up = alpn_upstream();
    let addr = common::free_addr();
    let snap = ir::Snapshot {
        revision: 1,
        listeners: vec![Listener {
            address: addr.to_string(),
            tls: Some(ListenerTls {
                default_certificate: Some(0),
                ..Default::default()
            }),
            passthrough: Some(0),
            ..Default::default()
        }],
        sites: vec![Site {
            listeners: vec![0],
            hostnames: hosts(&["example.com"]),
            certificates: vec![0],
            routes: vec![ret("terminated")],
            ..Default::default()
        }],
        streams: vec![ir::Stream {
            ssl_preread: true,
            routes: vec![ir::StreamRoute {
                server_names: vec![HostMatch {
                    kind: host_match::Kind::Wildcard as i32,
                    value: "*.pass.test".into(),
                }],
                upstream: 0,
                ..Default::default()
            }],
            ..Default::default()
        }],
        upstreams: vec![Upstream {
            targets: vec![Target {
                address: up.to_string(),
                weight: 1,
                ..Default::default()
            }],
            ..Default::default()
        }],
        certificates: vec![certificate()],
        ..Default::default()
    };
    start(&snap);
    let c = connector().build();
    let handshake = |sni: Option<&str>| {
        let mut c = connector();
        c.set_alpn_protos(b"\x02p1").unwrap();
        let tcp = TcpStream::connect(addr).unwrap();
        let mut s = ssl_for(&c.build(), sni).connect(tcp).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    };
    // The backend answered the handshake: it names the ALPN it took.
    assert_eq!(handshake(Some("a.pass.test")), "TLSv1.3 p1");
    let got = get(addr, ssl_for(&c, Some("example.com")), "example.com").unwrap();
    assert!(got.ends_with("terminated"), "{got}");
    let got = get(addr, ssl_for(&c, None), "example.com").unwrap();
    assert!(got.ends_with("terminated"), "{got}");

    let mut bad = snap.clone();
    bad.listeners[0].tls = None;
    let e = proxelo_snapshot::validate(&bad).unwrap_err().to_string();
    assert!(e.contains("listeners[0].passthrough: requires tls"), "{e}");
    let mut bad = snap.clone();
    bad.streams[0].ssl_preread = false;
    let e = proxelo_snapshot::validate(&bad).unwrap_err().to_string();
    assert!(e.contains("needs a TCP stream with ssl_preread"), "{e}");
    bad.listeners[0].passthrough = Some(1);
    let e = proxelo_snapshot::validate(&bad).unwrap_err().to_string();
    assert!(e.contains("no such stream"), "{e}");
}

/// Routes of one ssl_preread stream: one terminates TLS and its upstream
/// gets the decrypted bytes, the other's upstream does the handshake. Both
/// also work behind a listener's passthrough.
#[test]
fn stream_route_terminates() {
    let through = alpn_upstream();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let plain = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut b = [0u8; 4];
            if s.read_exact(&mut b).is_ok() {
                let _ = s.write_all(&[b"got ", &b[..]].concat());
            }
        }
    });
    let addr = common::free_addr();
    let shared = common::free_addr();
    let to = |a: SocketAddr| Upstream {
        targets: vec![Target {
            address: a.to_string(),
            weight: 1,
            ..Default::default()
        }],
        ..Default::default()
    };
    let own = ListenerTls {
        default_certificate: Some(0),
        ..Default::default()
    };
    let stream = |address: String| ir::Stream {
        address,
        ssl_preread: true,
        routes: vec![
            ir::StreamRoute {
                server_names: hosts(&["term.test"]),
                upstream: 0,
                tls: Some(own.clone()),
                ..Default::default()
            },
            ir::StreamRoute {
                server_names: hosts(&["pass.test"]),
                upstream: 1,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let snap = ir::Snapshot {
        revision: 1,
        listeners: vec![Listener {
            address: shared.to_string(),
            tls: Some(own.clone()),
            passthrough: Some(1),
            ..Default::default()
        }],
        sites: vec![Site {
            listeners: vec![0],
            hostnames: hosts(&["example.com"]),
            certificates: vec![0],
            routes: vec![ret("site")],
            ..Default::default()
        }],
        streams: vec![stream(addr.to_string()), stream(String::new())],
        upstreams: vec![to(plain), to(through)],
        certificates: vec![certificate()],
        ..Default::default()
    };
    start(&snap);
    for at in [addr, shared] {
        let connect = |sni: &str| {
            let mut c = connector();
            c.set_alpn_protos(b"\x02p1").unwrap();
            let tcp = TcpStream::connect(at).unwrap();
            ssl_for(&c.build(), Some(sni)).connect(tcp)
        };
        let mut s = connect("term.test").unwrap();
        assert_eq!(s.ssl().selected_alpn_protocol(), None);
        s.write_all(b"ping").unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        assert_eq!(out, "got ping");
        let mut out = String::new();
        let _ = connect("pass.test").unwrap().read_to_string(&mut out);
        assert_eq!(out, "TLSv1.3 p1");
    }
    let c = connector().build();
    let got = get(shared, ssl_for(&c, Some("example.com")), "example.com").unwrap();
    assert!(got.ends_with("site"), "{got}");

    let bad = |f: &dyn Fn(&mut ir::Stream)| {
        let mut bad = snap.clone();
        f(&mut bad.streams[0]);
        proxelo_snapshot::validate(&bad).unwrap_err().to_string()
    };
    let e = bad(&|s| s.ssl_preread = false);
    assert!(
        e.contains("streams[0].routes[0].tls: needs ssl_preread"),
        "{e}"
    );
    let e = bad(&|s| s.routes[0].tls.as_mut().unwrap().default_certificate = None);
    assert!(e.contains("routes[0].tls.default_certificate"), "{e}");
}

/// Stream proxy_ssl_alpn offers its list; proxy_ssl_conf_command applies
/// after the other upstream TLS settings.
#[test]
fn upstream_alpn_and_conf_commands() {
    let up = alpn_upstream();
    let plain = stream_to(up, UpstreamTls::default());
    assert_eq!(stream_read(plain), "TLSv1.3 none");
    let alpn = stream_to(
        up,
        UpstreamTls {
            alpn: vec!["imap".into(), "x".into()],
            ..Default::default()
        },
    );
    assert_eq!(stream_read(alpn), "TLSv1.3 imap");
    let conf = stream_to(
        up,
        UpstreamTls {
            conf_commands: vec![ir::ConfCommand {
                name: "MaxProtocol".into(),
                value: "TLSv1.2".into(),
            }],
            ..Default::default()
        },
    );
    assert_eq!(stream_read(conf), "TLSv1.2 none");

    // An empty ALPN name is refused when the snapshot is built; an unknown
    // command when its connector is.
    let mut snap = ir::Snapshot {
        revision: 1,
        upstreams: vec![Upstream {
            targets: vec![Target {
                address: up.to_string(),
                weight: 1,
                ..Default::default()
            }],
            tls: Some(UpstreamTls {
                alpn: vec![String::new()],
                ..Default::default()
            }),
            ..Default::default()
        }],
        ..Default::default()
    };
    let err = Runtime::build(&snap).unwrap_err().to_string();
    assert!(err.contains("upstreams[0].tls.alpn"), "{err}");
    snap.upstreams[0].tls = Some(UpstreamTls {
        conf_commands: vec![ir::ConfCommand {
            name: "NoSuchCommand".into(),
            value: "x".into(),
        }],
        ..Default::default()
    });
    let rt = Runtime::build(&snap).unwrap();
    let server = Server::new(Runtime::empty(), 1);
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let mut listeners = Listeners::new(vec![workers.handle().clone()], false);
    let err = listeners.apply(&server, rt).unwrap_err().to_string();
    assert!(err.contains("NoSuchCommand"), "{err}");
}

/// A TLS stream that returns "hi" after the handshake.
fn tls_stream(s: ir::Stream) -> SocketAddr {
    let addr = common::free_addr();
    start(&ir::Snapshot {
        revision: 1,
        streams: vec![ir::Stream {
            address: addr.to_string(),
            return_text: Some("hi".into()),
            ..s
        }],
        certificates: vec![certificate()],
        ..Default::default()
    });
    addr
}

/// Handshakes with a stream offering `alpn`; the protocol chosen or the
/// handshake error.
fn stream_handshake(addr: SocketAddr, alpn: &[u8], sni: Option<&str>) -> Result<String, String> {
    let mut c = connector();
    if !alpn.is_empty() {
        c.set_alpn_protos(alpn).unwrap();
    }
    let ssl = ssl_for(&c.build(), sni);
    let tcp = TcpStream::connect(addr).unwrap();
    let mut s = ssl.connect(tcp).map_err(|e| match e {
        HandshakeError::Failure(m) => m.error().to_string(),
        e => e.to_string(),
    })?;
    let got = s
        .ssl()
        .selected_alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .unwrap_or_default();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    Ok(format!("{got}:{out}"))
}

/// stream ssl_alpn picks the server's first protocol the client offers and
/// fails a client offering none; without it ALPN is not answered.
#[test]
fn stream_alpn() {
    let tls = ListenerTls {
        default_certificate: Some(0),
        ..Default::default()
    };
    let on = tls_stream(ir::Stream {
        tls: Some(tls.clone()),
        alpn: vec!["b".into(), "a".into()],
        ..Default::default()
    });
    assert_eq!(stream_handshake(on, b"\x01a\x01b", None).unwrap(), "b:hi");
    assert_eq!(stream_handshake(on, b"\x01a\x01c", None).unwrap(), "a:hi");
    let e = stream_handshake(on, b"\x01c", None).unwrap_err();
    assert!(e.contains("no application protocol"), "{e}");
    // A client offering no ALPN is not refused.
    assert_eq!(stream_handshake(on, b"", None).unwrap(), ":hi");
    let off = tls_stream(ir::Stream {
        tls: Some(tls),
        ..Default::default()
    });
    assert_eq!(stream_handshake(off, b"\x01a", None).unwrap(), ":hi");
}

/// stream ssl_reject_handshake: every handshake fails with
/// unrecognized_name, with or without SNI, and no certificate is needed.
#[test]
fn stream_reject_handshake() {
    let addr = tls_stream(ir::Stream {
        tls: Some(ListenerTls::default()),
        reject_handshake: true,
        ..Default::default()
    });
    for sni in [Some("example.com"), None] {
        let e = stream_handshake(addr, b"", sni).unwrap_err();
        assert!(e.contains("unrecognized name"), "{sni:?}: {e}");
    }
}

/// Stream ALPN and handshake rejection need TLS; a TLS stream needs a
/// certificate unless it rejects every handshake.
#[test]
fn stream_tls_validation() {
    let snap = |s: ir::Stream| ir::Snapshot {
        revision: 1,
        streams: vec![ir::Stream {
            address: "127.0.0.1:1".into(),
            return_text: Some(String::new()),
            ..s
        }],
        ..Default::default()
    };
    for (s, want) in [
        (
            ir::Stream {
                alpn: vec!["a".into()],
                ..Default::default()
            },
            "streams[0].alpn",
        ),
        (
            ir::Stream {
                reject_handshake: true,
                ..Default::default()
            },
            "streams[0].reject_handshake",
        ),
        (
            ir::Stream {
                tls: Some(ListenerTls::default()),
                ..Default::default()
            },
            "streams[0].tls.default_certificate",
        ),
    ] {
        let e = proxelo_snapshot::validate(&snap(s))
            .unwrap_err()
            .to_string();
        assert!(e.contains(want), "{e}");
    }
    let s = snap(ir::Stream {
        tls: Some(ListenerTls::default()),
        reject_handshake: true,
        alpn: vec![String::new()],
        ..Default::default()
    });
    proxelo_snapshot::validate(&s).unwrap();
    let e = Runtime::build(&s).unwrap_err().to_string();
    assert!(e.contains("streams[0].alpn"), "{e}");
}

#[test]
fn shared_session_cache_across_listeners() {
    // Without tickets sessions resume by ID: through a named cache, on
    // another listener too; with a cache per listener, only on the same one.
    let shared = |name: &str| ListenerTls {
        default_certificate: Some(0),
        no_session_tickets: true,
        session_cache_size: 100,
        session_cache_name: name.into(),
        ..Default::default()
    };
    let a = tls_listener(shared("sessions-test"), vec![]);
    let b = tls_listener(shared("sessions-test"), vec![]);
    let (s, reused) = session_of(a, None);
    assert!(!reused);
    assert!(session_of(a, Some(&s)).1);
    assert!(session_of(b, Some(&s)).1);
    // Another cache name does not have it.
    let c = tls_listener(shared("sessions-other"), vec![]);
    assert!(!session_of(c, Some(&s)).1);
    let own = |size| ListenerTls {
        default_certificate: Some(0),
        no_session_tickets: true,
        session_cache_size: size,
        ..Default::default()
    };
    let d = tls_listener(own(100), vec![]);
    let e = tls_listener(own(100), vec![]);
    let (s, _) = session_of(d, None);
    assert!(session_of(d, Some(&s)).1);
    assert!(!session_of(e, Some(&s)).1);
}

#[test]
fn shared_session_cache_needs_a_size() {
    let snap = ir::Snapshot {
        listeners: vec![Listener {
            address: common::free_addr().to_string(),
            tls: Some(ListenerTls {
                session_cache_name: "x".into(),
                ..Default::default()
            }),
            ..Default::default()
        }],
        ..Default::default()
    };
    let err = proxelo_snapshot::validate(&snap).unwrap_err().to_string();
    assert!(
        err.contains("session_cache_size: required with session_cache_name"),
        "{err}"
    );
}

/// Connects with TLS 1.3, sends `early` as 0-RTT data when resuming
/// `resume`, then `rest`, and returns the response, the session and
/// whether the server accepted the early data.
fn early(
    addr: SocketAddr,
    resume: Option<&SslSession>,
    early: &str,
    rest: &str,
) -> (String, SslSession, bool) {
    let mut b = connector();
    b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    let c = b.build();
    let mut ssl = ssl_for(&c, Some("example.com"));
    if let Some(s) = resume {
        let s = SslSession::from_der(&s.to_der().unwrap()).unwrap();
        proxelo_ossl::set_session(&mut ssl, &s).unwrap();
    }
    let mut s = SslStream::new(ssl, TcpStream::connect(addr).unwrap()).unwrap();
    if resume.is_some() && !early.is_empty() {
        s.write_early_data(early.as_bytes()).unwrap();
    }
    s.connect().unwrap();
    let accepted = proxelo_ossl::early_data_accepted(s.ssl());
    if resume.is_none() || !accepted {
        s.write_all(early.as_bytes()).unwrap();
    }
    s.write_all(rest.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    // Session tickets arrive after the handshake: read them first.
    let der = s.ssl().session().unwrap().to_der().unwrap();
    (out, SslSession::from_der(&der).unwrap(), accepted)
}

#[test]
fn early_data() {
    let mut site = Site {
        listeners: vec![0],
        hostnames: hosts(&["early.test"]),
        certificates: vec![0],
        routes: vec![ret("early=[$ssl_early_data]")],
        ..Default::default()
    };
    site.routes[0].path.as_mut().unwrap().value = "/".into();
    let on = tls_listener(
        ListenerTls {
            default_certificate: Some(0),
            early_data: true,
            ..Default::default()
        },
        vec![site.clone()],
    );
    const FIRST: &str = "GET / HTTP/1.1\r\nHost: early.test\r\n\r\n";
    const LAST: &str = "GET / HTTP/1.1\r\nHost: early.test\r\nConnection: close\r\n\r\n";
    let (out, s, _) = early(on, None, FIRST, LAST);
    assert_eq!(out.matches("early=[]").count(), 2, "{out}");
    assert_eq!(s.max_early_data(), 16384);
    // Resuming, the first request goes as early data and is marked; the
    // second, sent after the handshake, is not.
    let (out, _, accepted) = early(on, Some(&s), FIRST, LAST);
    assert!(accepted);
    assert!(
        out.contains("early=[1]") && out.contains("early=[]"),
        "{out}"
    );
    let first = out.find("early=[1]").unwrap();
    assert!(first < out.find("early=[]").unwrap(), "{out}");
    // A request only partly in the early data is not marked.
    let (_, s, _) = early(on, None, FIRST, LAST);
    let cut = LAST.len() - 2;
    let (out, _, accepted) = early(
        on,
        Some(&s),
        &format!("{FIRST}{}", &LAST[..cut]),
        &LAST[cut..],
    );
    assert!(accepted);
    assert_eq!(out.matches("early=[1]").count(), 1, "{out}");
    assert_eq!(out.matches("early=[]").count(), 1, "{out}");

    // Without ssl_early_data the server offers none.
    let off = tls_listener(
        ListenerTls {
            default_certificate: Some(0),
            ..Default::default()
        },
        vec![site],
    );
    let (_, s, _) = early(off, None, FIRST, LAST);
    assert_eq!(s.max_early_data(), 0);
}

#[test]
fn early_data_only_for_http() {
    let snap = ir::Snapshot {
        streams: vec![ir::Stream {
            address: common::free_addr().to_string(),
            tls: Some(ListenerTls {
                early_data: true,
                default_certificate: Some(0),
                ..Default::default()
            }),
            return_text: Some("x".into()),
            ..Default::default()
        }],
        certificates: vec![certificate()],
        ..Default::default()
    };
    let err = proxelo_snapshot::validate(&snap).unwrap_err().to_string();
    assert!(
        err.contains("streams[0].tls.early_data: is only for HTTP listeners"),
        "{err}"
    );
}

const ECH_PEM: &str = include_str!("data/ech.pem");
const ECH_OLD_PEM: &str = include_str!("data/ech-old.pem");

/// The ECHConfigList of an ECH PEM file.
fn ech_config(pem: &str) -> Vec<u8> {
    use base64::Engine;
    let b64: String = pem
        .split("-----BEGIN ECHCONFIG-----")
        .nth(1)
        .unwrap()
        .split("-----END")
        .next()
        .unwrap()
        .split_whitespace()
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .unwrap()
}

#[test]
fn ech() {
    let mut site = Site {
        listeners: vec![0],
        hostnames: hosts(&["secret.test"]),
        certificates: vec![0],
        routes: vec![ret(
            "ech=$ssl_ech_status outer=$ssl_ech_outer_server_name sni=$ssl_server_name",
        )],
        ..Default::default()
    };
    site.routes[0].path.as_mut().unwrap().value = "/".into();
    let addr = tls_listener(
        ListenerTls {
            default_certificate: Some(0),
            min_version: listener_tls::Version::Tls13 as i32,
            // The second file's key decrypts too; its configuration is not
            // offered for retries.
            ech_keys: vec![ECH_PEM.into(), ECH_OLD_PEM.into()],
            ..Default::default()
        },
        vec![site],
    );
    let get_with = |config: Option<&[u8]>| {
        let c = connector().build();
        let mut ssl = ssl_for(&c, Some("secret.test"));
        if let Some(list) = config {
            assert!(proxelo_ossl::set_ech_client_config(&mut ssl, list));
        }
        get(addr, ssl, "secret.test").unwrap()
    };
    if !proxelo_ossl::ECH {
        // Without ECH in OpenSSL the keys are ignored and the variables empty.
        assert_eq!(get_with(None), "ech= outer= sni=secret.test");
        return;
    }
    assert_eq!(get_with(None), "ech=NOT_TRIED outer= sni=secret.test");
    // The inner name reaches the site; the outer one is the config's public name.
    assert_eq!(
        get_with(Some(&ech_config(ECH_PEM))),
        "ech=SUCCESS outer=example.com sni=secret.test"
    );
    assert_eq!(
        get_with(Some(&ech_config(ECH_OLD_PEM))),
        "ech=SUCCESS outer=other.test sni=secret.test"
    );
}

#[test]
fn early_data_over_http2() {
    // The connection preface and a request sent as early data reach the
    // HTTP/2 connection ahead of what follows the handshake.
    let addr = common::free_addr();
    let mut site = Site {
        listeners: vec![0],
        hostnames: hosts(&["example.com"]),
        certificates: vec![0],
        routes: vec![ret("h2=[$ssl_early_data]")],
        ..Default::default()
    };
    site.routes[0].path.as_mut().unwrap().value = "/".into();
    start(&ir::Snapshot {
        revision: 1,
        listeners: vec![Listener {
            address: addr.to_string(),
            http2: true,
            tls: Some(ListenerTls {
                default_certificate: Some(0),
                early_data: true,
                ..Default::default()
            }),
            ..Default::default()
        }],
        certificates: vec![certificate()],
        sites: vec![site],
        ..Default::default()
    });
    let mut b = connector();
    b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    b.set_alpn_protos(b"\x02h2").unwrap();
    let c = b.build();
    // h2 frames by hand: the preface, an empty SETTINGS, a HEADERS frame
    // for GET / with literal fields, END_STREAM and END_HEADERS.
    let mut block = Vec::new();
    for (n, v) in [
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        (":authority", "example.com"),
    ] {
        block.push(0);
        block.push(n.len() as u8);
        block.extend_from_slice(n.as_bytes());
        block.push(v.len() as u8);
        block.extend_from_slice(v.as_bytes());
    }
    let mut first =
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00".to_vec();
    let request = |id| {
        let mut f = vec![0, 0, block.len() as u8, 1, 5, 0, 0, 0, id];
        f.extend_from_slice(&block);
        f
    };
    first.extend_from_slice(&request(1));
    let run = |resume: Option<&SslSession>| {
        let mut ssl = ssl_for(&c, Some("example.com"));
        if let Some(s) = resume {
            let s = SslSession::from_der(&s.to_der().unwrap()).unwrap();
            proxelo_ossl::set_session(&mut ssl, &s).unwrap();
        }
        let mut s = SslStream::new(ssl, TcpStream::connect(addr).unwrap()).unwrap();
        if resume.is_some() {
            s.write_early_data(&first).unwrap();
        }
        s.connect().unwrap();
        let accepted = proxelo_ossl::early_data_accepted(s.ssl());
        if !accepted {
            s.write_all(&first).unwrap();
        }
        s.get_ref()
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        // The value in the next body "h2=[...]".
        let body = |s: &mut SslStream<TcpStream>| {
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let text = String::from_utf8_lossy(&got);
                if let Some((v, _)) = text
                    .split_once("h2=[")
                    .and_then(|(_, rest)| rest.split_once(']'))
                {
                    return v.to_string();
                }
                let n = s.read(&mut buf).unwrap();
                assert!(n > 0, "closed after {text}");
                got.extend_from_slice(&buf[..n]);
            }
        };
        let one = body(&mut s);
        // A second stream, after the handshake.
        s.write_all(&request(3)).unwrap();
        let two = body(&mut s);
        let der = s.ssl().session().unwrap().to_der().unwrap();
        ([one, two], accepted, SslSession::from_der(&der).unwrap())
    };
    let (early, _, s) = run(None);
    assert_eq!(early, ["", ""]);
    let (early, accepted, _) = run(Some(&s));
    assert!(accepted);
    assert_eq!(early, ["1", ""]);
}

/// ChaCha20-Poly1305 is offered by default, in TLS 1.3 and 1.2, for
/// clients without AES hardware.
#[test]
fn chacha20_poly1305_by_default() {
    let addr = tls_listener(
        ListenerTls {
            default_certificate: Some(0),
            ..Default::default()
        },
        vec![Site {
            listeners: vec![0],
            hostnames: hosts(&["cipher.example.com"]),
            certificates: vec![0],
            routes: vec![ret("$ssl_protocol $ssl_cipher")],
            ..Default::default()
        }],
    );
    let mut c13 = connector();
    c13.set_ciphersuites("TLS_CHACHA20_POLY1305_SHA256")
        .unwrap();
    let c13 = c13.build();
    assert_eq!(
        get(
            addr,
            ssl_for(&c13, Some("cipher.example.com")),
            "cipher.example.com"
        )
        .unwrap(),
        "TLSv1.3 TLS_CHACHA20_POLY1305_SHA256"
    );
    let mut c12 = connector();
    c12.set_max_proto_version(Some(openssl::ssl::SslVersion::TLS1_2))
        .unwrap();
    c12.set_cipher_list("ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-CHACHA20-POLY1305")
        .unwrap();
    let c12 = c12.build();
    let got = get(
        addr,
        ssl_for(&c12, Some("cipher.example.com")),
        "cipher.example.com",
    )
    .unwrap();
    assert!(
        got.starts_with("TLSv1.2 ") && got.contains("CHACHA20-POLY1305"),
        "{got}"
    );
}

/// What a diagnostic page shows of the handshake: the group and what the
/// client offered, the ALPN protocol, the session ID and the client
/// certificate's fingerprint and validity.
#[test]
fn handshake_variables() {
    let addr = tls_listener(
        ListenerTls {
            default_certificate: Some(0),
            client_auth: Some(ClientAuth {
                mode: client_auth::Mode::Optional as i32,
                ca: CLIENT_CA.into(),
                depth: 2,
                ..Default::default()
            }),
            ..Default::default()
        },
        vec![Site {
            listeners: vec![0],
            hostnames: hosts(&["vars.example.com"]),
            certificates: vec![0],
            routes: vec![ret(
                "curve=$ssl_curve|curves=$ssl_curves|ciphers=$ssl_ciphers|\
                 alpn=$ssl_alpn_protocol|sid=$ssl_session_id|fp=$ssl_client_fingerprint|\
                 start=$ssl_client_v_start|end=$ssl_client_v_end|remain=$ssl_client_v_remain",
            )],
            ..Default::default()
        }],
    );
    let field = |body: &str, k: &str| {
        body.split('|')
            .find_map(|f| f.strip_prefix(&format!("{k}=")))
            .unwrap_or_else(|| panic!("{k} in {body}"))
            .to_owned()
    };
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");
    let mut b = connector();
    b.set_groups_list("X25519:prime256v1").unwrap();
    b.set_ciphersuites("TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256")
        .unwrap();
    b.set_alpn_protos(b"\x08http/1.1").unwrap();
    b.set_certificate_file(format!("{dir}/client-good.crt"), SslFiletype::PEM)
        .unwrap();
    b.set_private_key_file(format!("{dir}/client-good.key"), SslFiletype::PEM)
        .unwrap();
    let c = b.build();
    let body = get(
        addr,
        ssl_for(&c, Some("vars.example.com")),
        "vars.example.com",
    )
    .unwrap();
    assert_eq!(field(&body, "curve"), "X25519", "{body}");
    assert_eq!(field(&body, "curves"), "X25519:prime256v1", "{body}");
    let ciphers = field(&body, "ciphers");
    assert!(
        ciphers.starts_with("TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:"),
        "{ciphers}"
    );
    assert_eq!(field(&body, "alpn"), "http/1.1");
    let sid = field(&body, "sid");
    assert!(
        sid.len() == 64
            && sid
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "{sid}"
    );
    let cert = X509::from_pem(&std::fs::read(format!("{dir}/client-good.crt")).unwrap()).unwrap();
    let fp: String = cert
        .digest(openssl::hash::MessageDigest::sha1())
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(field(&body, "fp"), fp);
    assert_eq!(field(&body, "start"), cert.not_before().to_string());
    assert_eq!(field(&body, "end"), cert.not_after().to_string());
    let remain: i64 = field(&body, "remain").parse().unwrap();
    let days = openssl::asn1::Asn1Time::days_from_now(0)
        .unwrap()
        .diff(cert.not_after())
        .unwrap()
        .days;
    assert!((i64::from(days) - remain).abs() <= 1, "{remain} vs {days}");

    // Without a client certificate those are empty.
    let body = get(
        addr,
        ssl_for(&connector().build(), Some("vars.example.com")),
        "vars.example.com",
    )
    .unwrap();
    for k in ["fp", "start", "end", "remain"] {
        assert_eq!(field(&body, k), "", "{k}: {body}");
    }
}

#[test]
fn misdirected_requests() {
    let names = |names: &[&str]| ListenerTls {
        default_certificate: Some(0),
        separate_names: names.iter().map(|n| (*n).into()).collect(),
        ..Default::default()
    };
    let other = || {
        vec![Site {
            listeners: vec![0],
            hostnames: hosts(&["a.wild.org", "b.wild.org", "c.wild.org", "other.org"]),
            certificates: vec![0],
            routes: vec![ret("other")],
            ..Default::default()
        }]
    };
    let status = |addr, sni: Option<&str>, host: &str| {
        let tcp = TcpStream::connect(addr).unwrap();
        let mut s = ssl_for(&connector().build(), sni).connect(tcp).unwrap();
        write!(
            s,
            "GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out.split(' ').nth(1).unwrap_or_default().to_owned()
    };

    let addr = tls_listener(
        names(&["", "Example.com", "*.wild.org", "c.wild.org"]),
        other(),
    );
    for (sni, host, want) in [
        (Some("example.com"), "example.com", "200"),
        (Some("example.com"), "EXAMPLE.com:443", "200"),
        // Another name's, and one only "" covers.
        (Some("example.com"), "a.wild.org", "421"),
        (Some("example.com"), "other.org", "421"),
        // The same wildcard, then a more specific name inside it.
        (Some("a.wild.org"), "b.wild.org", "200"),
        (Some("a.wild.org"), "c.wild.org", "421"),
        (Some("c.wild.org"), "a.wild.org", "421"),
        (Some("unknown.org"), "other.org", "200"),
        (Some("unknown.org"), "example.com", "421"),
        // Without SNI there is nothing to compare.
        (None, "a.wild.org", "200"),
    ] {
        assert_eq!(status(addr, sni, host), want, "{sni:?} {host}");
    }

    // A host none of the names covers goes on to the sites.
    let addr = tls_listener(names(&["example.com", "*.wild.org"]), other());
    assert_eq!(status(addr, Some("example.com"), "other.org"), "200");
    // No names, no check.
    let addr = tls_listener(names(&[]), other());
    assert_eq!(status(addr, Some("example.com"), "a.wild.org"), "200");
}

/// A self-signed certificate for the names `san` and its key.
fn cert_with(san: &[(&str, &str)]) -> (X509, PKey<openssl::pkey::Private>) {
    use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
    let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap();
    let mut name = openssl::x509::X509Name::builder().unwrap();
    name.append_entry_by_text("CN", "backend").unwrap();
    let name = name.build();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    let serial = openssl::bn::BigNum::from_u32(1).unwrap();
    b.set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&openssl::asn1::Asn1Time::days_from_now(2).unwrap())
        .unwrap();
    b.append_extension(BasicConstraints::new().ca().build().unwrap())
        .unwrap();
    let mut ext = SubjectAlternativeName::new();
    for (kind, v) in san {
        match *kind {
            "dns" => ext.dns(v),
            "uri" => ext.uri(v),
            _ => unreachable!(),
        };
    }
    let ext = ext.build(&b.x509v3_context(None, None)).unwrap();
    b.append_extension(ext).unwrap();
    b.sign(&key, openssl::hash::MessageDigest::sha256())
        .unwrap();
    (b.build(), key)
}

#[test]
fn upstream_alt_names() {
    let id = "spiffe://abc.example.com/test-identity";
    let (cert, key) = cert_with(&[
        ("dns", "abc.example.com"),
        ("dns", "*.wild.example.com"),
        ("uri", id),
    ]);
    let ca = String::from_utf8(cert.to_pem().unwrap()).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let up = l.local_addr().unwrap();
    let mut a = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    a.set_certificate(&cert).unwrap();
    a.set_private_key(&key).unwrap();
    let a = a.build();
    thread::spawn(move || {
        for s in l.incoming() {
            if let Ok(mut s) = a.accept(s.unwrap()) {
                let _ = write!(s, "hi");
                let _ = s.shutdown();
            }
        }
    });
    let read = |name: &str, dns: &[&str], uris: &[&str]| {
        stream_read(stream_to(
            up,
            UpstreamTls {
                server_name: name.into(),
                sni: true,
                verify: true,
                ca: ca.clone(),
                verify_dns_names: dns.iter().map(|n| (*n).into()).collect(),
                verify_uris: uris.iter().map(|n| (*n).into()).collect(),
                ..Default::default()
            },
        ))
    };
    // Without a list the server name is what counts.
    assert_eq!(read("abc.example.com", &[], &[]), "hi");
    assert_eq!(read("def.example.com", &[], &[]), "");
    // With one it is only SNI.
    assert_eq!(read("def.example.com", &["abc.example.com"], &[]), "hi");
    assert_eq!(read("abc.example.com", &["def.example.com"], &[]), "");
    assert_eq!(read("def.example.com", &[], &[id]), "hi");
    assert_eq!(
        read("abc.example.com", &[], &["spiffe://abc.example.com"]),
        ""
    );
    // One of them is enough.
    assert_eq!(read("x.org", &["def.example.com"], &[id]), "hi");
    // A certificate's wildcard stands for one label.
    assert_eq!(read("x.org", &["a.wild.example.com"], &[]), "hi");
    assert_eq!(read("x.org", &["a.b.wild.example.com"], &[]), "");
    assert_eq!(read("x.org", &["wild.example.com"], &[]), "");

    // The chain is still checked.
    let untrusted = stream_to(
        up,
        UpstreamTls {
            server_name: "abc.example.com".into(),
            verify: true,
            ca: CERT.into(),
            verify_dns_names: vec!["abc.example.com".into()],
            ..Default::default()
        },
    );
    assert_eq!(stream_read(untrusted), "");

    let err = proxelo_snapshot::validate(&ir::Snapshot {
        revision: 1,
        upstreams: vec![Upstream {
            tls: Some(UpstreamTls {
                verify_uris: vec![id.into()],
                ..Default::default()
            }),
            ..Default::default()
        }],
        ..Default::default()
    })
    .unwrap_err()
    .to_string();
    assert!(err.contains("upstreams[0].tls.verify"), "{err}");
}
