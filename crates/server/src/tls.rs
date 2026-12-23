//! TLS termination with OpenSSL.
//!
//! Every TLS listener gets a set of contexts built with the snapshot: one per
//! certificate its sites use, all with the listener's protocol settings. The
//! handshake starts on the default certificate's context; the SNI callback
//! finds the site for the name exactly like the Host lookup does and moves
//! the handshake to that site's certificate. ACME TLS-ALPN-01 challenges are
//! answered from the ALPN callback, which runs before the certificate is
//! sent.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock};

use arc_swap::ArcSwap;
use openssl::dh::Dh;
use openssl::error::ErrorStack;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{
    AlpnError, NameType, SniError, SslAlert, SslConnector, SslContext, SslContextBuilder,
    SslMethod, SslOptions, SslRef, SslSessionCacheMode, SslVerifyMode, SslVersion,
};
use openssl::x509::store::{X509StoreBuilder, X509StoreBuilderRef};
use openssl::x509::verify::X509VerifyFlags;
use openssl::x509::{X509, X509Crl, X509VerifyResult};
use proxelo_snapshot::{Certificate, ClientAuthMode, ListenerTls, Runtime, UpstreamTls};

/// nginx NGX_SSL_BUFSIZE: the early data a client may send.
pub(crate) const EARLY_DATA: u32 = 16384;

/// Reads the early data a resuming TLS 1.3 client sends before the
/// handshake ends; empty when it sends none or the session refuses it.
pub(crate) async fn read_early_data(
    tls: &mut tokio_openssl::SslStream<tokio::net::TcpStream>,
) -> Result<Vec<u8>, openssl::ssl::Error> {
    let mut early = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = std::pin::Pin::new(&mut *tls)
            .read_early_data(&mut chunk)
            .await?;
        if n == 0 {
            return Ok(early);
        }
        early.extend_from_slice(&chunk[..n]);
    }
}

/// The ACME protocol of TLS-ALPN-01 (RFC 8737).
const ACME_TLS: &[u8] = b"acme-tls/1";

/// TLS-ALPN-01 certificates by lowercase name. Replaced as a whole by the
/// control plane; read by handshakes.
static TLS_CHALLENGES: LazyLock<ArcSwap<HashMap<Box<str>, AcmeCert>>> =
    LazyLock::new(|| ArcSwap::from_pointee(HashMap::new()));

pub(crate) struct AcmeCert {
    chain: Box<[X509]>,
    key: PKey<Private>,
}

/// Replaces the TLS-ALPN-01 challenge certificates. Entries that do not
/// parse are skipped and reported.
pub fn set_tls_challenges(list: &[(String, String, String)]) -> Vec<String> {
    let mut map = HashMap::new();
    let mut errors = Vec::new();
    for (name, chain, key) in list {
        match Certificate::parse(name, chain.as_bytes(), key.as_bytes(), &[]) {
            Ok(c) => {
                map.insert(
                    name.to_ascii_lowercase().into(),
                    AcmeCert {
                        chain: c.chain,
                        key: c.key,
                    },
                );
            }
            Err(e) => errors.push(format!("tls-alpn-01 {name}: {e}")),
        }
    }
    TLS_CHALLENGES.store(Arc::new(map));
    errors
}

/// The TLS contexts of one listener.
pub(crate) struct Acceptor {
    /// Handshakes start here: the default certificate, or none.
    base: SslContext,
}

impl Acceptor {
    pub fn ssl(&self) -> Result<openssl::ssl::Ssl, ErrorStack> {
        openssl::ssl::Ssl::new(&self.base)
    }
}

fn version(v: u16) -> SslVersion {
    match v {
        0x0301 => SslVersion::TLS1,
        0x0302 => SslVersion::TLS1_1,
        0x0304 => SslVersion::TLS1_3,
        _ => SslVersion::TLS1_2,
    }
}

/// Makes the PEM certificates in `pem` and `more` the context's trust
/// store, with the revocation lists in `crl`. Returns those of `pem`.
fn trust(
    b: &mut SslContextBuilder,
    pem: &str,
    more: &str,
    crl: &str,
) -> Result<Vec<X509>, ErrorStack> {
    let certs = parse_certs(pem)?;
    let mut store = X509StoreBuilder::new()?;
    for c in certs.iter().chain(&parse_certs(more)?) {
        store.add_cert(c.clone())?;
    }
    add_crls(&mut store, crl)?;
    b.set_verify_cert_store(store.build())?;
    Ok(certs)
}

/// The PEM certificates in `pem`; none when it is empty.
fn parse_certs(pem: &str) -> Result<Vec<X509>, ErrorStack> {
    if pem.trim().is_empty() {
        return Ok(Vec::new());
    }
    X509::stack_from_pem(pem.as_bytes())
}

/// Adds the PEM revocation lists in `pem` to `store` and checks the whole
/// chain against them, as nginx ssl_crl does. Nothing when empty.
fn add_crls(store: &mut X509StoreBuilderRef, pem: &str) -> Result<(), ErrorStack> {
    const BEGIN: &str = "-----BEGIN X509 CRL-----";
    if pem.trim().is_empty() {
        return Ok(());
    }
    let mut rest = pem;
    let mut any = false;
    while let Some(at) = rest.find(BEGIN) {
        let block = &rest[at..];
        let crl = X509Crl::from_pem(block.as_bytes())?;
        proxelo_ossl::add_crl(store, &crl)?;
        any = true;
        rest = &block[BEGIN.len()..];
    }
    if !any {
        // Not PEM: let OpenSSL report it.
        X509Crl::from_pem(pem.as_bytes())?;
    }
    store.set_flags(X509VerifyFlags::CRL_CHECK | X509VerifyFlags::CRL_CHECK_ALL)
}

/// The context of a TLS listener: its settings, then its OpenSSL
/// configuration commands, applied last as nginx ssl_conf_command.
fn context(
    t: &ListenerTls,
    http2: bool,
    cert: Option<&Certificate>,
) -> Result<SslContextBuilder, String> {
    let mut b = settings(t, http2, cert).map_err(|e| e.to_string())?;
    proxelo_ossl::conf_commands(&mut b, &t.conf_commands)?;
    Ok(b)
}

/// The session ID context of a listener's sessions of `kind`. A session
/// carries the verdict on its client certificate, so with a shared ticket key
/// or cache it must not resume where certificates are checked differently.
fn session_context(t: &ListenerTls, kind: &[u8]) -> [u8; 32] {
    let mut h = openssl::sha::Sha256::new();
    h.update(kind);
    if let Some(ca) = &t.client_auth {
        h.update(format!("{ca:?}").as_bytes());
    }
    h.finish()
}

fn settings(
    t: &ListenerTls,
    http2: bool,
    cert: Option<&Certificate>,
) -> Result<SslContextBuilder, ErrorStack> {
    let mut b = SslContextBuilder::new(SslMethod::tls_server())?;
    b.set_min_proto_version(Some(version(t.min_version)))?;
    b.set_max_proto_version(Some(version(t.max_version)))?;
    b.set_cipher_list(&t.ciphers)?;
    if !t.ciphersuites.is_empty() {
        b.set_ciphersuites(&t.ciphersuites)?;
    }
    if !t.groups.is_empty() {
        b.set_groups_list(&t.groups)?;
    }
    if !t.dh_params.is_empty() {
        let dh = Dh::params_from_pem(t.dh_params.as_bytes())?;
        b.set_tmp_dh(&dh)?;
    }
    // nginx: no renegotiation, no compression.
    let mut opts = SslOptions::NO_RENEGOTIATION | SslOptions::NO_COMPRESSION;
    if t.prefer_server_ciphers {
        opts |= SslOptions::CIPHER_SERVER_PREFERENCE;
    }
    if !t.session_tickets {
        opts |= SslOptions::NO_TICKET;
    }
    b.set_options(opts);
    // One read takes what the socket holds, not a record header and then
    // its body: a request costs one read call less.
    b.set_read_ahead(true);
    if !t.session_cache_name.is_empty() {
        crate::sessions::share(
            &mut b,
            &t.session_cache_name,
            t.session_cache_size,
            t.session_timeout,
            t.session_tickets,
        );
    } else if t.session_cache_size == 0 {
        b.set_session_cache_mode(SslSessionCacheMode::OFF);
    } else {
        b.set_session_cache_mode(SslSessionCacheMode::SERVER);
        b.set_session_cache_size(i32::try_from(t.session_cache_size).unwrap_or(i32::MAX));
    }
    b.set_session_id_context(&session_context(t, b"proxelo"))?;
    proxelo_ossl::set_session_timeout(&mut b, t.session_timeout.as_secs() as u32);
    if t.session_tickets {
        proxelo_ossl::set_ticket_keys(&mut b, &t.ticket_keys).map_err(|_| ErrorStack::get())?;
    }
    if let Some(ca) = &t.client_auth {
        if ca.reject {
            let mut mode = SslVerifyMode::PEER;
            if ca.mode == ClientAuthMode::Require {
                mode |= SslVerifyMode::FAIL_IF_NO_PEER_CERT;
            }
            b.set_verify(mode);
        } else {
            // The verdict is read after the handshake: a missing or bad
            // certificate is answered with 400, as nginx does.
            b.set_verify_callback(SslVerifyMode::PEER, |_, _| true);
        }
        b.set_verify_depth(ca.depth);
        if let Some(o) = &ca.ocsp {
            let check = crate::ocsp::ClientCheck::new(o, &ca.ca, &ca.trusted)?;
            b.set_ex_data(*crate::ocsp::CLIENT, Arc::new(check));
        }
        // ssl_trusted_certificate verifies like ssl_client_certificate
        // but its names are not sent in the certificate request.
        if !ca.ca.is_empty() || !ca.trusted.is_empty() {
            for c in trust(&mut b, &ca.ca, &ca.trusted, &ca.crl)? {
                b.add_client_ca(&c)?;
            }
        }
    }
    if let Some(c) = cert {
        b.set_certificate(&c.chain[0])?;
        for extra in &c.chain[1..] {
            b.add_extra_chain_cert(extra.clone())?;
        }
        b.set_private_key(&c.key)?;
        b.check_private_key()?;
        if !c.ocsp.is_empty() {
            // ssl_stapling with ssl_stapling_file. OpenSSL asks the context
            // SNI chose, so each certificate's context staples its own.
            let der = c.ocsp.clone();
            b.set_status_callback(move |ssl| {
                ssl.set_ocsp_status(&der)?;
                Ok(true)
            })?;
        } else if let Some(s) = &t.stapling {
            // Without an issuer or responder nginx ignores ssl_stapling for
            // the certificate; the callback still has to be there for the
            // client's status request to be read.
            match crate::ocsp::staple(c, s) {
                Some(staple) => b.set_status_callback(move |ssl| staple.status(ssl))?,
                None => b.set_status_callback(|_| Ok(false))?,
            }
        }
    }
    if t.early_data {
        proxelo_ossl::set_early_data(&mut b, EARLY_DATA)?;
    }
    if !t.ech_keys.is_empty() {
        if !proxelo_ossl::ECH {
            eprintln!("\"ssl_ech_file\" is not supported on this platform, ignored");
        } else if let Err(e) = proxelo_ossl::set_ech_keys(&mut b, &t.ech_keys) {
            eprintln!("ssl_ech_file: {e}");
            return Err(ErrorStack::get());
        }
    }
    // After the certificate: OpenSSL compresses the ones already set.
    if !proxelo_ossl::certificate_compression(&mut b, t.certificate_compression && cert.is_some()) {
        eprintln!("\"ssl_certificate_compression\" is not supported on this platform, ignored");
    }
    b.set_alpn_select_callback(move |ssl, client| alpn(ssl, client, http2));
    Ok(b)
}

/// Picks h2 when the listener has HTTP/2 and the client offers it, then
/// http/1.1. A client offering acme-tls/1 for a name with a challenge gets
/// the challenge certificate.
fn alpn<'a>(ssl: &mut SslRef, client: &'a [u8], http2: bool) -> Result<&'a [u8], AlpnError> {
    let offered = |p: &[u8]| protocols(client).find(|&o| o == p);
    if let Some(p) = offered(ACME_TLS) {
        let name = ssl
            .servername(NameType::HOST_NAME)
            .map(str::to_ascii_lowercase)
            .ok_or(AlpnError::ALERT_FATAL)?;
        let all = TLS_CHALLENGES.load();
        let c = all.get(name.as_str()).ok_or(AlpnError::ALERT_FATAL)?;
        ssl.set_certificate(&c.chain[0])
            .and_then(|()| ssl.set_private_key(&c.key))
            .map_err(|_| AlpnError::ALERT_FATAL)?;
        return Ok(p);
    }
    if http2 && let Some(p) = offered(b"h2") {
        return Ok(p);
    }
    offered(b"http/1.1").ok_or(AlpnError::NOACK)
}

/// Splits an ALPN protocol list (length-prefixed names).
/// The server's first protocol the client also offers, taken from the
/// client's list, as SSL_select_next_proto chooses (stream ssl_alpn).
fn stream_alpn<'a>(ours: &[u8], client: &'a [u8]) -> Option<&'a [u8]> {
    protocols(ours).find_map(|p| protocols(client).find(|&c| c == p))
}

fn protocols(mut list: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let (&n, rest) = list.split_first()?;
        let n = usize::from(n);
        if rest.len() < n {
            return None;
        }
        let (p, rest) = rest.split_at(n);
        list = rest;
        Some(p)
    })
}

/// Builds the acceptors of every TLS listener in `rt`, indexed like
/// `rt.listeners`. Fails when OpenSSL rejects a setting or certificate, so a
/// snapshot that cannot serve TLS is refused before it is swapped in.
pub(crate) fn build(rt: &Arc<Runtime>) -> Result<Box<[Option<Acceptor>]>, String> {
    rt.listeners
        .iter()
        .enumerate()
        .map(|(li, l)| {
            l.tls
                .as_ref()
                .map(|t| acceptor(rt, li, t, |c| context(t, l.http2, c)))
                .transpose()
        })
        .collect()
}

/// The acceptor of listener `li` for HTTP/3; `hq` also takes hq-interop.
pub(crate) fn quic(rt: &Arc<Runtime>, li: usize, hq: bool) -> Result<Acceptor, String> {
    let t = rt.listeners[li].tls.as_ref().ok_or("http3 requires tls")?;
    let credit = rt.listeners[li].quic.stream_buffer;
    acceptor(rt, li, t, |c| quic_context(t, hq, credit, c))
}

/// [`context`] for QUIC: TLS 1.3 only, whatever TCP takes, and no client
/// certificate is asked for. Sessions are kept apart from TCP's, which may
/// carry one, and from those of another stream `credit`: early data uses the
/// limits the client remembers, which must not shrink (RFC 9000 7.4.1).
fn quic_context(
    t: &ListenerTls,
    hq: bool,
    credit: u64,
    cert: Option<&Certificate>,
) -> Result<SslContextBuilder, String> {
    let mut b = context(t, false, cert)?;
    let set = |b: &mut SslContextBuilder| {
        b.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        b.set_max_proto_version(Some(SslVersion::TLS1_3))?;
        let kind = [&b"proxelo-quic"[..], &credit.to_be_bytes()].concat();
        b.set_session_id_context(&session_context(t, &kind))?;
        if t.early_data {
            // The only size QUIC allows (RFC 9001 4.6.1); flow control
            // bounds what is sent.
            proxelo_ossl::set_early_data(b, u32::MAX)?;
        }
        Ok::<_, ErrorStack>(())
    };
    set(&mut b).map_err(|e| e.to_string())?;
    b.set_verify(SslVerifyMode::NONE);
    b.set_alpn_select_callback(move |_, client| {
        let offered = |p: &[u8]| protocols(client).find(|&o| o == p);
        offered(b"h3")
            .or_else(|| offered(crate::h3::HQ).filter(|_| hq))
            .ok_or(AlpnError::ALERT_FATAL)
    });
    Ok(b)
}

/// The contexts of listener `li`, each made by `context` for a certificate.
fn acceptor(
    rt: &Arc<Runtime>,
    li: usize,
    t: &ListenerTls,
    context: impl Fn(Option<&Certificate>) -> Result<SslContextBuilder, String>,
) -> Result<Acceptor, String> {
    let err = |e: String| format!("listeners[{li}].tls: {e}");
    // A context per certificate any site of this listener offers.
    let mut by_cert: HashMap<u32, SslContext> = HashMap::new();
    for site in rt
        .sites
        .iter()
        .filter(|s| s.listeners.contains(&(li as u32)))
    {
        if let Some(&c) = site.certificates.first()
            && let std::collections::hash_map::Entry::Vacant(v) = by_cert.entry(c)
        {
            let ctx = context(Some(&rt.certificates[c as usize])).map_err(err)?;
            v.insert(ctx.build());
        }
    }
    let default = t.default_certificate.map(|c| &rt.certificates[c as usize]);
    let mut base = context(default).map_err(err)?;
    // OpenSSL reads the client's status request only when the
    // context the handshake starts on has a status callback, which
    // is before SNI picks the certificate's.
    // With ssl_stapling every certificate may get a response.
    let staples = |c: &Certificate| !c.ocsp.is_empty() || t.stapling.is_some();
    let stapled = default.is_some_and(staples)
        || by_cert
            .keys()
            .any(|&c| staples(&rt.certificates[c as usize]));
    if stapled && !default.is_some_and(staples) {
        base.set_status_callback(|_| Ok(false))
            .map_err(|e| err(e.to_string()))?;
    }
    let rt = Arc::clone(rt);
    let has_default = default.is_some();
    base.set_servername_callback(move |ssl, alert| {
        // nginx ssl_reject_handshake: the site for the name, or the
        // default site without one, refuses the handshake.
        let rejected = |s: Option<u32>| s.is_some_and(|s| rt.sites[s as usize].reject_handshake);
        let Some(name) = ssl.servername(NameType::HOST_NAME) else {
            if rejected(rt.listeners[li].site(None).ok().flatten()) {
                *alert = SslAlert::UNRECOGNIZED_NAME;
                return Err(SniError::ALERT_FATAL);
            }
            return if has_default {
                Ok(())
            } else {
                Err(SniError::ALERT_FATAL)
            };
        };
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let site = rt.listeners[li].site(Some(name.as_bytes())).ok().flatten();
        if rejected(site) {
            *alert = SslAlert::UNRECOGNIZED_NAME;
            return Err(SniError::ALERT_FATAL);
        }
        let cert = site.and_then(|s| rt.sites[s as usize].certificates.first().copied());
        match cert.and_then(|c| by_cert.get(&c)) {
            Some(ctx) => ssl.set_ssl_context(ctx).map_err(|_| SniError::ALERT_FATAL),
            // A challenge-only name has no site certificate yet.
            None if has_default || TLS_CHALLENGES.load().contains_key(name.as_str()) => Ok(()),
            None => Err(SniError::ALERT_FATAL),
        }
    });
    Ok(Acceptor { base: base.build() })
}

/// Builds the contexts of streams that terminate TLS, indexed like
/// `rt.streams`. ALPN picks the stream's first protocol the client offers
/// (ssl_alpn), with none configured it is not answered.
pub(crate) fn build_streams(rt: &Runtime) -> Result<Box<[Option<SslContext>]>, String> {
    rt.streams
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let Some(t) = &s.tls else {
                return Ok(None);
            };
            let cert = t.default_certificate.map(|c| &rt.certificates[c as usize]);
            let mut b = context(t, false, cert).map_err(|e| format!("streams[{i}].tls: {e}"))?;
            if s.reject_handshake {
                // nginx ssl_reject_handshake, with or without a name.
                b.set_servername_callback(|_, alert| {
                    *alert = SslAlert::UNRECOGNIZED_NAME;
                    Err(SniError::ALERT_FATAL)
                });
            }
            if s.alpn.is_empty() {
                b.set_alpn_select_callback(|_, _| Err(AlpnError::NOACK));
            } else {
                let ours = s.alpn.clone();
                b.set_alpn_select_callback(move |_, client| {
                    stream_alpn(&ours, client).ok_or(AlpnError::ALERT_FATAL)
                });
            }
            Ok(Some(b.build()))
        })
        .collect()
}

/// The TLS contexts of the routes of each stream that terminate TLS.
pub(crate) type RouteTls = Box<[Box<[Option<SslContext>]>]>;

pub(crate) fn build_stream_routes(rt: &Runtime) -> Result<RouteTls, String> {
    let build = |i: usize, r: usize, t: &proxelo_snapshot::ListenerTls| {
        let cert = t.default_certificate.map(|c| &rt.certificates[c as usize]);
        let mut b =
            context(t, false, cert).map_err(|e| format!("streams[{i}].routes[{r}].tls: {e}"))?;
        // ALPN is not answered, as for a stream without a list of its own.
        b.set_alpn_select_callback(|_, _| Err(AlpnError::NOACK));
        Ok(b.build())
    };
    rt.streams
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let routes = s.routes.iter().enumerate();
            routes
                .map(|(r, route)| route.tls.as_ref().map(|t| build(i, r, t)).transpose())
                .collect()
        })
        .collect()
}

/// The TLS contexts of mail servers, for `ssl` listeners and STARTTLS.
pub(crate) fn build_mails(rt: &Runtime) -> Result<Box<[Option<SslContext>]>, String> {
    rt.mails
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let Some(t) = &m.tls else {
                return Ok(None);
            };
            let cert = t.default_certificate.map(|c| &rt.certificates[c as usize]);
            let b = context(t, false, cert).map_err(|e| format!("mails[{i}].tls: {e}"))?;
            Ok(Some(b.build()))
        })
        .collect()
}

/// Builds the contexts `build` would, without the SNI wiring, so OpenSSL's
/// verdict on settings and certificates is known without serving.
pub(crate) fn check(rt: &Runtime) -> Result<(), String> {
    for (li, l) in rt.listeners.iter().enumerate() {
        let Some(t) = &l.tls else {
            continue;
        };
        let err = |e: String| format!("listeners[{li}].tls: {e}");
        context(
            t,
            l.http2,
            t.default_certificate.map(|c| &rt.certificates[c as usize]),
        )
        .map_err(err)?;
        for site in rt
            .sites
            .iter()
            .filter(|s| s.listeners.contains(&(li as u32)))
        {
            if let Some(&c) = site.certificates.first() {
                context(t, l.http2, Some(&rt.certificates[c as usize])).map_err(err)?;
            }
        }
    }
    build_streams(rt)?;
    build_mails(rt).map(drop)
}

/// The client certificate check of a connection ($ssl_client_verify).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ClientVerify {
    /// Not requested, or requested and not sent ("NONE").
    #[default]
    None,
    Success,
    /// Sent and not valid ("FAILED:<reason>"): the verify error or, with
    /// ssl_ocsp, why the status check failed.
    Failed(&'static str),
}

/// What the request variables know about the TLS connection.
#[derive(Debug, Clone, Default)]
pub(crate) struct TlsInfo {
    pub protocol: &'static str,
    pub cipher: &'static str,
    /// Lowercase SNI name, empty without one.
    pub server_name: Box<[u8]>,
    pub session_reused: bool,
    /// Whether the listener asked for a certificate, and how.
    pub client_auth: Option<ClientAuthMode>,
    pub verify: ClientVerify,
    /// The client certificate's subject and issuer (RFC 2253) and serial
    /// in hex, when one was sent.
    pub client_subject: Box<str>,
    pub client_issuer: Box<str>,
    pub client_serial: Box<str>,
    /// PEM of the client certificate.
    pub client_cert: Box<str>,
    /// $ssl_ech_status ("" without ECH in OpenSSL) and
    /// $ssl_ech_outer_server_name.
    pub ech_status: &'static str,
    pub ech_outer_name: Box<str>,
    /// The request came in TLS early data ($ssl_early_data).
    pub early_data: bool,
    /// $ssl_client_fingerprint (SHA-1, hex), $ssl_client_v_start and
    /// $ssl_client_v_end, and the end as seconds since the epoch for
    /// $ssl_client_v_remain.
    pub client_fingerprint: Box<str>,
    pub client_v_start: Box<str>,
    pub client_v_end: Box<str>,
    pub client_not_after: Option<i64>,
    /// Kept only when a template reads them
    /// ([`proxelo_snapshot::uses_tls_details`]): $ssl_curve, $ssl_curves,
    /// $ssl_ciphers, $ssl_alpn_protocol and $ssl_session_id (hex).
    pub group: Box<[u8]>,
    pub peer_groups: Box<[u8]>,
    pub peer_ciphers: Box<[u8]>,
    pub alpn: Box<[u8]>,
    pub session_id: Box<[u8]>,
}

/// Lowercase hex, as nginx's ngx_hex_dump.
fn hex(b: &[u8]) -> Vec<u8> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    b.iter()
        .flat_map(|&c| [DIGITS[usize::from(c >> 4)], DIGITS[usize::from(c & 15)]])
        .collect()
}

fn rfc2253(name: &openssl::x509::X509NameRef) -> String {
    // Most specific first, comma separated.
    name.entries()
        .collect::<Vec<_>>()
        .iter()
        .rev()
        .map(|e| {
            let key = e.object().nid().short_name().unwrap_or("?");
            let value = e.data().to_string().unwrap_or_default();
            format!("{key}={value}")
        })
        .collect::<Vec<_>>()
        .join(",")
}

impl TlsInfo {
    pub fn of(ssl: &SslRef, client_auth: Option<ClientAuthMode>) -> Self {
        let mut info = Self {
            protocol: ssl.version_str(),
            cipher: ssl.current_cipher().map_or("", |c| c.name()),
            server_name: ssl
                .servername(NameType::HOST_NAME)
                .map(|n| n.to_ascii_lowercase().into_bytes().into())
                .unwrap_or_default(),
            session_reused: ssl.session_reused(),
            client_auth,
            ..Self::default()
        };
        let (status, outer) = proxelo_ossl::ech_status(ssl);
        info.ech_status = status;
        info.ech_outer_name = outer.unwrap_or_default().into();
        if proxelo_snapshot::uses_tls_details() {
            info.group = proxelo_ossl::negotiated_group(ssl);
            info.peer_groups = proxelo_ossl::peer_groups(ssl);
            info.peer_ciphers = proxelo_ossl::peer_ciphers(ssl);
            info.alpn = ssl.selected_alpn_protocol().unwrap_or_default().into();
            info.session_id = ssl
                .session()
                .map(|s| hex(s.id()).into())
                .unwrap_or_default();
        }
        if let Some(c) = ssl.peer_certificate() {
            info.client_fingerprint = c
                .digest(openssl::hash::MessageDigest::sha1())
                .map(|d| String::from_utf8(hex(&d)).unwrap_or_default())
                .unwrap_or_default()
                .into();
            info.client_v_start = c.not_before().to_string().into();
            info.client_v_end = c.not_after().to_string().into();
            info.client_not_after = openssl::asn1::Asn1Time::from_unix(0)
                .ok()
                .and_then(|epoch| epoch.diff(c.not_after()).ok())
                .map(|d| i64::from(d.days) * 86_400 + i64::from(d.secs));
            let r = ssl.verify_result();
            info.verify = if r == X509VerifyResult::OK {
                ClientVerify::Success
            } else {
                ClientVerify::Failed(r.error_string())
            };
            info.client_subject = rfc2253(c.subject_name()).into();
            info.client_issuer = rfc2253(c.issuer_name()).into();
            info.client_serial = c
                .serial_number()
                .to_bn()
                .and_then(|b| b.to_hex_str().map(|h| h.to_string()))
                .unwrap_or_default()
                .into();
            info.client_cert = c
                .to_pem()
                .ok()
                .and_then(|p| String::from_utf8(p).ok())
                .unwrap_or_default()
                .into();
        }
        info
    }

    /// nginx ssl_ocsp: a certificate that verified is checked with its
    /// responders; a revoked or unknown one, or a failed check, fails it.
    pub async fn check_ocsp(&mut self, ssl: &SslRef) {
        let Some(q) = crate::ocsp::client_query(ssl) else {
            return;
        };
        if let Err(reason) = q.run().await {
            eprintln!("client SSL certificate verify error: {reason}");
            self.verify = ClientVerify::Failed(reason);
        }
    }

    /// nginx answers a request on a connection whose client certificate
    /// failed with 400 ("495"), and one without a required certificate
    /// with 400 ("496"). optional_no_ca lets both in; the verdict stays in
    /// `verify` for whatever relies on the certificate.
    pub fn client_error(&self) -> Option<u16> {
        match (self.client_auth, self.verify) {
            (Some(ClientAuthMode::OptionalNoCa), _) => None,
            (Some(_), ClientVerify::Failed(_)) => Some(495),
            (Some(ClientAuthMode::Require), ClientVerify::None) => Some(496),
            _ => None,
        }
    }
}

/// Where a client connection keeps the session it gets (DER), for the next
/// connection to the same target (proxy_ssl_session_reuse).
pub(crate) type SessionSlot = Arc<std::sync::Mutex<Option<Box<[u8]>>>>;

pub(crate) static SESSION_SLOT: LazyLock<openssl::ex_data::Index<openssl::ssl::Ssl, SessionSlot>> =
    LazyLock::new(|| openssl::ssl::Ssl::new_ex_index().expect("SSL ex_data index"));

/// The subject alternative names an upstream's certificate must have one of.
#[derive(Debug, Clone)]
pub(crate) struct AltNames {
    dns: Box<[Box<str>]>,
    uris: Box<[Box<str>]>,
}

impl AltNames {
    /// None: the certificate is checked for the server name instead.
    pub fn of(t: &UpstreamTls) -> Option<Self> {
        let any = !t.verify_dns_names.is_empty() || !t.verify_uris.is_empty();
        (t.verify && any).then(|| Self {
            dns: t.verify_dns_names.clone(),
            uris: t.verify_uris.clone(),
        })
    }

    pub fn hold(&self, ssl: &SslRef) -> bool {
        let Some(names) = ssl.peer_certificate().and_then(|c| c.subject_alt_names()) else {
            return false;
        };
        names.iter().any(|n| {
            n.dnsname()
                .is_some_and(|c| self.dns.iter().any(|w| dns_covers(c, w)))
                || n.uri().is_some_and(|c| self.uris.iter().any(|w| **w == *c))
        })
    }
}

/// Whether a certificate's DNS name covers `want` (lowercase): the same name,
/// or a wildcard standing for exactly its first label.
fn dns_covers(cert: &str, want: &str) -> bool {
    if cert.eq_ignore_ascii_case(want) {
        return true;
    }
    match (cert.strip_prefix("*."), want.split_once('.')) {
        (Some(c), Some((label, rest))) => {
            !label.is_empty() && label != "*" && c.eq_ignore_ascii_case(rest)
        }
        _ => false,
    }
}

/// The connector of an upstream with TLS: its settings, trust store and
/// client certificate, then its OpenSSL configuration commands, applied
/// last as nginx proxy_ssl_conf_command.
pub(crate) fn connector(
    t: &UpstreamTls,
    cert: Option<&Certificate>,
) -> Result<SslConnector, String> {
    let mut b = connector_settings(t, cert).map_err(|e| e.to_string())?;
    proxelo_ossl::conf_commands(&mut b, &t.conf_commands)?;
    Ok(b.build())
}

fn connector_settings(
    t: &UpstreamTls,
    cert: Option<&Certificate>,
) -> Result<openssl::ssl::SslConnectorBuilder, ErrorStack> {
    let mut b = SslConnector::builder(SslMethod::tls_client())?;
    b.set_min_proto_version(Some(version(t.min_version)))?;
    b.set_max_proto_version(Some(version(t.max_version)))?;
    b.set_cipher_list(&t.ciphers)?;
    if !t.ciphersuites.is_empty() {
        b.set_ciphersuites(&t.ciphersuites)?;
    }
    if t.verify {
        b.set_verify(SslVerifyMode::PEER);
        b.set_verify_depth(t.depth);
        if !t.ca.is_empty() {
            trust(&mut b, &t.ca, "", &t.crl)?;
        } else {
            add_crls(b.cert_store_mut(), &t.crl)?;
        }
    } else {
        // nginx proxy_ssl_verify off.
        b.set_verify(SslVerifyMode::NONE);
    }
    if t.session_reuse {
        // The new session callback keeps each target's last session.
        b.set_session_cache_mode(SslSessionCacheMode::CLIENT);
        // A copy, not the connection's session: OpenSSL marks that one not
        // resumable when the connection ends without close_notify, where
        // nginx shuts down quietly and keeps it.
        b.set_new_session_callback(|ssl, session| {
            if let (Some(slot), Ok(der)) = (ssl.ex_data(*SESSION_SLOT), session.to_der()) {
                *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(der.into());
            }
        });
    }
    if let Some(c) = cert {
        b.set_certificate(&c.chain[0])?;
        for extra in &c.chain[1..] {
            b.add_extra_chain_cert(extra.clone())?;
        }
        b.set_private_key(&c.key)?;
    }
    if !t.alpn.is_empty() {
        // stream proxy_ssl_alpn; gRPC sets h2 on each connection instead.
        b.set_alpn_protos(&t.alpn)?;
    }
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alpn_list() {
        let list = b"\x02h2\x08http/1.1";
        let v: Vec<_> = protocols(list).collect();
        assert_eq!(v, [&b"h2"[..], b"http/1.1"]);
        assert_eq!(protocols(b"\x05ab").count(), 0);
    }
}
