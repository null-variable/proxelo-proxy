//! OCSP: fetching responses to staple (nginx ssl_stapling) and checking
//! client certificates after the handshake (nginx ssl_ocsp).
//!
//! Both ask the responder over plain HTTP as nginx does: a GET with the
//! base64 request in the path, HTTP/1.0, one response of at most 16 KiB.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use openssl::error::ErrorStack;
use openssl::ex_data::Index;
use openssl::hash::MessageDigest;
use openssl::ocsp::{
    OcspCertId, OcspCertStatus, OcspFlag, OcspRequest, OcspResponse, OcspResponseStatus,
};
use openssl::ssl::{SslContext, SslRef};
use openssl::stack::{Stack, StackRef};
use openssl::x509::store::{X509Store, X509StoreBuilder};
use openssl::x509::{X509, X509Ref, X509StoreContext, X509VerifyResult};
use proxelo_snapshot::{Certificate, ClientOcsp, OcspResponder, Stapling};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// nginx's OCSP request timeout.
const TIMEOUT: Duration = Duration::from_secs(60);
/// nginx's response buffer.
const MAX_RESPONSE: usize = 16384;

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// The certificates' own responder: the first OCSP URL of the AIA.
fn aia_responder(cert: &X509Ref) -> Option<OcspResponder> {
    let list = cert.ocsp_responders().ok()?;
    OcspResponder::parse(list.iter().next()?).ok()
}

/// Asks `r` about `cert`; the DER response.
async fn fetch(r: &OcspResponder, cert: &X509Ref, issuer: &X509Ref) -> Result<Vec<u8>, String> {
    let mut req = OcspRequest::new().map_err(|e| e.to_string())?;
    let id =
        OcspCertId::from_cert(MessageDigest::sha1(), cert, issuer).map_err(|e| e.to_string())?;
    req.add_id(id).map_err(|e| e.to_string())?;
    let der = req.to_der().map_err(|e| e.to_string())?;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut path = r.path.to_string();
    if !path.ends_with('/') {
        path.push('/');
    }
    // nginx escapes the request as a URI component.
    for c in b64.chars() {
        match c {
            '+' => path.push_str("%2B"),
            '/' => path.push_str("%2F"),
            '=' => path.push_str("%3D"),
            c => path.push(c),
        }
    }
    let head = format!("GET {path} HTTP/1.0\r\nHost: {}\r\n\r\n", r.host);
    let exchange = async {
        let mut s = tokio::net::TcpStream::connect(&*r.addr).await?;
        s.write_all(head.as_bytes()).await?;
        let mut buf = Vec::new();
        s.take(MAX_RESPONSE as u64 + 1)
            .read_to_end(&mut buf)
            .await?;
        Ok::<_, std::io::Error>(buf)
    };
    let buf = tokio::time::timeout(TIMEOUT, exchange)
        .await
        .map_err(|_| format!("OCSP responder {} timed out", r.addr))?
        .map_err(|e| format!("OCSP responder {}: {e}", r.addr))?;
    if buf.len() > MAX_RESPONSE {
        return Err("OCSP responder sent too large response".into());
    }
    body(&buf).map(<[u8]>::to_vec)
}

/// The body of a 200 response whose Content-Type, when sent, is
/// application/ocsp-response.
fn body(buf: &[u8]) -> Result<&[u8], String> {
    let end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("OCSP responder prematurely closed connection")?;
    let head =
        std::str::from_utf8(&buf[..end]).map_err(|_| "OCSP responder sent invalid header")?;
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or_default();
    let code = status
        .strip_prefix("HTTP/1.")
        .and_then(|s| s.get(2..5))
        .ok_or("OCSP responder sent invalid response")?;
    if code != "200" {
        return Err(format!("OCSP responder sent status {code}"));
    }
    for line in lines {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-type")
            && !value
                .trim()
                .eq_ignore_ascii_case("application/ocsp-response")
        {
            return Err(format!(
                "OCSP responder sent invalid \"Content-Type\" header: {:?}",
                value.trim()
            ));
        }
    }
    Ok(&buf[end + 4..])
}

/// A verified answer about one certificate.
struct Answer {
    status: OcspCertStatus,
    /// Unix time of the next update; None: no next update.
    valid: Option<i64>,
}

/// Checks a DER response as nginx ngx_ssl_ocsp_verify: successful, signed
/// as `flags` asks, about `cert`, and current.
fn verify(
    der: &[u8],
    cert: &X509Ref,
    issuer: &X509Ref,
    chain: &StackRef<X509>,
    store: &X509Store,
    flags: OcspFlag,
) -> Result<Answer, String> {
    let resp = OcspResponse::from_der(der).map_err(|e| format!("bad OCSP response: {e}"))?;
    if resp.status() != OcspResponseStatus::SUCCESSFUL {
        return Err(format!(
            "OCSP response not successful ({})",
            resp.status().as_raw()
        ));
    }
    let basic = resp.basic().map_err(|e| e.to_string())?;
    basic
        .verify(chain, store, flags)
        .map_err(|e| format!("OCSP_basic_verify() failed: {e}"))?;
    let id =
        OcspCertId::from_cert(MessageDigest::sha1(), cert, issuer).map_err(|e| e.to_string())?;
    let st = basic
        .find_status(&id)
        .ok_or("certificate status not found in the OCSP response")?;
    st.check_validity(300, None)
        .map_err(|e| format!("OCSP_check_validity() failed: {e}"))?;
    let valid = match st.next_update() {
        Some(t) => Some(now() + proxelo_ossl::seconds_until(t).ok_or("invalid nextUpdate time")?),
        None => None,
    };
    Ok(Answer {
        status: st.status,
        valid,
    })
}

fn store(pem: &[&str]) -> Result<X509Store, ErrorStack> {
    let mut b = X509StoreBuilder::new()?;
    for p in pem.iter().filter(|p| !p.trim().is_empty()) {
        for c in X509::stack_from_pem(p.as_bytes())? {
            b.add_cert(c)?;
        }
    }
    Ok(b.build())
}

/// One certificate's fetched response (nginx ngx_ssl_stapling_t).
pub(crate) struct Staple {
    cert: X509,
    issuer: X509,
    chain: Stack<X509>,
    responder: OcspResponder,
    flags: OcspFlag,
    store: X509Store,
    state: Mutex<StapleState>,
}

#[derive(Default)]
struct StapleState {
    der: Arc<[u8]>,
    /// Unix times: the response is good until `valid`, refetched after
    /// `refresh`.
    valid: i64,
    refresh: i64,
    loading: bool,
}

/// Staples by certificate and settings, so a new snapshot keeps the
/// responses the old one fetched.
static STAPLES: LazyLock<Mutex<HashMap<Vec<u8>, Weak<Staple>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// The staple of `c` under `s`, or None, as nginx ignores ssl_stapling, when
/// the issuer or the responder is not known.
pub(crate) fn staple(c: &Certificate, s: &Stapling) -> Option<Arc<Staple>> {
    let cert = &c.chain[0];
    let trusted = if s.trusted.trim().is_empty() {
        Vec::new()
    } else {
        X509::stack_from_pem(s.trusted.as_bytes()).ok()?
    };
    let Some(issuer) = c.chain[1..]
        .iter()
        .chain(&trusted)
        .find(|i| i.issued(cert) == X509VerifyResult::OK)
    else {
        eprintln!(
            "\"ssl_stapling\" ignored for {}: issuer certificate not found",
            c.id
        );
        return None;
    };
    let Some(responder) = s.responder.clone().or_else(|| aia_responder(cert)) else {
        eprintln!(
            "\"ssl_stapling\" ignored for {}: no OCSP responder URL in the certificate",
            c.id
        );
        return None;
    };
    let mut key = cert.to_der().ok()?;
    key.extend_from_slice(
        format!(
            "\0{}\0{}\0{}\0{}",
            responder.addr, responder.path, s.verify, s.trusted
        )
        .as_bytes(),
    );
    let mut all = STAPLES.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(found) = all.get(&key).and_then(Weak::upgrade) {
        return Some(found);
    }
    all.retain(|_, w| w.strong_count() > 0);
    let mut chain = Stack::new().ok()?;
    for x in &c.chain[1..] {
        chain.push(x.clone()).ok()?;
    }
    let staple = Arc::new(Staple {
        cert: cert.clone(),
        issuer: issuer.clone(),
        chain,
        responder,
        flags: if s.verify {
            OcspFlag::TRUST_OTHER
        } else {
            OcspFlag::NO_VERIFY
        },
        store: store(&[&s.trusted]).ok()?,
        state: Mutex::new(StapleState::default()),
    });
    all.insert(key, Arc::downgrade(&staple));
    Some(staple)
}

impl Staple {
    /// The status callback: staples a current response, and starts a fetch
    /// when one is due.
    pub(crate) fn status(self: &Arc<Self>, ssl: &mut SslRef) -> Result<bool, ErrorStack> {
        let now = now();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let stapled = !st.der.is_empty() && st.valid >= now;
        if stapled {
            ssl.set_ocsp_status(&st.der)?;
        }
        if !st.loading
            && st.refresh <= now
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            st.loading = true;
            rt.spawn(Arc::clone(self).update());
        }
        Ok(stapled)
    }

    async fn update(self: Arc<Self>) {
        let got = fetch(&self.responder, &self.cert, &self.issuer)
            .await
            .and_then(|der| {
                let a = verify(
                    &der,
                    &self.cert,
                    &self.issuer,
                    &self.chain,
                    &self.store,
                    self.flags,
                )?;
                if a.status != OcspCertStatus::GOOD {
                    return Err(format!(
                        "certificate status \"{}\" in the OCSP response",
                        status_str(a.status)
                    ));
                }
                Ok((der, a.valid.unwrap_or(i64::MAX)))
            });
        let now = now();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.loading = false;
        match got {
            Ok((der, valid)) => {
                st.der = der.into();
                st.valid = valid;
                // Before it expires, not within 5 minutes, at least hourly.
                st.refresh = valid.saturating_sub(300).min(now + 3600).max(now + 300);
            }
            Err(e) => {
                eprintln!("ssl_stapling: {e}");
                st.refresh = now + 300;
            }
        }
    }
}

fn status_str(s: OcspCertStatus) -> &'static str {
    match s {
        OcspCertStatus::GOOD => "good",
        OcspCertStatus::REVOKED => "revoked",
        _ => "unknown",
    }
}

/// ssl_ocsp of a listener or stream, kept on its TLS contexts.
pub(crate) struct ClientCheck {
    leaf: bool,
    responder: Option<OcspResponder>,
    store: X509Store,
    cache: Option<Arc<Mutex<Cache>>>,
}

/// The ex_data slot of contexts with ssl_ocsp.
pub(crate) static CLIENT: LazyLock<Index<SslContext, Arc<ClientCheck>>> =
    LazyLock::new(|| SslContext::new_ex_index().expect("SSL_CTX ex_data index"));

/// ssl_ocsp_cache zones by name, kept across snapshots.
type Caches = HashMap<Box<str>, Arc<Mutex<Cache>>>;

static CACHES: LazyLock<Mutex<Caches>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Answers by certificate, oldest dropped first when full.
#[derive(Default)]
struct Cache {
    size: usize,
    entries: HashMap<Vec<u8>, (OcspCertStatus, i64)>,
    order: VecDeque<Vec<u8>>,
}

impl Cache {
    fn get(&mut self, key: &[u8], now: i64) -> Option<OcspCertStatus> {
        let &(status, valid) = self.entries.get(key)?;
        if valid > now {
            return Some(status);
        }
        self.entries.remove(key);
        self.order.retain(|k| k != key);
        None
    }

    fn put(&mut self, key: Vec<u8>, status: OcspCertStatus, valid: i64) {
        if self.entries.insert(key.clone(), (status, valid)).is_some() {
            self.order.retain(|k| *k != key);
        }
        self.order.push_back(key);
        while self.order.len() > self.size {
            if let Some(old) = self.order.pop_front() {
                self.entries.remove(&old);
            }
        }
    }
}

impl ClientCheck {
    pub(crate) fn new(o: &ClientOcsp, ca: &str, trusted: &str) -> Result<Self, ErrorStack> {
        let cache = (!o.cache.is_empty()).then(|| {
            let mut all = CACHES.lock().unwrap_or_else(|e| e.into_inner());
            let c = Arc::clone(all.entry(o.cache.clone()).or_default());
            c.lock().unwrap_or_else(|e| e.into_inner()).size = o.cache_size as usize;
            c
        });
        Ok(Self {
            leaf: o.leaf,
            responder: o.responder.clone(),
            store: store(&[ca, trusted])?,
            cache,
        })
    }
}

/// What a connection's ssl_ocsp check needs, taken from the handshake.
pub(crate) struct ClientQuery {
    check: Arc<ClientCheck>,
    /// From the client's certificate to the root; empty when a resumed
    /// session's could not be built again, which fails the check.
    chain: Stack<X509>,
}

/// The check due after this handshake: a context with ssl_ocsp, a client
/// certificate and a chain that verified.
pub(crate) fn client_query(ssl: &SslRef) -> Option<ClientQuery> {
    let check = Arc::clone(ssl.ssl_context().ex_data(*CLIENT)?);
    if ssl.verify_result() != X509VerifyResult::OK {
        return None;
    }
    let cert = ssl.peer_certificate()?;
    // A resumed session has the certificate but not the chain it verified
    // with, nor the verdict of the check.
    let chain = match ssl.verified_chain() {
        Some(c) => copy(c),
        None => build_chain(&check.store, &cert),
    };
    let chain = chain.or_else(|_| Stack::new()).ok()?;
    Some(ClientQuery { check, chain })
}

fn copy(chain: &StackRef<X509>) -> Result<Stack<X509>, ErrorStack> {
    let mut out = Stack::new()?;
    for c in chain {
        out.push(c.to_owned())?;
    }
    Ok(out)
}

/// The chain of `cert` with the certificates of `store`; empty for none.
fn build_chain(store: &X509Store, cert: &X509Ref) -> Result<Stack<X509>, ErrorStack> {
    let none = Stack::new()?;
    X509StoreContext::new()?.init(store, cert, &none, |c| {
        if !c.verify_cert()? {
            return Stack::new();
        }
        c.chain().map_or_else(Stack::new, copy)
    })
}

impl ClientQuery {
    /// nginx ngx_ssl_ocsp_validate: each certificate but the root, or the
    /// leaf only, must be good. Err is the $ssl_client_verify reason.
    pub(crate) async fn run(self) -> Result<(), &'static str> {
        const FAILED: &str = "certificate status request failed";
        let n = self.chain.len();
        if n == 0 {
            return Err(FAILED);
        }
        let mut i = 0;
        while i + 1 < n && !(self.check.leaf && i == 1) {
            let cert = &self.chain[i];
            let issuer = &self.chain[i + 1];
            let status = self.status(cert, issuer).await.map_err(|e| {
                eprintln!("ssl_ocsp: {e}");
                FAILED
            })?;
            match status {
                OcspCertStatus::GOOD => {}
                OcspCertStatus::REVOKED => return Err("certificate revoked"),
                _ => return Err("certificate status unknown"),
            }
            i += 1;
        }
        Ok(())
    }

    async fn status(&self, cert: &X509Ref, issuer: &X509Ref) -> Result<OcspCertStatus, String> {
        let key = cache_key(cert, issuer)?;
        if let Some(c) = &self.check.cache
            && let Some(s) = c.lock().unwrap_or_else(|e| e.into_inner()).get(&key, now())
        {
            return Ok(s);
        }
        let r = self
            .check
            .responder
            .clone()
            .or_else(|| aia_responder(cert))
            .ok_or("no OCSP responder URL in certificate")?;
        let der = fetch(&r, cert, issuer).await?;
        let a = verify(
            &der,
            cert,
            issuer,
            &self.chain,
            &self.check.store,
            OcspFlag::empty(),
        )?;
        if let Some(c) = &self.check.cache {
            let now = now();
            let valid = a.valid.unwrap_or(now + 3600);
            if valid >= now {
                c.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .put(key, a.status, valid);
            }
        }
        Ok(a.status)
    }
}

/// The issuer's name and key with the certificate's serial, as nginx keys
/// its OCSP cache.
fn cache_key(cert: &X509Ref, issuer: &X509Ref) -> Result<Vec<u8>, String> {
    let e = |e: ErrorStack| e.to_string();
    let mut key = openssl::sha::sha1(&issuer.subject_name().to_der().map_err(e)?).to_vec();
    key.extend_from_slice(&openssl::sha::sha1(
        &issuer
            .public_key()
            .map_err(e)?
            .public_key_to_der()
            .map_err(e)?,
    ));
    key.extend_from_slice(&cert.serial_number().to_bn().map_err(e)?.to_vec());
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_body() {
        let ok = b"HTTP/1.0 200 OK\r\nContent-Type: application/ocsp-response\r\n\r\nDER";
        assert_eq!(body(ok).unwrap(), b"DER");
        assert_eq!(body(b"HTTP/1.1 200 OK\r\n\r\nX").unwrap(), b"X");
        assert!(body(b"HTTP/1.0 404 Not Found\r\n\r\n").is_err());
        assert!(body(b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\nX").is_err());
        assert!(body(b"HTTP/1.0 200 OK\r\n").is_err());
        assert!(body(b"SMTP 200\r\n\r\n").is_err());
    }

    #[test]
    fn cache_evicts_oldest_and_expired() {
        let mut c = Cache {
            size: 2,
            ..Cache::default()
        };
        c.put(b"a".to_vec(), OcspCertStatus::GOOD, 100);
        c.put(b"b".to_vec(), OcspCertStatus::REVOKED, 100);
        c.put(b"c".to_vec(), OcspCertStatus::GOOD, 100);
        assert_eq!(c.get(b"a", 50), None);
        assert_eq!(c.get(b"b", 50), Some(OcspCertStatus::REVOKED));
        assert_eq!(c.get(b"c", 100), None);
        assert_eq!(c.entries.len(), 1);
    }
}
