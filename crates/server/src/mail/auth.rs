//! nginx ngx_mail_auth_http_module, and the SMTP client host lookup.

use std::net::{IpAddr, SocketAddr};

use proxelo_snapshot::{Mail, MailProtocol};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use super::conn::{Method, Session};
use crate::tls::ClientVerify;

/// The auth_http response buffer; nginx's is fixed too.
const RESPONSE: usize = 1024;
/// The client host when it is not known (no resolver, or NXDOMAIN).
const UNAVAILABLE: &str = "[UNAVAILABLE]";
/// The client host when the lookup failed otherwise.
const TEMPUNAVAIL: &str = "[TEMPUNAVAIL]";

/// What auth_http decided.
pub(super) enum Verdict {
    /// Log in to this backend.
    Backend(SocketAddr),
    /// Refused: send `reply`, then close (wait 0) or take commands again
    /// after `wait` seconds.
    Failed { reply: Vec<u8>, wait: u64 },
    /// Auth-Status WAIT: ask again after this many seconds.
    Wait(u64),
    /// No answer, or one that cannot be used.
    Error,
}

/// nginx NGX_ESCAPE_MAIL_AUTH: controls, space and "%".
fn escape(s: &[u8]) -> Vec<u8> {
    escape_by(s, b'%', |c| c <= 0x20 || c == b'%')
}

/// nginx NGX_ESCAPE_MAIL_XTEXT: controls, space, "+", "=" and 0x7f up.
pub(super) fn xtext(s: &[u8]) -> Vec<u8> {
    escape_by(s, b'+', |c| {
        c <= 0x20 || c == b'+' || c == b'=' || c >= 0x7f
    })
}

fn escape_by(s: &[u8], prefix: u8, special: impl Fn(u8) -> bool) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Vec::with_capacity(s.len());
    for &c in s {
        if special(c) {
            out.extend_from_slice(&[prefix, HEX[usize::from(c >> 4)], HEX[usize::from(c & 15)]]);
        } else {
            out.push(c);
        }
    }
    out
}

fn protocol_name(p: MailProtocol) -> &'static str {
    match p {
        MailProtocol::Pop3 => "pop3",
        MailProtocol::Imap => "imap",
        MailProtocol::Smtp => "smtp",
    }
}

/// The Host header: auth_http's host without the port.
fn host_header(hostport: &str) -> &str {
    hostport.rsplit_once(':').map_or(hostport, |(h, _)| h)
}

fn line(r: &mut Vec<u8>, name: &str, v: &[u8]) {
    r.extend_from_slice(name.as_bytes());
    r.extend_from_slice(b": ");
    r.extend_from_slice(v);
    r.extend_from_slice(b"\r\n");
}

/// nginx ngx_mail_auth_http_create_request.
fn request(s: &Session<'_>) -> Vec<u8> {
    let m = s.m;
    let mut r = format!("GET {} HTTP/1.0\r\n", m.auth_http.1).into_bytes();
    line(&mut r, "Host", host_header(&m.auth_http.0).as_bytes());
    line(&mut r, "Auth-Method", s.method.name().as_bytes());
    line(&mut r, "Auth-User", &escape(&s.login));
    let salted = matches!(s.method, Method::Apop | Method::CramMd5) && !s.salt.is_empty();
    line(
        &mut r,
        "Auth-Pass",
        &escape(s.passwd.as_deref().unwrap_or_default()),
    );
    if salted {
        // The salt keeps its CRLF, as nginx sends it.
        r.extend_from_slice(b"Auth-Salt: ");
        r.extend_from_slice(&s.salt);
    }
    line(
        &mut r,
        "Auth-Protocol",
        protocol_name(m.protocol).as_bytes(),
    );
    line(
        &mut r,
        "Auth-Login-Attempt",
        s.attempt.to_string().as_bytes(),
    );
    line(
        &mut r,
        "Client-IP",
        s.peer.ip().to_canonical().to_string().as_bytes(),
    );
    if !s.host.is_empty() {
        line(&mut r, "Client-Host", s.host.as_bytes());
    }
    if let Some(h) = &s.pp {
        line(
            &mut r,
            "Proxy-Protocol-Addr",
            h.src.ip().to_canonical().to_string().as_bytes(),
        );
        line(
            &mut r,
            "Proxy-Protocol-Port",
            h.src.port().to_string().as_bytes(),
        );
        line(
            &mut r,
            "Proxy-Protocol-Server-Addr",
            h.dst.ip().to_canonical().to_string().as_bytes(),
        );
        line(
            &mut r,
            "Proxy-Protocol-Server-Port",
            h.dst.port().to_string().as_bytes(),
        );
    }
    if s.method == Method::None {
        // HELO, MAIL FROM and RCPT TO hold no CRLF: not escaped.
        line(&mut r, "Auth-SMTP-Helo", &s.helo);
        line(&mut r, "Auth-SMTP-From", &s.from);
        line(&mut r, "Auth-SMTP-To", &s.to);
    }
    if let Some(t) = &s.tls {
        line(&mut r, "Auth-SSL", b"on");
        if !t.protocol.is_empty() {
            line(&mut r, "Auth-SSL-Protocol", t.protocol.as_bytes());
        }
        if !t.cipher.is_empty() {
            line(&mut r, "Auth-SSL-Cipher", t.cipher.as_bytes());
        }
        if t.client_auth.is_some() {
            let verify = match t.verify {
                ClientVerify::None => "NONE".to_string(),
                ClientVerify::Success => "SUCCESS".to_string(),
                ClientVerify::Failed(r) => format!("FAILED:{r}"),
            };
            line(&mut r, "Auth-SSL-Verify", verify.as_bytes());
            for (name, v) in [
                ("Auth-SSL-Subject", &*t.client_subject),
                ("Auth-SSL-Issuer", &*t.client_issuer),
                ("Auth-SSL-Serial", &*t.client_serial),
                ("Auth-SSL-Fingerprint", s.fingerprint.as_str()),
            ] {
                if !v.is_empty() {
                    line(&mut r, name, v.as_bytes());
                }
            }
            if m.auth_http_pass_client_cert && !t.client_cert.is_empty() {
                line(&mut r, "Auth-SSL-Cert", &escape(t.client_cert.as_bytes()));
            }
        }
    }
    r.extend_from_slice(&m.auth_http_headers);
    r.extend_from_slice(b"\r\n");
    r
}

/// The headers of an auth_http response (nginx skips the status line).
fn headers(resp: &[u8]) -> Option<Vec<(&[u8], &[u8])>> {
    let end = resp.windows(4).position(|w| w == b"\r\n\r\n")?;
    let mut lines = resp[..end]
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let status = lines.next()?;
    if !status.starts_with(b"HTTP/") {
        return None;
    }
    lines
        .map(|l| {
            let colon = l.iter().position(|&b| b == b':')?;
            let v = &l[colon + 1..];
            let v = &v[v.iter().position(|&b| b != b' ').unwrap_or(v.len())..];
            Some((&l[..colon], v))
        })
        .collect()
}

/// Sends the request and reads the whole response (nginx reads up to its
/// buffer and parses at the end of the stream).
async fn fetch(m: &Mail, req: &[u8]) -> Option<Vec<u8>> {
    let go = async {
        let mut c = TcpStream::connect(&*m.auth_http.0).await.ok()?;
        c.write_all(req).await.ok()?;
        let mut resp = Vec::with_capacity(RESPONSE);
        let mut chunk = [0u8; RESPONSE];
        loop {
            let n = c.read(&mut chunk).await.ok()?;
            if n == 0 {
                break;
            }
            resp.extend_from_slice(&chunk[..n]);
            if resp.len() > RESPONSE {
                return None;
            }
        }
        Some(resp)
    };
    timeout(m.auth_http_timeout, go).await.ok().flatten()
}

/// Asks auth_http about the session's credentials; on success the login
/// and password are the ones to give the backend.
pub(super) async fn ask(s: &mut Session<'_>) -> Verdict {
    let req = request(s);
    if matches!(s.method, Method::Apop | Method::CramMd5) && !s.salt.is_empty() {
        // The backend cannot take a digest: auth_http must send the
        // password.
        s.passwd = None;
    }
    let Some(resp) = fetch(s.m, &req).await else {
        return Verdict::Error;
    };
    let Some(hs) = headers(&resp) else {
        return Verdict::Error;
    };
    let is = |a: &[u8], b: &str| a.eq_ignore_ascii_case(b.as_bytes());
    let (mut err, mut wait_status, mut sleep) = (None::<Vec<u8>>, false, 0u64);
    let (mut addr, mut port, mut code) = (None, None, None::<&[u8]>);
    for (k, v) in hs {
        if is(k, "Auth-Status") {
            match v {
                b"OK" => {}
                b"WAIT" => wait_status = true,
                _ => err = Some(v.to_vec()),
            }
        } else if is(k, "Auth-Server") {
            addr = Some(v);
        } else if is(k, "Auth-Port") {
            port = Some(v);
        } else if is(k, "Auth-User") {
            s.login = v.to_vec();
        } else if is(k, "Auth-Pass") {
            s.passwd = Some(v.to_vec());
        } else if is(k, "Auth-Wait") {
            if let Some(n) = std::str::from_utf8(v).ok().and_then(|t| t.parse().ok()) {
                sleep = n;
            }
        } else if is(k, "Auth-Error-Code") {
            code = Some(v);
        }
    }
    if let Some(msg) = err {
        let reply = match s.m.protocol {
            MailProtocol::Pop3 => [b"-ERR ".as_slice(), &msg, b"\r\n"].concat(),
            MailProtocol::Imap => {
                let tag: &[u8] = if s.tag.is_empty() { b"* " } else { &s.tag };
                [tag, b"NO ", &msg, b"\r\n"].concat()
            }
            MailProtocol::Smtp => [code.unwrap_or(b"535 5.7.0"), b" ", &msg, b"\r\n"].concat(),
        };
        return Verdict::Failed { reply, wait: sleep };
    }
    if wait_status {
        return Verdict::Wait(sleep);
    }
    let (Some(addr), Some(port)) = (addr, port) else {
        return Verdict::Error;
    };
    if s.passwd.is_none() && s.m.protocol != MailProtocol::Smtp {
        return Verdict::Error;
    }
    let ip = std::str::from_utf8(addr)
        .ok()
        .and_then(|a| a.parse::<IpAddr>().ok());
    let port = std::str::from_utf8(port)
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .filter(|&p| p > 0);
    match (ip, port) {
        (Some(ip), Some(port)) => Verdict::Backend(SocketAddr::new(ip, port)),
        _ => Verdict::Error,
    }
}

/// nginx ngx_mail_smtp_validate_host: RFC 1034 letters, digits, "-", ".".
fn valid_host(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.')
}

/// The SMTP client's host name, as nginx finds it: the PTR name of the
/// address, kept only when it resolves back to the address.
pub(super) async fn client_host(m: &Mail, ip: IpAddr) -> Box<str> {
    let Some(r) = &m.resolver else {
        return UNAVAILABLE.into();
    };
    let Ok((resolver, limit)) = crate::health::resolver(r).await else {
        return TEMPUNAVAIL.into();
    };
    let ip = ip.to_canonical();
    let unavailable = |e: &hickory_resolver::net::NetError| {
        if e.is_nx_domain() || e.is_no_records_found() {
            UNAVAILABLE
        } else {
            TEMPUNAVAIL
        }
    };
    let ptr = match timeout(limit, resolver.reverse_lookup(ip)).await {
        Err(_) => return TEMPUNAVAIL.into(),
        Ok(Err(e)) => return unavailable(&e).into(),
        Ok(Ok(l)) => l,
    };
    let name = ptr.answers().iter().find_map(|rec| match &rec.data {
        hickory_resolver::proto::rr::RData::PTR(p) => Some(p.0.to_string()),
        _ => None,
    });
    let Some(name) = name else {
        return UNAVAILABLE.into();
    };
    let name = name.strip_suffix('.').unwrap_or(&name).to_string();
    if !valid_host(&name) {
        return TEMPUNAVAIL.into();
    }
    let found = match timeout(limit, resolver.lookup_ip(format!("{name}."))).await {
        Err(_) => return TEMPUNAVAIL.into(),
        Ok(Err(e)) => return unavailable(&e).into(),
        Ok(Ok(f)) => f,
    };
    if found.iter().any(|a| a.to_canonical() == ip) {
        name.into()
    } else {
        UNAVAILABLE.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes() {
        assert_eq!(escape(b"a b%c\r\n+="), b"a%20b%25c%0D%0A+=");
        assert_eq!(xtext(b"a b+c=d\x7f~"), b"a+20b+2Bc+3Dd+7F~");
        assert_eq!(xtext(b"="), b"+3D");
    }

    #[test]
    fn response_headers() {
        let r = b"HTTP/1.0 200 OK\r\nAuth-Status: OK\r\nAuth-Server:  1.2.3.4\r\n\r\n";
        let h = headers(r).unwrap();
        assert_eq!(
            h,
            vec![
                (&b"Auth-Status"[..], &b"OK"[..]),
                (&b"Auth-Server"[..], &b"1.2.3.4"[..])
            ]
        );
        assert!(headers(b"HTTP/1.0 200 OK\r\nAuth-Status: OK\r\n").is_none());
        assert!(headers(b"XTTP/1.0 200 OK\r\n\r\n").is_none());
        assert!(headers(b"HTTP/1.0 200 OK\r\nbad\r\n\r\n").is_none());
    }

    #[test]
    fn hosts() {
        assert!(valid_host("mx-1.example.com"));
        assert!(!valid_host(""));
        assert!(!valid_host("a_b.test"));
        assert_eq!(host_header("127.0.0.1:18700"), "127.0.0.1");
        assert_eq!(host_header("[::1]:80"), "[::1]");
    }
}
