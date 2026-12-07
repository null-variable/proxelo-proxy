//! Mail proxy servers (nginx mail server blocks): the replies nginx builds
//! from the configuration once, and the session settings.

use std::net::SocketAddr;
use std::time::Duration;

use proxelo_api::snapshot::v1 as ir;
use proxelo_api::snapshot::v1::mail::{AuthMethod, Protocol, StartTls};

use crate::runtime::{ListenerTls, SocketOpts};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailProtocol {
    Pop3,
    Imap,
    Smtp,
}

/// nginx starttls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailStartTls {
    Off,
    On,
    Only,
}

/// Authentication methods enabled, as nginx's bitmask.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuthMethods {
    pub plain: bool,
    pub login: bool,
    pub apop: bool,
    pub cram_md5: bool,
    pub external: bool,
    pub none: bool,
}

/// The capability replies of one server, without and with STARTTLS
/// offered, and with it required (nginx starttls only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capabilities {
    pub plain: Box<[u8]>,
    pub starttls: Box<[u8]>,
    pub starttls_only: Box<[u8]>,
}

#[derive(Clone, Debug)]
pub struct Mail {
    pub id: Box<str>,
    pub addrs: Box<[SocketAddr]>,
    pub reuse_port: bool,
    pub backlog: u32,
    pub socket: SocketOpts,
    pub protocol: MailProtocol,
    /// TLS from the first byte (nginx listen ssl).
    pub ssl: bool,
    /// The certificates for ssl and STARTTLS.
    pub tls: Option<ListenerTls>,
    pub starttls: MailStartTls,
    pub server_name: Box<str>,
    /// host:port and the path of the auth server.
    pub auth_http: (Box<str>, Box<str>),
    pub auth_http_timeout: Duration,
    /// Literal extra request lines, "Name: value\r\n" each.
    pub auth_http_headers: Box<[u8]>,
    pub auth_http_pass_client_cert: bool,
    pub auth: AuthMethods,
    pub capabilities: Capabilities,
    /// POP3: the reply to AUTH without a mechanism.
    pub auth_capability: Box<[u8]>,
    /// SMTP: the greeting and the reply to HELO.
    pub greeting: Box<[u8]>,
    pub helo: Box<[u8]>,
    pub client_buffer: usize,
    pub greeting_delay: Option<Duration>,
    pub timeout: Duration,
    pub max_errors: u32,
    pub proxy_buffer: usize,
    pub proxy_timeout: Duration,
    pub pass_error_message: bool,
    pub xclient: bool,
    pub smtp_auth: bool,
    pub proxy_protocol: bool,
    pub accept_proxy_protocol: bool,
    pub real_ip_from: Box<[crate::Cidr]>,
    pub resolver: Option<ir::Resolver>,
}

const POP3_CAPS: [&str; 3] = ["TOP", "USER", "UIDL"];
const IMAP_CAPS: [&str; 3] = ["IMAP4", "IMAP4rev1", "UIDPLUS"];

impl AuthMethods {
    fn build(m: &ir::Mail, protocol: MailProtocol) -> Self {
        let mut a = AuthMethods::default();
        if m.auth_methods.is_empty() {
            // nginx's defaults: plain for POP3 and IMAP, plain and login for
            // SMTP.
            a.plain = true;
            a.login = protocol == MailProtocol::Smtp;
        }
        for &v in &m.auth_methods {
            match AuthMethod::try_from(v).unwrap_or_default() {
                AuthMethod::Plain => a.plain = true,
                AuthMethod::Login => a.login = true,
                AuthMethod::Apop => a.apop = true,
                AuthMethod::CramMd5 => a.cram_md5 = true,
                AuthMethod::External => a.external = true,
                AuthMethod::None => a.none = true,
                AuthMethod::Unspecified => {}
            }
        }
        // POP3 plain also allows AUTH LOGIN (ngx_mail_pop3_merge_srv_conf).
        if protocol == MailProtocol::Pop3 && a.plain {
            a.login = true;
        }
        a
    }

    /// The SASL mechanism names offered, in nginx's bit order.
    pub fn sasl(&self) -> impl Iterator<Item = &'static str> {
        [
            (self.plain, "PLAIN"),
            (self.login, "LOGIN"),
            (self.cram_md5, "CRAM-MD5"),
            (self.external, "EXTERNAL"),
        ]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
    }
}

fn pop3_capabilities(caps: &[String], auth: &AuthMethods) -> (Capabilities, Box<[u8]>) {
    let mut plain = b"+OK Capability list follows\r\n".to_vec();
    for c in caps {
        plain.extend_from_slice(c.as_bytes());
        plain.extend_from_slice(b"\r\n");
    }
    plain.extend_from_slice(b"SASL");
    for m in auth.sasl() {
        plain.push(b' ');
        plain.extend_from_slice(m.as_bytes());
    }
    plain.extend_from_slice(b"\r\n.\r\n");
    let mut starttls = plain[..plain.len() - 3].to_vec();
    starttls.extend_from_slice(b"STLS\r\n.\r\n");
    let mut only = b"+OK Capability list follows\r\n".to_vec();
    for c in caps.iter().filter(|c| !c.eq_ignore_ascii_case("USER")) {
        only.extend_from_slice(c.as_bytes());
        only.extend_from_slice(b"\r\n");
    }
    only.extend_from_slice(b"STLS\r\n.\r\n");
    let mut methods = b"+OK methods supported:\r\n".to_vec();
    for m in auth.sasl() {
        methods.extend_from_slice(m.as_bytes());
        methods.extend_from_slice(b"\r\n");
    }
    methods.extend_from_slice(b".\r\n");
    (
        Capabilities {
            plain: plain.into(),
            starttls: starttls.into(),
            starttls_only: only.into(),
        },
        methods.into(),
    )
}

/// IMAP capability lines, untagged; the tagged OK follows them.
fn imap_capabilities(caps: &[String], auth: &AuthMethods) -> Capabilities {
    let mut line = b"* CAPABILITY".to_vec();
    for c in caps {
        line.push(b' ');
        line.extend_from_slice(c.as_bytes());
    }
    let before_auth = line.len();
    for m in auth.sasl() {
        line.extend_from_slice(b" AUTH=");
        line.extend_from_slice(m.as_bytes());
    }
    let mut starttls = line.clone();
    starttls.extend_from_slice(b" STARTTLS\r\n");
    let mut only = line[..before_auth].to_vec();
    only.extend_from_slice(b" STARTTLS LOGINDISABLED\r\n");
    line.extend_from_slice(b"\r\n");
    Capabilities {
        plain: line.into(),
        starttls: starttls.into(),
        starttls_only: only.into(),
    }
}

/// SMTP EHLO replies: "250-name", the capabilities, "250 AUTH ...", the
/// last line with a space.
fn smtp_capabilities(name: &str, caps: &[String], auth: &AuthMethods) -> Capabilities {
    let mut lines: Vec<Vec<u8>> = vec![name.as_bytes().to_vec()];
    lines.extend(caps.iter().map(|c| c.as_bytes().to_vec()));
    let auth_at = lines.len();
    let mut methods = auth.sasl().peekable();
    if methods.peek().is_some() {
        let mut l = b"AUTH".to_vec();
        for m in methods {
            l.push(b' ');
            l.extend_from_slice(m.as_bytes());
        }
        lines.push(l);
    }
    let reply = |lines: &[Vec<u8>]| {
        let mut out = Vec::new();
        for (i, l) in lines.iter().enumerate() {
            out.extend_from_slice(if i + 1 == lines.len() {
                b"250 "
            } else {
                b"250-"
            });
            out.extend_from_slice(l);
            out.extend_from_slice(b"\r\n");
        }
        out.into_boxed_slice()
    };
    let mut with_tls = lines.clone();
    with_tls.push(b"STARTTLS".to_vec());
    let mut only = lines[..auth_at].to_vec();
    only.push(b"STARTTLS".to_vec());
    Capabilities {
        plain: reply(&lines),
        starttls: reply(&with_tls),
        starttls_only: reply(&only),
    }
}

/// Splits "http://host[:port]/path" into host:port and the path; nginx
/// parses auth_http the same way, port 80 and path "/" by default.
fn auth_http_url(url: &str) -> Result<(Box<str>, Box<str>), String> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| (!url.contains("://")).then_some(url))
        .ok_or("must be http://host[:port][/path]")?;
    let (host, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if host.is_empty() {
        return Err("has no host".into());
    }
    // The part after an IPv6 literal's "]", or the whole name otherwise.
    let tail = host.rsplit_once(']').map_or(host, |(_, t)| t);
    let hostport = if tail.contains(':') {
        host.to_string()
    } else {
        format!("{host}:80")
    };
    Ok((hostport.into(), path.into()))
}

pub(crate) fn build(m: &ir::Mail, at: &str, hostname: &str) -> Result<Mail, crate::BuildError> {
    let err = |field: &str, error: String| crate::BuildError::Field {
        field: format!("{at}.{field}"),
        error,
    };
    let protocol = match Protocol::try_from(m.protocol).unwrap_or_default() {
        Protocol::Pop3 => MailProtocol::Pop3,
        Protocol::Imap => MailProtocol::Imap,
        Protocol::Smtp => MailProtocol::Smtp,
        Protocol::Unspecified => return Err(err("protocol", "is required".into())),
    };
    let auth = AuthMethods::build(m, protocol);
    let server_name: Box<str> = if m.server_name.is_empty() {
        hostname.into()
    } else {
        m.server_name.as_str().into()
    };
    let caps: Vec<String> = if !m.capabilities.is_empty() {
        m.capabilities.clone()
    } else {
        match protocol {
            MailProtocol::Pop3 => POP3_CAPS.iter().map(|s| s.to_string()).collect(),
            MailProtocol::Imap => IMAP_CAPS.iter().map(|s| s.to_string()).collect(),
            MailProtocol::Smtp => Vec::new(),
        }
    };
    let (capabilities, auth_capability) = match protocol {
        MailProtocol::Pop3 => pop3_capabilities(&caps, &auth),
        MailProtocol::Imap => (imap_capabilities(&caps, &auth), Box::default()),
        MailProtocol::Smtp => (
            smtp_capabilities(&server_name, &caps, &auth),
            Box::default(),
        ),
    };
    let starttls = match StartTls::try_from(m.starttls).unwrap_or_default() {
        StartTls::Unspecified => MailStartTls::Off,
        StartTls::On => MailStartTls::On,
        StartTls::Only => MailStartTls::Only,
    };
    let tls = m
        .tls
        .as_ref()
        .map(crate::runtime::listener_tls)
        .transpose()
        .map_err(|e| err("tls", e))?;
    if (m.ssl || starttls != MailStartTls::Off) && tls.is_none() {
        return Err(err("tls", "is required with ssl or starttls".into()));
    }
    let mut auth_http_headers = Vec::new();
    for h in &m.auth_http_headers {
        auth_http_headers.extend_from_slice(h.name.as_bytes());
        auth_http_headers.extend_from_slice(b": ");
        auth_http_headers.extend_from_slice(h.value.as_bytes());
        auth_http_headers.extend_from_slice(b"\r\n");
    }
    let ms = |v: u32, d: Duration| {
        if v == 0 {
            d
        } else {
            Duration::from_millis(u64::from(v))
        }
    };
    Ok(Mail {
        id: m.id.as_str().into(),
        addrs: crate::runtime::resolve(&m.address).map_err(|e| err("address", e))?,
        reuse_port: m.reuse_port,
        backlog: m.backlog,
        socket: SocketOpts::build(
            m.so_keepalive.as_ref(),
            m.dual_stack,
            None,
            (0, false, false),
        ),
        protocol,
        ssl: m.ssl,
        tls,
        starttls,
        greeting: format!("220 {server_name} ESMTP ready\r\n")
            .into_bytes()
            .into(),
        helo: format!("250 {server_name}\r\n").into_bytes().into(),
        server_name,
        auth_http: auth_http_url(&m.auth_http).map_err(|e| err("auth_http", e))?,
        auth_http_timeout: ms(m.auth_http_timeout_ms, Duration::from_secs(60)),
        auth_http_headers: auth_http_headers.into(),
        auth_http_pass_client_cert: m.auth_http_pass_client_cert,
        auth,
        capabilities,
        auth_capability,
        client_buffer: if m.client_buffer == 0 {
            4096
        } else {
            m.client_buffer as usize
        },
        greeting_delay: (m.greeting_delay_ms != 0)
            .then(|| Duration::from_millis(u64::from(m.greeting_delay_ms))),
        timeout: ms(m.timeout_ms, Duration::from_secs(60)),
        max_errors: if m.max_errors == 0 { 5 } else { m.max_errors },
        proxy_buffer: if m.proxy_buffer == 0 {
            4096
        } else {
            m.proxy_buffer as usize
        },
        proxy_timeout: ms(m.proxy_timeout_ms, Duration::from_secs(24 * 3600)),
        pass_error_message: m.pass_error_message,
        xclient: !m.no_xclient,
        smtp_auth: m.smtp_auth,
        proxy_protocol: m.proxy_protocol,
        accept_proxy_protocol: m.accept_proxy_protocol,
        real_ip_from: m
            .real_ip_from
            .iter()
            .enumerate()
            .map(|(i, c)| crate::Cidr::parse(c).map_err(|e| err(&format!("real_ip_from[{i}]"), e)))
            .collect::<Result<_, _>>()?,
        resolver: m.resolver.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth(names: &[AuthMethod], p: MailProtocol) -> AuthMethods {
        let m = ir::Mail {
            auth_methods: names.iter().map(|&a| a as i32).collect(),
            ..Default::default()
        };
        AuthMethods::build(&m, p)
    }

    fn caps(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    // The replies below are nginx 1.31.10's, captured from a running server
    // with the same configuration.
    #[test]
    fn pop3_replies_as_nginx() {
        let a = auth(
            &[AuthMethod::Plain, AuthMethod::Apop, AuthMethod::CramMd5],
            MailProtocol::Pop3,
        );
        let (c, methods) = pop3_capabilities(&caps(&POP3_CAPS), &a);
        assert_eq!(
            &*c.plain,
            b"+OK Capability list follows\r\nTOP\r\nUSER\r\nUIDL\r\nSASL PLAIN LOGIN CRAM-MD5\r\n.\r\n"
        );
        assert_eq!(
            &*methods,
            b"+OK methods supported:\r\nPLAIN\r\nLOGIN\r\nCRAM-MD5\r\n.\r\n"
        );
        assert_eq!(
            &*c.starttls,
            b"+OK Capability list follows\r\nTOP\r\nUSER\r\nUIDL\r\nSASL PLAIN LOGIN CRAM-MD5\r\nSTLS\r\n.\r\n"
        );
        assert_eq!(
            &*c.starttls_only,
            b"+OK Capability list follows\r\nTOP\r\nUIDL\r\nSTLS\r\n.\r\n"
        );
    }

    #[test]
    fn imap_replies_as_nginx() {
        let a = auth(
            &[AuthMethod::Plain, AuthMethod::Login, AuthMethod::CramMd5],
            MailProtocol::Imap,
        );
        let c = imap_capabilities(&caps(&IMAP_CAPS), &a);
        assert_eq!(
            &*c.plain,
            b"* CAPABILITY IMAP4 IMAP4rev1 UIDPLUS AUTH=PLAIN AUTH=LOGIN AUTH=CRAM-MD5\r\n"
        );
        assert_eq!(
            &*c.starttls,
            b"* CAPABILITY IMAP4 IMAP4rev1 UIDPLUS AUTH=PLAIN AUTH=LOGIN AUTH=CRAM-MD5 STARTTLS\r\n"
        );
        assert_eq!(
            &*c.starttls_only,
            b"* CAPABILITY IMAP4 IMAP4rev1 UIDPLUS STARTTLS LOGINDISABLED\r\n"
        );
        // Only plain by default: no LOGIN, unlike POP3.
        assert_eq!(
            auth(&[], MailProtocol::Imap).sasl().collect::<Vec<_>>(),
            ["PLAIN"]
        );
    }

    #[test]
    fn smtp_replies_as_nginx() {
        let a = auth(
            &[
                AuthMethod::Login,
                AuthMethod::Plain,
                AuthMethod::CramMd5,
                AuthMethod::None,
            ],
            MailProtocol::Smtp,
        );
        let c = smtp_capabilities("mx.test", &[], &a);
        assert_eq!(
            &*c.plain,
            b"250-mx.test\r\n250 AUTH PLAIN LOGIN CRAM-MD5\r\n"
        );
        assert_eq!(
            &*c.starttls,
            b"250-mx.test\r\n250-AUTH PLAIN LOGIN CRAM-MD5\r\n250 STARTTLS\r\n"
        );
        assert_eq!(&*c.starttls_only, b"250-mx.test\r\n250 STARTTLS\r\n");
        // No method but none: no AUTH line, the name line is the last.
        let none = auth(&[AuthMethod::None], MailProtocol::Smtp);
        let c = smtp_capabilities("mx.test", &caps(&["8BITMIME"]), &none);
        assert_eq!(&*c.plain, b"250-mx.test\r\n250 8BITMIME\r\n");
        assert_eq!(
            auth(&[], MailProtocol::Smtp).sasl().collect::<Vec<_>>(),
            ["PLAIN", "LOGIN"]
        );
    }

    #[test]
    fn auth_http_urls() {
        let ok = |u: &str| auth_http_url(u).unwrap();
        assert_eq!(
            ok("127.0.0.1:18700/auth"),
            ("127.0.0.1:18700".into(), "/auth".into())
        );
        assert_eq!(ok("http://a.test/x/y"), ("a.test:80".into(), "/x/y".into()));
        assert_eq!(ok("http://a.test"), ("a.test:80".into(), "/".into()));
        assert_eq!(ok("http://[::1]/a"), ("[::1]:80".into(), "/a".into()));
        assert_eq!(ok("http://[::1]:81/a"), ("[::1]:81".into(), "/a".into()));
        assert!(auth_http_url("https://a.test/").is_err());
        assert!(auth_http_url("http:///a").is_err());
    }
}
