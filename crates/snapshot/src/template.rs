//! nginx-style value templates: literal text, `$variables` and `$0`..`$9`.
//!
//! Parsing happens once when a snapshot is built; the request path only walks
//! the parts.

use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};

/// Variables whose values cost work on every connection or response even
/// when unused: kept only once a template that reads them was parsed. The
/// flags stay set for the life of the process.
static USES: AtomicU8 = AtomicU8::new(0);
const USES_SENT_HEADERS: u8 = 1;
const USES_TCPINFO: u8 = 2;
const USES_TLS_DETAILS: u8 = 4;

/// Whether some template reads `$sent_http_*`: the response head sent to
/// the client is then kept for it.
pub fn uses_sent_headers() -> bool {
    USES.load(Ordering::Relaxed) & USES_SENT_HEADERS != 0
}

/// Whether some template reads `$tcpinfo_*`: the client socket's TCP_INFO
/// is then read for each request.
pub fn uses_tcpinfo() -> bool {
    USES.load(Ordering::Relaxed) & USES_TCPINFO != 0
}

/// Whether some template reads `$ssl_curve`, `$ssl_curves`, `$ssl_ciphers`,
/// `$ssl_alpn_protocol` or `$ssl_session_id`: the handshake keeps them.
pub fn uses_tls_details() -> bool {
    USES.load(Ordering::Relaxed) & USES_TLS_DETAILS != 0
}

fn note_use(p: &Part) {
    let bit = match p {
        Part::SentHeader(_) => USES_SENT_HEADERS,
        Part::Var(
            Var::TcpinfoRtt | Var::TcpinfoRttvar | Var::TcpinfoSndCwnd | Var::TcpinfoRcvSpace,
        ) => USES_TCPINFO,
        Part::Var(
            Var::SslCurve
            | Var::SslCurves
            | Var::SslCiphers
            | Var::SslAlpnProtocol
            | Var::SslSessionId,
        ) => USES_TLS_DETAILS,
        _ => return,
    };
    USES.fetch_or(bit, Ordering::Relaxed);
}

/// A variable whose value comes from the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Var {
    /// `$uri`, `$document_uri`: the current normalized path.
    Uri,
    /// `$args`, `$query_string`.
    Args,
    /// `?` when there are arguments.
    IsArgs,
    /// `$request_uri`: the target as the client sent it.
    RequestUri,
    Host,
    Scheme,
    RequestMethod,
    ServerPort,
    /// `$request_port`: the port of the request line's host or else the
    /// Host header, empty without one; `$is_request_port` is ":" then.
    RequestPort,
    IsRequestPort,
    RemoteAddr,
    RemotePort,
    ServerAddr,
    ServerName,
    ServerProtocol,
    /// `$https`: "on" over TLS, empty otherwise.
    Https,
    /// "h2" for an HTTP/2 request over TLS, "h2c" without; empty otherwise.
    Http2,
    /// "h3" for an HTTP/3 request; empty otherwise.
    Http3,
    SslProtocol,
    SslCipher,
    SslServerName,
    /// `$request`: the request line.
    Request,
    RequestLength,
    /// The request body read in full, when it is kept in memory.
    RequestBody,
    /// The path of the named file the request body was written to
    /// (client_body_in_file_only).
    RequestBodyFile,
    RequestId,
    /// `$request_time`: seconds with milliseconds since the request began.
    RequestTime,
    Msec,
    TimeLocal,
    TimeIso8601,
    /// The rest are known once the response is sent, for access logs.
    Status,
    BytesSent,
    BodyBytesSent,
    Connection,
    ConnectionRequests,
    /// `$local_reply_body`: the body a local reply's format wraps.
    LocalReplyBody,
    /// `$invalid_referer`: "1" unless valid_referers accepts the Referer.
    InvalidReferer,
    /// `$secure_link` and `$secure_link_expires` (secure_link).
    SecureLink,
    SecureLinkExpires,
    /// `$msie`: "1" for MSIE, as nginx tells it.
    Msie,
    /// `$modern_browser`, `$ancient_browser`: the route's value when the
    /// User-Agent is that kind.
    ModernBrowser,
    AncientBrowser,
    /// `$connections_active` and the others of stub_status.
    ConnectionsActive,
    ConnectionsReading,
    ConnectionsWriting,
    ConnectionsWaiting,
    UpstreamAddr,
    UpstreamStatus,
    UpstreamResponseTime,
    UpstreamConnectTime,
    UpstreamHeaderTime,
    RemoteUser,
    /// The client address as 4 or 16 bytes.
    BinaryRemoteAddr,
    /// `$proxy_add_x_forwarded_for`: the request's X-Forwarded-For headers
    /// with `$remote_addr` appended, or `$remote_addr` alone without them.
    ProxyAddXForwardedFor,
    /// The connection's address before real_ip.
    RealipRemoteAddr,
    RealipRemotePort,
    /// The PROXY protocol header's source and destination; empty without
    /// one.
    ProxyProtocolAddr,
    ProxyProtocolPort,
    ProxyProtocolServerAddr,
    ProxyProtocolServerPort,
    SslSessionReused,
    SslEarlyData,
    SslEchStatus,
    SslEchOuterServerName,
    /// Stream: `$protocol` (TCP or UDP).
    Protocol,
    /// Stream: `$bytes_received` from the client.
    BytesReceived,
    /// Stream: `$session_time`, seconds with milliseconds.
    SessionTime,
    /// Stream: `$upstream_bytes_sent` and `$upstream_bytes_received`.
    UpstreamBytesSent,
    UpstreamBytesReceived,
    /// Stream: what the ClientHello said, from ssl_preread.
    SslPrereadServerName,
    SslPrereadAlpnProtocols,
    SslPrereadProtocol,
    /// `$ssl_client_verify`: NONE, SUCCESS or FAILED:<reason>.
    SslClientVerify,
    SslClientSDn,
    SslClientIDn,
    SslClientSerial,
    /// `$ssl_client_cert`: PEM with each line after the first indented.
    SslClientCert,
    /// `$ssl_client_escaped_cert`: PEM, URL-encoded.
    SslClientEscapedCert,
    /// `$document_root`: the root of the static or gateway route.
    DocumentRoot,
    /// `$request_filename`: `$document_root$uri`.
    RequestFilename,
    /// `$content_length`: the Content-Length header, or the length of a
    /// body read in full.
    ContentLength,
    ContentType,
    FastcgiScriptName,
    FastcgiPathInfo,
    /// `$proxy_host`: the upstream's host name, or its first address.
    ProxyHost,
    /// `$slice_range`: `bytes=<start>-<end>` of the slice being fetched.
    SliceRange,
    /// `$upstream_cache_status`: MISS, HIT, EXPIRED, STALE, UPDATING,
    /// REVALIDATED or BYPASS.
    UpstreamCacheStatus,
    /// `$oidc_sub` and `$oidc_email` of the signed in user.
    OidcSub,
    OidcEmail,
    /// `$uid_got` and `$uid_set`: the userid cookie the client sent and the
    /// one the response sets, as the name, `=` and 32 hex digits.
    UidGot,
    UidSet,
    /// `$hostname`, `$nginx_version` (the proxy's version) and `$pid`.
    Hostname,
    NginxVersion,
    Pid,
    /// `$pipe`: "p" for a request read after the previous one's bytes
    /// already arrived, "." otherwise.
    Pipe,
    /// `$request_completion`: "OK" once the response went out whole.
    RequestCompletion,
    /// `$tcpinfo_rtt`, `$tcpinfo_rttvar` (microseconds), `$tcpinfo_snd_cwnd`
    /// (segments) and `$tcpinfo_rcv_space` (bytes) of the client socket;
    /// empty over QUIC.
    TcpinfoRtt,
    TcpinfoRttvar,
    TcpinfoSndCwnd,
    TcpinfoRcvSpace,
    /// `$ssl_curve`: the key exchange group; `$ssl_curves` and
    /// `$ssl_ciphers`: what the client offered, colon separated.
    SslCurve,
    SslCurves,
    SslCiphers,
    SslAlpnProtocol,
    SslSessionId,
    /// `$ssl_client_fingerprint`: SHA-1 of the client certificate, in hex.
    SslClientFingerprint,
    SslClientVStart,
    SslClientVEnd,
    /// `$ssl_client_v_remain`: whole days until the client certificate
    /// expires, 0 within the last day.
    SslClientVRemain,
    /// `$0`..`$9`: groups of the last regex that matched.
    Capture(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    Lit(Box<[u8]>),
    Var(Var),
    /// `$http_<name>`, with the lowercase header name using `-`.
    Header(Box<[u8]>),
    /// `$arg_<name>`.
    Arg(Box<[u8]>),
    /// `$upstream_http_<name>`: a header of the upstream response, with the
    /// lowercase name using `-`.
    UpstreamHeader(Box<[u8]>),
    /// `$sent_http_<name>`: a header of the response sent to the client,
    /// with the lowercase name using `-`; empty before the head went out.
    SentHeader(Box<[u8]>),
    /// `$upstream_cookie_<name>`: a cookie the upstream response sets.
    UpstreamCookie(Box<[u8]>),
    /// `$cookie_<name>`.
    Cookie(Box<[u8]>),
    /// `$auth_resp_<name>`: a header of the forward auth response, with the
    /// lowercase name using `-`.
    AuthResp(Box<[u8]>),
    /// `$jwt_claim_<name>` and `$jwt_header_<name>` of the verified token.
    JwtClaim(Box<[u8]>),
    JwtHeader(Box<[u8]>),
    /// A lookup variable (map, geo, split_clients), by index into
    /// `Runtime::lookups`.
    Lookup(u32),
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Template {
    parts: Box<[Part]>,
    source: Box<str>,
}

impl fmt::Debug for Template {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Template({:?})", self.source)
    }
}

impl Template {
    /// Parses a template that may use only the built-in variables.
    pub fn parse(s: &str) -> Result<Self, String> {
        Self::parse_in(s, &[])
    }

    /// Parses a template that may also use the lookup variables `lookups`,
    /// by name, as `Part::Lookup` with the index into it.
    pub fn parse_in(s: &str, lookups: &[Box<str>]) -> Result<Self, String> {
        Self::parse_with(s, lookups, &[])
    }

    /// [`Template::parse_in`] where `$name` may also be a named group of
    /// the regex that sets the captures (nginx's named captures):
    /// `groups[i]` names group `i`. Only groups 1-9 can be read, as `$1`..`$9`.
    pub fn parse_with(
        s: &str,
        lookups: &[Box<str>],
        groups: &[Option<String>],
    ) -> Result<Self, String> {
        let b = s.as_bytes();
        let mut parts = Vec::new();
        let mut lit = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if b[i] != b'$' {
                lit.push(b[i]);
                i += 1;
                continue;
            }
            i += 1;
            // nginx has no way to write a '$'; it refuses "$$".
            if b.get(i) == Some(&b'$') {
                lit.push(b'$');
                i += 1;
                continue;
            }
            let var = if let Some(&d) = b.get(i).filter(|c| c.is_ascii_digit()) {
                // nginx takes one digit: "$10" is $1 followed by "0".
                i += 1;
                Part::Var(Var::Capture(d - b'0'))
            } else {
                let braced = b.get(i) == Some(&b'{');
                if braced {
                    i += 1;
                }
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                if start == i {
                    return Err(format!("{s:?}: '$' must be followed by a variable name"));
                }
                let name = &s[start..i];
                if braced {
                    if b.get(i) != Some(&b'}') {
                        return Err(format!("{s:?}: missing '}}' after ${{{name}"));
                    }
                    i += 1;
                }
                var(name)
                    .or_else(|| {
                        let i = groups
                            .iter()
                            .position(|g| g.as_deref() == Some(name))
                            .filter(|&i| (1..=9).contains(&i))?;
                        Some(Part::Var(Var::Capture(i as u8)))
                    })
                    .or_else(|| {
                        let i = lookups.iter().position(|l| &**l == name)?;
                        Some(Part::Lookup(i as u32))
                    })
                    .ok_or_else(|| format!("{s:?}: unknown variable ${name}"))?
            };
            if !lit.is_empty() {
                parts.push(Part::Lit(std::mem::take(&mut lit).into()));
            }
            note_use(&var);
            parts.push(var);
        }
        if !lit.is_empty() {
            parts.push(Part::Lit(lit.into()));
        }
        Ok(Self {
            parts: parts.into(),
            source: s.into(),
        })
    }

    pub fn parts(&self) -> &[Part] {
        &self.parts
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn uses_captures(&self) -> bool {
        self.parts
            .iter()
            .any(|p| matches!(p, Part::Var(Var::Capture(_))))
    }
}

/// The variable named `name` (without `$`), met while serving, such as in an
/// SSI command: a built-in one, `$0`..`$9`, or one of `lookups` by name.
pub fn variable(name: &str, lookups: &[crate::Lookup]) -> Option<Part> {
    if let [d @ b'0'..=b'9'] = name.as_bytes() {
        return Some(Part::Var(Var::Capture(d - b'0')));
    }
    let p = var(name).or_else(|| {
        let i = lookups.iter().position(|l| &*l.name == name)?;
        Some(Part::Lookup(i as u32))
    })?;
    note_use(&p);
    Some(p)
}

/// Whether `name` is a built-in variable, which a lookup cannot redefine.
pub(crate) fn is_builtin(name: &str) -> bool {
    var(name).is_some()
}

fn var(name: &str) -> Option<Part> {
    let v = match name {
        "uri" | "document_uri" => Var::Uri,
        "args" | "query_string" => Var::Args,
        "is_args" => Var::IsArgs,
        "request_uri" => Var::RequestUri,
        "host" => Var::Host,
        "scheme" => Var::Scheme,
        "request_method" => Var::RequestMethod,
        "server_port" => Var::ServerPort,
        "request_port" => Var::RequestPort,
        "is_request_port" => Var::IsRequestPort,
        "remote_addr" => Var::RemoteAddr,
        "binary_remote_addr" => Var::BinaryRemoteAddr,
        "remote_port" => Var::RemotePort,
        "server_addr" => Var::ServerAddr,
        "server_name" => Var::ServerName,
        "server_protocol" => Var::ServerProtocol,
        "https" => Var::Https,
        "http2" => Var::Http2,
        "http3" => Var::Http3,
        "ssl_protocol" => Var::SslProtocol,
        "ssl_cipher" => Var::SslCipher,
        "ssl_server_name" => Var::SslServerName,
        "request" => Var::Request,
        "request_length" => Var::RequestLength,
        "request_body" => Var::RequestBody,
        "request_body_file" => Var::RequestBodyFile,
        "request_id" => Var::RequestId,
        "request_time" => Var::RequestTime,
        "msec" => Var::Msec,
        "time_local" => Var::TimeLocal,
        "time_iso8601" => Var::TimeIso8601,
        "status" => Var::Status,
        "bytes_sent" => Var::BytesSent,
        "body_bytes_sent" => Var::BodyBytesSent,
        "connection" => Var::Connection,
        "connection_requests" => Var::ConnectionRequests,
        "local_reply_body" => Var::LocalReplyBody,
        "invalid_referer" => Var::InvalidReferer,
        "secure_link" => Var::SecureLink,
        "secure_link_expires" => Var::SecureLinkExpires,
        "msie" => Var::Msie,
        "modern_browser" => Var::ModernBrowser,
        "ancient_browser" => Var::AncientBrowser,
        "connections_active" => Var::ConnectionsActive,
        "connections_reading" => Var::ConnectionsReading,
        "connections_writing" => Var::ConnectionsWriting,
        "connections_waiting" => Var::ConnectionsWaiting,
        "upstream_addr" => Var::UpstreamAddr,
        "upstream_status" => Var::UpstreamStatus,
        "upstream_response_time" => Var::UpstreamResponseTime,
        "upstream_connect_time" => Var::UpstreamConnectTime,
        "upstream_header_time" => Var::UpstreamHeaderTime,
        "remote_user" => Var::RemoteUser,
        "proxy_add_x_forwarded_for" => Var::ProxyAddXForwardedFor,
        "realip_remote_addr" => Var::RealipRemoteAddr,
        "realip_remote_port" => Var::RealipRemotePort,
        "proxy_protocol_addr" => Var::ProxyProtocolAddr,
        "proxy_protocol_port" => Var::ProxyProtocolPort,
        "proxy_protocol_server_addr" => Var::ProxyProtocolServerAddr,
        "proxy_protocol_server_port" => Var::ProxyProtocolServerPort,
        "ssl_session_reused" => Var::SslSessionReused,
        "ssl_early_data" => Var::SslEarlyData,
        "ssl_ech_status" => Var::SslEchStatus,
        "ssl_ech_outer_server_name" => Var::SslEchOuterServerName,
        "protocol" => Var::Protocol,
        "bytes_received" => Var::BytesReceived,
        "session_time" => Var::SessionTime,
        "upstream_bytes_sent" => Var::UpstreamBytesSent,
        "upstream_bytes_received" => Var::UpstreamBytesReceived,
        "ssl_preread_server_name" => Var::SslPrereadServerName,
        "ssl_preread_alpn_protocols" => Var::SslPrereadAlpnProtocols,
        "ssl_preread_protocol" => Var::SslPrereadProtocol,
        "ssl_client_verify" => Var::SslClientVerify,
        "ssl_client_s_dn" => Var::SslClientSDn,
        "ssl_client_i_dn" => Var::SslClientIDn,
        "ssl_client_serial" => Var::SslClientSerial,
        "ssl_client_cert" => Var::SslClientCert,
        "ssl_client_escaped_cert" => Var::SslClientEscapedCert,
        "document_root" => Var::DocumentRoot,
        "request_filename" => Var::RequestFilename,
        "content_length" => Var::ContentLength,
        "content_type" => Var::ContentType,
        "fastcgi_script_name" => Var::FastcgiScriptName,
        "fastcgi_path_info" => Var::FastcgiPathInfo,
        "proxy_host" => Var::ProxyHost,
        "slice_range" => Var::SliceRange,
        "upstream_cache_status" => Var::UpstreamCacheStatus,
        "oidc_sub" => Var::OidcSub,
        "oidc_email" => Var::OidcEmail,
        "uid_got" => Var::UidGot,
        "uid_set" => Var::UidSet,
        "hostname" => Var::Hostname,
        "nginx_version" => Var::NginxVersion,
        "pid" => Var::Pid,
        "pipe" => Var::Pipe,
        "request_completion" => Var::RequestCompletion,
        "tcpinfo_rtt" => Var::TcpinfoRtt,
        "tcpinfo_rttvar" => Var::TcpinfoRttvar,
        "tcpinfo_snd_cwnd" => Var::TcpinfoSndCwnd,
        "tcpinfo_rcv_space" => Var::TcpinfoRcvSpace,
        "ssl_curve" => Var::SslCurve,
        "ssl_curves" => Var::SslCurves,
        "ssl_ciphers" => Var::SslCiphers,
        "ssl_alpn_protocol" => Var::SslAlpnProtocol,
        "ssl_session_id" => Var::SslSessionId,
        "ssl_client_fingerprint" => Var::SslClientFingerprint,
        "ssl_client_v_start" => Var::SslClientVStart,
        "ssl_client_v_end" => Var::SslClientVEnd,
        "ssl_client_v_remain" => Var::SslClientVRemain,
        _ => {
            let header = |h: &str| -> Box<[u8]> {
                h.bytes()
                    .map(|c| match c {
                        b'_' => b'-',
                        c => c.to_ascii_lowercase(),
                    })
                    .collect()
            };
            if let Some(h) = name.strip_prefix("http_").filter(|h| !h.is_empty()) {
                return Some(Part::Header(header(h)));
            }
            if let Some(h) = name
                .strip_prefix("upstream_http_")
                .filter(|h| !h.is_empty())
            {
                return Some(Part::UpstreamHeader(header(h)));
            }
            if let Some(h) = name.strip_prefix("sent_http_").filter(|h| !h.is_empty()) {
                return Some(Part::SentHeader(header(h)));
            }
            if let Some(c) = name
                .strip_prefix("upstream_cookie_")
                .filter(|c| !c.is_empty())
            {
                return Some(Part::UpstreamCookie(c.as_bytes().into()));
            }
            if let Some(h) = name.strip_prefix("auth_resp_").filter(|h| !h.is_empty()) {
                return Some(Part::AuthResp(header(h)));
            }
            if let Some(c) = name.strip_prefix("jwt_claim_").filter(|c| !c.is_empty()) {
                return Some(Part::JwtClaim(c.as_bytes().into()));
            }
            if let Some(c) = name.strip_prefix("jwt_header_").filter(|c| !c.is_empty()) {
                return Some(Part::JwtHeader(c.as_bytes().into()));
            }
            if let Some(a) = name.strip_prefix("arg_").filter(|a| !a.is_empty()) {
                return Some(Part::Arg(a.as_bytes().into()));
            }
            if let Some(c) = name.strip_prefix("cookie_").filter(|c| !c.is_empty()) {
                return Some(Part::Cookie(c.as_bytes().into()));
            }
            return None;
        }
    };
    Some(Part::Var(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nginx_syntax() {
        let t = Template::parse("/x/$1${uri}?a=$arg_id&h=$http_X_Real_IP$10").unwrap();
        assert_eq!(
            t.parts(),
            &[
                Part::Lit((*b"/x/").into()),
                Part::Var(Var::Capture(1)),
                Part::Var(Var::Uri),
                Part::Lit((*b"?a=").into()),
                Part::Arg((*b"id").into()),
                Part::Lit((*b"&h=").into()),
                Part::Header((*b"x-real-ip").into()),
                Part::Var(Var::Capture(1)),
                Part::Lit((*b"0").into()),
            ]
        );
        assert!(t.uses_captures());
        assert!(!Template::parse("$uri/").unwrap().uses_captures());
        assert_eq!(
            Template::parse("$upstream_http_X_Sid$upstream_cookie_SID")
                .unwrap()
                .parts(),
            &[
                Part::UpstreamHeader((*b"x-sid").into()),
                Part::UpstreamCookie((*b"SID").into()),
            ]
        );
    }

    #[test]
    fn lookups_by_name() {
        let names: Vec<Box<str>> = vec!["a".into(), "bucket".into()];
        let t = Template::parse_in("$bucket-$a$uri", &names).unwrap();
        assert_eq!(
            t.parts(),
            &[
                Part::Lookup(1),
                Part::Lit((*b"-").into()),
                Part::Lookup(0),
                Part::Var(Var::Uri),
            ]
        );
        assert!(Template::parse("$bucket").is_err());
    }

    #[test]
    fn literal_dollar() {
        let t = Template::parse("a$$uri$$$uri").unwrap();
        assert_eq!(
            *t.parts,
            [Part::Lit((*b"a$uri$").into()), Part::Var(Var::Uri)]
        );
    }

    #[test]
    fn rejects_bad_variables() {
        for bad in ["$", "a$", "${uri", "$nope", "$http_", "${}"] {
            assert!(Template::parse(bad).is_err(), "{bad}");
        }
    }
}
