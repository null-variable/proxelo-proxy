//! nginx ngx_mail_proxy_module: logs in to the backend for the client,
//! then relays both ways.

use std::net::SocketAddr;

use base64::Engine as _;
use proxelo_snapshot::MailProtocol;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout, timeout_at};

use super::auth::xtext;
use super::conn::{Method, Session};

/// The states of the backend login, as nginx's mail_state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Up {
    Start,
    // POP3
    User,
    Pass,
    // IMAP
    Login,
    ImapUser,
    ImapPass,
    // SMTP
    Helo,
    HeloXclient,
    HeloFrom,
    HeloAuth,
    Xclient,
    XclientFrom,
    XclientHelo,
    XclientAuth,
    AuthPlain,
    From,
    To,
}

/// Why the login stopped.
enum Fail {
    /// Closed, timed out or too long a line: internal server error.
    Io,
    /// An unexpected reply; with proxy_pass_error_message it goes to the
    /// client.
    Reply(Vec<u8>),
}

/// nginx ngx_mail_proxy_read_response: Ok when the reply to `st` is a
/// success. The line or lines stay in `b`.
async fn response(
    up: &mut TcpStream,
    b: &mut Vec<u8>,
    cap: usize,
    deadline: Instant,
    protocol: MailProtocol,
    st: Up,
    tag: &[u8],
) -> Result<(), Fail> {
    b.clear();
    loop {
        let mut chunk = vec![0u8; cap - b.len()];
        let n = match timeout_at(deadline, up.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => return Err(Fail::Io),
        };
        b.extend_from_slice(&chunk[..n]);
        if b.len() < 4 {
            continue;
        }
        if !b.ends_with(b"\r\n") {
            if b.len() == cap {
                return Err(Fail::Io);
            }
            continue;
        }
        match check(b, protocol, st, tag) {
            Some(true) => return Ok(()),
            Some(false) => return Err(Fail::Reply(b.clone())),
            None => {}
        }
        if b.len() == cap {
            return Err(Fail::Io);
        }
    }
}

/// Whether a complete reply in `p` is a success; None: more must come.
fn check(p: &[u8], protocol: MailProtocol, st: Up, tag: &[u8]) -> Option<bool> {
    match protocol {
        MailProtocol::Pop3 => Some(p.starts_with(b"+OK")),
        MailProtocol::Imap => match st {
            Up::Start => Some(p.starts_with(b"* OK")),
            Up::Login | Up::ImapUser => Some(p[0] == b'+'),
            _ => {
                let mut at = 0;
                // An untagged CAPABILITY before the tagged reply.
                if p.starts_with(b"* ") {
                    at = 2 + p[2..].windows(2).position(|w| w == b"\r\n")? + 2;
                    if p.len() - at < 4 {
                        return None;
                    }
                }
                let rest = &p[at..];
                Some(rest.starts_with(tag) && rest[tag.len()..].starts_with(b"OK"))
            }
        },
        MailProtocol::Smtp => {
            if p[3] == b'-' {
                // A multiline reply: is the last line in?
                let body = &p[..p.len() - 2];
                let last = body.windows(2).rposition(|w| w == b"\r\n").map(|i| i + 2)?;
                if body.len() - last < 4 || body[last + 3] == b'-' {
                    return None;
                }
            }
            let code = &p[..3];
            Some(match st {
                Up::Start => code == b"220",
                Up::Helo | Up::HeloXclient | Up::HeloFrom | Up::HeloAuth | Up::From => {
                    code == b"250"
                }
                Up::Xclient | Up::XclientFrom | Up::XclientHelo | Up::XclientAuth => {
                    code[0] == b'2' && (code[1] == b'2' || code[1] == b'5') && code[2] == b'0'
                }
                Up::AuthPlain => code == b"235",
                Up::To => true,
                _ => false,
            })
        }
    }
}

/// The next line to send the backend and the state its reply is checked
/// in; None: the login is over.
fn next(s: &Session<'_>, st: Up) -> Result<Option<(Vec<u8>, Up)>, ()> {
    let m = s.m;
    let login = &s.login;
    let passwd = s.passwd.as_deref();
    Ok(Some(match (m.protocol, st) {
        (MailProtocol::Pop3, Up::Start) => {
            ([b"USER ".as_slice(), login, b"\r\n"].concat(), Up::User)
        }
        (MailProtocol::Pop3, Up::User) => (
            [b"PASS ".as_slice(), passwd.ok_or(())?, b"\r\n"].concat(),
            Up::Pass,
        ),
        (MailProtocol::Imap, Up::Start) => {
            let mut l = s.tag.clone();
            l.extend_from_slice(format!("LOGIN {{{}}}\r\n", login.len()).as_bytes());
            (l, Up::Login)
        }
        (MailProtocol::Imap, Up::Login) => {
            let mut l = login.clone();
            l.extend_from_slice(format!(" {{{}}}\r\n", passwd.ok_or(())?.len()).as_bytes());
            (l, Up::ImapUser)
        }
        (MailProtocol::Imap, Up::ImapUser) => ([passwd.ok_or(())?, b"\r\n"].concat(), Up::ImapPass),
        (MailProtocol::Smtp, Up::Start) => {
            let verb: &[u8] = if s.esmtp || m.xclient {
                b"EHLO "
            } else {
                b"HELO "
            };
            let to = if m.xclient {
                Up::HeloXclient
            } else {
                after_helo(s, Up::HeloFrom, Up::HeloAuth, Up::Helo)
            };
            ([verb, m.server_name.as_bytes(), b"\r\n"].concat(), to)
        }
        (MailProtocol::Smtp, Up::HeloXclient) => {
            let mut l = b"XCLIENT ADDR=".to_vec();
            let ip = s.peer.ip().to_canonical();
            if ip.is_ipv6() {
                l.extend_from_slice(b"IPV6:");
            }
            l.extend_from_slice(ip.to_string().as_bytes());
            if !login.is_empty() && !m.smtp_auth {
                l.extend_from_slice(b" LOGIN=");
                l.extend_from_slice(&xtext(login));
            }
            l.extend_from_slice(b" NAME=");
            l.extend_from_slice(s.host.as_bytes());
            l.extend_from_slice(b"\r\n");
            let to = if !s.helo.is_empty() {
                Up::XclientHelo
            } else {
                after_helo(s, Up::XclientFrom, Up::XclientAuth, Up::Xclient)
            };
            (l, to)
        }
        (MailProtocol::Smtp, Up::XclientHelo) => {
            let verb: &[u8] = if s.esmtp { b"EHLO " } else { b"HELO " };
            (
                [verb, &s.helo, b"\r\n"].concat(),
                after_helo(s, Up::HeloFrom, Up::HeloAuth, Up::Helo),
            )
        }
        (MailProtocol::Smtp, Up::HeloAuth | Up::XclientAuth) => {
            let plain = [b"\0".as_slice(), login, b"\0", passwd.ok_or(())?].concat();
            let enc = base64::engine::general_purpose::STANDARD.encode(plain);
            (
                [b"AUTH PLAIN ".as_slice(), enc.as_bytes(), b"\r\n"].concat(),
                Up::AuthPlain,
            )
        }
        (MailProtocol::Smtp, Up::HeloFrom | Up::XclientFrom) => {
            ([&s.from[..], b"\r\n"].concat(), Up::From)
        }
        (MailProtocol::Smtp, Up::From) => ([&s.to[..], b"\r\n"].concat(), Up::To),
        _ => return Ok(None),
    }))
}

/// The state after HELO/EHLO: relay MAIL FROM for auth none, else log in
/// with AUTH PLAIN under smtp_auth, else done.
fn after_helo(s: &Session<'_>, from: Up, auth: Up, done: Up) -> Up {
    if s.method == Method::None {
        from
    } else if s.m.smtp_auth {
        auth
    } else {
        done
    }
}

/// Logs in to `addr` for the client and relays the session.
pub(super) async fn run(s: &mut Session<'_>, addr: SocketAddr) {
    let deadline = Instant::now() + s.m.timeout;
    let up = timeout_at(deadline, TcpStream::connect(addr)).await;
    let Ok(Ok(mut up)) = up else {
        let e = s.internal_error();
        s.close_with(e).await;
        return;
    };
    let _ = up.set_nodelay(true);
    if s.m.proxy_protocol {
        let mut h = Vec::new();
        crate::stream::proxy_header(&mut h, s.peer, s.local());
        if timeout_at(deadline, up.write_all(&h)).await.is_err() {
            let e = s.internal_error();
            s.close_with(e).await;
            return;
        }
    }
    let cap = s.m.proxy_buffer;
    let mut b = Vec::with_capacity(cap);
    let mut st = Up::Start;
    loop {
        match response(&mut up, &mut b, cap, deadline, s.m.protocol, st, &s.tag).await {
            Ok(()) => {}
            Err(Fail::Reply(reply)) if s.m.pass_error_message => {
                s.close_with(&reply).await;
                return;
            }
            Err(_) => {
                let e = s.internal_error();
                s.close_with(e).await;
                return;
            }
        }
        let line = match next(s, st) {
            Ok(Some((line, to))) => {
                st = to;
                line
            }
            Ok(None) => break,
            Err(()) => {
                let e = s.internal_error();
                s.close_with(e).await;
                return;
            }
        };
        if !matches!(timeout_at(deadline, up.write_all(&line)).await, Ok(Ok(()))) {
            let e = s.internal_error();
            s.close_with(e).await;
            return;
        }
    }
    // The backend's last reply goes to the client; SMTP that logged in
    // gets nginx's own.
    if s.m.protocol == MailProtocol::Smtp && s.method != Method::None {
        b = b"235 2.0.0 OK\r\n".to_vec();
    }
    let pending = s.buf.data[s.buf.pos..].to_vec();
    let client_cap = s.buf.data.capacity().max(1);
    relay(
        &mut s.conn,
        &mut up,
        b,
        pending,
        client_cap,
        cap,
        s.m.proxy_timeout,
    )
    .await;
}

/// Copies both ways until either side ends or nothing moves for `idle`
/// (nginx proxy_timeout). `to_client` and `to_up` are already due.
async fn relay<C, U>(
    client: &mut C,
    up: &mut U,
    to_client: Vec<u8>,
    to_up: Vec<u8>,
    client_cap: usize,
    up_cap: usize,
    idle: std::time::Duration,
) where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    if timeout(idle, client.write_all(&to_client)).await.is_err() {
        return;
    }
    if timeout(idle, up.write_all(&to_up)).await.is_err() {
        return;
    }
    let mut cb = vec![0u8; client_cap];
    let mut ub = vec![0u8; up_cap];
    loop {
        let moved = timeout(idle, async {
            tokio::select! {
                r = client.read(&mut cb) => match r {
                    Ok(n) if n > 0 => up.write_all(&cb[..n]).await.is_ok(),
                    _ => false,
                },
                r = up.read(&mut ub) => match r {
                    Ok(n) if n > 0 => client.write_all(&ub[..n]).await.is_ok(),
                    _ => false,
                },
            }
        })
        .await;
        if !matches!(moved, Ok(true)) {
            let _ = client.shutdown().await;
            return;
        }
    }
}
