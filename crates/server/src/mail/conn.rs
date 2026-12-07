//! One mail session: TLS, the greeting and the command loop until the
//! client is authenticated.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use openssl::hash::MessageDigest;
use openssl::ssl::{Ssl, SslContext};
use proxelo_snapshot::{Mail, MailProtocol, MailStartTls};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep_until, timeout, timeout_at};
use tokio_openssl::SslStream;

use super::parse::{Buf, Parsed, Parser};
use crate::metrics;
use crate::pp::Header;
use crate::tls::TlsInfo;

/// nginx's POP3 command buffer: no directive sets it.
const POP3_BUFFER: usize = 128;

/// The client connection; `Gone` only while STARTTLS swaps it.
pub(super) enum Conn {
    Tcp(TcpStream),
    Tls(Box<SslStream<TcpStream>>),
    Gone,
}

fn not_connected<T>() -> Poll<io::Result<T>> {
    Poll::Ready(Err(io::ErrorKind::NotConnected.into()))
}

impl AsyncRead for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Conn::Gone => not_connected(),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Conn::Tcp(s) => Pin::new(s).poll_write(cx, b),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, b),
            Conn::Gone => not_connected(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Tcp(s) => Pin::new(s).poll_flush(cx),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Conn::Gone => not_connected(),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Conn::Gone => not_connected(),
        }
    }
}

/// Where an authentication is (nginx mail_state before it is done).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum State {
    Start,
    /// POP3 after USER.
    User,
    LoginUsername,
    LoginPassword,
    Plain,
    CramMd5,
    External,
}

/// nginx s->auth_method; LOGIN reports as plain.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Method {
    #[default]
    Plain,
    Apop,
    CramMd5,
    External,
    None,
}

impl Method {
    pub fn name(self) -> &'static str {
        match self {
            Method::Plain => "plain",
            Method::Apop => "apop",
            Method::CramMd5 => "cram-md5",
            Method::External => "external",
            Method::None => "none",
        }
    }
}

/// What a command handler decided (nginx's rc).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Rc {
    Ok,
    /// Credentials are complete: ask auth_http.
    Done,
    Invalid,
}

pub(super) struct Session<'a> {
    pub m: &'a Mail,
    ctx: Option<SslContext>,
    pub conn: Conn,
    pub peer: SocketAddr,
    pub pp: Option<Header>,
    local: SocketAddr,
    pub buf: Buf,
    cap: usize,
    pub parser: Parser,
    pub state: State,
    pub method: Method,
    pub login: Vec<u8>,
    /// None until a client or auth_http gives one (nginx's NULL passwd).
    pub passwd: Option<Vec<u8>>,
    /// The APOP/CRAM-MD5 challenge, "<...>\r\n".
    pub salt: Vec<u8>,
    pub tls: Option<TlsInfo>,
    /// The client certificate's SHA1, lowercase hex.
    pub fingerprint: String,
    errors: u32,
    pub quit: bool,
    pub attempt: u32,
    /// SMTP: the client's name as nginx's resolver checks it.
    pub host: Box<str>,
    pub helo: Vec<u8>,
    pub from: Vec<u8>,
    pub to: Vec<u8>,
    pub esmtp: bool,
    /// IMAP: the tag of the command, with its trailing space.
    pub tag: Vec<u8>,
    pub out: Vec<u8>,
    /// IMAP: untagged lines before the tagged reply.
    pub text: Vec<u8>,
    /// STARTTLS was accepted: the handshake follows the reply.
    pub starttls: bool,
    /// nginx's client read timer: one deadline until authentication.
    deadline: Instant,
}

impl<'a> Session<'a> {
    pub fn new(
        m: &'a Mail,
        ctx: Option<SslContext>,
        stream: TcpStream,
        peer: SocketAddr,
        local: SocketAddr,
        pp: Option<Header>,
    ) -> Self {
        let cap = match m.protocol {
            MailProtocol::Pop3 => POP3_BUFFER,
            _ => m.client_buffer,
        };
        Self {
            m,
            ctx,
            conn: Conn::Tcp(stream),
            peer,
            pp,
            local,
            buf: Buf {
                data: Vec::with_capacity(cap),
                pos: 0,
            },
            cap,
            parser: Parser::default(),
            state: State::Start,
            method: Method::Plain,
            login: Vec::new(),
            passwd: None,
            salt: Vec::new(),
            tls: None,
            fingerprint: String::new(),
            errors: 0,
            quit: false,
            attempt: 0,
            host: "".into(),
            helo: Vec::new(),
            from: Vec::new(),
            to: Vec::new(),
            esmtp: false,
            tag: Vec::new(),
            out: Vec::new(),
            text: Vec::new(),
            starttls: false,
            deadline: Instant::now() + m.timeout,
        }
    }

    pub fn is_tls(&self) -> bool {
        matches!(self.conn, Conn::Tls(_))
    }

    /// nginx ngx_mail_starttls_only.
    pub fn starttls_only(&self) -> bool {
        !self.is_tls() && self.m.starttls == MailStartTls::Only
    }

    /// The client's local address: the PROXY header's server address
    /// under accept_proxy_protocol is not ours.
    pub fn local(&self) -> SocketAddr {
        self.local
    }

    pub fn restart_timer(&mut self) {
        self.deadline = Instant::now() + self.m.timeout;
    }

    /// Writes `out`, within the client timeout.
    pub async fn send(&mut self) -> Result<(), ()> {
        let out = std::mem::take(&mut self.out);
        if out.is_empty() {
            return Ok(());
        }
        match timeout(self.m.timeout, self.conn.write_all(&out)).await {
            Ok(Ok(())) => Ok(()),
            _ => Err(()),
        }
    }

    /// Sends a final reply and ends the session.
    pub async fn close_with(&mut self, reply: &[u8]) {
        self.out = reply.to_vec();
        let _ = self.send().await;
        let _ = self.conn.shutdown().await;
    }

    pub fn internal_error(&self) -> &'static [u8] {
        match self.m.protocol {
            MailProtocol::Pop3 => b"-ERR internal server error\r\n",
            MailProtocol::Imap => b"* BAD internal server error\r\n",
            MailProtocol::Smtp => b"451 4.3.2 Internal server error\r\n",
        }
    }

    /// Reads more client bytes into the buffer before the deadline; Err
    /// when the client closed, failed or timed out.
    async fn fill(&mut self) -> Result<(), ()> {
        let room = self.cap - self.buf.data.len();
        if room == 0 {
            return Ok(());
        }
        let start = self.buf.data.len();
        self.buf.data.resize(start + room, 0);
        let r = timeout_at(self.deadline, self.conn.read(&mut self.buf.data[start..])).await;
        let n = match r {
            Ok(Ok(n)) if n > 0 => n,
            _ => {
                self.buf.data.truncate(start);
                return Err(());
            }
        };
        self.buf.data.truncate(start + n);
        Ok(())
    }

    /// nginx ngx_mail_read_command: the next complete command line, read
    /// as needed. Err: the client closed, failed or timed out.
    async fn read_command(&mut self) -> Result<Parsed, ()> {
        loop {
            if self.buf.pos < self.buf.data.len() {
                let r = match self.m.protocol {
                    MailProtocol::Pop3 => self.parser.pop3(&mut self.buf),
                    MailProtocol::Imap => self.parser.imap(&mut self.buf),
                    MailProtocol::Smtp => self.parser.smtp(&mut self.buf),
                };
                if self.parser.quit {
                    self.quit = true;
                }
                match r {
                    Parsed::Again if self.buf.data.len() >= self.cap => {
                        // "client sent too long command".
                        self.quit = true;
                        return Ok(Parsed::Invalid);
                    }
                    Parsed::Again => {}
                    Parsed::Invalid => {
                        self.errors += 1;
                        if self.errors >= self.m.max_errors {
                            self.quit = true;
                        }
                        return Ok(Parsed::Invalid);
                    }
                    r => return Ok(r),
                }
            }
            self.fill().await?;
        }
    }

    /// After a reply: the parser waits for the next line, and the buffer
    /// starts over once all of it was used. IMAP keeps it (and the tag)
    /// while a command's continuation lines come.
    fn next_command(&mut self, invalid: bool) {
        if invalid {
            self.parser.restart();
        }
        let keep = self.parser.in_argument();
        let imap_keep = keep && self.m.protocol == MailProtocol::Imap;
        if self.buf.pos == self.buf.data.len() && !imap_keep {
            self.buf.data.clear();
            self.buf.pos = 0;
        }
        self.parser.reset(&self.buf, keep);
        if !keep {
            self.tag.clear();
        }
    }

    pub fn reply(
        &self,
        pop3: &'static [u8],
        imap: &'static [u8],
        smtp: &'static [u8],
    ) -> &'static [u8] {
        match self.m.protocol {
            MailProtocol::Pop3 => pop3,
            MailProtocol::Imap => imap,
            MailProtocol::Smtp => smtp,
        }
    }

    /// The TLS handshake on the connection, then nginx's client
    /// certificate check; Err when the session is over.
    async fn handshake(&mut self) -> Result<(), ()> {
        let Conn::Tcp(tcp) = std::mem::replace(&mut self.conn, Conn::Gone) else {
            return Err(());
        };
        let Some(ctx) = &self.ctx else {
            return Err(());
        };
        let Ok(ssl) = Ssl::new(ctx) else {
            return Err(());
        };
        let Ok(mut tls) = SslStream::new(ssl, tcp) else {
            return Err(());
        };
        if !matches!(
            timeout_at(self.deadline, Pin::new(&mut tls).accept()).await,
            Ok(Ok(()))
        ) {
            metrics::tls_handshake_error();
            return Err(());
        }
        let mode = self
            .m
            .tls
            .as_ref()
            .and_then(|t| t.client_auth.as_ref())
            .map(|c| c.mode);
        let info = TlsInfo::of(tls.ssl(), mode);
        if let Some(cert) = tls.ssl().peer_certificate()
            && let Ok(d) = cert.digest(MessageDigest::sha1())
        {
            self.fingerprint = d.iter().map(|b| format!("{b:02x}")).collect();
        }
        let error = info.client_error();
        self.tls = Some(info);
        self.conn = Conn::Tls(Box::new(tls));
        let reply = match error {
            Some(495) => self.reply(
                b"-ERR SSL certificate error\r\n",
                b"* BYE SSL certificate error\r\n",
                b"421 4.7.1 SSL certificate error\r\n",
            ),
            Some(_) => self.reply(
                b"-ERR No required SSL certificate\r\n",
                b"* BYE No required SSL certificate\r\n",
                b"421 4.7.1 No required SSL certificate\r\n",
            ),
            None => return Ok(()),
        };
        self.close_with(reply).await;
        Err(())
    }

    pub fn arg(&self, i: usize) -> Option<Vec<u8>> {
        self.parser
            .args
            .get(i)
            .map(|&(a, b)| self.buf.data[a..b].to_vec())
    }

    /// nginx ngx_mail_salt: "<random.time@server_name>\r\n".
    pub fn make_salt(&mut self) {
        let mut r = [0u8; 4];
        let _ = openssl::rand::rand_bytes(&mut r);
        let r = u32::from_ne_bytes(r) & 0x7fff_ffff;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.salt = format!("<{r}.{now}@{}>\r\n", self.m.server_name).into_bytes();
    }

    /// The protocol's greeting; Err when the session is over.
    async fn greet(&mut self) -> Result<(), ()> {
        match self.m.protocol {
            MailProtocol::Pop3 => {
                if self.m.auth.apop || self.m.auth.cram_md5 {
                    self.make_salt();
                    self.out = b"+OK POP3 ready ".to_vec();
                    self.out.extend_from_slice(&self.salt);
                } else {
                    self.out = b"+OK POP3 ready\r\n".to_vec();
                }
            }
            MailProtocol::Imap => self.out = b"* OK IMAP4 ready\r\n".to_vec(),
            MailProtocol::Smtp => {
                self.host = super::auth::client_host(self.m, self.peer.ip()).await;
                if let Some(delay) = self.m.greeting_delay {
                    // nginx ngx_mail_smtp_invalid_pipelining: a client that
                    // talks first is refused.
                    let mut scratch = vec![0u8; self.cap.max(1)];
                    tokio::select! {
                        _ = sleep_until(Instant::now() + delay) => {}
                        r = self.conn.read(&mut scratch) => {
                            if matches!(r, Ok(n) if n > 0) {
                                self.close_with(b"503 5.5.0 Improper use of SMTP command pipelining\r\n").await;
                            }
                            return Err(());
                        }
                    }
                }
                self.restart_timer();
                self.out = self.m.greeting.to_vec();
            }
        }
        self.send().await
    }

    /// Inside an AUTH exchange: the lines are its arguments.
    fn in_auth(&self) -> bool {
        !matches!(self.state, State::Start | State::User)
    }

    pub async fn run(mut self) {
        if self.m.ssl && self.handshake().await.is_err() {
            return;
        }
        if self.greet().await.is_err() {
            return;
        }
        loop {
            let continuation = self.in_auth();
            let Ok(r) = self.read_command().await else {
                return;
            };
            if self.m.protocol == MailProtocol::Imap && !continuation && r != Parsed::Next {
                self.tag = self
                    .parser
                    .tag
                    .map(|(a, b)| self.buf.data[a..b].to_vec())
                    .unwrap_or_default();
            }
            self.text.clear();
            let (rc, tagged) = match r {
                Parsed::Next => {
                    self.out = b"+ OK\r\n".to_vec();
                    if self.send().await.is_err() {
                        return;
                    }
                    continue;
                }
                Parsed::Command => self.command(),
                _ => (Rc::Invalid, true),
            };
            match rc {
                Rc::Done => {
                    if !self.authenticate().await {
                        return;
                    }
                    continue;
                }
                Rc::Invalid => {
                    self.state = State::Start;
                    self.out = self
                        .reply(
                            b"-ERR invalid command\r\n",
                            b"BAD invalid command\r\n",
                            b"500 5.5.1 Invalid command\r\n",
                        )
                        .to_vec();
                }
                Rc::Ok => {}
            }
            if self.m.protocol == MailProtocol::Imap && tagged {
                let mut line = std::mem::take(&mut self.text);
                line.extend_from_slice(if self.tag.is_empty() {
                    b"* "
                } else {
                    &self.tag
                });
                line.append(&mut self.out);
                self.out = line;
            }
            self.next_command(rc == Rc::Invalid);
            if self.send().await.is_err() {
                return;
            }
            if self.quit {
                let _ = self.conn.shutdown().await;
                return;
            }
            if self.starttls {
                // nginx drops what came before the handshake.
                self.starttls = false;
                self.buf.data.clear();
                self.buf.pos = 0;
                self.parser.restart();
                self.state = State::Start;
                if self.handshake().await.is_err() {
                    return;
                }
            }
        }
    }

    /// nginx ngx_mail_auth and what follows auth_http's answer. false: the
    /// session is over (relayed, refused or failed).
    async fn authenticate(&mut self) -> bool {
        use super::auth::Verdict;
        self.parser.restart();
        if self.buf.pos == self.buf.data.len() {
            self.buf.data.clear();
            self.buf.pos = 0;
        }
        self.attempt += 1;
        loop {
            match super::auth::ask(self).await {
                Verdict::Backend(addr) => {
                    super::proxy::run(self, addr).await;
                    return false;
                }
                Verdict::Error => {
                    let e = self.internal_error();
                    self.close_with(e).await;
                    return false;
                }
                Verdict::Failed { reply, wait: 0 } => {
                    self.close_with(&reply).await;
                    return false;
                }
                Verdict::Failed { reply, wait } => {
                    tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
                    self.state = State::Start;
                    self.method = Method::Plain;
                    self.tag.clear();
                    self.out = reply;
                    if self.send().await.is_err() {
                        return false;
                    }
                    self.restart_timer();
                    return true;
                }
                Verdict::Wait(n) => tokio::time::sleep(std::time::Duration::from_secs(n)).await,
            }
        }
    }
}
