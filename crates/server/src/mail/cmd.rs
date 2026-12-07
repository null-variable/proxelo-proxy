//! The commands before authentication, as nginx's pop3, imap and smtp
//! handlers and ngx_mail_handler.c's SASL helpers.

use base64::Engine as _;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use proxelo_snapshot::{MailProtocol, MailStartTls};

use super::conn::{Method, Rc, Session, State};
use super::parse::Cmd;

/// nginx ngx_decode_base64: padding optional, stray low bits ignored.
const B64: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

fn decode(b: &[u8]) -> Option<Vec<u8>> {
    B64.decode(b).ok()
}

/// What an AUTH line asks for (nginx ngx_mail_auth_parse).
enum Sasl {
    Login,
    LoginUsername,
    Plain,
    CramMd5,
    External,
}

impl Session<'_> {
    /// Runs the parsed command; the flag tells IMAP to tag the reply.
    pub fn command(&mut self) -> (Rc, bool) {
        match self.m.protocol {
            MailProtocol::Pop3 => {
                self.out = b"+OK\r\n".to_vec();
                (self.pop3(), true)
            }
            MailProtocol::Imap => {
                self.out = b"OK completed\r\n".to_vec();
                self.imap()
            }
            MailProtocol::Smtp => {
                self.out = b"250 2.0.0 OK\r\n".to_vec();
                (self.smtp(), true)
            }
        }
    }

    /// The continuation line of an AUTH exchange.
    fn auth_step(&mut self, password: &'static [u8]) -> Rc {
        match self.state {
            State::LoginUsername => {
                let rc = self.login_username(0);
                self.out = password.to_vec();
                self.state = State::LoginPassword;
                rc
            }
            State::LoginPassword => self.login_password(),
            State::Plain => self.plain(0),
            State::CramMd5 => self.cram_md5(),
            State::External => self.external(0),
            State::Start | State::User => unreachable!("not in an AUTH exchange"),
        }
    }

    fn sasl(&self) -> Option<Sasl> {
        if self.starttls_only() {
            return None;
        }
        let a = self.parser.args.len();
        let name = self.arg(0)?.to_ascii_uppercase();
        match (name.as_slice(), a) {
            (b"LOGIN", 1) => Some(Sasl::Login),
            (b"LOGIN", 2) => Some(Sasl::LoginUsername),
            (b"PLAIN", 1 | 2) => Some(Sasl::Plain),
            (b"CRAM-MD5", 1) => Some(Sasl::CramMd5),
            (b"EXTERNAL", 1 | 2) => Some(Sasl::External),
            _ => None,
        }
    }

    /// AUTH/AUTHENTICATE with a mechanism: `prefix` leads the CRAM-MD5
    /// challenge, the rest are the prompts.
    fn auth(
        &mut self,
        prefix: &[u8],
        username: &'static [u8],
        password: &'static [u8],
        next: &'static [u8],
    ) -> Rc {
        let Some(sasl) = self.sasl() else {
            return Rc::Invalid;
        };
        match sasl {
            Sasl::Login => {
                self.out = username.to_vec();
                self.state = State::LoginUsername;
                Rc::Ok
            }
            Sasl::LoginUsername => {
                self.out = password.to_vec();
                self.state = State::LoginPassword;
                self.login_username(1)
            }
            Sasl::Plain if self.parser.args.len() == 2 => self.plain(1),
            Sasl::Plain => {
                self.out = next.to_vec();
                self.state = State::Plain;
                Rc::Ok
            }
            Sasl::CramMd5 => {
                if !self.m.auth.cram_md5 {
                    return Rc::Invalid;
                }
                if self.salt.is_empty() {
                    self.make_salt();
                }
                // The salt without its CRLF, in base64.
                let salt = &self.salt[..self.salt.len() - 2];
                let mut out = prefix.to_vec();
                out.extend_from_slice(
                    base64::engine::general_purpose::STANDARD
                        .encode(salt)
                        .as_bytes(),
                );
                out.extend_from_slice(b"\r\n");
                self.out = out;
                self.state = State::CramMd5;
                Rc::Ok
            }
            // nginx returns the decoded initial response before it checks
            // that EXTERNAL is enabled.
            Sasl::External if self.parser.args.len() == 2 => self.external(1),
            Sasl::External => {
                if !self.m.auth.external {
                    return Rc::Invalid;
                }
                self.out = username.to_vec();
                self.state = State::External;
                Rc::Ok
            }
        }
    }

    /// nginx ngx_mail_auth_plain: "authzid\0login\0password".
    fn plain(&mut self, n: usize) -> Rc {
        let Some(plain) = self.arg(n).and_then(|a| decode(&a)) else {
            return Rc::Invalid;
        };
        let mut parts = plain.splitn(3, |&b| b == 0);
        let (_, Some(login), Some(passwd)) = (parts.next(), parts.next(), parts.next()) else {
            return Rc::Invalid;
        };
        self.login = login.to_vec();
        self.passwd = Some(passwd.to_vec());
        Rc::Done
    }

    fn login_username(&mut self, n: usize) -> Rc {
        let Some(login) = self.arg(n).and_then(|a| decode(&a)) else {
            return Rc::Invalid;
        };
        self.login = login;
        Rc::Ok
    }

    fn login_password(&mut self) -> Rc {
        let Some(passwd) = self.arg(0).and_then(|a| decode(&a)) else {
            return Rc::Invalid;
        };
        self.passwd = Some(passwd);
        Rc::Done
    }

    /// nginx ngx_mail_auth_cram_md5: "login hexdigest", 32 digits.
    fn cram_md5(&mut self) -> Rc {
        let Some(line) = self.arg(0).and_then(|a| decode(&a)) else {
            return Rc::Invalid;
        };
        let Some(sp) = line.iter().position(|&b| b == b' ') else {
            return Rc::Invalid;
        };
        if line.len() - sp - 1 != 32 {
            return Rc::Invalid;
        }
        self.login = line[..sp].to_vec();
        self.passwd = Some(line[sp + 1..].to_vec());
        self.method = Method::CramMd5;
        Rc::Done
    }

    fn external(&mut self, n: usize) -> Rc {
        let Some(login) = self.arg(n).and_then(|a| decode(&a)) else {
            return Rc::Invalid;
        };
        self.login = login;
        self.method = Method::External;
        Rc::Done
    }

    /// STLS/STARTTLS: accepted when the server offers it on plain text.
    fn starttls(&mut self) -> Rc {
        if self.is_tls() || self.m.starttls == MailStartTls::Off {
            return Rc::Invalid;
        }
        self.starttls = true;
        Rc::Ok
    }

    fn capability_reply(&self) -> Vec<u8> {
        let c = &self.m.capabilities;
        if !self.is_tls() {
            match self.m.starttls {
                MailStartTls::On => return c.starttls.to_vec(),
                MailStartTls::Only => return c.starttls_only.to_vec(),
                MailStartTls::Off => {}
            }
        }
        c.plain.to_vec()
    }

    fn pop3(&mut self) -> Rc {
        if !matches!(self.state, State::Start | State::User) {
            return self.auth_step(b"+ UGFzc3dvcmQ6\r\n");
        }
        let user = self.state == State::User;
        let n = self.parser.args.len();
        match self.parser.cmd {
            Some(Cmd::User) if !user => {
                if self.starttls_only() || n != 1 {
                    return Rc::Invalid;
                }
                self.login = self.arg(0).unwrap_or_default();
                self.state = State::User;
                Rc::Ok
            }
            Some(Cmd::Pass) if user => {
                if n != 1 {
                    return Rc::Invalid;
                }
                self.passwd = self.arg(0);
                Rc::Done
            }
            Some(Cmd::Capa) => {
                // After USER, nginx offers no STLS.
                self.out = if user {
                    self.m.capabilities.plain.to_vec()
                } else {
                    self.capability_reply()
                };
                Rc::Ok
            }
            Some(Cmd::Apop) if !user => {
                if self.starttls_only() || n != 2 || !self.m.auth.apop {
                    return Rc::Invalid;
                }
                self.login = self.arg(0).unwrap_or_default();
                self.passwd = self.arg(1);
                self.method = Method::Apop;
                Rc::Done
            }
            Some(Cmd::Auth) if !user => {
                if self.starttls_only() {
                    return Rc::Invalid;
                }
                if n == 0 {
                    self.out = self.m.auth_capability.to_vec();
                    self.parser.restart();
                    return Rc::Ok;
                }
                self.auth(
                    b"+ ",
                    b"+ VXNlcm5hbWU6\r\n",
                    b"+ UGFzc3dvcmQ6\r\n",
                    b"+ \r\n",
                )
            }
            Some(Cmd::Quit) => {
                self.quit = true;
                Rc::Ok
            }
            Some(Cmd::Noop) => Rc::Ok,
            Some(Cmd::Stls) if !user => self.starttls(),
            _ => Rc::Invalid,
        }
    }

    fn imap(&mut self) -> (Rc, bool) {
        if self.in_auth_state() {
            let tagged = self.state != State::LoginUsername;
            return (self.auth_step(b"+ UGFzc3dvcmQ6\r\n"), tagged);
        }
        let rc = match self.parser.cmd {
            Some(Cmd::Login) => {
                let n = self.parser.args.len();
                if self.starttls_only() || n != 2 || self.arg(0).is_none_or(|a| a.is_empty()) {
                    return (Rc::Invalid, true);
                }
                self.login = self.arg(0).unwrap_or_default();
                self.passwd = self.arg(1);
                Rc::Done
            }
            Some(Cmd::Authenticate) => {
                let rc = self.auth(
                    b"+ ",
                    b"+ VXNlcm5hbWU6\r\n",
                    b"+ UGFzc3dvcmQ6\r\n",
                    b"+ \r\n",
                );
                return (rc, rc != Rc::Ok);
            }
            Some(Cmd::Capability) => {
                self.text = self.capability_reply();
                Rc::Ok
            }
            Some(Cmd::Logout) => {
                self.quit = true;
                self.text = b"* BYE\r\n".to_vec();
                Rc::Ok
            }
            Some(Cmd::Noop) => Rc::Ok,
            Some(Cmd::Starttls) => self.starttls(),
            _ => Rc::Invalid,
        };
        (rc, true)
    }

    fn in_auth_state(&self) -> bool {
        !matches!(self.state, State::Start | State::User)
    }

    /// The SMTP command line from its start to the end of its last
    /// argument (nginx's MAIL FROM/RCPT TO text).
    fn command_line(&self) -> Vec<u8> {
        let end = self
            .parser
            .args
            .last()
            .map_or(self.parser.cmd_start, |&(_, b)| b);
        self.buf.data[self.parser.cmd_start..end].to_vec()
    }

    fn smtp(&mut self) -> Rc {
        if self.in_auth_state() {
            return self.auth_step(b"334 UGFzc3dvcmQ6\r\n");
        }
        let n = self.parser.args.len();
        match self.parser.cmd {
            Some(c @ (Cmd::Helo | Cmd::Ehlo)) => {
                if n != 1 {
                    self.out = b"501 5.5.4 Invalid argument\r\n".to_vec();
                    self.parser.restart();
                    return Rc::Ok;
                }
                self.helo = self.arg(0).unwrap_or_default();
                self.from.clear();
                self.to.clear();
                if c == Cmd::Helo {
                    self.out = self.m.helo.to_vec();
                } else {
                    self.esmtp = true;
                    self.out = self.capability_reply();
                }
                Rc::Ok
            }
            Some(Cmd::Auth) => {
                if self.starttls_only() {
                    return Rc::Invalid;
                }
                if n == 0 {
                    self.out = b"501 5.5.4 Invalid argument\r\n".to_vec();
                    self.parser.restart();
                    return Rc::Ok;
                }
                self.auth(
                    b"334 ",
                    b"334 VXNlcm5hbWU6\r\n",
                    b"334 UGFzc3dvcmQ6\r\n",
                    b"334 \r\n",
                )
            }
            Some(Cmd::Quit) => {
                self.quit = true;
                self.out = b"221 2.0.0 Bye\r\n".to_vec();
                Rc::Ok
            }
            Some(Cmd::Mail) => {
                if !self.m.auth.none {
                    self.out = b"530 5.7.1 Authentication required\r\n".to_vec();
                } else if !self.from.is_empty() {
                    self.out = b"503 5.5.1 Bad sequence of commands\r\n".to_vec();
                } else if n == 0 {
                    self.out = b"501 5.5.4 Invalid argument\r\n".to_vec();
                } else {
                    self.from = self.command_line();
                    self.login.clear();
                    self.passwd = None;
                }
                Rc::Ok
            }
            Some(Cmd::Rcpt) => {
                if self.from.is_empty() {
                    self.out = b"503 5.5.1 Bad sequence of commands\r\n".to_vec();
                    return Rc::Ok;
                }
                if n == 0 {
                    self.out = b"501 5.5.4 Invalid argument\r\n".to_vec();
                    return Rc::Ok;
                }
                self.to = self.command_line();
                self.method = Method::None;
                Rc::Done
            }
            Some(Cmd::Rset) => {
                self.from.clear();
                self.to.clear();
                Rc::Ok
            }
            Some(Cmd::Noop) => Rc::Ok,
            Some(Cmd::Starttls) => {
                let rc = self.starttls();
                if rc == Rc::Ok {
                    // RFC 3207: forget what came before STARTTLS.
                    self.helo.clear();
                    self.from.clear();
                    self.to.clear();
                }
                self.out = b"220 2.0.0 Start TLS\r\n".to_vec();
                rc
            }
            _ => Rc::Invalid,
        }
    }
}
