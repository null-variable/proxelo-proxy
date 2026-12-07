//! Mail command parsers, ported from nginx's ngx_mail_parse.c state machines
//! so that what a client may send, and what is refused, matches nginx.

/// A parser's verdict on the buffered bytes.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Parsed {
    /// A whole command; the parser consumed it.
    Command,
    /// Need more bytes.
    Again,
    /// IMAP: a synchronizing literal; answer "+ OK" and read on.
    Next,
    /// A command nginx refuses; it was skipped up to its LF. `quit` is set
    /// when a refused IMAP command ended in a non-synchronizing literal.
    Invalid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cmd {
    None,
    // POP3
    User,
    Pass,
    Apop,
    Quit,
    Capa,
    Auth,
    Noop,
    Stls,
    // IMAP
    Login,
    Logout,
    Capability,
    Authenticate,
    Starttls,
    // SMTP
    Helo,
    Ehlo,
    Mail,
    Rcpt,
    Rset,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum St {
    #[default]
    Start,
    Tag,
    Command,
    Invalid,
    SpacesBeforeCommand,
    SpacesBeforeArgument,
    Argument,
    Backslash,
    Literal,
    NoSyncLiteral,
    StartLiteral,
    LiteralArgument,
    EndLiteral,
    AlmostDone,
}

/// The state nginx keeps across reads (s->state and friends), plus the
/// parsed command. Arguments are byte ranges into the buffer, backslash
/// escapes already removed in place.
#[derive(Debug, Default)]
pub(crate) struct Parser {
    st: St,
    pub cmd: Option<Cmd>,
    /// Start of the command name, for SMTP MAIL/RCPT that keep the line.
    pub cmd_start: usize,
    pub args: Vec<(usize, usize)>,
    arg_start: usize,
    /// IMAP: the tag with its trailing space, when this line had one.
    pub tag: Option<(usize, usize)>,
    tag_start: usize,
    quoted: bool,
    backslash: bool,
    no_sync: bool,
    literal_len: usize,
    /// Set by an invalid IMAP command ending in a non-synchronizing literal.
    pub quit: bool,
}

/// The buffered client bytes a parser reads: `buf[pos..]` is unread.
pub(crate) struct Buf {
    pub data: Vec<u8>,
    pub pos: usize,
}

impl Parser {
    /// After a command: the next starts from scratch, unless it was an
    /// AUTH/AUTHENTICATE whose continuation lines come as bare arguments
    /// (nginx leaves the state at sw_argument for them). The command stays,
    /// as nginx's s->command does, so each continuation line keeps the next
    /// one an argument too.
    pub fn reset(&mut self, b: &Buf, keep_argument: bool) {
        self.args.clear();
        if keep_argument {
            self.st = St::Argument;
            self.arg_start = b.pos;
        } else {
            self.st = St::Start;
        }
    }

    /// The command line was refused: nginx resets s->state to 0.
    pub fn restart(&mut self) {
        self.st = St::Start;
        self.args.clear();
    }

    pub fn in_argument(&self) -> bool {
        self.st == St::Argument
    }

    fn invalid(&mut self, b: &mut Buf, mut p: usize, imap: bool) -> Parsed {
        self.st = St::Invalid;
        self.quoted = false;
        self.backslash = false;
        self.no_sync = false;
        self.literal_len = 0;
        while p < b.data.len() {
            if b.data[p] == b'\n' {
                self.st = St::Start;
                b.pos = p + 1;
                if imap && p > 4 {
                    let mut q = p - 1;
                    if b.data[q] == b'\r' {
                        q -= 1;
                    }
                    if b.data[q] == b'}' && b.data[q - 1] == b'+' {
                        self.quit = true;
                    }
                }
                return Parsed::Invalid;
            }
            p += 1;
        }
        b.pos = p;
        Parsed::Again
    }

    fn push_arg(&mut self, b: &mut Buf, end: usize) {
        let start = self.arg_start;
        let mut len = end - start;
        if self.backslash {
            let mut dst = start;
            let mut src = start;
            while src < end {
                let mut c = b.data[src];
                src += 1;
                if c == b'\\' && src < end {
                    c = b.data[src];
                    src += 1;
                }
                b.data[dst] = c;
                dst += 1;
            }
            len = dst - start;
            self.backslash = false;
        }
        self.args.push((start, start + len));
    }

    /// nginx ngx_mail_pop3_parse_command.
    pub fn pop3(&mut self, b: &mut Buf) -> Parsed {
        let mut p = b.pos;
        while p < b.data.len() {
            let ch = b.data[p];
            match self.st {
                St::Start | St::Command => {
                    if self.st == St::Start {
                        self.cmd_start = p;
                        self.st = St::Command;
                    }
                    if ch == b' ' || ch == b'\r' || ch == b'\n' {
                        let name = &b.data[self.cmd_start..p];
                        let cmd = if name.len() == 4 {
                            match name.to_ascii_uppercase().as_slice() {
                                b"USER" => Cmd::User,
                                b"PASS" => Cmd::Pass,
                                b"APOP" => Cmd::Apop,
                                b"QUIT" => Cmd::Quit,
                                b"CAPA" => Cmd::Capa,
                                b"AUTH" => Cmd::Auth,
                                b"NOOP" => Cmd::Noop,
                                b"STLS" => Cmd::Stls,
                                _ => return self.invalid(b, p, false),
                            }
                        } else {
                            return self.invalid(b, p, false);
                        };
                        self.cmd = Some(cmd);
                        match ch {
                            b' ' => self.st = St::SpacesBeforeArgument,
                            b'\r' => self.st = St::AlmostDone,
                            _ => return self.done(b, p, Cmd::Auth),
                        }
                    } else if !ch.is_ascii_alphabetic() {
                        return self.invalid(b, p, false);
                    }
                }
                St::Invalid => return self.invalid(b, p, false),
                St::SpacesBeforeArgument => match ch {
                    b' ' => {}
                    b'\r' => self.st = St::AlmostDone,
                    b'\n' => return self.done(b, p, Cmd::Auth),
                    _ if self.args.len() <= 2 => {
                        self.st = St::Argument;
                        self.arg_start = p;
                    }
                    _ => return self.invalid(b, p, false),
                },
                St::Argument => match ch {
                    b' ' if matches!(self.cmd, Some(Cmd::User | Cmd::Pass)) => {}
                    b' ' | b'\r' | b'\n' => {
                        self.push_arg(b, p);
                        match ch {
                            b' ' => self.st = St::SpacesBeforeArgument,
                            b'\r' => self.st = St::AlmostDone,
                            _ => return self.done(b, p, Cmd::Auth),
                        }
                    }
                    _ => {}
                },
                St::AlmostDone => {
                    if ch == b'\n' {
                        return self.done(b, p, Cmd::Auth);
                    }
                    return self.invalid(b, p, false);
                }
                _ => unreachable!("not a POP3 state"),
            }
            p += 1;
        }
        b.pos = p;
        Parsed::Again
    }

    /// The command line ended at `p`; `auth` keeps the next line as an
    /// argument of it.
    fn done(&mut self, b: &mut Buf, p: usize, auth: Cmd) -> Parsed {
        b.pos = p + 1;
        self.st = if self.cmd == Some(auth) {
            St::Argument
        } else {
            St::Start
        };
        if self.st == St::Argument {
            self.arg_start = b.pos;
        }
        Parsed::Command
    }

    /// nginx ngx_mail_imap_parse_command.
    pub fn imap(&mut self, b: &mut Buf) -> Parsed {
        let mut p = b.pos;
        while p < b.data.len() {
            let ch = b.data[p];
            match self.st {
                St::Start | St::Tag => {
                    if self.st == St::Start {
                        self.tag_start = p;
                        self.tag = None;
                        self.st = St::Tag;
                    }
                    match ch {
                        b' ' => {
                            self.tag = Some((self.tag_start, p + 1));
                            self.st = St::SpacesBeforeCommand;
                        }
                        b'\r' | b'\n' => return self.invalid(b, p, true),
                        _ => {
                            if !(ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'.' | b'_'))
                                || p - self.tag_start > 31
                            {
                                return self.invalid(b, p, true);
                            }
                        }
                    }
                }
                St::Invalid => return self.invalid(b, p, true),
                St::SpacesBeforeCommand => match ch {
                    b' ' => {}
                    b'\r' | b'\n' => return self.invalid(b, p, true),
                    _ => {
                        self.cmd_start = p;
                        self.st = St::Command;
                    }
                },
                St::Command => {
                    if ch == b' ' || ch == b'\r' || ch == b'\n' {
                        let name = b.data[self.cmd_start..p].to_ascii_uppercase();
                        let cmd = match name.as_slice() {
                            b"NOOP" => Cmd::Noop,
                            b"LOGIN" => Cmd::Login,
                            b"LOGOUT" => Cmd::Logout,
                            b"STARTTLS" => Cmd::Starttls,
                            b"CAPABILITY" => Cmd::Capability,
                            b"AUTHENTICATE" => Cmd::Authenticate,
                            _ => return self.invalid(b, p, true),
                        };
                        self.cmd = Some(cmd);
                        match ch {
                            b' ' => self.st = St::SpacesBeforeArgument,
                            b'\r' => self.st = St::AlmostDone,
                            _ => return self.done(b, p, Cmd::Authenticate),
                        }
                    } else if !ch.is_ascii_alphabetic() {
                        return self.invalid(b, p, true);
                    }
                }
                St::SpacesBeforeArgument => match ch {
                    b' ' => {}
                    b'\r' => self.st = St::AlmostDone,
                    b'\n' => return self.done(b, p, Cmd::Authenticate),
                    b'"' if self.args.len() <= 2 => {
                        self.quoted = true;
                        self.arg_start = p + 1;
                        self.st = St::Argument;
                    }
                    b'{' if self.args.len() <= 2 => self.st = St::Literal,
                    b'"' | b'{' => return self.invalid(b, p, true),
                    _ if self.args.len() <= 2 => {
                        self.arg_start = p;
                        self.st = St::Argument;
                    }
                    _ => return self.invalid(b, p, true),
                },
                St::Argument => {
                    if !(ch == b' ' && self.quoted) {
                        match ch {
                            b'"' if !self.quoted => {}
                            b'"' | b' ' | b'\r' | b'\n' => {
                                if ch == b'"' {
                                    self.quoted = false;
                                }
                                self.push_arg(b, p);
                                match ch {
                                    b'"' | b' ' => self.st = St::SpacesBeforeArgument,
                                    b'\r' => self.st = St::AlmostDone,
                                    _ => return self.done(b, p, Cmd::Authenticate),
                                }
                            }
                            b'\\' if self.quoted => {
                                self.backslash = true;
                                self.st = St::Backslash;
                            }
                            _ => {}
                        }
                    }
                }
                St::Backslash => match ch {
                    b'\r' | b'\n' => return self.invalid(b, p, true),
                    _ => self.st = St::Argument,
                },
                St::Literal => {
                    if self.literal_len > usize::MAX / 10 {
                        return self.invalid(b, p, true);
                    }
                    match ch {
                        b'0'..=b'9' => {
                            self.literal_len = self.literal_len * 10 + usize::from(ch - b'0')
                        }
                        b'}' => self.st = St::StartLiteral,
                        b'+' => self.st = St::NoSyncLiteral,
                        _ => return self.invalid(b, p, true),
                    }
                }
                St::NoSyncLiteral => {
                    if ch != b'}' {
                        return self.invalid(b, p, true);
                    }
                    self.no_sync = true;
                    self.st = St::StartLiteral;
                }
                St::StartLiteral => match ch {
                    b'\r' => {}
                    b'\n' => {
                        b.pos = p + 1;
                        self.arg_start = p + 1;
                        self.st = St::LiteralArgument;
                        if !self.no_sync {
                            return Parsed::Next;
                        }
                        self.no_sync = false;
                    }
                    _ => return self.invalid(b, p, true),
                },
                St::LiteralArgument => {
                    if self.literal_len != 0 {
                        self.literal_len -= 1;
                    }
                    if self.literal_len == 0 {
                        self.args.push((self.arg_start, p + 1));
                        self.st = St::EndLiteral;
                    }
                }
                St::EndLiteral => match ch {
                    b' ' => self.st = St::SpacesBeforeArgument,
                    b'\r' => self.st = St::AlmostDone,
                    b'\n' => return self.done(b, p, Cmd::Authenticate),
                    _ => return self.invalid(b, p, true),
                },
                St::AlmostDone => {
                    if ch == b'\n' {
                        return self.done(b, p, Cmd::Authenticate);
                    }
                    return self.invalid(b, p, true);
                }
            }
            p += 1;
        }
        b.pos = p;
        Parsed::Again
    }

    /// nginx ngx_mail_smtp_parse_command.
    pub fn smtp(&mut self, b: &mut Buf) -> Parsed {
        let mut p = b.pos;
        while p < b.data.len() {
            let ch = b.data[p];
            match self.st {
                St::Start | St::Command => {
                    if self.st == St::Start {
                        self.cmd_start = p;
                        self.st = St::Command;
                    }
                    if ch == b' ' || ch == b'\r' || ch == b'\n' {
                        let name = &b.data[self.cmd_start..p];
                        let cmd = if name.len() == 4 {
                            match name.to_ascii_uppercase().as_slice() {
                                b"HELO" => Cmd::Helo,
                                b"EHLO" => Cmd::Ehlo,
                                b"QUIT" => Cmd::Quit,
                                b"AUTH" => Cmd::Auth,
                                b"NOOP" => Cmd::Noop,
                                b"MAIL" => Cmd::Mail,
                                b"RSET" => Cmd::Rset,
                                b"RCPT" => Cmd::Rcpt,
                                b"VRFY" | b"EXPN" | b"HELP" => Cmd::None,
                                _ => return self.invalid(b, p, false),
                            }
                        } else if name.eq_ignore_ascii_case(b"STARTTLS") {
                            Cmd::Starttls
                        } else {
                            return self.invalid(b, p, false);
                        };
                        self.cmd = Some(cmd);
                        match ch {
                            b' ' => self.st = St::SpacesBeforeArgument,
                            b'\r' => self.st = St::AlmostDone,
                            _ => return self.done(b, p, Cmd::Auth),
                        }
                    } else if !ch.is_ascii_alphabetic() {
                        return self.invalid(b, p, false);
                    }
                }
                St::Invalid => return self.invalid(b, p, false),
                St::SpacesBeforeArgument => match ch {
                    b' ' => {}
                    b'\r' => self.st = St::AlmostDone,
                    b'\n' => return self.done(b, p, Cmd::Auth),
                    _ if self.args.len() <= 10 => {
                        self.st = St::Argument;
                        self.arg_start = p;
                    }
                    _ => return self.invalid(b, p, false),
                },
                St::Argument => match ch {
                    b' ' | b'\r' | b'\n' => {
                        self.push_arg(b, p);
                        match ch {
                            b' ' => self.st = St::SpacesBeforeArgument,
                            b'\r' => self.st = St::AlmostDone,
                            _ => return self.done(b, p, Cmd::Auth),
                        }
                    }
                    _ => {}
                },
                St::AlmostDone => {
                    if ch == b'\n' {
                        return self.done(b, p, Cmd::Auth);
                    }
                    return self.invalid(b, p, false);
                }
                _ => unreachable!("not an SMTP state"),
            }
            p += 1;
        }
        b.pos = p;
        Parsed::Again
    }
}
