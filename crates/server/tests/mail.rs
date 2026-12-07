//! nginx mail over real sockets: a fake auth_http and backends stand in
//! for the servers nginx would talk to.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use proxelo_api::snapshot::v1::{self as ir, mail};
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;

fn free_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn start(snap: &ir::Snapshot) {
    proxelo_snapshot::validate(snap).unwrap();
    let rt = Runtime::build(snap).unwrap();
    let server = Server::new(Runtime::empty(), 2);
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let mut listeners = Listeners::new(vec![workers.handle().clone()], false);
    listeners.apply(&server, rt).unwrap();
    std::mem::forget(listeners);
    std::mem::forget(workers);
}

type Log = Arc<Mutex<Vec<String>>>;

/// An auth_http server: user "bad" fails, "wait" fails with Auth-Wait 1,
/// "pass2" gets another password, others go to `backend`. Requests are
/// logged.
fn auth_server(backend: SocketAddr, log: Log) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for c in l.incoming() {
            let mut c = c.unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            while !req.ends_with(b"\r\n\r\n") {
                let n = c.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
            }
            let req = String::from_utf8_lossy(&req).into_owned();
            let user = req
                .lines()
                .find_map(|l| l.strip_prefix("Auth-User: "))
                .unwrap_or("")
                .to_string();
            log.lock().unwrap().push(req);
            let resp = match user.as_str() {
                "bad" => {
                    "HTTP/1.0 200 OK\r\nAuth-Status: Invalid login\r\nAuth-Wait: 0\r\n\r\n".into()
                }
                "wait" => {
                    "HTTP/1.0 200 OK\r\nAuth-Status: Try later\r\nAuth-Wait: 1\r\n\r\n".into()
                }
                _ => {
                    let mut r = format!(
                        "HTTP/1.0 200 OK\r\nAuth-Status: OK\r\nAuth-Server: {}\r\nAuth-Port: {}\r\n",
                        backend.ip(),
                        backend.port()
                    );
                    if user == "pass2" {
                        r.push_str("Auth-Pass: other\r\n");
                    }
                    r + "\r\n"
                }
            };
            c.write_all(resp.as_bytes()).unwrap();
        }
    });
    addr
}

/// A backend that greets, accepts every login line and logs what it got;
/// after the login it echoes lines back prefixed with "echo ".
fn backend(protocol: mail::Protocol, log: Log) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for c in l.incoming() {
            let c = c.unwrap();
            let log = log.clone();
            thread::spawn(move || serve_backend(c, protocol, log));
        }
    });
    addr
}

fn serve_backend(mut c: TcpStream, protocol: mail::Protocol, log: Log) {
    let greeting: &[u8] = match protocol {
        mail::Protocol::Pop3 => b"+OK backend\r\n",
        mail::Protocol::Imap => b"* OK backend\r\n",
        _ => b"220 backend\r\n",
    };
    c.write_all(greeting).unwrap();
    let mut r = BufReader::new(c.try_clone().unwrap());
    let mut logged_in = false;
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        log.lock().unwrap().push(line.clone());
        if logged_in {
            c.write_all(format!("echo {line}").as_bytes()).unwrap();
            continue;
        }
        let reply: String = match protocol {
            mail::Protocol::Pop3 => {
                logged_in = line.starts_with("PASS");
                "+OK\r\n".into()
            }
            mail::Protocol::Imap => {
                if line.contains("LOGIN {") || line.ends_with("}\r\n") {
                    "+ go\r\n".into()
                } else {
                    logged_in = true;
                    let tag = log
                        .lock()
                        .unwrap()
                        .iter()
                        .find_map(|l| l.split_once("LOGIN").map(|(t, _)| t.to_string()))
                        .unwrap_or_default();
                    format!("{tag}OK done\r\n")
                }
            }
            _ => {
                if line.starts_with("EHLO") {
                    "250-backend\r\n250 XCLIENT ADDR LOGIN NAME\r\n".into()
                } else if line.starts_with("AUTH PLAIN") {
                    logged_in = true;
                    "235 ok\r\n".into()
                } else if line.starts_with("XCLIENT") {
                    "220 again\r\n".into()
                } else if line.starts_with("RCPT") {
                    logged_in = true;
                    "250 rcpt\r\n".into()
                } else {
                    "250 ok\r\n".into()
                }
            }
        };
        c.write_all(reply.as_bytes()).unwrap();
    }
}

fn server(addr: SocketAddr, protocol: mail::Protocol, auth: SocketAddr) -> ir::Mail {
    ir::Mail {
        address: addr.to_string(),
        protocol: protocol as i32,
        server_name: "mx.test".into(),
        auth_http: format!("{auth}/auth"),
        timeout_ms: 5000,
        ..Default::default()
    }
}

/// A client that sends lines and reads replies.
struct Client(BufReader<TcpStream>);

impl Client {
    fn new(addr: SocketAddr) -> Self {
        let s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        Client(BufReader::new(s))
    }

    fn line(&mut self) -> String {
        let mut l = String::new();
        self.0.read_line(&mut l).unwrap();
        l
    }

    fn send(&mut self, l: &str) -> String {
        self.0
            .get_mut()
            .write_all(format!("{l}\r\n").as_bytes())
            .unwrap();
        self.line()
    }

    /// The rest until the server closes; a read timeout fails the test.
    fn rest(&mut self) -> String {
        let mut s = String::new();
        self.0.read_to_string(&mut s).expect("the server closes");
        s
    }
}

fn wait_for(log: &Log, n: usize) -> Vec<String> {
    for _ in 0..200 {
        if log.lock().unwrap().len() >= n {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    log.lock().unwrap().clone()
}

/// POP3: USER/PASS goes to auth_http as nginx sends it, the backend gets
/// the login, and the session is relayed after it.
#[test]
fn pop3_login_and_relay() {
    let (alog, blog) = (Log::default(), Log::default());
    let be = backend(mail::Protocol::Pop3, blog.clone());
    let auth = auth_server(be, alog.clone());
    let addr = free_addr();
    start(&ir::Snapshot {
        revision: 1,
        mails: vec![server(addr, mail::Protocol::Pop3, auth)],
        ..Default::default()
    });
    let mut c = Client::new(addr);
    assert_eq!(c.line(), "+OK POP3 ready\r\n");
    assert_eq!(c.send("CAPA"), "+OK Capability list follows\r\n");
    assert_eq!(c.line(), "TOP\r\n");
    assert_eq!(c.line(), "USER\r\n");
    assert_eq!(c.line(), "UIDL\r\n");
    assert_eq!(c.line(), "SASL PLAIN LOGIN\r\n");
    assert_eq!(c.line(), ".\r\n");
    assert_eq!(c.send("PASS early"), "-ERR invalid command\r\n");
    assert_eq!(c.send("USER bob"), "+OK\r\n");
    assert_eq!(c.send("PASS sec ret"), "+OK\r\n");
    assert_eq!(c.send("LIST"), "echo LIST\r\n");
    let a = wait_for(&alog, 1);
    assert_eq!(
        a[0],
        "GET /auth HTTP/1.0\r\nHost: 127.0.0.1\r\nAuth-Method: plain\r\nAuth-User: bob\r\n\
         Auth-Pass: sec%20ret\r\nAuth-Protocol: pop3\r\nAuth-Login-Attempt: 1\r\n\
         Client-IP: 127.0.0.1\r\n\r\n"
    );
    assert_eq!(
        wait_for(&blog, 3),
        ["USER bob\r\n", "PASS sec ret\r\n", "LIST\r\n"]
    );
}

/// AUTH LOGIN takes the username and password lines in turn; auth_http
/// may replace the password; a refusal without Auth-Wait closes.
#[test]
fn pop3_sasl_and_refusal() {
    let (alog, blog) = (Log::default(), Log::default());
    let be = backend(mail::Protocol::Pop3, blog.clone());
    let auth = auth_server(be, alog.clone());
    let addr = free_addr();
    start(&ir::Snapshot {
        revision: 1,
        mails: vec![server(addr, mail::Protocol::Pop3, auth)],
        ..Default::default()
    });
    let mut c = Client::new(addr);
    c.line();
    assert_eq!(c.send("AUTH"), "+OK methods supported:\r\n");
    assert_eq!(c.line(), "PLAIN\r\n");
    assert_eq!(c.line(), "LOGIN\r\n");
    assert_eq!(c.line(), ".\r\n");
    assert_eq!(c.send("AUTH CRAM-MD5"), "-ERR invalid command\r\n");
    assert_eq!(c.send("AUTH LOGIN"), "+ VXNlcm5hbWU6\r\n");
    // "pass2"
    assert_eq!(c.send("cGFzczI="), "+ UGFzc3dvcmQ6\r\n");
    assert_eq!(c.send("eA=="), "+OK\r\n");
    assert_eq!(wait_for(&blog, 2), ["USER pass2\r\n", "PASS other\r\n"]);

    let mut c = Client::new(addr);
    c.line();
    // APOP is not enabled.
    assert_eq!(
        c.send("APOP bob 0123456789abcdef0123456789abcdef"),
        "-ERR invalid command\r\n"
    );
    // "\0bad\0x"
    assert_eq!(c.send("AUTH PLAIN AGJhZAB4"), "-ERR Invalid login\r\n");
    assert_eq!(c.rest(), "");
}

/// IMAP: tagged replies, CAPABILITY's untagged line, AUTHENTICATE LOGIN
/// with the tag kept for the backend's literal LOGIN, and NO for a
/// refusal.
#[test]
fn imap_login() {
    let (alog, blog) = (Log::default(), Log::default());
    let be = backend(mail::Protocol::Imap, blog.clone());
    let auth = auth_server(be, alog.clone());
    let addr = free_addr();
    start(&ir::Snapshot {
        revision: 1,
        mails: vec![server(addr, mail::Protocol::Imap, auth)],
        ..Default::default()
    });
    let mut c = Client::new(addr);
    assert_eq!(c.line(), "* OK IMAP4 ready\r\n");
    assert_eq!(
        c.send("a1 CAPABILITY"),
        "* CAPABILITY IMAP4 IMAP4rev1 UIDPLUS AUTH=PLAIN\r\n"
    );
    assert_eq!(c.line(), "a1 OK completed\r\n");
    assert_eq!(c.send("a2 NOOP"), "a2 OK completed\r\n");
    assert_eq!(c.send("BOGUS"), "* BAD invalid command\r\n");
    assert_eq!(c.send("a3 AUTHENTICATE LOGIN"), "+ VXNlcm5hbWU6\r\n");
    assert_eq!(c.send("Ym9i"), "+ UGFzc3dvcmQ6\r\n");
    assert_eq!(c.send("c2VjcmV0"), "a3 OK done\r\n");
    assert_eq!(
        wait_for(&blog, 3),
        ["a3 LOGIN {3}\r\n", "bob {6}\r\n", "secret\r\n"]
    );
    assert!(wait_for(&alog, 1)[0].contains("Auth-Protocol: imap\r\n"));

    let mut c = Client::new(addr);
    c.line();
    assert_eq!(c.send("b1 LOGIN bad x"), "b1 NO Invalid login\r\n");
    assert_eq!(c.rest(), "");
}

/// SMTP: auth none relays HELO, MAIL FROM and RCPT TO over XCLIENT; the
/// backend's RCPT reply reaches the client.
#[test]
fn smtp_auth_none_xclient() {
    let (alog, blog) = (Log::default(), Log::default());
    let be = backend(mail::Protocol::Smtp, blog.clone());
    let auth = auth_server(be, alog.clone());
    let addr = free_addr();
    let mut m = server(addr, mail::Protocol::Smtp, auth);
    m.auth_methods = vec![
        mail::AuthMethod::Login as i32,
        mail::AuthMethod::Plain as i32,
        mail::AuthMethod::None as i32,
    ];
    start(&ir::Snapshot {
        revision: 1,
        mails: vec![m],
        ..Default::default()
    });
    let mut c = Client::new(addr);
    assert_eq!(c.line(), "220 mx.test ESMTP ready\r\n");
    assert_eq!(c.send("HELO"), "501 5.5.4 Invalid argument\r\n");
    assert_eq!(c.send("EHLO c"), "250-mx.test\r\n");
    assert_eq!(c.line(), "250 AUTH PLAIN LOGIN\r\n");
    assert_eq!(
        c.send("RCPT TO:<x@y>"),
        "503 5.5.1 Bad sequence of commands\r\n"
    );
    assert_eq!(c.send("MAIL FROM:<a@b> SIZE=1"), "250 2.0.0 OK\r\n");
    assert_eq!(c.send("RCPT TO:<c@d>"), "250 rcpt\r\n");
    assert_eq!(c.send("DATA"), "echo DATA\r\n");
    let a = wait_for(&alog, 1);
    assert!(a[0].contains(
        "Auth-Method: none\r\nAuth-User: \r\nAuth-Pass: \r\nAuth-Protocol: smtp\r\n\
         Auth-Login-Attempt: 1\r\nClient-IP: 127.0.0.1\r\nClient-Host: [UNAVAILABLE]\r\n\
         Auth-SMTP-Helo: c\r\nAuth-SMTP-From: MAIL FROM:<a@b> SIZE=1\r\nAuth-SMTP-To: RCPT TO:<c@d>\r\n\r\n"
    ), "{}", a[0]);
    assert_eq!(
        wait_for(&blog, 6),
        [
            "EHLO mx.test\r\n",
            "XCLIENT ADDR=127.0.0.1 NAME=[UNAVAILABLE]\r\n",
            "EHLO c\r\n",
            "MAIL FROM:<a@b> SIZE=1\r\n",
            "RCPT TO:<c@d>\r\n",
            "DATA\r\n"
        ]
    );
}

/// A refusal with Auth-Wait sleeps, then takes commands again; the next
/// try counts as attempt 2. Too many invalid commands close.
#[test]
fn pop3_wait_and_max_errors() {
    let (alog, blog) = (Log::default(), Log::default());
    let be = backend(mail::Protocol::Pop3, blog);
    let auth = auth_server(be, alog.clone());
    let addr = free_addr();
    let mut m = server(addr, mail::Protocol::Pop3, auth);
    m.max_errors = 2;
    start(&ir::Snapshot {
        revision: 1,
        mails: vec![m],
        ..Default::default()
    });
    let mut c = Client::new(addr);
    c.line();
    c.send("USER wait");
    let t = std::time::Instant::now();
    assert_eq!(c.send("PASS x"), "-ERR Try later\r\n");
    assert!(t.elapsed() >= Duration::from_millis(900));
    assert_eq!(c.send("USER wait"), "+OK\r\n");
    assert_eq!(c.send("PASS y"), "-ERR Try later\r\n");
    let a = wait_for(&alog, 2);
    assert!(a[1].contains("Auth-Login-Attempt: 2\r\n"), "{}", a[1]);

    let mut c = Client::new(addr);
    c.line();
    assert_eq!(c.send("XXX"), "-ERR invalid command\r\n");
    assert_eq!(c.send("YYY"), "-ERR invalid command\r\n");
    assert_eq!(c.rest(), "");
}

/// APOP: the greeting carries the salt, which auth_http gets; the
/// password then has to come from auth_http.
#[test]
fn pop3_apop_salt() {
    let (alog, blog) = (Log::default(), Log::default());
    let be = backend(mail::Protocol::Pop3, blog.clone());
    let auth = auth_server(be, alog.clone());
    let addr = free_addr();
    let mut m = server(addr, mail::Protocol::Pop3, auth);
    m.auth_methods = vec![
        mail::AuthMethod::Plain as i32,
        mail::AuthMethod::Apop as i32,
    ];
    start(&ir::Snapshot {
        revision: 1,
        mails: vec![m],
        ..Default::default()
    });
    let mut c = Client::new(addr);
    let g = c.line();
    let salt = g.strip_prefix("+OK POP3 ready ").unwrap();
    assert!(
        salt.starts_with('<') && salt.ends_with("@mx.test>\r\n"),
        "{g}"
    );
    // No Auth-Pass from auth_http: internal error.
    assert_eq!(
        c.send("APOP bob 0123456789abcdef0123456789abcdef"),
        "-ERR internal server error\r\n"
    );
    let a = wait_for(&alog, 1);
    assert!(
        a[0].contains(&format!("Auth-Method: apop\r\nAuth-User: bob\r\nAuth-Pass: 0123456789abcdef0123456789abcdef\r\nAuth-Salt: {salt}Auth-Protocol: pop3\r\n")),
        "{}",
        a[0]
    );

    let mut c = Client::new(addr);
    c.line();
    assert_eq!(
        c.send("APOP pass2 0123456789abcdef0123456789abcdef"),
        "+OK\r\n"
    );
    assert_eq!(wait_for(&blog, 2), ["USER pass2\r\n", "PASS other\r\n"]);
}

/// smtp_auth logs in to the backend with AUTH PLAIN and answers the
/// client with nginx's own 235; XCLIENT then carries no LOGIN.
#[test]
fn smtp_auth_to_backend() {
    let (alog, blog) = (Log::default(), Log::default());
    let be = backend(mail::Protocol::Smtp, blog.clone());
    let auth = auth_server(be, alog);
    let addr = free_addr();
    let mut m = server(addr, mail::Protocol::Smtp, auth);
    m.smtp_auth = true;
    start(&ir::Snapshot {
        revision: 1,
        mails: vec![m],
        ..Default::default()
    });
    let mut c = Client::new(addr);
    c.line();
    assert_eq!(
        c.send("MAIL FROM:<a@b>"),
        "530 5.7.1 Authentication required\r\n"
    );
    assert_eq!(c.send("AUTH LOGIN"), "334 VXNlcm5hbWU6\r\n");
    assert_eq!(c.send("Ym9i"), "334 UGFzc3dvcmQ6\r\n");
    assert_eq!(c.send("c2VjcmV0"), "235 2.0.0 OK\r\n");
    assert_eq!(c.send("NOOP"), "echo NOOP\r\n");
    assert_eq!(
        wait_for(&blog, 3),
        [
            "EHLO mx.test\r\n",
            "XCLIENT ADDR=127.0.0.1 NAME=[UNAVAILABLE]\r\n",
            "AUTH PLAIN AGJvYgBzZWNyZXQ=\r\n",
            "NOOP\r\n"
        ]
    );
}

/// smtp_greeting_delay refuses a client that talks before the greeting.
#[test]
fn smtp_greeting_delay() {
    let auth = auth_server(free_addr(), Log::default());
    let addr = free_addr();
    let mut m = server(addr, mail::Protocol::Smtp, auth);
    m.greeting_delay_ms = 300;
    start(&ir::Snapshot {
        revision: 1,
        mails: vec![m],
        ..Default::default()
    });
    let mut c = Client::new(addr);
    c.0.get_mut().write_all(b"EHLO early\r\n").unwrap();
    assert_eq!(
        c.rest(),
        "503 5.5.0 Improper use of SMTP command pipelining\r\n"
    );

    let mut c = Client::new(addr);
    let t = std::time::Instant::now();
    assert_eq!(c.line(), "220 mx.test ESMTP ready\r\n");
    assert!(t.elapsed() >= Duration::from_millis(250));
}

/// A backend that refuses the login: its reply goes to the client with
/// proxy_pass_error_message, else an internal error does.
#[test]
fn pass_error_message() {
    let up = TcpListener::bind("127.0.0.1:0").unwrap();
    let be = up.local_addr().unwrap();
    thread::spawn(move || {
        for c in up.incoming() {
            let mut c = c.unwrap();
            c.write_all(b"+OK hi\r\n").unwrap();
            let mut b = [0u8; 256];
            let _ = c.read(&mut b);
            c.write_all(b"-ERR no such user\r\n").unwrap();
        }
    });
    let auth = auth_server(be, Log::default());
    let (on, off) = (free_addr(), free_addr());
    let mut a = server(on, mail::Protocol::Pop3, auth);
    a.pass_error_message = true;
    start(&ir::Snapshot {
        revision: 1,
        mails: vec![a, server(off, mail::Protocol::Pop3, auth)],
        ..Default::default()
    });
    for (addr, want) in [
        (on, "-ERR no such user\r\n"),
        (off, "-ERR internal server error\r\n"),
    ] {
        let mut c = Client::new(addr);
        c.line();
        c.send("USER bob");
        assert_eq!(c.send("PASS x"), want);
        assert_eq!(c.rest(), "");
    }
}

/// STARTTLS: offered on plain text, required with starttls only, and the
/// session goes on over TLS where auth_http hears about it.
#[test]
fn imap_starttls() {
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
    let (alog, blog) = (Log::default(), Log::default());
    let be = backend(mail::Protocol::Imap, blog);
    let auth = auth_server(be, alog.clone());
    let addr = free_addr();
    let mut m = server(addr, mail::Protocol::Imap, auth);
    m.starttls = mail::StartTls::Only as i32;
    m.tls = Some(ir::ListenerTls {
        default_certificate: Some(0),
        ..Default::default()
    });
    start(&ir::Snapshot {
        revision: 1,
        certificates: vec![ir::Certificate {
            id: "c".into(),
            chain_pem: include_str!("data/example.com.crt").into(),
            key_pem: include_str!("data/example.com.key").into(),
            ..Default::default()
        }],
        mails: vec![m],
        ..Default::default()
    });
    let mut c = Client::new(addr);
    c.line();
    assert_eq!(
        c.send("a1 CAPABILITY"),
        "* CAPABILITY IMAP4 IMAP4rev1 UIDPLUS STARTTLS LOGINDISABLED\r\n"
    );
    c.line();
    assert_eq!(c.send("a2 LOGIN bob x"), "a2 BAD invalid command\r\n");
    assert_eq!(c.send("a3 STARTTLS"), "a3 OK completed\r\n");
    let mut conn = SslConnector::builder(SslMethod::tls_client()).unwrap();
    conn.set_verify(SslVerifyMode::NONE);
    let conn = conn.build();
    let tcp = c.0.into_inner();
    let mut tls = BufReader::new(conn.connect("example.com", tcp).unwrap());
    tls.get_mut().write_all(b"a4 CAPABILITY\r\n").unwrap();
    let mut l = String::new();
    tls.read_line(&mut l).unwrap();
    assert_eq!(l, "* CAPABILITY IMAP4 IMAP4rev1 UIDPLUS AUTH=PLAIN\r\n");
    l.clear();
    tls.read_line(&mut l).unwrap();
    assert_eq!(l, "a4 OK completed\r\n");
    tls.get_mut().write_all(b"a5 LOGIN bob x\r\n").unwrap();
    l.clear();
    tls.read_line(&mut l).unwrap();
    assert_eq!(l, "a5 OK done\r\n");
    let a = wait_for(&alog, 1);
    assert!(
        a[0].contains("Auth-SSL: on\r\nAuth-SSL-Protocol: TLSv1.3\r\n"),
        "{}",
        a[0]
    );
}

/// CRAM-MD5: the challenge is the base64 salt, the answer "login digest"
/// with 32 digits; auth_http gets the salt and the digest. Without
/// xclient the backend is greeted with HELO; a backend that does not
/// greet with "* OK" fails the login.
#[test]
fn cram_md5_and_helo() {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let (alog, blog) = (Log::default(), Log::default());
    let be = backend(mail::Protocol::Smtp, blog.clone());
    let auth = auth_server(be, alog.clone());
    let addr = free_addr();
    let mut m = server(addr, mail::Protocol::Smtp, auth);
    m.auth_methods = vec![mail::AuthMethod::CramMd5 as i32];
    m.no_xclient = true;
    start(&ir::Snapshot {
        revision: 1,
        mails: vec![m],
        ..Default::default()
    });
    let mut c = Client::new(addr);
    c.line();
    let ch = c.send("AUTH CRAM-MD5");
    let salt = b64
        .decode(ch.strip_prefix("334 ").unwrap().trim_end())
        .unwrap();
    let salt = String::from_utf8(salt).unwrap();
    assert!(
        salt.starts_with('<') && salt.ends_with("@mx.test>"),
        "{salt}"
    );
    let short = b64.encode(format!("bob {}", "a".repeat(31)));
    assert_eq!(c.send(&short), "500 5.5.1 Invalid command\r\n");
    let ch = c.send("AUTH CRAM-MD5");
    assert!(ch.starts_with("334 "));
    let digest = "0123456789abcdef0123456789abcdef";
    // auth_http gives no password, which SMTP does not need.
    assert_eq!(
        c.send(&b64.encode(format!("bob {digest}"))),
        "235 2.0.0 OK\r\n"
    );
    let a = wait_for(&alog, 1);
    assert!(
        a[0].contains(&format!("Auth-Method: cram-md5\r\nAuth-User: bob\r\nAuth-Pass: {digest}\r\nAuth-Salt: {salt}\r\n")),
        "{}",
        a[0]
    );
    assert_eq!(wait_for(&blog, 1), ["HELO mx.test\r\n"]);

    // An IMAP backend greeting with something else.
    let up = TcpListener::bind("127.0.0.1:0").unwrap();
    let bad = up.local_addr().unwrap();
    thread::spawn(move || {
        for c in up.incoming() {
            let mut c = c.unwrap();
            c.write_all(b"* BYE busy\r\n").unwrap();
            thread::sleep(Duration::from_millis(500));
        }
    });
    let auth = auth_server(bad, Log::default());
    let addr = free_addr();
    let mut m = server(addr, mail::Protocol::Imap, auth);
    m.pass_error_message = true;
    start(&ir::Snapshot {
        revision: 1,
        mails: vec![m],
        ..Default::default()
    });
    let mut c = Client::new(addr);
    c.line();
    assert_eq!(c.send("a LOGIN bob x"), "* BYE busy\r\n");
}
