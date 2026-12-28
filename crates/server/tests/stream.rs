//! nginx stream over real sockets: return, set, pass, proxy_bind,
//! proxy_upload_rate and proxy_download_rate, proxy_requests and
//! proxy_half_close.

mod common;

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use proxelo_api::snapshot::v1::{
    self as ir, Action, HostMatch, Listener, PathMatch, Route, Site, Target, Upstream, action,
    host_match, path_match,
};
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;

fn free_udp() -> SocketAddr {
    UdpSocket::bind("127.0.0.1:0")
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

fn upstream(addr: SocketAddr) -> Upstream {
    Upstream {
        targets: vec![Target {
            address: addr.to_string(),
            weight: 1,
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn stream(addr: SocketAddr) -> ir::Stream {
    ir::Stream {
        address: addr.to_string(),
        routes: vec![ir::StreamRoute {
            upstream: 0,
            ..Default::default()
        }],
        timeout_ms: 5000,
        ..Default::default()
    }
}

fn client(addr: SocketAddr) -> TcpStream {
    let s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s
}

fn read_all(s: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

/// A TCP backend that writes `answer(peer, request)` once the client has
/// sent its whole request (read to EOF), then closes.
fn backend(answer: fn(SocketAddr, &[u8]) -> Vec<u8>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            thread::spawn(move || {
                let peer = s.peer_addr().unwrap();
                let mut req = Vec::new();
                let _ = s.read_to_end(&mut req);
                let _ = s.write_all(&answer(peer, &req));
            });
        }
    });
    addr
}

/// return sends its expansion and closes; set runs before it; an empty
/// expansion closes at once.
#[test]
fn return_and_set() {
    let addr = common::free_addr();
    let empty = common::free_addr();
    let udp = free_udp();
    let mut snap = ir::Snapshot {
        revision: 1,
        variables: vec!["greeting".into()],
        ..Default::default()
    };
    let with_return = |a: SocketAddr, text: &str| ir::Stream {
        address: a.to_string(),
        sets: vec![ir::RewriteSet {
            name: "greeting".into(),
            value: "hello $remote_addr".into(),
        }],
        return_text: Some(text.into()),
        ..Default::default()
    };
    snap.streams = vec![
        with_return(addr, "$greeting\n"),
        with_return(empty, ""),
        ir::Stream {
            udp: true,
            ..with_return(udp, "dgram $greeting")
        },
    ];
    start(&snap);
    assert_eq!(read_all(&mut client(addr)), "hello 127.0.0.1\n");
    let started = Instant::now();
    assert_eq!(read_all(&mut client(empty)), "");
    assert!(started.elapsed() < Duration::from_secs(2));

    let c = UdpSocket::bind("127.0.0.1:0").unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.send_to(b"x", udp).unwrap();
    let mut buf = [0u8; 64];
    let n = c.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"dgram hello 127.0.0.1");
}

/// A set variable no set step names is refused; return with pass, and
/// pass on UDP, are refused.
#[test]
fn stream_validation() {
    let base = || ir::Snapshot {
        revision: 1,
        variables: vec!["v".into()],
        ..Default::default()
    };
    let mut snap = base();
    snap.streams = vec![ir::Stream {
        address: common::free_addr().to_string(),
        sets: vec![ir::RewriteSet {
            name: "nope".into(),
            value: "x".into(),
        }],
        return_text: Some(String::new()),
        ..Default::default()
    }];
    proxelo_snapshot::validate(&snap).unwrap();
    let err = Runtime::build(&snap).unwrap_err().to_string();
    assert!(err.contains("streams[0].sets[0].name"), "{err}");

    let mut snap = base();
    snap.streams = vec![ir::Stream {
        address: common::free_addr().to_string(),
        return_text: Some(String::new()),
        pass: "127.0.0.1:1".into(),
        ..Default::default()
    }];
    let err = proxelo_snapshot::validate(&snap).unwrap_err().to_string();
    assert!(err.contains("streams[0].pass"), "{err}");

    let mut snap = base();
    snap.streams = vec![ir::Stream {
        address: common::free_addr().to_string(),
        udp: true,
        pass: "127.0.0.1:1".into(),
        ..Default::default()
    }];
    let err = proxelo_snapshot::validate(&snap).unwrap_err().to_string();
    assert!(err.contains("is only for TCP"), "{err}");

    let mut snap = base();
    snap.streams = vec![ir::Stream {
        address: common::free_addr().to_string(),
        ..Default::default()
    }];
    let err = proxelo_snapshot::validate(&snap).unwrap_err().to_string();
    assert!(err.contains("streams[0].routes"), "{err}");
}

/// pass hands the connection to another stream or to an HTTP listener,
/// by exact address or a wildcard one's port; the target sees the pass
/// address as its local address.
#[test]
fn pass_to_stream_and_http() {
    let front = common::free_addr();
    let to_http = common::free_addr();
    let to_wild = common::free_addr();
    let to_none = common::free_addr();
    let looped = common::free_addr();
    let inner = common::free_addr();
    let http = common::free_addr();
    let wild_port = common::free_addr().port();
    let mut snap = ir::Snapshot {
        revision: 1,
        ..Default::default()
    };
    let pass = |from: SocketAddr, to: String| ir::Stream {
        address: from.to_string(),
        pass: to,
        ..Default::default()
    };
    snap.streams = vec![
        pass(front, inner.to_string()),
        pass(to_http, http.to_string()),
        pass(to_wild, format!("127.0.0.1:{wild_port}")),
        pass(to_none, "127.0.0.1:1".into()),
        pass(looped, looped.to_string()),
        ir::Stream {
            address: inner.to_string(),
            return_text: Some("inner $server_addr:$server_port\n".into()),
            ..Default::default()
        },
        ir::Stream {
            address: format!("0.0.0.0:{wild_port}"),
            return_text: Some("wild $server_addr:$server_port\n".into()),
            ..Default::default()
        },
    ];
    snap.listeners = vec![Listener {
        address: http.to_string(),
        ..Default::default()
    }];
    snap.sites = vec![Site {
        listeners: vec![0],
        hostnames: vec![HostMatch {
            kind: host_match::Kind::Exact as i32,
            value: "a.test".into(),
        }],
        routes: vec![Route {
            path: Some(PathMatch {
                kind: path_match::Kind::Prefix as i32,
                value: "/".into(),
            }),
            action: Some(Action {
                kind: Some(action::Kind::Return(ir::ReturnAction {
                    status: 200,
                    text: "http $server_port".into(),
                })),
            }),
            ..Default::default()
        }],
        ..Default::default()
    }];
    start(&snap);
    assert_eq!(
        read_all(&mut client(front)),
        format!("inner 127.0.0.1:{}\n", inner.port())
    );
    assert_eq!(
        read_all(&mut client(to_wild)),
        format!("wild 127.0.0.1:{wild_port}\n")
    );
    let mut c = client(to_http);
    c.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n")
        .unwrap();
    let got = read_all(&mut c);
    assert!(got.starts_with("HTTP/1.1 200"), "{got}");
    assert!(got.ends_with(&format!("http {}", http.port())), "{got}");
    // Nothing listens there, or it passes to itself: closed.
    assert_eq!(read_all(&mut client(to_none)), "");
    assert_eq!(read_all(&mut client(looped)), "");
}

/// proxy_bind sets the upstream connection's local address; an expansion
/// that is not an address lets the system choose.
#[test]
fn bind_local_address() {
    let up = backend(|peer, _| peer.ip().to_string().into_bytes());
    let addr = common::free_addr();
    let bad = common::free_addr();
    let mut snap = ir::Snapshot {
        revision: 1,
        upstreams: vec![upstream(up)],
        ..Default::default()
    };
    snap.streams = vec![
        ir::Stream {
            bind: "127.0.0.2".into(),
            half_close: true,
            ..stream(addr)
        },
        ir::Stream {
            bind: "not-an-address".into(),
            half_close: true,
            ..stream(bad)
        },
    ];
    start(&snap);
    let mut c = client(addr);
    c.shutdown(Shutdown::Write).unwrap();
    let got = read_all(&mut c);
    // Loopback aliases other than 127.0.0.1 are not on every system.
    if cfg!(target_os = "linux") {
        assert_eq!(got, "127.0.0.2");
    } else {
        assert!(got == "127.0.0.2" || got.is_empty(), "{got}");
    }
    let mut c = client(bad);
    c.shutdown(Shutdown::Write).unwrap();
    assert_eq!(read_all(&mut c), "127.0.0.1");
}

/// proxy_half_close: the client's end of data reaches the upstream, which
/// still answers; without it the session ends with the client's end.
#[test]
fn half_close() {
    let up = backend(|_, req| [b"got ", req].concat());
    let half = common::free_addr();
    let whole = common::free_addr();
    let mut snap = ir::Snapshot {
        revision: 1,
        upstreams: vec![upstream(up)],
        ..Default::default()
    };
    snap.streams = vec![
        ir::Stream {
            half_close: true,
            ..stream(half)
        },
        stream(whole),
    ];
    start(&snap);
    let mut c = client(half);
    c.write_all(b"ping").unwrap();
    c.shutdown(Shutdown::Write).unwrap();
    assert_eq!(read_all(&mut c), "got ping");
    let mut c = client(whole);
    c.write_all(b"ping").unwrap();
    c.shutdown(Shutdown::Write).unwrap();
    assert_eq!(read_all(&mut c), "");
}

/// proxy_download_rate and proxy_upload_rate pace each direction to a
/// second's worth over their rate; an invalid size is no limit.
#[test]
fn rates() {
    // 8k answers, any request.
    let up = backend(|_, _| vec![b'd'; 8 * 1024]);
    let down = common::free_addr();
    let upl = common::free_addr();
    let invalid = common::free_addr();
    let mut snap = ir::Snapshot {
        revision: 1,
        upstreams: vec![upstream(up)],
        ..Default::default()
    };
    snap.streams = vec![
        ir::Stream {
            download_rate: "2k".into(),
            half_close: true,
            ..stream(down)
        },
        ir::Stream {
            upload_rate: "2048".into(),
            half_close: true,
            ..stream(upl)
        },
        ir::Stream {
            download_rate: "2x".into(),
            half_close: true,
            ..stream(invalid)
        },
    ];
    start(&snap);
    // 8k at 2k/s: the first 2k at once, the rest over three seconds.
    let started = Instant::now();
    let mut c = client(down);
    c.shutdown(Shutdown::Write).unwrap();
    assert_eq!(read_all(&mut c).len(), 8 * 1024);
    let t = started.elapsed();
    assert!(
        t >= Duration::from_millis(2500) && t < Duration::from_secs(6),
        "{t:?}"
    );

    let started = Instant::now();
    let mut c = client(upl);
    c.write_all(&[b'u'; 6 * 1024]).unwrap();
    c.shutdown(Shutdown::Write).unwrap();
    assert_eq!(read_all(&mut c).len(), 8 * 1024);
    let t = started.elapsed();
    assert!(
        t >= Duration::from_millis(1500) && t < Duration::from_secs(5),
        "{t:?}"
    );

    let started = Instant::now();
    let mut c = client(invalid);
    c.shutdown(Shutdown::Write).unwrap();
    assert_eq!(read_all(&mut c).len(), 8 * 1024);
    assert!(started.elapsed() < Duration::from_secs(1));
}

/// proxy_requests: a UDP session takes that many datagrams and ends once
/// they got proxy_responses each; the next datagram starts a new session
/// with a new upstream socket.
#[test]
fn udp_requests() {
    let up = UdpSocket::bind("127.0.0.1:0").unwrap();
    let up_addr = up.local_addr().unwrap();
    thread::spawn(move || {
        let mut buf = [0u8; 64];
        loop {
            let Ok((n, from)) = up.recv_from(&mut buf) else {
                continue;
            };
            let reply = format!("{}:{}", String::from_utf8_lossy(&buf[..n]), from.port());
            let _ = up.send_to(reply.as_bytes(), from);
        }
    });
    let addr = free_udp();
    let mut snap = ir::Snapshot {
        revision: 1,
        upstreams: vec![upstream(up_addr)],
        ..Default::default()
    };
    snap.streams = vec![ir::Stream {
        udp: true,
        requests: 2,
        responses: Some(1),
        ..stream(addr)
    }];
    start(&snap);
    let c = UdpSocket::bind("127.0.0.1:0").unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut ports = Vec::new();
    for i in 0..4 {
        c.send_to(format!("q{i}").as_bytes(), addr).unwrap();
        let mut buf = [0u8; 64];
        let n = c.recv(&mut buf).unwrap();
        let got = String::from_utf8_lossy(&buf[..n]).into_owned();
        let (q, port) = got.split_once(':').unwrap();
        assert_eq!(q, format!("q{i}"));
        ports.push(port.to_string());
    }
    // Two datagrams per session: one upstream socket for each pair.
    assert_eq!(ports[0], ports[1], "{ports:?}");
    assert_eq!(ports[2], ports[3], "{ports:?}");
    assert_ne!(ports[1], ports[2], "{ports:?}");
}

/// proxy_bind ... transparent: the socket may take an address the host
/// does not own. It needs CAP_NET_ADMIN on Linux; without it, or
/// elsewhere, the connection fails as nginx's does, and the session ends
/// with nothing.
#[test]
fn bind_transparent() {
    let up = backend(|peer, _| peer.ip().to_string().into_bytes());
    let addr = common::free_addr();
    let mut snap = ir::Snapshot {
        revision: 1,
        upstreams: vec![upstream(up)],
        ..Default::default()
    };
    snap.streams = vec![ir::Stream {
        bind: "127.0.0.1".into(),
        bind_transparent: true,
        half_close: true,
        ..stream(addr)
    }];
    start(&snap);
    let mut c = client(addr);
    c.shutdown(Shutdown::Write).unwrap();
    let got = read_all(&mut c);
    // CI runs this as root to see the bind succeed.
    let required = std::env::var_os("PROXELO_REQUIRE_TRANSPARENT").is_some();
    assert!(!required || transparent_allowed(), "IP_TRANSPARENT refused");
    if transparent_allowed() {
        assert_eq!(got, "127.0.0.1");
    } else {
        assert_eq!(got, "");
    }
}

/// Whether this process may set IP_TRANSPARENT.
fn transparent_allowed() -> bool {
    #[cfg(target_os = "linux")]
    {
        let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        s.set_ip_transparent_v4(true).is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    false
}

/// proxy_bind for UDP: a fixed address, and transparent as for TCP.
#[test]
fn udp_bind() {
    let up = UdpSocket::bind("127.0.0.1:0").unwrap();
    let up_addr = up.local_addr().unwrap();
    thread::spawn(move || {
        let mut buf = [0u8; 64];
        loop {
            let Ok((_, from)) = up.recv_from(&mut buf) else {
                continue;
            };
            let _ = up.send_to(from.ip().to_string().as_bytes(), from);
        }
    });
    let plain = free_udp();
    let transparent = free_udp();
    let mut snap = ir::Snapshot {
        revision: 1,
        upstreams: vec![upstream(up_addr)],
        ..Default::default()
    };
    snap.streams = vec![
        ir::Stream {
            udp: true,
            bind: "127.0.0.1".into(),
            ..stream(plain)
        },
        ir::Stream {
            udp: true,
            bind: "127.0.0.1".into(),
            bind_transparent: true,
            ..stream(transparent)
        },
    ];
    start(&snap);
    let ask = |at: SocketAddr| {
        let c = UdpSocket::bind("127.0.0.1:0").unwrap();
        c.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        c.send_to(b"q", at).unwrap();
        let mut buf = [0u8; 64];
        c.recv(&mut buf)
            .ok()
            .map(|n| String::from_utf8_lossy(&buf[..n]).into_owned())
    };
    assert_eq!(ask(plain).as_deref(), Some("127.0.0.1"));
    let required = std::env::var_os("PROXELO_REQUIRE_TRANSPARENT").is_some();
    assert!(!required || transparent_allowed(), "IP_TRANSPARENT refused");
    let want = transparent_allowed().then_some("127.0.0.1");
    assert_eq!(ask(transparent).as_deref(), want);
}

/// Stores a plugin with these bodies for proxy_on_new_connection,
/// proxy_on_downstream_data and proxy_on_upstream_data; `tag` is the byte at
/// address 0.
fn l4_module(tag: &str, new: &str, down: &str, up: &str) -> ir::WasmModule {
    let wat = format!(
        r#"(module
  (import "env" "proxy_set_buffer_bytes"
    (func $set (param i32 i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_continue_stream" (func $continue (param i32) (result i32)))
  (import "env" "proxy_close_stream" (func $close (param i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "{tag}")
  (func (export "proxy_on_memory_allocate") (param i32) (result i32) (i32.const 4096))
  (func (export "proxy_on_vm_start") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_configure") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_context_create") (param i32 i32))
  (func (export "proxy_on_new_connection") (param i32) (result i32) {new})
  (func (export "proxy_on_downstream_data") (param i32 i32 i32) (result i32) {down})
  (func (export "proxy_on_upstream_data") (param i32 i32 i32) (result i32) {up}))"#
    );
    let bytes = wat::parse_str(wat).unwrap();
    let sha256 = proxelo_snapshot::hex(&openssl::sha::sha256(&bytes));
    proxelo_server::store_wasm_module(&sha256, &bytes).unwrap();
    ir::WasmModule { sha256 }
}

/// Plugins see the client's bytes in order and the upstream's in reverse,
/// may change, hold and release them, and may close the session.
#[test]
fn wasm_plugins() {
    const PASS: &str = "(i32.const 0)";
    let dir = std::env::temp_dir().join(format!("pxl4wasm-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    proxelo_server::set_wasm_dir(dir.clone());

    let put = |id: u8| {
        format!(
            "(if (local.get 1) (then (drop (call $set (i32.const {id}) (i32.const 0) \
             (i32.const 0) (i32.const 0) (i32.const 1))))) (i32.const 0)"
        )
    };
    // Holds the client's bytes until there are four.
    let four = format!(
        "(if (i32.and (i32.lt_u (local.get 1) (i32.const 4)) (i32.eqz (local.get 2))) \
         (then (return (i32.const 1)))) {}",
        put(2)
    );
    let close = "(drop (call $close (i32.const 2))) (i32.const 0)";
    let release = "(drop (call $continue (i32.const 3))) (i32.const 0)";
    let modules = vec![
        l4_module("a", PASS, &four, &put(3)),
        l4_module("b", PASS, &four, &put(3)),
        // Holds what the upstream sends until the client has sent something.
        l4_module("c", PASS, release, "(i32.const 1)"),
        l4_module("d", close, PASS, PASS),
        l4_module("e", PASS, close, PASS),
        l4_module("f", PASS, "(unreachable)", PASS),
    ];

    let echo = backend(|_, req| req.to_vec());
    // Speaks first, then says what it got.
    let greeter = TcpListener::bind("127.0.0.1:0").unwrap();
    let greets = greeter.local_addr().unwrap();
    thread::spawn(move || {
        for s in greeter.incoming() {
            let mut s = s.unwrap();
            s.write_all(b"hello").unwrap();
            let mut b = [0; 2];
            let _ = s.read_exact(&mut b);
        }
    });

    let plugin = |module: u32| ir::WasmFilter {
        module,
        name: format!("p{module}"),
        ..Default::default()
    };
    let with = |upstream: u32, wasm: Vec<ir::WasmFilter>| {
        let addr = common::free_addr();
        let mut s = stream(addr);
        s.half_close = true;
        s.routes[0].upstream = upstream;
        s.routes[0].wasm = wasm;
        (addr, s)
    };
    let (order, s0) = with(0, vec![plugin(0), plugin(1)]);
    let (held, s1) = with(1, vec![plugin(2)]);
    let (refused, s2) = with(0, vec![plugin(3)]);
    let (closed, s3) = with(0, vec![plugin(4)]);
    let (trapped, s4) = with(0, vec![plugin(5)]);
    let (open, s5) = with(
        0,
        vec![ir::WasmFilter {
            fail_open: true,
            ..plugin(5)
        }],
    );
    start(&ir::Snapshot {
        upstreams: vec![upstream(echo), upstream(greets)],
        streams: vec![s0, s1, s2, s3, s4, s5],
        wasm_modules: modules,
        ..Default::default()
    });

    let mut c = client(order);
    c.write_all(b"hi").unwrap();
    thread::sleep(Duration::from_millis(100));
    c.write_all(b"yo!").unwrap();
    c.shutdown(Shutdown::Write).unwrap();
    assert_eq!(read_all(&mut c), "abbahiyo!");

    let mut c = client(held);
    c.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let mut b = [0; 5];
    assert!(c.read(&mut b).is_err(), "bytes were not held");
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(b"go").unwrap();
    c.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"hello");

    let ask = |addr| {
        let mut c = client(addr);
        let _ = c.write_all(b"ping");
        let _ = c.shutdown(Shutdown::Write);
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        String::from_utf8(out).unwrap()
    };
    assert_eq!(ask(refused), "");
    assert_eq!(ask(closed), "");
    assert_eq!(ask(trapped), "");
    assert_eq!(ask(open), "ping");
    let _ = std::fs::remove_dir_all(dir);
}
