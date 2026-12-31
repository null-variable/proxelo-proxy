//! JWT and OpenID Connect access policies end to end, against a scripted
//! provider.

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use proxelo_api::snapshot::v1::{
    self as ir, Access, Action, Authorization, HostMatch, Jwt, JwtClaimHeader, JwtHeaderPlace,
    JwtRule, Listener, Oidc, PathMatch, ReturnAction, Route, Site, action, host_match, path_match,
};
use proxelo_server::{Listeners, Server};
use proxelo_snapshot::Runtime;

const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

fn jwks() -> String {
    format!(
        r#"{{"keys":[{{"kty":"oct","kid":"k1","alg":"HS256","k":"{}"}}]}}"#,
        URL_SAFE_NO_PAD.encode(SECRET)
    )
}

fn sign(claims: &str) -> String {
    let mut t = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","kid":"k1","typ":"JWT"}"#);
    t.push('.');
    t.push_str(&URL_SAFE_NO_PAD.encode(claims));
    let pkey = PKey::hmac(SECRET).unwrap();
    let mac = Signer::new(MessageDigest::sha256(), &pkey)
        .unwrap()
        .sign_oneshot_to_vec(t.as_bytes())
        .unwrap();
    t.push('.');
    t.push_str(&URL_SAFE_NO_PAD.encode(mac));
    t
}

fn answer(text: &str, access: Access) -> Route {
    Route {
        path: Some(PathMatch {
            kind: path_match::Kind::Prefix as i32,
            value: "/".into(),
        }),
        action: Some(Action {
            kind: Some(action::Kind::Return(ReturnAction {
                status: 200,
                text: text.into(),
            })),
        }),
        access: Some(access),
        ..Default::default()
    }
}

fn start(route: Route) -> SocketAddr {
    start_routes(vec![route])
}

fn start_routes(routes: Vec<Route>) -> SocketAddr {
    start_modules(routes, vec![])
}

fn start_modules(routes: Vec<Route>, wasm_modules: Vec<ir::WasmModule>) -> SocketAddr {
    start_upstreams(routes, wasm_modules, vec![])
}

fn start_upstreams(
    routes: Vec<Route>,
    wasm_modules: Vec<ir::WasmModule>,
    upstreams: Vec<ir::Upstream>,
) -> SocketAddr {
    let addr = common::free_addr();
    let snap = ir::Snapshot {
        wasm_modules,
        upstreams,
        revision: 1,
        listeners: vec![Listener {
            address: addr.to_string(),
            ..Default::default()
        }],
        sites: vec![Site {
            listeners: vec![0],
            hostnames: vec![HostMatch {
                kind: host_match::Kind::Exact as i32,
                value: "example.com".into(),
            }],
            routes,
            ..Default::default()
        }],
        ..Default::default()
    };
    proxelo_snapshot::validate(&snap).unwrap();
    let rt = Runtime::build(&snap).unwrap();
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
    addr
}

/// Sends one request and returns the head and body.
fn get(addr: SocketAddr, target: &str, headers: &str) -> (String, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(
        s,
        "GET {target} HTTP/1.1\r\nHost: example.com\r\n{headers}Connection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

fn header<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
    head.lines()
        .filter_map(|l| l.split_once(": "))
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
        .collect()
}

#[test]
fn jwt_policy() {
    let addr = start(answer(
        "sub=$jwt_claim_sub roles=$jwt_claim_roles kid=$jwt_header_kid",
        Access {
            jwt: Some(Jwt {
                realm: "api".into(),
                jwks: jwks().into_bytes(),
                audiences: vec!["svc".into()],
                ..Default::default()
            }),
            ..Default::default()
        },
    ));
    let (head, _) = get(addr, "/", "");
    assert!(head.starts_with("HTTP/1.1 401"), "{head}");
    assert_eq!(header(&head, "www-authenticate"), ["Bearer realm=\"api\""]);

    let good = sign(r#"{"sub":"u1","aud":"svc","roles":["a","b"],"exp":99999999999}"#);
    let (head, body) = get(addr, "/", &format!("Authorization: Bearer {good}\r\n"));
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(body, "sub=u1 roles=a,b kid=k1");

    for bad in [
        sign(r#"{"sub":"u1","aud":"other"}"#),
        sign(r#"{"sub":"u1","aud":"svc","exp":1}"#),
        format!("{}x", &good[..good.len() - 1]),
    ] {
        let (head, _) = get(addr, "/", &format!("Authorization: Bearer {bad}\r\n"));
        assert!(head.starts_with("HTTP/1.1 401"), "{head}");
        assert_eq!(
            header(&head, "www-authenticate"),
            ["Bearer realm=\"api\", error=\"invalid_token\""]
        );
    }
}

/// A provider with discovery, keys and a token endpoint that issues an ID
/// token for code "c1" with the nonce it was last sent.
fn provider() -> (String, Arc<Mutex<String>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer = format!("http://{}", l.local_addr().unwrap());
    let nonce = Arc::new(Mutex::new(String::new()));
    let (iss, n) = (issuer.clone(), nonce.clone());
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut raw = Vec::new();
            let mut b = [0u8; 4096];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                let k = s.read(&mut b).unwrap();
                if k == 0 {
                    break;
                }
                raw.extend_from_slice(&b[..k]);
            }
            let text = String::from_utf8_lossy(&raw).to_string();
            let line = text.lines().next().unwrap_or_default().to_owned();
            let body = if line.starts_with("GET /.well-known/openid-configuration") {
                format!(
                    r#"{{"issuer":"{iss}","authorization_endpoint":"{iss}/authorize","token_endpoint":"{iss}/token","jwks_uri":"{iss}/jwks","end_session_endpoint":"{iss}/logout"}}"#
                )
            } else if line.starts_with("GET /jwks") {
                jwks()
            } else if line.starts_with("POST /token") {
                let ok = text.contains("code=c1")
                    && text.contains("code_verifier=")
                    && text.contains("Authorization: Basic ");
                if ok {
                    let id = sign(&format!(
                        r#"{{"iss":"{iss}","aud":"app","sub":"user-7","email":"u@example.com","nonce":"{}","exp":99999999999}}"#,
                        n.lock().unwrap()
                    ));
                    format!(r#"{{"id_token":"{id}","token_type":"Bearer"}}"#)
                } else {
                    let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
                    continue;
                }
            } else {
                let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                continue;
            };
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (issuer, nonce)
}

fn query<'a>(url: &'a str, name: &str) -> &'a str {
    url.split(['?', '&'])
        .find_map(|kv| kv.strip_prefix(name).and_then(|v| v.strip_prefix('=')))
        .unwrap()
}

#[test]
fn oidc_policy() {
    let (issuer, nonce) = provider();
    let addr = start(answer(
        "sub=$oidc_sub email=$oidc_email",
        Access {
            oidc: Some(Oidc {
                issuer: issuer.clone(),
                client_id: "app".into(),
                client_secret: "s3cret".into(),
                logout_uri: "/logout".into(),
                ..Default::default()
            }),
            ..Default::default()
        },
    ));
    // Not signed in: off to the provider, with the sign-in state in a cookie.
    let (head, _) = get(addr, "/app/page?x=1", "");
    assert!(head.starts_with("HTTP/1.1 302"), "{head}");
    let loc = header(&head, "location")[0];
    assert!(loc.starts_with(&format!(
        "{issuer}/authorize?response_type=code&client_id=app"
    )));
    assert_eq!(query(loc, "code_challenge_method"), "S256");
    assert_eq!(
        query(loc, "redirect_uri"),
        format!("http%3A%2F%2Fexample.com%3A{}%2Foidc_callback", addr.port())
    );
    let state = query(loc, "state").to_owned();
    *nonce.lock().unwrap() = query(loc, "nonce").to_owned();
    let auth_cookie = header(&head, "set-cookie")[0]
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert!(auth_cookie.starts_with("proxelo_oidc_auth="));

    // A forged state is refused.
    let (head, _) = get(
        addr,
        "/oidc_callback?code=c1&state=forged",
        &format!("Cookie: {auth_cookie}\r\n"),
    );
    assert!(head.starts_with("HTTP/1.1 401"), "{head}");

    // The callback signs in and goes back where the user was going.
    let (head, _) = get(
        addr,
        &format!("/oidc_callback?code=c1&state={state}"),
        &format!("Cookie: {auth_cookie}\r\n"),
    );
    assert!(head.starts_with("HTTP/1.1 302"), "{head}");
    assert_eq!(header(&head, "location"), ["/app/page?x=1"]);
    let session = header(&head, "set-cookie")
        .into_iter()
        .find(|c| c.starts_with("proxelo_oidc="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    let (head, body) = get(addr, "/app/page", &format!("Cookie: {session}\r\n"));
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(body, "sub=user-7 email=u@example.com");

    // Logout clears the session and goes to the provider.
    let (head, _) = get(addr, "/logout", &format!("Cookie: {session}\r\n"));
    assert!(head.starts_with("HTTP/1.1 302"), "{head}");
    assert!(header(&head, "location")[0].starts_with(&format!("{issuer}/logout?client_id=app")));
    assert!(header(&head, "set-cookie")[0].starts_with("proxelo_oidc=; "));
}

#[test]
fn authorization_policy() {
    let authorization = |deny: &str, allow: &str| ir::Authorization {
        deny: vec![deny.into()],
        allow: vec![allow.into()],
    };
    let access = Access {
        jwt: Some(Jwt {
            jwks: jwks().into(),
            ..Default::default()
        }),
        authorizations: vec![
            authorization(
                r#"request.path.startsWith("/secret")"#,
                r#""admin" in auth.claims.roles"#,
            ),
            authorization(r#"auth.claims.sub == "u3""#, "true"),
        ],
        ..Default::default()
    };
    let bearer = |claims: &str| format!("Authorization: Bearer {}\r\n", sign(claims));
    let admin = bearer(r#"{"sub":"u1","roles":["admin"]}"#);
    let cases = [
        ("/", admin.clone(), "200"),
        ("/secret/x", admin.clone(), "403"),
        ("/%73ecret/x", admin.clone(), "403"),
        ("/", bearer(r#"{"sub":"u2","roles":["dev"]}"#), "403"),
        ("/", bearer(r#"{"sub":"u2"}"#), "403"),
        // The second one denies, for its claim and for one it cannot read.
        ("/", bearer(r#"{"sub":"u3","roles":["admin"]}"#), "403"),
        ("/", bearer(r#"{"roles":["admin"]}"#), "403"),
        ("/", String::new(), "401"),
    ];
    let addr = start(answer("ok", access.clone()));
    for (path, headers, want) in &cases {
        let (head, _) = get(addr, path, headers);
        assert!(
            head.starts_with(&format!("HTTP/1.1 {want}")),
            "{path} {headers}: {head}"
        );
    }
    // With satisfy any the address lets every client in, and the
    // authorization still decides, without claims.
    let addr = start(answer(
        "ok",
        Access {
            satisfy_any: true,
            rules: vec![ir::AccessRule {
                allow: true,
                cidr: "127.0.0.1".into(),
            }],
            ..access
        },
    ));
    let (head, _) = get(addr, "/", &admin);
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
}

#[test]
fn authorization_by_basic_user() {
    let addr = start(answer(
        "ok",
        Access {
            basic_auth: Some(ir::BasicAuth {
                realm: "r".into(),
                users: ["alice", "bob"]
                    .map(|name| ir::BasicUser {
                        name: name.into(),
                        hash: "{PLAIN}secret".into(),
                    })
                    .into(),
            }),
            authorizations: vec![ir::Authorization {
                deny: vec![],
                allow: vec![r#"auth.user == "alice""#.into()],
            }],
            ..Default::default()
        },
    ));
    for (creds, want) in [
        ("YWxpY2U6c2VjcmV0", "200"),
        ("Ym9iOnNlY3JldA==", "403"),
        ("YWxpY2U6d3Jvbmc=", "401"),
    ] {
        let (head, _) = get(addr, "/", &format!("Authorization: Basic {creds}\r\n"));
        assert!(head.starts_with(&format!("HTTP/1.1 {want}")), "{head}");
    }
}

/// Claims a route before an internal redirect verified do not count on a
/// route that skips its own jwt check through satisfy any.
#[test]
fn authorization_after_a_redirect() {
    let jwt = |issuer: &str| {
        Some(Jwt {
            jwks: jwks().into(),
            issuer: issuer.into(),
            ..Default::default()
        })
    };
    let mut first = answer(
        "",
        Access {
            jwt: jwt("one"),
            ..Default::default()
        },
    );
    first.action = Some(Action {
        kind: Some(action::Kind::Return(ReturnAction {
            status: 404,
            text: String::new(),
        })),
    });
    first.error_pages = vec![ir::ErrorPage {
        keep_status: false,
        codes: vec![404],
        target: Some(ir::error_page::Target::Uri("/in/".into())),
        status: Some(0),
    }];
    let inner = |allow: &str| {
        let mut r = answer(
            "inner",
            Access {
                jwt: jwt("two"),
                satisfy_any: true,
                rules: vec![ir::AccessRule {
                    allow: true,
                    cidr: "127.0.0.1".into(),
                }],
                authorizations: vec![ir::Authorization {
                    deny: vec![],
                    allow: vec![allow.into()],
                }],
                ..Default::default()
            },
        );
        r.path.as_mut().unwrap().value = "/in/".into();
        r
    };
    let token = format!(
        "Authorization: Bearer {}\r\n",
        sign(r#"{"iss":"one","sub":"admin"}"#)
    );
    for (allow, want) in [("true", true), (r#"auth.claims.sub == "admin""#, false)] {
        let addr = start_routes(vec![first.clone(), inner(allow)]);
        let (head, body) = get(addr, "/", &token);
        assert_eq!(body == "inner", want, "{allow}: {head}");
    }
}

/// Rules of several issuers: which tokens let a request pass, and what the
/// upstream sees of them.
#[test]
fn jwt_rules() {
    let rule = |issuer: &str, header: &str| JwtRule {
        jwt: Some(Jwt {
            issuer: issuer.into(),
            jwks: jwks().into_bytes(),
            ..Default::default()
        }),
        headers: match header {
            "" => vec![],
            h => vec![JwtHeaderPlace {
                name: h.into(),
                prefix: String::new(),
            }],
        },
        ..Default::default()
    };
    let serve = |rules: Vec<JwtRule>, allow: &[&str]| {
        start(answer(
            "[$http_authorization][$args][$http_x_sub][$http_x_deep][$http_x_payload]",
            Access {
                jwt_rules: rules,
                authorizations: match allow {
                    [] => vec![],
                    a => vec![Authorization {
                        allow: a.iter().map(|e| e.to_string()).collect(),
                        ..Default::default()
                    }],
                },
                ..Default::default()
            },
        ))
    };
    let one = sign(r#"{"iss":"one","sub":"kim","scope":"read write","a":{"b":7}}"#);
    let two = sign(r#"{"iss":"two","sub":"lee"}"#);
    let bearer = |t: &str| format!("Authorization: Bearer {t}\r\n");
    let status = |addr, target: &str, headers: &str| {
        let (head, _) = get(addr, target, headers);
        head.split(' ').nth(1).unwrap().to_string()
    };

    // One optional rule: no token passes, a bad one does not.
    let mut r = rule("one", "");
    r.payload_header = "x-payload".into();
    r.claim_headers = [("x-sub", "sub"), ("x-deep", "a.b")]
        .map(|(h, c)| JwtClaimHeader {
            header: h.into(),
            claim: c.into(),
        })
        .into();
    let addr = serve(vec![r.clone()], &[]);
    let (_, body) = get(addr, "/?q=1", "X-Sub: forged\r\nX-Payload: forged\r\n");
    assert_eq!(body, "[][q=1][][][]");
    let payload = one.split('.').nth(1).unwrap();
    let (_, body) = get(addr, "/?q=1", &format!("X-Sub: forged\r\n{}", bearer(&one)));
    assert_eq!(body, format!("[][q=1][kim][7][{payload}]"));
    let (_, body) = get(addr, &format!("/?access_token={one}&q=1"), "");
    assert_eq!(body, format!("[][q=1][kim][7][{payload}]"));
    assert_eq!(status(addr, "/", &bearer(&two)), "401");
    // Every token found counts.
    assert_eq!(
        status(addr, &format!("/?access_token={two}"), &bearer(&one)),
        "401"
    );

    r.forward = true;
    let (_, body) = get(serve(vec![r], &[]), "/", &bearer(&one));
    assert!(body.starts_with(&format!("[Bearer {one}]")), "{body}");

    // Two issuers in the same place: either is enough, neither is not.
    let addr = serve(vec![rule("one", ""), rule("two", "")], &[]);
    assert_eq!(status(addr, "/", &bearer(&one)), "200");
    assert_eq!(status(addr, "/", &bearer(&two)), "200");
    assert_eq!(status(addr, "/", ""), "200");
    let three = sign(r#"{"iss":"three"}"#);
    assert_eq!(status(addr, "/", &bearer(&three)), "401");

    // A required one is needed whatever the optional one says.
    let mut must = rule("one", "x-one");
    must.required = true;
    let addr = serve(vec![must, rule("two", "")], &[]);
    let x_one = format!("X-One: {one}\r\n");
    assert_eq!(status(addr, "/", &x_one), "200");
    assert_eq!(status(addr, "/", ""), "401");
    assert_eq!(status(addr, "/", &bearer(&two)), "401");
    assert_eq!(
        status(addr, "/", &format!("{x_one}{}", bearer(&two))),
        "200"
    );
    assert_eq!(
        status(addr, "/", &format!("{x_one}{}", bearer(&three))),
        "401"
    );

    // A CORS preflight carries no token.
    let mut must = rule("one", "");
    must.required = true;
    let addr = serve(vec![must], &[]);
    let preflight = |headers: &str| {
        let mut s = TcpStream::connect(addr).unwrap();
        write!(
            s,
            "OPTIONS / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n{headers}\r\n"
        )
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out.split(' ').nth(1).unwrap().to_string()
    };
    assert_eq!(
        preflight("Origin: http://b\r\nAccess-Control-Request-Method: GET\r\n"),
        "200"
    );
    assert_eq!(preflight("Origin: http://b\r\n"), "401");

    // The keys may be behind the issuer's discovery document; without any,
    // no token is valid.
    let (issuer, _) = provider();
    let mut r = rule(&issuer, "");
    let j = r.jwt.as_mut().unwrap();
    j.jwks.clear();
    let keyless = serve(vec![r.clone()], &[]);
    r.jwt.as_mut().unwrap().jwks_url = format!("{issuer}/.well-known/openid-configuration");
    let t = bearer(&sign(&format!(r#"{{"iss":"{issuer}"}}"#)));
    assert_eq!(status(serve(vec![r], &[]), "/", &t), "200");
    assert_eq!(status(keyless, "/", &t), "401");
    assert_eq!(status(keyless, "/", ""), "200");

    // Authorizations read the claims, lists in a string too.
    let mut r = rule("one", "");
    r.cookies = vec!["jwt".into()];
    r.space_delimited_claims = vec!["scope".into()];
    let addr = serve(vec![r], &["'write' in auth.claims.scope"]);
    assert_eq!(status(addr, "/", &format!("Cookie: jwt={one}\r\n")), "200");
    assert_eq!(status(addr, "/", ""), "403");
}

/// Stores a plugin that adds one request header and returns its hash.
fn header_plugin(name: &str, value: &str) -> String {
    let wat = format!(
        r#"(module
  (import "env" "proxy_add_header_map_value"
    (func $add (param i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "{name}")
  (data (i32.const 256) "{value}")
  (func (export "proxy_on_memory_allocate") (param i32) (result i32) (i32.const 4096))
  (func (export "proxy_on_vm_start") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_configure") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_context_create") (param i32 i32))
  (func (export "proxy_on_request_headers") (param i32 i32 i32) (result i32)
    (drop (call $add (i32.const 0) (i32.const 0) (i32.const {n}) (i32.const 256) (i32.const {v})))
    (i32.const 0))
  (func (export "proxy_on_request_body") (param i32 i32 i32) (result i32) (i32.const 0))
  (func (export "proxy_on_response_headers") (param i32 i32 i32) (result i32) (i32.const 0)))"#,
        n = name.len(),
        v = value.len(),
    );
    let bytes = wat::parse_str(wat).unwrap();
    let sha = proxelo_snapshot::hex(&openssl::sha::sha256(&bytes));
    proxelo_server::store_wasm_module(&sha, &bytes).unwrap();
    sha
}

/// Plugins see a request before its token is verified, before it is
/// authorized or after that, and the checks that follow read what they made
/// of it, whatever the order of the list.
#[test]
fn wasm_phases() {
    use ir::wasm_filter::Phase;
    let dir = std::env::temp_dir().join(format!("pxwasm-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    proxelo_server::set_wasm_dir(dir.clone());
    wasm_start();
    wasm_wasi();
    wasm_http_call();
    wasm_bodies();
    wasm_path();
    wasm_empty_answer();
    wasm_shared_metadata();
    wasm_response_order();
    let token = format!("Bearer {}", sign(r#"{"sub":"u1"}"#));
    let modules: Vec<_> = [
        header_plugin("x-late", "1"),
        header_plugin("x-role", "admin"),
        header_plugin("authorization", &token),
    ]
    .into_iter()
    .map(|sha256| ir::WasmModule { sha256 })
    .collect();
    let filter = |module: u32, phase: Phase| ir::WasmFilter {
        module,
        name: format!("p{module}"),
        phase: phase as i32,
        ..Default::default()
    };
    let run = |satisfy_any: bool, phases: [Phase; 3]| {
        let access = Access {
            satisfy_any,
            jwt: Some(Jwt {
                jwks: jwks().into(),
                ..Default::default()
            }),
            authorizations: vec![Authorization {
                deny: vec![r#""x-late" in request.headers"#.into()],
                allow: vec![
                    r#"auth.claims.sub == "u1" && request.headers["x-role"] == "admin""#.into(),
                ],
            }],
            wasm: (0..).zip(phases).map(|(i, p)| filter(i, p)).collect(),
            ..Default::default()
        };
        let addr = start_modules(vec![answer("ok", access)], modules.clone());
        get(addr, "/", "").0[9..12].to_owned()
    };
    use Phase::{Authn, Authz, Unspecified as Last};
    for any in [false, true] {
        assert_eq!(run(any, [Last, Authz, Authn]), "200", "any {any}");
        // The token comes after it was looked for.
        assert_eq!(run(any, [Last, Authz, Authz]), "401", "any {any}");
        // The role comes after authorization, or the denied header before it.
        assert_eq!(run(any, [Last, Last, Authn]), "403", "any {any}");
        assert_eq!(run(any, [Authz, Authz, Authn]), "403", "any {any}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A plugin starts only with the root ID "root" and the environment A=1,
/// B=2. With `fail_late` one that does not start fails its requests alone.
fn wasm_start() {
    let bytes = wat::parse_str(
        r#"(module
  (import "env" "proxy_get_property"
    (func $get (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "environ_sizes_get"
    (func $sizes (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "environ_get"
    (func $env (param i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "plugin_root_id")
  (func (export "proxy_on_memory_allocate") (param i32) (result i32) (i32.const 4096))
  (func (export "proxy_on_vm_start") (param i32 i32) (result i32)
    (if (call $get (i32.const 0) (i32.const 14) (i32.const 64) (i32.const 68))
      (then (return (i32.const 0))))
    (if (i32.ne (i32.load (i32.const 68)) (i32.const 4)) (then (return (i32.const 0))))
    (if (i32.ne (i32.load (i32.load (i32.const 64))) (i32.const 0x746f6f72))
      (then (return (i32.const 0))))
    (drop (call $sizes (i32.const 72) (i32.const 76)))
    (if (i32.ne (i32.load (i32.const 72)) (i32.const 2)) (then (return (i32.const 0))))
    (if (i32.ne (i32.load (i32.const 76)) (i32.const 8)) (then (return (i32.const 0))))
    (drop (call $env (i32.const 80) (i32.const 128)))
    ;; "B=2" and its NUL, through the second pointer.
    (i32.eq (i32.load (i32.load (i32.const 84))) (i32.const 0x00323d42)))
  (func (export "proxy_on_configure") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_context_create") (param i32 i32))
  (func (export "proxy_on_request_headers") (param i32 i32 i32) (result i32) (i32.const 0))
  (func (export "proxy_on_request_body") (param i32 i32 i32) (result i32) (i32.const 0))
  (func (export "proxy_on_response_headers") (param i32 i32 i32) (result i32) (i32.const 0)))"#,
    )
    .unwrap();
    let sha256 = proxelo_snapshot::hex(&openssl::sha::sha256(&bytes));
    proxelo_server::store_wasm_module(&sha256, &bytes).unwrap();
    let run = |root: &str, fail_late: bool, fail_open: bool| {
        let access = Access {
            wasm: vec![ir::WasmFilter {
                name: "p".into(),
                root_id: root.into(),
                environment: vec!["A=1".into(), "B=2".into()],
                fail_late,
                fail_open,
                ..Default::default()
            }],
            ..Default::default()
        };
        let module = ir::WasmModule {
            sha256: sha256.clone(),
        };
        let addr = start_modules(vec![answer("ok", access)], vec![module]);
        get(addr, "/", "").0[9..12].to_owned()
    };
    assert_eq!(run("root", false, false), "200");
    assert_eq!(run("other", true, false), "500");
    assert_eq!(run("other", true, true), "200");
}

/// What modules built with Go ask of WASI at start: a clock is due at once,
/// and the event has the subscription's userdata. A trap's cause is told.
fn wasm_wasi() {
    let bytes = wat::parse_str(
        r#"(module
  (import "wasi_snapshot_preview1" "poll_oneoff"
    (func $poll (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_filestat_get"
    (func $stat (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_rename"
    (func $rename (param i32 i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "proxy_on_memory_allocate") (param i32) (result i32) (i32.const 4096))
  (func (export "proxy_on_vm_start") (param i32 i32) (result i32)
    (i64.store (i32.const 0) (i64.const 77))
    (if (call $poll (i32.const 0) (i32.const 64) (i32.const 1) (i32.const 128))
      (then (return (i32.const 0))))
    (if (i64.ne (i64.load (i32.const 64)) (i64.const 77)) (then (return (i32.const 0))))
    (if (i32.ne (call $stat (i32.const 1) (i32.const 0)) (i32.const 8))
      (then (return (i32.const 0))))
    (i32.eq (i32.load (i32.const 128)) (i32.const 1)))
  (func (export "proxy_on_configure") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_context_create") (param i32 i32))
  (func (export "proxy_on_request_headers") (param i32 i32 i32) (result i32) (i32.const 0))
  (func (export "proxy_on_request_body") (param i32 i32 i32) (result i32) (i32.const 0))
  (func (export "proxy_on_response_headers") (param i32 i32 i32) (result i32) (i32.const 0)))"#,
    )
    .unwrap();
    let sha256 = proxelo_snapshot::hex(&openssl::sha::sha256(&bytes));
    proxelo_server::store_wasm_module(&sha256, &bytes).unwrap();
    let access = Access {
        wasm: vec![ir::WasmFilter {
            name: "p".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let addr = start_modules(vec![answer("ok", access)], vec![ir::WasmModule { sha256 }]);
    assert_eq!(&get(addr, "/", "").0[9..12], "200");
}

/// Answers "/call" with "called" and anything else with the x-answer header
/// it came with.
fn call_origin() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut raw = Vec::new();
            let mut b = [0; 4096];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut b) {
                    Ok(n) if n > 0 => raw.extend_from_slice(&b[..n]),
                    _ => break,
                }
            }
            let raw = String::from_utf8(raw).unwrap();
            let body = if raw.starts_with("POST /call HTTP/1.1\r\nHost: auth\r\n") {
                assert!(raw.ends_with("\r\n\r\nask"), "{raw}");
                "called".to_owned()
            } else {
                format!("saw {}", header(&raw, "x-answer").join(","))
            };
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    addr
}

/// Plugins find the metadata the one before them left, also one of an earlier
/// phase, and all of them what the request left when the response comes.
fn wasm_shared_metadata() {
    use ir::wasm_filter::Phase;
    let wat = r#"(module
  (import "env" "proxy_get_property"
    (func $get (param i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_set_property"
    (func $set (param i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_add_header_map_value"
    (func $add (param i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "dynamic_metadata")
  (data (i32.const 16) "x-seen")
  (data (i32.const 32) "ab")
  (func (export "proxy_on_memory_allocate") (param i32) (result i32) (i32.const 1024))
  (func (export "proxy_on_vm_start") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_configure") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_context_create") (param i32 i32))
  (func (export "proxy_on_request_headers") (param i32 i32 i32) (result i32)
    (if (call $get (i32.const 0) (i32.const 16) (i32.const 64) (i32.const 68))
      (then (drop (call $set (i32.const 0) (i32.const 16) (i32.const 32) (i32.const 1))))
      (else (drop (call $set (i32.const 0) (i32.const 16) (i32.const 32) (i32.const 2)))))
    (i32.const 0))
  (func (export "proxy_on_response_headers") (param i32 i32 i32) (result i32)
    (drop (call $get (i32.const 0) (i32.const 16) (i32.const 64) (i32.const 68)))
    (drop (call $add (i32.const 2) (i32.const 16) (i32.const 6)
      (i32.load (i32.const 64)) (i32.load (i32.const 68))))
    (i32.const 0)))"#;
    let bytes = wat::parse_str(wat).unwrap();
    let sha256 = proxelo_snapshot::hex(&openssl::sha::sha256(&bytes));
    proxelo_server::store_wasm_module(&sha256, &bytes).unwrap();
    for phases in [
        [Phase::Unspecified, Phase::Unspecified],
        [Phase::Authn, Phase::Unspecified],
    ] {
        let mut route = answer(
            "",
            Access {
                wasm: phases
                    .iter()
                    .map(|&phase| ir::WasmFilter {
                        name: "p".into(),
                        phase: phase as i32,
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            },
        );
        route.action = Some(Action {
            kind: Some(action::Kind::Proxy(ir::ProxyAction::default())),
        });
        let addr = start_upstreams(
            vec![route],
            vec![ir::WasmModule {
                sha256: sha256.clone(),
            }],
            vec![ir::Upstream {
                targets: vec![ir::Target {
                    address: target_origin().to_string(),
                    weight: 1,
                    ..Default::default()
                }],
                ..Default::default()
            }],
        );
        // Nothing is left of an earlier request.
        for _ in 0..2 {
            let (head, _) = get(addr, "/", "");
            assert_eq!(header(&head, "x-seen"), ["ab", "ab"], "{head}");
        }
    }
}

/// Responses and their trailers pass the plugins in reverse.
fn wasm_response_order() {
    let sha = ["a", "b"].map(|name| {
        let bytes = wat::parse_str(format!(
            r#"(module
  (import "env" "proxy_add_header_map_value"
    (func $add (param i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "x-seen{name}")
  (func (export "proxy_on_memory_allocate") (param i32) (result i32) (i32.const 1024))
  (func (export "proxy_on_vm_start") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_configure") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_context_create") (param i32 i32))
  (func (export "proxy_on_response_headers") (param i32 i32 i32) (result i32)
    (drop (call $add (i32.const 2) (i32.const 0) (i32.const 6) (i32.const 6) (i32.const 1)))
    (i32.const 0))
  (func (export "proxy_on_response_trailers") (param i32 i32) (result i32)
    (drop (call $add (i32.const 3) (i32.const 0) (i32.const 6) (i32.const 6) (i32.const 1)))
    (i32.const 0)))"#
        ))
        .unwrap();
        let sha256 = proxelo_snapshot::hex(&openssl::sha::sha256(&bytes));
        proxelo_server::store_wasm_module(&sha256, &bytes).unwrap();
        sha256
    });
    let mut route = answer(
        "",
        Access {
            wasm: (0..2)
                .map(|module| ir::WasmFilter {
                    module,
                    name: "p".into(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        },
    );
    route.action = Some(Action {
        kind: Some(action::Kind::Proxy(ir::ProxyAction {
            pass_trailers: true,
            ..Default::default()
        })),
    });
    let addr = start_upstreams(
        vec![route],
        sha.map(|sha256| ir::WasmModule { sha256 }).to_vec(),
        vec![ir::Upstream {
            targets: vec![ir::Target {
                address: body_origin().to_string(),
                weight: 1,
                ..Default::default()
            }],
            ..Default::default()
        }],
    );
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(
        b"POST /trailers HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
    )
    .unwrap();
    let mut r = String::new();
    s.read_to_string(&mut r).unwrap();
    let (head, _) = r.split_once("\r\n\r\n").unwrap();
    assert_eq!(header(head, "x-seen"), ["b", "a"], "{r}");
    assert!(
        r.ends_with("0\r\nX-Up: 1\r\nx-seen: b\r\nx-seen: a\r\n\r\n"),
        "{r}"
    );
}

/// A plugin's own answer without a body has none: no default page.
fn wasm_empty_answer() {
    for status in [200, 403] {
        let wat = format!(
            r#"(module
  (import "env" "proxy_send_local_response"
    (func $send (param i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "proxy_on_memory_allocate") (param i32) (result i32) (i32.const 4096))
  (func (export "proxy_on_vm_start") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_configure") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_context_create") (param i32 i32))
  (func (export "proxy_on_request_headers") (param i32 i32 i32) (result i32)
    (drop (call $send (i32.const {status}) (i32.const 0) (i32.const 0) (i32.const 0)
      (i32.const 0) (i32.const 0) (i32.const 4) (i32.const -1)))
    (i32.const 1)))"#
        );
        let bytes = wat::parse_str(wat).unwrap();
        let sha256 = proxelo_snapshot::hex(&openssl::sha::sha256(&bytes));
        proxelo_server::store_wasm_module(&sha256, &bytes).unwrap();
        let access = Access {
            wasm: vec![ir::WasmFilter {
                name: "p".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let module = ir::WasmModule { sha256 };
        let addr = start_modules(vec![answer("ok", access.clone())], vec![module.clone()]);
        let (head, body) = get(addr, "/", "");
        assert_eq!(head[9..12], status.to_string(), "{head}");
        assert_eq!(header(&head, "content-length"), ["0"], "{head}");
        assert_eq!(body, "");
        // A denial takes the place of a refusal, and of nothing else.
        for (denied, want) in [(406, 406), (0, 403)] {
            let mut access = access.clone();
            access.wasm[0].denial = Some(ir::WasmDenial {
                status: denied,
                content_type: "text/html".into(),
                body: b"<p>no".to_vec(),
            });
            let addr = start_modules(vec![answer("ok", access)], vec![module.clone()]);
            let (head, body) = get(addr, "/", "");
            if status < 400 {
                assert_eq!((&head[9..12], body.as_str()), ("200", ""), "{head}");
                continue;
            }
            assert_eq!(head[9..12], want.to_string(), "{head}");
            assert_eq!(header(&head, "content-type"), ["text/html"], "{head}");
            assert_eq!(body, "<p>no");
        }
    }
}

/// An upstream that answers with the target it was asked for.
fn target_origin() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut raw = Vec::new();
            let mut b = [0; 4096];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut b) {
                    Ok(n) if n > 0 => raw.extend_from_slice(&b[..n]),
                    _ => break,
                }
            }
            let raw = String::from_utf8(raw).unwrap();
            let target = raw.split(' ').nth(1).unwrap_or_default();
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{target}",
                target.len()
            );
        }
    });
    addr
}

/// The upstream is asked for the `:path` a plugin leaves, in every phase, and
/// what is no path fails the request.
fn wasm_path() {
    use ir::wasm_filter::Phase;
    let run = |path: &str, phase: Phase| {
        let plugin = header_plugin(":path", path);
        let mut route = answer(
            "",
            Access {
                wasm: vec![ir::WasmFilter {
                    name: "p".into(),
                    phase: phase as i32,
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
        route.action = Some(Action {
            kind: Some(action::Kind::Proxy(ir::ProxyAction::default())),
        });
        let addr = start_upstreams(
            vec![route],
            vec![ir::WasmModule { sha256: plugin }],
            vec![ir::Upstream {
                targets: vec![ir::Target {
                    address: target_origin().to_string(),
                    weight: 1,
                    ..Default::default()
                }],
                ..Default::default()
            }],
        );
        let (head, body) = get(addr, "/a%20b?key=1&x=2", "");
        format!("{} {body}", &head[9..12])
    };
    for phase in [Phase::Unspecified, Phase::Authz, Phase::Authn] {
        assert_eq!(run("/a%20b?x=2", phase), "200 /a%20b?x=2");
        assert_eq!(run("/c/../d", phase), "200 /c/../d");
        assert!(run("nowhere", phase).starts_with("500 "));
    }
}

/// A plugin holds the request, and the response, until the call it makes is
/// answered. One that fails says so, and a name it was not given is refused.
fn wasm_http_call() {
    let pairs = [
        (":method", "POST"),
        (":path", "/call"),
        (":authority", "auth"),
    ];
    let mut map = (pairs.len() as u32).to_le_bytes().to_vec();
    for (k, v) in pairs {
        map.extend((k.len() as u32).to_le_bytes());
        map.extend((v.len() as u32).to_le_bytes());
    }
    for (k, v) in pairs {
        map.extend(format!("{k}\0{v}\0").bytes());
    }
    let data: String = map.iter().map(|b| format!("\\{b:02x}")).collect();
    let wat = format!(
        r#"(module
  (import "env" "proxy_http_call"
    (func $http (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_get_buffer_bytes"
    (func $buffer (param i32 i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_add_header_map_value"
    (func $add (param i32 i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_continue_stream" (func $go (param i32) (result i32)))
  (memory (export "memory") 1)
  (global $map (mut i32) (i32.const 0))
  (data (i32.const 0) "auth")
  (data (i32.const 16) "ask")
  (data (i32.const 32) "x-answer")
  (data (i32.const 48) "refused")
  (data (i32.const 64) "failed")
  (data (i32.const 256) "{data}")
  (func (export "proxy_on_memory_allocate") (param i32) (result i32) (i32.const 4096))
  (func (export "proxy_on_vm_start") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_configure") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_context_create") (param i32 i32))
  (func $tell (param $p i32) (param $n i32)
    (drop (call $add (global.get $map) (i32.const 32) (i32.const 8) (local.get $p) (local.get $n))))
  (func $ask (result i32)
    (if (call $http (i32.const 0) (i32.const 4) (i32.const 256) (i32.const {len})
        (i32.const 16) (i32.const 3) (i32.const 0) (i32.const 0) (i32.const 2000) (i32.const 128))
      (then (call $tell (i32.const 48) (i32.const 7)) (return (i32.const 0))))
    (i32.const 1))
  (func (export "proxy_on_request_headers") (param i32 i32 i32) (result i32)
    (global.set $map (i32.const 0))
    (call $ask))
  (func (export "proxy_on_request_body") (param i32 i32 i32) (result i32) (i32.const 0))
  (func (export "proxy_on_response_headers") (param i32 i32 i32) (result i32)
    (global.set $map (i32.const 2))
    (call $ask))
  (func (export "proxy_on_http_call_response") (param i32 i32 i32 i32 i32)
    (if (local.get 2)
      (then
        (drop (call $buffer (i32.const 4) (i32.const 0) (local.get 3) (i32.const 132) (i32.const 136)))
        (call $tell (i32.load (i32.const 132)) (i32.load (i32.const 136))))
      (else (call $tell (i32.const 64) (i32.const 6))))
    (drop (call $go (i32.const 0)))))"#,
        len = map.len(),
    );
    let bytes = wat::parse_str(wat).unwrap();
    let sha256 = proxelo_snapshot::hex(&openssl::sha::sha256(&bytes));
    proxelo_server::store_wasm_module(&sha256, &bytes).unwrap();
    let upstream = |addr: SocketAddr| ir::Upstream {
        targets: vec![ir::Target {
            address: addr.to_string(),
            weight: 1,
            ..Default::default()
        }],
        ..Default::default()
    };
    let run = |clusters: Vec<ir::wasm_filter::Cluster>| {
        let mut route = answer(
            "",
            Access {
                wasm: vec![ir::WasmFilter {
                    name: "p".into(),
                    clusters,
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
        route.action = Some(Action {
            kind: Some(action::Kind::Proxy(ir::ProxyAction {
                upstream: 0,
                ..Default::default()
            })),
        });
        let module = ir::WasmModule {
            sha256: sha256.clone(),
        };
        let addr = start_upstreams(
            vec![route],
            vec![module],
            vec![upstream(call_origin()), upstream(common::free_addr())],
        );
        // Twice, so an instance is used again.
        get(addr, "/", "");
        let (head, body) = get(addr, "/", "");
        assert_eq!(&head[9..12], "200", "{head}");
        (header(&head, "x-answer").join(","), body)
    };
    let cluster = |upstream| ir::wasm_filter::Cluster {
        name: "auth".into(),
        upstream,
    };
    let want = |a: &str| (a.to_owned(), format!("saw {a}"));
    assert_eq!(run(vec![cluster(0)]), want("called"));
    assert_eq!(run(vec![cluster(1)]), want("failed"));
    assert_eq!(run(vec![]), want("refused"));
}

/// Answers with "got " and the request's body, framed as the path says.
fn body_origin() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut raw = Vec::new();
            let mut b = [0; 4096];
            let body = loop {
                let n = s.read(&mut b).unwrap_or(0);
                raw.extend_from_slice(&b[..n]);
                let text = String::from_utf8(raw.clone()).unwrap();
                if let Some((head, rest)) = text.split_once("\r\n\r\n") {
                    if head.contains("Transfer-Encoding: chunked") {
                        if rest.ends_with("0\r\n\r\n") {
                            break rest.replace("\r\n", "|");
                        }
                    } else {
                        let lengths = header(head, "content-length");
                        assert!(lengths.len() < 2, "{head}");
                        let want = lengths.first().map_or(0, |v| v.parse().unwrap());
                        assert!(rest.len() <= want, "{text}");
                        if rest.len() == want {
                            break rest.to_owned();
                        }
                    }
                }
                if n == 0 {
                    break String::new();
                }
            };
            let path = String::from_utf8(raw).unwrap();
            let path = path.split(' ').nth(1).unwrap_or_default().to_owned();
            let body = match path.as_str() {
                "/big" => "b".repeat(200),
                _ => format!("got {body}"),
            };
            let n = body.len();
            let head = "HTTP/1.1 200 OK\r\nConnection: close\r\n";
            let _ = match path.as_str() {
                "/chunked" => {
                    let (a, z) = body.split_at(2);
                    write!(
                        s,
                        "{head}Transfer-Encoding: chunked\r\n\r\n2\r\n{a}\r\n{:x}\r\n{z}\r\n0\r\n\r\n",
                        z.len()
                    )
                }
                "/trailers" => write!(
                    s,
                    "{head}Transfer-Encoding: chunked\r\n\r\n{n:x}\r\n{body}\r\n0\r\nX-Up: 1\r\n\r\n"
                ),
                "/close" => write!(s, "{head}\r\n{body}"),
                "/events" => write!(
                    s,
                    "{head}Content-Type: text/event-stream\r\nContent-Length: {n}\r\n\r\n{body}"
                ),
                _ => write!(s, "{head}Content-Length: {n}\r\n\r\n{body}"),
            };
        }
    });
    addr
}

/// Plugins change request and response bodies of any framing, and the
/// messages end where the changed bodies do.
fn wasm_bodies() {
    // Puts "<<" in front of a body, or with `size` replaces it.
    let start = |size: u32, text: &str| {
        let wat = format!(
            r#"(module
  (import "env" "proxy_set_buffer_bytes"
    (func $set (param i32 i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_remove_header_map_value"
    (func $remove (param i32 i32 i32) (result i32)))
  (import "env" "proxy_set_property"
    (func $property (param i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_add_header_map_value"
    (func $add (param i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 64) "x-newx-bad")
  (data (i32.const 0) "{text}")
  (data (i32.const 32) "response\00reason")
  (data (i32.const 48) "Fine\0d\0a")
  (data (i32.const 16) "content-length")
  (func (export "proxy_on_memory_allocate") (param i32) (result i32) (i32.const 1024))
  (func (export "proxy_on_vm_start") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_configure") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_context_create") (param i32 i32))
  (func (export "proxy_on_request_headers") (param i32 i32 i32) (result i32)
    (drop (call $remove (i32.const 0) (i32.const 16) (i32.const 14)))
    (i32.const 0))
  (func (export "proxy_on_request_body") (param i32 i32 i32) (result i32)
    (drop (call $set (i32.const 0) (i32.const 0) (i32.const {size}) (i32.const 0) (i32.const {n})))
    (i32.const 0))
  (func (export "proxy_on_response_headers") (param i32 i32 i32) (result i32)
    (drop (call $remove (i32.const 2) (i32.const 16) (i32.const 14)))
    (drop (call $property (i32.const 32) (i32.const 15) (i32.const 48) (i32.const 4)))
    ;; Refused: it would end the line.
    (drop (call $property (i32.const 32) (i32.const 15) (i32.const 48) (i32.const 6)))
    (i32.const 0))
  (func (export "proxy_on_response_trailers") (param i32 i32) (result i32)
    (drop (call $add (i32.const 3) (i32.const 64) (i32.const 5) (i32.const 48) (i32.const 4)))
    ;; Left out: it would end the line.
    (drop (call $add (i32.const 3) (i32.const 69) (i32.const 5) (i32.const 48) (i32.const 6)))
    (i32.const 0))
  (func (export "proxy_on_response_body") (param i32 i32 i32) (result i32)
    (drop (call $set (i32.const 1) (i32.const 0) (i32.const {size}) (i32.const 0) (i32.const {n})))
    (i32.const 0)))"#,
            n = text.len(),
        );
        let bytes = wat::parse_str(wat).unwrap();
        let sha256 = proxelo_snapshot::hex(&openssl::sha::sha256(&bytes));
        proxelo_server::store_wasm_module(&sha256, &bytes).unwrap();
        let mut route = answer(
            "",
            Access {
                wasm: vec![ir::WasmFilter {
                    name: "p".into(),
                    request_body: true,
                    response_body: true,
                    max_body: 100,
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
        route.action = Some(Action {
            kind: Some(action::Kind::Proxy(ir::ProxyAction {
                upstream: 0,
                pass_trailers: true,
                ..Default::default()
            })),
        });
        start_upstreams(
            vec![route],
            vec![ir::WasmModule { sha256 }],
            vec![ir::Upstream {
                targets: vec![ir::Target {
                    address: body_origin().to_string(),
                    weight: 1,
                    ..Default::default()
                }],
                ..Default::default()
            }],
        )
    };
    let talk = |addr: SocketAddr, raw: &str| {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(raw.as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    };
    let post = |path: &str, body: &str, last: bool| {
        format!(
            "POST {path} HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n{}\r\n{body}",
            body.len(),
            if last { "Connection: close\r\n" } else { "" },
        )
    };
    let addr = start(0, "<<");
    let one = |path: &str| talk(addr, &post(path, "hi", true));

    let r = one("/");
    assert!(r.starts_with("HTTP/1.1 200 Fine\r\n"), "{r}");
    assert_eq!(header(&r, "content-length"), ["10"], "{r}");
    assert!(r.ends_with("\r\n\r\n<<got <<hi"), "{r}");
    let r = one("/chunked");
    assert!(header(&r, "content-length").is_empty(), "{r}");
    assert!(r.ends_with("\r\n\r\na\r\n<<got <<hi\r\n0\r\n\r\n"), "{r}");
    let r = one("/trailers");
    assert!(
        r.ends_with("<<got <<hi\r\n0\r\nX-Up: 1\r\nx-new: Fine\r\n\r\n"),
        "{r}"
    );
    let r = one("/close");
    assert!(r.contains("<<got <<hi"), "{r}");
    // Too long for the plugin, and a stream: neither is touched.
    let r = one("/big");
    assert_eq!(header(&r, "content-length"), ["200"], "{r}");
    assert!(r.ends_with(&format!("\r\n\r\n{}", "b".repeat(200))), "{r}");
    let r = one("/events");
    assert!(r.ends_with("\r\n\r\ngot <<hi"), "{r}");

    // What follows on the connection is still found.
    let chunked = "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n1\r\ny\r\n0\r\n\r\n";
    let r = talk(
        addr,
        &format!(
            "{}{chunked}{}",
            post("/", "one", false),
            post("/", "two", true)
        ),
    );
    assert_eq!(r.matches("HTTP/1.1 200").count(), 3, "{r}");
    for want in ["<<got <<one", "<<got <<xy", "<<got <<two"] {
        assert!(r.contains(want), "{want}: {r}");
    }

    // Emptied both ways.
    let r = talk(
        start(1000, ""),
        &format!("{}{}", post("/", "one", false), post("/", "two", true)),
    );
    assert_eq!(r.matches("HTTP/1.1 200").count(), 2, "{r}");
    assert_eq!(header(&r, "content-length")[0], "0", "{r}");
    assert!(!r.contains("got"), "{r}");
}
