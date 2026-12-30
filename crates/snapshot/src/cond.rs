//! Route conditions: methods, headers, query arguments and a CEL expression,
//! checked after the path picked a route.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};

use cel::{Context, Env, Program, Value};
use proxelo_api::snapshot::v1::{self as ir, value_match};

use crate::runtime::{MatchError, Pattern};

/// What conditions read from a request.
pub trait Facts {
    /// Uppercase method as sent.
    fn method(&self) -> &[u8];
    /// Normalized path after rewrites.
    fn path(&self) -> &[u8];
    /// Request target as sent.
    fn uri(&self) -> &[u8];
    /// Query string without `?`.
    fn args(&self) -> &[u8];
    /// Lowercase host without port, empty when the request has none.
    fn host(&self) -> &[u8];
    fn scheme(&self) -> &[u8];
    fn remote_addr(&self) -> IpAddr;
    /// Calls `f` with each header name and value in request order until it
    /// returns true; returns whether it did.
    fn find_header(&self, f: &mut dyn FnMut(&[u8], &[u8]) -> bool) -> bool;
}

/// The conditions of one route. All must hold.
#[derive(Debug)]
pub struct Cond {
    methods: Box<[Box<[u8]>]>,
    headers: Box<[ValueMatch]>,
    query: Box<[ValueMatch]>,
    expr: Option<Expr>,
}

#[derive(Debug)]
struct ValueMatch {
    /// Lowercase for headers.
    name: Box<[u8]>,
    op: Op,
}

#[derive(Debug)]
enum Op {
    Present,
    Absent,
    Equals(Box<[u8]>),
    Prefix(Box<[u8]>),
    Suffix(Box<[u8]>),
    Contains(Box<[u8]>),
    Regex(Pattern),
}

pub struct Expr {
    source: Box<str>,
    program: Program,
}

impl Expr {
    /// Compiles a CEL expression over `request`.
    pub(crate) fn compile(source: &str) -> Result<Self, String> {
        let program = ENV.compile(source).map_err(|e| e.to_string())?;
        Ok(Self {
            source: source.into(),
            program,
        })
    }

    /// Whether the expression is true for the request; an evaluation error
    /// is false.
    pub fn eval(&self, f: &dyn Facts) -> bool {
        let mut ctx = Context::with_env(Arc::clone(&ENV));
        ctx.add_variable_from_value("request", request(f));
        matches!(self.program.execute(&ctx), Ok(Value::Bool(true)))
    }

    /// `eval` with `auth`, what is known of the client.
    pub fn eval_auth(&self, f: &dyn Facts, auth: &Auth<'_>) -> bool {
        let mut ctx = Context::with_env(Arc::clone(&ENV));
        ctx.add_variable_from_value("request", request(f));
        ctx.add_variable_from_value("auth", auth.value());
        matches!(self.program.execute(&ctx), Ok(Value::Bool(true)))
    }

    /// `eval` with `response`, the answer so far.
    pub fn eval_response(&self, f: &dyn Facts, r: &Response) -> bool {
        let int = |n: u64| Value::Int(i64::try_from(n).unwrap_or(i64::MAX));
        let mut ctx = Context::with_env(Arc::clone(&ENV));
        ctx.add_variable_from_value("request", request(f));
        ctx.add_variable_from_value(
            "response",
            HashMap::from([
                ("code".to_string(), Value::Int(r.code.into())),
                ("size".to_string(), int(r.size)),
                ("duration_ms".to_string(), int(r.duration_ms)),
                (
                    "grpc_status".to_string(),
                    Value::Int(r.grpc_status.map_or(-1, i64::from)),
                ),
                (
                    "event".to_string(),
                    Value::String(Arc::new(r.event.to_string())),
                ),
                (
                    "flag".to_string(),
                    Value::String(Arc::new(r.flag.to_string())),
                ),
                ("headers".to_string(), r.headers.clone().into()),
            ]),
        );
        matches!(self.program.execute(&ctx), Ok(Value::Bool(true)))
    }
}

/// The answer to a request: the `response` variable, with the fields of
/// proxelo.expr.v1.Response.
pub struct Response {
    pub code: u16,
    pub size: u64,
    pub duration_ms: u64,
    pub grpc_status: Option<u32>,
    pub event: &'static str,
    /// Envoy's response flag; empty: none.
    pub flag: &'static str,
    /// By lowercase name; only for [`LocalReplies::custom`](crate::LocalReplies).
    pub headers: HashMap<String, String>,
}

/// Who the earlier access checks found the client to be: the `auth`
/// variable, with the fields of proxelo.expr.v1.Auth.
#[derive(Default)]
pub struct Auth<'a> {
    pub user: &'a [u8],
    pub claims: Option<&'a serde_json::Value>,
    pub cert_subject: &'a str,
    pub cert_issuer: &'a str,
    pub oidc_subject: &'a [u8],
    pub oidc_email: &'a [u8],
    /// SPIFFE ID of a mesh client.
    pub principal: &'a str,
    /// The connection's ends, those of its PROXY protocol header if any.
    pub source: Option<SocketAddr>,
    pub destination: Option<SocketAddr>,
    pub server_name: &'a [u8],
    /// Normalized path before any rewrite.
    pub request_path: &'a [u8],
}

/// Allow and deny expressions over `request` and `auth`.
#[derive(Debug)]
pub struct Authorization {
    deny: Box<[Expr]>,
    allow: Box<[Expr]>,
}

impl Authorization {
    /// Errors name the field below the authorization.
    pub(crate) fn build(a: &ir::Authorization) -> Result<Self, (String, String)> {
        if a.deny.is_empty() && a.allow.is_empty() {
            return Err(("allow".into(), "needs allow or deny".into()));
        }
        let list = |field: &str, exprs: &[String]| {
            exprs
                .iter()
                .enumerate()
                .map(|(i, e)| Expr::compile(e).map_err(|e| (format!("{field}[{i}]"), e)))
                .collect::<Result<Box<[_]>, _>>()
        };
        Ok(Self {
            deny: list("deny", &a.deny)?,
            allow: list("allow", &a.allow)?,
        })
    }

    /// Whether every one of `list` lets the request pass. A deny expression
    /// denies unless it is false, so also when it cannot be evaluated.
    pub fn pass(list: &[Self], f: &dyn Facts, auth: &Auth<'_>) -> bool {
        if list.is_empty() {
            return true;
        }
        let mut ctx = Context::with_env(Arc::clone(&ENV));
        ctx.add_variable_from_value("request", request(f));
        ctx.add_variable_from_value("auth", auth.value());
        let is = |e: &Expr, want: bool| matches!(e.program.execute(&ctx), Ok(Value::Bool(b)) if b == want);
        list.iter().all(|a| {
            a.deny.iter().all(|e| is(e, false))
                && (a.allow.is_empty() || a.allow.iter().any(|e| is(e, true)))
        })
    }
}

fn ip(a: Option<SocketAddr>) -> String {
    a.map_or_else(String::new, |a| a.ip().to_canonical().to_string())
}

impl Auth<'_> {
    fn value(&self) -> HashMap<String, Value> {
        HashMap::from([
            ("user".to_string(), text(self.user)),
            (
                "claims".to_string(),
                self.claims
                    .map_or_else(|| HashMap::<String, Value>::new().into(), json),
            ),
            ("cert_subject".to_string(), self.cert_subject.into()),
            ("cert_issuer".to_string(), self.cert_issuer.into()),
            ("oidc_subject".to_string(), text(self.oidc_subject)),
            ("oidc_email".to_string(), text(self.oidc_email)),
            ("principal".to_string(), self.principal.into()),
            ("source_ip".to_string(), ip(self.source).into()),
            ("destination_ip".to_string(), ip(self.destination).into()),
            (
                "destination_port".to_string(),
                Value::Int(self.destination.map_or(0, |a| i64::from(a.port()))),
            ),
            ("server_name".to_string(), text(self.server_name)),
            ("request_path".to_string(), text(self.request_path)),
        ])
    }
}

/// JSON as CEL sees a google.protobuf.Struct: every number is a double.
fn json(v: &serde_json::Value) -> Value {
    use serde_json::Value as J;
    match v {
        J::Null => Value::Null,
        J::Bool(b) => Value::Bool(*b),
        J::Number(n) => Value::Float(n.as_f64().unwrap_or(f64::NAN)),
        J::String(s) => s.as_str().into(),
        J::Array(a) => a.iter().map(json).collect::<Vec<_>>().into(),
        J::Object(o) => o
            .iter()
            .map(|(k, v)| (k.clone(), json(v)))
            .collect::<HashMap<_, _>>()
            .into(),
    }
}

impl PartialEq for Expr {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
    }
}

impl Eq for Expr {}

impl std::fmt::Debug for Expr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Expr({:?})", self.source)
    }
}

/// The CEL environment of route expressions: the standard library and the
/// network extension (`cidr`, `ip`), as the control plane checks them with.
static ENV: LazyLock<Arc<Env>> = LazyLock::new(|| {
    let mut env = Env::stdlib();
    env.add_extension(cel::extensions::network)
        .expect("the network extension registers once");
    Arc::new(env)
});

impl Cond {
    /// Builds the conditions of `r`, `None` when it has none. Errors name the
    /// field below the route.
    pub(crate) fn build(r: &ir::Route) -> Result<Option<Self>, (String, String)> {
        if r.methods.is_empty() && r.headers.is_empty() && r.query.is_empty() && r.expr.is_empty() {
            return Ok(None);
        }
        let expr = if r.expr.is_empty() {
            None
        } else {
            Some(Expr::compile(&r.expr).map_err(|e| ("expr".to_string(), e))?)
        };
        Ok(Some(Self {
            methods: r.methods.iter().map(|m| m.as_bytes().into()).collect(),
            headers: value_matches(&r.headers, "headers", true)?,
            query: value_matches(&r.query, "query", false)?,
            expr,
        }))
    }

    /// Whether every condition holds for the request. With `cors`, a
    /// preflight request also has the method it asks for.
    pub fn holds(&self, f: &dyn Facts, cors: bool) -> Result<bool, MatchError> {
        let listed = |method: &[u8]| self.methods.iter().any(|m| **m == *method);
        if !self.methods.is_empty()
            && !listed(f.method())
            && !(cors
                && f.method() == b"OPTIONS"
                && f.find_header(&mut |n, _| n.eq_ignore_ascii_case(b"origin"))
                && f.find_header(&mut |n, v| {
                    n.eq_ignore_ascii_case(b"access-control-request-method") && listed(v)
                }))
        {
            return Ok(false);
        }
        for h in &self.headers {
            let mut err = None;
            let mut seen = false;
            let found = f.find_header(&mut |name, value| {
                if !name.eq_ignore_ascii_case(&h.name) {
                    return false;
                }
                seen = true;
                h.op.test(value).unwrap_or_else(|e| {
                    err = Some(e);
                    true
                })
            });
            if let Some(e) = err {
                return Err(e);
            }
            if !h.op.holds(seen, found) {
                return Ok(false);
            }
        }
        for q in &self.query {
            let mut seen = false;
            let mut found = false;
            for (name, value) in args(f.args()) {
                if name == &*q.name {
                    seen = true;
                    if q.op.test(value)? {
                        found = true;
                        break;
                    }
                }
            }
            if !q.op.holds(seen, found) {
                return Ok(false);
            }
        }
        if let Some(e) = &self.expr {
            // An evaluation error, such as a missing map key, is no match.
            return Ok(e.eval(f));
        }
        Ok(true)
    }
}

fn value_matches(
    ms: &[ir::ValueMatch],
    field: &str,
    lower: bool,
) -> Result<Box<[ValueMatch]>, (String, String)> {
    ms.iter()
        .enumerate()
        .map(|(i, m)| {
            let at = format!("{field}[{i}]");
            let v = || m.value.as_bytes().into();
            let op = match m.op() {
                value_match::Op::Unspecified => {
                    return Err((format!("{at}.op"), "unspecified".to_string()));
                }
                value_match::Op::Present => Op::Present,
                value_match::Op::Absent => Op::Absent,
                value_match::Op::Equals => Op::Equals(v()),
                value_match::Op::Prefix => Op::Prefix(v()),
                value_match::Op::Suffix => Op::Suffix(v()),
                value_match::Op::Contains => Op::Contains(v()),
                value_match::Op::Regex => Op::Regex(
                    Pattern::new(&m.value, false).map_err(|e| (format!("{at}.value"), e))?,
                ),
            };
            if m.name.is_empty() {
                return Err((format!("{at}.name"), "empty".to_string()));
            }
            let name = if lower {
                m.name.to_ascii_lowercase()
            } else {
                m.name.clone()
            };
            Ok(ValueMatch {
                name: name.into_bytes().into(),
                op,
            })
        })
        .collect()
}

impl Op {
    /// Whether one value satisfies a value operator. Presence operators are
    /// decided by [`Op::holds`].
    fn test(&self, v: &[u8]) -> Result<bool, MatchError> {
        Ok(match self {
            Self::Present | Self::Absent => true,
            Self::Equals(x) => v == &**x,
            Self::Prefix(x) => v.starts_with(x),
            Self::Suffix(x) => v.ends_with(x),
            Self::Contains(x) => x.is_empty() || v.windows(x.len()).any(|w| w == &**x),
            Self::Regex(p) => p.is_match(v)?,
        })
    }

    /// `seen`: the name occurs; `found`: a value passed [`Op::test`].
    fn holds(&self, seen: bool, found: bool) -> bool {
        match self {
            Self::Absent => !seen,
            _ => found,
        }
    }
}

/// `name=value` pairs of a query string; a pair without `=` has an empty
/// value.
fn args(q: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    q.split(|&c| c == b'&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| match kv.iter().position(|&c| c == b'=') {
            Some(i) => (&kv[..i], &kv[i + 1..]),
            None => (kv, &b""[..]),
        })
}

fn text(b: &[u8]) -> Value {
    String::from_utf8_lossy(b).into_owned().into()
}

/// The `request` variable: a map with the fields of proxelo.expr.v1.Request.
fn request(f: &dyn Facts) -> HashMap<String, Value> {
    let mut headers: HashMap<String, String> = HashMap::new();
    f.find_header(&mut |name, value| {
        let value = String::from_utf8_lossy(value);
        headers
            .entry(String::from_utf8_lossy(name).to_ascii_lowercase())
            .and_modify(|v| {
                v.push_str(", ");
                v.push_str(&value);
            })
            .or_insert_with(|| value.into_owned());
        false
    });
    let mut query: HashMap<String, Value> = HashMap::new();
    for (name, value) in args(f.args()) {
        query
            .entry(String::from_utf8_lossy(name).into_owned())
            .or_insert_with(|| text(value));
    }
    let headers: HashMap<String, Value> = headers.into_iter().map(|(k, v)| (k, v.into())).collect();
    HashMap::from([
        ("method".to_string(), text(f.method())),
        ("path".to_string(), text(f.path())),
        ("uri".to_string(), text(f.uri())),
        ("args".to_string(), text(f.args())),
        ("host".to_string(), text(f.host())),
        ("scheme".to_string(), text(f.scheme())),
        (
            "remote_addr".to_string(),
            f.remote_addr().to_string().into(),
        ),
        ("headers".to_string(), headers.into()),
        ("query".to_string(), query.into()),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Req {
        method: &'static str,
        args: &'static str,
        headers: Vec<(&'static str, &'static str)>,
    }

    impl Facts for Req {
        fn method(&self) -> &[u8] {
            self.method.as_bytes()
        }
        fn path(&self) -> &[u8] {
            b"/a"
        }
        fn uri(&self) -> &[u8] {
            b"/a"
        }
        fn args(&self) -> &[u8] {
            self.args.as_bytes()
        }
        fn host(&self) -> &[u8] {
            b"example.com"
        }
        fn scheme(&self) -> &[u8] {
            b"http"
        }
        fn remote_addr(&self) -> IpAddr {
            IpAddr::from([10, 1, 2, 3])
        }
        fn find_header(&self, f: &mut dyn FnMut(&[u8], &[u8]) -> bool) -> bool {
            self.headers
                .iter()
                .any(|(n, v)| f(n.as_bytes(), v.as_bytes()))
        }
    }

    fn vm(name: &str, op: value_match::Op, value: &str) -> ir::ValueMatch {
        ir::ValueMatch {
            name: name.into(),
            op: op as i32,
            value: value.into(),
        }
    }

    #[test]
    fn authorizations() {
        let req = Req {
            method: "GET",
            args: "",
            headers: vec![("X-Team", "a")],
        };
        let claims = serde_json::json!({
            "roles": ["dev", "admin"], "level": 3, "org": {"id": "o1"}, "ok": true, "none": null
        });
        let auth = Auth {
            user: b"alice",
            claims: Some(&claims),
            cert_subject: "CN=a",
            ..Default::default()
        };
        let pass = |deny: &[&str], allow: &[&str]| {
            let list = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect();
            let a = Authorization::build(&ir::Authorization {
                deny: list(deny),
                allow: list(allow),
            })
            .unwrap();
            Authorization::pass(&[a], &req, &auth)
        };
        for e in [
            r#""admin" in auth.claims.roles"#,
            "auth.claims.level >= 3",
            "auth.claims.level == 3",
            "auth.claims.level == 3.0",
            r#"auth.claims.org.id == "o1" && auth.claims.ok"#,
            "auth.claims.none == null",
            r#"has(auth.claims.org) && !has(auth.claims.nope)"#,
            r#"auth.user == "alice" && auth.cert_subject == "CN=a" && size(auth.oidc_email) == 0"#,
            r#"auth.claims.roles.exists(r, r.startsWith("adm"))"#,
            r#"request.method == "GET" && request.headers["x-team"] == "a""#,
        ] {
            assert!(pass(&[], &[e]), "{e}");
            assert!(!pass(&[e], &[]), "deny {e}");
            assert!(!pass(&[e], &["true"]), "deny wins over allow: {e}");
        }
        // Any allow expression is enough, and a deny that is false passes.
        assert!(pass(&["false"], &["false", "true"]));
        assert!(pass(&["false"], &[]));
        assert!(!pass(&["false"], &["false"]));
        // What cannot be evaluated, or is no bool, never lets a request in.
        for e in [r#"auth.claims.nope == "x""#, "auth.claims.level"] {
            assert!(!pass(&[], &[e]), "{e}");
            assert!(!pass(&[e], &["true"]), "deny {e}");
        }
        assert!(Authorization::pass(&[], &req, &auth));
        let err = |deny: &[&str]| {
            Authorization::build(&ir::Authorization {
                deny: deny.iter().map(|s| (*s).to_string()).collect(),
                allow: vec![],
            })
            .unwrap_err()
            .0
        };
        assert_eq!(err(&["true", "auth.("]), "deny[1]");
        assert_eq!(err(&[]), "allow");
    }

    fn cond(r: ir::Route) -> Cond {
        Cond::build(&r).unwrap().unwrap()
    }

    #[test]
    fn conditions() {
        let req = Req {
            method: "GET",
            args: "v=2&flag&v=3",
            headers: vec![("X-Canary", "1"), ("Accept", "text/html")],
        };
        let yes = [
            ir::Route {
                methods: vec!["POST".into(), "GET".into()],
                ..Default::default()
            },
            ir::Route {
                headers: vec![vm("x-canary", value_match::Op::Equals, "1")],
                ..Default::default()
            },
            ir::Route {
                headers: vec![vm("X-Other", value_match::Op::Absent, "")],
                query: vec![
                    vm("flag", value_match::Op::Present, ""),
                    vm("v", value_match::Op::Equals, "3"),
                ],
                ..Default::default()
            },
            ir::Route {
                headers: vec![vm("accept", value_match::Op::Regex, "^text/")],
                ..Default::default()
            },
            // Needs the regex feature of the cel crate; without it every
            // such condition fails.
            ir::Route {
                expr: r#"request.path.matches("^/") && !request.path.matches("^none$")"#.into(),
                ..Default::default()
            },
            ir::Route {
                expr: r#"cidr("10.0.0.0/8").containsIP(ip(request.remote_addr)) && request.headers["x-canary"] == "1" && request.query.v == "2""#.into(),
                ..Default::default()
            },
        ];
        for r in yes {
            assert_eq!(cond(r.clone()).holds(&req, false), Ok(true), "{r:?}");
        }
        let no = [
            ir::Route {
                methods: vec!["POST".into()],
                ..Default::default()
            },
            ir::Route {
                headers: vec![vm("x-canary", value_match::Op::Absent, "")],
                ..Default::default()
            },
            ir::Route {
                query: vec![vm("V", value_match::Op::Present, "")],
                ..Default::default()
            },
            // A missing key is an evaluation error, which is no match.
            ir::Route {
                expr: r#"request.headers["x-none"] == "1""#.into(),
                ..Default::default()
            },
        ];
        for r in no {
            assert_eq!(cond(r.clone()).holds(&req, false), Ok(false), "{r:?}");
        }
        assert!(
            Cond::build(&ir::Route {
                expr: "request.(".into(),
                ..Default::default()
            })
            .is_err()
        );
    }

    /// What the control plane writes for Istio's AuthorizationPolicies.
    #[test]
    fn mesh_policy_expressions() {
        let req = Req {
            headers: vec![("Host", "api.shop:8080"), ("X-Team", "abc")],
            method: "GET",
            args: "",
        };
        let claims = serde_json::json!({"iss": "https://id", "sub": "u", "groups": ["ops", "dev"]});
        let auth = Auth {
            claims: Some(&claims),
            principal: "spiffe://cluster.local/ns/shop/sa/web",
            source: Some("[::ffff:10.1.2.3]:7000".parse().unwrap()),
            destination: Some("10.0.0.10:8080".parse().unwrap()),
            request_path: b"/api/1/x",
            ..Auth::default()
        };
        let holds = |e: &str| {
            let a = Authorization::build(&ir::Authorization {
                allow: vec![e.into()],
                deny: vec![],
            })
            .unwrap();
            let d = Authorization::build(&ir::Authorization {
                allow: vec![],
                deny: vec![e.into()],
            })
            .unwrap();
            let yes = Authorization::pass(&[a], &req, &auth);
            // Not merely an expression that cannot be evaluated.
            assert_eq!(yes, !Authorization::pass(&[d], &req, &auth), "{e}");
            yes
        };
        for (e, want) in [
            (r#"auth.principal.matches("^(?:.*/ns/sh.*/.*)$")"#, true),
            (
                r#"auth.principal.matches("^(?:spiffe://.+/ns/shop/(?:.+/|)sa/we(?:/.+)?)$")"#,
                false,
            ),
            (
                r#"(auth.source_ip != "" && cidr("10.1.0.0/16").containsIP(ip(auth.source_ip)))"#,
                true,
            ),
            (
                r#"(auth.source_ip != "" && cidr("fd00::/8").containsIP(ip(auth.source_ip)))"#,
                false,
            ),
            ("auth.destination_port == 8080", true),
            (
                r#"("host" in request.headers && request.headers["host"].matches("^(?:(?is)API\\.shop:.*)$"))"#,
                true,
            ),
            (r#"auth.request_path.matches("^(?:/api/[^/]+/x)$")"#, true),
            (
                r#"("x-none" in request.headers && request.headers["x-none"] == "a")"#,
                false,
            ),
            (
                r#"("groups" in auth.claims && (type(auth.claims["groups"]) == list ? auth.claims["groups"].exists(c, string(c) == "dev") : string(auth.claims["groups"]) == "dev"))"#,
                true,
            ),
            (
                r#"("iss" in auth.claims && (type(auth.claims["iss"]) == list ? auth.claims["iss"].exists(c, string(c) == "https://id") : string(auth.claims["iss"]) == "https://id"))"#,
                true,
            ),
            (
                r#"("azp" in auth.claims && (type(auth.claims["azp"]) == list ? auth.claims["azp"].exists(c, string(c) == "x") : string(auth.claims["azp"]) == "x"))"#,
                false,
            ),
        ] {
            assert_eq!(holds(e), want, "{e}");
        }
    }
}
