//! gRPC-JSON transcoding: HTTP requests matched by the `google.api.http`
//! rules of a descriptor set, and the messages between JSON and protobuf.
//! The JSON is grpc-gateway's: unknown fields are ignored, and fields with
//! default values are printed.
//! https://github.com/googleapis/googleapis/blob/master/google/api/http.proto

use prost::Message as _;
use prost_reflect::{
    DescriptorPool, DeserializeOptions, DynamicMessage, FieldDescriptor, Kind, MessageDescriptor,
    MethodDescriptor, SerializeOptions, Value,
};
use proxelo_api::snapshot::v1 as pb;
use serde_json::{Map, Value as Json};

#[derive(Debug, Clone)]
pub struct Transcoder {
    rules: Vec<Rule>,
    /// A request no rule matches goes on as it came.
    pub pass_unmatched: bool,
    /// The query parameters to ignore; `None` ignores every unknown one.
    ignored_query: Option<Vec<String>>,
}

/// How answers become JSON.
#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    pub omit_defaults: bool,
    pub enums_as_ints: bool,
    pub proto_names: bool,
    pub stream: StreamStyle,
    /// Errors keep their gRPC headers and have no body.
    pub plain_errors: bool,
}

/// How the messages of a server stream are sent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StreamStyle {
    /// Lines of `{"result": ...}`, then `{"error": ...}` for a failure.
    #[default]
    Results,
    Array,
    Lines,
    Events,
}

/// One HTTP binding of a method.
#[derive(Debug, Clone)]
pub struct Rule {
    http_method: String,
    segments: Vec<Segment>,
    verb: String,
    vars: Vec<Var>,
    body: Body,
    response_body: Option<FieldDescriptor>,
    /// `/package.Service/Method`.
    pub path: String,
    input: MessageDescriptor,
    output: MessageDescriptor,
    pub server_streaming: bool,
    pub options: Options,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Literal(String),
    /// `*`: one segment.
    One,
    /// `**`: the rest, also none.
    Rest,
}

/// A variable: the segments `from..to` of the template.
#[derive(Debug, Clone)]
struct Var {
    fields: Vec<FieldDescriptor>,
    from: usize,
    to: usize,
}

#[derive(Debug, Clone)]
enum Body {
    None,
    /// `*`: every field the path does not bind.
    All,
    Field(FieldDescriptor),
}

/// A request matched to a rule, with the path's variables.
#[derive(Debug)]
pub struct Matched<'a> {
    pub rule: &'a Rule,
    vars: Vec<(&'a [FieldDescriptor], String)>,
    /// The query has a parameter that is refused.
    pub unknown_query: bool,
}

impl Transcoder {
    /// From a serialized `FileDescriptorSet` with its imports, for the
    /// methods of `services`, or of every service when there are none.
    pub fn build(descriptors: &[u8], services: &[String]) -> Result<Self, String> {
        Self::with_rules(descriptors, services, false)
    }

    /// With `auto`, methods without a rule are served by their gRPC path.
    fn with_rules(descriptors: &[u8], services: &[String], auto: bool) -> Result<Self, String> {
        let pool = DescriptorPool::decode(descriptors).map_err(|e| e.to_string())?;
        let mut rules = Vec::new();
        let chosen: Vec<_> = if services.is_empty() {
            pool.services().collect()
        } else {
            services
                .iter()
                .map(|s| {
                    pool.get_service_by_name(s)
                        .ok_or_else(|| format!("no service {s:?}"))
                })
                .collect::<Result<_, _>>()?
        };
        let http = pool.get_extension_by_name("google.api.http");
        for method in chosen.iter().flat_map(|s| s.methods()) {
            let options = method.options();
            let Some(http) = http.as_ref().filter(|h| options.has_extension(h)) else {
                if auto && !method.is_client_streaming() {
                    rules.push(Rule::auto(&method));
                }
                continue;
            };
            let value = options.get_extension(http);
            let Some(rule) = value.as_message() else {
                continue;
            };
            let at = |e: String| format!("{}: {e}", method.full_name());
            rules.push(Rule::build(&method, rule).map_err(at)?);
            for more in list(rule, "additional_bindings") {
                rules.push(Rule::build(&method, more).map_err(at)?);
            }
        }
        if rules.is_empty() {
            return Err("no method has a google.api.http rule".into());
        }
        Ok(Self {
            rules,
            pass_unmatched: false,
            ignored_query: None,
        })
    }

    pub(crate) fn from_snapshot(t: &pb::GrpcTranscoder) -> Result<Self, String> {
        let options = Options {
            omit_defaults: t.omit_defaults,
            enums_as_ints: t.enums_as_ints,
            proto_names: t.proto_names,
            stream: match t.stream() {
                pb::TranscoderStream::Unspecified => StreamStyle::Results,
                pb::TranscoderStream::Array => StreamStyle::Array,
                pb::TranscoderStream::Lines => StreamStyle::Lines,
                pb::TranscoderStream::Events => StreamStyle::Events,
            },
            plain_errors: t.plain_errors,
        };
        let mut out = Self::with_rules(&t.descriptors, &t.services, t.auto_mapping)?;
        out.pass_unmatched = t.pass_unmatched;
        out.ignored_query = t.strict_query.then(|| t.ignored_query.clone());
        for r in &mut out.rules {
            r.options = options;
        }
        Ok(out)
    }

    /// The rule for a request; literal segments win over `*`, and `*` over
    /// `**`. `path` is decoded.
    pub fn find(&self, http_method: &[u8], path: &[u8], query: &[u8]) -> Option<Matched<'_>> {
        let path = std::str::from_utf8(path).ok()?.strip_prefix('/')?;
        self.rules
            .iter()
            .filter(|r| r.http_method.as_bytes() == http_method)
            .filter_map(|r| Some((r, r.matches(path)?)))
            // The first of equals, as max_by_key takes the last.
            .rev()
            .max_by_key(|(r, _)| r.rank())
            .map(|(rule, vars)| Matched {
                rule,
                vars,
                unknown_query: self.ignored_query.as_ref().is_some_and(|ignored| {
                    form(query).into_iter().any(|(name, _)| {
                        !ignored.contains(&name) && resolve(&rule.input, &name).is_none()
                    })
                }),
            })
    }
}

fn text(m: &DynamicMessage, field: &str) -> String {
    m.get_field_by_name(field)
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn list<'a>(m: &'a DynamicMessage, field: &str) -> Vec<&'a DynamicMessage> {
    // Borrowed fields only come from the iterator.
    m.fields()
        .find(|(f, _)| f.name() == field)
        .and_then(|(_, v)| v.as_list())
        .map(|l| l.iter().filter_map(Value::as_message).collect())
        .unwrap_or_default()
}

impl Rule {
    fn build(method: &MethodDescriptor, rule: &DynamicMessage) -> Result<Self, String> {
        if method.is_client_streaming() {
            return Err("client streaming has no HTTP form".into());
        }
        let (http_method, template) = ["get", "put", "post", "delete", "patch"]
            .iter()
            .find(|f| rule.has_field_by_name(f))
            .map(|f| (f.to_uppercase(), text(rule, f)))
            .or_else(|| {
                let custom = rule.get_field_by_name("custom")?;
                let custom = custom.as_message()?;
                Some((text(custom, "kind"), text(custom, "path")))
            })
            .ok_or("the rule has no pattern")?;
        let input = method.input();
        let output = method.output();
        let (segments, vars, verb) = parse(&template, &input)?;
        let field = |m: &MessageDescriptor, name: &str| {
            m.get_field_by_name(name)
                .ok_or_else(|| format!("{} has no field {name:?}", m.full_name()))
        };
        let body = match text(rule, "body").as_str() {
            "" => Body::None,
            "*" => Body::All,
            name => Body::Field(field(&input, name)?),
        };
        let response_body = match text(rule, "response_body").as_str() {
            "" => None,
            name => Some(field(&output, name)?),
        };
        Ok(Self {
            http_method,
            segments,
            verb,
            vars,
            body,
            response_body,
            path: format!("/{}/{}", method.parent_service().full_name(), method.name()),
            input,
            output,
            server_streaming: method.is_server_streaming(),
            options: Options::default(),
        })
    }

    /// `POST /package.Service/Method` with the message as the body.
    fn auto(method: &MethodDescriptor) -> Self {
        let service = method.parent_service().full_name().to_owned();
        Self {
            http_method: "POST".into(),
            path: format!("/{service}/{}", method.name()),
            segments: vec![
                Segment::Literal(service),
                Segment::Literal(method.name().into()),
            ],
            verb: String::new(),
            vars: Vec::new(),
            body: Body::All,
            response_body: None,
            input: method.input(),
            output: method.output(),
            server_streaming: method.is_server_streaming(),
            options: Options::default(),
        }
    }

    /// Ordered as the more specific is greater.
    fn rank(&self) -> (Vec<u8>, bool) {
        let kinds = self.segments.iter().map(|s| match s {
            Segment::Literal(_) => 2,
            Segment::One => 1,
            Segment::Rest => 0,
        });
        (kinds.collect(), !self.verb.is_empty())
    }

    /// The variables' values when the path matches.
    fn matches(&self, path: &str) -> Option<Vec<(&[FieldDescriptor], String)>> {
        let path = if self.verb.is_empty() {
            path
        } else {
            path.strip_suffix(self.verb.as_str())?.strip_suffix(':')?
        };
        let parts: Vec<&str> = if path.is_empty() {
            Vec::new()
        } else {
            path.split('/').collect()
        };
        // `**` is last, so segment i of the template starts at part i.
        let rest = self.segments.last() == Some(&Segment::Rest);
        let fixed = self.segments.len() - usize::from(rest);
        if parts.len() < fixed || !rest && parts.len() != fixed {
            return None;
        }
        for (s, p) in self.segments[..fixed].iter().zip(&parts) {
            match s {
                Segment::Literal(l) if l != p => return None,
                _ if p.is_empty() => return None,
                _ => {}
            }
        }
        let vars = self.vars.iter().map(|v| {
            let to = if rest && v.to == self.segments.len() {
                parts.len()
            } else {
                v.to
            };
            (v.fields.as_slice(), parts[v.from..to].join("/"))
        });
        Some(vars.collect())
    }

    /// The request message; `None` for a body or value that does not fit it.
    fn request(
        &self,
        vars: &[(&[FieldDescriptor], String)],
        query: &[u8],
        body: &[u8],
    ) -> Option<Vec<u8>> {
        let mut root = Map::new();
        let body = body.trim_ascii();
        if !body.is_empty() {
            let json = || serde_json::from_slice::<Json>(body).ok();
            match &self.body {
                Body::None => {}
                Body::All => match json()? {
                    Json::Object(m) => root = m,
                    _ => return None,
                },
                Body::Field(f) => {
                    root.insert(f.json_name().to_owned(), json()?);
                }
            }
        }
        if !matches!(self.body, Body::All) {
            for (name, value) in form(query) {
                let Some(fields) = resolve(&self.input, &name) else {
                    continue;
                };
                // The path and the body come before the query.
                let bound = vars.iter().any(|(v, _)| *v == fields.as_slice())
                    || matches!(&self.body, Body::Field(f) if *f == fields[0]);
                if !bound {
                    put(&mut root, &fields, &value, false)?;
                }
            }
        }
        for (fields, value) in vars {
            put(&mut root, fields, value, true)?;
        }
        let options = DeserializeOptions::new().deny_unknown_fields(false);
        DynamicMessage::deserialize_with_options(self.input.clone(), Json::Object(root), &options)
            .ok()
            .map(|m| m.encode_to_vec())
    }

    /// The JSON of a response message; `None` when it does not decode.
    pub fn response(&self, message: &[u8]) -> Option<Vec<u8>> {
        let m = DynamicMessage::decode(self.output.clone(), message).ok()?;
        let options = SerializeOptions::new()
            .skip_default_fields(self.options.omit_defaults)
            .use_enum_numbers(self.options.enums_as_ints)
            .use_proto_field_name(self.options.proto_names);
        let mut v = m
            .serialize_with_options(serde_json::value::Serializer, &options)
            .ok()?;
        if let Some(f) = &self.response_body {
            v = v
                .get_mut(if self.options.proto_names {
                    f.name()
                } else {
                    f.json_name()
                })
                .map(Json::take)
                .unwrap_or(Json::Null);
        }
        serde_json::to_vec(&v).ok()
    }
}

impl Matched<'_> {
    /// [`Rule::request`] of this request.
    pub fn request(&self, query: &[u8], body: &[u8]) -> Option<Vec<u8>> {
        self.rule.request(&self.vars, query, body)
    }
}

/// The fields a dotted name goes through, by proto or JSON name; all but
/// the last are messages.
fn resolve(m: &MessageDescriptor, name: &str) -> Option<Vec<FieldDescriptor>> {
    let mut at = Some(m.clone());
    let mut out = Vec::new();
    for part in name.split('.') {
        let m = at?;
        let f = m
            .get_field_by_name(part)
            .or_else(|| m.get_field_by_json_name(part))?;
        at = match f.kind() {
            Kind::Message(m) if !f.is_list() && !f.is_map() => Some(m),
            _ => None,
        };
        out.push(f);
    }
    Some(out)
}

/// Sets the field to a value from the path (`replace`) or adds one from the
/// query. `None` when the value does not fit the field.
fn put(
    root: &mut Map<String, Json>,
    fields: &[FieldDescriptor],
    v: &str,
    replace: bool,
) -> Option<()> {
    let (last, parents) = fields.split_last()?;
    let mut at = root;
    for f in parents {
        // The body may use the proto name; one key remains.
        if f.name() != f.json_name()
            && let Some(old) = at.remove(f.name())
        {
            at.insert(f.json_name().to_owned(), old);
        }
        at = at
            .entry(f.json_name())
            .or_insert_with(|| Json::Object(Map::new()))
            .as_object_mut()?;
    }
    let value = scalar(&last.kind(), v)?;
    if last.is_list() && !replace {
        at.entry(last.json_name())
            .or_insert_with(|| Json::Array(Vec::new()))
            .as_array_mut()?
            .push(value);
    } else {
        at.remove(last.name());
        at.insert(last.json_name().to_owned(), value);
    }
    Some(())
}

/// A value in the JSON its field's type reads: numbers and the string-like
/// well-known types take strings.
fn scalar(kind: &Kind, v: &str) -> Option<Json> {
    let boolean = || v.parse().ok().map(Json::Bool);
    match kind {
        Kind::Bool => boolean(),
        Kind::Enum(_) => Some(v.parse::<i32>().map_or_else(|_| v.into(), Json::from)),
        Kind::Message(m) => match m.full_name() {
            "google.protobuf.BoolValue" => boolean(),
            "google.protobuf.Timestamp"
            | "google.protobuf.Duration"
            | "google.protobuf.FieldMask"
            | "google.protobuf.StringValue"
            | "google.protobuf.BytesValue"
            | "google.protobuf.Int32Value"
            | "google.protobuf.Int64Value"
            | "google.protobuf.UInt32Value"
            | "google.protobuf.UInt64Value"
            | "google.protobuf.FloatValue"
            | "google.protobuf.DoubleValue" => Some(v.into()),
            _ => None,
        },
        _ => Some(v.into()),
    }
}

/// The decoded names and values of a query string.
fn form(query: &[u8]) -> impl Iterator<Item = (String, String)> + '_ {
    query
        .split(|&c| c == b'&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let i = p.iter().position(|&c| c == b'=').unwrap_or(p.len());
            (
                unescape(&p[..i]),
                unescape(p.get(i + 1..).unwrap_or_default()),
            )
        })
}

fn unescape(s: &[u8]) -> String {
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i..] {
            [b'%', a, b, ..] if hex(a).is_some() && hex(b).is_some() => {
                out.push(hex(a).unwrap_or(0) << 4 | hex(b).unwrap_or(0));
                i += 3;
                continue;
            }
            [b'+', ..] => out.push(b' '),
            [c, ..] => out.push(c),
            [] => {}
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses a path template: `/v1/{name=shelves/*}/books:verb`.
fn parse(
    template: &str,
    input: &MessageDescriptor,
) -> Result<(Vec<Segment>, Vec<Var>, String), String> {
    let bad = |why: &str| format!("path {template:?}: {why}");
    let mut rest = template
        .strip_prefix('/')
        .ok_or_else(|| bad("does not start with a slash"))?;
    let mut segments = Vec::new();
    let mut vars = Vec::new();
    let mut verb = String::new();
    let segment = |s: &str| match s {
        "" => Err(bad("empty segment")),
        "*" => Ok(Segment::One),
        "**" => Ok(Segment::Rest),
        s if s.contains(['{', '}', '*', '=']) => Err(bad("bad segment")),
        s => Ok(Segment::Literal(s.to_owned())),
    };
    while !rest.is_empty() {
        if let Some(var) = rest.strip_prefix('{') {
            let (var, after) = var.split_once('}').ok_or_else(|| bad("unclosed brace"))?;
            let (name, pattern) = var.split_once('=').unwrap_or((var, "*"));
            let fields = resolve(input, name)
                .filter(|f| {
                    f.last()
                        .is_some_and(|f| !f.is_list() && !f.is_map() && scalar_type(f))
                })
                .ok_or_else(|| bad(&format!("{name:?} is not a single-valued field")))?;
            let from = segments.len();
            for s in pattern.split('/') {
                segments.push(segment(s)?);
            }
            vars.push(Var {
                fields,
                from,
                to: segments.len(),
            });
            rest = after;
        } else {
            let end = rest.find(['/', ':']).unwrap_or(rest.len());
            segments.push(segment(&rest[..end])?);
            rest = &rest[end..];
        }
        if let Some(v) = rest.strip_prefix(':') {
            if v.is_empty() || v.contains(['/', '{', '}', '*']) {
                return Err(bad("bad verb"));
            }
            verb = v.to_owned();
            break;
        }
        match rest.strip_prefix('/') {
            Some("") => return Err(bad("empty segment")),
            Some(r) => rest = r,
            None if rest.is_empty() => {}
            None => return Err(bad("a variable is a whole segment")),
        }
    }
    let n = segments.len();
    if segments
        .iter()
        .take(n.saturating_sub(1))
        .any(|s| *s == Segment::Rest)
    {
        return Err(bad("** must be last"));
    }
    Ok((segments, vars, verb))
}

/// Whether the field takes one value of a path or query.
fn scalar_type(f: &FieldDescriptor) -> bool {
    match f.kind() {
        Kind::Message(_) => scalar(&f.kind(), "true").is_some(),
        _ => true,
    }
}
