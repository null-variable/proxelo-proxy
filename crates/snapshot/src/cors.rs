//! The runtime form of a route's CORS settings.

use proxelo_api::snapshot::v1 as ir;

/// A list that `*` makes unlimited.
#[derive(Debug)]
pub enum CorsList {
    Any,
    /// Joined with ", " as sent; empty when nothing is listed.
    Listed(Box<[u8]>),
}

impl CorsList {
    fn build(l: &[String], field: &str) -> Result<Self, (String, String)> {
        if l.iter().any(|v| v == "*") {
            return Ok(Self::Any);
        }
        if let Some(i) = l.iter().position(|v| {
            v.is_empty()
                || !v
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !b"\",:;".contains(&b))
        }) {
            return Err((format!("{field}[{i}]"), "is not a name".into()));
        }
        Ok(Self::Listed(l.join(", ").into_bytes().into()))
    }
}

#[derive(Debug)]
enum Host {
    Any,
    /// ".example.com" for "*.example.com".
    Suffix(Box<[u8]>),
    Exact(Box<[u8]>),
}

#[derive(Debug)]
struct Origin {
    scheme: Box<[u8]>,
    host: Host,
    port: u16,
}

#[derive(Debug)]
pub struct Cors {
    /// Every origin is allowed.
    any_origin: bool,
    origins: Box<[Origin]>,
    pub methods: CorsList,
    pub headers: CorsList,
    pub expose: CorsList,
    pub credentials: bool,
    /// Seconds; 0: not sent.
    pub max_age: u32,
}

/// Scheme, host and port of an origin, the scheme's port when it has none.
fn split(o: &[u8]) -> Option<(&[u8], &[u8], u16)> {
    let i = o.windows(3).position(|w| w == b"://")?;
    let (scheme, rest) = (&o[..i], &o[i + 3..]);
    let colon = rest.iter().rposition(|&c| c == b':');
    // A colon inside an IPv6 address is not a port's.
    let (host, port) = match colon.filter(|&c| !rest[c..].contains(&b']')) {
        Some(c) => (
            &rest[..c],
            std::str::from_utf8(&rest[c + 1..]).ok()?.parse().ok()?,
        ),
        None if scheme.eq_ignore_ascii_case(b"https") => (rest, 443),
        None if scheme.eq_ignore_ascii_case(b"http") => (rest, 80),
        None => (rest, 0),
    };
    (!scheme.is_empty() && !host.is_empty()).then_some((scheme, host, port))
}

impl Cors {
    pub(crate) fn build(c: &ir::Cors) -> Result<Self, (String, String)> {
        if c.allow_origins.is_empty() {
            return Err(("allow_origins".into(), "is required".into()));
        }
        let mut any_origin = false;
        let mut origins = Vec::new();
        for (i, o) in c.allow_origins.iter().enumerate() {
            if o == "*" {
                any_origin = true;
                continue;
            }
            let bad = || {
                (
                    format!("allow_origins[{i}]"),
                    "is not an origin".to_string(),
                )
            };
            let (scheme, host, port) = split(o.as_bytes()).ok_or_else(bad)?;
            let host = host.to_ascii_lowercase();
            let host = match host.strip_prefix(b"*") {
                Some(b"") => Host::Any,
                Some(s) if s.starts_with(b".") && s.len() > 1 => Host::Suffix(s.into()),
                Some(_) => return Err(bad()),
                None if host.contains(&b'*') => return Err(bad()),
                None => Host::Exact(host.into()),
            };
            origins.push(Origin {
                scheme: scheme.to_ascii_lowercase().into(),
                host,
                port,
            });
        }
        Ok(Self {
            any_origin,
            origins: origins.into(),
            methods: CorsList::build(&c.allow_methods, "allow_methods")?,
            headers: CorsList::build(&c.allow_headers, "allow_headers")?,
            expose: CorsList::build(&c.expose_headers, "expose_headers")?,
            credentials: c.allow_credentials,
            max_age: c.max_age_s,
        })
    }

    /// Whether every origin gets the same answer, `*`.
    pub fn star(&self) -> bool {
        self.any_origin && !self.credentials
    }

    pub fn allows(&self, origin: &[u8]) -> bool {
        if self.any_origin {
            return true;
        }
        let Some((scheme, host, port)) = split(origin) else {
            return false;
        };
        self.origins.iter().any(|o| {
            o.port == port
                && o.scheme.eq_ignore_ascii_case(scheme)
                && match &o.host {
                    Host::Any => true,
                    Host::Exact(h) => h.eq_ignore_ascii_case(host),
                    Host::Suffix(s) => {
                        host.len() > s.len() && host[host.len() - s.len()..].eq_ignore_ascii_case(s)
                    }
                }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cors(origins: &[&str]) -> Result<Cors, (String, String)> {
        Cors::build(&ir::Cors {
            allow_origins: origins.iter().map(|o| o.to_string()).collect(),
            ..Default::default()
        })
    }

    #[test]
    fn origins() {
        let c = cors(&[
            "https://www.foo.com",
            "https://*.bar.com",
            "http://*:8080",
            "http://[::1]",
        ])
        .unwrap();
        for ok in [
            "https://www.foo.com",
            "https://WWW.foo.com:443",
            "https://a.bar.com",
            "https://a.b.bar.com",
            "http://anything:8080",
            "http://[::1]:80",
        ] {
            assert!(c.allows(ok.as_bytes()), "{ok}");
        }
        for no in [
            "http://www.foo.com",
            "https://www.foo.com:8443",
            "https://foo.com",
            "https://bar.com",
            "https://.bar.com",
            "https://evilbar.com",
            "https://www.foo.com.evil.com",
            "http://anything",
            "null",
            "",
        ] {
            assert!(!c.allows(no.as_bytes()), "{no}");
        }
        assert!(cors(&["*"]).unwrap().allows(b"null"));
        for bad in [&[][..], &["foo.com"], &["https://a*.com"], &["https://x:y"]] {
            assert!(cors(bad).is_err(), "{bad:?}");
        }
    }
}
