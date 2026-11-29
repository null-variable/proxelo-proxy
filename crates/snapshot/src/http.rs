//! nginx core settings resolved per listener ([`RequestHead`]) and per
//! request ([`Http`]), with nginx's defaults filled in for unset fields.

use std::sync::Arc;
use std::time::Duration;

use proxelo_api::snapshot::v1 as ir;

/// How a request head is read before a site is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestHead {
    /// First read buffer (client_header_buffer_size).
    pub buffer_size: usize,
    /// Head size at most (large_client_header_buffers, as one limit).
    pub max_size: usize,
    /// Header lines at most; the server caps it at its codec's table.
    pub max_headers: usize,
    /// client_header_timeout.
    pub timeout: Duration,
    /// underscores_in_headers.
    pub underscores: bool,
    /// ignore_invalid_headers off.
    pub strict_names: bool,
    /// merge_slashes off.
    pub keep_slashes: bool,
}

impl Default for RequestHead {
    fn default() -> Self {
        Self {
            buffer_size: 1024,
            max_size: 4 * 8 * 1024,
            max_headers: 100,
            timeout: Duration::from_secs(60),
            underscores: false,
            strict_names: false,
            keep_slashes: false,
        }
    }
}

impl RequestHead {
    pub fn build(h: Option<&ir::RequestHead>) -> Self {
        let d = Self::default();
        let Some(h) = h else {
            return d;
        };
        let or = |v: u32, d: usize| if v == 0 { d } else { v as usize };
        Self {
            buffer_size: or(h.buffer_size, d.buffer_size),
            max_size: or(h.max_size, d.max_size),
            max_headers: or(h.max_headers, d.max_headers),
            timeout: millis(h.timeout_ms, d.timeout),
            underscores: h.underscores,
            strict_names: h.strict_names,
            keep_slashes: h.keep_slashes,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerTokens {
    /// `proxelo/<version>`.
    On,
    /// `proxelo`.
    Off,
    /// `proxelo/<version>`, as nginx without a build name.
    Build,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IfModifiedSince {
    Off,
    Exact,
    Before,
}

/// Browsers that lose keepalive (keepalive_disable).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeepaliveDisable {
    pub msie6: bool,
    pub safari: bool,
}

/// Core settings of the route or site answering a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Http {
    /// client_max_body_size; `u64::MAX` is unlimited.
    pub max_body: u64,
    pub body_timeout: Duration,
    pub send_timeout: Duration,
    /// Idle time before the next request; `None` closes after the response
    /// (keepalive_timeout 0).
    pub keepalive_timeout: Option<Duration>,
    /// Keep-Alive: timeout=N seconds, when set.
    pub keepalive_header: Option<u32>,
    pub keepalive_requests: u64,
    pub keepalive_time: Duration,
    pub keepalive_disable: KeepaliveDisable,
    pub server_tokens: ServerTokens,
    pub port_in_redirect: bool,
    pub server_name_in_redirect: bool,
    pub absolute_redirect: bool,
    pub msie_padding: bool,
    pub etag: bool,
    pub if_modified_since: IfModifiedSince,
    /// Ranges at most; 0 disables ranges. `None` leaves the codec's limit.
    pub max_ranges: Option<u32>,
    pub default_type: Box<[u8]>,
    /// Extension to type, lowercase extensions, sorted for lookup.
    pub types: Box<[TypeEntry]>,
    pub types_only: bool,
    pub recursive_error_pages: bool,
}

impl Default for Http {
    fn default() -> Self {
        Self {
            max_body: 1024 * 1024,
            body_timeout: Duration::from_secs(60),
            send_timeout: Duration::from_secs(60),
            keepalive_timeout: Some(Duration::from_secs(75)),
            keepalive_header: None,
            keepalive_requests: 1000,
            keepalive_time: Duration::from_secs(3600),
            keepalive_disable: KeepaliveDisable {
                msie6: true,
                safari: false,
            },
            server_tokens: ServerTokens::On,
            port_in_redirect: true,
            server_name_in_redirect: false,
            absolute_redirect: true,
            msie_padding: true,
            etag: true,
            if_modified_since: IfModifiedSince::Exact,
            max_ranges: None,
            default_type: Box::default(),
            types: Box::default(),
            types_only: false,
            recursive_error_pages: false,
        }
    }
}

/// One `types` entry: a lowercase extension and its content type.
pub type TypeEntry = (Box<[u8]>, Box<[u8]>);

impl Http {
    /// The runtime form of `h`; `None` when it is unset, so routes share
    /// one default. `shared` is the default to hand out then.
    pub fn build(h: Option<&ir::Http>, shared: &Arc<Http>) -> Arc<Http> {
        let Some(h) = h else {
            return Arc::clone(shared);
        };
        let d = Http::default();
        let mut types: Vec<TypeEntry> = h
            .types
            .iter()
            .map(|(k, v)| {
                (
                    k.to_ascii_lowercase().into_bytes().into(),
                    v.as_bytes().into(),
                )
            })
            .collect();
        types.sort();
        Arc::new(Http {
            max_body: if h.max_body == 0 {
                d.max_body
            } else {
                h.max_body
            },
            body_timeout: millis(h.body_timeout_ms, d.body_timeout),
            send_timeout: millis(h.send_timeout_ms, d.send_timeout),
            keepalive_timeout: if h.no_keepalive {
                None
            } else {
                Some(millis(h.keepalive_timeout_ms, Duration::from_secs(75)))
            },
            keepalive_header: (h.keepalive_header_s != 0).then_some(h.keepalive_header_s),
            keepalive_requests: if h.keepalive_requests == 0 {
                d.keepalive_requests
            } else {
                u64::from(h.keepalive_requests)
            },
            keepalive_time: millis(h.keepalive_time_ms, d.keepalive_time),
            keepalive_disable: if h.keepalive_disable.is_empty() {
                d.keepalive_disable
            } else {
                KeepaliveDisable {
                    msie6: h
                        .keepalive_disable
                        .contains(&(ir::KeepaliveDisable::Msie6 as i32)),
                    safari: h
                        .keepalive_disable
                        .contains(&(ir::KeepaliveDisable::Safari as i32)),
                }
            },
            server_tokens: match h.server_tokens() {
                ir::ServerTokens::Off => ServerTokens::Off,
                ir::ServerTokens::Build => ServerTokens::Build,
                ir::ServerTokens::Unspecified | ir::ServerTokens::On => ServerTokens::On,
            },
            port_in_redirect: !h.no_port_in_redirect,
            server_name_in_redirect: h.server_name_in_redirect,
            absolute_redirect: !h.relative_redirect,
            msie_padding: !h.no_msie_padding,
            etag: !h.no_etag,
            if_modified_since: match h.if_modified_since() {
                ir::IfModifiedSince::Off => IfModifiedSince::Off,
                ir::IfModifiedSince::Before => IfModifiedSince::Before,
                ir::IfModifiedSince::Unspecified | ir::IfModifiedSince::Exact => {
                    IfModifiedSince::Exact
                }
            },
            max_ranges: h.max_ranges,
            default_type: h.default_type.as_bytes().into(),
            types: types.into(),
            types_only: h.types_only,
            recursive_error_pages: h.recursive_error_pages,
        })
    }

    /// The configured type of `ext` (any case), if there is one; `Some(None)`
    /// means the built-in table must not be consulted.
    pub fn type_of(&self, ext: &[u8]) -> Option<Option<&[u8]>> {
        if self.types.is_empty() && !self.types_only {
            return None;
        }
        let key = ext.to_ascii_lowercase();
        match self.types.binary_search_by(|(k, _)| k[..].cmp(&key[..])) {
            Ok(i) => Some(Some(&self.types[i].1)),
            Err(_) if self.types_only => Some(None),
            Err(_) => None,
        }
    }
}

fn millis(ms: u32, default: Duration) -> Duration {
    if ms == 0 {
        default
    } else {
        Duration::from_millis(u64::from(ms))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_fill_zeroes() {
        let shared = Arc::new(Http::default());
        let h = Http::build(
            Some(&ir::Http {
                max_body: 10,
                keepalive_header_s: 20,
                keepalive_disable: vec![ir::KeepaliveDisable::None as i32],
                server_tokens: ir::ServerTokens::Off as i32,
                relative_redirect: true,
                types: [("HTML".to_owned(), "text/x-html".to_owned())].into(),
                ..Default::default()
            }),
            &shared,
        );
        assert_eq!(h.max_body, 10);
        assert_eq!(h.body_timeout, Duration::from_secs(60));
        assert_eq!(h.keepalive_timeout, Some(Duration::from_secs(75)));
        assert_eq!(h.keepalive_header, Some(20));
        assert!(!h.keepalive_disable.msie6);
        assert_eq!(h.server_tokens, ServerTokens::Off);
        assert!(!h.absolute_redirect);
        assert_eq!(h.type_of(b"html"), Some(Some(&b"text/x-html"[..])));
        assert_eq!(h.type_of(b"css"), None);
        assert!(Arc::ptr_eq(&Http::build(None, &shared), &shared));
    }

    #[test]
    fn no_keepalive_and_types_only() {
        let h = Http::build(
            Some(&ir::Http {
                no_keepalive: true,
                types_only: true,
                ..Default::default()
            }),
            &Arc::new(Http::default()),
        );
        assert_eq!(h.keepalive_timeout, None);
        assert_eq!(h.type_of(b"css"), Some(None));
    }

    #[test]
    fn head_defaults() {
        let h = RequestHead::build(Some(&ir::RequestHead {
            max_headers: 5000,
            max_size: 16,
            ..Default::default()
        }));
        assert_eq!(h.max_headers, 5000);
        assert_eq!(h.max_size, 16);
        assert_eq!(h.buffer_size, 1024);
        assert_eq!(RequestHead::build(None), RequestHead::default());
    }
}
