//! Global rate limiting through an Envoy rate limit service
//! (envoy.service.ratelimit.v3.RateLimitService/ShouldRateLimit), called as
//! gRPC over the upstream's shared HTTP/2 connection.

use std::sync::atomic::{AtomicU64, Ordering};

use bytes::{BufMut, BytesMut};
use prost::Message;
use proxelo_snapshot::GlobalRateLimit;

use crate::Active;
use crate::conn::Conn;
use crate::exchange::Exchange;
use crate::upstream::Choice;
use crate::vars::expand;

const PATH: &str = "/envoy.service.ratelimit.v3.RateLimitService/ShouldRateLimit";

/// Calls by result, for metrics: under the limit, over it, and failed or
/// late.
pub(crate) static RESULTS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
pub(crate) const RESULT_NAMES: [&str; 3] = ["ok", "over_limit", "error"];

/// The largest response message taken.
const MAX_MESSAGE: usize = 64 * 1024;

#[derive(Clone, PartialEq, Message)]
struct RateLimitRequest {
    #[prost(string, tag = "1")]
    domain: String,
    #[prost(message, repeated, tag = "2")]
    descriptors: Vec<RateLimitDescriptor>,
}

#[derive(Clone, PartialEq, Message)]
struct RateLimitDescriptor {
    #[prost(message, repeated, tag = "1")]
    entries: Vec<Entry>,
}

#[derive(Clone, PartialEq, Message)]
struct Entry {
    #[prost(string, tag = "1")]
    key: String,
    #[prost(string, tag = "2")]
    value: String,
}

#[derive(Clone, PartialEq, Message)]
struct RateLimitResponse {
    /// 1: OK, 2: OVER_LIMIT.
    #[prost(int32, tag = "1")]
    overall_code: i32,
    #[prost(message, repeated, tag = "3")]
    response_headers_to_add: Vec<HeaderValue>,
}

#[derive(Clone, PartialEq, Message)]
struct HeaderValue {
    #[prost(string, tag = "1")]
    key: String,
    #[prost(string, tag = "2")]
    value: String,
}

/// The descriptors of `g` for the request in `x`; one with an entry that
/// expands to "" is left out.
fn descriptors(x: &mut Exchange, g: &GlobalRateLimit) -> Vec<RateLimitDescriptor> {
    let mut out = Vec::with_capacity(g.descriptors.len());
    'd: for d in g.descriptors.iter() {
        let mut entries = Vec::with_capacity(d.len());
        for (key, value) in d.iter() {
            expand(x, value);
            if x.tmpl.is_empty() {
                continue 'd;
            }
            entries.push(Entry {
                key: key.to_string(),
                value: String::from_utf8_lossy(&x.tmpl).into_owned(),
            });
        }
        out.push(RateLimitDescriptor { entries });
    }
    out
}

/// The gRPC frame of `m`: uncompressed, with its length.
fn frame(m: &impl Message) -> bytes::Bytes {
    let mut b = BytesMut::with_capacity(5 + m.encoded_len());
    b.put_u8(0);
    b.put_u32(m.encoded_len() as u32);
    m.encode(&mut b).expect("BytesMut grows");
    b.freeze()
}

/// The message in a gRPC response body of one uncompressed frame.
fn unframe(data: &[u8]) -> Option<&[u8]> {
    let (&flag, rest) = data.split_first()?;
    let len = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize;
    (flag == 0).then_some(())?;
    rest.get(4..4 + len)
}

/// One ShouldRateLimit call to a target of the service's upstream.
async fn call(
    active: &Active,
    g: &GlobalRateLimit,
    req: &RateLimitRequest,
) -> Option<RateLimitResponse> {
    let ups = &active.upstreams[g.upstream as usize];
    let picked = ups.pick(&mut Choice::default(), b"")?;
    let i = picked.index;
    let r = exchange(ups, i, g, req).await;
    match r {
        Some(_) => ups.succeeded(i),
        None => ups.errored(i),
    }
    r
}

async fn exchange(
    ups: &crate::upstream::State,
    i: usize,
    g: &GlobalRateLimit,
    req: &RateLimitRequest,
) -> Option<RateLimitResponse> {
    let mut send = crate::grpc::connection(ups, i, g.timeout, None, false, Default::default())
        .await
        .ok()?;
    let authority = if ups.host.is_empty() {
        ups.pools()[i].addr.to_string()
    } else {
        ups.host.to_string()
    };
    let scheme = if ups.has_tls() { "https" } else { "http" };
    let head = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("{scheme}://{authority}{PATH}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .ok()?;
    let (resp, mut stream) = send.send_request(head, false).ok()?;
    stream.send_data(frame(req), true).ok()?;
    let resp = resp.await.ok()?;
    if resp.status() != 200 {
        return None;
    }
    // A Trailers-Only answer carries grpc-status in the head.
    let head_status = resp.headers().get("grpc-status").cloned();
    let mut body = resp.into_body();
    let mut data = BytesMut::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.ok()?;
        let _ = body.flow_control().release_capacity(chunk.len());
        data.extend_from_slice(&chunk);
        if data.len() > 5 + MAX_MESSAGE {
            return None;
        }
    }
    let trailers = body.trailers().await.ok()?;
    let status = head_status.or_else(|| trailers.and_then(|t| t.get("grpc-status").cloned()));
    if status.as_ref().map(|s| s.as_bytes()) != Some(b"0") {
        return None;
    }
    RateLimitResponse::decode(unframe(&data)?).ok()
}

impl Conn {
    /// Asks the rate limit service of `g` about this request, once per
    /// request. Over the limit: `Err(status)` with the service's response
    /// headers in `rate_headers`.
    pub(crate) async fn global_rate_limit(
        &mut self,
        active: &Active,
        g: &GlobalRateLimit,
    ) -> Result<(), u16> {
        if self.x.global_limited {
            return Ok(());
        }
        self.x.global_limited = true;
        let descriptors = descriptors(&mut self.x, g);
        if descriptors.is_empty() {
            return Ok(());
        }
        let req = RateLimitRequest {
            domain: g.domain.to_string(),
            descriptors,
        };
        let answer = tokio::time::timeout(g.timeout, call(active, g, &req))
            .await
            .ok()
            .flatten();
        let Some(r) = answer else {
            RESULTS[2].fetch_add(1, Ordering::Relaxed);
            return if g.failure_mode_deny {
                Err(500)
            } else {
                Ok(())
            };
        };
        if r.overall_code != 2 {
            RESULTS[0].fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        RESULTS[1].fetch_add(1, Ordering::Relaxed);
        self.x.rate_headers.clear();
        for h in &r.response_headers_to_add {
            let ok =
                |s: &str| !s.is_empty() && !s.bytes().any(|b| b < 0x20 && b != b'\t' || b == 0x7f);
            if !ok(&h.key) || h.key.contains(':') || !(h.value.is_empty() || ok(&h.value)) {
                continue;
            }
            self.x.rate_headers.extend_from_slice(h.key.as_bytes());
            self.x.rate_headers.extend_from_slice(b": ");
            self.x.rate_headers.extend_from_slice(h.value.as_bytes());
            self.x.rate_headers.extend_from_slice(b"\r\n");
        }
        Err(g.status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip() {
        let r = RateLimitResponse {
            overall_code: 2,
            response_headers_to_add: vec![HeaderValue {
                key: "x-ratelimit-limit".into(),
                value: "10".into(),
            }],
        };
        let f = frame(&r);
        assert_eq!(f[0], 0);
        assert_eq!(RateLimitResponse::decode(unframe(&f).unwrap()).unwrap(), r);
        // Compressed, short or truncated frames are refused.
        let mut c = f.to_vec();
        c[0] = 1;
        assert!(unframe(&c).is_none());
        assert!(unframe(&f[..3]).is_none());
        assert!(unframe(&f[..f.len() - 1]).is_none());
    }
}
