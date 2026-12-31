//! The Proxy-Status header (RFC 9209) of the answers to requests that failed
//! (Envoy proxy_status_config).

use proxelo_http1::reason;

use crate::conn::Conn;
use crate::exchange::Exchange;

/// Why the proxy answers a request itself, for those Envoy has a response
/// flag for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    NoRoute,
    /// No target could take the request.
    NoTarget,
    /// The name of a target chosen per request was not found.
    Dns,
    Connect,
    ConnectTimeout,
    /// The connection ended before the response did start.
    Closed,
    Timeout,
    /// A circuit breaker, or a queue that did not move in time.
    Overflow,
    RateLimited,
    GlobalRateLimited,
    RateLimitService,
    Fault,
}

impl Failure {
    /// Of a connection attempt that ends in `status`.
    pub fn connecting(status: u16) -> Self {
        if status == 504 {
            Failure::ConnectTimeout
        } else {
            Failure::Connect
        }
    }

    /// Of a request sent to a target that ends in `status`.
    pub fn exchanging(status: u16) -> Self {
        if status == 504 {
            Failure::Timeout
        } else {
            Failure::Closed
        }
    }

    /// Envoy's response flag.
    pub fn flag(self) -> &'static str {
        self.describe().2
    }

    /// The error type, Envoy's details and response flag, and the status the
    /// RFC recommends.
    fn describe(self) -> (&'static str, &'static str, &'static str, Option<u16>) {
        match self {
            Failure::NoRoute => ("destination_not_found", "route_not_found", "NR", Some(500)),
            Failure::NoTarget => (
                "destination_unavailable",
                "no_healthy_upstream",
                "UH",
                Some(503),
            ),
            Failure::Dns => ("dns_error", "dns_resolution_failure", "DF", Some(502)),
            Failure::Connect => (
                "connection_refused",
                "upstream_reset_before_response_started{remote_connection_failure}",
                "UF",
                Some(502),
            ),
            // Envoy has one flag for both.
            Failure::ConnectTimeout => (
                "connection_refused",
                "upstream_reset_before_response_started{connection_timeout}",
                "UF",
                Some(502),
            ),
            Failure::Closed => (
                "connection_terminated",
                "upstream_reset_before_response_started{connection_termination}",
                "UC",
                Some(502),
            ),
            Failure::Timeout => ("http_response_timeout", "response_timeout", "UT", Some(504)),
            Failure::Overflow => (
                "connection_limit_reached",
                "upstream_reset_before_response_started{overflow}",
                "UO",
                Some(503),
            ),
            Failure::RateLimited => (
                "connection_limit_reached",
                "local_rate_limited",
                "RL",
                Some(503),
            ),
            Failure::GlobalRateLimited => (
                "connection_limit_reached",
                "request_rate_limited",
                "RL",
                Some(503),
            ),
            Failure::RateLimitService => (
                "connection_limit_reached",
                "rate_limiter_error",
                "RLSE",
                Some(503),
            ),
            Failure::Fault => ("http_request_error", "fault_filter_abort", "FI", None),
        }
    }
}

impl Exchange {
    /// The status of a request [`retry`](crate::upstream::retry) ended with
    /// `e`, whose last try got `status`.
    pub fn no_retry(&mut self, e: Option<u16>, status: u16) -> u16 {
        if e.is_some() {
            self.failure = Some(Failure::Timeout);
        }
        e.unwrap_or(status)
    }

    /// The status to answer in place of `status`, as Envoy does where the
    /// site has `envoy_failure_status`.
    pub(crate) fn failure_status(&self, status: u16) -> u16 {
        match (self.failure, status) {
            (Some(Failure::NoTarget | Failure::Dns | Failure::Connect | Failure::Closed), 502)
            | (Some(Failure::ConnectTimeout), 504)
                if self.envoy_failure_status =>
            {
                503
            }
            _ => status,
        }
    }
}

impl Conn {
    /// Adds the header to the complete response in `out`, `body` bytes after
    /// its head, when the site has one and the request failed. Returns the
    /// status the response has now.
    pub(crate) fn proxy_status(&mut self, status: u16, body: usize) -> u16 {
        let (Some(p), Some(failure)) = (self.x.proxy_status.clone(), self.x.failure) else {
            return status;
        };
        let (error, details, flag, recommended) = failure.describe();
        let mut line = b"Proxy-Status: ".to_vec();
        line.extend_from_slice(&p.name);
        line.extend_from_slice(b"; error=");
        line.extend_from_slice(error.as_bytes());
        if p.details {
            line.extend_from_slice(b"; details=\"");
            line.extend_from_slice(details.as_bytes());
            if p.flags {
                line.extend_from_slice(b"; ");
                line.extend_from_slice(flag.as_bytes());
            }
            line.push(b'"');
        }
        line.extend_from_slice(b"\r\n");
        // Before the empty line.
        let end = self.out.len() - body - 2;
        self.out.splice(end..end, line);
        let new = recommended
            .filter(|_| p.recommended_status)
            .unwrap_or(status);
        if new != status {
            let eol = self
                .out
                .iter()
                .position(|&c| c == b'\n')
                .map_or(0, |i| i + 1);
            let first = format!("HTTP/1.1 {new} {}\r\n", reason(new));
            self.out.splice(..eol, first.into_bytes());
        }
        new
    }
}
