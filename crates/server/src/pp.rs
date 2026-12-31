//! Reading the PROXY protocol header that a load balancer in front sends at
//! the start of a connection (nginx listen proxy_protocol).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::timeout;

/// nginx NGX_PROXY_PROTOCOL_MAX_HEADER: the most peeked at once.
const MAX_HEADER: usize = 4096;
/// nginx NGX_PROXY_PROTOCOL_V1_MAX_HEADER.
const V1_MAX: usize = 107;
const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";

/// The addresses a PROXY protocol header carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    /// The client's identity, a SPIFFE ID, when Istio's ztunnel sent one.
    pub identity: Option<Arc<str>>,
    /// `dst` is the address of a workload of the waypoint that read this, and
    /// the connection is HTTP.
    pub workload: bool,
}

impl Header {
    /// The site of `l` the destination has.
    pub(crate) fn site(&self, l: &proxelo_snapshot::Listener) -> Option<u32> {
        if self.workload {
            return l.workload_site;
        }
        l.destination_site(self.dst, self.source_namespace())
    }

    /// The Kubernetes namespace of the client's identity,
    /// `spiffe://<trust domain>/ns/<namespace>/sa/<account>`.
    pub fn source_namespace(&self) -> Option<&str> {
        let id = self.identity.as_deref()?.strip_prefix("spiffe://")?;
        let mut parts = id.split('/').skip(1);
        (parts.next() == Some("ns"))
            .then(|| parts.next())
            .flatten()
            .filter(|ns| !ns.is_empty())
    }
}

/// The TLV Istio's ztunnel puts the client's identity in.
const IDENTITY_TLV: u8 = 0xD0;

/// The identity among the TLVs `b`; broken ones hold none.
fn identity(mut b: &[u8]) -> Option<Arc<str>> {
    while let [kind, hi, lo, rest @ ..] = b {
        let len = usize::from(u16::from_be_bytes([*hi, *lo]));
        let value = rest.get(..len)?;
        if *kind == IDENTITY_TLV {
            return std::str::from_utf8(value).ok().map(Arc::from);
        }
        b = &rest[len..];
    }
    None
}

/// What a header at the start of `buf` holds.
#[derive(Debug, PartialEq, Eq)]
enum Parsed {
    /// Needs more bytes.
    Partial,
    Bad,
    /// The header is `len` bytes; `None` for UNKNOWN, LOCAL and families
    /// nginx skips.
    Done(usize, Option<Header>),
}

fn parse(buf: &[u8]) -> Parsed {
    if buf.len() < V2_SIGNATURE.len() {
        let n = buf.len();
        if V2_SIGNATURE.starts_with(buf) || b"PROXY ".starts_with(&buf[..n.min(6)]) {
            return Parsed::Partial;
        }
        return Parsed::Bad;
    }
    if buf.starts_with(V2_SIGNATURE) {
        return v2(buf);
    }
    v1(buf)
}

/// `PROXY TCP4|TCP6 src dst sport dport\r\n` or `PROXY UNKNOWN ...\r\n`.
fn v1(buf: &[u8]) -> Parsed {
    if !buf.starts_with(b"PROXY ") {
        return Parsed::Bad;
    }
    let Some(end) = buf.iter().position(|&b| b == b'\n') else {
        return if buf.len() >= V1_MAX {
            Parsed::Bad
        } else {
            Parsed::Partial
        };
    };
    if end + 1 > V1_MAX || end == 0 || buf[end - 1] != b'\r' {
        return Parsed::Bad;
    }
    let line = &buf[6..end - 1];
    if line.starts_with(b"UNKNOWN") {
        return Parsed::Done(end + 1, None);
    }
    let Ok(line) = std::str::from_utf8(line) else {
        return Parsed::Bad;
    };
    let f: Vec<&str> = line.split(' ').collect();
    let [proto, src, dst, sport, dport] = f[..] else {
        return Parsed::Bad;
    };
    if proto != "TCP4" && proto != "TCP6" {
        return Parsed::Bad;
    }
    // nginx takes the address text as sent and a port of 0 to 65535.
    let ip = |s: &str| s.parse::<IpAddr>().ok();
    let port = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| s.parse::<u16>().ok())
            .flatten()
    };
    match (ip(src), ip(dst), port(sport), port(dport)) {
        (Some(s), Some(d), Some(sp), Some(dp)) => Parsed::Done(
            end + 1,
            Some(Header {
                src: SocketAddr::new(s, sp),
                dst: SocketAddr::new(d, dp),
                identity: None,
                workload: false,
            }),
        ),
        _ => Parsed::Bad,
    }
}

/// The binary form: signature, version and command, family and transport,
/// length, addresses, TLVs (only the identity is read).
fn v2(buf: &[u8]) -> Parsed {
    if buf.len() < 16 {
        return Parsed::Partial;
    }
    if buf[12] >> 4 != 2 {
        return Parsed::Bad;
    }
    let len = 16 + usize::from(u16::from_be_bytes([buf[14], buf[15]]));
    if len > MAX_HEADER {
        return Parsed::Bad;
    }
    if buf.len() < len {
        return Parsed::Partial;
    }
    let body = &buf[16..len];
    // Only PROXY over STREAM carries addresses; nginx skips the rest.
    if buf[12] & 0x0f != 1 || buf[13] & 0x0f != 1 {
        return Parsed::Done(len, None);
    }
    let h = match buf[13] >> 4 {
        1 if body.len() >= 12 => {
            let ip = |o: usize| {
                IpAddr::V4(Ipv4Addr::new(
                    body[o],
                    body[o + 1],
                    body[o + 2],
                    body[o + 3],
                ))
            };
            let port = |o: usize| u16::from_be_bytes([body[o], body[o + 1]]);
            Header {
                src: SocketAddr::new(ip(0), port(8)),
                dst: SocketAddr::new(ip(4), port(10)),
                identity: identity(&body[12..]),
                workload: false,
            }
        }
        2 if body.len() >= 36 => {
            let ip = |o: usize| {
                let mut a = [0; 16];
                a.copy_from_slice(&body[o..o + 16]);
                IpAddr::V6(Ipv6Addr::from(a))
            };
            let port = |o: usize| u16::from_be_bytes([body[o], body[o + 1]]);
            Header {
                src: SocketAddr::new(ip(0), port(32)),
                dst: SocketAddr::new(ip(16), port(34)),
                identity: identity(&body[36..]),
                workload: false,
            }
        }
        1 | 2 => return Parsed::Bad,
        _ => return Parsed::Done(len, None),
    };
    Parsed::Done(len, Some(h))
}

/// Reads the header at the start of `stream` within `limit`, consuming only
/// its bytes. `Err` when it is missing, broken or late: nginx closes the
/// connection. `Ok(None)` for a header without addresses.
pub async fn read(stream: &mut TcpStream, limit: Duration) -> Result<Option<Header>, ()> {
    let mut buf = [0u8; MAX_HEADER];
    let peek = async {
        loop {
            let n = stream.peek(&mut buf).await.map_err(|_| ())?;
            if n == 0 {
                return Err(());
            }
            match parse(&buf[..n]) {
                Parsed::Done(len, h) => return Ok((len, h)),
                Parsed::Bad => return Err(()),
                Parsed::Partial if n == MAX_HEADER => return Err(()),
                // More bytes are on the way; wait for them without spinning.
                Parsed::Partial => tokio::time::sleep(Duration::from_millis(1)).await,
            }
        }
    };
    let (len, h) = timeout(limit, peek).await.map_err(|_| ())??;
    stream.read_exact(&mut buf[..len]).await.map_err(|_| ())?;
    Ok(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(src: &str, dst: &str) -> Option<Header> {
        Some(Header {
            src: src.parse().unwrap(),
            dst: dst.parse().unwrap(),
            identity: None,
            workload: false,
        })
    }

    #[test]
    fn v1_forms() {
        let line = b"PROXY TCP4 192.0.2.1 198.51.100.2 5000 80\r\nGET";
        assert_eq!(
            parse(line),
            Parsed::Done(43, h("192.0.2.1:5000", "198.51.100.2:80"))
        );
        let line = b"PROXY TCP6 2001:db8::1 2001:db8::2 1 443\r\n";
        assert_eq!(
            parse(line),
            Parsed::Done(line.len(), h("[2001:db8::1]:1", "[2001:db8::2]:443"))
        );
        let line = b"PROXY UNKNOWN whatever\r\nGET";
        assert_eq!(parse(line), Parsed::Done(24, None));
        assert_eq!(parse(b"PROXY TCP4 192.0.2.1"), Parsed::Partial);
        assert_eq!(parse(b"PRO"), Parsed::Partial);
        for bad in [
            &b"GET / HTTP/1.1\r\n"[..],
            b"PROXY TCP4 192.0.2.1 198.51.100.2 5000 80\n",
            b"PROXY TCP4 192.0.2.x 198.51.100.2 5000 80\r\n",
            b"PROXY TCP4 192.0.2.1 198.51.100.2 70000 80\r\n",
            b"PROXY TCP5 192.0.2.1 198.51.100.2 1 80\r\n",
            b"PROXY TCP4 192.0.2.1 198.51.100.2 1\r\n",
        ] {
            assert_eq!(
                parse(bad),
                Parsed::Bad,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        let long = [&b"PROXY UNKNOWN "[..], &[b'x'; 120]].concat();
        assert_eq!(parse(&long), Parsed::Bad);
    }

    fn v2_header(cmd: u8, fam: u8, body: &[u8]) -> Vec<u8> {
        let mut v = V2_SIGNATURE.to_vec();
        v.push(0x20 | cmd);
        v.push(fam);
        v.extend_from_slice(&(body.len() as u16).to_be_bytes());
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn v2_forms() {
        let mut body = vec![192, 0, 2, 1, 198, 51, 100, 2];
        body.extend_from_slice(&5000u16.to_be_bytes());
        body.extend_from_slice(&80u16.to_be_bytes());
        // A TLV after the addresses is skipped.
        body.extend_from_slice(&[0x05, 0, 1, b'x']);
        let v = v2_header(1, 0x11, &body);
        assert_eq!(
            parse(&v),
            Parsed::Done(v.len(), h("192.0.2.1:5000", "198.51.100.2:80"))
        );
        assert_eq!(parse(&v[..20]), Parsed::Partial);
        // LOCAL: a health check of the balancer itself.
        let v = v2_header(0, 0x00, &[]);
        assert_eq!(parse(&v), Parsed::Done(16, None));
        // UDP over v2 is skipped.
        let v = v2_header(1, 0x12, &body);
        assert_eq!(parse(&v), Parsed::Done(v.len(), None));
        let mut six = vec![0; 32];
        six[15] = 1;
        six[31] = 2;
        six.extend_from_slice(&[0, 7, 1, 187]);
        let v = v2_header(1, 0x21, &six);
        assert_eq!(parse(&v), Parsed::Done(v.len(), h("[::1]:7", "[::2]:443")));
        // Too short for its family, or version 1 in the binary form.
        assert_eq!(parse(&v2_header(1, 0x11, &[1, 2, 3])), Parsed::Bad);
        let mut v = v2_header(1, 0x11, &body);
        v[12] = 0x11;
        assert_eq!(parse(&v), Parsed::Bad);
    }

    #[test]
    fn v2_identity() {
        let id = b"spiffe://cluster.local/ns/shop/sa/web";
        let mut body = vec![10, 0, 0, 1, 10, 96, 0, 9, 0, 7, 0, 80];
        body.extend([0x04, 0, 2, 9, 9]);
        body.extend([0xD0, 0, id.len() as u8]);
        body.extend(id);
        let Parsed::Done(_, Some(header)) = parse(&v2_header(1, 0x11, &body)) else {
            panic!("no header");
        };
        assert_eq!(header.dst, "10.96.0.9:80".parse().unwrap());
        assert_eq!(header.source_namespace(), Some("shop"));

        // A TLV longer than the header holds no identity.
        body.pop();
        let Parsed::Done(_, Some(header)) = parse(&v2_header(1, 0x11, &body)) else {
            panic!("no header");
        };
        assert_eq!(header.identity, None);
        assert_eq!(header.source_namespace(), None);
    }
}
