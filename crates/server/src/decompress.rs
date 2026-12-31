//! Decoding request and response bodies as Envoy's decompressor filter does:
//! the first Content-Encoding is undone when the route has a decompressor
//! for it.

use proxelo_http1::{Body, HeaderKind};
use proxelo_snapshot::{Decompressor, Encoding};

use crate::compress::{Coder, push_chunk};
use crate::conn::{BodyLeft, Conn, Fail, Sink, Spool, upstream_fail};
use crate::io::write_timeout;

/// Encoded bytes decoded at a time, so that the size limit is checked before
/// a small body has become a very large one.
const STEP: usize = 256;

/// The longest trailer section taken.
pub(crate) const TRAILER_MAX: usize = 64 * 1024;

/// Decoded bytes passed on at once.
const BATCH: usize = 16 * 1024;

/// Holds a decoder to a number of decoded bytes for each encoded one.
pub(crate) struct Ratio {
    max: u64,
    fed: u64,
    out: u64,
}

impl Ratio {
    pub(crate) fn new(max: u32) -> Option<Self> {
        (max != 0).then_some(Self {
            max: max.into(),
            fed: 0,
            out: 0,
        })
    }

    /// [`Coder::write`], which fails once the output is too large.
    pub(crate) fn write(
        &mut self,
        coder: &mut Coder,
        data: &[u8],
        out: &mut Vec<u8>,
    ) -> std::io::Result<()> {
        for part in data.chunks(STEP) {
            let had = out.len();
            coder.write(part, out)?;
            self.fed += part.len() as u64;
            self.out += (out.len() - had) as u64;
            if self.out > self.fed.saturating_mul(self.max) {
                return Err(std::io::Error::other("decodes to too much"));
            }
        }
        Ok(())
    }
}

/// The request body's decoder, until its end.
pub(crate) struct Decode {
    coder: Coder,
    ratio: Option<Ratio>,
    fed: bool,
    total: u64,
    /// The trailer lines of a chunked body, which go on after it.
    trailer: Vec<u8>,
}

/// What undoing the first coding of a message takes.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Undo {
    pub encoding: Encoding,
    pub max_ratio: u32,
    /// The Content-Encoding that is left, empty for none.
    pub rest: Vec<u8>,
}

/// The values of the headers called `name`, joined.
fn joined(headers: &[(&[u8], &[u8])], name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (_, v) in headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case(name)) {
        if !out.is_empty() {
            out.push(b',');
        }
        out.extend_from_slice(v);
    }
    out
}

/// The decompressor of `list` for a message with `headers`.
pub(crate) fn undo<'a>(
    list: &[Decompressor],
    request: bool,
    headers: impl Iterator<Item = (&'a [u8], &'a [u8])>,
) -> Option<Undo> {
    if list.is_empty() {
        return None;
    }
    let headers: Vec<_> = headers.collect();
    let codings = joined(&headers, b"content-encoding");
    let mut parts = codings.splitn(2, |&c| c == b',');
    let first = parts.next()?.trim_ascii();
    let d = list.iter().find(|d| {
        let on = if request { d.request } else { d.response };
        on && first.eq_ignore_ascii_case(d.encoding.token())
    })?;
    let anyway = if request {
        d.request_no_transform
    } else {
        d.response_no_transform
    };
    if !anyway
        && joined(&headers, b"cache-control")
            .split(|&c| c == b',')
            .any(|t| t.trim_ascii().eq_ignore_ascii_case(b"no-transform"))
    {
        return None;
    }
    Some(Undo {
        encoding: d.encoding,
        max_ratio: d.max_ratio,
        rest: parts.next().unwrap_or_default().trim_ascii().to_vec(),
    })
}

/// Adds the encodings `list` advertises to the Accept-Encoding in `out`, a
/// request head without its final empty line.
pub(crate) fn advertise(list: &[Decompressor], out: &mut Vec<u8>) {
    if !list.iter().any(|d| d.advertise) {
        return;
    }
    let mut head = Vec::with_capacity(out.len() + 32);
    let mut tokens: Vec<Vec<u8>> = Vec::new();
    for line in out.split_inclusive(|&c| c == b'\n') {
        let colon = line.iter().position(|&c| c == b':').unwrap_or(0);
        if !line[..colon].eq_ignore_ascii_case(b"accept-encoding") {
            head.extend_from_slice(line);
            continue;
        }
        let values = line[colon + 1..].split(|&c| c == b',');
        tokens.extend(
            values
                .map(|t| t.trim_ascii().to_vec())
                .filter(|t| !t.is_empty()),
        );
    }
    for d in list.iter().filter(|d| d.advertise) {
        let own = d.encoding.token();
        tokens.retain(|t| {
            let name = t.split(|&c| c == b';').next().unwrap_or_default();
            !name.trim_ascii().eq_ignore_ascii_case(own)
        });
        tokens.push(own.to_vec());
    }
    head.extend_from_slice(b"Accept-Encoding: ");
    head.extend_from_slice(&tokens.join(&b","[..]));
    head.extend_from_slice(b"\r\n");
    *out = head;
}

impl Conn {
    /// Has the request body decoded as it is read, when `list` says so. It
    /// then goes on chunked.
    pub(crate) fn decode_request(&mut self, list: &[Decompressor]) -> std::io::Result<()> {
        if matches!(self.body, BodyLeft::None | BodyLeft::Length(0)) {
            return Ok(());
        }
        let head = &self.x.head;
        let headers = self.x.req.headers.iter();
        let headers = headers.map(|h| (h.name.get(head), h.value.get(head)));
        let Some(u) = undo(list, true, headers) else {
            return Ok(());
        };
        self.decode = Some(Box::new(Decode {
            coder: Coder::decode(u.encoding)?,
            ratio: Ratio::new(u.max_ratio),
            fed: false,
            total: 0,
            trailer: Vec::new(),
        }));
        self.unsize_request();
        let mut headers = std::mem::take(&mut self.x.req.headers);
        headers.retain(|h| {
            !h.name
                .get(&self.x.head)
                .eq_ignore_ascii_case(b"content-encoding")
        });
        if !u.rest.is_empty() {
            headers.push(&mut self.x.head, b"Content-Encoding", &u.rest);
        }
        self.x.req.headers = headers;
        self.x.lookup_vals.fill(None);
        Ok(())
    }

    /// Has the request go on chunked: its body may change its length.
    pub(crate) fn unsize_request(&mut self) {
        self.x.req.body = Body::Chunked;
        self.x
            .req
            .headers
            .retain(|h| h.kind != HeaderKind::ContentLength);
        self.x.lookup_vals.fill(None);
    }

    /// Takes the part of the request body in the buffer, without framing.
    /// True at its end.
    pub(crate) fn take_body(&mut self, trailer: &mut Vec<u8>) -> Result<(Vec<u8>, bool), Fail> {
        let mut data = Vec::new();
        let filled = &self.buf.data[..self.buf.end];
        let (take, done) = match &mut self.body {
            BodyLeft::None => return Ok((data, true)),
            BodyLeft::Length(n) => {
                let take = (*n).min(filled.len() as u64);
                *n -= take;
                data.extend_from_slice(&filled[..take as usize]);
                (take as usize, *n == 0)
            }
            BodyLeft::Chunked(dec, _) => {
                let take = dec
                    .advance_full(
                        filled,
                        |r| data.extend_from_slice(&filled[r]),
                        |c| trailer.push(c),
                    )
                    .map_err(|_| Fail::BadBody)?;
                if trailer.len() > TRAILER_MAX {
                    return Err(Fail::BadBody);
                }
                (take, dec.is_done())
            }
        };
        self.buf.consume(take);
        if done {
            self.body = BodyLeft::None;
        }
        Ok((data, done))
    }

    /// Decodes the part of the request body in the buffer into `sink`.
    pub(crate) async fn pump_decoded(
        &mut self,
        mut d: Box<Decode>,
        sink: &mut Sink<'_>,
        spool: &mut Spool,
    ) -> Result<(), Fail> {
        let (data, done) = self.take_body(&mut d.trailer)?;
        self.x.body_received += data.len() as u64;
        crate::limits::draw(&self.x.shared_request, data.len() as u64).await;
        let max = match sink {
            Sink::Collect(_, max) => (*max).min(self.x.http.max_body),
            _ => self.x.http.max_body,
        };
        let mut plain = Vec::new();
        for part in data.chunks(STEP) {
            d.fed = true;
            let had = plain.len();
            match &mut d.ratio {
                Some(r) => r.write(&mut d.coder, part, &mut plain),
                None => d.coder.write(part, &mut plain),
            }
            .map_err(|_| Fail::BadBody)?;
            d.total += (plain.len() - had) as u64;
            if d.total > max {
                return Err(Fail::TooLarge);
            }
            if plain.len() >= BATCH {
                self.deliver(sink, spool, &plain, None).await?;
                plain.clear();
            }
        }
        if !done {
            self.deliver(sink, spool, &plain, None).await?;
            self.decode = Some(d);
            return Ok(());
        }
        let had = plain.len();
        if d.fed {
            d.coder.finish(&mut plain).map_err(|_| Fail::BadBody)?;
        }
        if d.total + (plain.len() - had) as u64 > max {
            return Err(Fail::TooLarge);
        }
        self.deliver(sink, spool, &plain, Some(&d.trailer)).await
    }

    /// Passes body bytes on, past the external processors that take them in
    /// pieces; `end` ends the body, with its trailer lines.
    pub(crate) async fn deliver(
        &mut self,
        sink: &mut Sink<'_>,
        spool: &mut Spool,
        plain: &[u8],
        end: Option<&[u8]>,
    ) -> Result<(), Fail> {
        let (piece, trailer);
        let (plain, end) = if self.streaming.is_some() {
            (piece, trailer) = Box::pin(self.stream_request(plain, end)).await?;
            (&piece[..], end.map(|_| &trailer[..]))
        } else {
            (plain, end)
        };
        match sink {
            Sink::Drop => {}
            Sink::Upstream(u, t) => {
                let mut framed = Vec::with_capacity(plain.len() + 16);
                push_chunk(&mut framed, plain);
                if let Some(trailer) = end {
                    framed.extend_from_slice(b"0\r\n");
                    framed.extend_from_slice(trailer);
                    framed.extend_from_slice(b"\r\n");
                }
                if !framed.is_empty() {
                    write_timeout(*u, &framed, *t)
                        .await
                        .map_err(upstream_fail)?;
                }
            }
            Sink::Collect(v, _) => {
                v.extend_from_slice(plain);
                if let Some(trailer) = end {
                    self.x.body_trailer.extend_from_slice(trailer);
                }
            }
            Sink::Spool => spool.push(plain),
            Sink::Gateway(s, t, fcgi) => {
                self.gw_buf.extend_from_slice(plain);
                self.gateway_send(s, *t, *fcgi).await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gzip() -> Decompressor {
        Decompressor {
            encoding: Encoding::Gzip,
            max_ratio: 0,
            request: true,
            response: false,
            request_no_transform: false,
            response_no_transform: true,
            advertise: true,
        }
    }

    fn find(d: Decompressor, request: bool, headers: &[(&str, &str)]) -> Option<String> {
        let it = headers.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes()));
        undo(&[d], request, it).map(|u| String::from_utf8(u.rest).unwrap())
    }

    #[test]
    fn undoes_the_first_coding() {
        let ce = |v| find(gzip(), true, &[("Content-Encoding", v)]);
        assert_eq!(ce("GZIP"), Some(String::new()));
        assert_eq!(ce(" gzip , br"), Some("br".into()));
        assert_eq!(ce("br, gzip"), None);
        assert_eq!(find(gzip(), true, &[]), None);
        let two = [("content-encoding", "gzip"), ("content-encoding", "br")];
        assert_eq!(find(gzip(), true, &two), Some("br".into()));
        // Not on for responses.
        assert_eq!(find(gzip(), false, &two[..1]), None);
    }

    #[test]
    fn keeps_what_must_not_change() {
        let h = [
            ("Content-Encoding", "gzip"),
            ("Cache-Control", "private, No-Transform"),
        ];
        assert_eq!(find(gzip(), true, &h), None);
        let d = Decompressor {
            request_no_transform: true,
            ..gzip()
        };
        assert_eq!(find(d, true, &h), Some(String::new()));
    }

    #[test]
    fn advertises() {
        let head = |ae: &str| {
            let mut out = format!("GET / HTTP/1.1\r\n{ae}Host: a\r\n").into_bytes();
            advertise(&[gzip()], &mut out);
            String::from_utf8(out).unwrap()
        };
        let want = |v: &str| format!("GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: {v}\r\n");
        assert_eq!(head(""), want("gzip"));
        assert_eq!(head("accept-encoding: gzip;q=0.1, br\r\n"), want("br,gzip"));
    }
}
