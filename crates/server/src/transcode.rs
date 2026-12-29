//! gRPC-JSON transcoding's answers: gRPC frames and statuses as the JSON and
//! HTTP statuses of grpc-gateway. The rules and messages are in
//! [`proxelo_snapshot::Transcoder`].

use std::time::Duration;

use h2::RecvStream;
use http::{HeaderMap, HeaderValue};
use proxelo_snapshot::{StreamStyle, TranscodeRule};
use tokio::time::timeout;

/// The longest response message; it is held in memory.
const MAX_MESSAGE: usize = 64 << 20;

/// A gRPC status other than OK.
pub(crate) struct Status {
    code: u32,
    message: String,
}

impl Status {
    /// From trailers, or the head of an answer without a body: `None`
    /// without a status, `Some(None)` for OK.
    pub fn of(map: &HeaderMap) -> Option<Option<Self>> {
        let code = map.get("grpc-status")?.to_str().ok()?.parse().ok()?;
        if code == 0 {
            return Some(None);
        }
        let message = map.get("grpc-message").map_or(&b""[..], |v| v.as_bytes());
        let message = crate::extauth::percent_decoded(message);
        Some(Some(Self {
            code,
            message: String::from_utf8_lossy(&message).into_owned(),
        }))
    }

    /// https://github.com/googleapis/googleapis/blob/master/google/rpc/code.proto
    pub fn http(&self) -> u16 {
        match self.code {
            1 => 499,
            3 | 9 | 11 => 400,
            4 => 504,
            5 => 404,
            6 | 10 => 409,
            7 => 403,
            8 => 429,
            12 => 501,
            14 => 503,
            16 => 401,
            _ => 500,
        }
    }

    fn value(&self) -> serde_json::Value {
        serde_json::json!({"code": self.code, "message": self.message, "details": []})
    }

    pub fn json(&self) -> Vec<u8> {
        self.value().to_string().into_bytes()
    }

    /// The last line of a stream that failed.
    pub fn line(&self) -> Vec<u8> {
        let mut out = serde_json::json!({"error": self.value()})
            .to_string()
            .into_bytes();
        out.push(b'\n');
        out
    }
}

/// `message` with its gRPC frame header. `None` past 4 GiB.
pub(crate) fn framed(message: &[u8]) -> Option<Vec<u8>> {
    let len = u32::try_from(message.len()).ok()?;
    Some([&[0][..], &len.to_be_bytes(), message].concat())
}

/// Takes the first message off `buf`; `Ok(None)` until it is whole. `Err`
/// for a compressed one, which was not asked for, or one too long.
fn message(buf: &mut Vec<u8>) -> Result<Option<Vec<u8>>, ()> {
    let Some(&[flag, a, b, c, d]) = buf.first_chunk::<5>() else {
        return Ok(None);
    };
    let len = u32::from_be_bytes([a, b, c, d]) as usize;
    if flag != 0 || len > MAX_MESSAGE {
        return Err(());
    }
    if buf.len() < 5 + len {
        return Ok(None);
    }
    let rest = buf.split_off(5 + len);
    let mut m = std::mem::replace(buf, rest);
    m.drain(..5);
    Ok(Some(m))
}

/// A server stream in the rule's [`StreamStyle`].
pub(crate) struct Lines<'a> {
    rule: &'a TranscodeRule,
    buf: Vec<u8>,
    /// A message was sent.
    begun: bool,
}

impl<'a> Lines<'a> {
    pub fn new(rule: &'a TranscodeRule) -> Self {
        Self {
            rule,
            buf: Vec::new(),
            begun: false,
        }
    }

    /// The lines of the messages `data` completes.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<u8>, ()> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        while let Some(m) = message(&mut self.buf)? {
            let (before, after) = match self.rule.options.stream {
                StreamStyle::Results => (&b"{\"result\":"[..], &b"}\n"[..]),
                StreamStyle::Array if self.begun => (&b","[..], &b""[..]),
                StreamStyle::Array => (&b"["[..], &b""[..]),
                StreamStyle::Lines => (&b""[..], &b"\n"[..]),
                StreamStyle::Events => (&b"data: "[..], &b"\n\n"[..]),
            };
            out.extend_from_slice(before);
            out.extend_from_slice(&self.rule.response(&m).ok_or(())?);
            out.extend_from_slice(after);
            self.begun = true;
        }
        Ok(out)
    }

    /// What follows the last message. `Err` for a stream cut off inside a
    /// message or without a status.
    pub fn end(&self, trailers: &HeaderMap) -> Result<Vec<u8>, ()> {
        match Status::of(trailers).ok_or(())? {
            None if !self.buf.is_empty() => Err(()),
            Some(s) if self.rule.options.stream == StreamStyle::Results => Ok(s.line()),
            _ => Ok(self.close().to_vec()),
        }
    }

    fn close(&self) -> &'static [u8] {
        match self.rule.options.stream {
            StreamStyle::Array if self.begun => b"]",
            StreamStyle::Array => b"[]",
            _ => b"",
        }
    }

    /// The gRPC status goes in the trailers: the body does not tell it.
    pub fn status_in_trailers(&self) -> bool {
        self.rule.options.stream != StreamStyle::Results
    }
}

/// The answer to a call that is not streamed.
pub(crate) struct Answer {
    pub status: u16,
    pub body: Vec<u8>,
    /// The gRPC status, for a rule with `plain_errors`.
    pub fields: Vec<(&'static str, HeaderValue)>,
}

/// The type of a rule's answers.
pub(crate) fn content_type(rule: &TranscodeRule) -> &'static [u8] {
    if rule.server_streaming && rule.options.stream == StreamStyle::Events {
        b"text/event-stream"
    } else {
        b"application/json"
    }
}

/// Reads a response body and its trailers. `Err` carries the status to
/// answer.
async fn whole(
    body: &mut RecvStream,
    read_timeout: Duration,
) -> Result<(Vec<u8>, Option<HeaderMap>), u16> {
    let mut buf = Vec::new();
    while let Some(data) = timeout(read_timeout, body.data())
        .await
        .map_err(|_| 504u16)?
    {
        let data = data.map_err(|_| 502u16)?;
        let _ = body.flow_control().release_capacity(data.len());
        buf.extend_from_slice(&data);
        if buf.len() > MAX_MESSAGE + 5 {
            return Err(502);
        }
    }
    let trailers = timeout(read_timeout, body.trailers())
        .await
        .map_err(|_| 504u16)?
        .map_err(|_| 502u16)?;
    Ok((buf, trailers))
}

/// Reads the answer to a call made over HTTP/1.x, with the status of its
/// trailers as fields. With `unframe` the body is the message without its
/// frame header. `Err` carries the status to answer.
pub(crate) async fn bridged(
    body: &mut RecvStream,
    unframe: bool,
    read_timeout: Duration,
) -> Result<Answer, u16> {
    let (mut buf, trailers) = whole(body, read_timeout).await?;
    if unframe {
        buf.drain(..buf.len().min(5));
    }
    let trailers = trailers.unwrap_or_default();
    let failed = trailers.get("grpc-status").is_some_and(|s| s != "0");
    Ok(Answer {
        status: if failed { 503 } else { 200 },
        body: buf,
        fields: ["grpc-status", "grpc-message"]
            .into_iter()
            .filter_map(|n| Some((n, trailers.get(n)?.clone())))
            .collect(),
    })
}

/// Reads a unary answer, or that of a stream without messages. `Err` carries the status
/// to answer when it is not a whole gRPC answer.
pub(crate) async fn unary(
    rule: &TranscodeRule,
    head: &HeaderMap,
    body: &mut RecvStream,
    read_timeout: Duration,
) -> Result<Answer, u16> {
    let (mut buf, trailers) = whole(body, read_timeout).await?;
    let from = trailers
        .as_ref()
        .filter(|t| Status::of(t).is_some())
        .unwrap_or(head);
    let answer = |status, body| Answer {
        status,
        body,
        fields: Vec::new(),
    };
    if let Some(s) = Status::of(from).ok_or(502u16)? {
        if !rule.options.plain_errors {
            return Ok(answer(s.http(), s.json()));
        }
        let field = |n| from.get(n).map(|v| (n, v.clone()));
        return Ok(Answer {
            fields: ["grpc-status", "grpc-message"]
                .into_iter()
                .filter_map(field)
                .collect(),
            ..answer(s.http(), Vec::new())
        });
    }
    if rule.server_streaming && buf.is_empty() {
        return Ok(answer(200, Lines::new(rule).close().to_vec()));
    }
    let m = message(&mut buf).ok().flatten().ok_or(502u16)?;
    Ok(answer(200, rule.response(&m).ok_or(502u16)?))
}

/// Request headers about the client's JSON body, or gRPC compression, which
/// is not undone here.
pub(crate) fn drops_request(name: &[u8]) -> bool {
    [
        &b"accept"[..],
        b"accept-encoding",
        b"content-type",
        b"content-encoding",
        b"grpc-encoding",
        b"grpc-accept-encoding",
    ]
    .iter()
    .any(|n| name.eq_ignore_ascii_case(n))
}

/// Response headers of the gRPC answer that its JSON replaces.
pub(crate) fn drops_response(name: &http::HeaderName) -> bool {
    matches!(
        name.as_str(),
        "content-type"
            | "content-length"
            | "grpc-status"
            | "grpc-message"
            | "grpc-status-details-bin"
            | "grpc-encoding"
            | "grpc-accept-encoding"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages() {
        let mut buf = framed(b"ab").unwrap();
        buf.extend_from_slice(&framed(b"").unwrap());
        buf.extend_from_slice(b"\0\0\0");
        assert_eq!(message(&mut buf), Ok(Some(b"ab".to_vec())));
        assert_eq!(message(&mut buf), Ok(Some(Vec::new())));
        assert_eq!(message(&mut buf), Ok(None));
        buf.extend_from_slice(b"\0\x02a");
        assert_eq!(message(&mut buf), Ok(None));
        assert_eq!(message(&mut b"\x01\0\0\0\0".to_vec()), Err(()));
        assert_eq!(message(&mut b"\0\xff\0\0\0".to_vec()), Err(()));
    }
}
