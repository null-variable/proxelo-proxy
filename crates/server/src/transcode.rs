//! gRPC-JSON transcoding's answers: gRPC frames and statuses as the JSON and
//! HTTP statuses of grpc-gateway. The rules and messages are in
//! [`proxelo_snapshot::Transcoder`].

use std::time::Duration;

use h2::RecvStream;
use http::HeaderMap;
use proxelo_snapshot::TranscodeRule;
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

/// A server stream as lines of `{"result": ...}`.
pub(crate) struct Lines<'a> {
    rule: &'a TranscodeRule,
    buf: Vec<u8>,
}

impl<'a> Lines<'a> {
    pub fn new(rule: &'a TranscodeRule) -> Self {
        Self {
            rule,
            buf: Vec::new(),
        }
    }

    /// The lines of the messages `data` completes.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<u8>, ()> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        while let Some(m) = message(&mut self.buf)? {
            out.extend_from_slice(b"{\"result\":");
            out.extend_from_slice(&self.rule.response(&m).ok_or(())?);
            out.extend_from_slice(b"}\n");
        }
        Ok(out)
    }

    /// What follows the last message: nothing for OK. `Err` for a stream
    /// cut off inside a message or without a status.
    pub fn end(&self, trailers: &HeaderMap) -> Result<Vec<u8>, ()> {
        match Status::of(trailers).ok_or(())? {
            Some(s) => Ok(s.line()),
            None if self.buf.is_empty() => Ok(Vec::new()),
            None => Err(()),
        }
    }
}

/// Reads a unary answer: its HTTP status and JSON. `Err` carries the status
/// to answer when it is not a whole gRPC answer.
pub(crate) async fn unary(
    rule: &TranscodeRule,
    head: &HeaderMap,
    body: &mut RecvStream,
    read_timeout: Duration,
) -> Result<(u16, Vec<u8>), u16> {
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
    let status = trailers.as_ref().and_then(Status::of);
    if let Some(s) = status.or_else(|| Status::of(head)).ok_or(502u16)? {
        return Ok((s.http(), s.json()));
    }
    let m = message(&mut buf).ok().flatten().ok_or(502u16)?;
    Ok((200, rule.response(&m).ok_or(502u16)?))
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
