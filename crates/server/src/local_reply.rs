//! Changes to the responses the proxy makes itself (Envoy
//! local_reply_config).

use proxelo_http1::{Method, push_u64, reason};
use proxelo_snapshot::{LocalReplies, LocalReplyFormat, LocalReplyMapper};

use crate::compress::head_value;
use crate::conn::Conn;
use crate::reply;
use crate::vars::{Escape, expand_into};

impl Conn {
    /// Finishes the complete response in `out`, one the proxy makes itself:
    /// the site's local replies, then its Proxy-Status header. Takes and
    /// returns what [`rewrite_reply`](Self::rewrite_reply) does.
    pub(crate) fn local_reply(
        &mut self,
        status: u16,
        body: usize,
        text: Option<&[u8]>,
    ) -> (u16, usize) {
        let (mut new, mut body) = (status, body);
        if let Some(replies) = self.x.local_replies.clone() {
            (new, body) = self.rewrite_reply(&replies, status, body, text);
            if !self.x.no_custom && !replies.custom.is_empty() {
                (new, body) = self.custom_reply(&replies, (status, text), new, body);
            }
            self.x.local_from = status;
        }
        if self.x.proxy_status.is_some() {
            self.x.local_from = status;
        }
        (self.proxy_status(new, body), body)
    }

    /// Puts the response of the first custom mapper that matches in place of
    /// the one in `out`, as Envoy's custom_response filter does: it is a
    /// local reply of its own, so the other mappers see it too. `first` is
    /// the status and text before any change.
    fn custom_reply(
        &mut self,
        replies: &LocalReplies,
        first: (u16, Option<&[u8]>),
        status: u16,
        body: usize,
    ) -> (u16, usize) {
        let mut answer = self.x.answer(status, "end");
        let head = &self.out[..self.out.len() - body];
        for line in head.split(|&c| c == b'\n').skip(1) {
            if let Some(colon) = line.iter().position(|&c| c == b':') {
                let text = |b: &[u8]| String::from_utf8_lossy(b.trim_ascii()).into_owned();
                answer
                    .headers
                    .entry(text(&line[..colon]).to_ascii_lowercase())
                    .or_insert_with(|| text(&line[colon + 1..]));
            }
        }
        let Some(m) = replies
            .custom
            .iter()
            .find(|m| m.expr.eval_response(&self.x, &answer))
        else {
            return (status, body);
        };
        let was = page_text(first.0, first.1);
        let (status, _, text) =
            self.change_reply(Some(m), m.format.as_ref(), status, body, Some(was), true);
        let body = self.out.len() - head_len(&self.out);
        let (status, body) = self.rewrite_reply(replies, status, body, Some(&text));
        let grpc = self
            .x
            .request_header(b"content-type")
            .is_some_and(crate::grpcweb::is_grpc);
        if grpc {
            return self.grpc_reply(status, body, &text);
        }
        (status, body)
    }

    /// Makes the response in `out` a gRPC one without messages.
    fn grpc_reply(&mut self, status: u16, body: usize, text: &[u8]) -> (u16, usize) {
        let old = std::mem::take(&mut self.out);
        let (head, now) = old.split_at(old.len() - body);
        // HEAD has no body to read the text from.
        let text = if now.is_empty() { text } else { now };
        let line = head.iter().position(|&c| c == b'\n').map_or(0, |i| i + 1);
        let mut out = b"HTTP/1.1 200 OK\r\n".to_vec();
        out.extend_from_slice(head[line..].strip_suffix(b"\r\n").unwrap_or(&head[line..]));
        drop_line(&mut out, b"content-type");
        drop_line(&mut out, b"content-length");
        out.extend_from_slice(b"Content-Type: application/grpc\r\nContent-Length: 0\r\n");
        if head_value(head, b"grpc-status").is_none() {
            // Envoy's httpToGrpcStatus.
            let code: u64 = match status {
                400 => 13,
                401 => 16,
                403 => 7,
                404 => 12,
                429 | 502..=504 => 14,
                _ => 2,
            };
            out.extend_from_slice(b"grpc-status: ");
            push_u64(&mut out, code);
            out.extend_from_slice(b"\r\n");
        }
        if !text.is_empty() {
            drop_line(&mut out, b"grpc-message");
            out.extend_from_slice(b"grpc-message: ");
            for &c in text {
                if matches!(c, b' '..=b'~') && c != b'%' {
                    out.push(c);
                } else {
                    out.extend_from_slice(format!("%{c:02X}").as_bytes());
                }
            }
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        self.out = out;
        self.x.sent.status = 200;
        (200, 0)
    }

    /// Changes the complete response in `out`, `body` bytes after its head,
    /// as the site's local replies say. `text` is its body, also for HEAD;
    /// `None` for a generated page, which formats see as the reason phrase
    /// of an error. Returns the status and the body length it has now.
    fn rewrite_reply(
        &mut self,
        replies: &LocalReplies,
        status: u16,
        body: usize,
        text: Option<&[u8]>,
    ) -> (u16, usize) {
        let mapper = replies
            .mappers
            .iter()
            .find(|m| m.expr.eval_response(&self.x, &self.x.answer(status, "end")));
        let format = mapper
            .and_then(|m| m.format.as_ref())
            .or(replies.format.as_ref());
        if mapper.is_none() && format.is_none() {
            return (status, body);
        }
        let (status, body, _) = self.change_reply(mapper, format, status, body, text, false);
        (status, body)
    }

    /// Applies `mapper` and `format` to the response in `out`. With `fresh`
    /// they make a new one, which has only the headers every response of the
    /// proxy gets. Returns the status, the body length and, when the body
    /// changed, its text, also for HEAD.
    fn change_reply(
        &mut self,
        mapper: Option<&LocalReplyMapper>,
        format: Option<&LocalReplyFormat>,
        status: u16,
        body: usize,
        text: Option<&[u8]>,
        fresh: bool,
    ) -> (u16, usize, Vec<u8>) {
        let old = std::mem::take(&mut self.out);
        let (before, old_body) = old.split_at(old.len() - body);
        let kept = fresh.then(|| self.common_lines(before));
        let head = kept.as_deref().unwrap_or(before);
        // The values see the response as it was.
        self.x.sent.status = status;
        self.x.sent_head.clear();
        self.x.sent_head.extend_from_slice(before);
        let mut set = Vec::new();
        let mut added = Vec::new();
        if let Some(m) = mapper {
            for (list, to) in [(&m.headers.set, &mut set), (&m.headers.add, &mut added)] {
                for h in list {
                    if !h.applies(|| head_value(head, &h.name).is_some()) {
                        continue;
                    }
                    let mut v = Vec::new();
                    expand_into(&mut self.x, &h.value, &mut v, None);
                    // An empty one is not sent and replaces nothing.
                    if !v.is_empty() {
                        to.push((&h.name, v));
                    }
                }
            }
        }
        // A gRPC answer says it all in its head.
        let grpc = head_value(head, b"content-type").is_some_and(crate::grpcweb::is_grpc);
        let new = mapper
            .and_then(|m| m.status)
            .filter(|_| !grpc)
            .unwrap_or(status);
        self.x.sent.status = new;
        let own = mapper.and_then(|m| m.body.as_deref()).filter(|_| !grpc);
        let format = format.filter(|_| !grpc);
        let bodyless = matches!(new, 204 | 304);
        let reframe = fresh || own.is_some() || format.is_some() || bodyless;
        let named = |n: &[u8]| {
            set.iter()
                .chain(&added)
                .any(|(h, _)| h.eq_ignore_ascii_case(n))
        };
        let typed = named(b"content-type");

        let mut out = Vec::with_capacity(old.len() + 256);
        if new == status {
            let line = head.iter().position(|&c| c == b'\n').map_or(0, |i| i + 1);
            out.extend_from_slice(&head[..line]);
        } else {
            out.extend_from_slice(b"HTTP/1.1 ");
            push_u64(&mut out, u64::from(new));
            out.push(b' ');
            out.extend_from_slice(reason(new).as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        let lines = head.strip_suffix(b"\r\n").unwrap_or(head);
        for line in lines.split_inclusive(|&c| c == b'\n').skip(1) {
            let name = &line[..line.iter().position(|&c| c == b':').unwrap_or(0)];
            let is = |n: &[u8]| name.eq_ignore_ascii_case(n);
            let removed = mapper.is_some_and(|m| m.headers.remove.iter().any(|n| is(n)));
            if removed
                || set.iter().any(|(n, _)| is(n))
                || (typed && is(b"content-type"))
                || (reframe && is(b"content-length"))
            {
                continue;
            }
            out.extend_from_slice(line);
        }
        for (name, v) in set.iter().chain(&added) {
            out.extend_from_slice(name);
            out.extend_from_slice(b": ");
            reply::push_header_value_lenient(&mut out, v);
            out.extend_from_slice(b"\r\n");
        }
        if !reframe {
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(old_body);
            self.x.sent_head.clear();
            self.out = out;
            return (new, body, Vec::new());
        }

        let mut now = own.unwrap_or(page_text(status, text)).to_vec();
        if let Some(f) = format {
            if fresh {
                self.x.sent.status = status;
            } else {
                self.x.sent_head.clear();
                self.x.sent_head.extend_from_slice(&out);
            }
            self.x.local_body = now;
            now = Vec::new();
            let mode = if f.escape_json {
                Escape::Json
            } else {
                Escape::None
            };
            let mode = (!f.omit_empty).then_some(mode);
            expand_into(&mut self.x, &f.text, &mut now, mode);
            self.x.local_body = Vec::new();
            self.x.sent.status = new;
        }
        self.x.sent_head.clear();
        let empty = bodyless || now.is_empty();
        // The type goes with the text: one that stayed keeps its own.
        let keeps =
            typed || (text == Some(&now[..]) && head_value(head, b"content-type").is_some());
        if empty || !keeps {
            drop_line(&mut out, b"content-type");
        }
        if !empty && !keeps {
            out.extend_from_slice(b"Content-Type: ");
            out.extend_from_slice(format.map_or(b"text/plain", |f| &f.content_type));
            out.extend_from_slice(b"\r\n");
        }
        if !bodyless {
            out.extend_from_slice(b"Content-Length: ");
            push_u64(&mut out, now.len() as u64);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        let mut n = 0;
        if !empty && self.x.req.method != Method::Head {
            out.extend_from_slice(&now);
            n = now.len();
        }
        self.out = out;
        (new, n, now)
    }

    /// The status line of `head` and the headers that are not the
    /// response's own.
    fn common_lines(&self, head: &[u8]) -> Vec<u8> {
        const COMMON: &[&[u8]] = &[b"server", b"date", b"connection", b"keep-alive"];
        let lines = head.strip_suffix(b"\r\n").unwrap_or(head);
        let mut out = Vec::with_capacity(head.len());
        for (i, line) in lines.split_inclusive(|&c| c == b'\n').enumerate() {
            let name = &line[..line.iter().position(|&c| c == b':').unwrap_or(0)];
            let extra = || {
                self.x
                    .resp_extra
                    .split_inclusive(|&c| c == b'\n')
                    .any(|l| l == line)
            };
            if i == 0 || COMMON.iter().any(|n| name.eq_ignore_ascii_case(n)) || extra() {
                out.extend_from_slice(line);
            }
        }
        out.extend_from_slice(b"\r\n");
        out
    }
}

/// What formats see as the body: `text`, or for a generated page the reason
/// phrase of an error.
fn page_text(status: u16, text: Option<&[u8]>) -> &[u8] {
    text.unwrap_or(if status >= 400 {
        reason(status).as_bytes()
    } else {
        b""
    })
}

/// The length of the head `out` starts with.
fn head_len(out: &[u8]) -> usize {
    out.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(out.len(), |i| i + 4)
}

/// Removes the headers `name` from the lines of a head.
fn drop_line(head: &mut Vec<u8>, name: &[u8]) {
    let kept: Vec<&[u8]> = head
        .split_inclusive(|&c| c == b'\n')
        .filter(|l| {
            let colon = l.iter().position(|&c| c == b':').unwrap_or(0);
            !l[..colon].eq_ignore_ascii_case(name)
        })
        .collect();
    *head = kept.concat();
}
