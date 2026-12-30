//! Changes to the responses the proxy makes itself (Envoy
//! local_reply_config).

use proxelo_http1::{Method, push_u64, reason};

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
        let (new, body) = self.rewrite_reply(status, body, text);
        if self.x.proxy_status.is_some() {
            self.x.local_from = status;
        }
        (self.proxy_status(new, body), body)
    }

    /// Changes the complete response in `out`, `body` bytes after its head,
    /// as the site's local replies say. `text` is its body, also for HEAD;
    /// `None` for a generated page, which formats see as the reason phrase
    /// of an error. Returns the status and the body length it has now.
    fn rewrite_reply(&mut self, status: u16, body: usize, text: Option<&[u8]>) -> (u16, usize) {
        let Some(replies) = self.x.local_replies.clone() else {
            return (status, body);
        };
        self.x.local_from = status;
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
        let old = std::mem::take(&mut self.out);
        let (head, old_body) = old.split_at(old.len() - body);
        // The values see the response as it was.
        self.x.sent.status = status;
        self.x.sent_head.clear();
        self.x.sent_head.extend_from_slice(head);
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
        let reframe = own.is_some() || format.is_some() || bodyless;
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
            return (new, body);
        }

        let was = text.unwrap_or(if status >= 400 {
            reason(status).as_bytes()
        } else {
            b""
        });
        let mut now = own.unwrap_or(was).to_vec();
        if let Some(f) = format {
            self.x.sent_head.clear();
            self.x.sent_head.extend_from_slice(&out);
            self.x.local_body = now;
            now = Vec::new();
            let mode = if f.escape_json {
                Escape::Json
            } else {
                Escape::None
            };
            expand_into(&mut self.x, &f.text, &mut now, Some(mode));
            self.x.local_body = Vec::new();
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
        (new, n)
    }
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
