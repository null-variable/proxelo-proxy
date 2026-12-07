//! The XSLT filter (nginx ngx_http_xslt_filter_module). A route with
//! stylesheets holds its response back whole: the body filters before it
//! in nginx (sub_filter, ssi, addition) run as it is made, then a body of
//! a listed type is parsed with libxml2, transformed by each stylesheet in
//! turn with libxslt and sent again, compressed after. Ranges are not
//! served for what is held back, as nginx does for the types it
//! transforms; a static file of another type is not held back at all.

use std::collections::HashMap;
use std::sync::Arc;

use proxelo_snapshot::{Runtime, Xslt, XsltSheet};
use proxelo_xslt::{Dtd, Output, Params, Sheet};

use crate::exchange::Exchange;
use crate::vars::expand;

/// The stylesheets and entity DTDs of a snapshot, loaded once per path
/// when it is applied, as nginx loads them with its configuration.
#[derive(Default)]
pub(crate) struct Table {
    sheets: HashMap<Box<str>, Arc<Sheet>>,
    dtds: HashMap<Box<str>, Arc<Dtd>>,
}

pub(crate) fn build(rt: &Runtime) -> Result<Table, String> {
    let mut t = Table::default();
    let all = rt.sites.iter().flat_map(|s| {
        s.filters
            .iter()
            .chain(s.routes.iter().flat_map(|r| r.filters.iter()))
    });
    for f in all {
        let Some(x) = &f.xslt else { continue };
        for s in &x.sheets {
            if !t.sheets.contains_key(&s.path) {
                let sheet = Sheet::load(&s.path).map_err(|e| format!("xslt {}: {e}", s.path))?;
                t.sheets.insert(s.path.clone(), Arc::new(sheet));
            }
        }
        if let Some(p) = &x.entities
            && !t.dtds.contains_key(p)
        {
            let dtd = Dtd::load(p).map_err(|e| format!("xml_entities {p}: {e}"))?;
            t.dtds.insert(p.clone(), Arc::new(dtd));
        }
    }
    Ok(t)
}

/// nginx ngx_unescape_uri with no flags: "%XX" decoded, a '%' before a
/// non-hex character dropped, and "%X" before one dropped with it.
fn unescape(v: &[u8]) -> Vec<u8> {
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    while i < v.len() {
        if v[i] != b'%' {
            out.push(v[i]);
            i += 1;
            continue;
        }
        let Some(&a) = v.get(i + 1) else { break };
        let Some(h) = hex(a) else {
            out.push(a);
            i += 2;
            continue;
        };
        let Some(&b) = v.get(i + 2) else { break };
        if let Some(l) = hex(b) {
            out.push(h << 4 | l);
        }
        i += 3;
    }
    out
}

/// The parameters of `sheet`: xslt_param and xslt_string_param, then the
/// stylesheet's own name=value:name=value lists. `None` for a list with
/// a name lacking '=', which nginx fails with 500.
fn params(x: &mut Exchange, conf: &Xslt, sheet: &XsltSheet) -> Option<Params> {
    let mut p = Params::default();
    for g in conf.params.iter() {
        expand(x, &g.value);
        let pair = (g.name.as_bytes().to_vec(), x.tmpl.clone());
        if g.string {
            p.strings.push(pair);
        } else {
            p.xpath.push(pair);
        }
    }
    for t in sheet.params.iter() {
        expand(x, t);
        let s = std::mem::take(&mut x.tmpl);
        // A C string ends at NUL.
        let mut rest = &s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())];
        while !rest.is_empty() {
            let eq = rest.iter().position(|&c| c == b'=')?;
            let name = rest[..eq].to_vec();
            let after = &rest[eq + 1..];
            let (value, next) = match after.iter().position(|&c| c == b':') {
                Some(i) => (&after[..i], &after[i + 1..]),
                None => (after, &after[after.len()..]),
            };
            p.xpath.push((name, unescape(value)));
            rest = next;
        }
        x.tmpl = s;
    }
    Some(p)
}

/// The Content-Type of a result whose response had `orig`: the last
/// stylesheet's media type, else text/html for an HTML result, else the
/// same; with the stylesheet's encoding as charset where nginx adds it.
fn content_type(orig: &[u8], o: &Output) -> Vec<u8> {
    // nginx writes the charset unless the type it keeps names one.
    let changed = o.media_type.is_some() || o.html;
    let named = orig.split(|&c| c == b';').skip(1).any(|p| {
        p.trim_ascii_start().len() >= 8
            && p.trim_ascii_start()[..8].eq_ignore_ascii_case(b"charset=")
    });
    let mut t = match &o.media_type {
        Some(m) => m.as_bytes().to_vec(),
        None if o.html => b"text/html".to_vec(),
        None => orig.to_vec(),
    };
    if let Some(e) = &o.encoding
        && !t.is_empty()
        && (changed || !named)
    {
        t.extend_from_slice(b"; charset=");
        t.extend_from_slice(e.as_bytes());
    }
    t
}

/// Head lines dropped from a held-back response: written anew, or not
/// true of what is sent.
fn dropped(name: &[u8]) -> bool {
    [
        &b"server"[..],
        b"date",
        b"content-length",
        b"transfer-encoding",
        b"connection",
        b"keep-alive",
        b"accept-ranges",
        b"content-range",
    ]
    .iter()
    .any(|n| name.eq_ignore_ascii_case(n))
}

fn header<'a>(lines: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    lines.split(|&c| c == b'\n').find_map(|line| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let colon = line.iter().position(|&c| c == b':')?;
        line[..colon]
            .eq_ignore_ascii_case(name)
            .then(|| line[colon + 1..].trim_ascii())
    })
}

/// The response being held back for the filter, and what was changed to
/// hold it.
pub(crate) struct Pending {
    /// A HEAD request served as GET; only the head goes out.
    head: bool,
    compression: Option<u32>,
}

impl crate::conn::Conn {
    /// Starts holding back the response of `outcome` when the route has
    /// stylesheets. The body filters run as it is made; compression waits.
    pub(crate) fn xslt_begin(&mut self, outcome: &crate::phases::Outcome) -> Option<Pending> {
        use crate::phases::Outcome;
        // Subrequests are left alone.
        let conf = self.x.filters.as_ref()?.xslt.as_ref()?;
        if self.x.is_sub() || matches!(outcome, Outcome::Access(_) | Outcome::Close) {
            return None;
        }
        // A file's type is known before it is read: one the filter leaves
        // alone is served as it is, ranges and all.
        if matches!(outcome, Outcome::File(..))
            && !conf
                .types
                .matches(crate::reply::mime_for(&self.x.http, &self.x.path))
        {
            return None;
        }
        // A proxied HEAD stays HEAD upstream.
        let head = self.x.req.method == proxelo_http1::Method::Head
            && !matches!(outcome, Outcome::Proxy(_) | Outcome::Pass(_));
        if head {
            self.x.req.method = proxelo_http1::Method::Get;
        }
        self.x.no_ranges = true;
        self.client.capture = Some(crate::io::Capture {
            data: Vec::new(),
            // nginx parses whatever comes; the document is held whole.
            limit: usize::MAX,
            over: false,
        });
        Some(Pending {
            head,
            compression: self.x.compression.take(),
        })
    }

    /// Ends a capture whose response is not used: a handler went on to an
    /// error page.
    pub(crate) fn xslt_abort(&mut self, p: Pending) {
        self.client.capture = None;
        self.xslt_restore(&p);
    }

    fn xslt_restore(&mut self, p: &Pending) {
        if p.head {
            self.x.req.method = proxelo_http1::Method::Head;
        }
        self.x.compression = p.compression;
        self.x.no_ranges = false;
    }

    /// Transforms the held-back response, or sends it as it is when its
    /// type is not listed. `Err` is the status of an error page, after
    /// which the connection ends.
    pub(crate) async fn xslt_end(
        &mut self,
        table: &Table,
        p: Pending,
        keep: crate::conn::KeepAlive,
    ) -> Result<crate::conn::KeepAlive, u16> {
        let cap = self.client.capture.take();
        self.xslt_restore(&p);
        let Some(cap) = cap else { return Ok(keep) };
        if self.client.timed_out {
            return Ok(false);
        }
        let Some((status, lines, body)) = crate::image::split(&cap.data) else {
            return Ok(false);
        };
        let lines = lines.to_vec();
        let filters = self.x.filters.take();
        let conf = filters.as_ref().and_then(|f| f.xslt.as_ref());
        let ctype = header(&lines, b"content-type").unwrap_or_default().to_vec();
        // A 304 has no type, so it passes as it is.
        let Some(conf) = conf.filter(|c| c.types.matches(&ctype)) else {
            if status == 304 {
                self.out = cap.data;
                return Ok(self.respond(keep).await);
            }
            return Ok(self
                .xslt_send(status, &lines, &ctype, body, keep, p.head, None)
                .await);
        };
        let output = self.xslt_apply(table, conf, &body);
        // A 500 ends the connection in nginx; its error page goes through
        // the filter again, as an internal redirect starts afresh.
        let Some(o) = output else { return Err(500) };
        let new = content_type(&ctype, &o);
        let validators = Some(conf.last_modified);
        Ok(self
            .xslt_send(status, &lines, &new, o.body, keep, p.head, validators)
            .await)
    }

    fn xslt_apply(&mut self, table: &Table, conf: &Xslt, body: &[u8]) -> Option<Output> {
        let mut sheets = Vec::with_capacity(conf.sheets.len());
        for s in conf.sheets.iter() {
            let sheet = table.sheets.get(&s.path)?;
            sheets.push((&**sheet, params(&mut self.x, conf, s)?));
        }
        let dtd = conf.entities.as_ref().and_then(|p| table.dtds.get(p));
        proxelo_xslt::transform(body, dtd.map(|d| &**d), conf.external_entities, &sheets)
    }

    /// Sends `body` for the held-back response `status` with head `lines`
    /// as `ctype`. `validators` is set for a transformed body: whether
    /// Last-Modified stays with a weak ETag (xslt_last_modified), else
    /// both go.
    #[allow(clippy::too_many_arguments)]
    async fn xslt_send(
        &mut self,
        status: u16,
        lines: &[u8],
        ctype: &[u8],
        body: Vec<u8>,
        keep: crate::conn::KeepAlive,
        head: bool,
        validators: Option<bool>,
    ) -> crate::conn::KeepAlive {
        let out = &mut self.out;
        out.clear();
        crate::reply::start(out, self.x.http.server_tokens, status, b"");
        if !ctype.is_empty() {
            out.extend_from_slice(b"Content-Type: ");
            out.extend_from_slice(ctype);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"Content-Length: ");
        proxelo_http1::push_u64(out, body.len() as u64);
        out.extend_from_slice(b"\r\n");
        for line in lines.split_inclusive(|&c| c == b'\n') {
            let name_end = line.iter().position(|&c| c == b':').unwrap_or(0);
            let name = &line[..name_end];
            if dropped(name) || name.eq_ignore_ascii_case(b"content-type") {
                continue;
            }
            match validators {
                Some(false) if name.eq_ignore_ascii_case(b"etag") => {}
                Some(false) if name.eq_ignore_ascii_case(b"last-modified") => {}
                Some(true) if name.eq_ignore_ascii_case(b"etag") => {
                    crate::filter::weak_etag(line, name_end, out)
                }
                _ => out.extend_from_slice(line),
            }
        }
        crate::reply::connection(out, keep, b"", self.x.http.keepalive_header);
        out.extend_from_slice(b"\r\n");
        let n = if head { 0 } else { body.len() };
        if !head {
            out.extend_from_slice(&body);
        }
        self.send(keep, status, n).await
    }
}
