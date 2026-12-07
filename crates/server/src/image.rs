//! nginx image_filter (ngx_http_image_filter_module). The route's response
//! is captured whole, then checked, measured, resized, cropped or rotated
//! with libgd as nginx does, and sent again. Compression runs after it, as
//! nginx's gzip filter comes later in the chain; the content handler serves
//! no ranges under it (nginx allow_ranges off).

use proxelo_gd::{Format, Image};
use proxelo_snapshot::{ImageFilter, ImageMode, Template};

use crate::exchange::Exchange;
use crate::vars::expand;

/// nginx ngx_http_image_test: the format by the first bytes of a body of
/// at least 16.
pub(crate) fn test(b: &[u8]) -> Option<Format> {
    if b.len() < 16 {
        return None;
    }
    if b[0] == 0xff && b[1] == 0xd8 {
        Some(Format::Jpeg)
    } else if &b[..4] == b"GIF8" && b[5] == b'a' && (b[4] == b'9' || b[4] == b'7') {
        Some(Format::Gif)
    } else if b[..8] == *b"\x89PNG\r\n\x1a\n" {
        Some(Format::Png)
    } else if &b[..4] == b"RIFF" && &b[8..12] == b"WEBP" {
        Some(Format::Webp)
    } else {
        None
    }
}

pub(crate) fn content_type(f: Format) -> &'static [u8] {
    match f {
        Format::Jpeg => b"image/jpeg",
        Format::Gif => b"image/gif",
        Format::Png => b"image/png",
        Format::Webp => b"image/webp",
    }
}

/// The width and height an image says it has, and for a JPEG whether its
/// APPn segments take more than a twentieth of it, which nginx then always
/// encodes anew (ngx_http_image_size).
fn size(f: Format, p: &[u8]) -> Option<(u64, u64, bool)> {
    let at = |i: usize| u64::from(p[i]);
    match f {
        Format::Jpeg => {
            let (mut width, mut height, mut app) = (0, 0, 0);
            let mut i = 2;
            // nginx stops 10 bytes before the end, so a marker's fields
            // are always there.
            let last = p.len() - 10;
            while i < last {
                if p[i] == 0xff && p[i + 1] != 0xff {
                    i += 1;
                    let m = p[i];
                    if matches!(m, 0xc0..=0xc3 | 0xc9..=0xcb) && (width == 0 || height == 0) {
                        width = at(i + 6) * 256 + at(i + 7);
                        height = at(i + 4) * 256 + at(i + 5);
                    }
                    let len = at(i + 1) * 256 + at(i + 2);
                    if (0xe1..=0xef).contains(&m) {
                        app += len;
                    }
                    i += len as usize;
                    continue;
                }
                i += 1;
            }
            if width == 0 || height == 0 {
                return None;
            }
            Some((width, height, (p.len() as u64) / 20 < app))
        }
        Format::Gif => Some((at(7) * 256 + at(6), at(9) * 256 + at(8), false)),
        Format::Png => {
            if p.len() < 24 {
                return None;
            }
            Some((at(18) * 256 + at(19), at(22) * 256 + at(23), false))
        }
        Format::Webp => {
            if p.len() < 30 || &p[12..15] != b"VP8" {
                return None;
            }
            let (w, h) = match p[15] {
                b' ' => {
                    if p[20] & 1 != 0 || p[23..26] != [0x9d, 0x01, 0x2a] {
                        return None;
                    }
                    (
                        (at(26) | at(27) << 8) & 0x3fff,
                        (at(28) | at(29) << 8) & 0x3fff,
                    )
                }
                b'L' => {
                    if p[20] != 0x2f {
                        return None;
                    }
                    (
                        ((at(21) | at(22) << 8) & 0x3fff) + 1,
                        ((at(22) >> 6 | at(23) << 2 | at(24) << 10) & 0x3fff) + 1,
                    )
                }
                b'X' => (
                    (at(24) | at(25) << 8 | at(26) << 16) + 1,
                    (at(27) | at(28) << 8 | at(29) << 16) + 1,
                ),
                _ => return None,
            };
            Some((w, h, false))
        }
    }
}

/// nginx ngx_http_image_filter_value: "-" is any size (the largest
/// number), a positive number itself, anything else 0.
fn value(v: &[u8]) -> u64 {
    if v == b"-" {
        return u64::MAX;
    }
    if v.is_empty() || !v.iter().all(u8::is_ascii_digit) {
        return 0;
    }
    // ngx_atoi fails past the largest ngx_int_t.
    let mut n: u64 = 0;
    for &c in v {
        n = match n
            .checked_mul(10)
            .and_then(|n| n.checked_add(u64::from(c - b'0')))
        {
            Some(n) if n <= i64::MAX as u64 => n,
            _ => return 0,
        };
    }
    n
}

fn get(x: &mut Exchange, t: Option<&Template>, default: u64) -> u64 {
    match t {
        None => default,
        Some(t) => {
            expand(x, t);
            value(&x.tmpl)
        }
    }
}

/// One response's settings, its templates expanded.
pub(crate) struct Params {
    mode: ImageMode,
    width: u64,
    height: u64,
    angle: u64,
    jpeg_quality: u64,
    webp_quality: u64,
    sharpen: u64,
    transparency: bool,
    interlace: bool,
}

impl Params {
    pub fn new(x: &mut Exchange, f: &ImageFilter) -> Self {
        Self {
            mode: f.mode,
            width: get(x, f.width.as_ref(), 0),
            height: get(x, f.height.as_ref(), 0),
            angle: get(x, f.angle.as_ref(), 0),
            jpeg_quality: get(x, f.jpeg_quality.as_ref(), 75),
            webp_quality: get(x, f.webp_quality.as_ref(), 80),
            sharpen: get(x, f.sharpen.as_ref(), 0),
            transparency: f.transparency,
            interlace: f.interlace,
        }
    }
}

/// What the filter makes of a whole body.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// image_filter size: the JSON; for a body that is no image the
    /// connection ends after it, as in nginx.
    Json(Vec<u8>, bool),
    /// The body as it is, typed as this format.
    Same(Format),
    /// The image encoded anew.
    New(Format, Vec<u8>),
    /// 415, and the connection ends after it.
    Unsupported,
}

fn json(f: Format, size: Option<(u64, u64, bool)>) -> Vec<u8> {
    match size {
        None => b"{}\r\n".to_vec(),
        Some((w, h, _)) => {
            let t = std::str::from_utf8(&content_type(f)[6..]).unwrap_or_default();
            format!("{{ \"img\" : {{ \"width\": {w}, \"height\": {h}, \"type\": \"{t}\" }} }}\r\n")
                .into_bytes()
        }
    }
}

/// nginx's body filter and ngx_http_image_process on a whole body.
pub(crate) fn filter(p: &Params, body: &[u8]) -> Answer {
    let Some(format) = test(body) else {
        return if p.mode == ImageMode::Size {
            Answer::Json(json(Format::Jpeg, None), true)
        } else {
            Answer::Unsupported
        };
    };
    if p.mode == ImageMode::Test {
        return Answer::Same(format);
    }
    let size = size(format, body);
    if p.mode == ImageMode::Size {
        return Answer::Json(json(format, size), false);
    }
    if p.mode == ImageMode::Rotate {
        if !matches!(p.angle, 90 | 180 | 270) {
            return Answer::Unsupported;
        }
        return resize(p, format, body, false);
    }
    if p.width == 0 || p.height == 0 {
        return Answer::Unsupported;
    }
    if let Some((w, h, false)) = size
        && w <= p.width
        && h <= p.height
        && p.angle == 0
    {
        return Answer::Same(format);
    }
    resize(p, format, body, size.is_some_and(|s| s.2))
}

/// `a * b / c` as nginx computes a scaled side in ngx_uint_t and keeps in
/// an int, at least 1.
fn scale(a: i32, b: u64, c: i32) -> i32 {
    match ((a as u64).wrapping_mul(b) / c as u64) as i32 {
        0 => 1,
        v => v,
    }
}

/// nginx ngx_http_image_resize.
fn resize(p: &Params, format: Format, body: &[u8], force: bool) -> Answer {
    let (mw, mh) = (p.width, p.height);
    let Some(mut src) = Image::decode(format, body) else {
        return Answer::Unsupported;
    };
    let (sx, sy) = (src.width(), src.height());
    if !force && p.angle == 0 && sx as u64 <= mw && sy as u64 <= mh {
        return Answer::Same(format);
    }
    let colors = src.colors();
    let (mut palette, mut transparent, mut rgb) = (false, -1, (0, 0, 0));
    if colors != 0 && p.transparency {
        let t = src.transparent();
        if t != -1 {
            palette = true;
            transparent = t;
            rgb = src.rgb(t);
        }
    }
    src.set_transparent(-1);
    let (mut dx, mut dy) = (sx, sy);
    let mut resize = false;
    if p.mode == ImageMode::Resize {
        if dx as u64 > mw {
            dy = scale(dy, mw, dx);
            dx = mw as i32;
        }
        if dy as u64 > mh {
            dx = scale(dx, mh, dy);
            dy = mh as i32;
        }
        resize = true;
    } else if p.mode == ImageMode::Crop {
        if f64::from(dx) / f64::from(dy) < mw as f64 / mh as f64 {
            if dx as u64 > mw {
                dy = scale(dy, mw, dx);
                dx = mw as i32;
                resize = true;
            }
        } else if dy as u64 > mh {
            dx = scale(dx, mh, dy);
            dy = mh as i32;
            resize = true;
        }
    }
    let mut dst = if resize {
        let Some(mut d) = Image::new(dx, dy, palette) else {
            return Answer::Unsupported;
        };
        if colors == 0 {
            d.save_alpha(true);
            d.alpha_blending(false);
        }
        d.resample_from(&src, dx, dy);
        if colors != 0 {
            d.to_palette(true, 256);
        }
        d
    } else {
        src
    };
    if matches!(p.angle, 90 | 180 | 270) {
        let ax = i32::from(dx % 2 == 0);
        let ay = i32::from(dy % 2 == 0);
        let (w, h, x, y) = match p.angle {
            90 => (dy, dx, dy / 2 + ay, dx / 2 - ax),
            270 => (dy, dx, dy / 2 - ay, dx / 2 + ax),
            _ => (dx, dy, dx / 2 - ax, dy / 2 - ay),
        };
        let Some(mut d) = Image::new(w, h, palette) else {
            return Answer::Unsupported;
        };
        d.rotate_from(&dst, x.into(), y.into(), dx + ax, dy + ay, p.angle as i32);
        (dx, dy) = (w, h);
        dst = d;
    }
    if p.mode == ImageMode::Crop {
        let ox = if dx as u64 > mw { dx - mw as i32 } else { 0 };
        let oy = if dy as u64 > mh { dy - mh as i32 } else { 0 };
        if ox != 0 || oy != 0 {
            let Some(mut d) = Image::new(dx - ox, dy - oy, colors != 0) else {
                return Answer::Unsupported;
            };
            if colors == 0 {
                d.save_alpha(true);
                d.alpha_blending(false);
            }
            d.copy_from(&dst, ox / 2, oy / 2, dx - ox / 2, dy - oy / 2);
            if colors != 0 {
                d.to_palette(true, 256);
            }
            dst = d;
        }
    }
    if transparent != -1 && colors != 0 {
        let c = dst.color_exact(rgb.0, rgb.1, rgb.2);
        dst.set_transparent(c);
    }
    // nginx keeps the percentage in an int.
    let sharpen = p.sharpen as i32;
    if sharpen > 0 {
        dst.sharpen(sharpen);
    }
    dst.interlace(p.interlace);
    let quality = match format {
        Format::Jpeg => p.jpeg_quality as i64,
        Format::Webp => p.webp_quality as i64,
        Format::Gif | Format::Png => 1,
    };
    if quality <= 0 {
        return Answer::Unsupported;
    }
    match dst.encode(format, quality as i32) {
        Some(out) => Answer::New(format, out),
        None => Answer::Unsupported,
    }
}

/// The image filter of a response being captured, and what it changed
/// to capture it.
pub(crate) struct Pending {
    params: Params,
    buffer: u64,
    /// A HEAD request served as GET: nginx's handlers make the body, the
    /// filter works on it and only the head goes out.
    head: bool,
    filters: Option<std::sync::Arc<proxelo_snapshot::Filters>>,
    compression: Option<u32>,
}

impl crate::conn::Conn {
    /// Starts holding back the response of `outcome` when the route has
    /// image_filter. The body filters and compression wait for the image
    /// filter, which comes before them in nginx.
    pub(crate) fn image_begin(&mut self, outcome: &crate::phases::Outcome) -> Option<Pending> {
        use crate::phases::Outcome;
        // The error page for a body the filter refused is not filtered
        // (nginx filter_finalize).
        if self.x.is_sub()
            || self.x.filter_failed
            || matches!(outcome, Outcome::Access(_) | Outcome::Close)
        {
            return None;
        }
        let f = self.x.filters.clone()?;
        let i = f.image.as_ref()?;
        let params = Params::new(&mut self.x, i);
        // A proxied HEAD stays HEAD upstream.
        let head = self.x.req.method == proxelo_http1::Method::Head
            && !matches!(outcome, Outcome::Proxy(_) | Outcome::Pass(_));
        if head {
            self.x.req.method = proxelo_http1::Method::Get;
        }
        self.x.no_ranges = true;
        let pending = Pending {
            params,
            buffer: i.buffer,
            head,
            filters: self.x.filters.take(),
            compression: self.x.compression.take(),
        };
        self.client.capture = Some(crate::io::Capture {
            data: Vec::new(),
            // The head, then the body up to image_filter_buffer.
            limit: usize::try_from(i.buffer)
                .unwrap_or(usize::MAX)
                .saturating_add(64 << 10),
            over: false,
        });
        Some(pending)
    }

    /// Refuses the response with 415, whose error page is not filtered;
    /// `close` when nginx refused the body, after which the connection
    /// ends.
    fn refuse(&mut self, close: bool) -> u16 {
        self.x.filter_failed = true;
        self.x.filter_close = close;
        415
    }

    /// Ends a capture whose response is not used: a handler went on to an
    /// error page.
    pub(crate) fn image_abort(&mut self, p: Pending) {
        self.client.capture = None;
        self.restore(p);
    }

    fn restore(&mut self, p: Pending) -> Params {
        if p.head {
            self.x.req.method = proxelo_http1::Method::Head;
        }
        self.x.filters = p.filters;
        self.x.compression = p.compression;
        self.x.no_ranges = false;
        p.params
    }
}

/// Whether the captured head declares a Content-Length over `buffer`.
fn declared_over(raw: &[u8], buffer: u64) -> bool {
    matches!(
        final_head(raw),
        Some((_, resp)) if matches!(resp.body, proxelo_http1::Body::Length(n) if n > buffer)
    )
}

/// Where the final answer starts in `raw`, past interim ones, and its head.
fn final_head(raw: &[u8]) -> Option<(usize, proxelo_http1::Response)> {
    let mut at = 0;
    loop {
        let mut resp = proxelo_http1::Response::default();
        if !proxelo_http1::parse_response(&raw[at..], false, &mut resp).ok()? {
            return None;
        }
        if resp.status >= 200 {
            return Some((at, resp));
        }
        at += resp.head_len;
    }
}

/// The status, header lines and body of a captured answer, past interim
/// ones. `None` when it is incomplete.
pub(crate) fn split(raw: &[u8]) -> Option<(u16, &[u8], Vec<u8>)> {
    use proxelo_http1::{Body, ChunkedDecoder};
    let (at, resp) = final_head(raw)?;
    let head = &raw[at..at + resp.head_len];
    let rest = &raw[at + resp.head_len..];
    let body = match resp.body {
        Body::None => Vec::new(),
        Body::Length(n) => rest.get(..usize::try_from(n).ok()?)?.to_vec(),
        Body::Close => rest.to_vec(),
        Body::Chunked => {
            let mut out = Vec::new();
            let mut dec = ChunkedDecoder::new();
            dec.advance_with(rest, |r| out.extend_from_slice(&rest[r]))
                .ok()?;
            if !dec.is_done() {
                return None;
            }
            out
        }
    };
    let line_end = head.iter().position(|&c| c == b'\n')? + 1;
    Some((resp.status, &head[line_end..head.len() - 2], body))
}

/// Head lines nginx's header filter writes itself, kept out of the copy.
fn own_line(line: &[u8]) -> bool {
    let name_end = line.iter().position(|&c| c == b':').unwrap_or(line.len());
    let name = &line[..name_end];
    [
        &b"server"[..],
        b"date",
        b"content-length",
        b"transfer-encoding",
        b"connection",
        b"keep-alive",
        b"content-type",
        b"accept-ranges",
        b"content-range",
        b"etag",
    ]
    .iter()
    .any(|n| name.eq_ignore_ascii_case(n))
}

impl crate::conn::Conn {
    /// Runs the image filter over the captured response `p` and sends the
    /// result through the body filters and compression. `Err` is the
    /// status for an error page, with the connection then closed.
    pub(crate) async fn image_end(
        &mut self,
        p: Pending,
        keep: crate::conn::KeepAlive,
    ) -> Result<crate::conn::KeepAlive, u16> {
        let Some(cap) = self.client.capture.take() else {
            self.restore(p);
            return Ok(keep);
        };
        let head = p.head;
        let buffer = p.buffer;
        let params = self.restore(p);
        if self.client.timed_out {
            return Ok(false);
        }
        // A Content-Length over image_filter_buffer is refused by nginx's
        // header filter, so the connection stays.
        if cap.over {
            return Err(self.refuse(!declared_over(&cap.data, buffer)));
        }
        let Some((status, lines, body)) = split(&cap.data) else {
            return Err(self.refuse(true));
        };
        let lines = lines.to_vec();
        if status == 304 {
            self.out = cap.data;
            return Ok(self.respond(keep).await);
        }
        if body.len() as u64 > buffer {
            return Err(self.refuse(!declared_over(&cap.data, buffer)));
        }
        let answer = filter(&params, &body);
        self.image_send(status, &lines, body, answer, keep, head)
            .await
    }
}

impl crate::conn::Conn {
    /// Sends `answer` for the captured response `status` with head `lines`
    /// and `body`, through the body filters and compression.
    async fn image_send(
        &mut self,
        status: u16,
        lines: &[u8],
        body: Vec<u8>,
        answer: Answer,
        keep: crate::conn::KeepAlive,
        head: bool,
    ) -> Result<crate::conn::KeepAlive, u16> {
        let (ctype, body, json, weak, close): (&[u8], Vec<u8>, bool, bool, bool) = match answer {
            Answer::Unsupported => return Err(self.refuse(true)),
            Answer::Json(j, close) => (b"application/json", j, true, false, close),
            Answer::Same(f) => (content_type(f), body, false, false, false),
            Answer::New(f, b) => (content_type(f), b, false, true, false),
        };
        let keep = keep && !close;
        let out = &mut self.out;
        out.clear();
        // nginx ngx_http_clean_header for the JSON: a plain 200.
        let status = if json { 200 } else { status };
        crate::reply::start(out, self.x.http.server_tokens, status, b"");
        out.extend_from_slice(b"Content-Type: ");
        out.extend_from_slice(ctype);
        out.extend_from_slice(b"\r\nContent-Length: ");
        proxelo_http1::push_u64(out, body.len() as u64);
        out.extend_from_slice(b"\r\n");
        if !json {
            for line in lines.split_inclusive(|&c| c == b'\n') {
                if own_line(line) {
                    let name_end = line.iter().position(|&c| c == b':').unwrap_or(0);
                    if line[..name_end].eq_ignore_ascii_case(b"etag") {
                        if weak {
                            crate::filter::weak_etag(line, name_end, out);
                        } else {
                            out.extend_from_slice(line);
                        }
                    }
                    continue;
                }
                out.extend_from_slice(line);
            }
        }
        crate::reply::connection(out, keep, b"", self.x.http.keepalive_header);
        out.extend_from_slice(b"\r\n");
        let n = if head { 0 } else { body.len() };
        if !head {
            out.extend_from_slice(&body);
        }
        Ok(self.send(keep, status, n).await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/tests/data/image/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    fn params(mode: ImageMode, width: u64, height: u64, angle: u64) -> Params {
        Params {
            mode,
            width,
            height,
            angle,
            jpeg_quality: 75,
            webp_quality: 80,
            sharpen: 0,
            transparency: true,
            interlace: false,
        }
    }

    /// The size of an encoded image, as libgd reads it back.
    fn dims(f: Format, b: &[u8]) -> (i32, i32) {
        let im = Image::decode(f, b).unwrap();
        (im.width(), im.height())
    }

    #[test]
    fn tests_formats_as_nginx() {
        let pad = |p: &[u8]| {
            let mut v = p.to_vec();
            v.resize(16, 0);
            v
        };
        assert_eq!(test(&pad(b"\xff\xd8")), Some(Format::Jpeg));
        assert_eq!(test(&pad(b"GIF87a")), Some(Format::Gif));
        assert_eq!(test(&pad(b"GIF89a")), Some(Format::Gif));
        assert_eq!(test(&pad(b"GIF88a")), None);
        assert_eq!(test(&pad(b"GIF89b")), None);
        assert_eq!(test(&pad(b"\x89PNG\r\n\x1a\n")), Some(Format::Png));
        assert_eq!(test(&pad(b"\x89PNG\r\n\x1a\r")), None);
        assert_eq!(test(&pad(b"RIFF....WEBP")), Some(Format::Webp));
        assert_eq!(test(&pad(b"RIFF....WEBQ")), None);
        // Fewer than 16 bytes is no image.
        assert_eq!(test(&b"\xff\xd8"[..]), None);
        assert_eq!(test(&pad(b"\xff\xd8")[..15]), None);
        assert_eq!(test(&pad(b"\xff\xd8")[..16]), Some(Format::Jpeg));
        assert_eq!(test(&pad(b"\xff\xd9")), None);
    }

    #[test]
    fn sizes_as_nginx() {
        // The JSON nginx 1.31.10 answered for these files.
        let size = params(ImageMode::Size, 0, 0, 0);
        for (f, want) in [
            (
                "a.jpg",
                "{ \"img\" : { \"width\": 300, \"height\": 200, \"type\": \"jpeg\" } }\r\n",
            ),
            (
                "c.gif",
                "{ \"img\" : { \"width\": 120, \"height\": 80, \"type\": \"gif\" } }\r\n",
            ),
            (
                "d.webp",
                "{ \"img\" : { \"width\": 100, \"height\": 50, \"type\": \"webp\" } }\r\n",
            ),
            (
                "l.webp",
                "{ \"img\" : { \"width\": 100, \"height\": 50, \"type\": \"webp\" } }\r\n",
            ),
            (
                "alpha.png",
                "{ \"img\" : { \"width\": 64, \"height\": 64, \"type\": \"png\" } }\r\n",
            ),
        ] {
            assert_eq!(
                filter(&size, &data(f)),
                Answer::Json(want.as_bytes().to_vec(), false),
                "{f}"
            );
        }
        assert_eq!(
            filter(&size, b"hello"),
            Answer::Json(b"{}\r\n".to_vec(), true)
        );
        // An image whose size cannot be read: "{}" and the connection stays.
        let mut png = data("alpha.png");
        png.truncate(20);
        assert_eq!(filter(&size, &png), Answer::Json(b"{}\r\n".to_vec(), false));
        // The PNG header ends at 24 bytes.
        let png = data("alpha.png");
        assert_eq!(super::size(Format::Png, &png[..23]), None);
        assert_eq!(super::size(Format::Png, &png[..24]), Some((64, 64, false)));
    }

    /// A JPEG of segments: SOF0 frames, then APPn ones, padded to `len`.
    fn jpeg(segments: &[(u8, u16, &[u8])], len: usize) -> Vec<u8> {
        let mut b = vec![0xff, 0xd8];
        for &(m, n, data) in segments {
            b.extend_from_slice(&[0xff, m]);
            b.extend_from_slice(&n.to_be_bytes());
            b.extend_from_slice(data);
            b.resize(b.len() + usize::from(n) - 2 - data.len(), 0);
        }
        b.resize(len, 0);
        b
    }

    #[test]
    fn jpeg_sizes_as_nginx() {
        // The first frame gives the size.
        let sof = |w: u16, h: u16| {
            let mut d = vec![8];
            d.extend_from_slice(&h.to_be_bytes());
            d.extend_from_slice(&w.to_be_bytes());
            d
        };
        let (a, b) = (sof(30, 20), sof(50, 40));
        let two = jpeg(&[(0xc0, 17, &a), (0xc2, 17, &b)], 200);
        assert_eq!(size(Format::Jpeg, &two), Some((30, 20, false)));
        // One without a height is passed over.
        let z = sof(30, 0);
        let two = jpeg(&[(0xc0, 17, &z), (0xc2, 17, &b)], 200);
        assert_eq!(size(Format::Jpeg, &two), Some((50, 40, false)));
        // APP1 to APP15 count, APP0 not; more than a twentieth forces a
        // new image, exactly a twentieth not.
        let app = |m: u8, len: usize| jpeg(&[(m, 10, &[]), (0xc0, 17, &a)], len);
        assert_eq!(size(Format::Jpeg, &app(0xe1, 199)), Some((30, 20, true)));
        assert_eq!(size(Format::Jpeg, &app(0xe1, 200)), Some((30, 20, false)));
        assert_eq!(size(Format::Jpeg, &app(0xef, 199)), Some((30, 20, true)));
        assert_eq!(size(Format::Jpeg, &app(0xe0, 100)), Some((30, 20, false)));
    }

    /// The format and size of what the filter sends.
    fn out(p: &Params, name: &str) -> (Format, (i32, i32), bool) {
        let body = data(name);
        match filter(p, &body) {
            Answer::Same(f) => (f, dims(f, &body), false),
            Answer::New(f, b) => (f, dims(f, &b), true),
            a => panic!("{name}: {a:?}"),
        }
    }

    #[test]
    fn geometry_as_nginx() {
        use ImageMode::*;
        // 300x200 into 100x100 keeps the ratio; nginx's integer scaling.
        assert_eq!(
            out(&params(Resize, 100, 100, 0), "a.jpg"),
            (Format::Jpeg, (100, 66), true)
        );
        assert_eq!(
            out(&params(Resize, 40, 30, 0), "a.jpg"),
            (Format::Jpeg, (40, 26), true)
        );
        // "-" leaves a side free.
        assert_eq!(
            out(&params(Resize, 50, u64::MAX, 0), "a.jpg"),
            (Format::Jpeg, (50, 33), true)
        );
        assert_eq!(
            out(&params(Resize, u64::MAX, 20, 0), "tall.png"),
            (Format::Png, (2, 20), true)
        );
        // Small enough: sent as it is.
        assert_eq!(
            out(&params(Resize, 300, 200, 0), "a.jpg"),
            (Format::Jpeg, (300, 200), false)
        );
        assert_eq!(
            out(&params(Crop, 300, 200, 0), "a.jpg"),
            (Format::Jpeg, (300, 200), false)
        );
        // A scaled side is at least 1.
        assert_eq!(
            out(&params(Resize, 1, 1000, 0), "a.jpg"),
            (Format::Jpeg, (1, 1), true)
        );
        // crop scales the side that fits worse, then cuts the middle.
        assert_eq!(
            out(&params(Crop, 25, 25, 0), "a.jpg"),
            (Format::Jpeg, (25, 25), true)
        );
        assert_eq!(
            out(&params(Crop, 100, 10, 0), "a.jpg"),
            (Format::Jpeg, (100, 10), true)
        );
        assert_eq!(
            out(&params(Crop, 10, 100, 0), "tall.png"),
            (Format::Png, (10, 100), true)
        );
        // Larger than the image: crop only cuts what is over.
        assert_eq!(
            out(&params(Crop, 400, 100, 0), "a.jpg"),
            (Format::Jpeg, (300, 100), true)
        );
        // Rotation turns the sides; resize then rotate.
        assert_eq!(
            out(&params(Rotate, 0, 0, 90), "a.jpg"),
            (Format::Jpeg, (200, 300), true)
        );
        assert_eq!(
            out(&params(Rotate, 0, 0, 180), "c.gif"),
            (Format::Gif, (120, 80), true)
        );
        assert_eq!(
            out(&params(Rotate, 0, 0, 270), "d.webp"),
            (Format::Webp, (50, 100), true)
        );
        assert_eq!(
            out(&params(Resize, 30, 30, 90), "a.jpg"),
            (Format::Jpeg, (20, 30), true)
        );
        // nginx crops after rotating: 300x200 scaled to 30x20, turned to
        // 20x30, cut to 20x20.
        assert_eq!(
            out(&params(Crop, 30, 20, 90), "a.jpg"),
            (Format::Jpeg, (20, 20), true)
        );
        // An angle makes a fitting image be encoded anew.
        assert_eq!(
            out(&params(Resize, 500, 500, 180), "a.jpg"),
            (Format::Jpeg, (300, 200), true)
        );
        // A palette image turned is what nginx 1.31.10 sends: GIF's own
        // encoder and no new palette, so the same bytes with any libgd 2.3.
        // gdImageColorExact finds no opaque match for the transparent color,
        // which is lost, as in nginx.
        assert_eq!(
            filter(&params(Rotate, 0, 0, 90), &data("tr.gif")),
            Answer::New(
                Format::Gif,
                include_bytes!("../tests/data/image/tr-rot90.gif").to_vec()
            )
        );
        // Without transparency the true color copy is quantized again, which
        // depends on how libgd was built (libimagequant or not).
        let mut opaque = params(Rotate, 0, 0, 90);
        opaque.transparency = false;
        let Answer::New(_, gif) = filter(&opaque, &data("tr.gif")) else {
            panic!()
        };
        let im = Image::decode(Format::Gif, &gif).unwrap();
        assert_eq!((im.width(), im.height(), im.transparent()), (8, 8, -1));
    }

    #[test]
    fn palettes_as_nginx() {
        use ImageMode::*;
        let file = |name: &str| {
            std::fs::read(format!(
                "{}/tests/data/image/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap()
        };
        // A palette crop is a copy, the same bytes nginx 1.31.10 sent:
        // centered, interlaced when asked.
        let mut crop = params(Crop, 4, 8, 0);
        assert_eq!(
            filter(&crop, &data("tr.gif")),
            Answer::New(Format::Gif, file("tr-crop.gif"))
        );
        crop.interlace = true;
        assert_eq!(
            filter(&crop, &data("tr.gif")),
            Answer::New(Format::Gif, file("tr-crop-interlace.gif"))
        );
        // tr2.gif has its transparent green twice in the palette: the color
        // is found again after a rotate and a crop.
        for (p, want) in [
            (params(Rotate, 0, 0, 90), "tr2-rot90.gif"),
            (params(Crop, 4, 4, 0), "tr2-crop.gif"),
        ] {
            assert_eq!(
                filter(&p, &data("tr2.gif")),
                Answer::New(Format::Gif, file(want)),
                "{want}"
            );
        }
        // A palette PNG keeps its transparent color through a rotate and a
        // crop, byte for byte; without image_filter_transparency it is
        // turned into true color.
        for (p, transparency, want) in [
            (params(Rotate, 0, 0, 180), true, "trp-rot180.png"),
            (params(Crop, 4, 4, 0), true, "trp-crop.png"),
            (params(Rotate, 0, 0, 180), false, "trp-rot180-opaque.png"),
            (params(Resize, 4, 4, 0), true, "trp-resize.png"),
        ] {
            let p = Params { transparency, ..p };
            assert_eq!(
                filter(&p, &data("trp.png")),
                Answer::New(Format::Png, file(want)),
                "{want}"
            );
        }
        // True color keeps its alpha channel through a resize.
        assert_eq!(
            filter(&params(Resize, 32, 32, 0), &data("tall.png")),
            Answer::New(Format::Png, file("tall-resize.png"))
        );
        // Sharpening applies from 1 percent.
        let mut sharp = params(Resize, 32, 32, 0);
        sharp.sharpen = 1;
        assert_eq!(
            filter(&sharp, &data("tall.png")),
            Answer::New(Format::Png, file("tall-sharpen.png"))
        );
        // Exactly the asked size, or within it: the image itself.
        assert_eq!(
            filter(&params(Resize, 8, 8, 0), &data("tr.gif")),
            Answer::Same(Format::Gif)
        );
        assert_eq!(
            filter(&params(Resize, 300, 200, 0), &data("a.jpg")),
            Answer::Same(Format::Jpeg)
        );
        assert!(matches!(
            filter(&params(Resize, 299, 200, 0), &data("a.jpg")),
            Answer::New(..)
        ));
        // A header saying it fits is enough: nginx 1.31.10 sent this
        // undecodable 8x8 GIF as it was.
        assert_eq!(
            filter(&params(Resize, 8, 8, 0), &data("hdr.gif")),
            Answer::Same(Format::Gif)
        );
        // Sizes nginx 1.31.10 sent for the 300x200 a.jpg: one side exactly
        // as asked is the image itself; a ratio equal to the asked one
        // scales on the height.
        assert_eq!(
            filter(&params(Resize, 300, 1000, 0), &data("a.jpg")),
            Answer::Same(Format::Jpeg)
        );
        assert_eq!(
            filter(&params(Crop, 300, 200, 0), &data("a.jpg")),
            Answer::Same(Format::Jpeg)
        );
        for (m, w, h, want) in [
            (Crop, 150, 100, (150, 100)),
            (Crop, 300, 100, (300, 100)),
            (Resize, 300, 100, (150, 100)),
        ] {
            assert_eq!(
                out(&params(m, w, h, 0), "a.jpg"),
                (Format::Jpeg, want, true)
            );
        }
        // Crop keeps the side that fits: 8x8 cut to 8x4 and 4x8.
        assert_eq!(
            out(&params(Crop, 8, 4, 0), "tr.gif"),
            (Format::Gif, (8, 4), true)
        );
        // APPn over a twentieth: a new image however small (4042 bytes from
        // nginx for app.jpg, 6835 sent).
        let Answer::New(Format::Jpeg, b) = filter(&params(Resize, 1000, 1000, 0), &data("app.jpg"))
        else {
            panic!()
        };
        assert!(b.len() < 6835);
        // Each format its own quality: 0 refuses JPEG, not WebP.
        let mut q = params(Resize, 50, 50, 0);
        q.jpeg_quality = 0;
        assert_eq!(filter(&q, &data("a.jpg")), Answer::Unsupported);
        assert!(matches!(
            filter(&q, &data("d.webp")),
            Answer::New(Format::Webp, _)
        ));
        q.jpeg_quality = 75;
        q.webp_quality = 0;
        assert_eq!(filter(&q, &data("d.webp")), Answer::Unsupported);
    }

    #[test]
    fn refuses_as_nginx() {
        use ImageMode::*;
        let jpg = data("a.jpg");
        assert_eq!(
            filter(&params(Resize, 10, 10, 0), b"not an image"),
            Answer::Unsupported
        );
        assert_eq!(
            filter(&params(Test, 0, 0, 0), b"not an image at all"),
            Answer::Unsupported
        );
        assert_eq!(
            filter(&params(Test, 0, 0, 0), &jpg),
            Answer::Same(Format::Jpeg)
        );
        // A width or height of 0 (a variable that was no number).
        assert_eq!(filter(&params(Resize, 0, 10, 0), &jpg), Answer::Unsupported);
        assert_eq!(filter(&params(Crop, 10, 0, 0), &jpg), Answer::Unsupported);
        // rotate takes 90, 180 and 270 only; resize ignores other angles.
        assert_eq!(filter(&params(Rotate, 0, 0, 45), &jpg), Answer::Unsupported);
        assert_eq!(filter(&params(Rotate, 0, 0, 0), &jpg), Answer::Unsupported);
        assert!(matches!(
            filter(&params(Resize, 100, 100, 45), &jpg),
            Answer::New(..)
        ));
        // Any angle makes nginx encode anew; only 90, 180 and 270 turn.
        let Answer::New(f, b) = filter(&params(Resize, 500, 500, 45), &jpg) else {
            panic!()
        };
        assert_eq!(dims(f, &b), (300, 200));
        // A quality that is no positive number.
        let mut q = params(Resize, 10, 10, 0);
        q.jpeg_quality = 0;
        assert_eq!(filter(&q, &jpg), Answer::Unsupported);
        // Only JPEG and WebP have a quality.
        assert!(matches!(filter(&q, &data("c.gif")), Answer::New(..)));
        q.webp_quality = 0;
        assert_eq!(filter(&q, &data("d.webp")), Answer::Unsupported);
        // A body libgd cannot decode.
        let mut broken = jpg.clone();
        broken.truncate(40);
        assert_eq!(
            filter(&params(Resize, 10, 10, 0), &broken),
            Answer::Unsupported
        );
    }

    #[test]
    fn values_as_nginx() {
        assert_eq!(value(b"-"), u64::MAX);
        assert_eq!(value(b"42"), 42);
        assert_eq!(value(b"0042"), 42);
        assert_eq!(value(b"0"), 0);
        assert_eq!(value(b""), 0);
        assert_eq!(value(b"+5"), 0);
        assert_eq!(value(b"-5"), 0);
        assert_eq!(value(b"5x"), 0);
        assert_eq!(value(b"9223372036854775807"), 9223372036854775807);
        assert_eq!(value(b"9223372036854775808"), 0);
    }
}
