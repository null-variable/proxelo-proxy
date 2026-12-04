//! nginx json_set: finds one value in a JSON document.
//!
//! The parser is as strict as nginx's (RFC 8259: no control characters in
//! strings, paired surrogates, no leading zeros, whitespace only around
//! tokens) and the whole document must be valid for any value to count.

use crate::lookup::{JsonStep, JsonTable};

impl JsonTable {
    /// Replaces the source in `buf[..n]` by the value at the path, or by
    /// nothing; `buf` holds the source only.
    pub fn find_into(&self, buf: &mut Vec<u8>, n: usize) {
        let mut out = Vec::new();
        _ = self.find(&buf[..n], &mut out);
        buf.clear();
        buf.extend_from_slice(&out);
    }

    /// Appends the value at the path in `src` to `out`: a string unescaped,
    /// a number, `true`, `false` or `null` as written, an object or array as
    /// its JSON text. `false` when there is none, `src` is not valid JSON or
    /// nests deeper than `max_depth`. Of duplicate members the last counts.
    pub fn find(&self, src: &[u8], out: &mut Vec<u8>) -> bool {
        let mut p = Parser {
            s: src,
            i: 0,
            path: &self.path,
            max_depth: self.max_depth,
            found: None,
        };
        p.ws();
        if p.value(0, Some(0)).is_none() {
            return false;
        }
        p.ws();
        if p.i != src.len() {
            return false;
        }
        match p.found {
            Some(Found::Raw(s, e)) => out.extend_from_slice(&src[s..e]),
            Some(Found::Str(s, e)) => unescape(&src[s..e], out),
            None => return false,
        }
        true
    }
}

#[derive(Clone, Copy)]
enum Found {
    /// The text as is.
    Raw(usize, usize),
    /// The inside of a string, still escaped.
    Str(usize, usize),
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    path: &'a [JsonStep],
    max_depth: u32,
    found: Option<Found>,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) -> Option<()> {
        (self.peek() == Some(c)).then(|| self.i += 1)
    }

    /// One value at nesting `depth`. `at` is how many path steps lead to
    /// it, `None` when it is off the path.
    fn value(&mut self, depth: u32, at: Option<usize>) -> Option<()> {
        let start = self.i;
        // A value inside the path's target is part of its text only.
        let inner = at.filter(|&n| n < self.path.len());
        match self.peek()? {
            b'{' => {
                if depth >= self.max_depth {
                    return None;
                }
                self.i += 1;
                self.ws();
                if self.eat(b'}').is_none() {
                    loop {
                        self.eat(b'"')?;
                        let (ks, ke, escaped) = self.string()?;
                        let next = inner.and_then(|n| match &self.path[n] {
                            JsonStep::Key(k) if key_is(&self.s[ks..ke], escaped, k) => Some(n + 1),
                            _ => None,
                        });
                        self.ws();
                        self.eat(b':')?;
                        self.ws();
                        self.value(depth + 1, next)?;
                        self.ws();
                        if self.eat(b',').is_some() {
                            self.ws();
                            continue;
                        }
                        self.eat(b'}')?;
                        break;
                    }
                }
            }
            b'[' => {
                if depth >= self.max_depth {
                    return None;
                }
                self.i += 1;
                self.ws();
                if self.eat(b']').is_none() {
                    let mut index = 0u64;
                    loop {
                        let next = inner.and_then(|n| match self.path[n] {
                            JsonStep::Index(k) if u64::from(k) == index => Some(n + 1),
                            _ => None,
                        });
                        self.value(depth + 1, next)?;
                        index += 1;
                        self.ws();
                        if self.eat(b',').is_some() {
                            self.ws();
                            continue;
                        }
                        self.eat(b']')?;
                        break;
                    }
                }
            }
            b'"' => {
                self.i += 1;
                let (s, e, _) = self.string()?;
                if at == Some(self.path.len()) {
                    self.found = Some(Found::Str(s, e));
                }
                return Some(());
            }
            b't' => self.word(b"true")?,
            b'f' => self.word(b"false")?,
            b'n' => self.word(b"null")?,
            _ => self.number()?,
        }
        if at == Some(self.path.len()) {
            self.found = Some(Found::Raw(start, self.i));
        }
        Some(())
    }

    fn word(&mut self, w: &[u8]) -> Option<()> {
        self.s[self.i..].starts_with(w).then(|| self.i += w.len())
    }

    fn digits(&mut self) -> Option<()> {
        let start = self.i;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        (self.i > start).then_some(())
    }

    fn number(&mut self) -> Option<()> {
        _ = self.eat(b'-');
        match self.peek()? {
            b'0' => self.i += 1,
            b'1'..=b'9' => self.digits()?,
            _ => return None,
        }
        if self.eat(b'.').is_some() {
            self.digits()?;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            _ = self.eat(b'+').or_else(|| self.eat(b'-'));
            self.digits()?;
        }
        Some(())
    }

    /// The rest of a string after its quote: the span inside the quotes and
    /// whether it has escapes.
    fn string(&mut self) -> Option<(usize, usize, bool)> {
        let start = self.i;
        let mut escaped = false;
        loop {
            let c = self.peek()?;
            self.i += 1;
            match c {
                b'"' => return Some((start, self.i - 1, escaped)),
                b'\\' => {
                    escaped = true;
                    match self.peek()? {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => self.i += 1,
                        b'u' => {
                            self.i += 1;
                            let cp = self.hex4()?;
                            if (0xDC00..=0xDFFF).contains(&cp) {
                                return None;
                            }
                            if (0xD800..=0xDBFF).contains(&cp) {
                                self.eat(b'\\')?;
                                self.eat(b'u')?;
                                if !(0xDC00..=0xDFFF).contains(&self.hex4()?) {
                                    return None;
                                }
                            }
                        }
                        _ => return None,
                    }
                }
                0..=0x1f => return None,
                _ => {}
            }
        }
    }

    fn hex4(&mut self) -> Option<u32> {
        let h = self.s.get(self.i..self.i + 4)?;
        let mut cp = 0;
        for &c in h {
            cp = cp << 4 | (c as char).to_digit(16)?;
        }
        self.i += 4;
        Some(cp)
    }
}

/// Whether the key text `raw` (inside the quotes, valid) names `key`.
fn key_is(raw: &[u8], escaped: bool, key: &[u8]) -> bool {
    if !escaped {
        return raw == key;
    }
    let mut k = Vec::with_capacity(raw.len());
    unescape(raw, &mut k);
    k == key
}

/// Appends the valid string text `s` with its escapes resolved.
fn unescape(s: &[u8], out: &mut Vec<u8>) {
    let hex = |h: &[u8]| {
        h.iter()
            .fold(0, |cp, &c| cp << 4 | (c as char).to_digit(16).unwrap_or(0))
    };
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        i += 1;
        if c != b'\\' {
            out.push(c);
            continue;
        }
        let e = s[i];
        i += 1;
        let b = match e {
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'u' => {
                let mut cp = hex(&s[i..i + 4]);
                i += 4;
                if (0xD800..=0xDBFF).contains(&cp) {
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (hex(&s[i + 2..i + 6]) - 0xDC00);
                    i += 6;
                }
                let ch = char::from_u32(cp).unwrap_or('\u{fffd}');
                out.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
                continue;
            }
            other => other,
        };
        out.push(b);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(path: &str, max_depth: u32) -> JsonTable {
        let path = path
            .split('.')
            .map(|s| match s.parse() {
                Ok(n) => JsonStep::Index(n),
                Err(_) => JsonStep::Key(s.as_bytes().into()),
            })
            .collect();
        JsonTable { path, max_depth }
    }

    fn find(src: &str, path: &str) -> Option<String> {
        find_in(src, path, 32)
    }

    fn find_in(src: &str, path: &str, depth: u32) -> Option<String> {
        let mut out = Vec::new();
        table(path, depth)
            .find(src.as_bytes(), &mut out)
            .then(|| String::from_utf8(out).unwrap())
    }

    #[test]
    fn values_by_kind() {
        let doc = r#" {"s":"a\"b\\c\/\n\u00e9\ud83d\ude00","n":-1.5e+3,"t":true,"f":false,
            "z":null,"o":{"k":[1, {"x":"y"}]},"e":"","a":[]} "#;
        assert_eq!(find(doc, "s").unwrap(), "a\"b\\c/\né😀");
        assert_eq!(find(doc, "n").unwrap(), "-1.5e+3");
        assert_eq!(find(doc, "t").unwrap(), "true");
        assert_eq!(find(doc, "f").unwrap(), "false");
        assert_eq!(find(doc, "z").unwrap(), "null");
        assert_eq!(find(doc, "o").unwrap(), r#"{"k":[1, {"x":"y"}]}"#);
        assert_eq!(find(doc, "o.k").unwrap(), r#"[1, {"x":"y"}]"#);
        assert_eq!(find(doc, "o.k.0").unwrap(), "1");
        assert_eq!(find(doc, "o.k.1.x").unwrap(), "y");
        assert_eq!(find(doc, "e").unwrap(), "");
        assert_eq!(find(doc, "a").unwrap(), "[]");
        assert_eq!(find(doc, "o.k.2"), None);
        assert_eq!(find(doc, "missing"), None);
        // A key step on an array or an index on an object finds nothing.
        assert_eq!(find(doc, "o.0"), None);
        assert_eq!(find(doc, "o.k.x"), None);
        // Inside a scalar there is nothing.
        assert_eq!(find(doc, "s.x"), None);
        assert_eq!(find("[5,6]", "1").unwrap(), "6");
        assert_eq!(
            find(r#"{"ab":1,"a":[1e-3,2E+1,3e2]}"#, "a").unwrap(),
            "[1e-3,2E+1,3e2]"
        );
        assert_eq!(find(r#"{"ab":1}"#, "a"), None);
        assert_eq!(find(r#"{"a":"\b\f\r\t"}"#, "a").unwrap(), "\u{8}\u{c}\r\t");
        assert_eq!(find("5", "0"), None);
    }

    #[test]
    fn keys_unescape_and_the_last_duplicate_wins() {
        assert_eq!(find(r#"{"a\u0062":1}"#, "ab").unwrap(), "1");
        assert_eq!(find(r#"{"a\"b":1}"#, "a\"b").unwrap(), "1");
        assert_eq!(find(r#"{"a":1,"a":2}"#, "a").unwrap(), "2");
        assert_eq!(find(r#"{"a":{"b":1},"a":{"c":2}}"#, "a.b").unwrap(), "1");
        assert_eq!(
            find(r#"{"a":{"b":1},"a":{"c":2}}"#, "a").unwrap(),
            r#"{"c":2}"#
        );
    }

    #[test]
    fn invalid_documents_find_nothing() {
        for doc in [
            "",
            " ",
            r#"{"a":1"#,
            r#"{"a":1}x"#,
            r#"{"a":1,}"#,
            r#"{"a":01}"#,
            r#"{"a":1.}"#,
            r#"{"a":1e}"#,
            r#"{"a":-}"#,
            r#"{"a":+1}"#,
            r#"{"a":tru}"#,
            "{\"a\":\"x\ty\"}",
            r#"{"a":"\x"}"#,
            r#"{"a":"\u12"}"#,
            r#"{"a":"\ud800"}"#,
            r#"{"a":"\ud800\n"}"#,
            r#"{"a":"\ud800\u0041"}"#,
            r#"{"a":"\udc00"}"#,
            r#"{"a" 1}"#,
            r#"{a:1}"#,
            r#"{"a":1}{"#,
            r#"{"a":1,"b":[1 2]}"#,
            "{\"a\":1}\u{b}",
            "{\"a\":\"\u{1f}\"}",
        ] {
            assert_eq!(find(doc, "a"), None, "{doc}");
        }
        // Invalid after the value still counts as invalid.
        assert_eq!(find(r#"{"a":1,"b":}"#, "a"), None);
        // Whitespace is space, tab, CR and LF around tokens.
        assert_eq!(find("\t{\r\n\"a\" : 1 }\n", "a").unwrap(), "1");
        // Bytes above 0x7f pass as they are.
        assert_eq!(find("{\"a\":\"\u{e9}\"}", "a").unwrap(), "\u{e9}");
    }

    #[test]
    fn depth_counts_containers() {
        let doc = r#"{"a":{"b":[1]}}"#;
        assert_eq!(find_in(doc, "a.b.0", 3).unwrap(), "1");
        assert_eq!(find_in(doc, "a", 2), None);
        assert_eq!(find_in(r#"{"a":{"b":{}}}"#, "a", 2), None);
        assert_eq!(find_in(r#"{"a":{"b":{}}}"#, "a", 3).unwrap(), r#"{"b":{}}"#);
        // Containers off the path count too.
        assert_eq!(find_in(r#"{"a":1,"b":[[]]}"#, "a", 2), None);
        assert_eq!(find_in(r#"{"a":1,"b":[[]]}"#, "a", 3).unwrap(), "1");
    }
}
