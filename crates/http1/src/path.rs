//! URI path normalization with nginx semantics.
//!
//! nginx routes and serves files by the decoded, normalized path: `%XX` is
//! decoded, `//` is merged, `.` and `..` segments are resolved. A `..` above
//! the root is a 400. The query string is not part of the input.

use crate::Error;

fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// [`normalize_path_with`] merging slashes, as nginx does by default.
pub fn normalize_path(raw: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    normalize_path_with(raw, out, true)
}

/// Writes the normalized form of `raw` into `out`, replacing its contents.
/// `out` keeps its capacity so a reused buffer does not allocate once warm.
/// Without `merge_slashes` (nginx `merge_slashes off`) `//` stays as sent;
/// `.` and `..` segments are still resolved.
pub fn normalize_path_with(
    raw: &[u8],
    out: &mut Vec<u8>,
    merge_slashes: bool,
) -> Result<(), Error> {
    out.clear();
    if raw.first() != Some(&b'/') {
        return Err(Error::BadRequest);
    }
    let mut i = 0;
    while i < raw.len() {
        let mut c = raw[i];
        i += 1;
        if c == b'%' {
            let (Some(h), Some(l)) = (
                raw.get(i).copied().and_then(hex),
                raw.get(i + 1).copied().and_then(hex),
            ) else {
                return Err(Error::BadRequest);
            };
            c = h << 4 | l;
            i += 2;
        }
        if c == 0 {
            return Err(Error::BadRequest);
        }
        if c == b'/' {
            if merge_slashes && out.last() == Some(&b'/') {
                continue;
            }
            if !resolve_dots(out)? {
                out.push(b'/');
            }
            continue;
        }
        out.push(c);
    }
    resolve_dots(out)?;
    Ok(())
}

/// Resolves a trailing `/.` or `/..` segment in `out`. Returns whether one was
/// resolved; `out` then ends with `/`.
fn resolve_dots(out: &mut Vec<u8>) -> Result<bool, Error> {
    if out.ends_with(b"/.") {
        out.pop();
        return Ok(true);
    }
    if out.ends_with(b"/..") {
        out.truncate(out.len() - 3);
        let Some(slash) = out.iter().rposition(|&c| c == b'/') else {
            return Err(Error::BadRequest);
        };
        out.truncate(slash + 1);
        return Ok(true);
    }
    Ok(false)
}

/// What [`normalize_target`] does to a request target.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TargetRules {
    /// Resolve dot segments, turn `\` into `/` and escape what a path must
    /// not have. Other escapes stay as sent.
    pub normalize: bool,
    /// Make runs of slashes one.
    pub merge_slashes: bool,
    /// Decode `%2F` and `%5C` first.
    pub unescape_slashes: bool,
    /// Tell of a path that had any of them.
    pub redirect_unescaped: bool,
    /// Make `%2F` and `%5C` an error.
    pub reject_escaped: bool,
}

/// Rewrites the path `raw`, without its query, into `out` as Envoy does
/// before it routes: escapes stay, so the upstream can be sent the result.
/// Unlike nginx, `..` above the root is dropped. `%00` is an error. True:
/// the client is to be redirected to the result.
pub fn normalize_target(raw: &[u8], out: &mut Vec<u8>, rules: TargetRules) -> Result<bool, Error> {
    out.clear();
    let mut unescaped = false;
    if rules.unescape_slashes || rules.reject_escaped {
        let mut i = 0;
        while i < raw.len() {
            let c = match raw.get(i..i + 3) {
                Some([b'%', b'2', b'F' | b'f']) => b'/',
                Some([b'%', b'5', b'C' | b'c']) => b'\\',
                _ => {
                    out.push(raw[i]);
                    i += 1;
                    continue;
                }
            };
            if rules.reject_escaped {
                return Err(Error::BadRequest);
            }
            unescaped = true;
            out.push(c);
            i += 3;
        }
    } else {
        out.extend_from_slice(raw);
    }
    if rules.normalize {
        let path = std::mem::take(out);
        canonical(&path, out)?;
    }
    if rules.merge_slashes {
        out.dedup_by(|a, b| *a == b'/' && *b == b'/');
    }
    Ok(unescaped && rules.redirect_unescaped)
}

fn canonical(path: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    // The length of a dot at `i`, plain or escaped; 0 for none.
    let dot = |i: usize| match path.get(i..) {
        Some([b'.', ..]) => 1,
        Some([b'%', b'2', b'E' | b'e', ..]) => 3,
        _ => 0,
    };
    let slash = |i: usize| matches!(path.get(i), Some(b'/' | b'\\'));
    // Where a dot segment that ends at `i` leads on, if one does: past its
    // parameters, which only `/` ends, and its slash.
    let after = |i: usize| match path.get(i) {
        None => Some(i),
        Some(b';') => Some(
            path[i..]
                .iter()
                .position(|&c| c == b'/')
                .map_or(path.len(), |n| i + n + 1),
        ),
        Some(_) => slash(i).then_some(i + 1),
    };
    let mut i = 0;
    while i < path.len() {
        let one = dot(i);
        if one > 0 && out.last() == Some(&b'/') {
            if let Some(next) = after(i + one) {
                i = next;
                continue;
            }
            let two = dot(i + one);
            if two > 0
                && let Some(next) = after(i + one + two)
            {
                if out.len() > 1 {
                    out.pop();
                    let up = out.iter().rposition(|&c| c == b'/').map_or(0, |n| n + 1);
                    out.truncate(up);
                }
                i = next;
                continue;
            }
        }
        if one > 0 {
            out.push(b'.');
            i += one;
            continue;
        }
        let c = path[i];
        i += 1;
        match c {
            0 => return Err(Error::BadRequest),
            b'\\' => out.push(b'/'),
            b'%' if path[i..].starts_with(b"00") => return Err(Error::BadRequest),
            0x01..=b' ' | b'"' | b'#' | b'<' | b'>' | b'?' | b'^' | b'`' | b'{'..=b'}' | 0x7f.. => {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                out.extend([b'%', HEX[usize::from(c >> 4)], HEX[usize::from(c & 15)]]);
            }
            _ => out.push(c),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn norm(raw: &str) -> Result<String, Error> {
        let mut out = Vec::new();
        normalize_path(raw.as_bytes(), &mut out)?;
        Ok(String::from_utf8(out).unwrap())
    }

    #[test]
    fn normalizes() {
        for (raw, want) in [
            ("/", "/"),
            ("/a/b", "/a/b"),
            ("/a//b///c", "/a/b/c"),
            ("/a/./b/.", "/a/b/"),
            ("/a/b/../c", "/a/c"),
            ("/a/b/..", "/a/"),
            ("/a/..", "/"),
            ("/%61%2Fb", "/a/b"),
            ("/a%2f..%2fb", "/b"),
            ("/a/.b/..c", "/a/.b/..c"),
            ("/%20x", "/ x"),
        ] {
            assert_eq!(norm(raw).as_deref(), Ok(want), "{raw}");
        }
    }

    #[test]
    fn escaped_slashes() {
        let run = |raw: &[u8], rules| normalize_target(raw, &mut Vec::new(), rules);
        let redirect = TargetRules {
            unescape_slashes: true,
            redirect_unescaped: true,
            ..Default::default()
        };
        let reject = TargetRules {
            reject_escaped: true,
            ..Default::default()
        };
        for raw in [&b"/a%2Fb"[..], b"/a%2fb", b"/a%5C", b"/%5cb"] {
            assert_eq!(run(raw, redirect), Ok(true));
            assert_eq!(run(raw, reject), Err(Error::BadRequest));
        }
        for raw in [&b"/a/b"[..], b"/a%2", b"/%252F", b"/a\\b"] {
            assert_eq!(run(raw, redirect), Ok(false));
            assert_eq!(run(raw, reject), Ok(false));
        }
    }

    // Mostly from Envoy's path_utility_test.cc.
    #[test]
    fn normalizes_targets() {
        let run = |raw: &str, normalize, merge_slashes, unescape_slashes| {
            let rules = TargetRules {
                normalize,
                merge_slashes,
                unescape_slashes,
                ..Default::default()
            };
            let mut out = Vec::new();
            normalize_target(raw.as_bytes(), &mut out, rules)
                .map(|_| String::from_utf8(out).unwrap())
        };
        for (raw, want) in [
            ("/xyz", "/xyz"),
            ("/a/b/../c", "/a/c"),
            ("/a/b/./c", "/a/b/c"),
            ("/a/b/../../../../c", "/c"),
            ("/a/..\\c", "/c"),
            ("/a\\b", "/a/b"),
            ("/%c0%af", "/%c0%af"),
            ("/%5c%25", "/%5c%25"),
            ("/a/b/%2E%2e/c", "/a/c"),
            ("/a/%2F%2f/c", "/a/%2F%2f/c"),
            ("/a//b", "/a//b"),
            ("/a//../b", "/a/b"),
            ("/a/.b/..c/d.", "/a/.b/..c/d."),
            ("/a/..", "/"),
            ("/a/.", "/a/"),
            ("/%61%zz|", "/%61%zz%7C"),
            ("/xyz/..;foo=bar/abc", "/abc"),
            ("/xyz/..;foo=bar", "/"),
            ("/xyz/.;foo=bar/abc", "/xyz/abc"),
            ("/xyz/..;foo=bar/.;v1=2,v2=3/abc", "/abc"),
            ("/..;foo=bar/abc/.;mmm", "/abc/"),
            ("/xyz/..;foo=bar/.;fff=zzz/remain;blah", "/remain;blah"),
        ] {
            assert_eq!(run(raw, true, false, false).as_deref(), Ok(want), "{raw}");
        }
        for raw in ["/xyz/.%00../abc", "/xyz/AAAAA%%0000/abc"] {
            assert!(run(raw, true, false, false).is_err(), "{raw}");
        }
        let all = |raw| run(raw, true, true, true).unwrap();
        assert_eq!(all("/a%2f/b"), "/a/b");
        assert_eq!(all("/a%5C..%2Fb///c//"), "/b/c/");
        assert_eq!(run("//a///b/", false, true, false).unwrap(), "/a/b/");
        assert_eq!(run("/a/../b%5c", false, false, true).unwrap(), "/a/../b\\");
    }

    #[test]
    fn keeps_slashes_when_asked() {
        let mut out = Vec::new();
        normalize_path_with(b"/a//b/./c//", &mut out, false).unwrap();
        assert_eq!(out, b"/a//b/c//");
        // A `..` after an empty segment pops the empty one, as nginx does.
        normalize_path_with(b"/a//../b", &mut out, false).unwrap();
        assert_eq!(out, b"/a/b");
    }

    #[test]
    fn rejects() {
        for raw in [
            "", "a", "/..", "/a/../..", "/%2e%2e", "/%zz", "/%4", "/%00", "/(\0}",
        ] {
            assert_eq!(norm(raw), Err(Error::BadRequest), "{raw}");
        }
    }
}
