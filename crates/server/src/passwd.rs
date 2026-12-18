//! Password hashes in the formats nginx's auth_basic_user_file accepts:
//! its own `$apr1$`, `{PLAIN}`, `{SHA}` and `{SSHA}`, and what glibc crypt()
//! takes on common systems (`$1$`, `$5$`, `$6$`, bcrypt). Caddy's
//! basic_auth adds Argon2id PHC strings (`$argon2id$`) and its legacy
//! scrypt, stored as `{SCRYPT}<base64 salt>$<base64 key>`.

use openssl::base64;
use openssl::hash::{Hasher, MessageDigest, hash};
use openssl::memcmp;

/// Whether `password` matches `stored`. An unknown format never matches.
pub(crate) fn verify(password: &[u8], stored: &str) -> bool {
    if let Some(rest) = stored.strip_prefix("{PLAIN}") {
        return eq(password, rest.as_bytes());
    }
    if let Some(rest) = stored.strip_prefix("{SHA}") {
        let Ok(want) = base64::decode_block(rest) else {
            return false;
        };
        return hash(MessageDigest::sha1(), password).is_ok_and(|d| eq(&d, &want));
    }
    if let Some(rest) = stored.strip_prefix("{SSHA}") {
        let Ok(raw) = base64::decode_block(rest) else {
            return false;
        };
        if raw.len() <= 20 {
            return false;
        }
        let (want, salt) = raw.split_at(20);
        let digest = Hasher::new(MessageDigest::sha1()).and_then(|mut h| {
            h.update(password)?;
            h.update(salt)?;
            h.finish()
        });
        return digest.is_ok_and(|d| eq(&d, want));
    }
    for magic in ["$apr1$", "$1$"] {
        if let Some(rest) = stored.strip_prefix(magic) {
            return md5_crypt(password, magic.as_bytes(), rest.as_bytes())
                .is_some_and(|h| eq(&h, stored.as_bytes()));
        }
    }
    if stored.starts_with("$5$") || stored.starts_with("$6$") {
        use sha_crypt::{PasswordVerifier, ShaCrypt};
        return ShaCrypt::default()
            .verify_password(password, stored)
            .is_ok();
    }
    if stored.starts_with("$2") {
        return bcrypt::verify(password, stored).unwrap_or(false);
    }
    if let Some(rest) = stored.strip_prefix("$argon2id$") {
        return argon2id(password, rest).unwrap_or(false);
    }
    if let Some(rest) = stored.strip_prefix("{SCRYPT}") {
        return scrypt(password, rest).unwrap_or(false);
    }
    false
}

/// Argon2id memory cost limit, in KiB: a hash asking for more (256 MiB)
/// never matches rather than let a configuration exhaust memory.
const ARGON2_MAX_KIB: u32 = 256 * 1024;

/// A PHC string's parameters and hash after `$argon2id$`:
/// `v=19$m=<KiB>,t=<iterations>,p=<lanes>$<salt>$<hash>` in unpadded base64.
fn argon2id(password: &[u8], rest: &str) -> Option<bool> {
    let mut parts = rest.split('$');
    let first = parts.next()?;
    // The version is optional; 19 (0x13) is the only one.
    let params = match first.strip_prefix("v=") {
        Some("19") => parts.next()?,
        Some(_) => return None,
        None => first,
    };
    let (salt, want) = (unpadded(parts.next()?)?, unpadded(parts.next()?)?);
    if parts.next().is_some() || want.is_empty() || salt.len() < 8 {
        return None;
    }
    let (mut m, mut t, mut p) = (0u32, 0u32, 0u32);
    for kv in params.split(',') {
        let (k, v) = kv.split_once('=')?;
        let v: u32 = v.parse().ok()?;
        match k {
            "m" => m = v,
            "t" => t = v,
            "p" => p = v,
            _ => return None,
        }
    }
    if m == 0 || m > ARGON2_MAX_KIB || t == 0 || t > 16 || p == 0 || p > 16 {
        return None;
    }
    let mut out = vec![0u8; want.len()];
    openssl::kdf::argon2id(None, password, &salt, None, None, t, p, m, &mut out).ok()?;
    Some(eq(&out, &want))
}

/// Caddy's scrypt: N=32768, r=8, p=1 and a 32-byte key over the salt.
fn scrypt(password: &[u8], rest: &str) -> Option<bool> {
    let (salt, want) = rest.split_once('$')?;
    let (salt, want) = (
        base64::decode_block(salt).ok()?,
        base64::decode_block(want).ok()?,
    );
    if want.is_empty() {
        return None;
    }
    let mut out = vec![0u8; want.len()];
    openssl::pkcs5::scrypt(password, &salt, 32768, 8, 1, 64 << 20, &mut out).ok()?;
    Some(eq(&out, &want))
}

/// Decodes unpadded standard base64, as PHC strings use.
fn unpadded(s: &str) -> Option<Vec<u8>> {
    let mut padded = s.to_owned();
    while !padded.len().is_multiple_of(4) {
        padded.push('=');
    }
    base64::decode_block(&padded).ok()
}

fn eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && memcmp::eq(a, b)
}

/// Poul-Henning Kamp's MD5 crypt with `magic` (`$1$` or Apache's `$apr1$`),
/// as nginx ngx_crypt_apr1. `rest` is what follows the magic.
fn md5_crypt(key: &[u8], magic: &[u8], rest: &[u8]) -> Option<Vec<u8>> {
    let end = rest
        .iter()
        .take(8)
        .position(|&c| c == b'$')
        .unwrap_or(rest.len().min(8));
    let salt = &rest[..end];
    let md5 = || Hasher::new(MessageDigest::md5()).ok();
    let finish = |mut h: Hasher| -> Option<[u8; 16]> { h.finish().ok()?[..].try_into().ok() };

    let mut ctx1 = md5()?;
    ctx1.update(key).ok()?;
    ctx1.update(salt).ok()?;
    ctx1.update(key).ok()?;
    let alt = finish(ctx1)?;

    let mut ctx = md5()?;
    ctx.update(key).ok()?;
    ctx.update(magic).ok()?;
    ctx.update(salt).ok()?;
    let mut n = key.len();
    while n > 0 {
        ctx.update(&alt[..n.min(16)]).ok()?;
        n = n.saturating_sub(16);
    }
    let mut i = key.len();
    while i > 0 {
        if i & 1 == 1 {
            ctx.update(&[0]).ok()?;
        } else {
            ctx.update(&key[..1]).ok()?;
        }
        i >>= 1;
    }
    let mut fin = finish(ctx)?;
    for i in 0..1000 {
        let mut c = md5()?;
        if i & 1 == 1 {
            c.update(key).ok()?;
        } else {
            c.update(&fin).ok()?;
        }
        if i % 3 != 0 {
            c.update(salt).ok()?;
        }
        if i % 7 != 0 {
            c.update(key).ok()?;
        }
        if i & 1 == 1 {
            c.update(&fin).ok()?;
        } else {
            c.update(key).ok()?;
        }
        fin = finish(c)?;
    }

    const ITOA64: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut out = Vec::with_capacity(magic.len() + salt.len() + 23);
    out.extend_from_slice(magic);
    out.extend_from_slice(salt);
    out.push(b'$');
    let mut to64 = |mut v: u32, n: usize| {
        for _ in 0..n {
            out.push(ITOA64[(v & 0x3f) as usize]);
            v >>= 6;
        }
    };
    let f = |i: usize| u32::from(fin[i]);
    to64((f(0) << 16) | (f(6) << 8) | f(12), 4);
    to64((f(1) << 16) | (f(7) << 8) | f(13), 4);
    to64((f(2) << 16) | (f(8) << 8) | f(14), 4);
    to64((f(3) << 16) | (f(9) << 8) | f(15), 4);
    to64((f(4) << 16) | (f(10) << 8) | f(5), 4);
    to64(f(11), 2);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::verify;

    #[test]
    fn formats() {
        // Hashes of "secret" made by openssl passwd and htpasswd.
        let good = [
            "{PLAIN}secret",
            "{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ=",
            "$apr1$abcdefgh$h9FWgUz3n9YxylKLlR5SQ/",
            "$1$abcdefgh$cHJi5PXp/ki/ktXzqlk6I1",
            "{SSHA}gVK8WC9YyFT1gMsQHTGCgT3sSv5zYWx0",
            "$5$abcdefgh$gruCpC7VkOTspMQTTSAR8mtlO9Upms.fwqE5y16JVM.",
            "$6$abcdefgh$ltjgWl6579NluT/Vi1nwEvcil.G5Nbc4NiXZaNGStk8PSwGfQv72N2CKPPrVACtLtip/cZ/1GM/O6IND4WQhG.",
            "$2y$05$0rZ3ipm6pINXF94AfJT13.rbaa29UNTnr6jKca3MfVhIMlNWxScne",
        ];
        for h in good {
            assert!(verify(b"secret", h), "{h}");
            assert!(!verify(b"secreT", h), "{h}");
        }
        assert!(!verify(b"secret", "secret"));
        assert!(!verify(b"secret", "{SHA}!!"));
    }

    /// Caddy's documented example (Bob, "hiccup"), a hash made with
    /// argon2-cffi, and Caddy's scrypt over salt "salt".
    #[test]
    fn caddy_hashes() {
        let bob = "$argon2id$v=19$m=47104,t=1,p=1$zJPvVe48N64JUa9MFlVhiw$b5Tznu0PxnA4TciY6qYe2BFPxncF1ePQaeNukHhH1cU";
        assert!(verify(b"hiccup", bob));
        assert!(!verify(b"hiccuP", bob));
        // Over the memory limit: never matches.
        assert!(!verify(b"hiccup", &bob.replace("m=47104", "m=1048576")));
        let scrypt = "{SCRYPT}c2FsdA==$S8D9UH6TpgB2gCE0HscmxXwAy1WkcCoWUBMTZVAM9HE=";
        assert!(verify(b"password", scrypt), "{scrypt}");
        assert!(!verify(b"passworD", scrypt));
        assert!(!verify(b"password", "{SCRYPT}c2FsdA=="));
    }
}
