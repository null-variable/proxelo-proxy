//! The few OpenSSL calls the `openssl` crate has no safe API for: session
//! lifetime, session ticket keys, revocation lists, client session
//! resumption, configuration commands, certificate compression and OCSP
//! times. Everything else uses the `openssl` crate directly.

use std::ffi::{CString, c_char, c_int, c_long, c_uchar, c_uint, c_void};
use std::sync::LazyLock;

use foreign_types::ForeignTypeRef;
use openssl::asn1::Asn1GeneralizedTimeRef;
use openssl::error::ErrorStack;
use openssl::ex_data::Index;
use openssl::ssl::{SslContext, SslContextBuilder, SslContextRef, SslRef, SslSessionRef};
use openssl::x509::X509CrlRef;
use openssl::x509::store::X509StoreBuilderRef;
use openssl_sys as ffi;

unsafe extern "C" {
    fn SSL_CTX_compress_certs(ctx: *mut ffi::SSL_CTX, alg: c_int) -> c_int;
    fn SSL_CTX_set_options(ctx: *mut ffi::SSL_CTX, op: u64) -> u64;
    fn SSL_CTX_clear_options(ctx: *mut ffi::SSL_CTX, op: u64) -> u64;
    fn ASN1_TIME_diff(
        pday: *mut c_int,
        psec: *mut c_int,
        from: *const ffi::ASN1_TIME,
        to: *const ffi::ASN1_TIME,
    ) -> c_int;
    fn SSL_get_client_CA_list(ssl: *const ffi::SSL) -> *mut ffi::stack_st_X509_NAME;
    fn SSL_CTX_set_timeout(ctx: *mut ffi::SSL_CTX, t: c_long) -> c_long;
    fn X509_STORE_add_crl(store: *mut ffi::X509_STORE, crl: *mut ffi::X509_CRL) -> c_int;
    fn SSL_CTX_set_tlsext_ticket_key_evp_cb(
        ctx: *mut ffi::SSL_CTX,
        cb: Option<
            unsafe extern "C" fn(
                *mut ffi::SSL,
                *mut c_uchar,
                *mut c_uchar,
                *mut ffi::EVP_CIPHER_CTX,
                *mut ffi::EVP_MAC_CTX,
                c_int,
            ) -> c_int,
        >,
    ) -> c_int;
    fn SSL_CONF_CTX_new() -> *mut c_void;
    fn SSL_CONF_CTX_free(cctx: *mut c_void);
    fn SSL_CONF_CTX_set_flags(cctx: *mut c_void, flags: c_uint) -> c_uint;
    fn SSL_CONF_CTX_set_ssl_ctx(cctx: *mut c_void, ctx: *mut ffi::SSL_CTX);
    fn SSL_CONF_cmd(cctx: *mut c_void, cmd: *const c_char, value: *const c_char) -> c_int;
    fn OSSL_PARAM_construct_utf8_string(
        key: *const libc::c_char,
        buf: *mut libc::c_char,
        bsize: libc::size_t,
    ) -> ffi::OSSL_PARAM;
}

// SSL_OP_NO_TX_CERTIFICATE_COMPRESSION and _RX_ (OpenSSL 3.2).
const NO_TX_CERTIFICATE_COMPRESSION: u64 = 1 << 32;
const NO_RX_CERTIFICATE_COMPRESSION: u64 = 1 << 33;

/// nginx ssl_certificate_compression on a context whose certificate is
/// set: never accepts compressed client certificates and, when `on`, sends
/// its own compressed with every algorithm OpenSSL has. Returns false when
/// `on` and OpenSSL cannot compress, as when built without zlib, brotli and
/// zstd; the certificate then goes uncompressed.
pub fn certificate_compression(b: &mut SslContextBuilder, on: bool) -> bool {
    // SAFETY: the builder owns a live SSL_CTX; the calls set options and
    // compress the certificates already set in it.
    unsafe {
        SSL_CTX_set_options(
            b.as_ptr(),
            NO_TX_CERTIFICATE_COMPRESSION | NO_RX_CERTIFICATE_COMPRESSION,
        );
        if !on {
            return true;
        }
        if SSL_CTX_compress_certs(b.as_ptr(), 0) != 1 {
            // The failure is reported by the return value.
            let _ = ErrorStack::get();
            return false;
        }
        SSL_CTX_clear_options(b.as_ptr(), NO_TX_CERTIFICATE_COMPRESSION);
    }
    true
}

/// Seconds from now to `t`, negative when it has passed.
pub fn seconds_until(t: &Asn1GeneralizedTimeRef) -> Option<i64> {
    let (mut days, mut secs) = (0, 0);
    // SAFETY: a GeneralizedTime is an ASN1_TIME; a null `from` is now.
    let ok = unsafe {
        ASN1_TIME_diff(
            &mut days,
            &mut secs,
            std::ptr::null(),
            t.as_ptr().cast::<ffi::ASN1_TIME>(),
        )
    };
    (ok == 1).then(|| i64::from(days) * 86_400 + i64::from(secs))
}

/// Sets how long sessions stay resumable, by ID or ticket
/// (nginx ssl_session_timeout).
pub fn set_session_timeout(b: &mut SslContextBuilder, secs: u32) {
    // SAFETY: the builder owns a live SSL_CTX; the call only stores a value.
    unsafe {
        SSL_CTX_set_timeout(b.as_ptr(), c_long::from(secs));
    }
}

// SSL_CONF_FLAG_FILE, _CLIENT, _SERVER, _SHOW_ERRORS and _CERTIFICATE, the
// flags nginx's ngx_ssl_conf_commands sets.
const CONF_FLAGS: c_uint = 0x2 | 0x4 | 0x8 | 0x10 | 0x20;

/// Applies OpenSSL configuration commands to a context in order, as nginx
/// ssl_conf_command (SSL_CONF_cmd with the configuration file syntax).
pub fn conf_commands(
    b: &mut SslContextBuilder,
    commands: &[(impl AsRef<str>, impl AsRef<str>)],
) -> Result<(), String> {
    if commands.is_empty() {
        return Ok(());
    }
    let mut args = Vec::with_capacity(commands.len());
    for (name, value) in commands {
        let (name, value) = (name.as_ref(), value.as_ref());
        let c = |s: &str| CString::new(s).map_err(|_| format!("{name:?}: NUL byte"));
        args.push((name, value, c(name)?, c(value)?));
    }
    // SAFETY: the SSL_CONF_CTX is checked for null, used only here and freed
    // on every path; the SSL_CTX outlives it; the strings are NUL-terminated
    // and live across each call.
    unsafe {
        let cctx = SSL_CONF_CTX_new();
        if cctx.is_null() {
            return Err(ErrorStack::get().to_string());
        }
        SSL_CONF_CTX_set_flags(cctx, CONF_FLAGS);
        SSL_CONF_CTX_set_ssl_ctx(cctx, b.as_ptr());
        for (name, value, n, v) in &args {
            if SSL_CONF_cmd(cctx, n.as_ptr(), v.as_ptr()) <= 0 {
                SSL_CONF_CTX_free(cctx);
                return Err(format!(
                    "{name} {value:?}: {}",
                    ErrorStack::get().errors().first().map_or_else(
                        || "unknown command or bad value".to_string(),
                        |e| e.reason().unwrap_or("rejected").to_string()
                    )
                ));
            }
        }
        SSL_CONF_CTX_free(cctx);
    }
    Ok(())
}

/// Adds a revocation list to a trust store. The caller sets the CRL check
/// flags on the store.
pub fn add_crl(store: &mut X509StoreBuilderRef, crl: &X509CrlRef) -> Result<(), ErrorStack> {
    // SAFETY: both pointers are live; the store takes its own reference to
    // the CRL.
    let r = unsafe { X509_STORE_add_crl(store.as_ptr(), crl.as_ptr()) };
    if r == 1 {
        Ok(())
    } else {
        Err(ErrorStack::get())
    }
}

/// The DER names a server listed in its certificate request, read on the
/// client side after the handshake (SSL_get_client_CA_list). Empty when it
/// listed none.
pub fn client_ca_names(ssl: &SslRef) -> Vec<Vec<u8>> {
    // SAFETY: the list is owned by `ssl`, which outlives this borrow; each
    // name is copied out as DER before returning.
    unsafe {
        let list = SSL_get_client_CA_list(ssl.as_ptr());
        if list.is_null() {
            return Vec::new();
        }
        let list = openssl::stack::StackRef::<openssl::x509::X509Name>::from_ptr(list);
        list.iter().filter_map(|n| n.to_der().ok()).collect()
    }
}

/// Resumes `session` on a client connection (SSL_set_session).
///
/// The session must come from a connection made with the same context as
/// `ssl`, which OpenSSL needs to resume it.
pub fn set_session(ssl: &mut SslRef, session: &SslSessionRef) -> Result<(), ErrorStack> {
    // SAFETY: the caller guarantees the session belongs to this context.
    unsafe { ssl.set_session(session) }
}

/// One nginx ssl_session_ticket_key: 16 bytes of name, then AES-128 and
/// HMAC-SHA256 keys of 16 bytes each (48 bytes), or an HMAC key and an
/// AES-256 key of 32 bytes each (80 bytes).
struct TicketKey {
    name: [u8; 16],
    aes: Box<[u8]>,
    hmac: Box<[u8]>,
}

impl TicketKey {
    fn parse(k: &[u8]) -> Option<Self> {
        let name = k.get(..16)?.try_into().ok()?;
        match k.len() {
            48 => Some(Self {
                name,
                aes: k[16..32].into(),
                hmac: k[32..48].into(),
            }),
            80 => Some(Self {
                name,
                hmac: k[16..48].into(),
                aes: k[48..80].into(),
            }),
            _ => None,
        }
    }

    fn cipher(&self) -> *const ffi::EVP_CIPHER {
        // SAFETY: these return static cipher tables.
        unsafe {
            if self.aes.len() == 16 {
                ffi::EVP_aes_128_cbc()
            } else {
                ffi::EVP_aes_256_cbc()
            }
        }
    }
}

static TICKET_KEYS: LazyLock<Index<SslContext, Box<[TicketKey]>>> =
    LazyLock::new(|| SslContext::new_ex_index().expect("SSL_CTX ex_data index"));

/// Encrypts session tickets with the first key and accepts tickets from any
/// of them, like nginx ssl_session_ticket_key. Each key is 48 or 80 bytes;
/// others are an error.
pub fn set_ticket_keys(b: &mut SslContextBuilder, keys: &[Box<[u8]>]) -> Result<(), String> {
    let keys = keys
        .iter()
        .enumerate()
        .map(|(i, k)| {
            TicketKey::parse(k)
                .ok_or_else(|| format!("ticket key {i}: {} bytes, want 48 or 80", k.len()))
        })
        .collect::<Result<Box<[_]>, _>>()?;
    if keys.is_empty() {
        return Ok(());
    }
    b.set_ex_data(*TICKET_KEYS, keys);
    // SAFETY: the builder owns a live SSL_CTX; the callback only reads the
    // keys stored in the context's ex_data above.
    let r = unsafe { SSL_CTX_set_tlsext_ticket_key_evp_cb(b.as_ptr(), Some(ticket_key_cb)) };
    if r == 1 {
        Ok(())
    } else {
        Err(ErrorStack::get().to_string())
    }
}

/// SSL_CTX_set_tlsext_ticket_key_evp_cb. Returns 1 to use the key, 2 to use
/// it and issue a new ticket, 0 for an unknown key (a full handshake), and
/// -1 on error, as nginx's ngx_ssl_ticket_key_callback.
unsafe extern "C" fn ticket_key_cb(
    ssl: *mut ffi::SSL,
    name: *mut c_uchar,
    iv: *mut c_uchar,
    cipher: *mut ffi::EVP_CIPHER_CTX,
    mac: *mut ffi::EVP_MAC_CTX,
    enc: c_int,
) -> c_int {
    // SAFETY: OpenSSL passes a live connection whose context has the keys
    // set by set_ticket_keys; name is 16 bytes and iv EVP_MAX_IV_LENGTH.
    unsafe {
        let ctx = SslContextRef::from_ptr(ffi::SSL_get_SSL_CTX(ssl));
        let Some(keys) = ctx.ex_data(*TICKET_KEYS) else {
            return -1;
        };
        let name = std::slice::from_raw_parts_mut(name, 16);
        // AES-CBC, so the IV is one 16-byte block.
        let iv = std::slice::from_raw_parts_mut(iv, 16);
        if enc == 1 {
            let k = &keys[0];
            if ffi::RAND_bytes(iv.as_mut_ptr(), 16) != 1
                || ffi::EVP_EncryptInit_ex(
                    cipher,
                    k.cipher(),
                    std::ptr::null_mut(),
                    k.aes.as_ptr(),
                    iv.as_ptr(),
                ) != 1
                || !set_hmac(mac, &k.hmac)
            {
                return -1;
            }
            name.copy_from_slice(&k.name);
            return 1;
        }
        let Some(k) = keys.iter().find(|k| k.name == *name) else {
            return 0;
        };
        if !set_hmac(mac, &k.hmac)
            || ffi::EVP_DecryptInit_ex(
                cipher,
                k.cipher(),
                std::ptr::null_mut(),
                k.aes.as_ptr(),
                iv.as_ptr(),
            ) != 1
        {
            return -1;
        }
        // nginx renews TLS 1.3 tickets, which are single use; a ticket of
        // an older key from a file is accepted as it is.
        if ffi::SSL_version(ssl) == ffi::TLS1_3_VERSION {
            2
        } else {
            1
        }
    }
}

/// Keys the ticket HMAC (SHA-256).
///
/// # Safety
/// `mac` is the live EVP_MAC_CTX OpenSSL passed to the ticket callback.
unsafe fn set_hmac(mac: *mut ffi::EVP_MAC_CTX, key: &[u8]) -> bool {
    let mut digest = *b"SHA256\0";
    // SAFETY: the params point at locals that outlive the call; OpenSSL
    // copies the key.
    unsafe {
        let params = [
            ffi::OSSL_PARAM_construct_octet_string(
                c"key".as_ptr(),
                key.as_ptr() as *mut c_void,
                key.len(),
            ),
            OSSL_PARAM_construct_utf8_string(c"digest".as_ptr(), digest.as_mut_ptr().cast(), 0),
            ffi::OSSL_PARAM_construct_end(),
        ];
        ffi::EVP_MAC_CTX_set_params(mac, params.as_ptr()) == 1
    }
}
