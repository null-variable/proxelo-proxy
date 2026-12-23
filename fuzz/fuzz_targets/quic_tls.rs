#![no_main]
//! CRYPTO data from a QUIC client into OpenSSL through our callbacks.

use std::io::{self, Read, Write};
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::ssl::{
    AlpnError, ExtensionContext, Ssl, SslContext, SslMethod, SslOptions, SslVerifyMode, SslVersion,
};
use openssl::x509::{X509, X509NameBuilder};
use proxelo_ossl::quic::{Level, QuicTls};

static SERVER: LazyLock<SslContext> = LazyLock::new(|| {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "fuzz").unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    let mut b = SslContext::builder(SslMethod::tls_server()).unwrap();
    b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    b.set_certificate(&cert.build()).unwrap();
    b.set_private_key(&key).unwrap();
    b.set_alpn_select_callback(|_, client| {
        openssl::ssl::select_next_proto(b"\x02h3", client).ok_or(AlpnError::ALERT_FATAL)
    });
    b.build()
});

/// Keeps what the client writes and never answers.
#[derive(Debug, Default)]
struct Sink(Vec<u8>);

impl Read for Sink {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::WouldBlock.into())
    }
}

impl Write for Sink {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A ClientHello the server accepts, without its record header.
static HELLO: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let mut b = SslContext::builder(SslMethod::tls_client()).unwrap();
    b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    b.clear_options(SslOptions::ENABLE_MIDDLEBOX_COMPAT);
    b.set_verify(SslVerifyMode::NONE);
    b.set_groups_list("X25519").unwrap();
    b.set_alpn_protos(b"\x02h3").unwrap();
    // quic_transport_parameters: initial_max_data = 1.
    b.add_custom_ext(
        0x39,
        ExtensionContext::CLIENT_HELLO,
        |_, _, _| Ok(Some(&b"\x04\x01\x01"[..])),
        |_, _, _, _| Ok(()),
    )
    .unwrap();
    let mut s =
        openssl::ssl::SslStream::new(Ssl::new(&b.build()).unwrap(), Sink::default()).unwrap();
    assert!(s.connect().is_err());
    let hello = s.get_ref().0[5..].to_vec();
    let mut tls = accept();
    tls.read(&hello).expect("the server takes the hello");
    assert!(tls.secret(Level::Handshake, true).is_some());
    assert_eq!(tls.peer_params(), Some(&b"\x04\x01\x01"[..]));
    hello
});

fn accept() -> QuicTls {
    QuicTls::accept(Ssl::new(&SERVER).unwrap(), vec![4, 1, 1], true).unwrap()
}

// The first byte says how many edits (offset, value) of a good hello follow;
// 0 leaves the hello out. The rest is sent as it is.
fuzz_target!(|data: &[u8]| {
    let hello = &*HELLO;
    let Some((&[mode, cut], mut rest)) = data.split_first_chunk::<2>() else {
        return;
    };
    let mut first = Vec::new();
    if mode > 0 {
        first.clone_from(hello);
        for _ in 1..mode {
            let Some((&[hi, lo, v], tail)) = rest.split_first_chunk::<3>() else {
                break;
            };
            let at = usize::from(u16::from_be_bytes([hi, lo])) % first.len();
            first[at] = v;
            rest = tail;
        }
    }
    let mut tls = accept();
    let mut out = Vec::new();
    let size = usize::from(cut) + 1;
    for chunk in first.chunks(size.max(16)).chain(rest.chunks(size)) {
        let r = tls.read(chunk);
        for l in [Level::Initial, Level::Handshake, Level::Application] {
            tls.write(l, &mut out);
            let _ = tls.secret(l, false);
        }
        let _ = tls.peer_params();
        // Nothing here can know the Finished key.
        assert!(!tls.finished());
        if r.is_err() {
            break;
        }
    }
});
