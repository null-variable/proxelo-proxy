//! quinn's crypto with OpenSSL's TLS, so HTTP/3 handshakes run with the
//! listener's settings as TCP ones do: certificates, session tickets, early
//! data and ECH. Packets are protected with aws-lc.

use std::any::Any;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, OnceLock};

use aws_lc_rs::{aead, hkdf};
use bytes::BytesMut;
use openssl::ssl::SslRef;
use proxelo_ossl::quic::{Level, QuicTls};
use proxelo_snapshot::ClientAuthMode;
use quinn::crypto::{
    self, CryptoError, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey,
    UnsupportedVersion,
};
use quinn::{ConnectionId, Side};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{TransportError, TransportErrorCode};

use crate::ocsp::ClientQuery;
use crate::tls::{Acceptor, TlsInfo};

/// TLS alerts.
const UNEXPECTED_MESSAGE: u8 = 10;
const HANDSHAKE_FAILURE: u8 = 40;
const INTERNAL_ERROR: u8 = 80;
const NO_APPLICATION_PROTOCOL: u8 = 120;

/// Protects Initial and Retry packets, whose keys come from the connection
/// ID and need no TLS session.
static INITIAL: LazyLock<Arc<crypto::rustls::QuicServerConfig>> = LazyLock::new(|| {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("the provider has TLS 1.3")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));
    Arc::new(tls.try_into().expect("the provider has AES-128-GCM"))
});

/// The TLS side of a QUIC listener.
pub(crate) struct Config {
    pub acceptor: Acceptor,
    pub client_auth: Option<ClientAuthMode>,
    pub early_data: bool,
}

impl crypto::ServerConfig for Config {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        INITIAL.initial_keys(version, dst_cid)
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        INITIAL.retry_tag(version, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        let mut ours = Vec::new();
        params.write(&mut ours);
        let tls = self
            .acceptor
            .ssl()
            .and_then(|ssl| QuicTls::accept(ssl, ours, self.early_data))
            .inspect_err(|e| eprintln!("http3: {e}"))
            .ok();
        Box::new(Session {
            tls,
            client_auth: self.client_auth,
            version,
            suite: None,
            level: Level::Initial,
            peer: Default::default(),
            updates: 0,
            handshake: None,
            done: Arc::default(),
        })
    }
}

/// What the ClientHello settled, as quinn's handshake data.
#[derive(Clone)]
pub(crate) struct Handshake {
    pub info: TlsInfo,
    pub alpn: Box<[u8]>,
    /// 0-RTT was accepted.
    pub early: bool,
    /// Set when the handshake ends.
    pub done: Arc<AtomicBool>,
}

/// The connection with its client certificate, as quinn's peer identity.
pub(crate) struct Identity {
    pub info: TlsInfo,
    /// The ssl_ocsp check still to run.
    pub ocsp: Option<ClientQuery>,
}

/// A traffic secret that may still be to come.
type Secret = Arc<OnceLock<Box<[u8]>>>;

struct Session {
    /// None when OpenSSL could not start one.
    tls: Option<QuicTls>,
    client_auth: Option<ClientAuthMode>,
    version: u32,
    suite: Option<Suite>,
    /// The level quinn sends at.
    level: Level,
    /// The peer's handshake and application secrets. OpenSSL gives the
    /// latter only after the client's Finished, but quinn wants both
    /// directions at once to send before it.
    peer: [Secret; 2],
    /// Key updates handed out.
    updates: u32,
    handshake: Option<Handshake>,
    done: Arc<AtomicBool>,
}

fn alert(code: u8) -> TransportError {
    TransportError {
        code: TransportErrorCode::crypto(code),
        frame: None,
        reason: "TLS handshake failed".into(),
    }
}

impl Session {
    /// The keys of `level`, whose own secret OpenSSL gave.
    fn keys(&self, level: Level) -> Option<Keys> {
        let suite = self.suite?;
        let ours: Secret = Arc::new(OnceLock::from(Box::from(
            self.tls.as_ref()?.secret(level, true)?,
        )));
        let peer = &self.peer[usize::from(level == Level::Application)];
        Some(Keys {
            header: KeyPair {
                local: Box::new(Header::new(suite, &ours)),
                remote: Box::new(Header::new(suite, peer)),
            },
            packet: KeyPair {
                local: Box::new(Packet::new(suite, &ours, 0)),
                remote: Box::new(Packet::new(suite, peer, 0)),
            },
        })
    }
}

impl crypto::Session for Session {
    fn initial_keys(&self, dst_cid: &ConnectionId, _: Side) -> Keys {
        crypto::ServerConfig::initial_keys(&**INITIAL, self.version, dst_cid)
            .unwrap_or_else(|_| unreachable!("the version was accepted"))
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        Some(Box::new(self.handshake.clone()?))
    }

    /// The [`Identity`] on a listener that asks for client certificates.
    /// Complete once the handshake is, or with 0-RTT, whose session has it.
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.client_auth?;
        let ssl = self.tls.as_ref()?.ssl();
        Some(Box::new(Identity {
            info: TlsInfo::of(ssl, self.client_auth),
            ocsp: crate::ocsp::client_query(ssl),
        }))
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        if !self.handshake.as_ref()?.early {
            return None;
        }
        let secret = self.tls.as_ref()?.secret(Level::Early, false)?;
        let secret: Secret = Arc::new(OnceLock::from(Box::from(secret)));
        let suite = self.suite?;
        Some((
            Box::new(Header::new(suite, &secret)),
            Box::new(Packet::new(suite, &secret, 0)),
        ))
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        !self.done.load(Ordering::Relaxed)
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        let Some(tls) = &mut self.tls else {
            return Err(alert(INTERNAL_ERROR));
        };
        // More Initial data after the ClientHello: it must not be read as
        // if it had come with the handshake keys (RFC 9001 4.1.3).
        if self.level == Level::Initial && tls.secret(Level::Handshake, true).is_some() {
            return Err(alert(UNEXPECTED_MESSAGE));
        }
        tls.read(buf).map_err(alert)?;
        for (to, level) in self.peer.iter().zip([Level::Handshake, Level::Application]) {
            if let Some(s) = tls.secret(level, false)
                && to.get().is_none()
            {
                _ = to.set(s.into());
            }
        }
        if tls.finished() {
            self.done.store(true, Ordering::Relaxed);
        }
        if self.handshake.is_some() || tls.secret(Level::Handshake, true).is_none() {
            return Ok(false);
        }
        let ssl = tls.ssl();
        self.suite = Some(Suite::of(ssl).ok_or_else(|| alert(HANDSHAKE_FAILURE))?);
        let alpn = ssl
            .selected_alpn_protocol()
            .ok_or_else(|| alert(NO_APPLICATION_PROTOCOL))?;
        self.handshake = Some(Handshake {
            alpn: alpn.into(),
            early: proxelo_ossl::early_data_accepted(ssl),
            info: TlsInfo::of(ssl, self.client_auth),
            done: Arc::clone(&self.done),
        });
        Ok(true)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        let Some(mut p) = self.tls.as_ref().and_then(QuicTls::peer_params) else {
            return Ok(None);
        };
        Ok(Some(TransportParameters::read(Side::Server, &mut p)?))
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        self.tls.as_mut()?.write(self.level, buf);
        let next = match self.level {
            Level::Initial => Level::Handshake,
            Level::Handshake => Level::Application,
            _ => return None,
        };
        let keys = self.keys(next)?;
        self.level = next;
        Some(keys)
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let suite = self.suite?;
        let ours = self.tls.as_ref()?.secret(Level::Application, true)?;
        let ours: Secret = Arc::new(OnceLock::from(Box::from(ours)));
        self.updates += 1;
        Some(KeyPair {
            local: Box::new(Packet::new(suite, &ours, self.updates)),
            remote: Box::new(Packet::new(suite, &self.peer[1], self.updates)),
        })
    }

    /// Clients only.
    fn is_valid_retry(&self, _: &ConnectionId, _: &[u8], _: &[u8]) -> bool {
        false
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        let label = std::str::from_utf8(label).map_err(|_| ExportKeyingMaterialError)?;
        self.tls
            .as_ref()
            .ok_or(ExportKeyingMaterialError)?
            .ssl()
            .export_keying_material(output, label, Some(context))
            .map_err(|_| ExportKeyingMaterialError)
    }
}

/// A TLS 1.3 cipher suite QUIC may use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Suite {
    Aes128,
    Aes256,
    ChaCha20,
}

impl Suite {
    fn of(ssl: &SslRef) -> Option<Self> {
        match ssl.current_cipher()?.protocol_id() {
            [0x13, 0x01] => Some(Self::Aes128),
            [0x13, 0x02] => Some(Self::Aes256),
            [0x13, 0x03] => Some(Self::ChaCha20),
            _ => None,
        }
    }

    fn aead(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128 => &aead::AES_128_GCM,
            Self::Aes256 => &aead::AES_256_GCM,
            Self::ChaCha20 => &aead::CHACHA20_POLY1305,
        }
    }

    fn header(self) -> &'static aead::quic::Algorithm {
        match self {
            Self::Aes128 => &aead::quic::AES_128,
            Self::Aes256 => &aead::quic::AES_256,
            Self::ChaCha20 => &aead::quic::CHACHA20,
        }
    }

    /// HKDF-Expand-Label with the suite's hash (RFC 8446 7.1).
    fn expand(self, secret: &[u8], label: &str, out: &mut [u8]) {
        let hash = match self {
            Self::Aes256 => hkdf::HKDF_SHA384,
            _ => hkdf::HKDF_SHA256,
        };
        let mut info = vec![0, out.len() as u8, 6 + label.len() as u8];
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label.as_bytes());
        info.push(0);
        hkdf::Prk::new_less_safe(hash, secret)
            .expand(&[&info], crate::h3::Len(out.len()))
            .and_then(|okm| okm.fill(out))
            .expect("the lengths fit HKDF");
    }
}

/// Header protection with a secret's "quic hp" key.
struct Header {
    suite: Suite,
    secret: Secret,
    key: OnceLock<aead::quic::HeaderProtectionKey>,
}

impl Header {
    fn new(suite: Suite, secret: &Secret) -> Self {
        Self {
            suite,
            secret: Arc::clone(secret),
            key: OnceLock::new(),
        }
    }

    /// The mask for the packet number at `pn_offset`; None before the
    /// secret is known.
    fn mask(&self, pn_offset: usize, packet: &[u8]) -> Option<[u8; 5]> {
        let secret = self.secret.get()?;
        let key = self.key.get_or_init(|| {
            let mut k = [0u8; 32];
            let k = &mut k[..self.suite.header().key_len()];
            self.suite.expand(secret, "quic hp", k);
            aead::quic::HeaderProtectionKey::new(self.suite.header(), k)
                .expect("the key has the algorithm's length")
        });
        let at = pn_offset + 4;
        key.new_mask(packet.get(at..at + self.sample_size())?).ok()
    }
}

/// The bits of the first byte that are protected.
fn first_bits(first: u8) -> u8 {
    if first & 0x80 != 0 { 0x0f } else { 0x1f }
}

fn xor(bytes: &mut [u8], mask: &[u8]) {
    for (b, m) in bytes.iter_mut().zip(mask) {
        *b ^= m;
    }
}

impl HeaderKey for Header {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        // A 1-RTT packet ahead of the client's Finished: quinn drops short
        // packets during the handshake, whatever they say.
        let Some(mask) = self.mask(pn_offset, packet) else {
            return;
        };
        packet[0] ^= mask[0] & first_bits(packet[0]);
        let len = usize::from(packet[0] & 3) + 1;
        xor(&mut packet[pn_offset..pn_offset + len], &mask[1..]);
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let mask = self
            .mask(pn_offset, packet)
            .expect("our own secret is known and the packet holds a sample");
        let len = usize::from(packet[0] & 3) + 1;
        packet[0] ^= mask[0] & first_bits(packet[0]);
        xor(&mut packet[pn_offset..pn_offset + len], &mask[1..]);
    }

    fn sample_size(&self) -> usize {
        self.suite.header().sample_len()
    }
}

/// Packet protection with a secret after `updates` key updates.
struct Packet {
    suite: Suite,
    secret: Secret,
    updates: u32,
    key: OnceLock<(aead::LessSafeKey, [u8; aead::NONCE_LEN])>,
}

impl Packet {
    fn new(suite: Suite, secret: &Secret, updates: u32) -> Self {
        Self {
            suite,
            secret: Arc::clone(secret),
            updates,
            key: OnceLock::new(),
        }
    }

    /// The key and the nonce of packet `n`; None before the secret is
    /// known.
    fn key(&self, n: u64) -> Option<(&aead::LessSafeKey, aead::Nonce)> {
        let secret = self.secret.get()?;
        let (key, iv) = self.key.get_or_init(|| {
            let mut secret = secret.to_vec();
            for _ in 0..self.updates {
                let mut next = vec![0; secret.len()];
                self.suite.expand(&secret, "quic ku", &mut next);
                secret = next;
            }
            let alg = self.suite.aead();
            let mut k = [0u8; 32];
            let k = &mut k[..alg.key_len()];
            self.suite.expand(&secret, "quic key", k);
            let mut iv = [0u8; aead::NONCE_LEN];
            self.suite.expand(&secret, "quic iv", &mut iv);
            let k = aead::UnboundKey::new(alg, k).expect("the key has the algorithm's length");
            (aead::LessSafeKey::new(k), iv)
        });
        let mut nonce = *iv;
        xor(&mut nonce[4..], &n.to_be_bytes());
        Some((key, aead::Nonce::assume_unique_for_key(nonce)))
    }
}

impl PacketKey for Packet {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, rest) = buf.split_at_mut(header_len);
        let (payload, tag_to) = rest.split_at_mut(rest.len() - self.tag_len());
        let (key, nonce) = self.key(packet).expect("our own secret is known");
        let tag = key
            .seal_in_place_separate_tag(nonce, aead::Aad::from(&*header), payload)
            .expect("a packet is far below the AEAD's limit");
        tag_to.copy_from_slice(tag.as_ref());
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let (key, nonce) = self.key(packet).ok_or(CryptoError)?;
        let len = key
            .open_in_place(nonce, aead::Aad::from(header), payload.as_mut())
            .map_err(|_| CryptoError)?
            .len();
        payload.truncate(len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.suite.aead().tag_len()
    }

    // RFC 9001 6.6.
    fn confidentiality_limit(&self) -> u64 {
        match self.suite {
            Suite::ChaCha20 => u64::MAX,
            _ => 1 << 23,
        }
    }

    fn integrity_limit(&self) -> u64 {
        match self.suite {
            Suite::ChaCha20 => 1 << 36,
            _ => 1 << 52,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 9001 A.5: a ChaCha20-Poly1305 short header packet.
    #[test]
    fn protects_the_rfc_9001_packet() {
        let secret: Secret = Arc::new(OnceLock::from(
            unhex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")
                .into_boxed_slice(),
        ));
        let (header, packet) = (
            Header::new(Suite::ChaCha20, &secret),
            Packet::new(Suite::ChaCha20, &secret, 0),
        );
        let plain = unhex("4200bff401");
        let mut buf = plain.clone();
        buf.extend_from_slice(&[0; 16]);
        packet.encrypt(654_360_564, &mut buf, 4);
        header.encrypt(1, &mut buf);
        assert_eq!(buf, unhex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb"));

        header.decrypt(1, &mut buf);
        assert_eq!(buf[..4], plain[..4]);
        let mut payload = BytesMut::from(&buf[4..]);
        packet
            .decrypt(654_360_564, &plain[..4], &mut payload)
            .unwrap();
        assert_eq!(payload[..], [1]);
        // The next key phase is another key.
        let next = Packet::new(Suite::ChaCha20, &secret, 1);
        let mut payload = BytesMut::from(&buf[4..]);
        assert!(
            next.decrypt(654_360_564, &plain[..4], &mut payload)
                .is_err()
        );
    }

    #[test]
    fn keys_wait_for_their_secret() {
        let secret = Secret::default();
        let key = Packet::new(Suite::Aes128, &secret, 0);
        let mut p = BytesMut::from(&[0u8; 32][..]);
        assert!(key.decrypt(0, b"", &mut p).is_err());
        let mut b = [0x40u8; 40];
        Header::new(Suite::Aes128, &secret).decrypt(1, &mut b);
        assert_eq!(b, [0x40; 40]);
        secret.set(vec![1; 32].into()).unwrap();
        let mut b = [0u8; 20];
        key.encrypt(0, &mut b, 0);
        let mut p = BytesMut::from(&b[..]);
        key.decrypt(0, b"", &mut p).unwrap();
        assert_eq!(p[..], [0; 4]);
    }
}
