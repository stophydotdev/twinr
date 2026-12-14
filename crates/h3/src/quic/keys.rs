//! Packet protection for any level (RFC 9001 section 5): AEAD and header protection keys from a
//! traffic secret, for the cipher suite TLS negotiated.

use boring::aead::{AeadCtx, Algorithm};
use boring::error::ErrorStack;
use boring::hash::MessageDigest;
use boring::hkdf::HkdfSuite;
use boring::symm::{Cipher, Crypter, Mode};
use twinr_tls::ffi::chacha20_mask;

/// RFC 9001 section 5.2: the salt for QUIC version 1.
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
/// The cipher suite Initial packets use: `TLS_AES_128_GCM_SHA256`.
const INITIAL_CIPHER: u16 = 0x1301;
pub(crate) const TAG_LEN: usize = 16;
pub(crate) const SAMPLE_LEN: usize = 16;

/// Why a packet could not be protected or opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CryptoError;

impl From<ErrorStack> for CryptoError {
    fn from(_: ErrorStack) -> Self {
        Self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Suite {
    Aes128,
    Aes256,
    ChaCha,
}

impl Suite {
    const fn of(cipher: u16) -> Option<Self> {
        match cipher {
            0x1301 => Some(Self::Aes128),
            0x1302 => Some(Self::Aes256),
            0x1303 => Some(Self::ChaCha),
            _ => None,
        }
    }

    fn digest(self) -> MessageDigest {
        if self == Self::Aes256 {
            MessageDigest::sha384()
        } else {
            MessageDigest::sha256()
        }
    }

    fn aead(self) -> Algorithm {
        match self {
            Self::Aes128 => Algorithm::aes_128_gcm(),
            Self::Aes256 => Algorithm::aes_256_gcm(),
            Self::ChaCha => Algorithm::chacha20_poly1305(),
        }
    }

    const fn key_len(self) -> usize {
        if matches!(self, Self::Aes128) { 16 } else { 32 }
    }
}

/// One direction's keys at one level.
pub(crate) struct Keys {
    suite: Suite,
    secret: Vec<u8>,
    aead: AeadCtx,
    iv: [u8; 12],
    hp: Vec<u8>,
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Keys({:?})", self.suite)
    }
}

impl Keys {
    /// Keys for `secret` under TLS cipher suite `cipher`.
    pub(crate) fn new(cipher: u16, secret: &[u8]) -> Result<Self, CryptoError> {
        let suite = Suite::of(cipher).ok_or(CryptoError)?;
        let hkdf = HkdfSuite::new(suite.digest());
        let mut key = vec![0; suite.key_len()];
        let mut iv = [0; 12];
        let mut hp = vec![0; suite.key_len()];
        expand_label(hkdf, secret, b"quic key", &mut key)?;
        expand_label(hkdf, secret, b"quic iv", &mut iv)?;
        expand_label(hkdf, secret, b"quic hp", &mut hp)?;
        Ok(Self {
            suite,
            secret: secret.to_vec(),
            aead: AeadCtx::new_default_tag(&suite.aead(), &key)?,
            iv,
            hp,
        })
    }

    /// The client's and the server's Initial keys for a connection whose client picked `dcid`
    /// (RFC 9001 section 5.2).
    pub(crate) fn initial(dcid: &[u8]) -> Result<(Self, Self), CryptoError> {
        let hkdf = HkdfSuite::new(MessageDigest::sha256());
        let initial = hkdf.extract(&SALT_V1, dcid)?;
        let mut client = [0; 32];
        let mut server = [0; 32];
        expand_label(hkdf, &initial, b"client in", &mut client)?;
        expand_label(hkdf, &initial, b"server in", &mut server)?;
        Ok((
            Self::new(INITIAL_CIPHER, &client)?,
            Self::new(INITIAL_CIPHER, &server)?,
        ))
    }

    /// The keys after a key update (RFC 9001 section 6.1): a new secret, the same header
    /// protection key.
    pub(crate) fn next(&self) -> Result<Self, CryptoError> {
        let hkdf = HkdfSuite::new(self.suite.digest());
        let mut secret = vec![0; self.secret.len()];
        expand_label(hkdf, &self.secret, b"quic ku", &mut secret)?;
        let mut next = Self::new(self.cipher(), &secret)?;
        next.hp.clone_from(&self.hp);
        Ok(next)
    }

    const fn cipher(&self) -> u16 {
        match self.suite {
            Suite::Aes128 => 0x1301,
            Suite::Aes256 => 0x1302,
            Suite::ChaCha => 0x1303,
        }
    }

    fn nonce(&self, packet_number: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        for (byte, mask) in nonce.iter_mut().skip(4).zip(packet_number.to_be_bytes()) {
            *byte ^= mask;
        }
        nonce
    }

    /// Encrypts `payload` in place and appends the tag, with `header` as associated data.
    pub(crate) fn seal(
        &mut self,
        packet_number: u64,
        header: &[u8],
        payload: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        let mut tag = [0; TAG_LEN];
        let nonce = self.nonce(packet_number);
        self.aead
            .seal_in_place_mut(&nonce, payload, &mut tag, header)?;
        payload.extend(tag);
        Ok(())
    }

    /// Decrypts `sealed`, payload then tag, in place; the plaintext is its front part.
    pub(crate) fn open(
        &mut self,
        packet_number: u64,
        header: &[u8],
        sealed: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let len = sealed.len().checked_sub(TAG_LEN).ok_or(CryptoError)?;
        let (payload, tag) = sealed.split_at_mut(len);
        let nonce = self.nonce(packet_number);
        self.aead.open_in_place_mut(&nonce, payload, tag, header)?;
        Ok(len)
    }

    /// The header protection mask for `sample`.
    pub(crate) fn mask(&self, sample: &[u8]) -> Result<[u8; 5], CryptoError> {
        let sample: &[u8; SAMPLE_LEN] = sample.try_into().map_err(|_| CryptoError)?;
        if self.suite == Suite::ChaCha {
            let key: &[u8; 32] = self.hp.as_slice().try_into().map_err(|_| CryptoError)?;
            return Ok(chacha20_mask(key, sample));
        }
        let cipher = if self.suite == Suite::Aes128 {
            Cipher::aes_128_ecb()
        } else {
            Cipher::aes_256_ecb()
        };
        let mut crypter = Crypter::new(cipher, Mode::Encrypt, &self.hp, None)?;
        crypter.pad(false);
        let mut block = [0; 2 * SAMPLE_LEN];
        crypter.update(sample, &mut block)?;
        let mut mask = [0; 5];
        mask.copy_from_slice(block.get(..5).ok_or(CryptoError)?);
        Ok(mask)
    }
}

/// HKDF-Expand-Label from TLS 1.3 (RFC 8446 section 7.1) with an empty context.
fn expand_label(
    hkdf: HkdfSuite,
    secret: &[u8],
    label: &[u8],
    out: &mut [u8],
) -> Result<(), ErrorStack> {
    let mut info = Vec::with_capacity(4 + 6 + label.len());
    info.extend(u16::try_from(out.len()).unwrap_or(u16::MAX).to_be_bytes());
    info.push(u8::try_from(6 + label.len()).unwrap_or(u8::MAX));
    info.extend(b"tls13 ");
    info.extend(label);
    info.push(0);
    hkdf.expand(secret, &info, out)
}

#[cfg(test)]
mod tests {
    use super::Keys;
    use crate::testing::{hex, unhex};

    #[test]
    fn rfc_9001_appendix_a_keys_and_a5_chacha_packet() {
        let (keys, _) = Keys::initial(&unhex("8394c8f03e515708")).unwrap();
        let mask = keys
            .mask(&unhex("d1b1c98dd7689fb8ec11d242b123dc9b"))
            .unwrap();
        assert_eq!(hex(&mask), "437b9aec36");
        let secret = unhex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
        let mut chacha = Keys::new(0x1303, &secret).unwrap();
        assert_eq!(
            hex(&chacha
                .mask(&unhex("5e5cd55c41f69080575d7999c25a5bfb"))
                .unwrap()),
            "aefefe7d03"
        );
        let header = unhex("4200bff4");
        let mut payload = vec![0x01];
        chacha.seal(654_360_564, &header, &mut payload).unwrap();
        assert_eq!(hex(&payload), "655e5cd55c41f69080575d7999c25a5bfb");
        let len = chacha.open(654_360_564, &header, &mut payload).unwrap();
        assert_eq!(payload[..len], [0x01]);
        let updated = chacha.next().unwrap();
        assert_eq!(updated.hp, chacha.hp);
    }
}
