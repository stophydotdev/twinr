//! Initial packets (RFC 9001 section 5): keys derived from the client's first destination
//! connection ID, AEAD and header protection, and the long header around them.

use boring::aead::{AeadCtx, Algorithm};
use boring::error::ErrorStack;
use boring::hash::MessageDigest;
use boring::hkdf::HkdfSuite;
use boring::symm::{Cipher, Crypter, Mode};

use crate::varint;

mod open;

pub use open::OpenError;

/// RFC 9001 section 5.2: the salt for QUIC version 1.
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const TAG_LEN: usize = 16;
const SAMPLE_LEN: usize = 16;
const LENGTH_FIELD_LEN: usize = 2;
/// RFC 9001 section 5.4.2: packet number and payload together hold at least 4 bytes, so the
/// header protection sample, 4 bytes past the packet number's start, has 16 bytes to take.
const MIN_SAMPLED_LEN: usize = 4;

/// One direction's Initial keys.
#[derive(Clone, Debug)]
pub struct InitialKeys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

impl InitialKeys {
    /// The client's and the server's keys for a connection whose client picked `dcid`.
    ///
    /// # Errors
    ///
    /// BoringSSL's error stack if HKDF fails, which it only does when memory runs out.
    pub fn derive(dcid: &[u8]) -> Result<(Self, Self), ErrorStack> {
        let hkdf = HkdfSuite::new(MessageDigest::sha256());
        let (client, server) = secrets(dcid)?;
        let side = |secret: [u8; 32]| -> Result<Self, ErrorStack> {
            let mut keys = Self {
                key: [0; 16],
                iv: [0; 12],
                hp: [0; 16],
            };
            expand_label(hkdf, &secret, b"quic key", &mut keys.key)?;
            expand_label(hkdf, &secret, b"quic iv", &mut keys.iv)?;
            expand_label(hkdf, &secret, b"quic hp", &mut keys.hp)?;
            Ok(keys)
        };
        Ok((side(client)?, side(server)?))
    }

    fn nonce(&self, packet_number: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        let number = packet_number.to_be_bytes();
        for (byte, mask) in nonce.iter_mut().skip(4).zip(number) {
            *byte ^= mask;
        }
        nonce
    }

    fn mask(&self, sample: &[u8]) -> Result<[u8; 5], ErrorStack> {
        let mut crypter = Crypter::new(Cipher::aes_128_ecb(), Mode::Encrypt, &self.hp, None)?;
        crypter.pad(false);
        let mut block = [0; 2 * SAMPLE_LEN];
        crypter.update(sample, &mut block)?;
        let mut mask = [0; 5];
        mask.copy_from_slice(block.get(..5).unwrap_or(&[0; 5]));
        Ok(mask)
    }
}

/// The client's and the server's Initial secrets for a connection whose client picked `dcid`.
pub(crate) fn secrets(dcid: &[u8]) -> Result<([u8; 32], [u8; 32]), ErrorStack> {
    let hkdf = HkdfSuite::new(MessageDigest::sha256());
    let initial = hkdf.extract(&SALT_V1, dcid)?;
    let mut client = [0; 32];
    let mut server = [0; 32];
    expand_label(hkdf, &initial, b"client in", &mut client)?;
    expand_label(hkdf, &initial, b"server in", &mut server)?;
    Ok((client, server))
}

/// HKDF-Expand-Label from TLS 1.3 (RFC 8446 section 7.1) with an empty context.
pub(crate) fn expand_label(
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

/// An Initial packet's fields before protection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitialPacket {
    /// The QUIC version.
    pub version: u32,
    /// The destination connection ID.
    pub dcid: Vec<u8>,
    /// The source connection ID.
    pub scid: Vec<u8>,
    /// The token, empty for a client that got no Retry.
    pub token: Vec<u8>,
    /// The full packet number.
    pub packet_number: u64,
    /// Bytes the packet number takes on the wire, 1 to 4.
    pub packet_number_len: usize,
    /// The frames.
    pub payload: Vec<u8>,
}

impl InitialPacket {
    /// Bytes of header, packet number included, with a two-byte Length field.
    #[must_use]
    pub fn header_len(&self) -> usize {
        let token_len = u64::try_from(self.token.len()).unwrap_or(u64::MAX);
        let token_len_len = varint::len(token_len).unwrap_or(8);
        1 + 4
            + 1
            + self.dcid.len()
            + 1
            + self.scid.len()
            + token_len_len
            + self.token.len()
            + LENGTH_FIELD_LEN
            + self.packet_number_len
    }

    /// The protected packet: header, encrypted payload and tag. A payload too short for header
    /// protection to sample gets PADDING.
    ///
    /// # Errors
    ///
    /// BoringSSL's error stack if encryption fails, which it only does when memory runs out.
    pub fn seal(&self, keys: &InitialKeys) -> Result<Vec<u8>, ErrorStack> {
        let number_len = self.packet_number_len.clamp(1, 4);
        let mut payload = self.payload.clone();
        payload.resize(payload.len().max(MIN_SAMPLED_LEN - number_len), 0);
        let length = u64::try_from(number_len + payload.len() + TAG_LEN).unwrap_or(u64::MAX);
        let mut packet = vec![0xc0 | u8::try_from(number_len - 1).unwrap_or(3)];
        packet.extend(self.version.to_be_bytes());
        for id in [&self.dcid, &self.scid] {
            packet.push(u8::try_from(id.len()).unwrap_or(u8::MAX));
            packet.extend(id);
        }
        let token_len = u64::try_from(self.token.len()).unwrap_or(u64::MAX);
        varint::put(token_len, &mut packet).ok();
        packet.extend(&self.token);
        if length < 0x4000 {
            packet.extend((0x4000 | u16::try_from(length).unwrap_or(0)).to_be_bytes());
        } else {
            varint::put(length, &mut packet).ok();
        }
        let number_offset = packet.len();
        packet.extend(
            self.packet_number
                .to_be_bytes()
                .get(8 - number_len..)
                .unwrap_or_default(),
        );
        let header_len = packet.len();
        let mut ciphertext = payload;
        let mut tag = [0; TAG_LEN];
        let mut aead = AeadCtx::new_default_tag(&Algorithm::aes_128_gcm(), &keys.key)?;
        let nonce = keys.nonce(self.packet_number);
        aead.seal_in_place_mut(&nonce, &mut ciphertext, &mut tag, &packet)?;
        packet.extend(ciphertext);
        packet.extend(tag);
        let sample_at = number_offset + 4;
        let sample = packet
            .get(sample_at..sample_at + SAMPLE_LEN)
            .unwrap_or_default();
        let mask = keys.mask(sample)?;
        protect(&mut packet, number_offset, header_len, mask);
        Ok(packet)
    }
}

/// XORs the header protection `mask` into the first byte's low four bits and the packet number.
fn protect(packet: &mut [u8], number_offset: usize, header_len: usize, mask: [u8; 5]) {
    if let Some(first) = packet.first_mut() {
        *first ^= mask[0] & 0x0f;
    }
    let number = packet
        .get_mut(number_offset..header_len)
        .unwrap_or_default();
    for (byte, bits) in number.iter_mut().zip(mask.iter().skip(1)) {
        *byte ^= bits;
    }
}
