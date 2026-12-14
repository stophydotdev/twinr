//! Packet headers (RFC 9000 section 17) and their protection (RFC 9001 section 5.4).

use std::ops::Range;

use boring::aead::{AeadCtx, Algorithm};

use crate::quic::keys::{CryptoError, Keys, SAMPLE_LEN, TAG_LEN};
use crate::varint;

/// RFC 9001 section 5.8: the Retry integrity key and nonce for QUIC version 1.
const RETRY_KEY: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_NONCE: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];
/// RFC 9000 section 17.2: QUIC version 1 connection IDs hold at most 20 bytes.
pub(crate) const MAX_CID_LEN: u8 = 20;

/// The kind of packet a header starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
    VersionNegotiation,
    Short,
}

/// A packet's header fields as ranges of its datagram.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) kind: Kind,
    pub(crate) scid: Range<usize>,
    pub(crate) token: Range<usize>,
    /// Where the protected packet number starts.
    pub(crate) number_at: usize,
    /// Where the packet ends: the next coalesced packet starts here.
    pub(crate) end: usize,
}

/// A read position in a datagram.
struct Cursor<'a> {
    datagram: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn bytes(&mut self, len: usize) -> Option<Range<usize>> {
        let end = self
            .at
            .checked_add(len)
            .filter(|end| *end <= self.datagram.len())?;
        let range = self.at..end;
        self.at = end;
        Some(range)
    }

    fn connection_id(&mut self) -> Option<Range<usize>> {
        let len = usize::from(*self.datagram.get(self.bytes(1)?.start)?);
        (len <= usize::from(MAX_CID_LEN)).then_some(())?;
        self.bytes(len)
    }

    fn varint(&mut self) -> Option<usize> {
        let mut rest = self.datagram.get(self.at..)?;
        let before = rest.len();
        let value = varint::take(&mut rest)?;
        self.at += before - rest.len();
        usize::try_from(value).ok()
    }
}

/// The header of the packet at `at` in `datagram`, whose short-header destination connection
/// ID takes `local_cid_len` bytes, or `None` if it is cut short or malformed.
pub(crate) fn parse(datagram: &[u8], at: usize, local_cid_len: usize) -> Option<Header> {
    let first = *datagram.get(at)?;
    let end = datagram.len();
    if first & 0x80 == 0 {
        let number_at = at + 1 + local_cid_len;
        (number_at < end).then_some(())?;
        let (kind, scid, token) = (Kind::Short, 0..0, 0..0);
        return Some(Header {
            kind,
            scid,
            token,
            number_at,
            end,
        });
    }
    let mut cursor = Cursor {
        datagram,
        at: at + 1,
    };
    let version = datagram.get(cursor.bytes(4)?)?;
    cursor.connection_id()?;
    let scid = cursor.connection_id()?;
    if version == [0; 4] {
        let (kind, token, number_at) = (Kind::VersionNegotiation, 0..0, end);
        return Some(Header {
            kind,
            scid,
            token,
            number_at,
            end,
        });
    }
    if version != [0, 0, 0, 1] || first & 0x40 == 0 {
        return None;
    }
    let kind = match first >> 4 & 3 {
        0 => Kind::Initial,
        1 => Kind::ZeroRtt,
        2 => Kind::Handshake,
        _ => Kind::Retry,
    };
    if kind == Kind::Retry {
        let token = cursor.at
            ..end
                .checked_sub(TAG_LEN)
                .filter(|tag_at| *tag_at > cursor.at)?;
        return Some(Header {
            kind,
            scid,
            token,
            number_at: end,
            end,
        });
    }
    let token = if kind == Kind::Initial {
        let len = cursor.varint()?;
        cursor.bytes(len)?
    } else {
        0..0
    };
    let length = cursor.varint()?;
    let number_at = cursor.at;
    let end = number_at
        .checked_add(length)
        .filter(|packet_end| *packet_end <= end)?;
    Some(Header {
        kind,
        scid,
        token,
        number_at,
        end,
    })
}

/// Whether the Retry `packet`, tag included, carries the integrity tag for a connection whose
/// first Initial went to `original_dcid` (RFC 9001 section 5.8).
pub(crate) fn retry_is_authentic(packet: &[u8], original_dcid: &[u8]) -> bool {
    let Some(tag_at) = packet.len().checked_sub(TAG_LEN) else {
        return false;
    };
    let (body, tag) = packet.split_at(tag_at);
    let mut pseudo = Vec::with_capacity(1 + original_dcid.len() + body.len());
    pseudo.push(u8::try_from(original_dcid.len()).unwrap_or(u8::MAX));
    pseudo.extend_from_slice(original_dcid);
    pseudo.extend_from_slice(body);
    let Ok(mut aead) = AeadCtx::new_default_tag(&Algorithm::aes_128_gcm(), &RETRY_KEY) else {
        return false;
    };
    aead.open_in_place_mut(&RETRY_NONCE, &mut [], tag, &pseudo)
        .is_ok()
}

/// Removes header protection from `packet`, whose number starts at `number_at`, with `largest`
/// the largest number received in its space: its full number, where its payload starts, and
/// its unprotected first byte.
pub(crate) fn unprotect(
    packet: &mut [u8],
    number_at: usize,
    keys: &Keys,
    largest: Option<u64>,
) -> Result<(u64, usize, u8), CryptoError> {
    let sample_at = number_at + 4;
    let sample = packet
        .get(sample_at..sample_at + SAMPLE_LEN)
        .ok_or(CryptoError)?;
    let mask = keys.mask(sample)?;
    let first = packet.first_mut().ok_or(CryptoError)?;
    *first ^= mask[0] & if *first & 0x80 != 0 { 0x0f } else { 0x1f };
    let first = *first;
    let number_len = usize::from(first & 0x03) + 1;
    let bytes = packet
        .get_mut(number_at..number_at + number_len)
        .ok_or(CryptoError)?;
    let mut truncated = 0;
    for (byte, bits) in bytes.iter_mut().zip(&mask[1..]) {
        *byte ^= bits;
        truncated = truncated << 8 | u64::from(*byte);
    }
    let number = full_number(truncated, number_len, largest);
    Ok((number, number_at + number_len, first))
}

/// RFC 9000 Appendix A.3: the packet number closest to the next one expected.
pub(crate) fn full_number(truncated: u64, len: usize, largest: Option<u64>) -> u64 {
    let expected = largest.map_or(0, |largest| largest + 1);
    let window = 1_u64 << (8 * len);
    let half = window / 2;
    let candidate = (expected & !(window - 1)) | truncated;
    if candidate + half <= expected && candidate < (1 << 62) - window {
        candidate + window
    } else if candidate > expected + half && candidate >= window {
        candidate - window
    } else {
        candidate
    }
}

/// Bytes the packet number takes: enough for the peer to recover it with `largest_acked`
/// known, at least `least` (RFC 9000 Appendix A.2).
pub(crate) fn number_len(number: u64, largest_acked: Option<u64>, least: usize) -> usize {
    let unacked = largest_acked.map_or(number + 1, |acked| number.saturating_sub(acked));
    let bits = 64 - (2 * unacked).leading_zeros();
    usize::try_from(bits.div_ceil(8))
        .unwrap_or(4)
        .clamp(least.clamp(1, 4), 4)
}

/// A packet to protect: its header up to and including the packet number, and its payload.
pub(crate) struct Plain {
    pub(crate) header: Vec<u8>,
    pub(crate) number: u64,
    pub(crate) number_len: usize,
    pub(crate) payload: Vec<u8>,
}

/// Appends the protected packet to `out`. A long header's Length field must be the last two
/// bytes before the packet number; it is filled in here, and grows past two bytes only for a
/// packet of 16 KiB or more.
pub(crate) fn seal(
    mut plain: Plain,
    keys: &mut Keys,
    out: &mut Vec<u8>,
) -> Result<(), CryptoError> {
    let min_payload = 4_usize.saturating_sub(plain.number_len);
    if plain.payload.len() < min_payload {
        plain.payload.resize(min_payload, 0);
    }
    let mut number_at = plain.header.len() - plain.number_len;
    if plain.header.first().is_some_and(|first| first & 0x80 != 0) {
        let field = length_field(plain.number_len + plain.payload.len() + TAG_LEN);
        let at = number_at.checked_sub(2).ok_or(CryptoError)?;
        plain.header.splice(at..number_at, field.iter().copied());
        number_at = at + field.len();
    }
    keys.seal(plain.number, &plain.header, &mut plain.payload)?;
    let start = out.len();
    out.extend(&plain.header);
    out.extend(&plain.payload);
    let packet = out.get_mut(start..).ok_or(CryptoError)?;
    let sample_at = number_at + 4;
    let mask = keys.mask(
        packet
            .get(sample_at..sample_at + SAMPLE_LEN)
            .ok_or(CryptoError)?,
    )?;
    if let Some(first) = packet.first_mut() {
        *first ^= mask[0] & if *first & 0x80 != 0 { 0x0f } else { 0x1f };
    }
    let number = packet
        .get_mut(number_at..number_at + plain.number_len)
        .ok_or(CryptoError)?;
    for (byte, bits) in number.iter_mut().zip(&mask[1..]) {
        *byte ^= bits;
    }
    Ok(())
}

/// A long header's Length field: two bytes, as Chrome writes it, unless `length` needs more.
fn length_field(length: usize) -> Vec<u8> {
    let mut field = Vec::new();
    if let Ok(short) = u16::try_from(length)
        && short < 0x4000
    {
        field.extend((0x4000 | short).to_be_bytes());
    } else {
        varint::put_len(length, &mut field);
    }
    field
}

#[cfg(test)]
mod tests;
