use std::fmt;

use boring::aead::{AeadCtx, Algorithm};

use super::{InitialKeys, InitialPacket, SAMPLE_LEN, TAG_LEN, protect};
use crate::varint;

/// Why a datagram did not open as an Initial packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// It is not a long header Initial packet, or its header is cut short.
    NotInitial,
    /// The keys do not open it: another connection, or tampered with.
    Undecryptable,
    /// It opened, but its reserved header bits are set: a `PROTOCOL_VIOLATION` (RFC 9000
    /// section 17.2).
    ReservedBits,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotInitial => "not an Initial packet",
            Self::Undecryptable => "Initial packet does not decrypt",
            Self::ReservedBits => "Initial packet sets its reserved bits",
        })
    }
}

impl std::error::Error for OpenError {}

impl InitialPacket {
    /// Opens the Initial packet at the front of `datagram`, and returns it with the bytes that
    /// follow it, which may hold coalesced packets. `largest` is the largest packet number
    /// opened so far in this space, which recovers the full packet number.
    ///
    /// # Errors
    ///
    /// [`OpenError`] if the front of `datagram` is no Initial packet these keys open.
    pub fn open<'a>(
        datagram: &'a [u8],
        keys: &InitialKeys,
        largest: Option<u64>,
    ) -> Result<(Self, &'a [u8]), OpenError> {
        let header = Header::read(datagram).ok_or(OpenError::NotInitial)?;
        let end = (header.number_offset)
            .checked_add(header.length)
            .ok_or(OpenError::NotInitial)?;
        let mut packet = datagram.get(..end).ok_or(OpenError::NotInitial)?.to_vec();
        let rest = datagram.get(end..).unwrap_or_default();
        let sample_at = header.number_offset + 4;
        let sample = packet.get(sample_at..sample_at + SAMPLE_LEN);
        let mask = keys.mask(sample.ok_or(OpenError::NotInitial)?);
        let mask = mask.map_err(|_| OpenError::Undecryptable)?;
        let first = packet.first().ok_or(OpenError::NotInitial)? ^ (mask[0] & 0x0f);
        let number_len = usize::from(first & 0x03) + 1;
        let header_len = header.number_offset + number_len;
        protect(&mut packet, header.number_offset, header_len, mask);
        let truncated = (packet
            .get(header.number_offset..header_len)
            .unwrap_or_default())
        .iter()
        .fold(0, |number, byte| number << 8 | u64::from(*byte));
        let packet_number = full_packet_number(truncated, number_len, largest);
        let tag_at = end.checked_sub(TAG_LEN).filter(|&at| at >= header_len);
        let tag_at = tag_at.ok_or(OpenError::NotInitial)?;
        let (protected_header, sealed) = packet.split_at_mut(header_len);
        let (payload, tag) = sealed.split_at_mut(tag_at - header_len);
        let mut aead = AeadCtx::new_default_tag(&Algorithm::aes_128_gcm(), &keys.key)
            .map_err(|_| OpenError::Undecryptable)?;
        let nonce = keys.nonce(packet_number);
        aead.open_in_place_mut(&nonce, payload, tag, protected_header)
            .map_err(|_| OpenError::Undecryptable)?;
        if first & 0x0c != 0 {
            return Err(OpenError::ReservedBits);
        }
        let opened = Self {
            version: header.version,
            dcid: header.dcid.to_vec(),
            scid: header.scid.to_vec(),
            token: header.token.to_vec(),
            packet_number,
            packet_number_len: number_len,
            payload: payload.to_vec(),
        };
        Ok((opened, rest))
    }
}

/// RFC 9000 section 17.2: QUIC version 1 connection IDs hold at most 20 bytes.
const MAX_CID_LEN: usize = 20;

struct Header<'a> {
    version: u32,
    dcid: &'a [u8],
    scid: &'a [u8],
    token: &'a [u8],
    number_offset: usize,
    length: usize,
}

impl<'a> Header<'a> {
    fn read(datagram: &'a [u8]) -> Option<Self> {
        let (&first, mut input) = datagram.split_first()?;
        if first & 0xf0 != 0xc0 {
            return None;
        }
        let (version, after_version) = input.split_first_chunk::<4>()?;
        input = after_version;
        let mut id = || {
            let (&len, after_len) = input.split_first()?;
            let len = usize::from(len);
            let (id, after_id) = after_len
                .split_at_checked(len)
                .filter(|_| len <= MAX_CID_LEN)?;
            input = after_id;
            Some(id)
        };
        let (dcid, scid) = (id()?, id()?);
        let token_len = usize::try_from(varint::take(&mut input)?).ok()?;
        let (token, after_token) = input.split_at_checked(token_len)?;
        input = after_token;
        let length = usize::try_from(varint::take(&mut input)?).ok()?;
        Some(Self {
            version: u32::from_be_bytes(*version),
            dcid,
            scid,
            token,
            number_offset: datagram.len() - input.len(),
            length,
        })
    }
}

/// RFC 9000 Appendix A.3: the packet number closest to the next one expected.
fn full_packet_number(truncated: u64, len: usize, largest: Option<u64>) -> u64 {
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
