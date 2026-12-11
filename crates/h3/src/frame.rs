//! The QUIC frames of the handshake flights (RFC 9000 section 19).

use crate::varint;

/// A frame a client puts in its first flight, CRYPTO data given by range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FlightFrame {
    /// This many PADDING bytes.
    Padding(usize),
    /// A PING frame.
    Ping,
    /// A CRYPTO frame carrying this many ClientHello bytes from `offset`.
    Crypto { offset: usize, len: usize },
}

impl FlightFrame {
    pub(crate) fn size(self) -> usize {
        match self {
            Self::Padding(len) => len,
            Self::Ping => 1,
            Self::Crypto { offset, len } => crypto_overhead(offset, len) + len,
        }
    }

    pub(crate) fn write(self, hello: &[u8], out: &mut Vec<u8>) {
        match self {
            Self::Padding(len) => out.resize(out.len() + len, 0),
            Self::Ping => out.push(0x01),
            Self::Crypto { offset, len } => {
                out.push(0x06);
                varint::put(as_u64(offset), out).ok();
                varint::put(as_u64(len), out).ok();
                out.extend(hello.get(offset..offset + len).unwrap_or_default());
            }
        }
    }
}

/// The bytes a CRYPTO frame adds around its data: Chrome's `GetMinCryptoFrameSize`.
pub(crate) fn crypto_overhead(offset: usize, len: usize) -> usize {
    let vlen = |value: usize| varint::len(as_u64(value)).unwrap_or(8);
    1 + vlen(offset) + vlen(len)
}

fn as_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

/// A frame read from an Initial or Handshake packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    /// This many consecutive PADDING bytes.
    Padding(usize),
    /// A PING frame.
    Ping,
    /// An ACK frame: the largest packet number acknowledged.
    Ack {
        /// The largest packet number acknowledged.
        largest: u64,
    },
    /// A CRYPTO frame.
    Crypto {
        /// Where `data` starts in the handshake stream.
        offset: u64,
        /// The handshake bytes.
        data: &'a [u8],
    },
    /// A `CONNECTION_CLOSE` frame (type 0x1c) with its error code.
    ConnectionClose {
        /// The transport error code.
        code: u64,
    },
}

/// The frames in a decrypted Initial or Handshake payload, or `None` if a frame is malformed or
/// of a type those packets may not carry.
#[must_use]
pub fn read_frames(payload: &[u8]) -> Option<Vec<Frame<'_>>> {
    let mut input = payload;
    let mut frames = Vec::new();
    while !input.is_empty() {
        let before = input.len();
        let kind = varint::take(&mut input)?;
        if varint::len(kind) != Some(before - input.len()) {
            return None;
        }
        frames.push(match kind {
            0x00 => {
                let zeros = input.iter().take_while(|&&byte| byte == 0).count();
                input = input.get(zeros..)?;
                Frame::Padding(zeros + 1)
            }
            0x01 => Frame::Ping,
            0x02 | 0x03 => read_ack(&mut input, kind == 0x03)?,
            0x06 => {
                let offset = varint::take(&mut input)?;
                let len = varint::take(&mut input)?;
                offset.checked_add(len).filter(|end| *end <= varint::MAX)?;
                let (data, rest) = input.split_at_checked(usize::try_from(len).ok()?)?;
                input = rest;
                Frame::Crypto { offset, data }
            }
            0x1c => {
                let code = varint::take(&mut input)?;
                varint::take(&mut input)?;
                let reason_len = usize::try_from(varint::take(&mut input)?).ok()?;
                input = input.get(reason_len..)?;
                Frame::ConnectionClose { code }
            }
            _ => return None,
        });
    }
    Some(frames)
}

/// An ACK frame, refused when a range reaches below packet number 0.
fn read_ack<'a>(input: &mut &[u8], with_ecn: bool) -> Option<Frame<'a>> {
    let largest = varint::take(input)?;
    varint::take(input)?;
    let ranges = varint::take(input)?;
    let mut smallest = largest.checked_sub(varint::take(input)?)?;
    for _ in 0..ranges {
        let gap = varint::take(input)?;
        let len = varint::take(input)?;
        smallest = smallest
            .checked_sub(gap)?
            .checked_sub(2)?
            .checked_sub(len)?;
    }
    if with_ecn {
        for _ in 0..3 {
            varint::take(input)?;
        }
    }
    Some(Frame::Ack { largest })
}
