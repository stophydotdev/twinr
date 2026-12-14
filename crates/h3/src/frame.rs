//! The QUIC frames of the client's first flight (RFC 9000 section 19).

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
                varint::put_len(offset, out);
                varint::put_len(len, out);
                out.extend(hello.get(offset..offset + len).unwrap_or_default());
            }
        }
    }
}

/// The bytes a CRYPTO frame adds around its data: Chrome's `GetMinCryptoFrameSize`.
pub(crate) fn crypto_overhead(offset: usize, len: usize) -> usize {
    let vlen = |value: usize| varint::len(crate::widen(value)).unwrap_or(8);
    1 + vlen(offset) + vlen(len)
}
