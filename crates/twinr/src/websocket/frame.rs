use std::io;

use boring::rand::rand_bytes;
use bytes::{BufMut, BytesMut};

use super::error::WebSocketError;

/// The most payload one frame carries: Chrome splits a longer message at about this size.
const MAX_FRAME: usize = 128 * 1024;
const FINAL: u8 = 0x80;
const COMPRESSED: u8 = 0x40;
const MASKED: u8 = 0x80;

/// What Chrome tells a server that breaks a rule it has no other words for.
pub(super) const BROKEN: WebSocketError = WebSocketError::Protocol("WebSocket Protocol Error");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Opcode {
    Continuation,
    Text,
    Binary,
    Close,
    Ping,
    Pong,
}

impl Opcode {
    const ALL: [(u8, Self); 6] = [
        (0, Self::Continuation),
        (1, Self::Text),
        (2, Self::Binary),
        (8, Self::Close),
        (9, Self::Ping),
        (10, Self::Pong),
    ];

    fn code(self) -> u8 {
        let found = Self::ALL.iter().find(|(_, opcode)| *opcode == self);
        found.map_or(0, |(code, _)| *code)
    }

    const fn is_control(self) -> bool {
        matches!(self, Self::Close | Self::Ping | Self::Pong)
    }
}

/// A server's frame header, checked: `head` bytes, then `length` of payload.
#[derive(Clone, Copy, Debug)]
pub(super) struct Header {
    pub(super) last: bool,
    pub(super) compressed: bool,
    pub(super) opcode: Opcode,
    pub(super) head: usize,
    pub(super) length: u64,
}

impl Header {
    pub(super) const fn is_control(&self) -> bool {
        self.opcode.is_control()
    }

    /// The header at the start of `bytes`, or `None` until it is whole. `deflate` is whether
    /// `permessage-deflate` was agreed on, which gives the first reserved bit its meaning.
    pub(super) fn read(bytes: &[u8], deflate: bool) -> Result<Option<Self>, WebSocketError> {
        let Some((&[first, second], rest)) = bytes.split_first_chunk::<2>() else {
            return Ok(None);
        };
        let code = first & 0x0f;
        let opcode = Opcode::ALL.iter().find(|(known, _)| *known == code);
        let opcode = opcode.map(|(_, opcode)| *opcode);
        let compressed = first & COMPRESSED != 0;
        let compressible = deflate && opcode.is_some_and(|opcode| !opcode.is_control());
        if second & MASKED != 0 {
            return Err(WebSocketError::Protocol("Masked frame from server"));
        }
        if first & 0x30 != 0 || (compressed && !compressible) {
            return Err(WebSocketError::Protocol("Invalid reserved bit"));
        }
        let opcode = opcode.ok_or(WebSocketError::Protocol("Unknown opcode"))?;
        let last = first & FINAL != 0;
        let (extended, length) = match second {
            127 => (8, rest.first_chunk().map(|long| u64::from_be_bytes(*long))),
            126 => {
                let short = rest.first_chunk().map(|short| u16::from_be_bytes(*short));
                (2, short.map(u64::from))
            }
            short => (0, Some(u64::from(short))),
        };
        if opcode.is_control() && (!last || extended > 0)
            || compressed && opcode == Opcode::Continuation
        {
            return Err(BROKEN);
        }
        let Some(length) = length else {
            return Ok(None);
        };
        let shortest = match extended {
            8 => 1 << 16,
            2 => 126,
            _ => 0,
        };
        if length < shortest || length >> 63 != 0 {
            return Err(BROKEN);
        }
        Ok(Some(Self {
            last,
            compressed,
            opcode,
            head: 2 + extended,
            length,
        }))
    }
}

/// Appends a control frame, of at most 125 bytes of payload, to `out`.
pub(super) fn control(out: &mut BytesMut, opcode: Opcode, payload: &[u8]) -> io::Result<()> {
    frame(out, FINAL | opcode.code(), payload)
}

/// Appends a message to `out`, split as Chrome splits a long one.
pub(super) fn message(
    out: &mut BytesMut,
    opcode: Opcode,
    compressed: bool,
    payload: &[u8],
) -> io::Result<()> {
    let mut first = opcode.code() | if compressed { COMPRESSED } else { 0 };
    let mut left = payload;
    while let Some((piece, rest)) = left.split_at_checked(MAX_FRAME)
        && !rest.is_empty()
    {
        frame(out, first, piece)?;
        (first, left) = (Opcode::Continuation.code(), rest);
    }
    frame(out, first | FINAL, left)
}

/// Appends one frame, masked with a fresh key from BoringSSL's random generator so a page cannot
/// choose the bytes a proxy sees.
fn frame(out: &mut BytesMut, first: u8, payload: &[u8]) -> io::Result<()> {
    let mut mask = [0; 4];
    rand_bytes(&mut mask).map_err(io::Error::other)?;
    out.reserve(payload.len() + 14);
    out.put_u8(first);
    match (u8::try_from(payload.len()), u16::try_from(payload.len())) {
        (Ok(length @ ..=125), _) => out.put_u8(MASKED | length),
        (_, Ok(length)) => {
            out.put_u8(MASKED | 0x7e);
            out.put_u16(length);
        }
        _ => {
            out.put_u8(MASKED | 0x7f);
            out.put_u64(u64::try_from(payload.len()).unwrap_or(u64::MAX));
        }
    }
    out.put_slice(&mask);
    let masked = payload.iter().zip(mask.iter().cycle());
    out.extend(masked.map(|(byte, key)| byte ^ key));
    Ok(())
}
