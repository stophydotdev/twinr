//! HTTP/2 frames: read off the stream, written by the server, and shown in a capture.

use std::io::Read;

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::hex::Hex;
use crate::http2::HeaderField;
use crate::wire::{Reader, to_usize};

pub(crate) const DATA: u8 = 0x0;
pub(crate) const HEADERS: u8 = 0x1;
const PRIORITY: u8 = 0x2;
pub(crate) const SETTINGS: u8 = 0x4;
pub(crate) const GOAWAY: u8 = 0x7;
const WINDOW_UPDATE: u8 = 0x8;
pub(crate) const CONTINUATION: u8 = 0x9;

pub(crate) const END_STREAM: u8 = 0x1;
pub(crate) const ACK: u8 = 0x1;
pub(crate) const END_HEADERS: u8 = 0x4;
const PADDED: u8 = 0x8;
const PRIORITY_FLAG: u8 = 0x20;

const STREAM_MASK: u32 = 0x7fff_ffff;
const MAX_PAYLOAD: u32 = 1 << 24;

/// One frame the client sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frame {
    /// The frame type.
    #[serde(rename = "type")]
    pub kind: u8,
    /// The frame type's RFC 9113 name, or `"UNKNOWN"`.
    pub name: String,
    /// The flags byte: for HEADERS, `0x1` `END_STREAM`, `0x4` `END_HEADERS`, `0x8` `PADDED`, `0x20` `PRIORITY`.
    pub flags: u8,
    /// The stream id, reserved bit cleared.
    pub stream_id: u32,
    /// Payload length in bytes.
    pub length: usize,
    /// The payload, as one JSON key named for the variant, such as `"settings": [...]`.
    #[serde(flatten)]
    pub body: Body,
}

/// A frame payload, decoded for the frame types a fingerprint reads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Body {
    /// SETTINGS: every setting in wire order; empty for an ACK.
    Settings(Vec<Setting>),
    /// `WINDOW_UPDATE`: the window size increment.
    Increment(u32),
    /// PRIORITY: the stream's priority.
    Priority(Priority),
    /// HEADERS: padding, priority and the decoded header list, CONTINUATION fragments included.
    Headers(HeaderBlock),
    /// Any other frame, CONTINUATION included: the raw payload.
    Payload(Hex),
}

/// One SETTINGS entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Setting {
    /// The setting identifier, such as 1 for `HEADER_TABLE_SIZE` or 4 for `INITIAL_WINDOW_SIZE`.
    pub id: u16,
    /// The value.
    pub value: u32,
}

/// A stream priority (RFC 7540 section 5.3), from a PRIORITY frame or a HEADERS priority block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Priority {
    /// The exclusive bit.
    pub exclusive: bool,
    /// The stream this one depends on.
    pub depends_on: u32,
    /// The weight from 1 to 256: the wire byte plus one.
    pub weight: u16,
}

/// A HEADERS frame's priority, padding and decoded header list.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderBlock {
    /// The pad length, when the PADDED flag is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pad_length: Option<u8>,
    /// The priority block, when the PRIORITY flag is set.
    pub priority: Option<Priority>,
    /// Dynamic table size updates at the start of the block, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub table_size_updates: Vec<u32>,
    /// The header fields in wire order, with how HPACK encoded each.
    pub fields: Vec<HeaderField>,
}

/// One frame's bytes: the 9-byte header, then `payload`.
pub(crate) fn encode(
    kind: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    let length = u32::try_from(payload.len())
        .ok()
        .filter(|length| *length < MAX_PAYLOAD)
        .ok_or(Error::Malformed("a frame payload passes 16 MiB"))?;
    let [_, high, middle, low] = length.to_be_bytes();
    let mut frame = vec![high, middle, low, kind, flags];
    frame.extend_from_slice(&stream_id.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// A frame as read off the wire.
pub(crate) struct RawFrame {
    pub(crate) kind: u8,
    pub(crate) flags: u8,
    pub(crate) stream_id: u32,
    pub(crate) payload: Vec<u8>,
}

impl Body {
    /// The header block, if this is a HEADERS frame.
    #[must_use]
    pub const fn header_block(&self) -> Option<&HeaderBlock> {
        match self {
            Self::Headers(block) => Some(block),
            Self::Settings(_) | Self::Increment(_) | Self::Priority(_) | Self::Payload(_) => None,
        }
    }
}

impl RawFrame {
    pub(crate) fn read(source: &mut impl Read) -> Result<Self, Error> {
        let mut header = [0; 9];
        source.read_exact(&mut header)?;
        let [high, middle, low, kind, flags, s0, s1, s2, s3] = header;
        let mut payload = vec![0; to_usize(u32::from_be_bytes([0, high, middle, low]))?];
        source.read_exact(&mut payload)?;
        let stream_id = u32::from_be_bytes([s0, s1, s2, s3]) & STREAM_MASK;
        Ok(Self {
            kind,
            flags,
            stream_id,
            payload,
        })
    }

    /// The header block fragment of a HEADERS or CONTINUATION frame, without padding or priority.
    pub(crate) fn fragment(&self) -> Result<Option<&[u8]>, Error> {
        match self.kind {
            HEADERS => self.split_headers().map(|(_, fragment)| Some(fragment)),
            CONTINUATION => Ok(Some(&self.payload)),
            _ => Ok(None),
        }
    }

    pub(crate) fn view(&self) -> Result<Frame, Error> {
        let body = match self.kind {
            SETTINGS => Body::Settings(settings(&self.payload)?),
            WINDOW_UPDATE => Body::Increment(Reader::new(&self.payload).u32()? & STREAM_MASK),
            PRIORITY => Body::Priority(priority(&mut Reader::new(&self.payload))?),
            HEADERS => Body::Headers(self.split_headers()?.0),
            _ => Body::Payload(Hex(self.payload.clone())),
        };
        Ok(Frame {
            kind: self.kind,
            name: name(self.kind).to_owned(),
            flags: self.flags,
            stream_id: self.stream_id,
            length: self.payload.len(),
            body,
        })
    }

    fn split_headers(&self) -> Result<(HeaderBlock, &[u8]), Error> {
        let mut reader = Reader::new(&self.payload);
        let pad_length = (self.flags & PADDED != 0)
            .then(|| reader.u8())
            .transpose()?;
        let priority = (self.flags & PRIORITY_FLAG != 0)
            .then(|| priority(&mut reader))
            .transpose()?;
        let rest = reader.rest();
        let kept = rest
            .len()
            .checked_sub(usize::from(pad_length.unwrap_or_default()))
            .ok_or(Error::Malformed("HEADERS padding is longer than the frame"))?;
        let block = HeaderBlock {
            pad_length,
            priority,
            ..HeaderBlock::default()
        };
        Ok((block, rest.get(..kept).unwrap_or_default()))
    }
}

fn settings(payload: &[u8]) -> Result<Vec<Setting>, Error> {
    let (entries, rest) = payload.as_chunks::<6>();
    if !rest.is_empty() {
        return Err(Error::Malformed("SETTINGS length is not a multiple of 6"));
    }
    Ok(entries
        .iter()
        .map(|&[i0, i1, v0, v1, v2, v3]| Setting {
            id: u16::from_be_bytes([i0, i1]),
            value: u32::from_be_bytes([v0, v1, v2, v3]),
        })
        .collect())
}

fn priority(reader: &mut Reader<'_>) -> Result<Priority, Error> {
    let dependency = reader.u32()?;
    let weight = reader.u8()?;
    Ok(Priority {
        exclusive: dependency & !STREAM_MASK != 0,
        depends_on: dependency & STREAM_MASK,
        weight: u16::from(weight) + 1,
    })
}

const fn name(kind: u8) -> &'static str {
    match kind {
        DATA => "DATA",
        HEADERS => "HEADERS",
        PRIORITY => "PRIORITY",
        0x3 => "RST_STREAM",
        SETTINGS => "SETTINGS",
        0x5 => "PUSH_PROMISE",
        0x6 => "PING",
        GOAWAY => "GOAWAY",
        WINDOW_UPDATE => "WINDOW_UPDATE",
        CONTINUATION => "CONTINUATION",
        0xa => "ALTSVC",
        0xc => "ORIGIN",
        0x10 => "PRIORITY_UPDATE",
        _ => "UNKNOWN",
    }
}
