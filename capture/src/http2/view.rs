//! HTTP/2 frames and header fields as a capture shows them, built from `twinr-h2`'s decoding.

use serde::{Deserialize, Serialize};
use twinr_h2::Indexing;
use twinr_h2::frame::{self, FrameHead, StreamId, kind};
use twinr_h2::hpack::{self, Literal, LiteralName};

use crate::tls::Hex;

/// One frame the client sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frame {
    /// The frame type.
    #[serde(rename = "type")]
    pub kind: u8,
    /// The frame type's RFC 9113 name, or `"UNKNOWN"`.
    pub name: String,
    /// The flags byte: for HEADERS, `0x1` `END_STREAM`, `0x4` `END_HEADERS`, `0x8` `PADDED`,
    /// `0x20` `PRIORITY`.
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
    pub table_size_updates: Vec<usize>,
    /// The header fields in wire order, with how HPACK encoded each. Empty until the whole block
    /// has arrived and decoded.
    pub fields: Vec<HeaderField>,
}

/// One decoded header and how the client encoded it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderField {
    /// The header name.
    pub name: String,
    /// The header value.
    pub value: String,
    /// The HPACK representation.
    pub hpack: Representation,
    /// The table index: of the whole field when `indexed`, of the name for a literal with an
    /// indexed name. 1 to 61 is the static table, 62 and up the dynamic table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
    /// Whether the literal name was Huffman-coded; absent when the name came from a table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_huffman: Option<bool>,
    /// Whether the literal value was Huffman-coded; absent for an indexed field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_huffman: Option<bool>,
}

/// How HPACK encoded a header field (RFC 7541 section 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Representation {
    /// The whole field came from a table.
    Indexed,
    /// A literal the decoder adds to its dynamic table.
    IncrementalIndexing,
    /// A literal left out of the dynamic table.
    WithoutIndexing,
    /// A literal no intermediary may ever index.
    NeverIndexed,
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

impl Frame {
    /// Shows `decoded`, read from `head` and its raw `payload`.
    pub(crate) fn new(head: FrameHead, payload: &[u8], decoded: &frame::Frame) -> Self {
        let body = match decoded {
            frame::Frame::Settings(settings) => Body::Settings(
                settings
                    .iter()
                    .map(|setting| Setting {
                        id: setting.id().0,
                        value: setting.value(),
                    })
                    .collect(),
            ),
            frame::Frame::SettingsAck => Body::Settings(Vec::new()),
            frame::Frame::WindowUpdate(update) => Body::Increment(update.increment.get()),
            frame::Frame::Priority(priority) => Body::Priority(priority.priority.into()),
            frame::Frame::Headers(headers) => Body::Headers(HeaderBlock {
                pad_length: headers.pad_len,
                priority: headers.priority.map(Priority::from),
                ..HeaderBlock::default()
            }),
            frame::Frame::Data(_)
            | frame::Frame::Reset(_)
            | frame::Frame::PushPromise(_)
            | frame::Frame::Ping(_)
            | frame::Frame::GoAway(_)
            | frame::Frame::Continuation(_)
            | frame::Frame::Unknown(_) => Body::Payload(Hex(payload.to_vec())),
        };
        Self {
            kind: head.kind,
            name: name(head.kind).to_owned(),
            flags: head.flags,
            stream_id: head.stream_id,
            length: payload.len(),
            body,
        }
    }
}

impl From<frame::Priority> for Priority {
    fn from(priority: frame::Priority) -> Self {
        Self {
            exclusive: priority.exclusive,
            depends_on: priority.dependency.map_or(0, StreamId::get),
            weight: priority.weight.get(),
        }
    }
}

impl HeaderBlock {
    /// Fills the block with what HPACK decoded from it, representation by representation.
    pub(crate) fn fill(&mut self, representations: Vec<hpack::Representation>) {
        for representation in representations {
            match representation {
                hpack::Representation::SizeUpdate(size) => self.table_size_updates.push(size),
                hpack::Representation::Indexed { index, field } => self.fields.push(HeaderField {
                    name: String::from_utf8_lossy(&field.name).into_owned(),
                    value: String::from_utf8_lossy(&field.value).into_owned(),
                    hpack: Representation::Indexed,
                    index: Some(index),
                    name_huffman: None,
                    value_huffman: None,
                }),
                hpack::Representation::Literal(literal) => self.fields.push(literal.into()),
            }
        }
    }
}

impl From<Literal> for HeaderField {
    fn from(literal: Literal) -> Self {
        let (index, name_huffman) = match literal.name {
            LiteralName::Indexed(index) => (Some(index), None),
            LiteralName::New { huffman } => (None, Some(huffman)),
        };
        Self {
            name: String::from_utf8_lossy(&literal.field.name).into_owned(),
            value: String::from_utf8_lossy(&literal.field.value).into_owned(),
            hpack: match literal.indexing {
                Indexing::Incremental => Representation::IncrementalIndexing,
                Indexing::WithoutIndexing => Representation::WithoutIndexing,
                Indexing::NeverIndexed => Representation::NeverIndexed,
            },
            index,
            name_huffman,
            value_huffman: Some(literal.value_huffman),
        }
    }
}

const fn name(frame_kind: u8) -> &'static str {
    match frame_kind {
        kind::DATA => "DATA",
        kind::HEADERS => "HEADERS",
        kind::PRIORITY => "PRIORITY",
        kind::RST_STREAM => "RST_STREAM",
        kind::SETTINGS => "SETTINGS",
        kind::PUSH_PROMISE => "PUSH_PROMISE",
        kind::PING => "PING",
        kind::GOAWAY => "GOAWAY",
        kind::WINDOW_UPDATE => "WINDOW_UPDATE",
        kind::CONTINUATION => "CONTINUATION",
        0xa => "ALTSVC",
        0xc => "ORIGIN",
        0x10 => "PRIORITY_UPDATE",
        _ => "UNKNOWN",
    }
}
