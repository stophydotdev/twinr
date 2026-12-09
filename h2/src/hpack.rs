//! HPACK (RFC 7541): static and dynamic tables, integer and string coding, Huffman, and an
//! encoder whose every representation choice comes from an [`HpackPolicy`](crate::HpackPolicy).

mod decoder;
mod encoder;
mod huffman;
mod huffman_table;
mod static_table;

#[cfg(test)]
mod rfc_examples;
#[cfg(test)]
mod tests;

use std::collections::VecDeque;
use std::fmt;

use bytes::{Buf, BufMut, Bytes, BytesMut};

pub use decoder::Decoder;
pub(crate) use encoder::Encoder;
pub use huffman::encoded_len as huffman_len;

use crate::{Field, Indexing};

/// The dynamic table size both sides start with, before any SETTINGS.
const DEFAULT_TABLE_SIZE: usize = 4_096;

/// A field block HPACK cannot decode. Every one but [`Self::ListTooLarge`] is a connection
/// error of type `COMPRESSION_ERROR`, because the two dynamic tables may now disagree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HpackError {
    /// The block ended inside a representation.
    Truncated,
    /// An integer is too large to represent.
    IntegerOverflow,
    /// A Huffman string holds an invalid code, the EOS symbol, or bad padding.
    Huffman,
    /// An index points past the static and dynamic tables, or is zero.
    InvalidIndex,
    /// A dynamic table size update exceeds the limit we advertised.
    TableSizeTooLarge,
    /// A dynamic table size update follows a field in the same block.
    LateTableSizeUpdate,
    /// The first block after we advertised a table under 4,096 bytes did not open with a size
    /// update.
    MissingTableSizeUpdate,
    /// The fields add up to more than the list size cap. The block was decoded to its end, so
    /// the tables still agree and only this block is lost.
    ListTooLarge,
}

impl fmt::Display for HpackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "field block ends inside a representation",
            Self::IntegerOverflow => "integer too large",
            Self::Huffman => "invalid Huffman string",
            Self::InvalidIndex => "index outside the tables",
            Self::TableSizeTooLarge => "table size update above the advertised limit",
            Self::LateTableSizeUpdate => "table size update after a field",
            Self::MissingTableSizeUpdate => "no table size update after a smaller table",
            Self::ListTooLarge => "field list larger than the list size cap",
        })
    }
}

impl std::error::Error for HpackError {}

/// One representation in a field block (RFC 7541 section 6), with every choice the peer's
/// encoder made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Representation {
    /// A whole field from a table (section 6.1).
    Indexed {
        /// The index: 1 to 61 is the static table, then the dynamic table, newest first.
        index: usize,
        /// The field it names.
        field: Field,
    },
    /// A literal field (section 6.2).
    Literal(Literal),
    /// A dynamic table size update to this many bytes (section 6.3).
    SizeUpdate(usize),
}

impl Representation {
    fn into_field(self) -> Option<Field> {
        match self {
            Self::Indexed { field, .. } | Self::Literal(Literal { field, .. }) => Some(field),
            Self::SizeUpdate(_) => None,
        }
    }
}

/// A literal field representation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Literal {
    /// The field.
    pub field: Field,
    /// With incremental indexing, without indexing, or never indexed.
    pub indexing: Indexing,
    /// Where the name came from.
    pub name: LiteralName,
    /// Whether the value was Huffman coded.
    pub value_huffman: bool,
}

/// Where a literal's name came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LiteralName {
    /// The name of the table entry at this index.
    Indexed(usize),
    /// A new name, written out as a string literal.
    New {
        /// Whether the name was Huffman coded.
        huffman: bool,
    },
}

/// The dynamic table (RFC 7541 section 4): newest entry first, oldest evicted first.
#[derive(Debug)]
struct DynamicTable {
    entries: VecDeque<Field>,
    size: usize,
    capacity: usize,
}

impl DynamicTable {
    const fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            size: 0,
            capacity: DEFAULT_TABLE_SIZE,
        }
    }

    fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity;
        self.evict_to(capacity);
    }

    /// Adds a field as the newest entry; one larger than the whole table empties it instead.
    fn insert(&mut self, field: Field) {
        let size = field.size();
        let Some(room) = self.capacity.checked_sub(size) else {
            return self.evict_to(0);
        };
        self.evict_to(room);
        self.size += size;
        self.entries.push_front(field);
    }

    fn evict_to(&mut self, limit: usize) {
        while self.size > limit
            && let Some(oldest) = self.entries.pop_back()
        {
            self.size -= oldest.size();
        }
    }
}

fn encode_int(value: usize, prefix_bits: u32, flags: u8, dst: &mut BytesMut) {
    let max_prefix = (1 << prefix_bits) - 1;
    let low_byte = |number: usize| number.to_le_bytes().first().copied().unwrap_or(0);
    if value < max_prefix {
        return dst.put_u8(flags | low_byte(value));
    }
    dst.put_u8(flags | low_byte(max_prefix));
    let mut rest = value - max_prefix;
    while rest >= 0x80 {
        dst.put_u8(0x80 | low_byte(rest & 0x7f));
        rest >>= 7;
    }
    dst.put_u8(low_byte(rest));
}

/// Reads an integer with an N-bit prefix. It follows at most five continuation bytes, enough
/// for any size a sane peer sends and few enough that the value cannot overflow.
fn decode_int(src: &mut Bytes, prefix_bits: u32) -> Result<usize, HpackError> {
    let max_prefix = (1 << prefix_bits) - 1;
    let mut next = || src.try_get_u8().map_err(|_| HpackError::Truncated);
    let mut value = usize::from(next()?) & max_prefix;
    if value < max_prefix {
        return Ok(value);
    }
    for shift in (0..=28).step_by(7) {
        let byte = next()?;
        let digit = usize::from(byte & 0x7f).checked_mul(1 << shift);
        let sum = digit.and_then(|digit| value.checked_add(digit));
        value = sum.ok_or(HpackError::IntegerOverflow)?;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(HpackError::IntegerOverflow)
}

fn encode_string(raw: &[u8], huffman: bool, dst: &mut BytesMut) {
    if huffman {
        encode_int(huffman::encoded_len(raw), 7, 0x80, dst);
        huffman::encode(raw, dst);
    } else {
        encode_int(raw.len(), 7, 0, dst);
        dst.put_slice(raw);
    }
}

fn decode_string(src: &mut Bytes) -> Result<(Bytes, bool), HpackError> {
    let huffman = src.first().is_some_and(|first| first & 0x80 != 0);
    let len = decode_int(src, 7)?;
    if len > src.len() {
        return Err(HpackError::Truncated);
    }
    let raw = src.split_to(len);
    Ok((if huffman { huffman::decode(&raw)? } else { raw }, huffman))
}
