//! HPACK (RFC 7541): static and dynamic tables, integer and string coding, Huffman, and an
//! encoder whose every representation choice comes from an [`HpackPolicy`](crate::HpackPolicy).

mod decoder;
mod encoder;
mod huffman;
mod huffman_table;
mod integer;
mod representation;
mod static_table;
mod table;

#[cfg(test)]
mod rfc_examples;
#[cfg(test)]
mod tests;

use std::fmt;

pub use decoder::Decoder;
pub use encoder::Encoder;
pub use huffman::encoded_len as huffman_len;
pub use representation::{Literal, LiteralName, Representation};

/// The dynamic table size both sides start with, before any SETTINGS: 4,096 bytes.
pub const DEFAULT_TABLE_SIZE: usize = 4_096;

/// A field block HPACK cannot decode. Every one but [`Self::ListTooLarge`] is a connection
/// error of type `COMPRESSION_ERROR`, because the two dynamic tables may now disagree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HpackError {
    /// The block ended inside a representation.
    Truncated,
    /// An integer is too large to represent.
    IntegerOverflow,
    /// A Huffman string holds an invalid code, the EOS symbol, or padding that is too long or
    /// not all ones.
    Huffman,
    /// An index points past the static and dynamic tables, or is zero.
    InvalidIndex,
    /// A dynamic table size update exceeds the limit we advertised.
    TableSizeTooLarge,
    /// A dynamic table size update follows a field in the same block.
    LateTableSizeUpdate,
    /// The first block after we advertised a table smaller than 4,096 bytes did not open with
    /// a size update.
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
