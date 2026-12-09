//! What a field block holds, representation by representation, as the peer's encoder chose it.

use crate::{Field, Indexing};

/// One representation in a field block (RFC 7541 section 6), with every choice the encoder
/// made: what [`Decoder::decode_representations`](super::Decoder::decode_representations)
/// returns, so a recorder can see how a browser compressed each header.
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

impl Representation {
    /// The field this representation carries; `None` for a size update.
    #[must_use]
    pub fn into_field(self) -> Option<Field> {
        match self {
            Self::Indexed { field, .. } | Self::Literal(Literal { field, .. }) => Some(field),
            Self::SizeUpdate(_) => None,
        }
    }
}
