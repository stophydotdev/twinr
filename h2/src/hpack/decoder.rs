//! The HPACK decoder, strict about everything RFC 7541 lets a decoder reject.

use bytes::Bytes;

use super::representation::{Literal, LiteralName, Representation};
use super::table::DynamicTable;
use super::{DEFAULT_TABLE_SIZE, HpackError, integer, static_table};
use crate::{Field, Indexing};

/// Decodes the field blocks of one connection, keeping the dynamic table the peer fills.
#[derive(Debug)]
pub struct Decoder {
    table: DynamicTable,
    limit: usize,
    max_list_size: usize,
    size_update_owed: bool,
}

impl Decoder {
    /// A decoder whose peer may grow the dynamic table up to `limit` bytes, the
    /// `SETTINGS_HEADER_TABLE_SIZE` we advertised. The table starts at 4,096 bytes, the size the
    /// peer's encoder assumes until it sends a size update. A smaller `limit` obliges the peer
    /// to open its first block with a size update, as RFC 7541 section 4.2 requires.
    #[must_use]
    pub fn new(limit: u32) -> Self {
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        Self {
            table: DynamicTable::new(DEFAULT_TABLE_SIZE),
            limit,
            max_list_size: usize::MAX,
            size_update_owed: limit < DEFAULT_TABLE_SIZE,
        }
    }

    /// Caps what [`Self::decode`] keeps of one block at `max` bytes, counted as
    /// `SETTINGS_MAX_HEADER_LIST_SIZE` counts them: name, value and 32 bytes per field.
    #[must_use]
    pub fn with_max_list_size(mut self, max: u32) -> Self {
        self.max_list_size = usize::try_from(max).unwrap_or(usize::MAX);
        self
    }

    /// Decodes one complete field block, appending its fields to `fields` in order.
    ///
    /// # Errors
    ///
    /// [`HpackError::ListTooLarge`] when the fields pass the list size cap. The block is still
    /// decoded to its end, so the table stays in step with the peer's, but nothing past the
    /// cap is appended. Any other [`HpackError`] means the block is malformed: the dynamic
    /// table may now be out of step, so the connection must close with `COMPRESSION_ERROR`.
    pub fn decode(&mut self, block: Bytes, fields: &mut Vec<Field>) -> Result<(), HpackError> {
        let mut budget = ListBudget {
            room: self.max_list_size,
            exceeded: false,
        };
        self.walk(block, |representation| {
            fields.extend(
                representation
                    .into_field()
                    .filter(|field| budget.admits(field)),
            );
        })?;
        if budget.exceeded {
            return Err(HpackError::ListTooLarge);
        }
        Ok(())
    }

    /// Decodes one complete field block like [`Self::decode`], appending each representation
    /// as the peer's encoder chose it, size updates included. It keeps every field, whatever
    /// the list size cap.
    ///
    /// # Errors
    ///
    /// [`HpackError`] when the block is malformed, as for [`Self::decode`].
    pub fn decode_representations(
        &mut self,
        block: Bytes,
        representations: &mut Vec<Representation>,
    ) -> Result<(), HpackError> {
        self.walk(block, |representation| representations.push(representation))
    }

    fn walk(
        &mut self,
        mut src: Bytes,
        mut emit: impl FnMut(Representation),
    ) -> Result<(), HpackError> {
        let opens_with_update = src.first().is_some_and(|&first| first & 0xe0 == 0x20);
        if self.size_update_owed && !opens_with_update {
            return Err(HpackError::MissingTableSizeUpdate);
        }
        let mut after_field = false;
        while let Some(&first) = src.first() {
            let representation = self.representation(&mut src, first, after_field)?;
            after_field |= !matches!(representation, Representation::SizeUpdate(_));
            emit(representation);
        }
        Ok(())
    }

    fn representation(
        &mut self,
        src: &mut Bytes,
        first: u8,
        after_field: bool,
    ) -> Result<Representation, HpackError> {
        if first & 0x80 != 0 {
            let index = integer::decode(src, 7)?;
            let field = self.entry(index)?;
            return Ok(Representation::Indexed { index, field });
        }
        if first & 0x40 != 0 {
            let literal = self.literal(src, 6, Indexing::Incremental)?;
            self.table.insert(literal.field.clone());
            return Ok(Representation::Literal(literal));
        }
        if first & 0x20 != 0 {
            return self
                .size_update(src, after_field)
                .map(Representation::SizeUpdate);
        }
        let indexing = if first & 0x10 == 0 {
            Indexing::WithoutIndexing
        } else {
            Indexing::NeverIndexed
        };
        self.literal(src, 4, indexing).map(Representation::Literal)
    }

    fn literal(
        &self,
        src: &mut Bytes,
        prefix_bits: u32,
        indexing: Indexing,
    ) -> Result<Literal, HpackError> {
        let index = integer::decode(src, prefix_bits)?;
        let (name, name_source) = if index == 0 {
            let (name, huffman) = integer::decode_string(src)?;
            (name, LiteralName::New { huffman })
        } else {
            (self.entry(index)?.name, LiteralName::Indexed(index))
        };
        let (value, value_huffman) = integer::decode_string(src)?;
        Ok(Literal {
            field: Field { name, value },
            indexing,
            name: name_source,
            value_huffman,
        })
    }

    fn entry(&self, index: usize) -> Result<Field, HpackError> {
        if let Some((name, value)) = static_table::get(index) {
            return Ok(Field::new(name, value));
        }
        index
            .checked_sub(static_table::LEN + 1)
            .and_then(|dynamic| self.table.get(dynamic))
            .cloned()
            .ok_or(HpackError::InvalidIndex)
    }

    fn size_update(&mut self, src: &mut Bytes, after_field: bool) -> Result<usize, HpackError> {
        if after_field {
            return Err(HpackError::LateTableSizeUpdate);
        }
        let size = integer::decode(src, 5)?;
        if size > self.limit {
            return Err(HpackError::TableSizeTooLarge);
        }
        self.table.set_capacity(size);
        self.size_update_owed = false;
        Ok(size)
    }

    #[cfg(test)]
    pub(crate) const fn table_size(&self) -> usize {
        self.table.size()
    }
}

struct ListBudget {
    room: usize,
    exceeded: bool,
}

impl ListBudget {
    fn admits(&mut self, field: &Field) -> bool {
        let left = self
            .room
            .checked_sub(field.size())
            .filter(|_| !self.exceeded);
        self.room = left.unwrap_or(0);
        self.exceeded = left.is_none();
        !self.exceeded
    }
}
