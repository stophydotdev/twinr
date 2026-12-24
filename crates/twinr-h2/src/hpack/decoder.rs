use bytes::Bytes;

use super::{
    DEFAULT_TABLE_SIZE, DynamicTable, HpackError, Literal, LiteralName, Representation, decode_int,
    decode_string, static_table,
};
use crate::{Field, Indexing};

/// Decodes the field blocks of one connection, keeping the dynamic table the peer fills.
#[derive(Debug)]
pub struct Decoder {
    table: DynamicTable,
    limit: usize,
    max_list_size: usize,
    size_update_owed: bool,
}

/// `text` for the table to keep: a copy when it is `raw`, a slice of the connection's read buffer,
/// which one short entry would otherwise keep whole for as long as it stays in the table.
fn unpinned(text: &Bytes, raw: bool) -> Bytes {
    if raw {
        Bytes::copy_from_slice(text)
    } else {
        text.clone()
    }
}

impl Decoder {
    /// A decoder whose peer may grow the dynamic table up to `limit` bytes, the
    /// `SETTINGS_HEADER_TABLE_SIZE` we advertised. A `limit` under the starting 4,096 bytes
    /// obliges the peer to open its first block with a size update (RFC 7541 section 4.2).
    #[must_use]
    pub fn new(limit: u32) -> Self {
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        Self {
            table: DynamicTable::new(),
            limit,
            max_list_size: usize::MAX,
            size_update_owed: limit < DEFAULT_TABLE_SIZE,
        }
    }

    pub(crate) fn with_max_list_size(mut self, max: u32) -> Self {
        self.max_list_size = usize::try_from(max).unwrap_or(usize::MAX);
        self
    }

    pub(crate) fn decode(
        &mut self,
        block: Bytes,
        fields: &mut Vec<Field>,
    ) -> Result<(), HpackError> {
        let mut room = Some(self.max_list_size);
        self.walk(block, |representation| {
            let field = representation.into_field();
            let size = field.as_ref().map_or(0, Field::size);
            room = room.and_then(|room| room.checked_sub(size));
            fields.extend(field.filter(|_| room.is_some()));
        })?;
        if room.is_none() {
            return Err(HpackError::ListTooLarge);
        }
        Ok(())
    }

    /// Decodes one complete field block, appending each representation as the peer's encoder
    /// chose it, size updates included, whatever the list size cap.
    ///
    /// # Errors
    ///
    /// The block is malformed: the dynamic table may now be out of step, so the connection
    /// must close with `COMPRESSION_ERROR`.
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
            let index = decode_int(src, 7)?;
            let field = self.entry(index)?;
            return Ok(Representation::Indexed { index, field });
        }
        if first & 0xe0 == 0x20 {
            return self.size_update(src, after_field);
        }
        let (prefix_bits, indexing) = match first & 0xf0 {
            0x00 => (4, Indexing::WithoutIndexing),
            0x10 => (4, Indexing::NeverIndexed),
            _ => (6, Indexing::Incremental),
        };
        let index = decode_int(src, prefix_bits)?;
        let (name, source) = if index == 0 {
            let (name, huffman) = decode_string(src)?;
            (name, LiteralName::New { huffman })
        } else {
            (self.entry(index)?.name, LiteralName::Indexed(index))
        };
        let (value, value_huffman) = decode_string(src)?;
        let field = Field { name, value };
        if indexing == Indexing::Incremental {
            let raw_name = source == LiteralName::New { huffman: false };
            self.table.insert(Field {
                name: unpinned(&field.name, raw_name),
                value: unpinned(&field.value, !value_huffman),
            });
        }
        Ok(Representation::Literal(Literal {
            field,
            indexing,
            name: source,
            value_huffman,
        }))
    }

    fn size_update(
        &mut self,
        src: &mut Bytes,
        after_field: bool,
    ) -> Result<Representation, HpackError> {
        if after_field {
            return Err(HpackError::LateTableSizeUpdate);
        }
        let size = decode_int(src, 5)?;
        if size > self.limit {
            return Err(HpackError::TableSizeTooLarge);
        }
        self.table.set_capacity(size);
        self.size_update_owed = false;
        Ok(Representation::SizeUpdate(size))
    }

    fn entry(&self, index: usize) -> Result<Field, HpackError> {
        if let Some((name, value)) = static_table::get(index) {
            return Ok(Field::new(name, value));
        }
        let dynamic = index.checked_sub(static_table::LEN + 1);
        let entry = dynamic.and_then(|dynamic| self.table.entries.get(dynamic));
        entry.cloned().ok_or(HpackError::InvalidIndex)
    }

    #[cfg(test)]
    pub(crate) const fn table_size(&self) -> usize {
        self.table.size
    }
}
