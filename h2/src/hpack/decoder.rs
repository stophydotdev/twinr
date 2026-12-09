//! The HPACK decoder, strict about everything RFC 7541 lets a decoder reject.

use bytes::Bytes;

use super::table::DynamicTable;
use super::{DEFAULT_TABLE_SIZE, HpackError, integer, static_table};
use crate::Field;

/// Decodes the field blocks of one connection, keeping the dynamic table the peer fills.
#[derive(Debug)]
pub struct Decoder {
    table: DynamicTable,
    limit: usize,
}

impl Decoder {
    /// A decoder whose peer may grow the dynamic table up to `limit` bytes, the
    /// `SETTINGS_HEADER_TABLE_SIZE` we advertised. The table starts at 4,096 bytes, the size the
    /// peer's encoder assumes until it sends a size update.
    #[must_use]
    pub fn new(limit: u32) -> Self {
        Self {
            table: DynamicTable::new(DEFAULT_TABLE_SIZE),
            limit: usize::try_from(limit).unwrap_or(usize::MAX),
        }
    }

    /// Decodes one complete field block, appending its fields to `fields` in order.
    ///
    /// # Errors
    ///
    /// [`HpackError`] when the block is malformed. The dynamic table may then be out of step
    /// with the peer's, so the connection must close with `COMPRESSION_ERROR`.
    pub fn decode(&mut self, block: Bytes, fields: &mut Vec<Field>) -> Result<(), HpackError> {
        let mut src = block;
        let start = fields.len();
        while let Some(&first) = src.first() {
            let after_field = fields.len() > start;
            fields.extend(self.representation(&mut src, first, after_field)?);
        }
        Ok(())
    }

    fn representation(
        &mut self,
        src: &mut Bytes,
        first: u8,
        after_field: bool,
    ) -> Result<Option<Field>, HpackError> {
        if first & 0xe0 == 0x20 {
            self.size_update(src, after_field)?;
            return Ok(None);
        }
        self.field(src, first).map(Some)
    }

    fn field(&mut self, src: &mut Bytes, first: u8) -> Result<Field, HpackError> {
        if first & 0x80 != 0 {
            return self.entry(integer::decode(src, 7)?);
        }
        if first & 0x40 != 0 {
            let field = self.literal(src, 6)?;
            self.table.insert(field.clone());
            return Ok(field);
        }
        self.literal(src, 4)
    }

    fn literal(&self, src: &mut Bytes, prefix_bits: u32) -> Result<Field, HpackError> {
        let index = integer::decode(src, prefix_bits)?;
        let name = if index == 0 {
            integer::decode_string(src)?
        } else {
            self.entry(index)?.name
        };
        let value = integer::decode_string(src)?;
        Ok(Field { name, value })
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

    fn size_update(&mut self, src: &mut Bytes, after_field: bool) -> Result<(), HpackError> {
        if after_field {
            return Err(HpackError::LateTableSizeUpdate);
        }
        let size = integer::decode(src, 5)?;
        if size > self.limit {
            return Err(HpackError::TableSizeTooLarge);
        }
        self.table.set_capacity(size);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) const fn table_size(&self) -> usize {
        self.table.size()
    }
}
