use std::collections::VecDeque;

use twinr_h2::Field;

use super::{QpackError, prefix, put_int, static_table, take_int, take_string};

/// Decodes the peer's field sections, keeping its dynamic table from its encoder stream.
#[derive(Debug)]
pub struct Decoder {
    max_capacity: u64,
    capacity: u64,
    entries: VecDeque<Field>,
    size: u64,
    inserted: u64,
    acknowledged: u64,
    incoming: Vec<u8>,
    outgoing: Vec<u8>,
}

/// Where a field section's relative indices count from.
#[derive(Clone, Copy)]
struct Section {
    base: u64,
    required: u64,
}

fn base_plus(section: Section, index: u64) -> Option<u64> {
    section.base.checked_add(index)
}

/// What a field section decoded to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decoded {
    /// The fields, in order.
    Fields(Vec<Field>),
    /// The section refers to inserts not received yet; decode it again after more of the
    /// encoder stream arrives.
    Blocked,
}

impl Decoder {
    /// A decoder whose dynamic table may grow to `max_capacity` bytes, the
    /// `SETTINGS_QPACK_MAX_TABLE_CAPACITY` we sent.
    #[must_use]
    pub const fn new(max_capacity: u64) -> Self {
        Self {
            max_capacity,
            capacity: 0,
            entries: VecDeque::new(),
            size: 0,
            inserted: 0,
            acknowledged: 0,
            incoming: Vec::new(),
            outgoing: Vec::new(),
        }
    }

    /// Applies the peer's encoder stream bytes, after the stream type. An instruction split
    /// across calls waits for its end.
    ///
    /// # Errors
    ///
    /// A [`QpackError`] for an instruction that breaks the table; the connection must close.
    pub fn on_encoder_stream(&mut self, data: &[u8]) -> Result<(), QpackError> {
        self.incoming.extend_from_slice(data);
        let mut buffered = std::mem::take(&mut self.incoming);
        let mut input = buffered.as_slice();
        loop {
            let mut attempt = input;
            match self.instruction(&mut attempt) {
                Ok(()) => input = attempt,
                Err(QpackError::Truncated) => break,
                Err(error) => return Err(error),
            }
        }
        let consumed = buffered.len() - input.len();
        buffered.drain(..consumed);
        buffered.shrink_to(self.largest_instruction().try_into().unwrap_or(usize::MAX));
        if u64::try_from(buffered.len()).unwrap_or(u64::MAX) > self.largest_instruction() {
            return Err(QpackError::TableFull);
        }
        self.incoming = buffered;
        if self.inserted > self.acknowledged {
            put_int(
                self.inserted - self.acknowledged,
                prefix(6, 0),
                &mut self.outgoing,
            );
            self.acknowledged = self.inserted;
        }
        Ok(())
    }

    /// Decodes the field section that arrived on `stream_id`.
    ///
    /// # Errors
    ///
    /// A [`QpackError`] for a section that cannot decode; the connection must close.
    pub fn decode(&mut self, stream_id: u64, block: &[u8]) -> Result<Decoded, QpackError> {
        let mut input = block;
        let required = self.required_insert_count(take_int(&mut input, 8)?)?;
        let negative = input.first().is_some_and(|first| first & 0x80 != 0);
        let delta = take_int(&mut input, 7)?;
        let base = if negative {
            required.checked_sub(delta + 1)
        } else {
            required.checked_add(delta)
        };
        let base = base.ok_or(QpackError::InvalidPrefix)?;
        if required > self.inserted {
            return Ok(Decoded::Blocked);
        }
        let mut fields = Vec::new();
        let section = Section { base, required };
        while !input.is_empty() {
            fields.push(self.field_line(&mut input, section)?);
        }
        if required > 0 {
            put_int(stream_id, prefix(7, 0x80), &mut self.outgoing);
        }
        Ok(Decoded::Fields(fields))
    }

    /// Bytes for our decoder stream: section acknowledgments and insert count increments.
    pub fn take_decoder_stream(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.outgoing)
    }

    fn required_insert_count(&self, encoded: u64) -> Result<u64, QpackError> {
        if encoded == 0 {
            return Ok(0);
        }
        let max_entries = self.max_capacity / 32;
        let full_range = 2 * max_entries;
        if encoded > full_range {
            return Err(QpackError::InvalidPrefix);
        }
        let max_value = self.inserted + max_entries;
        let mut required = max_value / full_range * full_range + encoded - 1;
        if required > max_value {
            required = (required.checked_sub(full_range))
                .filter(|_| required > full_range)
                .ok_or(QpackError::InvalidPrefix)?;
        }
        (required != 0)
            .then_some(required)
            .ok_or(QpackError::InvalidPrefix)
    }

    fn field_line(&self, input: &mut &[u8], section: Section) -> Result<Field, QpackError> {
        let first = *input.first().ok_or(QpackError::Truncated)?;
        let post_base = |index: u64| self.dynamic(base_plus(section, index), section);
        let (named, value) = if first & 0x80 != 0 {
            let index = take_int(input, 6)?;
            let field = self.referred(first & 0x40 != 0, index, section);
            return field.ok_or(QpackError::InvalidIndex);
        } else if first & 0x40 != 0 {
            let index = take_int(input, 4)?;
            (
                self.referred(first & 0x10 != 0, index, section),
                take_string(input, 7)?,
            )
        } else if first & 0x20 != 0 {
            let name = take_string(input, 3)?;
            (Some(Field::new(name, "")), take_string(input, 7)?)
        } else if first & 0x10 != 0 {
            let index = take_int(input, 4)?;
            return post_base(index).ok_or(QpackError::InvalidIndex);
        } else {
            let index = take_int(input, 3)?;
            (post_base(index), take_string(input, 7)?)
        };
        let name = named.ok_or(QpackError::InvalidIndex)?.name;
        Ok(Field::new(name, value))
    }

    /// The static entry at `index`, or the dynamic entry `index` places before the base.
    fn referred(&self, is_static: bool, index: u64, section: Section) -> Option<Field> {
        if is_static {
            return static_table::get(index);
        }
        self.dynamic(section.base.checked_sub(index + 1), section)
    }

    /// The dynamic entry at `absolute`, when the section may refer to it.
    fn dynamic(&self, absolute: Option<u64>, section: Section) -> Option<Field> {
        self.entry(absolute.filter(|&absolute| absolute < section.required)?)
    }

    fn instruction(&mut self, input: &mut &[u8]) -> Result<(), QpackError> {
        let first = *input.first().ok_or(QpackError::Truncated)?;
        if first & 0x80 != 0 {
            let index = take_int(input, 6)?;
            let named = self.insert_reference(first & 0x40 != 0, index);
            let name = named.ok_or(QpackError::InvalidIndex)?.name;
            let value = take_string(input, 7)?;
            self.insert(Field::new(name, value))
        } else if first & 0x40 != 0 {
            let name = take_string(input, 5)?;
            let value = take_string(input, 7)?;
            self.insert(Field::new(name, value))
        } else if first & 0x20 != 0 {
            let capacity = take_int(input, 5)?;
            self.set_capacity(capacity)
        } else {
            let index = take_int(input, 5)?;
            let field = self.relative(index).ok_or(QpackError::InvalidIndex)?;
            self.insert(field)
        }
    }

    /// The most bytes one insert instruction can take: a name and value that fit the table,
    /// Huffman coded at up to 30 bits per byte, plus their prefixes.
    const fn largest_instruction(&self) -> u64 {
        self.max_capacity.saturating_mul(4).saturating_add(32)
    }

    fn insert_reference(&self, is_static: bool, index: u64) -> Option<Field> {
        if is_static {
            return static_table::get(index);
        }
        self.relative(index)
    }

    fn set_capacity(&mut self, capacity: u64) -> Result<(), QpackError> {
        if capacity > self.max_capacity {
            return Err(QpackError::TableFull);
        }
        self.capacity = capacity;
        self.evict_to(capacity);
        Ok(())
    }

    fn entry(&self, absolute: u64) -> Option<Field> {
        let dropped = self.inserted - u64::try_from(self.entries.len()).ok()?;
        let position = usize::try_from(absolute.checked_sub(dropped)?).ok()?;
        self.entries.get(position).cloned()
    }

    fn relative(&self, index: u64) -> Option<Field> {
        self.entry(self.inserted.checked_sub(index + 1)?)
    }

    fn insert(&mut self, field: Field) -> Result<(), QpackError> {
        let size = u64::try_from(field.size()).map_err(|_| QpackError::TableFull)?;
        let room = self
            .capacity
            .checked_sub(size)
            .ok_or(QpackError::TableFull)?;
        self.evict_to(room);
        self.size += size;
        self.entries.push_back(field);
        self.inserted += 1;
        Ok(())
    }

    fn evict_to(&mut self, limit: u64) {
        while self.size > limit
            && let Some(oldest) = self.entries.pop_front()
        {
            self.size -= u64::try_from(oldest.size()).unwrap_or(self.size);
        }
    }
}
