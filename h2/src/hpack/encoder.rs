//! The HPACK encoder: one field block at a time, every representation chosen by policy.

use bytes::{Buf, BufMut, Bytes, BytesMut};

use super::{DEFAULT_TABLE_SIZE, DynamicTable, encode_int, encode_string, static_table};
use crate::{Field, HpackPolicy, Indexing};

/// Encodes the field blocks of one connection. Its dynamic table mirrors the peer's decoder,
/// so blocks must reach the wire in the order they were encoded.
#[derive(Debug)]
pub(crate) struct Encoder {
    table: DynamicTable,
    policy: HpackPolicy,
    /// The smallest and the latest table size since the last block, owed to the peer.
    owed_update: Option<(usize, usize)>,
}

impl Encoder {
    pub(crate) fn new(policy: HpackPolicy) -> Self {
        let mut encoder = Self {
            table: DynamicTable::new(),
            policy,
            owed_update: None,
        };
        encoder.set_peer_table_size(u32::try_from(DEFAULT_TABLE_SIZE).unwrap_or(u32::MAX));
        encoder
    }

    /// Applies the peer's `SETTINGS_HEADER_TABLE_SIZE`, capped by the policy. A change is
    /// announced at the start of the next block.
    pub(crate) fn set_peer_table_size(&mut self, peer_size: u32) {
        let capped = self
            .policy
            .max_table_size
            .map_or(peer_size, |max| max.min(peer_size));
        let capacity = usize::try_from(capped).unwrap_or(usize::MAX);
        if capacity != self.table.capacity {
            self.table.set_capacity(capacity);
            let smallest = self
                .owed_update
                .map_or(capacity, |(smallest, _)| smallest.min(capacity));
            self.owed_update = Some((smallest, capacity));
        }
    }

    pub(crate) fn encode<'a>(
        &mut self,
        fields: impl IntoIterator<Item = &'a Field>,
        dst: &mut BytesMut,
    ) {
        let owed = self.owed_update.take();
        if let Some((smallest, _)) = owed.filter(|(smallest, latest)| smallest < latest) {
            encode_int(smallest, 5, 0x20, dst);
        }
        if let Some((_, latest)) = owed {
            encode_int(latest, 5, 0x20, dst);
        }
        let split_cookies = self.policy.split_cookies;
        let values = fields.into_iter().flat_map(|field| {
            let values = sent_values(field, split_cookies);
            values.map(|value| (&field.name, value))
        });
        for (name, value) in values {
            self.encode_field(name, &value, dst);
        }
    }

    fn encode_field(&mut self, name: &Bytes, value: &Bytes, dst: &mut BytesMut) {
        let indexing = self.policy.indexing(name, value);
        let (whole, name_index) = self.find(name, value);
        if let Some(index) = whole.filter(|_| indexing != Indexing::NeverIndexed) {
            return encode_int(index, 7, 0x80, dst);
        }
        let (prefix_bits, flags) = match indexing {
            Indexing::Incremental => (6, 0x40),
            Indexing::WithoutIndexing => (4, 0x00),
            Indexing::NeverIndexed => (4, 0x10),
        };
        if let Some(index) = name_index {
            encode_int(index, prefix_bits, flags, dst);
        } else {
            dst.put_u8(flags);
            encode_string(name, self.policy.use_huffman(name), dst);
        }
        encode_string(value, self.policy.use_huffman(value), dst);
        if indexing == Indexing::Incremental {
            self.table.insert(Field::new(name.clone(), value.clone()));
        }
    }

    /// The index of the whole field, if a table holds it, and the best index for its name: the
    /// static table's lowest, else the dynamic table's newest.
    fn find(&self, name: &[u8], value: &[u8]) -> (Option<usize>, Option<usize>) {
        let in_static = static_table::find(name, value);
        if let Some((index, true)) = in_static {
            return (Some(index), Some(index));
        }
        let dynamic = |whole: bool| {
            let found = self
                .table
                .entries
                .iter()
                .position(|entry| entry.name == name && (!whole || entry.value == value));
            found.map(|index| index + static_table::LEN + 1)
        };
        let by_name = in_static.map(|(index, _)| index).or_else(|| dynamic(false));
        (dynamic(true), by_name)
    }
}

/// The values `field` goes out as: its own, or with `split_cookies` a cookie's crumbs, trimmed
/// of outer spaces and tabs, split at each `;` with one space after it dropped.
fn sent_values(field: &Field, split_cookies: bool) -> impl Iterator<Item = Bytes> {
    let split = split_cookies && field.name == "cookie";
    let is_blank = |byte: &u8| *byte == b' ' || *byte == b'\t';
    let value = &field.value;
    let start = value.iter().position(|byte| !is_blank(byte)).unwrap_or(0);
    let end = value
        .iter()
        .rposition(|byte| !is_blank(byte))
        .map_or(start, |last| last + 1);
    let mut rest = Some(if split {
        value.slice(start..end)
    } else {
        value.clone()
    });
    std::iter::from_fn(move || {
        let current = rest.take()?;
        let semicolon = current
            .iter()
            .position(|&byte| byte == b';')
            .filter(|_| split);
        let Some(semicolon) = semicolon else {
            return Some(current);
        };
        let mut tail = current.slice(semicolon + 1..);
        if tail.first() == Some(&b' ') {
            tail.advance(1);
        }
        rest = Some(tail);
        Some(current.slice(..semicolon))
    })
}
