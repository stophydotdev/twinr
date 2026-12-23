use std::sync::Arc;

use bytes::{Buf, BufMut, Bytes, BytesMut};

use super::{DEFAULT_TABLE_SIZE, DynamicTable, encode_int, encode_string, static_table};
use crate::h2::{Field, HpackPolicy, IndexLimit, Indexing, NameReference, RuleScope};

/// The bytes RFC 7541 counts for each table entry beyond its name and value.
const ENTRY_OVERHEAD: usize = 32;

/// The most the encoder's own dynamic table holds, whatever size it announced: a peer's
/// `SETTINGS_HEADER_TABLE_SIZE` may name up to 4 GiB. The announced size still goes on the wire
/// as the browser sends it; only the oldest entries past this are forgotten here, which the
/// encoder then never references, while the peer's table keeps every newer one at the same index.
const MAX_TABLE_SIZE: usize = 64 * 1024;

/// Below this table size Firefox indexes no field.
const SMALLEST_INDEXING_TABLE: usize = 128;

/// Encodes the field blocks of one connection. Its dynamic table mirrors the peer's decoder,
/// so blocks must reach the wire in the order they were encoded.
#[derive(Debug)]
pub(crate) struct Encoder {
    pub(super) table: DynamicTable,
    policy: HpackPolicy,
    owed_update: Option<(usize, usize)>,
    /// The table size the peer was last told, which decides what is worth indexing.
    announced: usize,
    /// Moves on whenever the table or its announced size changes, and with them how a field is
    /// encoded.
    generation: u64,
    repeated: Option<Repeated>,
}

/// The last list encoded that left the table as it was, and its bytes: the same list encodes to
/// them again until the table changes.
#[derive(Debug)]
struct Repeated {
    fields: Arc<[Field]>,
    generation: u64,
    block: Vec<u8>,
}

impl Encoder {
    pub(crate) fn new(policy: HpackPolicy) -> Self {
        let mut encoder = Self {
            table: DynamicTable::new(),
            policy,
            owed_update: None,
            announced: DEFAULT_TABLE_SIZE,
            generation: 0,
            repeated: None,
        };
        encoder.set_peer_table_size(u32::try_from(DEFAULT_TABLE_SIZE).unwrap_or(u32::MAX));
        encoder
    }

    pub(crate) fn set_peer_table_size(&mut self, peer_size: u32) {
        let capped = (self.policy.max_table_size).map_or(peer_size, |max| max.min(peer_size));
        let capacity = usize::try_from(capped).unwrap_or(usize::MAX);
        if capacity != self.announced {
            self.announced = capacity;
            self.generation += 1;
            self.table.set_capacity(capacity.min(MAX_TABLE_SIZE));
            let smallest = self
                .owed_update
                .map_or(capacity, |(smallest, _)| smallest.min(capacity));
            self.owed_update = Some((smallest, capacity));
        }
    }

    /// Encodes one field block from `(name, value)` pairs, in order.
    pub(crate) fn encode<'a>(
        &mut self,
        fields: impl IntoIterator<Item = (&'a Bytes, &'a Bytes)>,
        dst: &mut BytesMut,
    ) {
        let owed = self.owed_update.take();
        if let Some((smallest, _)) = owed.filter(|(smallest, latest)| smallest < latest) {
            encode_int(smallest, 5, 0x20, dst);
        }
        if let Some((_, latest)) = owed {
            encode_int(latest, 5, 0x20, dst);
        }
        for (name, value) in fields {
            self.encode_sent(name, value, dst);
        }
    }

    /// Encodes `fields` after the pairs [`encode`](Self::encode) began the block with.
    pub(crate) fn encode_shared(&mut self, fields: &Arc<[Field]>, dst: &mut BytesMut) {
        let current = |kept: &&Repeated| {
            kept.generation == self.generation && Arc::ptr_eq(&kept.fields, fields)
        };
        if let Some(kept) = self.repeated.as_ref().filter(current) {
            return dst.extend_from_slice(&kept.block);
        }
        let (start, generation) = (dst.len(), self.generation);
        for field in fields.iter() {
            self.encode_sent(&field.name, &field.value, dst);
        }
        self.repeated = (generation == self.generation).then(|| Repeated {
            fields: Arc::clone(fields),
            generation,
            block: dst.get(start..).unwrap_or_default().to_vec(),
        });
    }

    fn encode_sent(&mut self, name: &Bytes, value: &Bytes, dst: &mut BytesMut) {
        if !(self.policy.split_cookies && name == "cookie") {
            return self.encode_field(name, value, dst);
        }
        for crumb in split_cookie(value) {
            self.encode_field(name, &crumb, dst);
        }
    }

    fn encode_field(&mut self, name: &Bytes, value: &Bytes, dst: &mut BytesMut) {
        let rule = self.policy.rule(name, value).map(|rule| rule.indexing);
        let mut indexing = rule.unwrap_or(self.policy.default_indexing);
        let literal = indexing == Indexing::NeverIndexed
            || (self.policy.rule_scope == RuleScope::All
                && rule.is_some_and(|rule| rule != Indexing::Incremental));
        if !literal && let Some(index) = self.whole(name, value) {
            return encode_int(index, 7, 0x80, dst);
        }
        let size = name.len() + value.len() + ENTRY_OVERHEAD;
        let capacity = self.announced;
        if indexing == Indexing::Incremental
            && self.policy.index_limit == IndexLimit::HalfTable
            && (size > capacity / 2 || capacity < SMALLEST_INDEXING_TABLE)
        {
            indexing = Indexing::WithoutIndexing;
        }
        let (prefix_bits, flags) = match indexing {
            Indexing::Incremental => (6, 0x40),
            Indexing::WithoutIndexing => (4, 0x00),
            Indexing::NeverIndexed => (4, 0x10),
        };
        if let Some(index) = self.name_index(name, value) {
            encode_int(index, prefix_bits, flags, dst);
        } else {
            dst.put_u8(flags);
            encode_string(name, self.policy.use_huffman(name), dst);
        }
        encode_string(value, self.policy.use_huffman(value), dst);
        if indexing == Indexing::Incremental {
            self.table.insert(Field::new(name.clone(), value.clone()));
            self.generation += 1;
        }
    }

    /// The index of an entry holding both `name` and `value`. The dynamic table is searched
    /// first, which picks what a static-first search would: a field the static table holds whole
    /// goes out by its static index and never enters the dynamic table.
    fn whole(&self, name: &[u8], value: &[u8]) -> Option<usize> {
        let dynamic = self.dynamic(|entry| entry.name == name && entry.value == value);
        dynamic.or_else(|| match static_table::find(name, value) {
            Some((index, true)) => Some(index),
            Some((_, false)) | None => None,
        })
    }

    fn name_index(&self, name: &[u8], value: &[u8]) -> Option<usize> {
        if self.policy.name_reference == NameReference::Last {
            let oldest = self
                .table
                .entries
                .iter()
                .rposition(|entry| entry.name == name);
            let oldest = oldest.map(|index| index + static_table::LEN + 1);
            let whole = self.whole(name, value);
            return whole
                .or(oldest)
                .or_else(|| static_table::last_with_name(name));
        }
        let in_static = static_table::find(name, value).map(|(index, _)| index);
        in_static.or_else(|| self.dynamic(|entry| entry.name == name))
    }

    fn dynamic(&self, matches: impl Fn(&Field) -> bool) -> Option<usize> {
        let found = self.table.entries.iter().position(matches);
        found.map(|index| index + static_table::LEN + 1)
    }
}

fn split_cookie(value: &Bytes) -> impl Iterator<Item = Bytes> {
    let is_blank = |byte: &u8| *byte == b' ' || *byte == b'\t';
    let start = value.iter().position(|byte| !is_blank(byte)).unwrap_or(0);
    let end = value
        .iter()
        .rposition(|byte| !is_blank(byte))
        .map_or(start, |last| last + 1);
    let mut rest = Some(value.slice(start..end));
    std::iter::from_fn(move || {
        let current = rest.take()?;
        let semicolon = current.iter().position(|&byte| byte == b';');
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
