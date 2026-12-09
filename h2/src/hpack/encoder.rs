//! The HPACK encoder: one field block at a time, every representation chosen by policy.

use bytes::{Buf, BufMut, Bytes, BytesMut};

use super::table::DynamicTable;
use super::{DEFAULT_TABLE_SIZE, integer, static_table};
use crate::{Field, HpackPolicy, Indexing};

/// Encodes the field blocks of one connection.
///
/// Its dynamic table mirrors the peer's decoder, so blocks must reach the wire in the order
/// they were encoded.
#[derive(Debug)]
pub struct Encoder {
    table: DynamicTable,
    policy: HpackPolicy,
    owed_update: Option<(usize, usize)>,
}

#[derive(Clone, Copy)]
struct Match {
    whole: Option<usize>,
    name: Option<usize>,
}

impl Encoder {
    /// An encoder that assumes the peer's default table of 4,096 bytes until
    /// [`Self::set_peer_table_size`] says otherwise.
    #[must_use]
    pub fn new(policy: HpackPolicy) -> Self {
        let mut encoder = Self {
            table: DynamicTable::new(DEFAULT_TABLE_SIZE),
            policy,
            owed_update: None,
        };
        encoder.resize(encoder.capped(DEFAULT_TABLE_SIZE));
        encoder
    }

    /// Applies the peer's `SETTINGS_HEADER_TABLE_SIZE`. A resulting change in table size is
    /// announced at the start of the next block.
    pub fn set_peer_table_size(&mut self, peer_size: u32) {
        let peer_size = usize::try_from(peer_size).unwrap_or(usize::MAX);
        self.resize(self.capped(peer_size));
    }

    /// Appends one field block holding `fields`, in order.
    pub fn encode<'a>(&mut self, fields: impl IntoIterator<Item = &'a Field>, dst: &mut BytesMut) {
        if let Some(update) = self.owed_update.take() {
            encode_size_update(update, dst);
        }
        for field in fields {
            self.encode_one(field, dst);
        }
    }

    fn encode_one(&mut self, field: &Field, dst: &mut BytesMut) {
        if self.policy.split_cookies && field.name == "cookie" {
            self.encode_cookie(field, dst);
        } else {
            self.encode_field(&field.name, &field.value, dst);
        }
    }

    fn capped(&self, peer_size: usize) -> usize {
        self.policy
            .max_table_size
            .and_then(|max| usize::try_from(max).ok())
            .map_or(peer_size, |max| max.min(peer_size))
    }

    fn resize(&mut self, capacity: usize) {
        if capacity == self.table.capacity() {
            return;
        }
        self.table.set_capacity(capacity);
        let smallest = self
            .owed_update
            .map_or(capacity, |(smallest, _)| smallest.min(capacity));
        self.owed_update = Some((smallest, capacity));
    }

    fn encode_cookie(&mut self, field: &Field, dst: &mut BytesMut) {
        for crumb in cookie_crumbs(&field.value) {
            self.encode_field(&field.name, &crumb, dst);
        }
    }

    fn encode_field(&mut self, name: &Bytes, value: &Bytes, dst: &mut BytesMut) {
        let indexing = self.policy.indexing(name, value);
        let found = self.find(name, value);
        if indexing != Indexing::NeverIndexed
            && let Some(index) = found.whole
        {
            integer::encode(index, 7, 0x80, dst);
            return;
        }
        let (prefix_bits, flags) = match indexing {
            Indexing::Incremental => (6, 0x40),
            Indexing::WithoutIndexing => (4, 0x00),
            Indexing::NeverIndexed => (4, 0x10),
        };
        if let Some(index) = found.name {
            integer::encode(index, prefix_bits, flags, dst);
        } else {
            dst.put_u8(flags);
            integer::encode_string(name, self.policy.use_huffman(name), dst);
        }
        integer::encode_string(value, self.policy.use_huffman(value), dst);
        if indexing == Indexing::Incremental {
            self.table.insert(Field {
                name: name.clone(),
                value: value.clone(),
            });
        }
    }

    fn find(&self, name: &[u8], value: &[u8]) -> Match {
        let in_static = static_table::find(name, value);
        if let Some((index, true)) = in_static {
            return Match {
                whole: Some(index),
                name: Some(index),
            };
        }
        let in_dynamic = self
            .table
            .find(name, value)
            .map(|(index, whole)| (index + static_table::LEN + 1, whole));
        Match {
            whole: in_dynamic
                .filter(|&(_, whole)| whole)
                .map(|(index, _)| index),
            name: in_static.or(in_dynamic).map(|(index, _)| index),
        }
    }
}

fn encode_size_update((smallest, latest): (usize, usize), dst: &mut BytesMut) {
    if smallest < latest {
        integer::encode(smallest, 5, 0x20, dst);
    }
    integer::encode(latest, 5, 0x20, dst);
}

fn cookie_crumbs(value: &Bytes) -> impl Iterator<Item = Bytes> {
    let is_blank = |byte: &u8| *byte == b' ' || *byte == b'\t';
    let start = value.iter().position(|byte| !is_blank(byte)).unwrap_or(0);
    let end = value
        .iter()
        .rposition(|byte| !is_blank(byte))
        .map_or(start, |last| last + 1);
    let mut rest = Some(value.slice(start..end));
    std::iter::from_fn(move || {
        let current = rest.take()?;
        let Some(semicolon) = current.iter().position(|&byte| byte == b';') else {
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
