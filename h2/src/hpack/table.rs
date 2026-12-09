//! The HPACK dynamic table (RFC 7541 section 4): newest entry first, oldest evicted first.

use std::collections::VecDeque;

use crate::Field;

#[derive(Debug)]
pub(crate) struct DynamicTable {
    entries: VecDeque<Field>,
    size: usize,
    capacity: usize,
}

impl DynamicTable {
    pub(crate) const fn new(capacity: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            size: 0,
            capacity,
        }
    }

    pub(crate) const fn capacity(&self) -> usize {
        self.capacity
    }

    #[cfg(test)]
    pub(crate) const fn size(&self) -> usize {
        self.size
    }

    pub(crate) fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity;
        self.evict_to(capacity);
    }

    /// Adds a field as the newest entry. One larger than the whole table empties it instead,
    /// as RFC 7541 section 4.4 requires.
    pub(crate) fn insert(&mut self, field: Field) {
        let size = field.size();
        let Some(room) = self.capacity.checked_sub(size) else {
            self.entries.clear();
            self.size = 0;
            return;
        };
        self.evict_to(room);
        self.size += size;
        self.entries.push_front(field);
    }

    /// The entry at a 0-based index, newest first.
    pub(crate) fn get(&self, index: usize) -> Option<&Field> {
        self.entries.get(index)
    }

    /// The best match for a field: `(0-based index, whole field matched)`. A whole match wins;
    /// otherwise the newest entry with the same name.
    pub(crate) fn find(&self, name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
        let whole = self
            .entries
            .iter()
            .position(|entry| entry.name == name && entry.value == value);
        if let Some(index) = whole {
            return Some((index, true));
        }
        self.entries
            .iter()
            .position(|entry| entry.name == name)
            .map(|index| (index, false))
    }

    fn evict_to(&mut self, limit: usize) {
        while self.size > limit
            && let Some(oldest) = self.entries.pop_back()
        {
            self.size -= oldest.size();
        }
    }
}
