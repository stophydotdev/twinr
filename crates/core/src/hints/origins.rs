use std::collections::{HashMap, VecDeque};

/// The most hints one ask keeps; Chrome defines fewer.
pub(super) const MAX_HINTS: usize = 64;

/// The hints each origin asked for, the first to ask first.
#[derive(Debug, Default)]
pub(super) struct Origins {
    hints: HashMap<String, Vec<String>>,
    order: VecDeque<String>,
}

impl Origins {
    /// Keeps `hints` for `origin`, the first `MAX_HINTS` of them, forgetting the origin that
    /// asked first past `limit` origins; an empty ask forgets `origin`.
    pub(super) fn insert(&mut self, origin: String, mut hints: Vec<String>, limit: usize) {
        if hints.is_empty() {
            return self.remove(&origin);
        }
        hints.truncate(MAX_HINTS);
        if self.hints.insert(origin.clone(), hints).is_some() {
            return;
        }
        self.order.push_back(origin);
        if self.order.len() > limit {
            let first = self.order.pop_front();
            first.inspect(|first| drop(self.hints.remove(first)));
        }
    }

    pub(super) fn remove(&mut self, origin: &str) {
        if self.hints.remove(origin).is_some() {
            self.order.retain(|kept| kept != origin);
        }
    }

    pub(super) fn get(&self, origin: &str) -> &[String] {
        self.hints.get(origin).map_or(&[], Vec::as_slice)
    }

    pub(super) fn len(&self) -> usize {
        self.hints.len()
    }
}
