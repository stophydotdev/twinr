use std::sync::Arc;

use super::{Entry, Flight, Resolver};

/// A request waiting on a lookup. Dropped before the lookup answers, as when the request is
/// cancelled, it forgets the lookup if no other request waits on it, so no unanswered entry
/// stays to hold a place in the cache.
pub(super) struct Asking<'a> {
    pub(super) resolver: &'a Resolver,
    pub(super) host: &'a str,
    pub(super) flight: Arc<Flight>,
}

impl Drop for Asking<'_> {
    fn drop(&mut self) {
        if self.flight.answer.get().is_some() {
            return;
        }
        let mut hosts = self.resolver.lock();
        let alone = |entry: &Entry| {
            matches!(entry, Entry::Cached(kept) if Arc::ptr_eq(kept, &self.flight))
                && Arc::strong_count(&self.flight) == 2
        };
        if hosts.get(self.host).is_some_and(alone) {
            hosts.remove(self.host);
        }
    }
}
