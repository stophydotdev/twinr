use std::sync::Arc;

use super::{Entry, Flight, Resolver};

/// A request waiting on a lookup. Dropped before the lookup answers, as when the request is
/// cancelled, it forgets the lookup if no other request waits on it, so no unanswered entry
/// stays to hold a place in the cache. Each waiter lets go of the lookup under the cache's
/// lock before it counts who is left, so of waiters cancelled at once the last one removes it.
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
        let flight = std::mem::take(&mut self.flight);
        let kept =
            |entry: &Entry| matches!(entry, Entry::Cached(kept) if Arc::ptr_eq(kept, &flight));
        let ours = hosts.get(self.host).is_some_and(kept);
        drop(flight);
        let last =
            |entry: &Entry| matches!(entry, Entry::Cached(only) if Arc::strong_count(only) == 1);
        if ours && hosts.get(self.host).is_some_and(last) {
            hosts.remove(self.host);
        }
    }
}
