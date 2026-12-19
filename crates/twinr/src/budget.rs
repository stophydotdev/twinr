use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use bytes::Bytes;

use crate::Error;

/// A shared allowance for in-flight and retained response bodies. Clones share the same bytes.
/// Attach it to one or more sessions with [`crate::SessionBuilder::body_budget`].
///
/// A body is charged as it arrives, never its [`crate::RequestBuilder::max_body_size`] up
/// front: its `content-length` once the head declares one, else each HTTP/1.1 chunk as it is
/// read, or an HTTP/2 body once it is whole. A body that does not fit fails with
/// [`Error::BodyBudgetExceeded`] and gives back what it held. After decoding, the decoded length
/// counts, until the last handle to the bytes (including a slice) is dropped. This counts
/// payload bytes, not allocation capacity, temporary decoder buffers or caller copies.
#[derive(Clone, Debug)]
pub struct BodyBudget {
    shared: Arc<Shared>,
}

#[derive(Debug)]
struct Shared {
    limit: usize,
    available: AtomicUsize,
}

impl BodyBudget {
    /// Makes an independent budget of `bytes`. Zero admits only a zero body limit.
    #[must_use]
    pub fn new(bytes: usize) -> Self {
        Self {
            shared: Arc::new(Shared {
                limit: bytes,
                available: AtomicUsize::new(bytes),
            }),
        }
    }

    /// The total allowance in bytes.
    #[must_use]
    pub fn limit(&self) -> usize {
        self.shared.limit
    }

    /// The bytes free at the instant of the call.
    #[must_use]
    pub fn available(&self) -> usize {
        self.shared.available.load(Relaxed)
    }

    /// A reservation of no bytes yet, which a body grows as it arrives.
    pub(crate) fn nothing(&self) -> Reservation {
        Reservation {
            budget: self.clone(),
            bytes: 0,
        }
    }
}

pub(crate) struct Reservation {
    budget: BodyBudget,
    bytes: usize,
}

impl Reservation {
    /// Holds `bytes` in all, taking more from the budget or giving back what is no longer needed.
    pub(crate) fn grow_to(&mut self, bytes: usize) -> Result<(), Error> {
        let free_bytes = &self.budget.shared.available;
        if let Some(more) = bytes.checked_sub(self.bytes) {
            let limit = self.budget.limit();
            let taken = free_bytes.try_update(Relaxed, Relaxed, |free| free.checked_sub(more));
            taken.map_err(|available| Error::BodyBudgetExceeded {
                limit,
                requested: bytes,
                available,
            })?;
        } else {
            free_bytes.fetch_add(self.bytes - bytes, Relaxed);
        }
        self.bytes = bytes;
        Ok(())
    }

    pub(crate) const fn held(&self) -> usize {
        self.bytes
    }

    /// Holds exactly `body`'s length until the last handle to it drops.
    pub(crate) fn retain(mut self, body: Bytes) -> Result<Bytes, Error> {
        self.grow_to(body.len())?;
        if body.is_empty() {
            return Ok(body);
        }
        Ok(Bytes::from_owner(Retained {
            body,
            _reservation: self,
        }))
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.budget.shared.available.fetch_add(self.bytes, Relaxed);
    }
}

struct Retained {
    body: Bytes,
    _reservation: Reservation,
}

impl AsRef<[u8]> for Retained {
    fn as_ref(&self) -> &[u8] {
        &self.body
    }
}

#[cfg(test)]
mod tests;
