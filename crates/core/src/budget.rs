use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use bytes::Bytes;

use crate::Error;

/// A shared allowance for in-flight and retained response bodies. Clones share the same bytes.
/// Attach it to one or more sessions with [`crate::SessionBuilder::body_budget`].
///
/// Each attempt reserves the effective [`crate::RequestBuilder::max_body_size`] before
/// sending, or fails on the first poll with [`Error::BodyBudgetExceeded`]. A refusal spends
/// tokio's cooperative budget, so a task that retries in a loop yields once that budget is spent
/// and cannot starve the requests the budget admitted.
/// After decoding, only the
/// body length counts, until the last handle to the bytes (including a slice) is dropped.
/// This counts payload bytes, not allocation capacity, temporary decoder buffers or caller copies.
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

    pub(crate) fn reserve(&self, requested: usize) -> Result<Reservation, Error> {
        self.shared
            .available
            .try_update(Relaxed, Relaxed, |free| free.checked_sub(requested))
            .map_err(|available| Error::BodyBudgetExceeded {
                limit: self.limit(),
                requested,
                available,
            })?;
        Ok(Reservation {
            budget: self.clone(),
            bytes: requested,
        })
    }
}

pub(crate) struct Reservation {
    budget: BodyBudget,
    bytes: usize,
}

impl Reservation {
    pub(crate) fn retain(mut self, body: Bytes) -> Bytes {
        if body.is_empty() {
            return body;
        }
        let unused = self.bytes - body.len();
        self.bytes = body.len();
        self.budget.shared.available.fetch_add(unused, Relaxed);
        Bytes::from_owner(Retained {
            body,
            _reservation: self,
        })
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
