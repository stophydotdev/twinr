use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::Bytes;

use crate::Error;

/// A shared allowance for in-flight and retained response bodies. Clones share the same bytes.
/// Attach it to one or more sessions with [`crate::SessionBuilder::body_budget`].
///
/// A body is charged as it arrives, never its [`crate::RequestBuilder::max_body_size`] nor the
/// length it announces up front: an HTTP/2 body by each DATA payload as the connection
/// receives it, an HTTP/1.1 body by each chunk as it is read, so a `HEAD`, 204 or 304 is charged
/// nothing and a peer that announces a large body and stalls holds only what it sent. A body
/// that does not fit fails with [`Error::BodyBudgetExceeded`] and gives back what it held; a
/// request that stops, cancelled, timed out or dropped, gives back what it held at once.
/// After decoding, the decoded length
/// counts, until the last handle to the bytes (including a slice) is dropped. A body read as a
/// [`ResponseStream`](crate::ResponseStream) is charged for what arrived and was not read yet,
/// and for each chunk read until its last handle drops. This counts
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

    /// Takes `bytes` of what this holds into a reservation of their own.
    fn split(&mut self, bytes: usize) -> Self {
        let bytes = bytes.min(self.bytes);
        self.bytes -= bytes;
        Self {
            budget: self.budget.clone(),
            bytes,
        }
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

/// A request's reservation where both the request and its HTTP/2 connection reach it: the
/// connection grows it by each DATA payload as it arrives. The request's handle, from
/// [`new`](Self::new), gives it back as soon as the request lets go of it, on a cancel, a
/// timeout, a redirect or an error, without waiting for the connection to see the stream end;
/// the connection then charges nothing more.
pub(crate) struct Charged {
    shared: Arc<Mutex<(Option<Reservation>, Option<Error>)>>,
    request: bool,
}

impl Charged {
    pub(crate) fn new(reservation: Reservation) -> Self {
        Self {
            shared: Arc::new(Mutex::new((Some(reservation), None))),
            request: true,
        }
    }

    /// The connection's side: grows the reservation by each payload, and keeps the refusal for
    /// [`take`](Self::take) when the budget cannot hold one.
    pub(crate) fn h2(&self) -> twinr_h2::Charge {
        let connection = Self {
            shared: Arc::clone(&self.shared),
            request: false,
        };
        twinr_h2::Charge(Box::new(move |bytes| connection.charge(bytes)))
    }

    fn charge(&self, bytes: usize) -> bool {
        let mut charged = self.lock();
        let (reservation, refused) = &mut *charged;
        let Some(reservation) = reservation.as_mut() else {
            return true;
        };
        let grown = reservation.grow_to(reservation.held().saturating_add(bytes));
        grown.map_err(|error| *refused = Some(error)).is_ok()
    }

    /// The budget this charges, until the reservation is taken.
    pub(crate) fn budget(&self) -> Option<BodyBudget> {
        self.lock().0.as_ref().map(|held| held.budget.clone())
    }

    /// Charges a payload of `bytes` read outside an HTTP/2 connection.
    pub(crate) fn read(&self, bytes: usize) -> Result<(), Error> {
        self.charge(bytes);
        self.lock().1.take().map_or(Ok(()), Err)
    }

    /// `chunk`, already charged, with its charge moved onto it until its last handle drops.
    pub(crate) fn hand_over(&self, chunk: Bytes) -> Result<Bytes, Error> {
        let held = self.lock().0.as_mut().map(|held| held.split(chunk.len()));
        match held {
            Some(held) => held.retain(chunk),
            None => Ok(chunk),
        }
    }

    /// The reservation, and why the budget refused a payload if it did; afterwards the
    /// connection charges nothing more.
    pub(crate) fn take(&self) -> (Option<Reservation>, Option<Error>) {
        let mut charged = self.lock();
        (charged.0.take(), charged.1.take())
    }

    fn lock(&self) -> MutexGuard<'_, (Option<Reservation>, Option<Error>)> {
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Charged {
    fn drop(&mut self) {
        if self.request {
            drop(self.take());
        }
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
mod properties;
#[cfg(test)]
mod tests;
