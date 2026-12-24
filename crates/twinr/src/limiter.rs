mod gate;
mod slot;

#[cfg(test)]
mod sim;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::futures::Notified;
use tokio::time::Instant;

use crate::error::Error;
use crate::site::registrable;
use gate::{Admit, Gate, Outcome, Ticket};
pub(crate) use slot::Slot;

const INITIAL_LIMIT: usize = 32;
const DEFAULT_MAX: usize = 256;
/// How long a (site, lane) may go without requests before the limiter forgets it.
const FORGET_AFTER: Duration = Duration::from_secs(600);
const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// How many requests may be in flight to one site, learned from how the site answers. Clones
/// share it, so one limiter given to many sessions with [`SessionBuilder::limiter`] holds all of
/// them to one limit per site and lane.
///
/// A site is a registrable domain, such as `example.co.uk` for `www.example.co.uk`, or the host
/// itself when it has none. Each (site, lane) starts at 32 requests in flight, after a short
/// probe at 3 that measures the site's unloaded latency, and stays between 1 and the limiter's
/// maximum.
///
/// - It grows by one per round trip while every slot is busy and latency, from sending a request
///   to its response headers, stays within 5% of the unloaded latency, which is measured again
///   every minute.
/// - It halves, at most once per round trip, on a throttle (a 429, or a 503 with `Retry-After`),
///   a 502, 503, 504, 521, 522 or 524 that is not a bot wall, and a request that timed out after
///   its connection was up. Bot walls, proxy failures, DNS and connect errors leave it alone. A
///   200 is judged by its headers, so a wall told only by its page counts as an answer.
/// - A throttle's `Retry-After`, up to an hour, holds back every request to that site and lane
///   until it passes.
///
/// A request waits for a slot inside its [`SessionBuilder::timeout`] and fails with
/// [`Error::Overloaded`] when none frees in time. A site and lane unused for 10 minutes is
/// forgotten.
///
/// [`SessionBuilder::limiter`]: crate::SessionBuilder::limiter
/// [`SessionBuilder::timeout`]: crate::SessionBuilder::timeout
#[derive(Clone, Debug)]
pub struct Limiter {
    shared: Arc<Shared>,
}

/// One site and lane as the [`Limiter`] sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LimitSnapshot {
    /// How many requests may be in flight.
    pub limit: usize,
    /// How many are in flight now.
    pub in_flight: usize,
    /// The site's unloaded latency, once measured.
    pub baseline: Option<Duration>,
    /// When a `Retry-After` lets requests out again.
    pub paused_until: Option<Instant>,
    /// When the limit last halved.
    pub last_backoff: Option<Instant>,
}

#[derive(Debug)]
struct Shared {
    gates: Mutex<Gates>,
    initial: usize,
    max: usize,
}

#[derive(Debug, Default)]
struct Gates {
    by_key: HashMap<Key, Gate>,
    swept: Option<Instant>,
}

type Key = (String, String);

impl Limiter {
    /// A limiter that lets each site and lane grow to 256 requests in flight.
    #[must_use]
    pub fn new() -> Self {
        Self::with_max(DEFAULT_MAX)
    }

    /// A limiter that never lets more than `max` requests, at least 1, be in flight to one site
    /// and lane.
    #[must_use]
    pub fn with_max(max: usize) -> Self {
        let max = max.max(1);
        let shared = Shared {
            gates: Mutex::default(),
            initial: INITIAL_LIMIT.min(max),
            max,
        };
        Self {
            shared: Arc::new(shared),
        }
    }

    /// The state of `host`'s site in `lane`, or `None` when the limiter has not seen it or has
    /// forgotten it. `host` may be any host of the site.
    #[must_use]
    pub fn snapshot(&self, host: &str, lane: &str) -> Option<LimitSnapshot> {
        let gates = self.gates();
        let gate = gates.by_key.get(&key(host, lane))?;
        Some(LimitSnapshot {
            limit: gate.limit,
            in_flight: gate.in_flight,
            baseline: gate.baseline,
            paused_until: gate.paused_until,
            last_backoff: gate.last_backoff,
        })
    }

    async fn acquire(&self, key: &Key, deadline: Option<Instant>) -> Result<Ticket, Error> {
        loop {
            let notify = self.with_gate(key, |gate| Arc::clone(&gate.notify));
            let mut freed = pin!(notify.notified());
            freed.as_mut().enable();
            let now = Instant::now();
            let wake = match self.with_gate(key, |gate| gate.admit(now)) {
                Admit::Go(ticket) => return Ok(ticket),
                Admit::Paused(until) => Some(until),
                Admit::Full(probe_ends) => [probe_ends, deadline].into_iter().flatten().min(),
            };
            let late = |by: &Instant| now >= *by || wake.is_some_and(|wake| wake > *by);
            deadline
                .filter(late)
                .map_or(Ok(()), |_| Err(overloaded(key)))?;
            wait(freed, wake).await;
        }
    }

    fn release(&self, key: &Key, ticket: Ticket, outcome: Outcome) {
        let now = Instant::now();
        let mut gates = self.gates();
        if let Some(gate) = gates.by_key.get_mut(key) {
            gate.release(ticket, outcome, now);
            gate.notify.notify_waiters();
        }
    }

    fn with_gate<T>(&self, key: &Key, use_gate: impl FnOnce(&mut Gate) -> T) -> T {
        let now = Instant::now();
        let mut gates = self.gates();
        if gates
            .swept
            .is_none_or(|at| now.duration_since(at) >= SWEEP_EVERY)
        {
            gates.by_key.retain(|_, gate| !gate.idle(now, FORGET_AFTER));
            gates.swept = Some(now);
        }
        let Shared { initial, max, .. } = *self.shared;
        let gate = gates
            .by_key
            .entry(key.clone())
            .or_insert_with(|| Gate::new(initial, max, now));
        use_gate(gate)
    }

    fn gates(&self) -> MutexGuard<'_, Gates> {
        self.shared
            .gates
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl Default for Limiter {
    fn default() -> Self {
        Self::new()
    }
}

async fn wait(freed: Pin<&mut Notified<'_>>, wake: Option<Instant>) {
    let wake = wake.unwrap_or_else(|| Instant::now() + FORGET_AFTER);
    tokio::time::timeout_at(wake, freed)
        .await
        .unwrap_or_default();
}

fn overloaded((site, lane): &Key) -> Error {
    let (site, lane) = (site.clone(), lane.clone());
    Error::Overloaded { site, lane }
}

fn key(host: &str, lane: &str) -> Key {
    let site = registrable(host).unwrap_or(host);
    (site.to_owned(), lane.to_owned())
}
