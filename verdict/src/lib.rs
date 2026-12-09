//! Block verdicts for twinr: classify a response as ok, hollow, walled or throttled.
//!
//! [`classify`] is pure and synchronous: it reads a [`Response`] and the current time, does no I/O
//! and allocates nothing. Walls are plain data in `table.rs`; the order of evaluation is walls,
//! then throttling, then hollow pages.

mod ascii;
mod bigrams;
mod hollow;
mod html;
mod reference;
mod response;
mod retry_after;
mod rule;
mod table;
mod types;

#[cfg(test)]
mod tests;

use std::time::SystemTime;

pub use response::{MAX_BODY_BYTES, Response};
pub use types::{Vendor, Verdict};

const TOO_MANY_REQUESTS: u16 = 429;
const SERVICE_UNAVAILABLE: u16 = 503;

/// Classifies one response. `now` turns a `Retry-After` date into a wait.
///
/// A 429 is throttled with or without `Retry-After`; a 503 only when `Retry-After` parses, since a
/// bare 503 is an outage and not a request to slow down. A wall always wins over throttling.
#[must_use]
pub fn classify(response: &Response<'_>, now: SystemTime) -> Verdict {
    if let Some(rule) = rule::first_match(table::WALLS, response) {
        return Verdict::Walled {
            vendor: rule.vendor,
            signal: rule.signal,
        };
    }
    let asked = response
        .header("retry-after")
        .and_then(|value| retry_after::parse(value, now));
    match (response.status, asked) {
        (TOO_MANY_REQUESTS, retry_after) | (SERVICE_UNAVAILABLE, retry_after @ Some(_)) => {
            Verdict::Throttled { retry_after }
        }
        _ if hollow::is_hollow(response) => Verdict::Hollow,
        _ => Verdict::Ok,
    }
}
