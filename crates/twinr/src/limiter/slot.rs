use std::time::Duration;

use std::time::SystemTime;

use crate::h2::Field;
use tokio::time::Instant;
use url::Url;

use super::{Key, Limiter, Outcome, Ticket, key};
use crate::error::Error;
use crate::verdict::{Verdict, classify};

/// Statuses that mean the site, or the gateway in front of it, is overloaded: a 429 whose body
/// never arrived, Cloudflare's 521, 522 and 524, and the gateway errors.
const OVERLOADED: [u16; 7] = [429, 502, 503, 504, 521, 522, 524];

/// One request's place at its site: held from before it is sent until its response is read or
/// it fails, and reported to the limiter when dropped, so a request whose future is dropped
/// gives its place back. Without a limiter it holds nothing.
#[derive(Debug)]
pub(crate) struct Slot {
    held: Option<Box<(Limiter, Key, Ticket)>>,
    deadline: Option<Instant>,
    /// When the request went out on an established connection; set again for a resend.
    pub(crate) sent: Option<Instant>,
    answered: Option<(u16, Duration)>,
    /// When the `Retry-After` of a throttle's head ends, so it counts even when the body never
    /// arrives.
    asked_until: Option<Instant>,
    verdict: Option<Verdict>,
}

impl Slot {
    /// Waits for a place for a request to `url`, until `deadline`.
    pub(crate) async fn take(
        bound: Option<&(Limiter, String)>,
        url: &Url,
        deadline: Option<Instant>,
    ) -> Result<Self, Error> {
        let held = match bound {
            Some((limiter, lane)) => {
                let key = key(url.host_str().unwrap_or_default(), lane);
                let ticket = Box::pin(limiter.acquire(&key, deadline)).await?;
                Some(Box::new((limiter.clone(), key, ticket)))
            }
            None => None,
        };
        Ok(Self {
            held,
            deadline,
            sent: None,
            answered: None,
            asked_until: None,
            verdict: None,
        })
    }

    /// The response head arrived with `status` and `headers`.
    pub(crate) fn answered(&mut self, status: u16, headers: &[Field]) {
        let latency = self.sent.map_or(Duration::ZERO, |sent| sent.elapsed());
        self.answered = Some((status, latency));
        let heard = classify(status, headers, &[], SystemTime::now());
        self.asked_until = if let Verdict::Throttled {
            retry_after: Some(wait),
        } = heard
        {
            Instant::now().checked_add(wait)
        } else {
            None
        };
    }

    /// The response was read and classified.
    pub(crate) const fn finished(&mut self, verdict: Verdict) {
        self.verdict = Some(verdict);
    }

    pub(super) fn outcome(&self, now: Instant) -> Outcome {
        let timed_out = self.deadline.is_some_and(|deadline| now >= deadline);
        let asked = self
            .asked_until
            .map(|until| until.saturating_duration_since(now));
        match (self.verdict, self.answered) {
            (Some(Verdict::Throttled { retry_after }), _) => {
                Outcome::BackOff { pause: retry_after }
            }
            (Some(Verdict::Walled { .. }), _) => Outcome::Neutral,
            (_, Some((status, _))) if OVERLOADED.contains(&status) => {
                Outcome::BackOff { pause: asked }
            }
            (None, _) if timed_out && self.sent.is_some() => Outcome::BackOff { pause: None },
            (_, Some((_, latency))) => Outcome::Sample(latency),
            (_, None) => Outcome::Neutral,
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Some(held) = self.held.take() {
            let (limiter, key, ticket) = *held;
            limiter.release(&key, ticket, self.outcome(Instant::now()));
        }
    }
}
