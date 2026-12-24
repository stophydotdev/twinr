use std::time::Duration;

use std::time::SystemTime;

use tokio::time::Instant;
use twinr_h2::Field;
use url::Url;

use super::{Key, Limiter, Outcome, Ticket, key};
use crate::error::Error;
use crate::response::Response;
use crate::verdict::{Verdict, classify, verdict};

/// Statuses that mean the site, or the gateway in front of it, is overloaded: a 429 whose body
/// never arrived, Cloudflare's 521, 522 and 524, and the gateway errors.
const OVERLOADED: [u16; 7] = [429, 502, 503, 504, 521, 522, 524];

/// One request's place at its site: held from before it is sent until its response is read or
/// it fails, and reported to the limiter when dropped, so a request whose future is dropped
/// gives its place back. Without a limiter it holds nothing.
#[derive(Debug)]
pub(crate) struct Slot {
    held: Option<(Limiter, Key, Ticket)>,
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
                let ticket = limiter.acquire(&key, deadline).await?;
                Some((limiter.clone(), key, ticket))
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
        if self.held.is_none() {
            return;
        }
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

    /// The response was read. Only a limiter needs its verdict, and a 200 is judged by its
    /// headers alone.
    pub(crate) fn read(&mut self, page: &Response) {
        if self.held.is_none() {
            return;
        }
        let body: &[u8] = if page.status == 200 { &[] } else { &page.body };
        self.finished(verdict(page.status, &page.headers, body));
    }

    /// The response head is all this request is judged by, since the caller reads the body.
    pub(crate) fn headed(&mut self, status: u16, headers: &[Field]) {
        if self.held.is_some() {
            self.finished(verdict(status, headers, &[]));
        }
    }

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
        if let Some((limiter, key, ticket)) = self.held.take() {
            limiter.release(&key, ticket, self.outcome(Instant::now()));
        }
    }
}
