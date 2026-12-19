use std::time::Duration;

use std::time::SystemTime;

use tokio::time::Instant;
use twinr_h2::Field;
use url::Url;

use super::{Key, Limiter, Outcome, Ticket, key};
use crate::error::Error;
use crate::verdict::{Verdict, classify};

const OVERLOADED: [u16; 7] = [429, 502, 503, 504, 521, 522, 524];

#[derive(Debug)]
pub(crate) struct Slot {
    held: Option<(Limiter, Key, Ticket)>,
    deadline: Option<Instant>,
    pub(crate) sent: Option<Instant>,
    answered: Option<(u16, Duration)>,
    asked_until: Option<Instant>,
    verdict: Option<Verdict>,
}

impl Slot {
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
