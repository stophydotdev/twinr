use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

/// Requests let in while the baseline is measured: Envoy's adaptive concurrency filter pins
/// concurrency this low to see the site's unloaded latency.
const PROBE_LIMIT: usize = 3;
/// Responses to requests let in during a probe that make one baseline.
const PROBE_SAMPLES: u32 = 10;
/// The longest a probe lasts: walls and timeouts give it no samples, and without an end it
/// would hold the site at [`PROBE_LIMIT`] for good.
const PROBE_MAX: Duration = Duration::from_secs(15);
/// How long a baseline stays fresh before the next probe measures it again.
pub(super) const PROBE_EVERY: Duration = Duration::from_secs(60);
/// How far above the baseline a round's mean latency may be and still grow the limit.
const TOLERANCE_PERCENT: u32 = 5;
/// The longest a `Retry-After` pauses a gate, so a far-off date cannot overflow the clock.
const MAX_PAUSE: Duration = Duration::from_secs(3_600);

/// The adaptive limit of one (site, lane), driven by the times it is given so a simulation can
/// run it on a paused clock.
///
/// Latency only grows the limit: once per baseline round trip, by one, when most requests of
/// the round found every slot busy and their mean latency stayed within
/// [`TOLERANCE_PERCENT`] of the baseline. A back-off signal halves it, at most once per baseline
/// round trip and only for a request let in after the last halving, as TCP halves once per
/// window. The baseline is the mean latency of [`PROBE_SAMPLES`] requests let in while at most
/// [`PROBE_LIMIT`] were in flight, measured first and again every [`PROBE_EVERY`]; a mean of an
/// unloaded window, unlike an all-time minimum, is not frozen by one cache hit. A probe that has
/// not filled within [`PROBE_MAX`] ends with the samples it has, or the baseline it had.
#[derive(Debug)]
pub(super) struct Gate {
    pub(super) limit: usize,
    max: usize,
    pub(super) in_flight: usize,
    pub(super) baseline: Option<Duration>,
    probe: Option<Probe>,
    probes: u64,
    next_probe: Instant,
    round: Round,
    pub(super) paused_until: Option<Instant>,
    pub(super) last_backoff: Option<Instant>,
    pub(super) used: Instant,
    pub(super) notify: Arc<Notify>,
}

#[derive(Debug)]
struct Probe {
    id: u64,
    started: Instant,
    samples: u32,
    total: Duration,
}

#[derive(Debug)]
struct Round {
    started: Instant,
    samples: u32,
    saturated: u32,
    total: Duration,
}

/// What a request was let in under, handed back when it finishes.
#[derive(Clone, Copy, Debug)]
pub(super) struct Ticket {
    acquired: Instant,
    probe: Option<u64>,
    saturated: bool,
}

#[derive(Debug)]
pub(super) enum Admit {
    Go(Ticket),
    Paused(Instant),
    /// Every place is taken; a probe holding the site to fewer places ends at the time given.
    Full(Option<Instant>),
}

/// What a finished request says about the site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    Sample(Duration),
    BackOff { pause: Option<Duration> },
    Neutral,
}

impl Gate {
    pub(super) fn new(limit: usize, max: usize, now: Instant) -> Self {
        Self {
            limit,
            max,
            in_flight: 0,
            baseline: None,
            probe: None,
            probes: 0,
            next_probe: now,
            round: Round::new(now),
            paused_until: None,
            last_backoff: None,
            used: now,
            notify: Arc::new(Notify::new()),
        }
    }

    pub(super) fn admit(&mut self, now: Instant) -> Admit {
        self.used = now;
        if let Some(until) = self.paused_until.filter(|until| *until > now) {
            return Admit::Paused(until);
        }
        self.end_expired_probe(now);
        if self.probe.is_none() && now >= self.next_probe {
            self.probes += 1;
            self.probe = Some(Probe {
                id: self.probes,
                started: now,
                samples: 0,
                total: Duration::ZERO,
            });
        }
        let cap = match self.probe {
            Some(_) => self.limit.min(PROBE_LIMIT),
            None => self.limit,
        };
        if self.in_flight >= cap {
            let probe_ends = self.probe.as_ref().map(|probe| probe.started + PROBE_MAX);
            return Admit::Full(probe_ends);
        }
        self.in_flight += 1;
        Admit::Go(Ticket {
            acquired: now,
            probe: self.probe.as_ref().map(|probe| probe.id),
            saturated: self.in_flight == cap,
        })
    }

    pub(super) fn release(&mut self, ticket: Ticket, outcome: Outcome, now: Instant) {
        self.end_expired_probe(now);
        self.in_flight = self.in_flight.saturating_sub(1);
        self.used = now;
        match outcome {
            Outcome::Sample(latency) => self.sample(ticket, latency, now),
            Outcome::BackOff { pause } => self.back_off(ticket, pause, now),
            Outcome::Neutral => {}
        }
    }

    pub(super) fn idle(&self, now: Instant, after: Duration) -> bool {
        self.in_flight == 0
            && now.duration_since(self.used) >= after
            && self.paused_until.is_none_or(|until| until <= now)
    }

    fn back_off(&mut self, ticket: Ticket, pause: Option<Duration>, now: Instant) {
        if let Some(pause) = pause {
            let until = now + pause.min(MAX_PAUSE);
            self.paused_until = Some(self.paused_until.map_or(until, |at| at.max(until)));
        }
        let round_trip = self.baseline.unwrap_or_default();
        let calm = self
            .last_backoff
            .is_none_or(|at| ticket.acquired >= at && now.duration_since(at) >= round_trip);
        if calm {
            self.limit = (self.limit / 2).max(1);
            self.last_backoff = Some(now);
            self.round = Round::new(now);
        }
    }

    fn sample(&mut self, ticket: Ticket, latency: Duration, now: Instant) {
        if self.probe.is_some() {
            self.probe_sample(ticket, latency, now);
            return;
        }
        let Some(baseline) = self.baseline else {
            return;
        };
        self.round.samples += 1;
        self.round.saturated += u32::from(ticket.saturated);
        self.round.total += latency;
        if now.duration_since(self.round.started) < baseline {
            return;
        }
        let mean = self.round.total / self.round.samples;
        let busy = self.round.saturated * 2 > self.round.samples;
        if busy && mean <= baseline * (100 + TOLERANCE_PERCENT) / 100 {
            self.limit = (self.limit + 1).min(self.max);
        }
        self.round = Round::new(now);
    }

    fn probe_sample(&mut self, ticket: Ticket, latency: Duration, now: Instant) {
        let current = |probe: &&mut Probe| ticket.probe == Some(probe.id);
        let Some(probe) = self.probe.as_mut().filter(current) else {
            return;
        };
        probe.samples += 1;
        probe.total += latency;
        if probe.samples >= PROBE_SAMPLES {
            self.end_probe(now);
        }
    }

    /// Ends a probe that has run [`PROBE_MAX`], so a sample that arrives after it is not one of
    /// its samples.
    fn end_expired_probe(&mut self, now: Instant) {
        if self
            .probe
            .as_ref()
            .is_some_and(|probe| now >= probe.started + PROBE_MAX)
        {
            self.end_probe(now);
        }
    }

    /// Ends the probe, taking the mean of its samples as the baseline when it has any.
    fn end_probe(&mut self, now: Instant) {
        let Some(probe) = self.probe.take() else {
            return;
        };
        if probe.samples > 0 {
            self.baseline = Some(probe.total / probe.samples);
        }
        self.next_probe = now + PROBE_EVERY;
        self.round = Round::new(now);
    }
}

impl Round {
    const fn new(now: Instant) -> Self {
        Self {
            started: now,
            samples: 0,
            saturated: 0,
            total: Duration::ZERO,
        }
    }
}

#[cfg(test)]
mod properties;
