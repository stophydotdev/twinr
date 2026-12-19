use std::collections::HashMap;
use std::time::Duration;

use tokio::time::Instant;
use url::Url;

use super::robots::Rules;
use crate::limiter::Limiter;

/// The longest RFC 9309 lets a crawler trust a robots.txt before fetching it again.
const ROBOTS_MAX_AGE: Duration = Duration::from_hours(24);
const MAX_CRAWL_DELAY: Duration = Duration::from_secs(60);
const MAX_PER_ORIGIN: usize = 4;

pub(crate) struct Sites {
    by_origin: HashMap<String, Site>,
    pub(crate) limiter: (Limiter, String),
    respect: bool,
}

#[derive(Default)]
struct Site {
    robots: Known,
    in_flight: usize,
    next_at: Option<Instant>,
}

#[derive(Default)]
enum Known {
    #[default]
    Unknown,
    Fetching,
    Fetched(Rules, Instant),
}

impl Sites {
    pub(crate) fn new(limiter: (Limiter, String), respect: bool) -> Self {
        Self {
            by_origin: HashMap::new(),
            limiter,
            respect,
        }
    }

    pub(crate) fn needs_robots(&self, origin: &str, now: Instant) -> bool {
        let site = self.by_origin.get(origin);
        let robots = site.map(|site| &site.robots);
        self.respect
            && match robots {
                None | Some(Known::Unknown) => true,
                Some(Known::Fetching) => false,
                Some(Known::Fetched(_, at)) => now.duration_since(*at) >= ROBOTS_MAX_AGE,
            }
    }

    pub(crate) fn rules(&self, origin: &str) -> Option<&Rules> {
        static ALLOW_ALL: Rules = Rules::allow_all();
        if !self.respect {
            return Some(&ALLOW_ALL);
        }
        match &self.by_origin.get(origin)?.robots {
            Known::Fetched(rules, _) => Some(rules),
            Known::Unknown | Known::Fetching => None,
        }
    }

    pub(crate) fn ready(&self, origin: &str, now: Instant) -> bool {
        self.rules(origin).is_some() && self.free(origin, now)
    }

    pub(crate) fn free(&self, origin: &str, now: Instant) -> bool {
        let site = self.by_origin.get(origin);
        let in_flight = site.map_or(0, |site| site.in_flight);
        let delayed = self
            .rules(origin)
            .and_then(|rules| rules.crawl_delay)
            .is_some();
        let snapshot = self.limiter.0.snapshot(&host(origin), &self.limiter.1);
        let cap = snapshot.map_or(1, |snapshot| snapshot.limit.min(MAX_PER_ORIGIN));
        let cap = if delayed { 1 } else { cap };
        in_flight < cap && self.wake(origin).is_none_or(|wake| wake <= now)
    }

    pub(crate) fn wake(&self, origin: &str) -> Option<Instant> {
        let next_at = self.by_origin.get(origin).and_then(|site| site.next_at);
        let snapshot = self.limiter.0.snapshot(&host(origin), &self.limiter.1);
        let paused = snapshot.and_then(|snapshot| snapshot.paused_until);
        next_at.max(paused)
    }

    pub(crate) fn sent(&mut self, origin: &str, now: Instant) {
        let delay = self.rules(origin).and_then(|rules| rules.crawl_delay);
        let site = self.by_origin.entry(origin.to_owned()).or_default();
        site.in_flight += 1;
        site.next_at = delay.map(|delay| now + delay.min(MAX_CRAWL_DELAY));
    }

    pub(crate) fn done(&mut self, origin: &str) {
        let site = self.by_origin.entry(origin.to_owned()).or_default();
        site.in_flight = site.in_flight.saturating_sub(1);
    }

    pub(crate) fn fetching_robots(&mut self, origin: &str) {
        self.by_origin.entry(origin.to_owned()).or_default().robots = Known::Fetching;
    }

    pub(crate) fn fetched_robots(&mut self, origin: &str, rules: Rules) {
        let site = self.by_origin.entry(origin.to_owned()).or_default();
        site.robots = Known::Fetched(rules, Instant::now());
    }
}

fn host(origin: &str) -> String {
    let url = Url::parse(origin).ok();
    url.and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_default()
}
