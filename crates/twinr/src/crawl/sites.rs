use std::collections::HashMap;
use std::time::Duration;

use tokio::time::Instant;
use url::Url;

use super::robots::Rules;
use crate::limiter::Limiter;

/// How long a robots.txt is trusted before it is fetched again, the most RFC 9309 allows.
const ROBOTS_MAX_AGE: Duration = Duration::from_hours(24);
/// The longest `Crawl-delay` obeyed; a longer one waits this long.
const MAX_CRAWL_DELAY: Duration = Duration::from_secs(60);
/// The most requests in flight to one origin, however high the limiter lets its site go.
const MAX_PER_ORIGIN: usize = 4;

/// What the crawl knows of each origin it sends to: its robots.txt, its requests in flight and
/// when its `Crawl-delay` lets the next one go.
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

    /// Whether `origin`'s robots.txt must be fetched before anything else goes to it: it is
    /// respected, and was never fetched or is a day old.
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

    /// The robots.txt rules of `origin`, once known; everything is allowed when robots.txt is
    /// ignored.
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

    /// Whether a request may go to `origin` now: its robots.txt is known when it must be, it has
    /// fewer in flight than the limiter allows its site, up to 4 and to 1 under a `Crawl-delay`,
    /// and neither the delay nor a `Retry-After` holds it back.
    pub(crate) fn ready(&self, origin: &str, now: Instant) -> bool {
        self.rules(origin).is_some() && self.free(origin, now)
    }

    /// Whether `origin` has room for a request now, robots.txt aside.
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

    /// When `origin` may next send, if its `Crawl-delay` or its site's `Retry-After` holds it.
    pub(crate) fn wake(&self, origin: &str) -> Option<Instant> {
        let next_at = self.by_origin.get(origin).and_then(|site| site.next_at);
        let snapshot = self.limiter.0.snapshot(&host(origin), &self.limiter.1);
        let paused = snapshot.and_then(|snapshot| snapshot.paused_until);
        next_at.max(paused)
    }

    /// Marks a request sent to `origin`, which its `Crawl-delay` then spaces from the next.
    pub(crate) fn sent(&mut self, origin: &str, now: Instant) {
        let delay = self.rules(origin).and_then(|rules| rules.crawl_delay);
        let site = self.by_origin.entry(origin.to_owned()).or_default();
        site.in_flight += 1;
        site.next_at = delay.map(|delay| now + delay.min(MAX_CRAWL_DELAY));
    }

    /// Marks a request to `origin` done.
    pub(crate) fn done(&mut self, origin: &str) {
        let site = self.by_origin.entry(origin.to_owned()).or_default();
        site.in_flight = site.in_flight.saturating_sub(1);
    }

    /// Marks `origin`'s robots.txt as being fetched.
    pub(crate) fn fetching_robots(&mut self, origin: &str) {
        self.by_origin.entry(origin.to_owned()).or_default().robots = Known::Fetching;
    }

    /// Keeps `rules` as `origin`'s robots.txt, fetched now.
    pub(crate) fn fetched_robots(&mut self, origin: &str, rules: Rules) {
        let site = self.by_origin.entry(origin.to_owned()).or_default();
        site.robots = Known::Fetched(rules, Instant::now());
    }
}

/// The host of an origin `scheme://host:port`, as the limiter keys sites.
fn host(origin: &str) -> String {
    let url = Url::parse(origin).ok();
    url.and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_default()
}
