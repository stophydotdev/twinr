//! A crawler over a [`Session`], behind the `crawl` feature.
//!
//! ```no_run
//! # async fn run(session: twinr::Session) -> Result<(), twinr::Error> {
//! use twinr::crawl::{Crawl, Robots, Scope};
//!
//! let mut crawl = session
//!     .crawl("https://shop.com/")
//!     .scope(Scope::Site)
//!     .max_pages(10_000)
//!     .max_depth(5)
//!     .robots(Robots::Respect)
//!     .sitemaps(true)
//!     .build()?;
//! while let Some(page) = crawl.next().await {
//!     let page = page?;
//!     println!("{} {:?}", page.response.url, page.response.verdict);
//! }
//! crawl.save("shop.ckpt").await?;
//! let resumed = Crawl::resume(&session, "shop.ckpt").await?;
//! println!("{:?}", resumed.stats());
//! # Ok(())
//! # }
//! ```

mod address;
mod checkpoint;
mod frontier;
mod html;
mod robots;
mod run;
mod sitemap;
mod sites;

#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};
use tokio::task::{Id, JoinSet};
use url::Url;

use crate::error::Error;
use crate::limiter::Limiter;
use crate::response::Response;
use crate::session::Session;
pub use address::Scope;
use address::normalize;
use frontier::{Frontier, Seen};
pub use robots::Robots;
use run::{Event, Work};
use sites::Sites;

/// The lane a crawl's own limiter holds its requests in, when its session has no limiter.
const LANE: &str = "crawl";

impl Session {
    /// Starts building a crawl from `seed` with this session's persona, cookies and limiter.
    pub fn crawl(&self, seed: &str) -> CrawlBuilder {
        CrawlBuilder {
            session: self.clone(),
            settings: Settings {
                seeds: vec![seed.to_owned()],
                scope: Scope::Site,
                max_pages: 10_000,
                max_depth: 16,
                robots: Robots::Respect,
                sitemaps: false,
                concurrency: 8,
                agent: None,
            },
        }
    }
}

/// A crawl being set up, from [`Session::crawl`].
#[must_use = "a crawl builder does nothing until it is built"]
#[derive(Debug)]
pub struct CrawlBuilder {
    session: Session,
    settings: Settings,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Settings {
    seeds: Vec<String>,
    scope: Scope,
    max_pages: usize,
    max_depth: usize,
    robots: Robots,
    sitemaps: bool,
    concurrency: usize,
    agent: Option<String>,
}

impl CrawlBuilder {
    /// Adds another URL to start from, fetched after the ones before it.
    pub fn seed(mut self, url: &str) -> Self {
        self.settings.seeds.push(url.to_owned());
        self
    }

    /// Which URLs the crawl follows; [`Scope::Site`] by default.
    pub fn scope(mut self, scope: Scope) -> Self {
        self.settings.scope = scope;
        self
    }

    /// How many pages the crawl fetches at most, redirects and failures included; 10,000 by
    /// default.
    pub const fn max_pages(mut self, pages: usize) -> Self {
        self.settings.max_pages = pages;
        self
    }

    /// How many links away from a seed or sitemap the crawl goes; 16 by default.
    pub const fn max_depth(mut self, depth: usize) -> Self {
        self.settings.max_depth = depth;
        self
    }

    /// Whether robots.txt is obeyed; [`Robots::Respect`] by default.
    pub const fn robots(mut self, robots: Robots) -> Self {
        self.settings.robots = robots;
        self
    }

    /// Whether the crawl reads each origin's sitemaps, from its robots.txt `Sitemap:` lines and
    /// `/sitemap.xml`, when it has fewer URLs queued than pages left to fetch; off by default.
    pub const fn sitemaps(mut self, read: bool) -> Self {
        self.settings.sitemaps = read;
        self
    }

    /// How many requests the crawl has in flight at most across origins; 8 by default, at least 1.
    pub fn concurrency(mut self, requests: usize) -> Self {
        self.settings.concurrency = requests.max(1);
        self
    }

    /// The product token robots.txt groups are matched against, such as `shopbot`; without one
    /// only the `*` groups apply.
    pub fn agent(mut self, token: &str) -> Self {
        self.settings.agent = Some(token.to_owned());
        self
    }

    /// Checks the seeds and starts the crawl. Nothing is fetched until [`Crawl::next`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidUrl`] for a seed or [`Scope::Prefix`] that is not an `http` or `https`
    /// URL.
    pub fn build(mut self) -> Result<Crawl, Error> {
        let seeds = self.settings.seeds.iter().map(|seed| parse(seed));
        let seeds = seeds.collect::<Result<Vec<_>, _>>()?;
        if let Scope::Prefix(prefix) = &self.settings.scope {
            self.settings.scope = Scope::Prefix(parse(prefix)?.into());
        }
        let mut crawl = Crawl::new(&self.session, self.settings);
        for seed in seeds {
            crawl.enqueue(&seed, 0);
        }
        Ok(crawl)
    }
}

/// A crawl in progress: a lazy stream of pages, fetched as [`Crawl::next`] is awaited.
///
/// URLs wait in one queue per origin, and origins take turns. Every request goes through the
/// session's [`Limiter`], or the crawl's own when the session has none, so a site's throttles
/// slow it down and its `Retry-After` holds it back; at most 4 requests are in flight to one
/// origin, and 1 under a robots.txt `Crawl-delay`, which spaces them by up to a minute. A
/// robots.txt is fetched before an origin's first page and again a day later.
///
/// A walled or throttled page is yielded with its verdict and counted, and its links are not
/// followed; the crawl never sends it again, though the session's own retries apply to every
/// request. A page whose visible text, at 20 words or more, is the same as an earlier page's is
/// skipped as a duplicate.
#[must_use = "a crawl is lazy: nothing happens until `.next()` is awaited"]
pub struct Crawl {
    session: Session,
    settings: Settings,
    seeds: Vec<Url>,
    frontier: Frontier,
    sitemaps: VecDeque<String>,
    fingerprints: HashSet<u64>,
    stats: Stats,
    started: usize,
    sites: Sites,
    tasks: JoinSet<Event>,
    running: HashMap<Id, Work>,
}

/// One page a crawl fetched.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Page {
    /// The response the page ended on, with its verdict.
    pub response: Response,
    /// How many links away from a seed or sitemap it is.
    pub depth: usize,
    /// Its `<link rel=canonical>`, kept as it says and never followed or deduplicated by.
    pub canonical: Option<Url>,
}

/// What a crawl has done so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Stats {
    /// Pages yielded, walled and throttled ones included.
    pub pages: usize,
    /// Pages whose request failed, yielded as errors.
    pub errors: usize,
    /// Pages a bot wall answered.
    pub walled: usize,
    /// Pages a throttle answered.
    pub throttled: usize,
    /// URLs found but not fetched or yielded.
    pub skipped: Skipped,
}

/// Why URLs were not crawled.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Skipped {
    /// robots.txt disallowed them.
    pub robots: usize,
    /// They were outside the crawl's [`Scope`].
    pub off_scope: usize,
    /// They were further than the crawl's maximum depth.
    pub depth: usize,
    /// Their visible text repeated an earlier page's.
    pub duplicate: usize,
    /// The crawl already queued 100,000 URLs, or remembered 1,000,000, when they were found.
    #[serde(default)]
    pub full: usize,
}

impl Crawl {
    fn new(session: &Session, settings: Settings) -> Self {
        let limiter = session.inner.limiter.clone();
        let limiter = limiter.unwrap_or_else(|| (Limiter::new(), LANE.to_owned()));
        let seeds = settings.seeds.iter().filter_map(|seed| parse(seed).ok());
        Self {
            session: session.clone(),
            seeds: seeds.collect(),
            sites: Sites::new(limiter, settings.robots == Robots::Respect),
            settings,
            frontier: Frontier::default(),
            sitemaps: VecDeque::new(),
            fingerprints: HashSet::new(),
            stats: Stats::default(),
            started: 0,
            tasks: JoinSet::new(),
            running: HashMap::new(),
        }
    }

    /// What the crawl has done so far.
    #[must_use]
    pub const fn stats(&self) -> Stats {
        self.stats
    }

    /// Queues `url` unless it was seen, is out of scope or too deep, counting why it was not.
    fn enqueue(&mut self, url: &Url, depth: usize) {
        match self.frontier.see(url) {
            Seen::New => {}
            Seen::Before => return,
            Seen::Full => {
                self.stats.skipped.full += 1;
                return;
            }
        }
        if !self.settings.scope.holds(&self.seeds, url) {
            self.stats.skipped.off_scope += 1;
        } else if depth > self.settings.max_depth {
            self.stats.skipped.depth += 1;
        } else {
            self.frontier.push(url, depth);
        }
    }
}

fn parse(url: &str) -> Result<Url, Error> {
    let parsed = Url::parse(url).ok().and_then(normalize);
    parsed.ok_or_else(|| Error::InvalidUrl(format!("{url:?} is not an http or https URL")))
}

impl std::fmt::Debug for Crawl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Crawl")
            .field("settings", &self.settings)
            .field("queued", &self.frontier.len())
            .field("in_flight", &self.running.len())
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}
