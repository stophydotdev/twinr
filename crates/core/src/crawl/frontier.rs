use std::collections::{HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};
use url::Url;

/// The most URLs a crawl queues at once; a URL found past it is dropped.
pub(crate) const MAX_QUEUED: usize = 100_000;
/// The most URLs a crawl remembers having seen; a URL found past it is dropped.
const MAX_SEEN: usize = 1_000_000;
/// The most sitemap files one crawl reads, indexes included.
const MAX_SITEMAPS: usize = 1_000;

/// Whether a URL found is new to the crawl.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Seen {
    /// Not seen before, and now remembered.
    New,
    /// Seen before.
    Before,
    /// Not seen before, but the crawl holds as many URLs as it may.
    Full,
}

/// A URL waiting to be fetched, and how many links away from a seed or sitemap it is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Queued {
    pub(crate) url: String,
    pub(crate) depth: usize,
}

/// The URLs still to fetch: one first-in first-out queue per origin, taken from in turn so one
/// origin's long queue or slow answers never starve another.
#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct Frontier {
    queues: HashMap<String, VecDeque<Queued>>,
    turns: VecDeque<String>,
    seen: HashSet<String>,
    #[serde(default)]
    sitemaps: usize,
    /// How many URLs the queues hold, kept as they change so checking the cap costs nothing.
    #[serde(skip)]
    queued: usize,
}

impl Frontier {
    /// Marks `url` seen unless the crawl is full. A URL is queued at most once in a crawl.
    pub(crate) fn see(&mut self, url: &Url) -> Seen {
        if self.seen.contains(url.as_str()) {
            Seen::Before
        } else if self.seen.len() >= MAX_SEEN || self.len() >= MAX_QUEUED {
            Seen::Full
        } else {
            self.seen.insert(url.as_str().to_owned());
            Seen::New
        }
    }

    /// Marks the sitemap `url` seen, and whether it is new and within the crawl's sitemap count.
    pub(crate) fn see_sitemap(&mut self, url: &Url) -> bool {
        let fresh = self.sitemaps < MAX_SITEMAPS && self.see(url) == Seen::New;
        self.sitemaps += usize::from(fresh);
        fresh
    }

    /// Queues `url`, last in its origin's queue.
    pub(crate) fn push(&mut self, url: &Url, depth: usize) {
        let origin = origin(url);
        let queue = self.queues.entry(origin.clone()).or_default();
        if queue.is_empty() {
            self.turns.push_back(origin);
        }
        let url = url.as_str().to_owned();
        queue.push_back(Queued { url, depth });
        self.queued += 1;
    }

    /// Puts `queued` back at the front of its origin's queue, as it was before it was taken.
    pub(crate) fn put_back(&mut self, queued: Queued) {
        let Some(url) = Url::parse(&queued.url).ok() else {
            return;
        };
        let origin = origin(&url);
        let queue = self.queues.entry(origin.clone()).or_default();
        if queue.is_empty() {
            self.turns.push_front(origin);
        }
        queue.push_front(queued);
        self.queued += 1;
    }

    /// The first URL of the next origin in turn that `ready` accepts. That origin's turn moves
    /// to the back.
    pub(crate) fn next(&mut self, ready: impl Fn(&str) -> bool) -> Option<Queued> {
        let turn = self.turns.iter().position(|origin| ready(origin))?;
        let origin = self.turns.remove(turn)?;
        let queue = self.queues.get_mut(&origin)?;
        let queued = queue.pop_front();
        self.queued -= usize::from(queued.is_some());
        if queue.is_empty() {
            self.queues.remove(&origin);
        } else {
            self.turns.push_back(origin);
        }
        queued
    }

    /// The origins with URLs queued, the next in turn first.
    pub(crate) fn origins(&self) -> impl Iterator<Item = &str> {
        self.turns.iter().map(String::as_str)
    }

    /// How many URLs are queued.
    pub(crate) const fn len(&self) -> usize {
        self.queued
    }

    /// Counts the queues again, as a frontier read from a checkpoint must.
    pub(crate) fn recount(&mut self) {
        self.queued = self.queues.values().map(VecDeque::len).sum();
    }
}

/// The origin `url` is fetched from, as `scheme://host:port`.
pub(crate) fn origin(url: &Url) -> String {
    url.origin().ascii_serialization()
}

#[cfg(test)]
mod tests {
    use url::Url;

    use super::{Frontier, MAX_QUEUED, MAX_SITEMAPS, Seen};

    #[test]
    fn origins_take_turns_and_each_keeps_its_order() {
        let mut frontier = Frontier::default();
        for url in [
            "https://a.com/1",
            "https://a.com/2",
            "https://a.com/3",
            "https://b.com/1",
            "https://c.com/1",
        ] {
            let url = Url::parse(url).unwrap();
            assert_eq!(frontier.see(&url), Seen::New);
            frontier.push(&url, 0);
        }
        assert_eq!(
            frontier.see(&Url::parse("https://a.com/1").unwrap()),
            Seen::Before
        );
        let mut order = Vec::new();
        while let Some(queued) = frontier.next(|origin| origin != "https://c.com") {
            order.push(queued.url);
        }
        let expected = [
            "https://a.com/1",
            "https://b.com/1",
            "https://a.com/2",
            "https://a.com/3",
        ];
        assert_eq!(order, expected);
        assert_eq!(frontier.origins().collect::<Vec<_>>(), ["https://c.com"]);
        let taken = frontier.next(|_| true).unwrap();
        frontier.put_back(taken);
        assert_eq!(frontier.len(), 1);
        let saved = serde_json::to_string(&frontier).unwrap();
        let mut resumed: Frontier = serde_json::from_str(&saved).unwrap();
        resumed.recount();
        assert_eq!(resumed.len(), 1);
    }

    #[test]
    fn a_full_frontier_drops_new_urls_and_sitemaps_stop_at_their_count() {
        let mut frontier = Frontier::default();
        for page in 0..MAX_QUEUED {
            let url = Url::parse(&format!("https://a.com/{page}")).unwrap();
            assert_eq!(frontier.see(&url), Seen::New);
            frontier.push(&url, 0);
        }
        let late = Url::parse("https://a.com/late").unwrap();
        assert_eq!(frontier.see(&late), Seen::Full);
        frontier.next(|_| true).unwrap();
        assert_eq!(frontier.see(&late), Seen::New);
        let sitemap = |index: usize| Url::parse(&format!("https://b.com/{index}.xml")).unwrap();
        let fresh = (0..MAX_SITEMAPS + 10).filter(|&index| frontier.see_sitemap(&sitemap(index)));
        assert_eq!(fresh.count(), MAX_SITEMAPS);
        assert!(!frontier.see_sitemap(&sitemap(0)));
    }
}
