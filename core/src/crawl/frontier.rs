use std::collections::{HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};
use url::Url;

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
}

impl Frontier {
    /// Marks `url` seen, and whether it was not before. A URL is queued at most once in a crawl.
    pub(crate) fn see(&mut self, url: &Url) -> bool {
        self.seen.insert(url.as_str().to_owned())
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
    }

    /// The first URL of the next origin in turn that `ready` accepts. That origin's turn moves
    /// to the back.
    pub(crate) fn next(&mut self, ready: impl Fn(&str) -> bool) -> Option<Queued> {
        let turn = self.turns.iter().position(|origin| ready(origin))?;
        let origin = self.turns.remove(turn)?;
        let queue = self.queues.get_mut(&origin)?;
        let queued = queue.pop_front();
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
    pub(crate) fn len(&self) -> usize {
        self.queues.values().map(VecDeque::len).sum()
    }
}

/// The origin `url` is fetched from, as `scheme://host:port`.
pub(crate) fn origin(url: &Url) -> String {
    url.origin().ascii_serialization()
}

#[cfg(test)]
mod tests {
    use url::Url;

    use super::Frontier;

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
            assert!(frontier.see(&url));
            frontier.push(&url, 0);
        }
        assert!(!frontier.see(&Url::parse("https://a.com/1").unwrap()));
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
    }
}
