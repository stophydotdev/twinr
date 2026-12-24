use std::fmt;
use std::time::SystemTime;

use super::{Cache, Kept, Key};
use crate::session::Session;

/// A response in a session's cache, from [`Session::cache_entries`]. Its `Debug` output leaves out
/// the URL.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct CacheEntry {
    /// Its URL, without fragment, user and password. The query is there and may hold tokens.
    pub url: String,
    /// The site of the page it was loaded for, such as `https://example.com`. A page of another
    /// site never gets it.
    pub top_level_site: String,
    /// The site of the frame in that page it was loaded for, the page's own when in none.
    pub frame_site: String,
    /// Its status.
    pub status: u16,
    /// What it counts for of the cache's size, its body still compressed.
    pub bytes: usize,
    /// When it came from the server, or was last confirmed by it.
    pub received: SystemTime,
    /// Whether it is served without asking the server, as far as its age goes.
    pub fresh: bool,
}

impl fmt::Debug for CacheEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CacheEntry")
            .field("top_level_site", &self.top_level_site)
            .field("frame_site", &self.frame_site)
            .field("status", &self.status)
            .field("bytes", &self.bytes)
            .field("received", &self.received)
            .field("fresh", &self.fresh)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// What the session's [`cache`](crate::SessionBuilder::cache) holds, the least recently used
    /// first; empty without a cache. Looking counts as no use.
    #[must_use]
    pub fn cache_entries(&self) -> Vec<CacheEntry> {
        let cache = self.cache.as_ref();
        cache.map_or_else(Vec::new, |cache| cache.entries(SystemTime::now()))
    }

    /// Drops every response the cache holds for `url`, whichever page loaded it. The fragment, user
    /// and password of `url` do not count. One on its way from the server is not kept either.
    pub fn invalidate_cached(&self, url: &url::Url) {
        if let Some(cache) = &self.cache {
            cache.invalidate(url);
        }
    }

    /// Empties the cache. What is on its way from the server is not kept either.
    pub fn clear_cache(&self) {
        if let Some(cache) = &self.cache {
            cache.clear();
        }
    }
}

impl Cache {
    fn entries(&self, now: SystemTime) -> Vec<CacheEntry> {
        let state = self.lock();
        let shown = |key: &Key, kept: &Kept| CacheEntry {
            url: key.url.clone(),
            top_level_site: key.sites.0.clone(),
            frame_site: key.sites.1.clone(),
            status: kept.entry.status,
            bytes: kept.bytes,
            received: kept.entry.answered,
            fresh: kept.entry.is_fresh(now),
        };
        let by_use = state.used.values();
        by_use
            .filter_map(|key| Some(shown(key, state.kept.get(key)?)))
            .collect()
    }
}
