use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::SystemTime;

use bytes::Bytes;
use twinr_h2::Field;

use crate::budget::BodyBudget;
use crate::response::{Answer, Body};
pub use entries::CacheEntry;
pub(crate) use filling::Filling;
use key::Key;
pub(crate) use key::Partition;
pub(crate) use lookup::{Asked, Lookup, Storing};
pub(crate) use placed::Placed;
use selected::Selected;

/// How a request uses its session's [`cache`](crate::SessionBuilder::cache), as the `cache` option
/// of JavaScript's `fetch()` says. The headers a browser adds for a mode go out whether the session
/// has a cache or not, on every redirect too.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CacheMode {
    /// A fresh response is taken from the cache, a stale one is checked with the server.
    #[default]
    Default,
    /// Whatever is cached is checked with the server first, as a page is when the user reloads it:
    /// `cache-control: max-age=0`, `fetch()`'s `no-cache`.
    Revalidate,
    /// Nothing is taken from the cache, but the response is kept in it, as when the user reloads
    /// a page without its cache: `pragma: no-cache` and `cache-control: no-cache`, `fetch()`'s
    /// `reload`.
    Reload,
    /// Whatever is cached is taken, however old, and only what is missing is asked for, as when the
    /// user goes back to a page: `fetch()`'s `force-cache`. A response that varies by a header
    /// this request sends otherwise is still checked with the server.
    ForceCache,
    /// As [`ForceCache`](Self::ForceCache), but nothing is ever asked for: `fetch()`'s
    /// `only-if-cached`. What is missing fails with [`Error::NotCached`](crate::Error::NotCached),
    /// as does any request on a session without a cache. A page's request then stays on the page's
    /// own origin, and fails with [`Error::Cors`](crate::Error::Cors) on another.
    OnlyIfCached,
    /// The cache is neither read nor written; the server is asked as for
    /// [`Reload`](Self::Reload). `fetch()`'s `no-store`.
    NoStore,
}

/// How the session's [`cache`](crate::SessionBuilder::cache) served a response.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cached {
    /// It was fresh, or its [`CacheMode`] takes any age, so no request was sent.
    Fresh,
    /// The server answered 304 to a request without a body, so only the headers it sent are new.
    Revalidated,
}

/// What each entry counts for beside its bytes.
const ENTRY: usize = 512;
const FIELD: usize = size_of::<Field>();

/// One jar's responses, the least recently used dropped first once they outgrow `max` bytes.
pub(crate) struct Cache {
    max: usize,
    filling: BodyBudget,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    kept: HashMap<Arc<Key>, Kept>,
    /// Every key by when it was last used.
    used: BTreeMap<u64, Arc<Key>>,
    uses: u64,
    bytes: usize,
    loading: Vec<Weak<Loading>>,
}

struct Kept {
    entry: Arc<Entry>,
    bytes: usize,
    used: u64,
}

/// A response as it came, its content codings still on, without the headers never kept.
struct Entry {
    status: u16,
    headers: Vec<Field>,
    body: Bytes,
    selected: Selected,
    asked: SystemTime,
    answered: SystemTime,
    /// A followed redirect, whose body nobody read: no answer to who does not follow it.
    bodyless: bool,
}

/// A request on its way whose response may be kept, unless its URL is invalidated meanwhile.
struct Loading {
    url: String,
    stale: Mutex<bool>,
}

impl Cache {
    pub(crate) fn new(max: usize) -> Arc<Self> {
        let state = Mutex::default();
        let filling = BodyBudget::new(max);
        Arc::new(Self {
            max,
            filling,
            state,
        })
    }

    /// An empty cache of the same size.
    pub(crate) fn fork(&self) -> Arc<Self> {
        Self::new(self.max)
    }

    /// Drops what is kept for `url` in every partition, and what is on its way.
    pub(crate) fn invalidate(&self, url: &url::Url) {
        let url = key::address(url);
        let mut state = self.lock();
        state.remove_url(&url);
        let coming = state.loading.iter().filter_map(Weak::upgrade);
        for loading in coming.filter(|loading| loading.url == url) {
            *locked(&loading.stale) = true;
        }
    }

    pub(crate) fn clear(&self) {
        let mut state = self.lock();
        while state.remove_oldest() {}
        for loading in state.loading.iter().filter_map(Weak::upgrade) {
            *locked(&loading.stale) = true;
        }
    }

    fn get(&self, key: &Key) -> Option<Arc<Entry>> {
        let mut state = self.lock();
        let State {
            kept, used, uses, ..
        } = &mut *state;
        let found = kept.get_mut(key)?;
        *uses += 1;
        let shared = used.remove(&std::mem::replace(&mut found.used, *uses))?;
        used.insert(*uses, shared);
        Some(Arc::clone(&found.entry))
    }

    fn loading(&self, key: &Key) -> Arc<Loading> {
        let loading = Arc::new(Loading {
            url: key.url.clone(),
            stale: Mutex::default(),
        });
        let mut state = self.lock();
        state.loading.retain(|each| each.strong_count() > 0);
        state.loading.push(Arc::downgrade(&loading));
        loading
    }

    /// Drops what is kept under `key`, unless it was asked for after `asked`.
    fn remove(&self, key: &Key, asked: SystemTime) {
        let mut state = self.lock();
        if !state.has_newer(key, asked) {
            state.remove(key);
        }
    }

    fn insert(&self, key: Key, entry: Entry, loading: &Loading) {
        let bytes = key.bytes() + entry.bytes();
        let mut state = self.lock();
        if *locked(&loading.stale) || state.has_newer(&key, entry.asked) {
            return;
        }
        state.remove(&key);
        if bytes > self.max {
            return;
        }
        while state.bytes > self.max - bytes && state.remove_oldest() {}
        state.uses += 1;
        state.bytes += bytes;
        let (key, used) = (Arc::new(key), state.uses);
        state.used.insert(used, Arc::clone(&key));
        let entry = Arc::new(entry);
        state.kept.insert(key, Kept { entry, bytes, used });
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        locked(&self.state)
    }
}

impl State {
    fn has_newer(&self, key: &Key, asked: SystemTime) -> bool {
        let kept = self.kept.get(key);
        kept.is_some_and(|kept| kept.entry.asked > asked)
    }

    fn remove_url(&mut self, url: &str) {
        let named = |state: &Self| state.kept.keys().find(|key| key.url == url).cloned();
        while let Some(key) = named(self) {
            self.remove(&key);
        }
    }

    /// Drops the least recently used response; `false` when there is none.
    fn remove_oldest(&mut self) -> bool {
        let Some((_, oldest)) = self.used.pop_first() else {
            return false;
        };
        self.remove(&oldest);
        true
    }

    fn remove(&mut self, key: &Key) {
        if let Some(gone) = self.kept.remove(key) {
            self.used.remove(&gone.used);
            self.bytes -= gone.bytes;
        }
    }
}

impl Entry {
    fn bytes(&self) -> usize {
        let field = |field: &Field| FIELD + field.name.len() + field.value.len();
        let headers: usize = self.headers.iter().map(field).sum();
        ENTRY + headers + self.selected.bytes() + self.body.len()
    }

    /// The response as if it had just come, without its body to a `HEAD`.
    fn answer(&self, method: &str) -> Answer {
        let body = if method == "HEAD" {
            Bytes::new()
        } else {
            self.body.clone()
        };
        Answer {
            status: self.status,
            headers: self.headers.clone(),
            body: Body::Kept(body),
        }
    }
}

impl fmt::Debug for Cache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.lock();
        f.debug_struct("Cache")
            .field("max", &self.max)
            .field("bytes", &state.bytes)
            .field("entries", &state.kept.len())
            .finish_non_exhaustive()
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

mod entries;
mod filling;
mod freshness;
mod headers;
mod key;
mod lookup;
mod placed;
mod selected;
#[cfg(test)]
mod tests;
