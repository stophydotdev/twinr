use std::sync::Arc;
use std::time::SystemTime;

use bytes::Bytes;
use tokio::time::Instant;
use twinr_h2::Field;

use super::headers::{kept, lists, updated};
use super::{Cache, CacheMode, Cached, Entry, Key, Loading, Partition, Selected};
use crate::navigation::{Frame, Hop};
use crate::proxy::Proxy;
use crate::response::Answer;
use crate::session::Inner;
use crate::subresource::Subresource;

/// Request headers that ask for part of a response, or for one only under a condition the caller
/// set. The cache stays out of the way of such a request.
const PASSED_THROUGH: [&str; 6] = [
    "range",
    "if-range",
    "if-match",
    "if-none-match",
    "if-modified-since",
    "if-unmodified-since",
];

/// A request as the cache sees it: the `fields` it sends beside the persona's defaults.
#[derive(Clone, Copy)]
pub(crate) struct Asked<'a> {
    pub(crate) inner: &'a Inner,
    pub(crate) subresource: Option<&'a Subresource>,
    pub(crate) frame: Option<&'a Frame>,
    pub(crate) proxy: Option<&'a Arc<Proxy>>,
    pub(crate) fields: &'a [Field],
    /// Whether a redirect is followed, wherever it goes.
    pub(crate) follows: bool,
}

impl Asked<'_> {
    /// What the request sends as the header `name`, given in lowercase.
    pub(super) fn value(&self, name: &str) -> Option<Bytes> {
        let set = self.fields.iter().filter(|field| field.name == name);
        let set: Vec<&[u8]> = set.map(|field| &field.value[..]).collect();
        if !set.is_empty() {
            return Some(set.join(&b", "[..]).into());
        }
        let page = self.subresource;
        let page = page.and_then(|sent| sent.sent_by(&self.inner.persona));
        let mut own = page.iter().flat_map(|sent| &sent.kind.defaults);
        if let Some((_, value)) = own.find(|(own, _)| own.as_str() == name) {
            return value.clone().map(Bytes::from);
        }
        let mut slots = self.inner.templates.navigation.iter();
        let slot = slots.find(|(slot, _)| *slot == name);
        slot.and_then(|(_, value)| value.clone())
    }
}

/// One hop's use of the cache.
pub(crate) struct Lookup {
    cache: Arc<Cache>,
    key: Key,
    loading: Arc<Loading>,
    found: Option<Arc<Entry>>,
    selected: bool,
    fresh: bool,
}

/// A response to keep once its body is whole.
pub(crate) struct Storing {
    pub(super) cache: Arc<Cache>,
    key: Key,
    loading: Arc<Loading>,
    entry: Entry,
}

impl Lookup {
    /// What `cache` has for `hop`, `None` when the hop goes past the cache. A `HEAD` only reads
    /// what is fresh.
    pub(crate) fn new(
        (cache, mode): (&Arc<Cache>, CacheMode),
        hop: &Hop,
        asked: &Asked<'_>,
        partition: Option<&Partition>,
    ) -> Option<Self> {
        let mode = effective(mode, &hop.headers);
        let reads = matches!(hop.method.as_str(), "GET" | "HEAD") && hop.body.is_empty();
        if mode == CacheMode::NoStore || !reads {
            return None;
        }
        let key = Key::of(&hop.url, asked, partition)?;
        let read = mode != CacheMode::Reload;
        let found = read.then(|| cache.get(&key)).flatten();
        let found = found.filter(|entry| asked.follows || !entry.bodyless);
        let selected = found
            .as_ref()
            .is_some_and(|entry| entry.selected.matches(asked));
        let fresh = found
            .as_ref()
            .is_some_and(|entry| entry.is_fresh(SystemTime::now()));
        let fresh = match mode {
            CacheMode::Default => fresh && selected,
            CacheMode::ForceCache | CacheMode::OnlyIfCached => selected,
            CacheMode::Revalidate | CacheMode::Reload | CacheMode::NoStore => false,
        };
        if hop.method == "HEAD" && !fresh {
            return None;
        }
        Some(Self {
            loading: cache.loading(&key),
            cache: Arc::clone(cache),
            key,
            found,
            selected,
            fresh,
        })
    }

    /// The response to use without asking the server.
    pub(crate) fn fresh(&self, method: &str) -> Option<Answer> {
        let found = self.found.as_ref().filter(|_| self.fresh);
        found.map(|entry| entry.answer(method))
    }

    /// The headers that ask the server whether what was found still stands.
    pub(crate) fn validators(&self) -> Vec<Field> {
        let found = self.found.as_ref();
        found.map_or_else(Vec::new, |entry| entry.validators(self.selected))
    }

    /// Takes the server's `answer` to a request sent at `sent`. A 304 to the validators is what
    /// was found, with the headers it renews. Any other answer replaces what was found, except a
    /// server's failure, which says nothing about it.
    pub(crate) async fn answered(
        self,
        answer: Answer,
        (asked, sent): (&Asked<'_>, SystemTime),
        deadline: Option<Instant>,
    ) -> (Answer, Option<Cached>, Option<Storing>) {
        let entry = |status, headers: &[Field], body| Entry {
            status,
            headers: kept(headers),
            body,
            selected: Selected::by(asked, headers),
            asked: sent,
            answered: SystemTime::now(),
            bodyless: false,
        };
        let conditional = !self.validators().is_empty();
        let renews = conditional && answer.status == 304;
        if let Some(found) = self.found.clone().filter(|_| renews) {
            let headers = updated(&found.headers, answer.headers.clone());
            answer.drain(deadline).await;
            let renewed = Entry {
                bodyless: found.bodyless,
                ..entry(found.status, &headers, found.body.clone())
            };
            let served = Answer {
                headers,
                ..renewed.answer("GET")
            };
            self.keep(renewed);
            return (served, Some(Cached::Revalidated), None);
        }
        if answer.status >= 500 {
            return (answer, None, None);
        }
        self.cache.remove(&self.key, sent);
        let entry = entry(answer.status, &answer.headers, Bytes::new());
        let storing = entry.is_useful().then_some(Storing {
            cache: self.cache,
            key: self.key,
            loading: self.loading,
            entry,
        });
        (answer, None, storing)
    }

    /// Puts a `renewed` response in the place of the one found, or drops both.
    fn keep(self, renewed: Entry) {
        if renewed.is_useful() {
            self.cache.insert(self.key, renewed, &self.loading);
        } else {
            self.cache.remove(&self.key, renewed.asked);
        }
    }
}

impl Storing {
    /// Keeps the response with its whole `body` as it came, copied so that it holds no more
    /// memory than it counts for.
    pub(crate) fn whole(mut self, body: &[u8]) {
        self.entry.body = Bytes::copy_from_slice(body);
        self.cache.insert(self.key, self.entry, &self.loading);
    }

    pub(crate) fn keep(storing: Option<Self>, body: &[u8]) {
        if let Some(storing) = storing {
            storing.whole(body);
        }
    }

    /// Keeps a redirect that was followed, whose body nobody read.
    pub(crate) fn redirect(mut self) {
        let framing = |field: &Field| {
            ["content-length", "content-encoding"]
                .iter()
                .any(|name| field.name == *name)
        };
        self.entry.headers.retain(|field| !framing(field));
        self.entry.bodyless = true;
        self.whole(&[]);
    }
}

/// The mode a request with the caller's `headers` has, as Chromium's `GetLoadFlagsForExtraHeaders`
/// reads it from them.
fn effective(mode: CacheMode, headers: &[Field]) -> CacheMode {
    let passed = |field: &Field| PASSED_THROUGH.iter().any(|name| field.name == *name);
    let asks = |member| lists(headers, "cache-control", member);
    if mode == CacheMode::NoStore || headers.iter().any(passed) || asks("no-store") {
        CacheMode::NoStore
    } else if mode == CacheMode::Reload || asks("no-cache") || lists(headers, "pragma", "no-cache")
    {
        CacheMode::Reload
    } else if asks("max-age=0") {
        CacheMode::Revalidate
    } else {
        mode
    }
}
