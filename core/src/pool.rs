//! The session's connections: one HTTP/2 connection per origin, shared by every request to it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use twinr_h2::Client;
use url::{Host, Url};

use crate::error::Error;

/// Where a request goes, and the key its connection is pooled under.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Origin {
    /// The host as TLS verifies it: a DNS name, or an IP address without brackets.
    pub(crate) host: String,
    pub(crate) port: u16,
}

impl Origin {
    pub(crate) fn of(url: &Url) -> Result<Self, Error> {
        if url.scheme() != "https" {
            return Err(Error::UnsupportedScheme(url.to_string()));
        }
        let host = match url.host() {
            Some(Host::Domain(name)) => name.to_owned(),
            Some(Host::Ipv4(ip)) => ip.to_string(),
            Some(Host::Ipv6(ip)) => ip.to_string(),
            None => return Err(Error::InvalidUrl(format!("{url} has no host"))),
        };
        let port = url.port_or_known_default().unwrap_or(443);
        Ok(Self { host, port })
    }

    /// `host:port`, with an IPv6 address in brackets, as `CONNECT` names it.
    pub(crate) fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// The connection to each origin.
///
/// One request dials an origin while the others wait, each only as long as its own deadline
/// allows, and no lock is held across the dial. When the dial fails or its request gives up, a
/// waiting request dials next. A connection the peer closed is replaced by the next request. Past
/// `max` connections the least recently used one leaves the pool, and so does one unused for
/// `idle`; a connection that left closes once its requests end.
#[derive(Debug)]
pub(crate) struct Pool(Arc<Shared>);

#[derive(Debug)]
struct Shared {
    state: Mutex<State>,
    max: usize,
    idle: Duration,
}

#[derive(Debug, Default)]
struct State {
    entries: HashMap<Origin, Entry>,
    sweeping: bool,
}

#[derive(Debug)]
enum Entry {
    /// A request is dialing; the receiver wakes when it is done, either way.
    Dialing(watch::Receiver<()>),
    Open {
        client: Client,
        used: Instant,
    },
}

/// What a request does to reach its origin.
pub(crate) enum Checkout<'pool> {
    Reuse(Client),
    /// Wait for the request dialing the origin, then check out again.
    Wait(watch::Receiver<()>),
    /// Dial, then hand the connection to [`Dialing::open`]. Dropping it gives the dial up.
    Dial(Dialing<'pool>),
}

/// The right to dial an origin, held by one request at a time.
pub(crate) struct Dialing<'pool> {
    pool: &'pool Pool,
    origin: Origin,
    _done: watch::Sender<()>,
}

impl Pool {
    pub(crate) fn new(max: usize, idle: Duration) -> Self {
        let state = Mutex::default();
        Self(Arc::new(Shared { state, max, idle }))
    }

    pub(crate) fn checkout(&self, origin: &Origin) -> Checkout<'_> {
        let mut state = self.0.lock();
        let now = Instant::now();
        state.sweep(now, self.0.idle);
        match state.entries.get_mut(origin) {
            Some(Entry::Open { client, used }) if client.is_open() => {
                *used = now;
                return Checkout::Reuse(client.clone());
            }
            Some(Entry::Dialing(done)) => return Checkout::Wait(done.clone()),
            Some(Entry::Open { .. }) | None => {}
        }
        let (done, waiting) = watch::channel(());
        state
            .entries
            .insert(origin.clone(), Entry::Dialing(waiting));
        let origin = origin.clone();
        Checkout::Dial(Dialing {
            pool: self,
            origin,
            _done: done,
        })
    }
}

impl Dialing<'_> {
    /// Pools `client` for every request to the origin, and wakes the ones waiting.
    pub(crate) fn open(self, client: Client) {
        let shared = &self.pool.0;
        let mut state = shared.lock();
        let used = Instant::now();
        state
            .entries
            .insert(self.origin.clone(), Entry::Open { client, used });
        state.evict(shared.max);
        if !state.sweeping {
            state.sweeping = true;
            tokio::spawn(sweep(Arc::downgrade(shared)));
        }
    }
}

impl Drop for Dialing<'_> {
    fn drop(&mut self) {
        let mut state = self.pool.0.lock();
        if matches!(state.entries.get(&self.origin), Some(Entry::Dialing(_))) {
            state.entries.remove(&self.origin);
        }
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl State {
    /// Drops every connection that closed or went unused for `idle`.
    fn sweep(&mut self, now: Instant, idle: Duration) {
        self.entries.retain(|_, entry| match entry {
            Entry::Dialing(_) => true,
            Entry::Open { client, used } => client.is_open() && now.duration_since(*used) < idle,
        });
    }

    fn open(&self) -> impl Iterator<Item = (&Origin, Instant)> {
        self.entries
            .iter()
            .filter_map(|(origin, entry)| match entry {
                Entry::Open { used, .. } => Some((origin, *used)),
                Entry::Dialing(_) => None,
            })
    }

    /// Drops the least recently used connections past `max`.
    fn evict(&mut self, max: usize) {
        let mut open: Vec<(Instant, Origin)> = self
            .open()
            .map(|(origin, used)| (used, origin.clone()))
            .collect();
        open.sort_by_key(|(used, _)| *used);
        let surplus = open.len().saturating_sub(max);
        for (_, origin) in open.into_iter().take(surplus) {
            self.entries.remove(&origin);
        }
    }

    /// When the next connection would go idle, or `None`, which ends the sweeping.
    fn next_idle(&mut self, idle: Duration) -> Option<Instant> {
        let next = self
            .open()
            .filter_map(|(_, used)| used.checked_add(idle))
            .min();
        self.sweeping = next.is_some();
        next
    }
}

/// Closes idle connections as they go idle, for as long as the pool lives and holds any.
async fn sweep(pool: Weak<Shared>) {
    loop {
        let next = pool
            .upgrade()
            .and_then(|shared| shared.lock().next_idle(shared.idle));
        let Some(next) = next else {
            return;
        };
        tokio::time::sleep_until(next.into()).await;
        if let Some(shared) = pool.upgrade() {
            shared.lock().sweep(Instant::now(), shared.idle);
        }
    }
}

#[cfg(test)]
mod tests;
