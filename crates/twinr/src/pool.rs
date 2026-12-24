use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use tokio::sync::{Semaphore, SemaphorePermit, watch};
use twinr_h2::Client;
use url::{Host, Url};

use crate::error::Error;
use crate::http1::Conn;
use crate::proxy::Proxy;
use http1::Http1Conns;
pub(crate) use http1::Lease;

/// A scheme, host and port, as Chrome groups connections.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Origin {
    /// Whether the scheme is `https`; `http` otherwise.
    pub(crate) tls: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
}

impl Origin {
    pub(crate) fn of(url: &Url) -> Result<Self, Error> {
        let tls = match url.scheme() {
            "https" => true,
            "http" => false,
            _ => return Err(Error::UnsupportedScheme(url.to_string())),
        };
        let host = match url.host() {
            Some(Host::Domain(name)) => name.to_owned(),
            Some(Host::Ipv4(ip)) => ip.to_string(),
            Some(Host::Ipv6(ip)) => ip.to_string(),
            None => return Err(Error::InvalidUrl(format!("{url} has no host"))),
        };
        let port = url.port_or_known_default().unwrap_or(443);
        Ok(Self { tls, host, port })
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

/// An origin and the proxy a connection to it goes through, which together key the pool, as
/// Chrome keys its connection groups by proxy chain. A connection is reused only to the same
/// origin through the same proxy with the same credentials, since a proxy may pick the exit by
/// the username.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Route {
    pub(crate) origin: Origin,
    pub(crate) proxy: Option<Arc<Proxy>>,
    /// Whether it carries requests without cookies, which Chrome's privacy mode keeps from the
    /// connections and TLS sessions of the rest.
    pub(crate) private: bool,
}

#[derive(Debug)]
pub(crate) struct Pool(Arc<Shared>);

#[derive(Debug)]
struct Shared {
    state: Mutex<State>,
    max: usize,
    idle: Duration,
    dials: Semaphore,
}

#[derive(Debug, Default)]
struct State {
    entries: HashMap<Route, Entry>,
    sweeping: bool,
}

#[derive(Debug)]
enum Entry {
    Dialing(watch::Receiver<()>),
    Open { client: Client, used: Instant },
    Http1(Http1Conns),
}

pub(crate) enum Checkout<'pool> {
    Reuse(Client),
    Http1(Conn, Lease),
    Wait(watch::Receiver<()>),
    Dial(Dialing<'pool>),
    DialHttp1(Lease),
}

pub(crate) struct Dialing<'pool> {
    pool: &'pool Pool,
    route: Route,
    _done: watch::Sender<()>,
}

impl Pool {
    pub(crate) fn new(max: usize, idle: Duration) -> Self {
        let dials = Semaphore::new(max.clamp(1, Semaphore::MAX_PERMITS));
        let state = Mutex::default();
        Self(Arc::new(Shared {
            state,
            max,
            idle,
            dials,
        }))
    }

    /// Waits until fewer than the pool's `max` dials are in flight, and holds a place among them
    /// until dropped, so a session reaching many origins at once opens at most that many sockets
    /// at a time.
    pub(crate) async fn dial_slot(&self) -> Option<SemaphorePermit<'_>> {
        self.0.dials.acquire().await.ok()
    }

    pub(crate) fn checkout(&self, route: &Route) -> Checkout<'_> {
        let mut state = self.0.lock();
        let now = Instant::now();
        state.sweep(now, self.0.idle);
        match state.entries.get_mut(route) {
            Some(Entry::Open { client, used }) if client.is_open() => {
                *used = now;
                return Checkout::Reuse(client.clone());
            }
            Some(Entry::Dialing(done)) => return Checkout::Wait(done.clone()),
            Some(Entry::Http1(conns)) => return conns.checkout(self, route),
            Some(Entry::Open { .. }) | None => {}
        }
        let (done, waiting) = watch::channel(());
        state.entries.insert(route.clone(), Entry::Dialing(waiting));
        let route = route.clone();
        Checkout::Dial(Dialing {
            pool: self,
            route,
            _done: done,
        })
    }
}

impl Dialing<'_> {
    pub(crate) fn open(self, client: Client) {
        let shared = &self.pool.0;
        let mut state = shared.lock();
        let used = Instant::now();
        state
            .entries
            .insert(self.route.clone(), Entry::Open { client, used });
        state.evict(shared.max);
        State::start_sweeping(&mut state, shared);
    }
}

impl Drop for Dialing<'_> {
    fn drop(&mut self) {
        let mut state = self.pool.0.lock();
        if matches!(state.entries.get(&self.route), Some(Entry::Dialing(_))) {
            state.entries.remove(&self.route);
        }
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl State {
    fn sweep(&mut self, now: Instant, idle: Duration) {
        self.entries.retain(|_, entry| match entry {
            Entry::Dialing(_) => true,
            Entry::Open { client, used } => client.is_open() && now.duration_since(*used) < idle,
            Entry::Http1(conns) => conns.sweep(now, idle),
        });
    }

    fn start_sweeping(state: &mut MutexGuard<'_, Self>, shared: &Arc<Shared>) {
        if !state.sweeping {
            state.sweeping = true;
            tokio::spawn(sweep(Arc::downgrade(shared)));
        }
    }

    /// Each idle connection by when it was last used: an HTTP/2 one per route, and every idle
    /// HTTP/1.1 one.
    fn open(&self) -> impl Iterator<Item = (&Route, Instant)> {
        self.entries.iter().flat_map(|(route, entry)| {
            let used: Vec<Instant> = match entry {
                Entry::Open { used, .. } => vec![*used],
                Entry::Http1(conns) => conns.idle.iter().map(|(_, used)| *used).collect(),
                Entry::Dialing(_) => Vec::new(),
            };
            used.into_iter().map(move |used| (route, used))
        })
    }

    /// Closes the least recently used idle connections past `max`: an HTTP/2 origin's, or an
    /// HTTP/1.1 origin's oldest idle one. Below `max` it only counts them, without allocating.
    fn evict(&mut self, max: usize) {
        let mut surplus = self.idle_count().saturating_sub(max);
        while surplus > 0
            && let Some(route) = self.oldest_idle()
        {
            self.close_oldest(&route);
            surplus -= 1;
        }
    }

    fn idle_count(&self) -> usize {
        let count = |entry: &Entry| match entry {
            Entry::Open { .. } => 1,
            Entry::Http1(conns) => conns.idle.len(),
            Entry::Dialing(_) => 0,
        };
        self.entries.values().map(count).sum()
    }

    /// The route whose idle connection was used longest ago; an HTTP/1.1 route's oldest is its
    /// first, since connections are parked last.
    fn oldest_idle(&self) -> Option<Route> {
        let used = |entry: &Entry| match entry {
            Entry::Open { used, .. } => Some(*used),
            Entry::Http1(conns) => conns.idle.first().map(|(_, used)| *used),
            Entry::Dialing(_) => None,
        };
        let idle = self.entries.iter();
        let idle = idle.filter_map(|(route, entry)| Some((used(entry)?, route)));
        idle.min_by_key(|(at, _)| *at)
            .map(|(_, route)| route.clone())
    }

    fn close_oldest(&mut self, route: &Route) {
        match self.entries.get_mut(route) {
            Some(Entry::Http1(conns)) => drop(conns.idle.drain(..conns.idle.len().min(1))),
            Some(Entry::Open { .. }) => drop(self.entries.remove(route)),
            Some(Entry::Dialing(_)) | None => {}
        }
    }

    fn next_idle(&mut self, idle: Duration) -> Option<Instant> {
        let next = self
            .open()
            .filter_map(|(_, used)| used.checked_add(idle))
            .min();
        self.sweeping = next.is_some();
        next
    }
}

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

mod http1;
#[cfg(test)]
mod tests;
