use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use twinr_h2::Client;

use super::{Checkout, Dialing, Entry, Origin, Pool, Shared, State};
use crate::http1::Conn;

/// Chrome's limit on HTTP/1.1 connections to one origin, `max_sockets_per_group` for normal
/// pools, the same in every version twinr bundles.
pub(crate) const PER_ORIGIN: usize = 6;

/// The HTTP/1.1 connections to one origin: the idle ones, most recently used last, and how many
/// are busy or being dialed.
#[derive(Debug)]
pub(super) struct Http1Conns {
    pub(super) idle: Vec<(Conn, Instant)>,
    busy: usize,
    freed: watch::Sender<()>,
}

/// One of an origin's [`PER_ORIGIN`] places, held by a request whose HTTP/1.1 connection is busy
/// or being dialed. It frees the place when dropped, or when [`Lease::put`] parks the connection.
#[derive(Debug)]
pub(crate) struct Lease {
    pool: Weak<Shared>,
    origin: Origin,
    held: bool,
}

impl Http1Conns {
    fn busy_one() -> Self {
        Self {
            idle: Vec::new(),
            busy: 1,
            freed: watch::channel(()).0,
        }
    }

    pub(super) fn checkout<'pool>(
        &mut self,
        pool: &'pool Pool,
        origin: &Origin,
    ) -> Checkout<'pool> {
        let idle = std::iter::from_fn(|| self.idle.pop());
        let reusable = idle
            .into_iter()
            .find_map(|(mut conn, _)| conn.is_reusable().then_some(conn));
        if let Some(conn) = reusable {
            self.busy += 1;
            return Checkout::Http1(conn, Lease::new(pool, origin));
        }
        if self.busy < PER_ORIGIN {
            self.busy += 1;
            return Checkout::DialHttp1(Lease::new(pool, origin));
        }
        Checkout::Wait(self.freed.subscribe())
    }

    pub(super) fn sweep(&mut self, now: Instant, idle: Duration) -> bool {
        self.idle
            .retain_mut(|(conn, used)| now.duration_since(*used) < idle && conn.is_reusable());
        self.busy > 0 || !self.idle.is_empty()
    }
}

impl Lease {
    fn new(pool: &Pool, origin: &Origin) -> Self {
        Self {
            pool: Arc::downgrade(&pool.0),
            origin: origin.clone(),
            held: true,
        }
    }

    /// Parks `conn`, its response read, for the origin's next request.
    pub(crate) fn put(mut self, conn: Conn) {
        self.release(Some(conn));
    }

    /// Makes `client` the origin's connection: the server chose HTTP/2 on a connection dialed
    /// for HTTP/1.1, so later requests share it.
    pub(crate) fn open_h2(mut self, client: Client) {
        self.release(None);
        if let Some(shared) = self.pool.upgrade() {
            let used = Instant::now();
            let open = Entry::Open { client, used };
            shared.lock().entries.insert(self.origin.clone(), open);
        }
    }

    fn release(&mut self, conn: Option<Conn>) {
        if !std::mem::replace(&mut self.held, false) {
            return;
        }
        let Some(shared) = self.pool.upgrade() else {
            return;
        };
        let mut state = shared.lock();
        let Some(Entry::Http1(conns)) = state.entries.get_mut(&self.origin) else {
            return;
        };
        conns.busy -= 1;
        if let Some(conn) = conn {
            conns.idle.push((conn, Instant::now()));
        }
        conns.freed.send_replace(());
        if conns.busy == 0 && conns.idle.is_empty() {
            state.entries.remove(&self.origin);
        }
        state.evict(shared.max);
        State::start_sweeping(&mut state, &shared);
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.release(None);
    }
}

impl Dialing<'_> {
    /// Makes the origin an HTTP/1.1 one, its first connection busy with the request that dialed
    /// it: requests waiting on the dial then dial connections of their own.
    pub(crate) fn http1(self) -> Lease {
        let entry = Entry::Http1(Http1Conns::busy_one());
        self.pool
            .0
            .lock()
            .entries
            .insert(self.origin.clone(), entry);
        Lease::new(self.pool, &self.origin)
    }
}
