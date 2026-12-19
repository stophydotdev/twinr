use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::OnceCell;
use tokio::time::Instant;

use crate::address::{PrivateAddresses, is_public, refused};
use crate::error::Error;
use crate::pool::Origin;

/// How long an answer is kept: Chromium's `kCacheEntryTTLSeconds`, what Chrome keeps an answer
/// from the system resolver for, since `getaddrinfo` reports no TTL.
pub(crate) const TTL: Duration = Duration::from_secs(60);

pub(crate) const MAX_HOSTS: usize = 1_000;

type Answer = io::Result<Vec<IpAddr>>;
type Lookup = dyn Fn(String, u16) -> Pin<Box<dyn Future<Output = Answer> + Send>> + Send + Sync;

static PROCESS: LazyLock<Resolver> = LazyLock::new(Resolver::new);

/// Resolves host names for sessions, keeping each answer for 60 seconds, as Chrome keeps an answer
/// from the system resolver, and sharing one lookup between every request that needs the same host
/// while it runs. Clones share the cache. Sessions use [`Resolver::process`] unless given one with
/// [`SessionBuilder::resolver`](crate::SessionBuilder::resolver).
///
/// A failed lookup is never kept: the next connection looks the host up again, as Chrome keeps no
/// failure from the system resolver. The cache holds up to 1,000 hosts. The session's
/// [`PrivateAddresses`](crate::PrivateAddresses) check runs on every answer each time a
/// connection is dialed, whether it came from DNS, the cache or a pin, on every redirect hop.
/// A proxy that resolves names itself, an `http://` or `socks5h://` one, still gets the name;
/// the resolver answers only the local check made before it.
#[derive(Clone)]
pub struct Resolver {
    shared: Arc<Shared>,
}

struct Shared {
    hosts: Mutex<HashMap<String, Entry>>,
    lookup: Box<Lookup>,
}

#[derive(Clone)]
enum Entry {
    Pinned(Arc<[IpAddr]>),
    Cached(Arc<Flight>),
}

#[derive(Default)]
struct Flight {
    answer: OnceCell<(Arc<[IpAddr]>, Instant)>,
}

impl Flight {
    fn fresh(&self, now: Instant) -> bool {
        self.answer
            .get()
            .is_none_or(|(_, at)| now.saturating_duration_since(*at) < TTL)
    }
}

impl fmt::Debug for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Resolver")
            .field("hosts", &self.lock().len())
            .finish_non_exhaustive()
    }
}

impl Default for Resolver {
    fn default() -> Self {
        Self::new()
    }
}

impl Resolver {
    /// A resolver with an empty cache that asks the system's resolver.
    #[must_use]
    pub fn new() -> Self {
        Self::with_lookup(|host, port| Box::pin(system(host, port)))
    }

    /// The resolver every session in this process shares unless given another.
    #[must_use]
    pub fn process() -> Self {
        PROCESS.clone()
    }

    pub(crate) fn with_lookup(
        lookup: impl Fn(String, u16) -> Pin<Box<dyn Future<Output = Answer> + Send>>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        let shared = Shared {
            hosts: Mutex::default(),
            lookup: Box::new(lookup),
        };
        Self {
            shared: Arc::new(shared),
        }
    }

    /// Answers `host` with `addresses` from now on, without asking DNS, as curl's `--resolve`
    /// does, for every port; no addresses forgets the pin. A pinned address still has to pass
    /// the session's [`PrivateAddresses`](crate::PrivateAddresses).
    pub fn resolve(&self, host: &str, addresses: impl IntoIterator<Item = IpAddr>) {
        let addresses: Arc<[IpAddr]> = addresses.into_iter().collect();
        let mut hosts = self.lock();
        let host = host.to_ascii_lowercase();
        if addresses.is_empty() {
            hosts.remove(&host);
        } else {
            hosts.insert(host, Entry::Pinned(addresses));
        }
    }

    pub(crate) async fn addresses(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let flight = match self.entry(host) {
            Entry::Pinned(addresses) => return Ok(with_port(&addresses, port)),
            Entry::Cached(flight) => flight,
        };
        let lookup = || async {
            let found = (self.shared.lookup)(host.to_owned(), port).await?;
            let found: Arc<[IpAddr]> = found.into();
            Ok::<_, io::Error>((found, Instant::now()))
        };
        match flight.answer.get_or_try_init(lookup).await {
            Ok((addresses, _)) => Ok(with_port(addresses, port)),
            Err(error) => {
                self.forget(host, &flight);
                Err(error)
            }
        }
    }

    fn forget(&self, host: &str, flight: &Arc<Flight>) {
        let mut hosts = self.lock();
        let same =
            |entry: &Entry| matches!(entry, Entry::Cached(kept) if Arc::ptr_eq(kept, flight));
        if hosts.get(host).is_some_and(same) {
            hosts.remove(host);
        }
    }

    fn entry(&self, host: &str) -> Entry {
        let now = Instant::now();
        let mut hosts = self.lock();
        let kept = hosts.get(host).filter(|entry| match entry {
            Entry::Pinned(_) => true,
            Entry::Cached(flight) => flight.fresh(now),
        });
        if let Some(entry) = kept {
            return entry.clone();
        }
        if hosts.len() >= MAX_HOSTS {
            make_room(&mut hosts, now);
        }
        let entry = Entry::Cached(Arc::default());
        hosts.insert(host.to_owned(), entry.clone());
        entry
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Entry>> {
        self.shared
            .hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

async fn system(host: String, port: u16) -> Answer {
    let found = tokio::net::lookup_host((host.as_str(), port)).await?;
    Ok(found.map(|address| address.ip()).collect())
}

fn make_room(hosts: &mut HashMap<String, Entry>, now: Instant) {
    hosts.retain(|_, entry| match entry {
        Entry::Pinned(_) => true,
        Entry::Cached(flight) => flight.fresh(now),
    });
    while hosts.len() >= MAX_HOSTS {
        let answered = hosts.iter().filter_map(|(host, entry)| match entry {
            Entry::Cached(flight) => Some((flight.answer.get()?.1, host)),
            Entry::Pinned(_) => None,
        });
        let Some((_, oldest)) = answered.min() else {
            return;
        };
        let oldest = oldest.clone();
        hosts.remove(&oldest);
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Names {
    pub(crate) resolver: Resolver,
    pub(crate) pins: HashMap<String, Pinned>,
    pub(crate) private: PrivateAddresses,
}

#[derive(Clone, Debug)]
pub(crate) struct Pinned {
    pub(crate) addresses: Arc<[IpAddr]>,
    pub(crate) port: Option<u16>,
}

impl Names {
    pub(crate) async fn dialable(&self, origin: &Origin) -> Result<Vec<SocketAddr>, Error> {
        let resolved = self.resolve(origin).await?;
        if self.trusts(origin) {
            return Ok(resolved);
        }
        PrivateAddresses::public_only(&origin.host, resolved)
    }

    pub(crate) async fn check_tunnel(&self, origin: &Origin) -> Result<(), Error> {
        if self.trusts(origin) {
            return Ok(());
        }
        let resolved = self.resolve(origin).await?;
        if resolved.iter().all(|address| is_public(address.ip())) {
            Ok(())
        } else {
            Err(refused(&origin.host))
        }
    }

    fn trusts(&self, origin: &Origin) -> bool {
        match self.private {
            PrivateAddresses::Allow => true,
            PrivateAddresses::Block => false,
            PrivateAddresses::AllowPinned => {
                origin.host.parse::<IpAddr>().is_err() && self.pins.contains_key(&origin.host)
            }
        }
    }

    pub(crate) async fn resolve(&self, origin: &Origin) -> Result<Vec<SocketAddr>, Error> {
        let (host, port) = (origin.host.as_str(), origin.port);
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let resolved = match self.pins.get(host) {
            Some(pin) => with_port(&pin.addresses, pin.port.unwrap_or(port)),
            None => (self.resolver.addresses(host, port).await)
                .map_err(|error| unresolved(host, error))?,
        };
        if resolved.is_empty() {
            let host = host.to_owned();
            return Err(Error::NoSuchHost { host });
        }
        Ok(resolved)
    }
}

/// What `getaddrinfo` says, as `gai_strerror` words it, when a name has no address: glibc's and
/// macOS's `EAI_NONAME` and `EAI_NODATA`, and musl's `EAI_NONAME`. On Unix the standard library
/// keeps only this text of the error code, and in English, since it never calls `setlocale`.
const NO_SUCH_HOST: [&str; 5] = [
    "Name or service not known",
    "No address associated with hostname",
    "nodename nor servname provided, or not known",
    "no address associated with nodename",
    "Name does not resolve",
];

/// Windows' `WSAHOST_NOT_FOUND` and `WSANO_DATA`, which its `getaddrinfo` returns for a name with
/// no address.
const NO_SUCH_HOST_WINDOWS: [i32; 2] = [11_001, 11_004];

fn unresolved(host: &str, error: io::Error) -> Error {
    let host = host.to_owned();
    let windows = cfg!(windows)
        && error
            .raw_os_error()
            .is_some_and(|code| NO_SUCH_HOST_WINDOWS.contains(&code));
    let text = error.to_string();
    if windows || NO_SUCH_HOST.iter().any(|said| text.contains(said)) {
        Error::NoSuchHost { host }
    } else {
        Error::ResolverUnavailable {
            host,
            source: error,
        }
    }
}

fn with_port(addresses: &[IpAddr], port: u16) -> Vec<SocketAddr> {
    let addresses = addresses.iter();
    addresses.map(|&ip| SocketAddr::new(ip, port)).collect()
}

#[cfg(test)]
pub(crate) mod tests;
