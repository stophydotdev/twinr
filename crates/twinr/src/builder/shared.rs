use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use crate::budget::BodyBudget;
use crate::hints::HintMemory;
use crate::limiter::Limiter;
use crate::resolver::{Pinned, Resolver};

use super::SessionBuilder;

impl SessionBuilder {
    /// Keeps up to `max_bytes` of responses in memory and uses them as Chrome uses its HTTP cache,
    /// off by default: a fresh response is served without a request, a stale one is checked with
    /// the server and, on a 304, served without a transfer of its body.
    /// [`Response::cached`](crate::Response::cached) says which. The least recently used response
    /// goes first, and [`CacheMode`](crate::CacheMode) reloads.
    ///
    /// The cache belongs to the cookie jar: clones of the session share it, while a
    /// [`fork`](crate::Session::fork) starts an empty one of the same size, so each fork may take
    /// `max_bytes` of its own. A response that came through another proxy, or for another
    /// `authorization`, is served only once the server confirms its `etag`. A server's
    /// failure is not kept.
    ///
    /// A body read with [`stream`](crate::RequestBuilder::stream) is kept once it was read to its
    /// end. Until then the session holds a copy of it, unless it is larger than the request's
    /// `max_body_size` or the session's. The copies of all streams being read take up to
    /// `max_bytes` more, and a stream there is no room for is read but not kept.
    #[must_use]
    pub const fn cache(mut self, max_bytes: usize) -> Self {
        self.cache = Some(max_bytes);
        self
    }

    /// Shares `budget` with every session using it. By default there is no shared limit.
    /// A body is charged as it arrives and as it decodes, never its whole limit up front; one
    /// that does not fit fails with [`Error::BodyBudgetExceeded`](crate::Error::BodyBudgetExceeded)
    /// without waiting. A request's
    /// [`crate::RequestBuilder::max_body_size`] overrides [`Self::max_body_size`].
    #[must_use]
    pub fn body_budget(mut self, budget: &BodyBudget) -> Self {
        self.body_budget = Some(budget.clone());
        self
    }

    /// Holds requests to `limiter`'s per-site limit for `lane`.
    #[must_use]
    pub fn limiter(mut self, limiter: &Limiter, lane: impl Into<String>) -> Self {
        self.limiter = Some(limiter.clone());
        self.settings.lane = Some(lane.into());
        self
    }

    /// Keeps the client hints origins ask for in `memory`, shared with every session given it,
    /// so this session's first request to an origin a session of the same persona heard from
    /// sends them, as [`HintMemory`] describes.
    #[must_use]
    pub fn hint_memory(mut self, memory: &HintMemory) -> Self {
        self.hint_memory = Some(memory.clone());
        self
    }

    /// Resolves hosts with `resolver`, sharing its cache, in place of [`Resolver::process`].
    #[must_use]
    pub fn resolver(mut self, resolver: &Resolver) -> Self {
        self.resolver = Some(resolver.clone());
        self
    }

    /// Connects to `host` at `addresses`, for this session only, without asking DNS, as curl's
    /// `--resolve` does, for every port. The addresses still pass the session's
    /// [`PrivateAddresses`] check: a pin to a loopback or private address needs
    /// [`PrivateAddresses::Allow`], or [`PrivateAddresses::AllowPinned`] to keep refusing every
    /// other host that is not public. A proxy is given a pinned address, except under
    /// [`PrivateAddresses::Allow`], when all but a `socks5://` one get the name.
    #[must_use]
    pub fn resolve(mut self, host: &str, addresses: impl IntoIterator<Item = IpAddr>) -> Self {
        let addresses = addresses.into_iter().collect();
        let pin = Pinned {
            addresses,
            port: None,
        };
        self.pins.insert(host.to_ascii_lowercase(), pin);
        self
    }

    /// Connects to `host` at `address`, its port in place of the URL's, for this session only, as
    /// curl's `--connect-to` does: `Host` and TLS's server name still name `host` and the URL's
    /// port. Otherwise as [`resolve`](Self::resolve), [`PrivateAddresses`] checks included.
    #[must_use]
    pub fn connect_to(mut self, host: &str, address: SocketAddr) -> Self {
        let pin = Pinned {
            addresses: Arc::from([address.ip()]),
            port: Some(address.port()),
        };
        self.pins.insert(host.to_ascii_lowercase(), pin);
        self
    }

    /// Whether an `http://`, `https://` or `socks5h://` proxy gets a host's name once its addresses
    /// passed the [`PrivateAddresses`] check here, for a proxy that turns addresses down; off by
    /// default. The proxy looks the name up again, so a hostile name can lead it to a private
    /// address on its own network, never on this machine's. A pinned host still goes as its address.
    #[must_use]
    pub const fn name_to_proxy(mut self, names: bool) -> Self {
        self.name_to_proxy = names;
        self
    }
}
