use std::time::Duration;

use super::SessionBuilder;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub(crate) max_redirects: usize,
    pub(crate) max_body: usize,
    pub(crate) connect_timeout: Duration,
    pub(crate) timeout: Duration,
    pub(crate) max_connections: usize,
    pub(crate) idle_timeout: Duration,
    pub(crate) body_idle_timeout: Duration,
    pub(crate) retries: u32,
}

impl SessionBuilder {
    /// Restrict direct public connections, including redirects. Checks the host before DNS
    /// and rejects the whole answer if any address fails either policy. Incompatible with
    /// proxies and [`crate::PrivateAddresses::Allow`]. Use stable, nonblocking predicates.
    #[must_use]
    pub const fn direct_policy(
        mut self,
        host: fn(&str) -> bool,
        address: fn(std::net::IpAddr) -> bool,
    ) -> Self {
        self.direct_policy = Some(crate::address::DirectPolicy { host, address });
        self
    }

    /// How many redirects one request follows; 20 by default, the Fetch standard's limit.
    #[must_use]
    pub const fn max_redirects(mut self, max: usize) -> Self {
        self.limits.max_redirects = max;
        self
    }

    /// The most bytes a body may take, as it arrives and after each content coding; 20 MiB by
    /// default. A larger body fails with [`Error::BodyTooLarge`].
    #[must_use]
    pub const fn max_body_size(mut self, bytes: usize) -> Self {
        self.limits.max_body = bytes;
        self
    }

    /// How long TCP, the proxy's `CONNECT` and the TLS handshake may take together; 30 seconds by
    /// default. A slower dial fails with [`Error::ConnectTimeout`].
    #[must_use]
    pub const fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.limits.connect_timeout = timeout;
        self
    }

    /// How long a response body may go without a byte arriving; 30 seconds by default. A body
    /// that stalls longer fails with [`Error::BodyIdleTimeout`], before the request's
    /// [`timeout`](Self::timeout) would end it.
    #[must_use]
    pub const fn body_idle_timeout(mut self, timeout: Duration) -> Self {
        self.limits.body_idle_timeout = timeout;
        self
    }

    /// How long one [`send`](crate::RequestBuilder::send) may take, every redirect and the decoded
    /// body included; 120 seconds by default. A slower request fails with [`Error::Timeout`].
    #[must_use]
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.limits.timeout = timeout;
        self
    }

    /// How many idle connections the session keeps open, one per HTTP/2 origin and up to six per
    /// HTTP/1.1 one; 256 by default. Past it, the least recently used one closes. It also caps
    /// how many connections the session dials at once: a request past it waits for a dial to end.
    #[must_use]
    pub const fn max_connections(mut self, connections: usize) -> Self {
        self.limits.max_connections = connections;
        self
    }

    /// How long a connection may go unused before it closes; 5 minutes by default. A request
    /// that outlasts it, under a longer [`timeout`](Self::timeout), leaves its connection unpooled.
    #[must_use]
    pub const fn idle_timeout(mut self, timeout: Duration) -> Self {
        self.limits.idle_timeout = timeout;
        self
    }

    /// How many more times one [`send`](crate::RequestBuilder::send) may try a request that
    /// failed in a way safe to repeat; 2 by default, 0 never repeats one.
    ///
    /// A try is repeated when the connection failed before any response arrived, or a gateway
    /// answered 502, 503, 504, 521, 522 or 524 with [`Verdict::Ok`](crate::Verdict::Ok). Only
    /// `GET`, `HEAD` and `OPTIONS` are repeated, unless the request provably never reached the
    /// server: the dial failed, or HTTP/2 refused the stream or left it beyond a `GOAWAY`. An
    /// HTTP/1.1 connection that failed before any byte of the response, as a pooled one the server
    /// closed while idle does, counts as one that died. A bot wall, a throttle, a 403, a 429 and
    /// every other answer are never repeated.
    ///
    /// A request the server refused, or one on a connection that died, goes out again at once on
    /// a new connection, as Chrome resends it; any other waits 1 second, then 2, each give or
    /// take 100 ms, or the `Retry-After` the gateway asks for when that is longer. Every try,
    /// redirect and wait fits inside [`timeout`](Self::timeout): a wait that would outlast it
    /// returns what the last try got instead. Each try takes its own slot of the session's
    /// [`Limiter`](crate::Limiter) and reports what it saw there.
    #[must_use]
    pub const fn retries(mut self, retries: u32) -> Self {
        self.limits.retries = retries;
        self
    }
}
