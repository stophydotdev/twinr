use std::io;

/// Why a persona failed to load, a session failed to build, or a request failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The persona file is not persona JSON.
    #[error("persona JSON: {0}")]
    PersonaJson(#[source] serde_json::Error),
    /// The persona contradicts itself.
    #[error("invalid persona: {0}")]
    InvalidPersona(String),
    /// No browser was chosen: a session needs [`SessionBuilder::browser`] or
    /// [`SessionBuilder::persona`].
    ///
    /// [`SessionBuilder::browser`]: crate::SessionBuilder::browser
    /// [`SessionBuilder::persona`]: crate::SessionBuilder::persona
    #[error("choose a browser or a persona for the session")]
    NoBrowser,
    /// A browser was chosen without an operating system: a session needs
    /// [`SessionBuilder::os`](crate::SessionBuilder::os).
    #[error("choose an operating system for the session")]
    NoOs,
    /// twinr bundles no profile for this browser version on this operating system.
    #[error("no {browser} {version} on {os}; twinr has {browser} on {os} {oldest} to {newest}")]
    NoProfile {
        /// The browser chosen.
        browser: crate::Browser,
        /// The operating system chosen.
        os: crate::Os,
        /// The major version asked for.
        version: u16,
        /// The oldest version bundled for this operating system.
        oldest: u16,
        /// The newest version bundled for this operating system.
        newest: u16,
    },
    /// A user agent given to [`SessionBuilder::user_agent`] picks no bundled persona, for the
    /// reason [`Unmatched`](crate::Unmatched) names.
    ///
    /// [`SessionBuilder::user_agent`]: crate::SessionBuilder::user_agent
    #[error("no persona for that user agent: {0}")]
    UserAgent(#[source] crate::Unmatched),
    /// A locale is not a language tag such as `en-US` or `de`.
    #[error("not a language tag: {0:?}")]
    InvalidLocale(String),
    /// Two settings contradict each other or the persona.
    #[error("contradictory settings: {0}")]
    Conflict(String),
    /// A [`Tab`](crate::Tab) with no page open was asked for a request only a page makes.
    #[error("no page is open to make the request")]
    NoPage,
    /// The persona has no capture of how its browser sends a page's own requests, so twinr sends
    /// none rather than guess.
    #[error("persona {persona} has no capture of a page's fetches and scripts")]
    NoSubresources {
        /// The persona's name.
        persona: String,
    },
    /// A page may not read what `origin` answered, or not ask it: a request of an open page's that
    /// CORS governs. [`RequestBuilder::ignore_cors`](crate::RequestBuilder::ignore_cors) gives the
    /// response all the same.
    #[error("{origin} does not let the page read its answer: {reason}")]
    Cors {
        /// The origin of the URL that answered, without its path or query, which may carry tokens.
        origin: String,
        /// The status it answered with, or `None` when it was not asked.
        status: Option<u16>,
        /// What CORS found wrong.
        #[source]
        reason: crate::CorsError,
    },
    /// A value given to [`RequestBuilder::json`](crate::RequestBuilder::json) did not serialize.
    #[error("request JSON: {0}")]
    Json(#[source] serde_json::Error),
    /// The TLS connector could not be built, or a handshake failed.
    #[error("TLS: {0}")]
    Tls(#[source] twinr_tls::Error),
    /// A URL did not parse, or has no host.
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    /// Neither an `https` nor an `http` URL.
    #[error("only https and http URLs are supported: {0}")]
    UnsupportedScheme(String),
    /// The proxy URL is not an `http://`, `https://`, `socks5://` or `socks5h://` proxy twinr can
    /// use.
    #[error("invalid proxy: {0}")]
    InvalidProxy(String),
    /// The TLS handshake with an `https://` proxy failed, its certificate included. The site was
    /// not reached.
    #[error("TLS to the proxy: {0}")]
    ProxyTls(#[source] twinr_tls::Error),
    /// The proxy refused the tunnel. From an `http://` or `https://` proxy, the status it answered `CONNECT`
    /// with; only the code is kept, since a reason phrase or body may echo the credentials sent
    /// to it. From a SOCKS5 proxy, its reply code (1 to 8, RFC 1928), or `407` when it refused
    /// the username and password or asked for some when none were given.
    #[error("proxy refused the tunnel with {0}")]
    ProxyRefused(u16),
    /// The proxy closed or broke the `CONNECT` or SOCKS5 exchange before a tunnel opened.
    #[error("proxy broke the tunnel: {0}")]
    ProxyFailed(&'static str),
    /// Every address `host` resolves to is one [`is_public`](crate::is_public) refuses, or
    /// through a proxy any one is, and the session blocks them; see
    /// [`SessionBuilder::private_addresses`](crate::SessionBuilder::private_addresses).
    #[error("{host} is not a public address{}", .via.as_ref().map_or_default(|from| format!(", redirected from {from}")))]
    PrivateAddress {
        /// The host refused, as the URL names it.
        host: String,
        /// The origin of the URL whose redirect led there, such as `https://example.com`, or `None`
        /// for the URL the request named. Only the origin is kept: a path, query or fragment may
        /// carry tokens or signed parameters.
        via: Option<String>,
    },
    /// DNS answered that `host` does not exist or has no address: the URL names a host that
    /// cannot be reached, so the request is not tried again.
    #[error("{host} has no address in DNS")]
    NoSuchHost {
        /// The host looked up, as the URL names it.
        host: String,
    },
    /// The resolver gave no answer for `host`: no name server replied, one failed, or the
    /// system's resolver failed in a way that says nothing about the name. The host may exist,
    /// so the request is tried again as a failed connection is.
    #[error("could not resolve {host}: {source}")]
    ResolverUnavailable {
        /// The host looked up, as the URL names it.
        host: String,
        /// What the system's resolver reported.
        #[source]
        source: io::Error,
    },
    /// Connecting failed.
    #[error("connection failed: {0}")]
    Io(#[from] io::Error),
    /// TCP, the proxy's `CONNECT` and the TLS handshake took longer than the connect timeout.
    #[error("connecting to {origin} timed out")]
    ConnectTimeout {
        /// The `host:port` being dialed.
        origin: String,
    },
    /// The request, its redirects, retries and body took longer than its timeout: the
    /// request's own, or else the session's.
    #[error("request timed out")]
    Timeout,
    /// A try waited longer for its response head than the request's
    /// [`header_timeout`](crate::RequestBuilder::header_timeout).
    #[error("no response head before the header timeout")]
    HeaderTimeout,
    /// A response body went longer than its
    /// [`body_idle_timeout`](crate::RequestBuilder::body_idle_timeout) without a byte arriving.
    #[error("no byte of the body arrived for {0:?}")]
    BodyIdleTimeout(std::time::Duration),
    /// The request's [`on_head`](crate::RequestBuilder::on_head) stopped it at a response head
    /// with this `status`, before the head's body was read.
    #[error("on_head stopped the request at a {status} response head")]
    Cancelled {
        /// The status of the head it stopped at.
        status: u16,
    },
    /// Reading the source of [`body_reader`](crate::RequestBuilder::body_reader) failed, or it
    /// ended before the length it was given.
    #[error("reading the request body: {0}")]
    Upload(#[source] io::Error),
    /// A redirect asked for the body of [`body_reader`](crate::RequestBuilder::body_reader)
    /// again, which was read once and is gone.
    #[error("a redirect asked again for a body that was streamed once")]
    UploadSpent,
    /// [`Session::intercept`](crate::Session::intercept) decided the request does not go out.
    #[error("the request was blocked by the caller's interception")]
    Blocked,
    /// A request with [`CacheMode::OnlyIfCached`](crate::CacheMode::OnlyIfCached) asked for what
    /// the session's cache does not hold.
    #[error("the cache does not hold the response")]
    NotCached,
    /// The session's [`Limiter`](crate::Limiter) had no free slot for the site before the
    /// request's timeout, or the site's `Retry-After` outlasts it.
    #[error("no request slot freed for {site} in lane {lane:?} before the timeout")]
    Overloaded {
        /// The registrable domain, or the host when it has none.
        site: String,
        /// The lane the session was given.
        lane: String,
    },
    /// The shared response body budget cannot hold this response's body.
    #[error("body budget exhausted: requested {requested} bytes, {available} of {limit} available")]
    BodyBudgetExceeded {
        /// Total budget in bytes.
        limit: usize,
        /// The bytes the body needed held when it was refused: its declared length, what had
        /// arrived, or its decoded length.
        requested: usize,
        /// Bytes available when it was refused.
        available: usize,
    },
    /// A response body, as it arrived or after a content coding, grew past its limit: the
    /// request's own, or else the session's. An [`EventStream`](crate::EventStream) fails with it
    /// too, for one line or event that long.
    #[error("body larger than {limit} bytes")]
    BodyTooLarge {
        /// The limit in bytes.
        limit: usize,
    },
    /// The origin speaks only HTTP/1.1, by ALPN or a plain `http` URL, and the persona has no
    /// HTTP/1.1 template: it was captured before twinr recorded HTTP/1.1.
    #[error("{origin} speaks HTTP/1.1, which persona {persona} has no capture of")]
    Http1 {
        /// The `host:port` that chose it.
        origin: String,
        /// The persona's name.
        persona: String,
    },
    /// The HTTP/1.1 connection failed, or its response broke HTTP/1.1.
    #[error("HTTP/1.1: {0}")]
    H1(#[source] crate::Http1Error),
    /// A WebSocket did not open, or failed.
    #[error("WebSocket: {0}")]
    WebSocket(#[from] crate::WebSocketError),
    /// The HTTP/2 connection or stream failed.
    #[error("HTTP/2: {0}")]
    H2(#[source] twinr_h2::Error),
    /// The server redirected more times than the session allows.
    #[error("more than {0} redirects")]
    TooManyRedirects(usize),
    /// A response body did not decode with the content coding it declared.
    #[error("{coding} body did not decode: {reason}")]
    Decode {
        /// The content coding, such as `gzip`.
        coding: &'static str,
        /// What the decoder reported.
        reason: String,
    },
    /// A request header twinr sets itself, or one HTTP/2 cannot carry.
    #[error("invalid header: {0}")]
    InvalidHeader(String),
    /// A cookie could not be imported.
    #[error("cookie not imported: {0}")]
    Cookie(String),
    /// A crawl checkpoint is not one this version of twinr wrote. Only the `crawl` feature
    /// returns it, but the variant is always there so a match on [`Error`] compiles with any
    /// features.
    #[error("crawl checkpoint: {0}")]
    Checkpoint(String),
}
