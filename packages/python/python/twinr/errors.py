"""The exceptions twinr raises, one class per variant of the Rust `twinr::Error`."""

class Error(Exception):
    """Why a session failed to build or a request failed."""


class PersonaJson(Error):
    """The persona file is not persona JSON."""


class InvalidPersona(Error):
    """The persona contradicts itself."""


class NoBrowser(Error):
    """No browser was chosen."""


class NoOs(Error):
    """A browser was chosen without an operating system."""


class NoProfile(Error):
    """twinr bundles no profile for this browser version on this operating system."""

    browser: str
    os: str
    version: int
    oldest: int
    newest: int


class UserAgent(Error):
    """A `user_agent` picks no bundled persona. `reason` says why: `unknown-browser`, `mobile`,
    `derived` (a browser built on a bundled one, such as Edge, Opera or HeadlessChrome, named by
    `product` and `base`), `unknown-os` (`base` has no values for its platform), `differs` (the
    persona of that release, `persona`, sends `expected`) or `hints` (the client hints contradict
    it)."""

    reason: str
    product: str | None
    base: str | None
    persona: str | None
    expected: str | None


class InvalidLocale(Error):
    """A locale is not a language tag such as `en-US` or `de`."""


class Conflict(Error):
    """Two settings contradict each other or the persona."""


class Tls(Error):
    """The TLS connector could not be built, or a handshake failed."""


class InvalidUrl(Error):
    """A URL did not parse, or has no host."""


class UnsupportedScheme(Error):
    """Not an `http` or `https` URL."""


class InvalidProxy(Error):
    """The proxy URL is not an `http://`, `https://`, `socks5://` or `socks5h://` proxy twinr can use."""


class ProxyTls(Error):
    """The TLS handshake with an `https://` proxy failed, its certificate included. The site was
    not reached."""


class ProxyRefused(Error):
    """The proxy refused the tunnel: an HTTP proxy's `CONNECT` status, its reason and body
    dropped, or a SOCKS5 reply code (1 to 8), with 407 when a SOCKS5 proxy refused the login."""

    status: int


class ProxyFailed(Error):
    """The proxy closed or broke the `CONNECT` or SOCKS5 exchange before a tunnel opened."""


class NoSuchHost(Error):
    """DNS answered that `host` does not exist or has no address; the request is not tried
    again."""

    host: str


class ResolverUnavailable(Error):
    """The resolver gave no answer for `host`: no name server replied, or one failed. The host
    may exist, so the request is tried again as a failed connection is."""

    host: str


class Io(Error):
    """Connecting failed."""


class ConnectTimeout(Error, TimeoutError):
    """TCP, the proxy's `CONNECT` and the TLS handshake to `origin` took too long."""

    origin: str


class Timeout(Error, TimeoutError):
    """The request, its redirects and its body took longer than the session's timeout."""


class HeaderTimeout(Error, TimeoutError):
    """The response headers did not arrive before the attempt's deadline."""


class BodyIdleTimeout(Error, TimeoutError):
    """The response body went longer than its idle timeout without a byte arriving."""


class Cancelled(Error):
    """A response head's callback stopped the request before its body was read."""

    status: int


class BodyBudgetExceeded(Error):
    """The shared response body budget cannot admit another attempt."""

    limit: int
    requested: int
    available: int


class BodyTooLarge(Error):
    """A response body grew past `limit` bytes, as it arrived or after a content coding."""

    limit: int


class Http1(Error):
    """`origin` speaks only HTTP/1.1, and the persona has no HTTP/1.1 capture."""

    origin: str
    persona: str


class H1(Error):
    """The HTTP/1.1 connection failed, or its response broke HTTP/1.1."""


class H2(Error):
    """The HTTP/2 connection or stream failed."""


class TooManyRedirects(Error):
    """The server redirected more than `limit` times."""

    limit: int


class Decode(Error):
    """A response body did not decode with the content `coding` it declared."""

    coding: str
    reason: str


class InvalidHeader(Error):
    """A request header twinr sets itself, or one HTTP/2 cannot carry."""


class Cookie(Error):
    """A cookie could not be imported."""


class Checkpoint(Error):
    """A crawl checkpoint is not one this version of twinr wrote."""


class PrivateAddress(Error):
    """`host` is not a public address, and the session refuses those unless built with
    `allow_private_addresses=True`. `via` is the origin whose redirect led there, if any."""

    host: str
    via: str | None


class Overloaded(Error):
    """The session's limiter had no free slot for `site` in `lane` before the timeout."""

    site: str
    lane: str


class NotCached(Error):
    """A request for what is cached alone asked for what the cache does not hold."""


class Blocked(Error):
    """The caller's interception decided the request does not go out."""


class Upload(Error):
    """Reading the source of a request body failed, or it ended before its length."""


class UploadSpent(Error):
    """A redirect asked again for a body that was streamed once."""


class NoPage(Error):
    """A tab was asked for a page's request with no page open."""


class NoSubresources(Error):
    """The persona holds no capture of the requests its browser's pages make."""

    persona: str


class Cors(Error):
    """CORS keeps the answer of `origin` from the page that asked, for `reason`. `status` is what it
    answered with, or `None` when it was not asked."""

    origin: str
    status: int | None
    reason: str


class Json(Error):
    """A JSON body did not serialize."""


class WebSocket(Error):
    """A WebSocket did not open, or failed."""


__all__ = [name for name, value in list(globals().items()) if isinstance(value, type) and issubclass(value, Error)]
