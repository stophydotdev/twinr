import asyncio
from collections.abc import Mapping, Sequence
from types import TracebackType
from typing import Literal, TypedDict, overload

from typing_extensions import Unpack

from twinr._catalog import Browser, Os
from twinr._cookie import Cookie
from twinr._verdict import Verdict

class Response:
    """The response a navigation ended on, after every redirect."""

    @property
    def url(self) -> str:
        """The URL that answered: the request's, or the last redirect's."""
    @property
    def status(self) -> int:
        """The status code."""
    @property
    def headers(self) -> list[tuple[str, str]]:
        """Header fields in the order received, names lowercase; a new list on each read."""
    def header(self, name: str) -> str | None:
        """The first value of the header `name`, if it is UTF-8."""
    @property
    def content(self) -> bytes:
        """The body with its content codings undone."""
    @property
    def text(self) -> str:
        """The body as text, with invalid UTF-8 replaced."""
    @property
    def verdict(self) -> Verdict:
        """Whether the response is a wall, a throttle or an empty shell."""

class Limiter:
    """Learns how many requests each site takes at once and holds requests to it. Sessions share
    one through their `limiter` argument; `max` caps one site and lane (256 by default)."""

    def __init__(self, *, max: int | None = None) -> None: ...
    def snapshot(self, host: str, lane: str = "") -> LimitSnapshot | None:
        """The state of `host`'s site in `lane`, or `None` when the limiter has not seen it or
        has forgotten it."""

class LimitSnapshot:
    """One site and lane as a `Limiter` sees it; times are in seconds."""

    @property
    def limit(self) -> int:
        """How many requests may be in flight."""
    @property
    def in_flight(self) -> int:
        """How many are in flight now."""
    @property
    def baseline(self) -> float | None:
        """The site's unloaded latency, once measured."""
    @property
    def paused_for(self) -> float | None:
        """How long a `Retry-After` still holds requests back."""
    @property
    def since_backoff(self) -> float | None:
        """How long ago the limit last halved."""

class HintMemory:
    """The client hints each origin asked for with `accept-ch`, shared by the sessions given it as
    `hint_memory`: a new session's first request to an origin a session of the same persona heard
    from sends them up front, as Chrome does on a later visit, with no `critical-ch` restart. It
    keeps at most 10,000 asks, which never expire, as Chrome's do not."""

    def __init__(self) -> None: ...
    def __len__(self) -> int:
        """How many (persona, origin) asks it holds."""

class SessionOptions(TypedDict, total=False):
    """The keyword arguments both sessions take besides their identity; see `Session`."""

    version: int | None
    locale: str | None
    accept_language: str | None
    proxy: str | None
    roots: bytes | None
    timeout: float | None
    connect_timeout: float | None
    idle_timeout: float | None
    body_idle_timeout: float | None
    max_redirects: int | None
    redirect: Literal["follow", "same-origin", "manual"] | None
    sensitive_headers: Sequence[str] | None
    max_body_size: int | None
    max_connections: int | None
    retries: int | None
    limiter: Limiter | None
    lane: str | None
    resolve: Mapping[str, Sequence[str]] | None
    hint_memory: HintMemory | None
    allow_private_addresses: bool | None

class Session:
    """A browser identity for asyncio code: one persona for life, one HTTP/2 connection per
    origin, one cookie jar. A retry with another identity is a new session.

    `version` is the browser's major version, the newest bundled one when left out. `locale`
    replaces the persona's language, and `accept-language` follows it. `proxy` is an
    `http://`, `socks5://` (names resolved here) or `socks5h://` (names resolved by the proxy)
    proxy, as `scheme://[user:password@]host:port`. `roots` is a PEM bundle trusted in place of the
    Chrome Root Store twinr bundles and verifies with by default on every OS. Timeouts are in seconds: `connect_timeout` covers TCP, the proxy and TLS
    (30), `timeout` a whole request with its redirects and body (120), `idle_timeout` how long a
    connection may sit unused (300), `body_idle_timeout` how long a body may go without a byte
    arriving before it fails with `errors.BodyIdleTimeout` (30). `max_body_size` caps a body in bytes (20 MiB),
    `max_redirects` the redirects one request follows (20), `redirect` which ones it follows:
    every one (`"follow"`, the default), only those to its own origin (`"same-origin"`) or none
    (`"manual"`), one not followed being the response. A redirect to another origin drops the
    caller's `authorization`, `cookie` and `proxy-authorization` headers and each name in
    `sensitive_headers`, such as `x-api-key`; cookies from the jar still go there. `retries` the extra tries a request
    that failed in a way safe to repeat gets (2; 0 turns them off) and `max_connections` the
    idle connections kept and dials at once (256). `limiter` is a `Limiter` shared between
    sessions, which holds this session's requests in `lane` (`""`). `hint_memory` is a
    `HintMemory` shared between sessions, so origins get the client hints they asked for up front. Hosts that are not public,
    such as `localhost`, a private network or a cloud metadata address, fail with
    `twinr.errors.PrivateAddress` unless `allow_private_addresses` is true. `resolve` maps a host
    to the IP addresses to connect to in place of asking DNS, as curl's `--resolve` does; they
    still pass that check. Every other host goes to the process's DNS cache, which keeps an answer
    for 60 seconds, as Chrome does.

    `user_agent`, a real browser's exact `User-Agent`, takes the place of `browser`, `os` and
    `version`: the session is the bundled persona that sends it, so cookies that browser earned
    keep working. `user_agent_data` (its `navigator.userAgentData`, as a dict or JSON) and
    `user_agent_hints` (its `sec-ch-ua*` headers) are checked against that persona. A mobile
    browser, Edge, Opera, HeadlessChrome and any other user agent no persona sends raise
    `twinr.errors.UserAgent`, or `twinr.errors.NoProfile` for a major twinr does not bundle.

    A session belongs to the process that made it. In a process forked from that one, as
    gunicorn's `--preload` and multiprocessing's `fork` start method make, its requests raise
    `RuntimeError` at once; make a new session after the fork, which runs on the child's own
    runtime and DNS cache.
    """

    @overload
    def __init__(self, *, browser: Browser, os: Os, **options: Unpack[SessionOptions]) -> None: ...
    @overload
    def __init__(
        self,
        *,
        user_agent: str,
        user_agent_data: str | Mapping[str, object] | None = None,
        user_agent_hints: Mapping[str, str] | None = None,
        **options: Unpack[SessionOptions],
    ) -> None: ...
    def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str | bytes] | None = None,
        locale: str | None = None,
        lane: str | None = None,
    ) -> asyncio.Future[Response]:
        """A `GET` navigation to `url`. The future fails with a `twinr.errors.Error`;
        cancelling it stops the request. `locale` and `lane` replace the session's for this
        request."""
    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str | bytes] | None = None,
        body: str | bytes | None = None,
        locale: str | None = None,
        lane: str | None = None,
        timeout: float | None = None,
        redirect: Literal["follow", "same-origin", "manual"] | None = None,
        proxy: str | None = None,
    ) -> asyncio.Future[Response]:
        """A navigation to `url` with `method`, such as `POST` for a form. `timeout`, `redirect`
        and `proxy` replace the session's for this request."""
    def import_cookies(self, cookies: Sequence[Cookie]) -> None:
        """Adds cookies to the jar, such as the clearance a real browser earned; expired ones are
        skipped. Raises `twinr.errors.Cookie` when one breaks the jar's rules, importing none."""
    def export_cookies(self) -> list[Cookie]:
        """Every unexpired cookie in the jar, session cookies included."""
    def close(self) -> None:
        """Drops the session's connections once their requests finish; later requests fail."""
    async def __aenter__(self) -> Session: ...
    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None: ...

class BlockingSession:
    """`Session` for scripts and notebooks: each request blocks until its response is read, with
    the GIL released while it runs. It takes the same arguments as `Session`."""

    @overload
    def __init__(self, *, browser: Browser, os: Os, **options: Unpack[SessionOptions]) -> None: ...
    @overload
    def __init__(
        self,
        *,
        user_agent: str,
        user_agent_data: str | Mapping[str, object] | None = None,
        user_agent_hints: Mapping[str, str] | None = None,
        **options: Unpack[SessionOptions],
    ) -> None: ...
    def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str | bytes] | None = None,
        locale: str | None = None,
        lane: str | None = None,
    ) -> Response:
        """A `GET` navigation to `url`; raises a `twinr.errors.Error` when it fails."""
    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str | bytes] | None = None,
        body: str | bytes | None = None,
        locale: str | None = None,
        lane: str | None = None,
        timeout: float | None = None,
        redirect: Literal["follow", "same-origin", "manual"] | None = None,
        proxy: str | None = None,
    ) -> Response:
        """A navigation to `url` with `method`, such as `POST` for a form. `timeout`, `redirect`
        and `proxy` replace the session's for this request."""
    def import_cookies(self, cookies: Sequence[Cookie]) -> None:
        """Adds cookies to the jar, such as the clearance a real browser earned; expired ones are
        skipped. Raises `twinr.errors.Cookie` when one breaks the jar's rules, importing none."""
    def export_cookies(self) -> list[Cookie]:
        """Every unexpired cookie in the jar, session cookies included."""
    def close(self) -> None:
        """Drops the session's connections; later requests fail."""
    def __enter__(self) -> BlockingSession: ...
    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None: ...

class Waker:
    def __init__(self) -> None: ...
    def fileno(self) -> int: ...
    def drain(self) -> None: ...
