import asyncio
from collections.abc import Iterable, Mapping, Sequence
from types import TracebackType
from typing import Any, TypedDict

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

Pairs = Mapping[str, object] | Iterable[tuple[str, object]]

class RequestOptions(TypedDict, total=False):
    """What every request method takes besides the URL.

    `headers` go after the persona's, in order. `params` are appended to the URL's query. `data`
    is a form (a mapping or pairs, sent as `application/x-www-form-urlencoded`) or a raw body
    (`str` or `bytes`); `body` is a raw body; `json` is sent with `json.dumps` as
    `application/json`. A header `content-type` overrides the one these imply. `auth` is a
    `(user, password)` pair for `authorization: Basic`, `bearer` a token for
    `authorization: Bearer`. `timeout` (seconds) and `max_redirects` replace the session's for
    this request; `allow_redirects=False` returns a redirect instead of following it.
    """

    headers: Mapping[str, str | bytes] | None
    params: Pairs | None
    data: Pairs | str | bytes | None
    body: str | bytes | None
    json: Any
    auth: tuple[str, str | None] | None
    bearer: str | None
    timeout: float | None
    allow_redirects: bool | None
    max_redirects: int | None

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

class Session:
    """A browser identity for asyncio code: one persona for life, one HTTP/2 connection per
    origin, one cookie jar. A retry with another identity is a new session.

    `version` is the browser's major version, the newest bundled one when left out. `locale`
    replaces the persona's language, and `accept-language` follows it. `proxy` is an
    `http://`, `socks5://` (names resolved here) or `socks5h://` (names resolved by the proxy)
    proxy, as `scheme://[user:password@]host:port`. `roots` is a PEM bundle trusted in place of the
    system's roots. Timeouts are in seconds: `connect_timeout` covers TCP, the proxy and TLS
    (30), `timeout` a whole request with its redirects and body (120), `idle_timeout` how long a
    connection may sit unused (300). `max_body_size` caps a body in bytes (20 MiB),
    `max_redirects` the redirects one request follows (20), `retries` the extra tries a request
    that failed in a way safe to repeat gets (2; 0 turns them off) and `max_connections` the
    idle connections kept and dials at once (256). `limiter` is a `Limiter` shared between
    sessions, which holds this session's requests in `lane` (`""`). Hosts that are not public,
    such as `localhost`, a private network or a cloud metadata address, fail with
    `twinr.errors.PrivateAddress` unless `allow_private_addresses` is true.
    """

    def __init__(
        self,
        *,
        browser: Browser,
        os: Os,
        version: int | None = None,
        locale: str | None = None,
        accept_language: str | None = None,
        proxy: str | None = None,
        roots: bytes | None = None,
        timeout: float | None = None,
        connect_timeout: float | None = None,
        idle_timeout: float | None = None,
        max_redirects: int | None = None,
        max_body_size: int | None = None,
        max_connections: int | None = None,
        retries: int | None = None,
        limiter: Limiter | None = None,
        lane: str | None = None,
        allow_private_addresses: bool | None = None,
    ) -> None: ...
    def request(self, method: str, url: str, **options: Unpack[RequestOptions]) -> asyncio.Future[Response]:
        """A navigation to `url` with `method`; the future fails with a `twinr.errors.Error`,
        and cancelling it stops the request."""
    def get(self, url: str, **options: Unpack[RequestOptions]) -> asyncio.Future[Response]:
        """A `GET` to `url`."""
    def post(self, url: str, **options: Unpack[RequestOptions]) -> asyncio.Future[Response]:
        """A `POST` to `url`."""
    def put(self, url: str, **options: Unpack[RequestOptions]) -> asyncio.Future[Response]:
        """A `PUT` to `url`."""
    def patch(self, url: str, **options: Unpack[RequestOptions]) -> asyncio.Future[Response]:
        """A `PATCH` to `url`."""
    def delete(self, url: str, **options: Unpack[RequestOptions]) -> asyncio.Future[Response]:
        """A `DELETE` to `url`."""
    def head(self, url: str, **options: Unpack[RequestOptions]) -> asyncio.Future[Response]:
        """A `HEAD` to `url`."""
    def options(self, url: str, **options: Unpack[RequestOptions]) -> asyncio.Future[Response]:
        """A `OPTIONS` to `url`."""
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

    def __init__(
        self,
        *,
        browser: Browser,
        os: Os,
        version: int | None = None,
        locale: str | None = None,
        accept_language: str | None = None,
        proxy: str | None = None,
        roots: bytes | None = None,
        timeout: float | None = None,
        connect_timeout: float | None = None,
        idle_timeout: float | None = None,
        max_redirects: int | None = None,
        max_body_size: int | None = None,
        max_connections: int | None = None,
        retries: int | None = None,
        limiter: Limiter | None = None,
        lane: str | None = None,
        allow_private_addresses: bool | None = None,
    ) -> None: ...
    def request(self, method: str, url: str, **options: Unpack[RequestOptions]) -> Response:
        """A navigation to `url` with `method`; raises a `twinr.errors.Error` when it fails."""
    def get(self, url: str, **options: Unpack[RequestOptions]) -> Response:
        """A `GET` to `url`."""
    def post(self, url: str, **options: Unpack[RequestOptions]) -> Response:
        """A `POST` to `url`."""
    def put(self, url: str, **options: Unpack[RequestOptions]) -> Response:
        """A `PUT` to `url`."""
    def patch(self, url: str, **options: Unpack[RequestOptions]) -> Response:
        """A `PATCH` to `url`."""
    def delete(self, url: str, **options: Unpack[RequestOptions]) -> Response:
        """A `DELETE` to `url`."""
    def head(self, url: str, **options: Unpack[RequestOptions]) -> Response:
        """A `HEAD` to `url`."""
    def options(self, url: str, **options: Unpack[RequestOptions]) -> Response:
        """A `OPTIONS` to `url`."""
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
