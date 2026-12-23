"""The sessions of `twinr.requests`: curl_cffi's arguments, sent by a twinr session."""

import asyncio
import os
import threading
import time
from abc import abstractmethod
from base64 import b64encode
from collections.abc import Awaitable, Mapping
from datetime import timedelta
from pathlib import Path
from types import TracebackType
from typing import Any, Generic, TypeVar
from urllib.parse import unquote, urljoin, urlsplit
from weakref import WeakKeyDictionary

import twinr
from twinr import blocking, errors
from twinr.requests._convert import (
    Login, Pairs, chosen_proxy, cookie, encoded, identity, parsed_cookies, proxy_table, refuse, requoted, with_params,
)
from twinr.requests.exceptions import SessionClosed, renamed
from twinr.requests.models import Headers, HeaderTypes, Response

Answer = TypeVar("Answer", covariant=True)

_UNSET: Any = object()
_FOREVER = 1e9


class _Base(Generic[Answer]):
    def __init__(
        self,
        *,
        headers: HeaderTypes = None,
        cookies: "Mapping[str, str] | None" = None,
        auth: "Login | None" = None,
        proxies: "Mapping[str, str] | None" = None,
        proxy: "str | None" = None,
        proxy_auth: "Login | None" = None,
        base_url: "str | None" = None,
        params: "Pairs | None" = None,
        verify: "bool | str | None" = True,
        timeout: "float | tuple[float, float] | None" = 30,
        trust_env: bool = True,
        allow_redirects: bool = True,
        max_redirects: int = 30,
        retry: int = 0,
        impersonate: "str | None" = None,
        raise_for_status: bool = False,
        twinr_options: "Mapping[str, Any] | None" = None,
        **unsupported: Any,
    ) -> None:
        refuse(unsupported)
        self.headers = Headers(headers)
        self.auth, self.base_url, self.params = auth, base_url, params
        self._options = dict(twinr_options or {})
        self.proxies = proxy_table(proxy or self._options.pop("proxy", None), proxies, {})
        timeout = self._options.pop("timeout", timeout)
        self._followed = self._options.pop("redirect", "follow")
        self.proxy_auth, self.trust_env = proxy_auth, trust_env
        self.verify, self.impersonate, self.max_redirects = verify, impersonate, max_redirects
        self.timeout, self.allow_redirects, self.retry = timeout, allow_redirects, retry
        self.raise_for_status = raise_for_status
        self._given = dict(cookies or {})
        self._seeded: set[str] = set()
        self._sender: Any = None
        self._opening = threading.Lock()
        self._closed = False

    @abstractmethod
    def request(self, method: str, url: str, **options: Any) -> Answer: ...

    def get(self, url: str, **options: Any) -> Answer:
        return self.request("GET", url, **options)

    def head(self, url: str, **options: Any) -> Answer:
        return self.request("HEAD", url, **options)

    def post(self, url: str, **options: Any) -> Answer:
        return self.request("POST", url, **options)

    def put(self, url: str, **options: Any) -> Answer:
        return self.request("PUT", url, **options)

    def patch(self, url: str, **options: Any) -> Answer:
        return self.request("PATCH", url, **options)

    def delete(self, url: str, **options: Any) -> Answer:
        return self.request("DELETE", url, **options)

    def options(self, url: str, **options: Any) -> Answer:
        return self.request("OPTIONS", url, **options)

    @property
    def cookies(self) -> dict[str, str]:
        """The name and value of every cookie held, as a new dict."""
        held = self._sender.export_cookies() if self._sender is not None else []
        return {**self._given, **{each["name"]: each["value"] for each in held}}

    @cookies.setter
    def cookies(self, cookies: Mapping[str, str]) -> None:
        held = self.cookies
        added = {name: value for name, value in cookies.items() if held.get(name) != value}
        self._given = {**{name: value for name, value in self._given.items() if name in cookies}, **added}
        self._seeded.clear()

    def _open(self, kind: Any, asked: dict[str, Any]) -> Any:
        """The twinr session, built by the first request from what the session is set to then."""
        if self._closed:
            raise SessionClosed("Session is closed, cannot send request.")
        chosen = {name: value for name, value in asked.items() if value is not None and value is not True}
        with self._opening:
            if self._sender is None:
                kept = {name: getattr(self, name) for name in asked}
                vars(self).update(chosen)
                try:
                    self._sender = kind(**self._settings())
                except BaseException:
                    vars(self).update(kept)
                    raise
        for name, value in chosen.items():
            if value != getattr(self, name):
                raise NotImplementedError(f"twinr keeps one {name} per session; make another session for {value!r}")
        return self._sender

    def _settings(self) -> dict[str, Any]:
        environment = os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("CURL_CA_BUNDLE")
        bundle = environment if self.verify is True or self.verify is None else self.verify
        if bundle is not None and not isinstance(bundle, (str, Path)):
            raise NotImplementedError("twinr always checks certificates; pass verify='ca.pem' to trust your own")
        limit = self.max_redirects if self.max_redirects >= 0 else 1_000_000
        settings = {**identity(self.impersonate, self._options), "retries": self.retry, "max_redirects": limit}
        roots = {"roots": Path(str(bundle)).read_bytes()} if bundle else {}
        return {**settings, **roots, **self._options}

    def _prepared(
        self,
        kind: Any,
        method: str,
        url: str,
        params: "Pairs | None" = None,
        data: "Pairs | str | bytes | None" = None,
        content: "str | bytes | None" = None,
        json: Any = None,
        headers: HeaderTypes = None,
        cookies: "Mapping[str, str] | None" = None,
        auth: "Login | None" = None,
        timeout: "float | tuple[float, float] | None" = _UNSET,
        allow_redirects: "bool | None" = None,
        max_redirects: "int | None" = None,
        proxies: "Mapping[str, str] | None" = None,
        proxy: "str | None" = None,
        proxy_auth: "Login | None" = None,
        verify: "bool | str | None" = None,
        referer: "str | None" = None,
        impersonate: "str | None" = None,
        **unsupported: Any,
    ) -> "tuple[Any, str, str, dict[str, Any]]":
        refuse(unsupported)
        sender = self._open(kind, {"verify": verify, "impersonate": impersonate, "max_redirects": max_redirects})
        method = method.upper()
        url = requoted(urljoin(self.base_url or "", with_params(with_params(url, self.params), params)))
        sent = Headers(self.headers)
        sent.update(Headers(headers))
        parts = urlsplit(url)
        named = (unquote(parts.username), unquote(parts.password or "")) if parts.username else None
        auth = auth or self.auth or named
        if auth is not None:
            sent.setdefault("Authorization", "Basic " + b64encode(":".join(auth).encode()).decode())
        if referer is not None:
            sent.setdefault("Referer", referer)
        body, kind_of_body = encoded(method, data, content, json)
        if kind_of_body is not None:
            sent.setdefault("Content-Type", kind_of_body)
        host = parts.hostname or ""
        jar = {**({} if host in self._seeded else self._given), **parsed_cookies(sent.pop("Cookie", None)), **(cookies or {})}
        if jar and host:
            sender.import_cookies([cookie(name, value, host) for name, value in jar.items()])
        self._seeded.add(host)
        limit = self.timeout if timeout is _UNSET else timeout
        follow = self.allow_redirects if allow_redirects is None else allow_redirects
        limit = sum(limit) if isinstance(limit, tuple) else limit
        return sender, method, url, {
            "headers": {name: sent[name] for name, value in sent.multi_items() if value is not None},
            "body": body,
            "timeout": limit or _FOREVER,
            "redirect": self._followed if follow else "manual",
            "proxy": chosen_proxy(url, proxy_table(proxy, proxies, self.proxies), proxy_auth or self.proxy_auth, self.trust_env),
        }

    def _answered(self, page: twinr.Response, started: float) -> Response:
        response = Response(page, timedelta(seconds=time.perf_counter() - started))
        if self.raise_for_status:
            response.raise_for_status()
        return response

    def _close(self) -> None:
        self._closed = True
        if self._sender is not None:
            self._sender.close()


class Session(_Base[Response]):
    """`curl_cffi.requests.Session` on twinr. The first request fixes its `impersonate`, `verify`
    and `max_redirects`. `twinr_options` are `twinr.Session`'s own, such as `os` or
    `allow_private_addresses`."""

    def request(self, method: str, url: str, **options: Any) -> Response:
        started = time.perf_counter()
        try:
            sender, method, url, sent = self._prepared(blocking.Session, method, url, **options)
            page = sender.request(method, url, **sent)
        except errors.Error as error:
            raise renamed(error) from error
        return self._answered(page, started)

    def close(self) -> None:
        self._close()

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, kind: "type[BaseException] | None", error: "BaseException | None", trace: "TracebackType | None") -> None:
        self._close()


class AsyncSession(_Base[Awaitable[Response]]):
    """`curl_cffi.requests.AsyncSession` on twinr: `Session`, awaited, with at most `max_clients`
    requests at once."""

    def __init__(self, *, max_clients: int = 10, **options: Any) -> None:
        super().__init__(**options)
        self._clients = max_clients
        self._rooms: "WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore]" = WeakKeyDictionary()

    async def request(self, method: str, url: str, **options: Any) -> Response:
        async with self._rooms.setdefault(asyncio.get_running_loop(), asyncio.Semaphore(self._clients)):
            started = time.perf_counter()
            try:
                sender, method, url, sent = self._prepared(twinr.Session, method, url, **options)
                page = await sender.request(method, url, **sent)
            except errors.Error as error:
                raise renamed(error) from error
            return self._answered(page, started)

    async def close(self) -> None:
        self._close()

    async def __aenter__(self) -> "AsyncSession":
        return self

    async def __aexit__(self, kind: "type[BaseException] | None", error: "BaseException | None", trace: "TracebackType | None") -> None:
        self._close()
