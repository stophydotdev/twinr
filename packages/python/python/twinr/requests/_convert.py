"""curl_cffi's arguments as twinr takes them."""

import json
import re
from collections.abc import Mapping, Sequence
from typing import Any, Union
from urllib.parse import parse_qsl, quote, urlencode, urlsplit
from urllib.request import getproxies_environment, proxy_bypass_environment  # type: ignore[attr-defined]

from twinr.requests.exceptions import ImpersonateError

Pairs = Union[Mapping[str, Any], Sequence[tuple[str, Any]]]
Login = tuple[str, str]

_IGNORED = {"thread": None, "debug": False, "default_headers": True, "use_thread_local_curl": True}


def with_params(url: str, params: "Pairs | None") -> str:
    """`url` with `params` added; one that names a single parameter already there replaces it."""
    if not params:
        return url
    given = list(params.items() if isinstance(params, Mapping) else params)
    parts = urlsplit(url)
    pairs: list[tuple[str, Any]] = list(parse_qsl(parts.query, keep_blank_values=True))
    for key, value in given:
        value = json.dumps(value) if isinstance(value, (bool, dict)) else value
        if [name for name, _ in pairs].count(key) == [name for name, _ in given].count(key) == 1:
            pairs = [(name, value if name == key else old) for name, old in pairs]
        else:
            pairs.append((key, value))
    return parts._replace(query=urlencode(pairs, doseq=True)).geturl()


def requoted(url: str) -> str:
    """`url` percent-encoded where it must be, and nowhere it need not be."""

    def plain(found: "re.Match[str]") -> str:
        char = chr(int(found.group(1), 16))
        return char if re.fullmatch(r"[\w.~-]", char, re.A) else found.group(0)

    return quote(re.sub("%([0-9A-Fa-f]{2})", plain, url), safe="!#$%&'()*+,/:;=?@[]~|")


def identity(impersonate: "str | None", options: Mapping[str, Any]) -> dict[str, Any]:
    """The browser `impersonate` names, such as `chrome`, `firefox162` or `safari_ios`."""
    if "user_agent" in options:
        return {}
    found = re.fullmatch(r"([a-z]+)(\d*)(_ios)?", impersonate or "chrome")
    browser = found.group(1) + (found.group(3) or "").replace("_", "-") if found else ""
    if found is None or browser not in ("brave", "chrome", "edge", "firefox", "opera", "safari", "safari-ios"):
        raise ImpersonateError(f"twinr has no {impersonate!r}; it has chrome, edge, brave, opera, firefox, safari and safari_ios")
    system = {"safari": "macos", "safari-ios": "ios"}.get(browser, "linux")
    return {"browser": browser, "os": system, "version": int(found.group(2)) if found.group(2) else None}


def refuse(given: Mapping[str, Any]) -> None:
    """Fails on an argument twinr would have to ignore, rather than send something else."""
    for name, value in given.items():
        if value is not None and (name not in _IGNORED or _IGNORED[name] != value):
            raise NotImplementedError(f"twinr.requests has no {name}")


def chosen_proxy(url: str, table: Mapping[str, str], login: "Login | None", trust_env: bool) -> "str | None":
    """The proxy `table`, or else the environment, names for `url`, with `login` in it."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    names = (f"{parts.scheme}://{host}", f"all://{host}", parts.scheme, "all")
    around = getproxies_environment() if trust_env and not proxy_bypass_environment(host) else {}
    proxy = next((given[name] for given in (table, around) for name in names if given.get(name)), None)
    if proxy is None:
        return None
    scheme, _, rest = proxy.rpartition("://")
    if login is not None:
        rest = f"{quote(login[0], '')}:{quote(login[1], '')}@{rest.rpartition('@')[2]}"
    return f"{scheme or 'http'}://{rest}"


def proxy_table(proxy: "str | None", proxies: "Mapping[str, str] | None", default: Mapping[str, str]) -> dict[str, str]:
    if proxy and proxies:
        raise TypeError("Cannot specify both 'proxy' and 'proxies'")
    return {"all": proxy} if proxy else dict(default if proxies is None else proxies)


def parsed_cookies(line: "str | None") -> dict[str, str]:
    """The cookies of a `Cookie` header."""
    pairs = (pair.partition("=") for pair in (line or "").split(";") if pair.strip())
    return {name.strip(): value.strip() for name, _, value in pairs}


def cookie(name: str, value: str, host: str) -> dict[str, Any]:
    """A cookie for `host` alone."""
    return {"name": name, "value": value, "domain": host, "secure": name.startswith(("__Secure-", "__Host-"))}


def encoded(method: str, data: Any, content: "str | bytes | None", value: Any) -> "tuple[str | bytes | None, str | None]":
    """The body curl_cffi sends for these, and the `content-type` it gives one without."""
    if value is not None:
        return json.dumps(value, separators=(",", ":")), "application/json"
    body = data if content is None else content
    form = "application/x-www-form-urlencoded"
    if body is None or isinstance(body, (str, bytes)):
        return body, "application/octet-stream" if body else form if method == "POST" else None
    if not isinstance(body, (Mapping, list, tuple)):
        raise NotImplementedError("twinr sends a body from str, bytes, a dict or pairs")
    return urlencode(body), form if isinstance(body, Mapping) or method == "POST" else None
