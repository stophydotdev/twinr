"""The response, headers and cookies `twinr.requests` gives back."""

import json
import re
from collections.abc import Iterable, Iterator, Mapping, MutableMapping, Sequence
from datetime import timedelta
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from typing import Any, Union

import twinr
from twinr.requests.exceptions import HTTPError

HeaderTypes = Union[Mapping[str, "str | None"], Sequence[tuple[str, str]], None]


class Headers(MutableMapping[str, "str | None"]):
    """Headers by name in any case. A repeated one reads as its values joined with `, `."""

    def __init__(self, headers: "HeaderTypes" = None) -> None:
        self._fields: list[tuple[str, str | None]] = []
        if isinstance(headers, Headers):
            self._fields = list(headers._fields)
        elif headers is not None:
            given = headers.items() if isinstance(headers, Mapping) else headers
            self._fields = [(name, value if value is None else str(value)) for name, value in given]

    def multi_items(self) -> "list[tuple[str, str | None]]":
        """Every field in order, repeated ones apart."""
        return list(self._fields)

    def get_list(self, key: str) -> "list[str | None]":
        """The values of each field named `key`."""
        return [value for name, value in self._fields if name.lower() == key.lower()]

    def __getitem__(self, key: str) -> "str | None":
        values = self.get_list(key)
        if not values:
            raise KeyError(key)
        return values[0] if len(values) == 1 else ", ".join(value or "" for value in values)

    def __setitem__(self, key: str, value: "str | None") -> None:
        at = next((i for i, (name, _) in enumerate(self._fields) if name.lower() == key.lower()), len(self._fields))
        rest = [field for field in self._fields[at:] if field[0].lower() != key.lower()]
        self._fields[at:] = [(key, value), *rest]

    def __delitem__(self, key: str) -> None:
        if key not in self:
            raise KeyError(key)
        self._fields = [field for field in self._fields if field[0].lower() != key.lower()]

    def __contains__(self, key: object) -> bool:
        return isinstance(key, str) and bool(self.get_list(key))

    def __iter__(self) -> Iterator[str]:
        return iter(dict.fromkeys(name.lower() for name, _ in self._fields))

    def __len__(self) -> int:
        return len(set(self))

    def __repr__(self) -> str:
        return f"Headers({self._fields!r})"


def _received(lines: "Iterable[str | None]") -> dict[str, str]:
    cookies: dict[str, str] = {}
    for line in lines:
        try:
            parsed = SimpleCookie(line or "")
        except CookieError:
            continue
        cookies.update({name: morsel.coded_value for name, morsel in parsed.items()})
    return cookies


class Response:
    """An answer, with the names curl_cffi gives its parts, and twinr's `verdict`."""

    def __init__(self, page: twinr.Response, elapsed: timedelta) -> None:
        self._page = page
        self._encoding: str | None = None
        self.elapsed = elapsed
        self.url = page.url
        self.status_code = page.status
        self.ok = 200 <= page.status < 400
        self.headers = Headers(page.headers)
        self.cookies = _received(self.headers.get_list("set-cookie"))

    @property
    def verdict(self) -> twinr.Verdict:
        """Whether a bot wall answered instead of the page."""
        return self._page.verdict

    @property
    def reason(self) -> str:
        """The status in words: HTTP/2 sends none, so the standard ones."""
        try:
            return HTTPStatus(self.status_code).phrase
        except ValueError:
            return ""

    @property
    def content(self) -> bytes:
        return self._page.content

    @property
    def encoding(self) -> str:
        """What `text` decodes with once set; before, the charset of `content-type` or UTF-8."""
        found = re.search(r"charset\s*=\s*[\"']?([\w-]+)", self.headers.get("content-type") or "", re.I)
        return self._encoding or (found.group(1) if found else "utf-8")

    @encoding.setter
    def encoding(self, value: str) -> None:
        self._encoding = value

    @property
    def text(self) -> str:
        return self._page.text if self._encoding is None else self.content.decode(self._encoding, "replace")

    @property
    def is_redirect(self) -> bool:
        return "location" in self.headers and self.status_code in (301, 302, 303, 307, 308)

    def json(self, **options: Any) -> Any:
        return json.loads(self.content, **options)

    def raise_for_status(self) -> None:
        """Raises `HTTPError` unless the status is 200 to 399."""
        if not self.ok:
            raise HTTPError(f"HTTP Error {self.status_code}: {self.reason}", 0, self)

    def __repr__(self) -> str:
        return f"<Response [{self.status_code}]>"
