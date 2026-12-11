"""The cookie format `Session.import_cookies` takes and `Session.export_cookies` returns."""

from typing import Literal, TypedDict


class _Named(TypedDict):
    name: str
    value: str
    domain: str
    """`.example.com` for a cookie its subdomains get too, `example.com` for that host only."""


class Cookie(_Named, total=False):
    """A cookie in the format of the Chrome DevTools protocol's `Network.Cookie` and Playwright's
    `cookies()`, so cookies a real browser earned import as they are. Other keys, such as `size`,
    are ignored."""

    path: str
    expires: float
    """Seconds since the Unix epoch, or -1 (the default) for a session cookie."""
    httpOnly: bool
    secure: bool
    sameSite: Literal["Strict", "Lax", "None"]
    priority: Literal["Low", "Medium", "High"]
