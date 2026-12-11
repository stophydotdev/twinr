"""What a response says about being blocked, as classes to `match` on."""

from dataclasses import dataclass
from typing import Literal, TypeAlias

Vendor: TypeAlias = Literal[
    "cloudflare",
    "akamai",
    "datadome",
    "human",
    "kasada",
    "imperva",
    "aws_waf",
    "fastly",
    "vercel",
    "sucuri",
    "anubis",
    "siteground",
    "hostinger",
    "safeline",
    "amazon",
    "google",
    "alibaba",
    "other",
]


@dataclass(frozen=True, slots=True)
class Ok:
    """No wall, throttle or empty shell was found; not a promise that the request succeeded."""


@dataclass(frozen=True, slots=True)
class Hollow:
    """A 200 HTML page with no visible content: an empty shell or a JavaScript-only interstitial."""


@dataclass(frozen=True, slots=True)
class Walled:
    """A bot wall answered instead of the page."""

    vendor: Vendor
    """The product behind the wall; `other` for a recognised wall with no name of its own."""
    signal: str
    """The name of the rule that fired, stable enough to log and group by."""


@dataclass(frozen=True, slots=True)
class Refused:
    """A 403, 418 or 999 with no sign of a known wall: the server refused, for a reason it did not
    show."""


@dataclass(frozen=True, slots=True)
class Throttled:
    """A 429, or a 503 whose `Retry-After` parses; a bare 503 is an outage."""

    retry_after: float | None
    """Seconds the server asked to wait, when its `Retry-After` parses."""


Verdict: TypeAlias = Ok | Hollow | Walled | Refused | Throttled

OK = Ok()
HOLLOW = Hollow()
REFUSED = Refused()
