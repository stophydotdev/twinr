"""An HTTP client that looks like a real browser, down to the TLS and HTTP/2 bytes.

`Session` is for asyncio code; `twinr.blocking.Session` takes the same arguments for scripts and
notebooks. Everything but the sessions loads on first use, so `import twinr` stays cheap.
"""

from importlib import import_module

from twinr._twinr import HintMemory, LimitSnapshot, Limiter, Response, Session

TYPE_CHECKING = False

if TYPE_CHECKING:
    from twinr._catalog import Browser, Os
    from twinr._cookie import Cookie
    from twinr._verdict import Hollow, Ok, Refused, Throttled, Vendor, Verdict, Walled
    from twinr.errors import Error

__all__ = [
    "Browser",
    "Cookie",
    "Error",
    "HintMemory",
    "Hollow",
    "LimitSnapshot",
    "Limiter",
    "Ok",
    "Os",
    "Refused",
    "Response",
    "Session",
    "Throttled",
    "Vendor",
    "Verdict",
    "Walled",
]

_LAZY = {
    "Browser": "twinr._catalog",
    "Cookie": "twinr._cookie",
    "Os": "twinr._catalog",
    "Hollow": "twinr._verdict",
    "Ok": "twinr._verdict",
    "Refused": "twinr._verdict",
    "Throttled": "twinr._verdict",
    "Vendor": "twinr._verdict",
    "Verdict": "twinr._verdict",
    "Walled": "twinr._verdict",
    "Error": "twinr.errors",
}


def __getattr__(name: str) -> object:
    if name not in _LAZY:
        raise AttributeError(f"module 'twinr' has no attribute {name!r}")
    value = getattr(import_module(_LAZY[name]), name)
    globals()[name] = value
    return value
