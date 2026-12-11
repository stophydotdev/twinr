"""The asyncio side of `twinr.Session`: one waker per event loop, and the futures it resolves."""

import asyncio
import weakref
from asyncio import AbstractEventLoop, get_running_loop
from typing import Any

from twinr._twinr import Waker

__all__ = ["Pending", "get_running_loop", "resolved", "waker"]

_wakers: "weakref.WeakKeyDictionary[AbstractEventLoop, Waker]" = weakref.WeakKeyDictionary()


class Pending(asyncio.Future[Any]):
    """A request's future; cancelling it stops the request."""

    __slots__ = ("abort",)

    def cancel(self, msg: Any = None) -> bool:
        abort = getattr(self, "abort", None)
        if abort is not None and not self.done():
            abort()
        return super().cancel(msg)


def waker(loop: AbstractEventLoop) -> Waker:
    """The loop's waker, registered as a reader the first time a session uses the loop."""
    found = _wakers.get(loop)
    if found is None:
        found = Waker()
        loop.add_reader(found.fileno(), found.drain)
        _wakers[loop] = found
    return found


def resolved(value: Any) -> "asyncio.Future[Any]":
    """A future that already holds `value`."""
    future = get_running_loop().create_future()
    future.set_result(value)
    return future
