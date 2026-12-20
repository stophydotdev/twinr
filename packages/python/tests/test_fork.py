"""A process forked after twinr's runtime started, as gunicorn's `--preload` and multiprocessing's
`fork` start method do."""

import asyncio
import os
import signal
import subprocess
import sys
import time
from collections.abc import Callable

import pytest

import twinr
import twinr.blocking

from conftest import PAGE, Server

DEADLINE = 30.0


def blocking(server: Server) -> twinr.blocking.Session:
    return twinr.blocking.Session(browser="chrome", os="linux", roots=server.roots, allow_private_addresses=True)


def session(server: Server) -> twinr.Session:
    return twinr.Session(browser="chrome", os="linux", roots=server.roots, allow_private_addresses=True)


def refuses_quickly(attempt: Callable[[], object]) -> bool:
    started = time.monotonic()
    try:
        attempt()
    except RuntimeError as error:
        return "forked" in str(error) and time.monotonic() - started < 2
    return False


def child(server: Server, inherited: twinr.blocking.Session, inherited_aio: twinr.Session) -> int:
    if not refuses_quickly(lambda: inherited.get(server.url + "/")):
        return 2

    async def parents_aio() -> None:
        await inherited_aio.get(server.url + "/")

    if not refuses_quickly(lambda: asyncio.run(parents_aio())):
        return 3
    inherited.close()
    if blocking(server).get(server.url + "/").content != PAGE:
        return 4

    async def own_aio() -> bytes:
        async with session(server) as opened:
            return (await opened.get(server.url + "/")).content

    return 0 if asyncio.run(own_aio()) == PAGE else 5


def exit_code(pid: int) -> int | None:
    waited = time.monotonic()
    while time.monotonic() - waited < DEADLINE:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            return os.waitstatus_to_exitcode(status)
        time.sleep(0.05)
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    return None


@pytest.mark.filterwarnings("ignore:This process .* is multi-threaded:DeprecationWarning")
def test_a_forked_child_gets_its_own_runtime_and_refuses_the_parents_sessions(server: Server) -> None:
    inherited, inherited_aio = blocking(server), session(server)
    assert inherited.get(server.url + "/").content == PAGE

    async def warm() -> None:
        await inherited_aio.get(server.url + "/")

    asyncio.run(warm())
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            code = child(server, inherited, inherited_aio)
        finally:
            os._exit(code)
    assert exit_code(pid) == 0, "0 is success; None means the child hung past the deadline"
    assert inherited.get(server.url + "/").content == PAGE



THREADS_AFTER_FIRST_SESSION = """
import glob
import twinr.blocking

twinr.blocking.Session(browser="chrome", os="linux")
for path in glob.glob("/proc/self/task/*/comm"):
    try:
        print(open(path).read().strip())
    except OSError:
        pass
"""


@pytest.mark.skipif(not os.path.isdir("/proc/self/task"), reason="lists threads through Linux's /proc")
def test_the_first_session_builds_its_tables_before_it_returns_not_on_a_thread_a_fork_could_cut() -> None:
    """gunicorn's `--preload` builds sessions in a fresh process and forks at once. A child that
    inherited the roots or the wall rules half built by another thread would wait on them
    forever, so the Python package builds them on the caller's thread, holding the GIL."""
    ran = subprocess.run([sys.executable, "-c", THREADS_AFTER_FIRST_SESSION], capture_output=True, text=True, check=True)
    assert "twinr-warm" not in ran.stdout.split("\n")
