"""The scenarios of bench/run.py for one Python client; each bench_*.py hands main() its library.

One session with one request in flight uses the library's blocking API, as a sequential script
would; anything concurrent uses its asyncio API.
"""

import asyncio
import gc
import json
import os
import resource
import sys
import time

SETTLE_S = 0.5
TICKS_PER_SECOND = os.sysconf("SC_CLK_TCK")


def cpu_seconds():
    usage = resource.getrusage(resource.RUSAGE_SELF)
    return usage.ru_utime + usage.ru_stime


def thread_cpu():
    by_name = {}
    for tid in os.listdir("/proc/self/task"):
        try:
            with open(f"/proc/self/task/{tid}/comm") as comm, open(f"/proc/self/task/{tid}/stat") as stat:
                name, fields = comm.read().strip(), stat.read().rsplit(")", 1)[1].split()
        except FileNotFoundError:
            continue
        by_name[name] = by_name.get(name, 0) + (int(fields[11]) + int(fields[12])) / TICKS_PER_SECOND
    return by_name


def since(before, after):
    return {name: after[name] - before.get(name, 0) for name in after}


def rss_kib():
    with open("/proc/self/status") as status:
        for line in status:
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    raise RuntimeError("no VmRSS")


def percentile_ms(sorted_seconds, share):
    if not sorted_seconds:
        return 0.0
    rank = -(-len(sorted_seconds) * share // 100)
    return sorted_seconds[max(rank, 1) - 1] * 1e3


def emit(fields):
    print(json.dumps(fields), flush=True)


def summary(tally, elapsed, cpu, threads):
    latencies = sorted(tally.latencies)
    return {"thread_cpu": threads, "requests": len(latencies), "errors": tally.errors, "seconds": elapsed,
            "cpu_seconds": cpu, "p50_ms": percentile_ms(latencies, 50), "p99_ms": percentile_ms(latencies, 99)}


class Tally:
    def __init__(self):
        self.latencies, self.errors = [], 0

    def record(self, start, good):
        if good:
            self.latencies.append(time.perf_counter() - start)
        self.errors += not good


def good(result, body_bytes):
    status, length = result
    return status == 200 and length == body_bytes


def run_blocking(client, url, ca, body_bytes, warmup, measure):
    session = client.blocking_session(ca)

    def phase(until, tally):
        while time.perf_counter() < until:
            start = time.perf_counter()
            try:
                ok = good(client.blocking_get(session, url), body_bytes)
            except Exception:
                ok = False
            tally.record(start, ok)

    phase(time.perf_counter() + warmup, Tally())
    tally, cpu, threads, start = Tally(), cpu_seconds(), thread_cpu(), time.perf_counter()
    phase(start + measure, tally)
    elapsed, cpu, threads = time.perf_counter() - start, cpu_seconds() - cpu, since(threads, thread_cpu())
    return summary(tally, elapsed, cpu, threads)


async def run_async(client, url, ca, body_bytes, shape, phases):
    sessions_count, in_flight = shape
    warmup, measure = phases
    sessions = [client.async_session(ca, in_flight) for _ in range(sessions_count)]

    async def worker(session, until, tally):
        while time.perf_counter() < until:
            start = time.perf_counter()
            try:
                ok = good(await client.async_get(session, url), body_bytes)
            except Exception:
                ok = False
            tally.record(start, ok)

    async def phase(until, tally):
        workers = [worker(s, until, tally) for s in sessions for _ in range(in_flight)]
        await asyncio.gather(*workers)

    for session in sessions:
        await client.async_get(session, url)
    await phase(time.perf_counter() + warmup, Tally())
    tally, cpu, threads, start = Tally(), cpu_seconds(), thread_cpu(), time.perf_counter()
    await phase(start + measure, tally)
    elapsed, cpu, threads = time.perf_counter() - start, cpu_seconds() - cpu, since(threads, thread_cpu())
    return summary(tally, elapsed, cpu, threads)


async def burst(client, url, ca, body_bytes, in_flight):
    session = client.async_session(ca, in_flight)
    gets = [client.async_get(session, url) for _ in range(in_flight)]
    results = await asyncio.gather(*gets, return_exceptions=True)
    return {"errors": sum(isinstance(r, BaseException) or not good(r, body_bytes) for r in results)}


def cold(client, url, ca, body_bytes):
    start = time.perf_counter()
    session = client.blocking_session(ca)
    ok = good(client.blocking_get(session, url), body_bytes)
    return {"session_ms": (time.perf_counter() - start) * 1e3, "errors": int(not ok)}


def idle(client, url, ca, body_bytes, count):
    errors = 0
    first = client.blocking_session(ca)
    errors += not good(client.blocking_get(first, url), body_bytes)
    gc.collect()
    time.sleep(SETTLE_S)
    baseline = rss_kib()
    held = []
    for _ in range(count):
        session = client.blocking_session(ca)
        errors += not good(client.blocking_get(session, url), body_bytes)
        held.append(session)
    gc.collect()
    time.sleep(SETTLE_S)
    emit({"sessions": count, "baseline_kib": baseline, "loaded_kib": rss_kib(), "errors": errors})
    sys.stdin.read()
    return held


PROXY = os.environ.get("BENCH_PROXY") or None
"""The proxy bench/sites.py routes live pages through, if any; never printed."""
OS = os.environ.get("BENCH_OS") or "linux"
"""The system the browser claims, `linux` unless bench/sites.py names another."""


def write_page(prefix, status, url, headers, body):
    """Writes what bench/sites.py judges: `<prefix>.head`, the status and final URL then one
    `name: value` line per header, and `<prefix>.body`, the decoded body."""
    lines = [f"{status} {url}", *(f"{name.lower()}: {' '.join(str(value).splitlines())}" for name, value in headers)]
    with open(f"{prefix}.head", "w") as head:
        head.write("\n".join(lines) + "\n")
    with open(f"{prefix}.body", "wb") as out:
        out.write(body)


def main(client):
    scenario, *args = sys.argv[1:]
    if scenario == "peet":
        print(client.peet().replace("\n", ""), flush=True)
        return
    if scenario == "page":
        url, prefix = args
        write_page(prefix, *client.page(url))
        return
    url, ca, body_bytes, *rest = args
    body_bytes = int(body_bytes)
    if scenario == "cold":
        emit(cold(client, url, ca, body_bytes))
    elif scenario == "burst":
        emit(asyncio.run(burst(client, url, ca, body_bytes, int(rest[0]))))
    elif scenario == "idle":
        idle(client, url, ca, body_bytes, int(rest[0]))
    elif scenario == "run":
        sessions, in_flight = int(rest[0]), int(rest[1])
        warmup, measure = float(rest[2]), float(rest[3])
        if (sessions, in_flight) == (1, 1):
            emit(run_blocking(client, url, ca, body_bytes, warmup, measure))
        else:
            shape, phases = (sessions, in_flight), (warmup, measure)
            emit(asyncio.run(run_async(client, url, ca, body_bytes, shape, phases)))
    else:
        raise SystemExit(f"unknown scenario {scenario}")
