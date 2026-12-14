#!/usr/bin/env python3
"""Runs every client through every scenario against one bench-server and writes bench/results.md.

  python3 bench/run.py [--runs 5] [--warmup 1] [--measure 3] [--clients twinr,primp] [--skip-live]
  python3 bench/run.py --sites [--rounds 3] [--gap 1200] [--clients twinr,primp] [--proxy-env NAME] [--resume]

`--sites` runs only the live bot-wall test in sites.py and rewrites only its section of results.md.

bench/run.sh builds the Rust binaries and installs the other clients first. The server runs on
SERVER_CPUS and each client on CLIENT_CPUS (taskset lists, "2,3" and "0,1" by default); every
scenario runs each client once per round, rotating the order every round.
"""

import argparse
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import report
import sites_report

BENCH = Path(__file__).resolve().parent
ROOT = BENCH.parent
ENV = Path(os.environ.get("BENCH_ENV", "/tmp/bench-env"))
SERVER_CPUS = os.environ.get("SERVER_CPUS", "2,3")
CLIENT_CPUS = os.environ.get("CLIENT_CPUS", "0,1")
TICKS_PER_SECOND = os.sysconf("SC_CLK_TCK")
IDLE_SESSIONS = 100
COLD_ROUNDS = 10
PYTHON = BENCH / "clients/python"

CLIENTS = {
    "twinr": {"binding": "Rust API", "engine": "all", "cmd": [ROOT / "target/release/twinr-bench"]},
    "twinr-python": {"binding": "Python", "engine": "twinr-worker", "cmd": [ENV / "twinr/bin/python", PYTHON / "bench_twinr.py"]},
    "curl_cffi": {"binding": "Python", "engine": None, "cmd": [ENV / "curl_cffi/bin/python", PYTHON / "bench_curl_cffi.py"]},
    "wreq-python": {"binding": "Python", "engine": "wreq-python", "cmd": [ENV / "wreq/bin/python", PYTHON / "bench_wreq.py"]},
    "primp": {"binding": "Python", "engine": "tokio-rt-worker", "cmd": [ENV / "primp/bin/python", PYTHON / "bench_primp.py"]},
    "twinr-node": {"binding": "Node.js", "engine": "twinr-worker", "cmd": ["node", "--expose-gc", BENCH / "clients/node/bench_twinr.mjs"]},
    "wreq-js": {"binding": "Node.js", "engine": "tokio-rt-worker", "cmd": ["node", "--expose-gc", BENCH / "clients/node/bench_wreq.mjs"]},
}
SCENARIOS = [("sequential", 1, 1), ("64 in flight, one session", 1, 64), ("32 sessions x 8 in flight", 32, 8)]


def version(name):
    if name in ("twinr", "twinr-node"):
        git = lambda *args: subprocess.run(["git", "-C", ROOT, *args], capture_output=True, text=True).stdout.strip()
        changed = git("status", "--porcelain", "--", "crates/core", "crates/h2", "crates/tls", "packages/node", "packages/python")
        return f"git {git('rev-parse', '--short', 'HEAD')}" + (" with uncommitted changes" if changed else "")
    if name == "twinr-python":
        return version("twinr") + " (Python wheel)"
    if name == "wreq-js":
        return json.loads((ENV / "wreq-js/node_modules/wreq-js/package.json").read_text())["version"]
    package = {"wreq-python": "wreq"}.get(name, name)
    probe = "import importlib.metadata as m, sys; print(m.version(sys.argv[1]))"
    return subprocess.run([CLIENTS[name]["cmd"][0], "-c", probe, package], capture_output=True, text=True).stdout.strip()


class Server:
    def __init__(self, workdir):
        self.ca = workdir / "ca.pem"
        binary = ROOT / "target/release/bench-server"
        self.proc = subprocess.Popen(["taskset", "-c", SERVER_CPUS, binary, self.ca], stdout=subprocess.PIPE, text=True)
        port, self.stats_port, self.body = self.proc.stdout.readline().split()
        self.url = f"https://localhost:{port}/"

    def stats(self):
        with socket.create_connection(("127.0.0.1", int(self.stats_port))) as peer:
            requests, connections, open_, failed = map(int, peer.makefile().readline().split())
        return {"requests": requests, "connections": connections, "open": open_, "failed": failed}

    def cpu(self):
        fields = Path(f"/proc/{self.proc.pid}/stat").read_text().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / TICKS_PER_SECOND

    def args(self, scenario, *rest):
        return [scenario, self.url, self.ca, self.body, *map(str, rest)]


def spawn(name, args, ca, pinned=True):
    env = {**os.environ, "WREQ_JS_DIR": str(ENV / "wreq-js"), "SSL_CERT_FILE": str(ca)}
    cmd = [*(["taskset", "-c", CLIENT_CPUS] if pinned else []), *CLIENTS[name]["cmd"], *args]
    return subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, text=True)


def reap(proc):
    _, status, usage = os.wait4(proc.pid, 0)
    proc.returncode = os.waitstatus_to_exitcode(status)
    if proc.returncode != 0:
        raise RuntimeError(f"{proc.args} exited with {proc.returncode}")
    return usage.ru_maxrss


def engine_cpu(name, served):
    threads = CLIENTS[name]["engine"]
    if threads == "all":
        return served["cpu_seconds"]
    return threads and served["thread_cpu"].get(threads, 0.0)


def rounds(names, count):
    for index in range(count):
        shift = index % len(names)
        yield index, names[shift:] + names[:shift]


def throughput(server, names, runs, warmup, measure):
    results = {}
    for title, sessions, in_flight in SCENARIOS:
        load = os.getloadavg()[0]
        for _, order in rounds(names, runs):
            for name in order:
                before, cpu = server.stats(), server.cpu()
                started = time.perf_counter()
                proc = spawn(name, server.args("run", sessions, in_flight, warmup, measure), server.ca)
                line = proc.stdout.read().strip().splitlines()[-1]
                peak_kib = reap(proc)
                wall = time.perf_counter() - started
                after, served = server.stats(), json.loads(line)
                if (served["errors"] or not served["requests"] or after["failed"] != before["failed"]
                        or after["requests"] - before["requests"] < served["requests"]):
                    raise RuntimeError(f"{name} {title}: {served} but the server saw {after} after {before}")
                sample = {
                    "requests": served["requests"],
                    "errors": served["errors"],
                    "server_requests_including_warmup": after["requests"] - before["requests"],
                    "rps": served["requests"] / served["seconds"],
                    "p50_ms": served["p50_ms"],
                    "p99_ms": served["p99_ms"],
                    "cpu_us": served["cpu_seconds"] / served["requests"] * 1e6,
                    "engine_us": (engine_cpu(name, served) or 0) / served["requests"] * 1e6 or None,
                    "peak_mib": peak_kib / 1024,
                    "connections": after["connections"] - before["connections"],
                    "failed": after["failed"] - before["failed"],
                    "server_cores": (server.cpu() - cpu) / wall,
                }
                results.setdefault(title, {}).setdefault(name, []).append(sample)
                print(f"{title:28} {name:12} {sample['rps']:9.0f} req/s {sample['cpu_us']:6.1f} us/req", flush=True)
        results[title]["load"] = [load, os.getloadavg()[0]]
    return results


def cold(server, names):
    results = {}
    for index, order in rounds(names, COLD_ROUNDS + 1):
        for name in order:
            started = time.perf_counter()
            proc = spawn(name, server.args("cold"), server.ca)
            line = proc.stdout.readline()
            process_ms = (time.perf_counter() - started) * 1e3
            proc.stdout.read()
            reap(proc)
            served = json.loads(line)
            if served["errors"]:
                raise RuntimeError(f"{name} cold start failed")
            if index > 0:
                sample = {"process_ms": process_ms, "session_ms": served["session_ms"]}
                results.setdefault(name, []).append(sample)
    return results


def idle(server, names, runs):
    results = {}
    for _, order in rounds(names, runs):
        for name in order:
            proc = spawn(name, server.args("idle", IDLE_SESSIONS), server.ca)
            held = json.loads(proc.stdout.readline())
            open_now = server.stats()["open"]
            proc.stdin.close()
            proc.stdout.read()
            reap(proc)
            if held["errors"] or open_now < IDLE_SESSIONS:
                raise RuntimeError(f"{name} idle: {held}, {open_now} connections open")
            per_session = (held["loaded_kib"] - held["baseline_kib"]) / IDLE_SESSIONS
            results.setdefault(name, []).append({"kib": per_session, "open": open_now})
    return results


def burst(server, names, in_flight=64, repeats=3):
    opened = {}
    for _, order in rounds(names, repeats):
        for name in order:
            before = server.stats()
            proc = spawn(name, server.args("burst", in_flight), server.ca)
            served = json.loads(proc.stdout.read().strip().splitlines()[-1])
            reap(proc)
            if served["errors"]:
                raise RuntimeError(f"{name} burst: {served}")
            opened.setdefault(name, []).append(server.stats()["connections"] - before["connections"])
    return opened


def live(names, ca):
    seen = {}
    for name in names:
        for _ in range(3):
            proc = spawn(name, ["peet"], ca, pinned=False)
            text = proc.stdout.read()
            try:
                reap(proc)
                seen[name] = json.loads(text)
                break
            except (RuntimeError, json.JSONDecodeError):
                time.sleep(2)
    return seen


def write_results(text):
    results = BENCH / "results.md"
    results.write_text(sites_report.carry(results.read_text() if results.exists() else "", text))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--warmup", type=float, default=1.0)
    parser.add_argument("--measure", type=float, default=3.0)
    parser.add_argument("--clients", help="comma-separated; every client by default")
    parser.add_argument("--skip-live", action="store_true")
    parser.add_argument("--render", action="store_true", help="only rewrite results.md from the last run")
    parser.add_argument("--sites", action="store_true", help="only fetch the live pages in sites.json")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--gap", type=float, default=1200.0, help="seconds between the starts of rounds")
    parser.add_argument("--proxy-env", help="with --sites: the environment variable holding a proxy URL")
    parser.add_argument("--resume", action="store_true", help="with --sites: finish the last run's rounds")
    options = parser.parse_args()
    names = options.clients.split(",") if options.clients else None
    workdir = Path(os.environ.get("BENCH_WORKDIR", "/tmp/bench-run"))
    workdir.mkdir(parents=True, exist_ok=True)
    if options.sites:
        import sites
        sites.write(sites.run(names, options.rounds, options.gap, workdir, options.proxy_env, options.resume))
        return
    if options.render:
        measured = json.loads((workdir / "measured.json").read_text())
        write_results(report.render(measured, ROOT))
        return
    names = names or list(CLIENTS)
    server = Server(workdir)
    try:
        measured = {
            "versions": {name: version(name) for name in names},
            "bindings": {name: CLIENTS[name]["binding"] for name in names},
            "options": vars(options),
            "throughput": throughput(server, names, options.runs, options.warmup, options.measure),
            "cold": cold(server, names),
            "idle": idle(server, names, options.runs),
            "burst": burst(server, names),
            "live": {} if options.skip_live else live(names, server.ca),
        }
    finally:
        server.proc.kill()
    (workdir / "measured.json").write_text(json.dumps(measured))
    write_results(report.render(measured, ROOT))
    print(f"wrote {BENCH / 'results.md'}; raw samples in {workdir / 'measured.json'}")


if __name__ == "__main__":
    sys.exit(main())
