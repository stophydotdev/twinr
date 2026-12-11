"""`bench/run.py --sites`: fetches every page in sites.json once per client per round, judges each answer
with twinr's verdict, and writes the "Gets through bot walls" section into results.md.

Each fetch is a fresh session's home-page navigation with the client's newest Chrome on Linux and its
default headers, with no retries. Requests to one host are at least PER_HOST_GAP apart, rounds start
`gap` seconds apart and rotate the client order, and every answer is judged by `twinr-bench judge`,
so all clients are scored by the same rules.
"""

import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from run import BENCH, CLIENTS, ENV, ROOT, rounds, version
import sites_report

CLIENTS = {**CLIENTS, "leyline-http": {"cmd": [ROOT / "target/release/leyline-bench"]}}
PER_HOST_GAP = 5.0
FETCH_TIMEOUT = 60
JUDGE = ROOT / "target/release/twinr-bench"


def redact(text, proxy):
    """`text` without the proxy's URL or its credentials, which no output may hold."""
    if not proxy:
        return text
    secrets = [proxy, urlsplit(proxy).netloc, *filter(None, [urlsplit(proxy).username, urlsplit(proxy).password])]
    for secret in sorted(secrets, key=len, reverse=True):
        text = text.replace(secret, "<proxy>")
    return text


def fetch(name, url, prefix, proxy):
    env = {k: v for k, v in os.environ.items() if k not in ("SSL_CERT_FILE", "BENCH_PROXY")}
    env |= {"WREQ_JS_DIR": str(ENV / "wreq-js")} | ({"BENCH_PROXY": proxy} if proxy else {})
    try:
        done = subprocess.run([*CLIENTS[name]["cmd"], "page", url, prefix], env=env, capture_output=True,
                              text=True, timeout=FETCH_TIMEOUT)
    except subprocess.TimeoutExpired:
        return "timed out"
    if done.returncode != 0:
        lines = (done.stderr or done.stdout).strip().splitlines()
        return redact(lines[-1], proxy)[:160] if lines else f"exited with {done.returncode}"
    return None


def judge(prefix, markers):
    kind, *wall = subprocess.run([JUDGE, "judge", prefix], capture_output=True, text=True, check=True).stdout.split()
    head = Path(f"{prefix}.head").read_text(errors="replace").splitlines()
    status, _, final = head[0].partition(" ")
    lines = "\n".join(head[1:]).lower()
    return {"status": int(status), "verdict": kind, "vendor": wall[0] if wall else None,
            "signal": wall[1] if wall else None, "bytes": Path(f"{prefix}.body").stat().st_size,
            "url": final, "marker": bool(markers and re.search(markers, lines, re.M))}


def one_round(names, sites, markers, workdir, last_hit, proxy):
    cells = {}
    for name in names:
        for site in sites:
            host = urlsplit(site["url"]).hostname
            time.sleep(max(0.0, last_hit.get(host, 0.0) + PER_HOST_GAP - time.monotonic()))
            last_hit[host] = time.monotonic()
            prefix = str(workdir / f"{name}-{host}")
            for stale in (Path(f"{prefix}.head"), Path(f"{prefix}.body")):
                stale.unlink(missing_ok=True)
            error = fetch(name, site["url"], prefix, proxy)
            cell = {"verdict": "error", "error": error} if error else judge(prefix, markers.get(site["vendor"]))
            cells.setdefault(name, {})[site["url"]] = cell
            print(f"{name:12} {site['url']:40} {cell.get('status', '-')} {cell['verdict']} "
                  f"{cell.get('vendor') or cell.get('error') or ''}", flush=True)
    return cells


def client_version(name):
    if name != "leyline-http":
        return version(name)
    lock = (BENCH / "Cargo.lock").read_text()
    return re.search(r'name = "leyline-http"\nversion = "([^"]+)"', lock).group(1)


def run(names, round_count, gap, workdir, proxy_env=None, resume=False):
    """`proxy_env` names the environment variable holding the proxy URL; only "residential proxy" is
    recorded. `resume` runs only the rounds the last run in `workdir` did not finish."""
    names = names or list(CLIENTS)
    proxy = os.environ[proxy_env] if proxy_env else None
    listed = json.loads((BENCH / "sites.json").read_text())
    sites, markers = listed["sites"], listed["markers"]
    pages = workdir / "pages"
    pages.mkdir(parents=True, exist_ok=True)
    measured = {"versions": {name: client_version(name) for name in names}, "sites": sites, "rounds": [],
                "egress": "residential proxy" if proxy else "direct"}
    saved = workdir / "sites.json"
    if resume and saved.exists():
        measured = json.loads(saved.read_text())
        names, sites = list(measured["versions"]), measured["sites"]
    last_hit, started = {}, 0.0
    for index, order in rounds(names, round_count):
        if index < len(measured["rounds"]):
            continue
        if started:
            time.sleep(max(0.0, started + gap - time.time()))
        started = time.time()
        cells = one_round(order, sites, markers, pages, last_hit, proxy)
        measured["rounds"].append({"started": datetime.fromtimestamp(started, timezone.utc).strftime("%Y-%m-%d %H:%M"),
                                   "order": order, "cells": cells})
        saved.write_text(json.dumps(measured))
    return measured


def write(measured):
    results = BENCH / "results.md"
    results.write_text(sites_report.splice(results.read_text(), sites_report.render(measured)))
    (BENCH / "sites-results.md").write_text(sites_report.render_pages(measured))
