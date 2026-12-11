"""Turns the samples bench/run.py measured into bench/results.md."""

import json
import os
import platform
import re
import statistics

LIVE_REFERENCE = 156
SUMMARY_SCENARIO = "64 in flight, one session"


def spread(values, digits=1):
    show = lambda value: f"{value:,.{digits}f}"
    return f"{show(statistics.median(values))} ({show(min(values))}–{show(max(values))})"


def best(rows, smaller):
    medians = {name: statistics.median(values) for name, values in rows.items() if values}
    return (min if smaller else max)(medians, key=medians.get) if medians else None


def cell(rows, name, smaller, digits=1, ranged=True):
    if name not in rows:
        return "n/a"
    values = rows[name]
    text = spread(values, digits) if ranged else f"{statistics.median(values):,.{digits}f}"
    return f"**{text}**" if best(rows, smaller) == name else text


def table(header, rows):
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    return "\n".join(lines + ["| " + " | ".join(row) + " |" for row in rows])


def capture(root, version):
    files = sorted(root.glob(f"profiles/chrome/{version}.capture*.json"))
    if not files:
        return None
    data = json.loads(files[0].read_text())
    frame = next(f for f in data["http2"]["frames"] if f.get("name") == "HEADERS")
    names = [field["name"] for field in frame["headers"]["fields"]]
    fingerprints = data["fingerprints"]
    return {"version": version, "ja4": fingerprints["ja4"], "akamai": fingerprints["akamai"],
            "headers": [name for name in names if not name.startswith(":")]}


def seen(peet):
    h2 = peet.get("http2") or {}
    frames = h2.get("sent_frames", [])
    lines = next((f.get("headers", []) for f in frames if f.get("frame_type") == "HEADERS"), [])
    chrome = re.search(r"Chrome/(\d+)", peet.get("user_agent", ""))
    return {"chrome": int(chrome.group(1)) if chrome else None, "ja4": peet["tls"].get("ja4"),
            "akamai": h2.get("akamai_fingerprint"),
            "headers": [line.split(":", 1)[0] for line in lines if not line.startswith(":")]}


def compare(root, peet):
    got = seen(peet)
    own = capture(root, got["chrome"])
    reference = own or capture(root, LIVE_REFERENCE)
    checks = {"JA4": own and got["ja4"] == own["ja4"], "Akamai HTTP/2": got["akamai"] == reference["akamai"],
              "header order": got["headers"] == reference["headers"]}
    return got, reference, checks


def mark(ok, got=None):
    if ok is None:
        return "n/a"
    return "yes" if ok else ("**no**" + (f": `{got}`" if got else ""))


def correctness(root, measured, names):
    rows, notes = [], []
    for name in names:
        connections = measured.get("burst", {}).get(name, [])
        opened = "–".join(sorted({str(n) for n in connections}, key=int)) or "n/a"
        if name not in measured["live"]:
            rows.append([name, "not measured", "", "", "", "", opened])
            continue
        got, reference, checks = compare(root, measured["live"][name])
        if not checks["header order"]:
            notes.append(f"- {name} sent its headers in this order: `{', '.join(got['headers'])}`.")
        rows.append([name, str(got["chrome"]), f"real Chrome {reference['version']}",
                     mark(checks["JA4"], got["ja4"]), mark(checks["Akamai HTTP/2"], got["akamai"]),
                     mark(checks["header order"]), opened])
    header = ["Client", "Newest Chrome", "Compared with", "JA4", "Akamai HTTP/2", "Header order",
              "Connections for 64 parallel first requests (Chrome opens 1)"]
    return table(header, rows) + ("\n\n" + "\n".join(notes) if notes else "")


def by_client(samples, key, names):
    return {n: [s[key] for s in samples[n]] for n in names if n in samples and None not in [s[key] for s in samples[n]]}


def throughput_tables(throughput, names):
    out = []
    for title, samples in throughput.items():
        load = samples.get("load", [0, 0])
        metric = {key: by_client(samples, key, names) for key in
                  ["rps", "p50_ms", "p99_ms", "cpu_us", "engine_us", "peak_mib", "connections", "failed",
                   "server_cores"]}
        rows = [[name, cell(metric["rps"], name, False, 0), cell(metric["p50_ms"], name, True, 3),
                 cell(metric["p99_ms"], name, True, 3), cell(metric["cpu_us"], name, True),
                 cell(metric["engine_us"], name, True), cell(metric["peak_mib"], name, True),
                 spread(metric["connections"][name], 0), spread(metric["failed"][name], 0),
                 spread(metric["server_cores"][name], 2)] for name in names if name in samples]
        header = ["Client", "req/s", "p50 ms", "p99 ms", "CPU µs/req", "Engine-thread CPU µs/req",
                  "Peak RSS MiB", "Connections", "Failed handshakes", "Server cores busy"]
        out.append(f"### {title}\n\nLoad average {load[0]:.2f} before, {load[1]:.2f} after.\n\n"
                   + table(header, rows))
    return "\n\n".join(out)


def startup(measured, names):
    cold, idle = measured["cold"], measured["idle"]
    return {"process": by_client(cold, "process_ms", names), "session": by_client(cold, "session_ms", names),
            "memory": by_client(idle, "kib", names)}


def startup_table(metric, names):
    rows = [[name, cell(metric["process"], name, True), cell(metric["session"], name, True),
             cell(metric["memory"], name, True)] for name in names]
    header = ["Client", "Process start → first response, ms", "New session → first response, ms",
              "RSS per idle session, KiB"]
    return table(header, rows)


def summary(root, measured, names):
    rps = {title: by_client(samples, "rps", names) for title, samples in measured["throughput"].items()}
    cpu = {key: by_client(measured["throughput"][SUMMARY_SCENARIO], key, names) for key in ["cpu_us", "engine_us"]}
    starts = startup(measured, names)
    rows = []
    for name in names:
        looks = "not measured"
        if name in measured["live"]:
            got, _, checks = compare(root, measured["live"][name])
            differs = [check for check, ok in checks.items() if ok is False]
            unknown = [check for check, ok in checks.items() if ok is None]
            looks = (f"{got['chrome']}: " + (f"mismatch in {', '.join(differs)}" if differs else "matches")
                     + (f" ({', '.join(unknown)} n/a)" if unknown else ""))
        rows.append([name, measured["bindings"][name], measured["versions"][name], looks,
                     *[cell(values, name, False, 0, ranged=False) for values in rps.values()],
                     cell(cpu["cpu_us"], name, True, ranged=False), cell(cpu["engine_us"], name, True, ranged=False),
                     cell(starts["process"], name, True, ranged=False), cell(starts["memory"], name, True, ranged=False)])
    header = ["Client", "Runs through", "Version", "Newest Chrome vs the real one",
              *[f"req/s, {title}" for title in rps], "CPU µs/req, 64 in flight",
              "Engine-thread CPU µs/req, 64 in flight", "Cold start, ms", "KiB per idle session"]
    return table(header, rows)


def machine():
    with open("/proc/cpuinfo") as info:
        model = next((line.split(":", 1)[1].strip() for line in info if line.startswith("model name")), "unknown")
    return f"{model}, {os.cpu_count()} cores, Linux {platform.release()}"


def render(measured, root):
    names = list(measured["versions"])
    options = measured["options"]
    return "\n\n".join([
        "# twinr against other browser-impersonating clients",
        f"Machine: {machine()}. Every number is a median over {options['runs']} runs per client "
        f"(cold start: 10), with the range in brackets in the detailed tables; bold marks the best.",
        summary(root, measured, names),
        "## Looks like Chrome (live on tls.peet.ws)",
        correctness(root, measured, names) if measured["live"] else "Skipped.",
        "## Throughput and latency, local HTTPS server",
        throughput_tables(measured["throughput"], names),
        "## Cold start and memory",
        startup_table(startup(measured, names), names),
        "## Method\n\nHow each number is measured, and what the numbers do not show, is in [method.md](method.md).",
    ]) + "\n"
