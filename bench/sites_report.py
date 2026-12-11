"""Turns what bench/sites.py saw into the "Gets through bot walls" section of bench/results.md."""

from collections import Counter

from report import table

TITLE = "## Gets through bot walls (live sites)"
VENDORS = {"Cloudflare": "Cloudflare", "Akamai": "Akamai", "DataDome": "DataDome", "Human": "HUMAN",
           "Kasada": "Kasada", "Imperva": "Imperva", "AwsWaf": "AWS WAF", "none": "no wall (control)"}
TWINR = ("twinr", "twinr-python", "twinr-node")
AFTER_JS = "chrome after JS"
EGRESS = {
    "direct": "The requests leave from a Cloudflare datacenter address, which some walls refuse whatever the "
              "fingerprint.",
    "residential proxy": "The requests leave through a residential proxy.",
}


def answers(measured, name, url):
    return [r["cells"][name][url] for r in measured["rounds"] if url in r["cells"].get(name, {})]


def passed(seen):
    return sum(cell["verdict"] == "ok" for cell in seen) * 2 > len(seen)


def outcome(seen):
    passes = sum(cell["verdict"] == "ok" for cell in seen)
    failures = Counter(f"{cell.get('status', '')} {cell['verdict']}".strip() for cell in seen if cell["verdict"] != "ok")
    text = f"{passes}/{len(seen)}"
    return text + (f" ({failures.most_common(1)[0][0]})" if failures else "")


def page_name(url):
    return url.split("//", 1)[1].removeprefix("www.").rstrip("/")


def summary(measured, names, sites):
    won = {name: sum(passed(answers(measured, name, site["url"])) for site in sites) for name in names}
    rows = []
    for name in names:
        by_vendor = [f"{sum(passed(answers(measured, name, s['url'])) for s in sites if s['vendor'] == v)}/"
                     f"{sum(s['vendor'] == v for s in sites)}" for v in VENDORS]
        total = f"{won[name]}/{len(sites)}"
        rows.append([name, f"**{total}**" if won[name] == max(won.values()) else total, *by_vendor])
    return table(["Client", "Pages passed", *VENDORS.values()], rows)


def pages(measured, names, sites):
    rows = []
    for site in sites:
        url = site["url"]
        every = [cell for name in names for cell in answers(measured, name, url)]
        answered = [cell for cell in every if "status" in cell]
        marked = sum(cell["marker"] for cell in answered)
        confirmed = "control" if site["vendor"] == "none" else f"{marked}/{len(answered)}"
        rows.append([page_name(url), VENDORS[site["vendor"]], confirmed,
                     *[outcome(answers(measured, name, url)) for name in names]])
    return table(["Page", "Wall", "Wall seen in headers", *names], rows)


def losses(measured, names, sites):
    """Pages a twinr client lost to another first answer, pages real Chrome passed only by running
    JavaScript, and pages every first answer lost."""
    lost, solved, walled_all = [], [], []
    others = [name for name in names if name not in (*TWINR, AFTER_JS)]
    for site in sites:
        url = site["url"]
        won = {name: passed(answers(measured, name, url)) for name in names}
        winners = [name for name in others if won[name]]
        losers = [name for name in names if name in TWINR and not won[name]]
        if losers and winners:
            lost.append(f"- {page_name(url)} ({VENDORS[site['vendor']]}): blocked {', '.join(losers)}; "
                        f"let through {', '.join(winners)}.")
        first_won = any(ok for name, ok in won.items() if name != AFTER_JS)
        if not first_won and won.get(AFTER_JS):
            solved.append(page_name(url))
        elif not first_won:
            walled_all.append(page_name(url))
    return lost, solved, walled_all


def render(measured):
    names, sites = list(measured["versions"]), measured["sites"]
    starts = ", ".join(r["started"] for r in measured["rounds"])
    lost, solved, walled_all = losses(measured, names, sites)
    chrome = "chrome" in names
    parts = [
        TITLE,
        f"Each client fetched {len(sites)} public home pages once per round, a fresh session each time with its "
        f"newest Chrome on Linux and no retries, in {len(measured['rounds'])} rounds starting {starts} UTC. Every "
        "answer is judged by `twinr::verdict`; a page counts as passed when the verdict is `ok` in most rounds. "
        + EGRESS[measured.get("egress", "direct")] + " The pages and how each wall was confirmed are in [sites.json](sites.json).",
        summary(measured, names, sites),
        "Pages that blocked a twinr client but let another client through:\n\n" + ("\n".join(lost) or "- none"),
        *([f"Pages real Chrome got through only by running their JavaScript challenge, which no HTTP client "
           f"here runs: {', '.join(solved) or 'none'}."] if chrome else []),
        "Pages that blocked every client" + (", real Chrome included" if chrome else "")
        + (", the datacenter address rather than the fingerprint" if measured.get("egress", "direct") == "direct" else "")
        + ": " + (", ".join(walled_all) or "none") + ".",
        "Each page, each client's rounds passed and its most common failure, is in "
        "[sites-results.md](sites-results.md).",
    ]
    return "\n\n".join(parts)


def render_pages(measured):
    """bench/sites-results.md: per page, the rounds each client passed and its most common failure."""
    names = list(measured["versions"])
    return "\n\n".join([
        "# Gets through bot walls, page by page",
        "Rounds passed and the most common failure (status and verdict) for each client. \"Wall seen in "
        "headers\" counts the answers carrying the vendor's cookie or header; a wall that lets a client "
        "through often sets none. The summary and method are in [results.md](results.md).",
        pages(measured, names, measured["sites"]),
        "What each blocked page answered: its status, the wall rule that fired, the kind of challenge and the "
        "vendor's headers, from the answers of every client.",
        blocked(measured, names, measured["sites"]),
    ]) + "\n"


def blocked(measured, names, sites):
    rows = []
    for site in sites:
        walled = [cell for name in names for cell in answers(measured, name, site["url"]) if "challenge" in cell]
        if not walled:
            continue
        kinds = Counter((cell["status"], cell["signal"], cell["challenge"]) for cell in walled)
        markers = sorted({line.split(":", 1)[0] + (line.split(":", 1)[1].split("=", 1)[0] if "set-cookie" in line else "")
                          for cell in walled for line in cell.get("walls", [])})
        text = "; ".join(f"{status} {signal}: {kind} ×{count}" for (status, signal, kind), count in kinds.most_common())
        rows.append([page_name(site["url"]), VENDORS[site["vendor"]], text, ", ".join(markers) or "none"])
    return table(["Page", "Wall", "Status, rule and challenge, × answers", "Vendor headers"], rows)


def splice(markdown, section):
    """Puts `section` in place of the old one, or after the summary table before the next heading."""
    start = markdown.find(TITLE)
    if start < 0:
        start = markdown.find("\n## ") + 1
        return markdown[:start] + section + "\n\n" + markdown[start:]
    end = markdown.find("\n## ", start + len(TITLE))
    return markdown[:start] + section + ("\n" + markdown[end:] if end >= 0 else "\n")


def carry(old, new):
    """`new` with the section `old` had, so a full benchmark run keeps the last sites run."""
    start = old.find(TITLE)
    if start < 0:
        return new
    end = old.find("\n## ", start + len(TITLE))
    return splice(new, old[start:end if end >= 0 else len(old)].rstrip("\n"))
