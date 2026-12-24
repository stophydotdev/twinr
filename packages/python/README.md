# twinr

[![PyPI](https://img.shields.io/pypi/v/twinr)](https://pypi.org/project/twinr/) [![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://pypi.org/project/twinr/) [![CI](https://github.com/stophydotdev/twinr/actions/workflows/ci.yml/badge.svg)](https://github.com/stophydotdev/twinr/actions/workflows/ci.yml) [![MIT license](https://img.shields.io/badge/license-MIT-blue)](https://github.com/stophydotdev/twinr/blob/main/LICENSE)

An HTTP client for Python that sends the same bytes as a real browser. Use it when a page loads in your browser but your code gets a 403.

- **Looks like the browser it names.** The TLS handshake, HTTP/2 frames, header order and client hints are those of Chrome, Edge, Brave, Opera, Firefox or Safari.
- **Tells you when you are blocked.** Ask any response for its verdict, which names the bot wall that answered instead of the page.
- **Fast.** 12 times the requests per second of curl_cffi and 1.3 times those of wreq-python, for less CPU.
- **Safer by default.** Private addresses are refused after every redirect, and your credentials stay with the site you sent them to.
- **For asyncio and for scripts.** Two sessions with the same arguments, fully typed.

![Requests per second, CPU per request and cold start of twinr, wreq, primp and curl_cffi](https://raw.githubusercontent.com/stophydotdev/twinr/main/docs/speed.svg)

Measured before 0.2.0, with 64 requests at once on one session, against a server on the same machine. [Performance](#performance) has the numbers.

twinr does not run JavaScript. For a page that needs it, use a browser such as [stophwright](https://github.com/stophydotdev/stophwright), then [hand its cookies to twinr](https://github.com/stophydotdev/twinr/blob/main/docs/guide/cookies.md#take-over-from-a-real-browser).

This package does not send a page's own `fetch` and script requests or open WebSockets. Only the Rust crate does.

## Quick start

```bash
pip install twinr
```

```python
from twinr.blocking import Session

session = Session(browser="chrome", os="linux")
page = session.get("https://quotes.toscrape.com")
print(page.status, page.verdict)
print(page.text)
```

A session is one browser for its whole life: its fingerprint, cookies, connections, proxy and language. To try again after a block, make a new one.

`twinr.Session` is the same for `asyncio`:

```python
import asyncio
import twinr

async def main():
    async with twinr.Session(browser="chrome", os="linux") as session:
        page = await session.get("https://quotes.toscrape.com")
        print(page.status)

asyncio.run(main())
```

**Coming from requests, httpx or curl_cffi?** [Switching](https://github.com/stophydotdev/twinr/blob/main/docs/switching.md) lists what to change and what behaves differently.

## Browsers

Chrome 155 to 159 on Linux, 155 to 157 on Windows and 155 to 158 on macOS. Edge 159, Brave 159, Opera 142 and Firefox 160 to 162 on Linux. Safari 27 on macOS and iOS.

You get the newest unless you set `version`.

## Examples

These use the blocking `Session` and the `session` from above. With `twinr.Session`, put `await` before `get` and `request`.

### Know when you are blocked

```python
from twinr import Hollow, Ok, Refused, Throttled, Walled

page = session.get("https://quotes.toscrape.com")
match page.verdict:
    case Ok():
        print(page.text)
    case Walled(vendor=vendor, signal=signal):
        print("blocked by", vendor, signal)
    case Throttled(retry_after=seconds):
        print("too fast, wait", seconds)
    case Refused() | Hollow():
        print("no page", page.status)
```

| Verdict | What it means |
|---|---|
| `Ok` | No sign of a block. A 404 is `Ok` too, so check the status |
| `Walled` | A bot wall answered. Names the vendor, such as Cloudflare, Akamai or DataDome, and the rule that matched |
| `Throttled` | You are too fast. Says how long to wait, if the site did |
| `Refused` | A 403, 418 or 999 from no wall we know |
| `Hollow` | A page with nothing to see, usually because it needs JavaScript |

### Send JSON

```python
import json

page = session.request(
    "POST",
    "https://httpbin.org/post",
    headers={"content-type": "application/json"},
    body=json.dumps({"q": "shoes"}),
)
print(json.loads(page.content)["json"])
```

### Use a proxy

Match the language to the proxy's country:

```python
session = Session(
    browser="chrome",
    os="windows",
    locale="de-DE",
    proxy="http://user:pass@proxy.example:8080",
)
```

`http://`, `socks5://` and `socks5h://` work.

### Take over from a real browser

Pass a wall in a browser, then go on without it. The cookies work only for the browser that earned them, so build the session from its user agent. `page` is a page of Playwright or stophwright:

```python
def take_over(page):
    session = Session(user_agent=page.evaluate("navigator.userAgent"))
    session.import_cookies(page.context.cookies())
    return session
```

It must be a browser and version from the [list above](#browsers). Headless Playwright calls itself `HeadlessChrome`, which twinr refuses.

### Hold every site to its limit

A `Limiter` learns how many requests at once each site takes, and waits when a site says so. Share one between all your sessions:

```python
limiter = twinr.Limiter(max=64)
session = Session(browser="chrome", os="linux", limiter=limiter)
```

## Error handling

A block, a 404 or a 500 is a response. An error means no response came:

```python
from twinr import errors

try:
    page = session.get("https://quotes.toscrape.com")
except errors.ProxyRefused as error:
    print("the proxy said", error.status)
except errors.Timeout:
    print("too slow")
except errors.Error as error:
    print("no response:", error)
```

[Errors](https://github.com/stophydotdev/twinr/blob/main/docs/guide/errors.md) lists them all.

## Performance

| | twinr | wreq-python | primp | curl_cffi |
|---|---:|---:|---:|---:|
| Newest Chrome | **159** | 154 | 158 | 154 |
| Order of the headers | as Chrome | as Chrome | differs | differs |
| Requests per second, 64 at once | **86,165** | 64,953 | 20,195 | 7,052 |
| CPU per request | **19.5 µs** | 27.0 µs | 86.6 µs | 141.8 µs |
| Start Python and read a page | 64.0 ms | **62.8 ms** | 89.4 ms | 107.2 ms |
| Memory of one idle session | 235 KiB | 106 KiB | 122 KiB | **92 KiB** |
| Live pages, most behind bot walls | **13 of 27** | 10 of 27 | 11 of 27 | 11 of 27 |

Medians on a server with 4 cores, measured before 0.2.0. Idle sessions have since become smaller in the Rust core; this package has not been measured again. Memory of idle sessions is where we lose. The live pages were opened from one datacenter address, which 12 of them refuse whatever the client.

## Documentation

- [Quick start](https://github.com/stophydotdev/twinr/blob/main/docs/guide/quick-start.md): installing, and reading a first page
- [Choosing the browser](https://github.com/stophydotdev/twinr/blob/main/docs/guide/browsers.md): which browsers, versions and systems, and the language
- [Knowing when a site blocked you](https://github.com/stophydotdev/twinr/blob/main/docs/guide/verdicts.md): the five verdicts, and what to do about each
- [Requests and responses](https://github.com/stophydotdev/twinr/blob/main/docs/guide/requests.md): headers, forms, JSON, text and redirects
- [Cookies and logins](https://github.com/stophydotdev/twinr/blob/main/docs/guide/cookies.md): saving them, and taking over from a real browser
- [Proxies](https://github.com/stophydotdev/twinr/blob/main/docs/guide/proxies.md): one per session, with its language
- [Many requests at once](https://github.com/stophydotdev/twinr/blob/main/docs/guide/many-requests.md): parallel requests, and a limit for each site
- [Addresses you do not trust](https://github.com/stophydotdev/twinr/blob/main/docs/guide/untrusted.md): private networks, redirects and large bodies
- [Errors](https://github.com/stophydotdev/twinr/blob/main/docs/guide/errors.md): what can fail, timeouts and retries
- [Running on a server](https://github.com/stophydotdev/twinr/blob/main/docs/guide/servers.md): platforms, Docker, certificates, forking
- [Switching](https://github.com/stophydotdev/twinr/blob/main/docs/switching.md) from requests, httpx or curl_cffi
- [Benchmarks](https://github.com/stophydotdev/twinr/blob/main/docs/benchmarks.md): every number, how we measured it, where we lose and what a site can still notice
- [llms-full.txt](https://raw.githubusercontent.com/stophydotdev/twinr/main/llms-full.txt): all of it in one file, for AI tools
- The other packages: [Node.js](https://github.com/stophydotdev/twinr/blob/main/packages/node/README.md) and [Rust](https://github.com/stophydotdev/twinr/blob/main/crates/twinr/README.md)

Runs on Linux and macOS, x64 and arm64, with Python 3.10 or later. It does not run on Windows. Use WSL there.

## License

[MIT](https://github.com/stophydotdev/twinr/blob/main/LICENSE). The names twinr and Stophy and the logo are [trademarks](https://github.com/stophydotdev/twinr/blob/main/.github/TRADEMARK.md). Please respect the terms of the websites you visit.
