# twinr

The HTTP client for Python that looks like a real browser, down to the bytes.

[![PyPI](https://img.shields.io/pypi/v/twinr.svg)](https://pypi.org/project/twinr/) [![CI](https://github.com/stophydotdev/twinr/actions/workflows/ci.yml/badge.svg)](https://github.com/stophydotdev/twinr/actions/workflows/ci.yml) [![MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/stophydotdev/twinr/blob/main/LICENSE)

Its TLS handshake, HTTP/2 frames, header order and client hints match a real Chrome or Firefox byte for byte, and every response tells you whether a bot wall answered instead of the page. It runs on [twinr](https://github.com/stophydotdev/twinr)'s Rust engine, with the GIL released while requests run.

## Install

```sh
pip install twinr
```

Python 3.10 or later on Linux and macOS, fully typed. One abi3 wheel per platform covers every Python from 3.10.

## Features

- Chrome 155 to 159, Edge, Brave, Opera, Firefox 160 to 162 and Safari 27, each checked against bytes captured from the real browser
- A verdict on every response, for 17 bot-wall vendors and captcha gates
- asyncio and blocking sessions; concurrent requests share one HTTP/2 connection, as Chrome's do
- Sessions built from a real browser's `User-Agent`, for cookie handoff
- HTTP, SOCKS5 and SOCKS5h proxies with login
- A shared per-site limiter, client-hint memory and DNS cache

## Quick start

```python
from twinr import Ok, Session, Throttled, Walled

async with Session(browser="chrome", os="linux") as session:
    page = await session.get("https://example.com")
    match page.verdict:
        case Ok():
            print(page.text)
        case Walled(vendor=vendor, signal=signal):
            print("blocked by", vendor, signal)
        case Throttled(retry_after=seconds):
            print("retry in", seconds)
        case other:
            print(page.status, other)   # Refused() or Hollow()
```

For scripts and notebooks, `twinr.blocking.Session` takes the same arguments and returns responses directly:

```python
from twinr.blocking import Session

with Session(browser="chrome", os="linux") as session:
    print(session.get("https://example.com").status)
```

## Coming from curl_cffi

```python
from twinr import requests          # was: from curl_cffi import requests

page = requests.get("https://example.com", impersonate="chrome")
page.raise_for_status()
print(page.status_code, page.text, page.verdict)
```

`twinr.requests` has the common part of curl_cffi's API: the functions, `Session`, `AsyncSession` and `exceptions`. It is not a complete replacement. An argument it does not have, such as `stream`, `ja3`, `files` or `verify=False`, raises `NotImplementedError`. What differs:

- `impersonate` takes only the browsers twinr bundles, and Chrome is the default. An old name such as `chrome131` raises `ImpersonateError`.
- `impersonate`, `verify` and `max_redirects` are fixed by a session's first request.
- Chrome runs on Linux unless `twinr_options={"os": "windows"}` says otherwise. The same dict takes every other option of `twinr.Session`.
- `localhost` and private addresses are refused unless `twinr_options={"allow_private_addresses": True}`.
- A body past 20 MiB fails; `twinr_options={"max_body_size": ...}` moves the limit.
- `cookies` given to one request stay in the session, and `session.cookies` is a copy: assign to it to add cookies.
- A `referer` for another site is cut to its origin, as Chrome does.
- `text` also reads the page's `<meta charset>`.
- There are no WebSockets, streaming, `history`, or addresses and sizes on the response.

## Sessions

```python
session = Session(
    browser="chrome",            # "chrome" | "firefox"
    os="windows",                # "linux" | "windows" | "macos"
    version=157,                 # leave it out for the newest
    locale="de-DE",
    timeout=60,                  # seconds, the whole request
    connect_timeout=10,
    max_body_size=10 << 20,
    retries=2,
)

page = await session.request(
    "POST", "https://api.example.com/items",
    headers={"content-type": "application/json"}, body=b'{"q": "shoes"}',
)
```

## Cookie handoff

A clearance cookie only keeps working from a client that presents the same browser. Build the session from the browser's own `User-Agent`, then import its cookies in the DevTools or Playwright format:

```python
session = Session(user_agent=await page.evaluate("navigator.userAgent"))
session.import_cookies(await browser_context.cookies())
```

A mobile browser, Edge, Opera or any user agent no bundled profile sends raises `twinr.errors.UserAgent`.

## Proxies

```python
Session(browser="chrome", os="linux", proxy="socks5h://user:pass@de.proxy.example:1080")
```

## Shared across sessions

```python
import twinr

limiter = twinr.Limiter(max=64)        # learns each site's limit, backs off on throttles
hints = twinr.HintMemory()             # sends the client hints a site asked for up front
session = twinr.Session(
    browser="chrome", os="linux",
    limiter=limiter, lane="search", hint_memory=hints,
    resolve={"lab.example": ["10.0.0.5"]},   # pin a host, like curl --resolve
)
```

## Errors

Bot walls, throttles and 403s are responses with verdicts. Failures are classes in `twinr.errors`, one per cause, all subclassing `twinr.Error`:

```python
from twinr import errors

try:
    page = await session.get(url)
except errors.ProxyRefused as refused:
    print("proxy said", refused.status)
except errors.Timeout:
    ...
```

## Forking

A process forked after twinr has started, such as a gunicorn worker under `--preload` or a `multiprocessing` child with the `fork` start method, gets its own runtime and DNS cache the first time it uses twinr. Sessions don't carry over: a session made before the fork holds connections that belong to the parent, so using it in the child raises `RuntimeError` at once. Make new sessions, and new event loops, after the fork.

```python
session = twinr.blocking.Session(browser="chrome", os="linux")   # parent only
if os.fork() == 0:
    child = twinr.blocking.Session(browser="chrome", os="linux")
    child.get(url)                                                # works
    session.get(url)                                              # RuntimeError
```

## Performance

From twinr's [bench/results.md](https://github.com/stophydotdev/twinr/blob/main/bench/results.md): 64 requests in flight on one session, one local HTTPS server, the median of 5 runs.

| | twinr | wreq-python 0.13.0 | primp 2.0.2 | curl_cffi 0.17.1 |
|---|--:|--:|--:|--:|
| Newest Chrome it matches | 159 | 154 | 158* | 154* |
| req/s | **86,165** | 64,953 | 20,195 | 7,052 |
| CPU µs per request | **19.5** | 27.0 | 86.6 | 141.8 |
| Live sites behind bot walls passed | **13/27** | 10/27 | 11/27 | 11/27 |

\* sends its headers in an order its Chrome doesn't.

## Documentation

- [Repository](https://github.com/stophydotdev/twinr): profiles, verdicts, benchmarks
- [llms.txt](https://github.com/stophydotdev/twinr/blob/main/llms.txt) for coding agents

MIT licensed. Use twinr to collect public data, test, research and automate your own accounts, within each site's terms and the law where you run it.
