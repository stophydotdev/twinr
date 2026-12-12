# twinr

An HTTP client for Python whose TLS handshake, HTTP/2 frames and header order match a real Chrome byte for byte, with a verdict on every response. It runs on twinr's Rust core.

```sh
pip install twinr
```

Python 3.10 or later, on Linux and macOS, fully typed: one abi3 wheel covers every version from 3.10, and CI tests 3.10. Until it is on PyPI, build it from the repository with `maturin develop` in `packages/python`.

```python
from twinr import Ok, Session, Throttled, Walled

async with Session(browser="chrome", os="linux", version=159, locale="de-DE") as session:
    page = await session.get("https://example.com")
    match page.verdict:
        case Ok():
            print(page.text)
        case Walled(vendor=vendor, signal=signal):
            print("blocked by", vendor, signal)
        case Throttled(retry_after=seconds):
            print("retry in", seconds)
```

For scripts and notebooks, `twinr.blocking.Session` takes the same arguments and returns the response directly:

```python
from twinr.blocking import Session

with Session(browser="chrome", os="linux") as session:
    page = session.get("https://example.com")
    print(page.status, page.verdict)
```

Every method has a shortcut on both sessions, and they take `requests`' arguments: `params`, `data` (a form, or a raw `str` or `bytes` body), `json`, `auth`, `timeout` and `allow_redirects`:

```python
found = await session.get("https://shop.example/search", params={"q": "lamp", "page": 2})
login = await session.post("https://shop.example/login", data={"user": "ann", "password": "pw"})
api = await session.put("https://api.example/items/1", json={"price": 9}, bearer=token, timeout=10)
hop = await session.get("https://example.com/old", allow_redirects=False)  # the 301 itself
```

`auth=(user, password)` sends `authorization: Basic`, `bearer=` a bearer token, and `max_redirects=` overrides the session's limit for one request. A `content-type` header replaces the one `data` or `json` sets.

A verdict is `Ok`, `Hollow`, `Walled`, `Refused` or `Throttled`. A session takes a proxy (`http://`, `socks5://` or `socks5h://`), a locale, timeouts and body size limits, and `import_cookies` and `export_cookies` carry cookies a real browser earned. Errors are classes in `twinr.errors`, one per `twinr::Error` variant such as `NoProfile`, all subclassing `twinr.Error`.

See the [repository](https://github.com/stophydotdev/twinr) for what twinr matches, what it doesn't, and its benchmarks against curl_cffi, wreq-python and primp. MIT licensed.
