# Switching

twinr has an API of its own. It is small, and most code needs a session instead of a function, and a few other names.

## From requests, httpx or curl_cffi

```python
from twinr.blocking import Session

session = Session(browser="chrome", os="linux")
page = session.get("https://quotes.toscrape.com")
print(page.status, page.text)
```

| Before | With twinr |
|---|---|
| `requests.get(url)` | Make a `Session`, then `session.get(url)`. There are no functions without one |
| `impersonate="chrome"` in curl_cffi | `browser="chrome", os="linux"` on the session. The system is not optional |
| `AsyncClient`, `AsyncSession` | `twinr.Session` |
| `response.status_code` | `page.status` |
| `response.json()` | `json.loads(page.content)` |
| `response.headers["etag"]` | `page.header("etag")` |
| `response.raise_for_status()` | Check [`page.verdict`](guide/verdicts.md) and `page.status` |
| `params={"q": "shoes"}` | Put it in the address: `f"{url}?{urlencode({'q': 'shoes'})}"` |
| `json=...`, `data=...` | [`body=...` with a `content-type`](guide/requests.md#send-a-form) |
| `cookies=...` | [`session.import_cookies(...)`](guide/cookies.md) |
| `session.headers.update(...)` | Pass `headers` with each request |
| `proxies={"https": proxy}` | `proxy=proxy` on the session |
| `allow_redirects=False` | `redirect="manual"` on the session |
| `verify="company.pem"` | [`roots=...`](guide/servers.md#certificates) with the bytes of the file |

What you may notice:

- **The browser's headers are already there.** Take out the `User-Agent`, `Accept` and `Sec-` headers you copied from a browser. A user agent that does not fit is an error.
- **Local addresses are refused.** For your own test server, pass `allow_private_addresses=True`.
- **A request ends after 120 seconds** unless you set `timeout`. requests waits for ever.
- **Failed connections are [tried again](guide/errors.md#retries),** up to 2 times. `retries=0` turns that off.
- **Certificates are always checked.** There is no `verify=False`.
- **No upload forms (`multipart/form-data`) or HTTP/3.** [Streaming](guide/requests.md#read-a-body-as-it-arrives-in-rust) and [WebSockets](guide/pages.md#open-a-websocket-in-rust) are in the Rust crate only.

## From fetch, axios or got

```js
import { Session } from "@stophy/twinr";

const session = new Session({ browser: "chrome", os: "linux" });
const page = await session.get("https://quotes.toscrape.com");
console.log(page.status, page.text());
```

| With fetch | With twinr |
|---|---|
| `fetch(url)` | `session.get(url)` |
| `fetch(url, { method: "POST", body })` | `session.request("POST", url, { body })` |
| `await response.text()` | `page.text()`, without `await`. So too `page.json()` |
| `response.ok` | `page.verdict.kind === "ok"`, and check `page.status` |
| `response.headers.get("etag")` | `page.header("etag")` |
| `redirect: "manual"` | The same, on the session |
| `signal: AbortSignal.timeout(5000)` | `timeout: 5` on the session, in seconds |
| `body: new URLSearchParams(...)` | Add `.toString()`, and set the `content-type` |

The points under [Python](#from-requests-httpx-or-curl_cffi) hold here too, as `allowPrivateAddresses` and `retries`. A request cannot be cancelled: it ends at its timeout.

## From reqwest or wreq

| With reqwest | With twinr |
|---|---|
| `Client::builder().build()?` | `Session::builder().browser(..).os(..).build()?` |
| `client.get(url).send().await?` | The same, on the session |
| `response.text().await?` | `page.text()`. The body is already read |
| `response.status()` | `page.status`, a number |
| `error_for_status()?` | Check `page.is_success()`, a 2xx that is not blocked |
| `.query(..)`, `.form(..)` | The same, with pairs of strings |
| `.json(..)` | On [a page's `fetch`](guide/pages.md#send-a-pages-own-requests-in-rust). Elsewhere, `.body(..)` with a `content-type` |
| `redirect::Policy::none()` | `RedirectPolicy::Manual` |
| `Proxy::all(url)?` | `.proxy(url)` on the session or the request |

Cookies are always on. A clone of a session shares them; [`fork()`](guide/cookies.md#many-logins-over-the-same-connections-in-rust) does not.

## Good habits

- One session for each visitor, kept for as long as it is that visitor.
- A new session after a block, with another proxy.
- A `locale` that matches the proxy.
- One [`Limiter`](guide/many-requests.md#hold-every-site-to-its-limit) for all sessions.
