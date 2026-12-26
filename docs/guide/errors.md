# Errors

A request fails when no response came, or its body could not be read. A block, a 404 or a 500 is a response: look at its [verdict](verdicts.md) and status.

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

```js
import { ProxyRefusedError, TimeoutError, TwinrError } from "@stophy/twinr";

try {
  await session.get("https://quotes.toscrape.com");
} catch (error) {
  if (error instanceof ProxyRefusedError) console.log("the proxy said", error.status);
  else if (error instanceof TimeoutError) console.log("too slow");
  else if (error instanceof TwinrError) console.log("no response:", error.code, error.message);
  else throw error;
}
```

```rust,no_run
use twinr::{Error, Session};

async fn read(session: &Session) {
    match session.get("https://quotes.toscrape.com").send().await {
        Ok(page) => println!("{}", page.status),
        Err(Error::ProxyRefused(status)) => println!("the proxy said {status}"),
        Err(Error::Timeout) => println!("too slow"),
        Err(error) => println!("no response: {error}"),
    }
}
```

## Timeouts

In seconds. In Rust, a `Duration`.

| Python | Node.js | Rust | What it limits | Without it |
|---|---|---|---|---|
| `timeout` | `timeout` | `timeout` | The whole request, with redirects, retries and the body. A [stream](requests.md#read-a-body-as-it-arrives-in-rust) only up to its headers | 120 |
| `connect_timeout` | `connectTimeout` | `connect_timeout` | Connecting, with the proxy and the TLS handshake | 30 |
| `body_idle_timeout` | `bodyIdleTimeout` | `body_idle_timeout` | A body that stops arriving | 30 |
| | | `header_timeout` | The wait for the status and headers. Only for one request | none |

These are set on the session. In Rust, `timeout` and `body_idle_timeout` work on one request too.

## Retries

twinr tries a request up to 2 more times when that is safe: the connection failed before an answer, or a gateway answered 502, 503, 504, 521, 522 or 524. It waits 1 second, then 2, or as long as `Retry-After` says.

- It repeats only `GET`, `HEAD` and `OPTIONS`, unless the request surely never reached the site.
- It never repeats a block, a throttle, a 403 or a 429. A 503 with a `Retry-After` is a throttle. Going again as the same visitor rarely helps, so that choice is yours.

Set `retries` to change the number. 0 turns them off.

## Every error

Python has them in `twinr.errors` under these names. Node.js adds `Error` to the name, so `Timeout` is `TimeoutError`, and `error.code` is the name in this table. In Rust they are the variants of `twinr::Error`.

When you make a session:

| Name | What went wrong |
|---|---|
| `NoProfile` | twinr does not have this version of the browser on this system |
| `UserAgent` | No browser twinr has sends this user agent. `reason` says why |
| `Conflict` | Two settings contradict each other or the browser. A request can fail with it too |
| `InvalidLocale` | The language is not one such as `en-US` or `de` |
| `InvalidProxy` | The proxy's address is not one twinr can use |
| `NoBrowser`, `NoOs` | You did not say which browser, or which system |
| `PersonaJson`, `InvalidPersona` | A profile of your own is wrong. Rust only |

When you send a request:

| Name | What went wrong |
|---|---|
| `InvalidUrl`, `UnsupportedScheme` | The address is wrong, or not `http` or `https` |
| `InvalidHeader` | A header twinr or the browser sets itself, or one HTTP cannot carry |
| `PrivateAddress` | The address is [not public](untrusted.md#private-networks) |
| `NoSuchHost` | The name does not exist |
| `ResolverUnavailable` | Your DNS server did not answer. The name may exist |
| `Io` | The connection failed |
| `Tls` | The handshake failed, or the certificate is not trusted |
| `ProxyTls` | The handshake with an `https://` proxy failed, or its certificate is not trusted |
| `ProxyRefused` | The proxy said no. `status` is its answer. 407 is a wrong login. For any other reason, a SOCKS5 proxy gives a code from 1 to 8 |
| `ProxyFailed` | The proxy broke off |
| `ConnectTimeout`, `Timeout`, `HeaderTimeout`, `BodyIdleTimeout` | [Too slow](#timeouts) |
| `Overloaded` | The [limiter](many-requests.md#hold-every-site-to-its-limit) had no free place in time |
| `TooManyRedirects` | More than 20 redirects, or than you allow |
| `BodyTooLarge` | The body is over the [limit](untrusted.md#large-bodies) |
| `Decode` | The body could not be decompressed |
| `H1`, `H2` | The site broke the rules of HTTP/1.1 or HTTP/2, or dropped the connection |
| `Http1` | The site speaks only HTTP/1.1 and twinr has no HTTP/1.1 recording of the browser, or the browser cannot open a WebSocket |
| `BodyBudgetExceeded`, `Cancelled` | A `BodyBudget` was full, or `on_head` stopped the request. Rust only |
| `Cors` | A page may not read what [another origin answered](pages.md#send-a-pages-own-requests-in-rust). Rust only |
| `NotCached` | [`OnlyIfCached`](pages.md#keep-responses-in-a-cache-in-rust) asked for what the cache does not hold. Rust only |
| `Blocked` | [`intercept`](pages.md#watch-block-or-answer-requests-in-rust) blocked the request. Rust only |
| `Upload`, `UploadSpent` | The source of a [`body_reader`](requests.md#upload-a-large-body-in-rust) failed or was too short, or a redirect asked for it a second time. Rust only |
| `NoPage`, `NoSubresources` | A [page's request](pages.md#send-a-pages-own-requests-in-rust) had no open page, or the browser cannot send one. Rust only |
| `Json` | A value given to `.json(..)` did not serialize. Rust only |
| `WebSocket` | A [WebSocket](pages.md#open-a-websocket-in-rust) did not open, or failed. Rust only |

Elsewhere: `Cookie` for a cookie that cannot be imported, and `Checkpoint` for a saved crawl this version cannot read.
