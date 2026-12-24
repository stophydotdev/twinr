# Requests and responses

## Headers

Add your own. They go after the browser's, or take the place of one it already sends, such as `accept`:

```python
page = session.get("https://quotes.toscrape.com", headers={"referer": "https://www.google.com/"})
```

```js
const page = await session.get("https://quotes.toscrape.com", {
  headers: { referer: "https://www.google.com/" },
});
```

```rust,no_run
use twinr::{Response, Session};

async fn from_search(session: &Session) -> Result<Response, twinr::Error> {
    session
        .get("https://quotes.toscrape.com")
        .header("referer", "https://www.google.com/")
        .send()
        .await
}
```

A `referer` makes the request a click on a link from that page, and twinr sends the `sec-fetch-site` that goes with it. Without one, it is an address typed by hand.

Headers that belong to the browser, such as `user-agent`, [cannot be changed](browsers.md#do-not-set-the-user-agent).

## Send a form

```python
from urllib.parse import urlencode

page = session.request(
    "POST",
    "https://httpbin.org/post",
    headers={
        "content-type": "application/x-www-form-urlencoded",
        "referer": "https://httpbin.org/forms/post",
    },
    body=urlencode({"custname": "Ada", "size": "small"}),
)
```

```js
const sent = await session.request("POST", "https://httpbin.org/post", {
  headers: {
    "content-type": "application/x-www-form-urlencoded",
    referer: "https://httpbin.org/forms/post",
  },
  body: new URLSearchParams({ custname: "Ada", size: "small" }).toString(),
});
```

In Rust, a `Tab` remembers the page it has open, so links and forms carry the right headers by themselves:

```rust,no_run
use twinr::Session;

async fn order(session: &Session) -> Result<(), twinr::Error> {
    let tab = session.tab();
    tab.open("https://httpbin.org/forms/post").await?;
    let page = tab
        .submit("/post", &[("custname", "Ada"), ("size", "small")])
        .await?;
    println!("{}", page.status);
    Ok(())
}
```

`tab.follow("/next")` clicks a link.

If you parse and run the page yourself, more methods keep the tab in step with it:

- `tab.open_stream(url)` and `tab.follow_stream(url)` return as soon as the headers are there, so you can parse the page while it downloads. Read the rest [chunk by chunk](#read-a-body-as-it-arrives-in-rust). The tab is on the new page from then on, and its scripts and fetches can go out at once.
- `tab.update_url("/item/2")` is what `history.pushState` and `replaceState` do to the address. Nothing is sent, and the next requests have the new address as their `referer`. A page cannot take an address of another origin: that fails with `Error::Conflict`.

In Rust, without a tab, `session.post(url).form(&[("size", "small")])` sends a form with no page behind it, and `.query(&[("page", "2")])` adds to the address.

## Send JSON

Encode it yourself and name its type:

```python
import json

page = session.request(
    "POST",
    "https://httpbin.org/post",
    headers={"content-type": "application/json"},
    body=json.dumps({"q": "shoes"}),
)
```

```js
const answer = await session.request("POST", "https://httpbin.org/post", {
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ q: "shoes" }),
});
```

In Rust, pass the text to `.body(..)` and set `content-type` with `.header(..)`.

All of these are sent as a page opened in a tab would send them. A page's own script sends a few other headers, and a strict site can tell the two apart. In Rust, you can [send the request as the page would](pages.md#send-a-pages-own-requests-in-rust).

## Upload a large body, in Rust

`.body_reader(source, length)` reads the body while it is sent, so a large file never sits in memory:

```rust,no_run
use tokio::io::AsyncRead;
use twinr::{Response, Session};

async fn upload(
    session: &Session,
    file: impl AsyncRead + Send + 'static,
    length: u64,
) -> Result<Response, twinr::Error> {
    session
        .request("PUT", "https://files.example/backup")
        .body_reader(file, Some(length))
        .send()
        .await
}
```

- The upload counts toward the request's `timeout`, which is 120 seconds unless you set it. Raise it with `.timeout(..)` for a large file.
- The source is read once. If the connection breaks during the upload, twinr does not try again. A redirect that wants the body a second time fails with `Error::UploadSpent`.
- Without a length, only a [page's fetch](pages.md#send-a-pages-own-requests-in-rust) can send it, and only over HTTP/2. Chrome has the same limits.

## Read the data behind a page

Many pages load JSON and build themselves from it. Open the developer tools of your browser, find that request in the network tab, and ask for it directly:

```python
data = json.loads(session.get("https://quotes.toscrape.com/api/quotes?page=1").content)
print(data["quotes"][0]["text"])
```

```js
const quotes = await session.get("https://quotes.toscrape.com/api/quotes?page=1");
console.log(quotes.json().quotes[0].text);
```

```rust,no_run
use twinr::Session;

async fn quotes(session: &Session) -> Result<String, twinr::Error> {
    let page = session.get("https://quotes.toscrape.com/api/quotes?page=1").send().await?;
    Ok(page.text().into_owned())
}
```

## Read the response

| | Python | Node.js | Rust |
|---|---|---|---|
| Status | `page.status` | `page.status` | `page.status` |
| Address that answered | `page.url` | `page.url` | `page.url` |
| Text | `page.text` | `page.text()` | `page.text()` |
| Bytes | `page.content` | `page.body` | `page.body` |
| JSON | `json.loads(page.content)` | `page.json()` | your own parser |
| One header | `page.header("etag")` | `page.header("etag")` | `page.header("etag")` |
| All headers, in order | `page.headers` | `page.headers` | `page.headers` |
| [Verdict](verdicts.md) | `page.verdict` | `page.verdict` | `page.verdict()` |

The body is already decompressed. The text is decoded as Chrome does it, so a page in Shift_JIS or windows-1251 reads right.

twinr reads the whole body before it returns, up to 20 MiB. [Large bodies](untrusted.md#large-bodies) says how to change that.

## Read a body as it arrives, in Rust

`.stream()` in place of `.send()` returns as soon as the headers are there. Use it for a large file, or an answer that never ends:

```rust,no_run
use twinr::Session;

async fn download(session: &Session, url: &str) -> Result<usize, twinr::Error> {
    let mut stream = session.get(url).stream().await?;
    let mut read = 0;
    while let Some(chunk) = stream.chunk().await? {
        read += chunk.len();
    }
    Ok(read)
}
```

- The chunks are already decompressed.
- The request's `timeout` ends at the headers. After that, 30 seconds without a byte fail with `Error::BodyIdleTimeout`. For a stream that is quiet for longer, raise `.body_idle_timeout(..)`.
- If you stop reading, the server stops sending. Drop the stream to cancel it.
- The session's body limit does not apply. Set `.max_body_size(..)` on the request to have one.
- For `text/event-stream`, `stream.events()` gives one event at a time.

## Redirects

twinr follows up to 20 of them, as a browser does. To look at a redirect before you follow it:

```python
careful = Session(browser="chrome", os="linux", redirect="manual")
page = careful.get("https://httpbin.org/redirect-to?url=https://example.com")
print(page.status, page.header("location"))
```

```js
const careful = new Session({ browser: "chrome", os: "linux", redirect: "manual" });
const redirect = await careful.get("https://httpbin.org/redirect-to?url=https://example.com");
console.log(redirect.status, redirect.header("location"));
```

```rust,no_run
use twinr::{RedirectPolicy, Session};

async fn location(session: &Session, url: &str) -> Result<Option<String>, twinr::Error> {
    let page = session
        .get(url)
        .redirect_policy(RedirectPolicy::Manual)
        .send()
        .await?;
    Ok(page.header("location").map(str::to_owned))
}
```

`"same-origin"`, or `RedirectPolicy::SameOrigin`, follows only those that keep the scheme, host and port. One from `example.com` to `www.example.com` is not followed.

## See what each try did, in Rust

`page.attempts` lists every request it took, redirects and [retries](errors.md#retries) included, with the status, protocol, time to the headers and bytes received of each. The `timing` of each says when the DNS lookup, connection and TLS handshake started and ended, and when the request was sent. A connection already open, or opened by another request, has none of the first three. A proxy has no `dns`, and `http` no `tls`.
