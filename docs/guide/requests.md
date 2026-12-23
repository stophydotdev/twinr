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

In Rust, pass the text to `.body(..)`.

twinr sends every request as a page opened in a tab. A page's own script sends a few other headers, and a strict site can tell the two apart.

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
| [Verdict](verdicts.md) | `page.verdict` | `page.verdict` | `page.verdict` |

The body is already decompressed. The text is decoded as Chrome does it, so a page in Shift_JIS or windows-1251 reads right.

twinr reads the whole body before it returns, up to 20 MiB. [Large bodies](untrusted.md#large-bodies) says how to change that. It does not stream, and has no WebSockets.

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

`"same-origin"`, or `RedirectPolicy::SameOrigin`, follows only those that stay on the site.

## See what each try did, in Rust

`page.attempts` lists every request it took, redirects and [retries](errors.md#retries) included, with the status, protocol, time to the headers and bytes received of each.
