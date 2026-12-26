# Pages, WebSockets and the cache, in Rust

## Send a page's own requests, in Rust

Open the page in a `Tab`, then use `fetch`. The headers and cookies are those of a `fetch()` on that page, and the tab stays on it:

```rust,no_run
use twinr::{Response, Session};

async fn add_to_cart(session: &Session) -> Result<Response, twinr::Error> {
    let tab = session.tab();
    tab.open("https://shop.example/cart").await?;
    let added = tab
        .fetch("POST", "/api/cart")
        .json(&["sku-1", "sku-2"])
        .send()
        .await?;
    Ok(added)
}
```

- `.json(..)` takes anything serde can serialize. It works on a fetch only, not on `get` or `post`.
- A fetch sends cookies to the page's own origin only. `.credentials(Credentials::Include)` sends them to others too.
- You cannot set `origin`, `referer`, `accept-encoding` or `sec-fetch-*` on a fetch. The browser sets them.
- `tab.script(url)` and `tab.async_script(url)` load a script as a `<script>` tag does. They send cookies to other origins too, and take no headers of yours.
- A fetch to another origin follows CORS as in Chrome, with the `OPTIONS` request Chrome sends first when one is needed. An answer the page may not read fails with `Error::Cors`. `.ignore_cors()` gives you the answer anyway.
- When the page may read an answer from another origin, you still see only the headers a page sees. `.ignore_cors()` gives you all of them.
- `.no_cors()` sends without asking the other origin, as `mode: "no-cors"` does in a browser. From another origin, the answer then has status 0 and no headers or body. You cannot send JSON this way.
- A page on `https://` cannot ask for an `http://` address. That fails with `Error::Conflict`.
- `tab.load(Load::Style, url)` sends what a page loads by itself: `Script`, `AsyncScript`, `Module`, `Style`, `Image`, `Font`, `Audio`, `Video`, `Track`, `Manifest`, `Prefetch`, `Worker`, `SharedWorker`, `Events` and `Beacon`.
- Another origin must allow a `Module`, `Font`, `Manifest` or `Events` by CORS, and cannot serve a `Worker`, `SharedWorker` or `Track`. There is no `crossorigin` setting: the kind decides.
- `Audio` and `Video` ask for the whole file from its start, as Chrome does, so a server may answer 206. Set `range` to seek. They take no other header.
- `.referrer_policy(ReferrerPolicy::NoReferrer)` on a request goes before the page's own policy, like `referrerPolicy` in a `fetch()`.
- `tab.frame()?` is an `<iframe>` in the page. It is a `Tab` too, and its requests carry the cookies of a page inside another. twinr loads a frame even if `x-frame-options` or `frame-ancestors` forbids it, so check that yourself.
- Only Chrome can do this, on any system. The header order was recorded on Linux. Other browsers fail with `Error::NoSubresources`. Python and Node.js have no such methods.

## Open a WebSocket, in Rust

Name the socket's address and the page whose script opens it. The session's cookies and proxy apply:

```rust,no_run
use twinr::Session;

async fn watch(session: &Session) -> Result<(), twinr::Error> {
    let mut socket = session
        .websocket("wss://shop.example/live", "https://shop.example/")
        .connect()
        .await?;
    socket.send("hello").await?;
    while let Some(message) = socket.receive().await? {
        println!("{message:?}");
    }
    Ok(())
}
```

- Nothing runs in the background. Pings are answered only while you await `receive`, so keep reading.
- `receive` has no time limit. Wrap it in `tokio::time::timeout` if you need one: cancelling it loses nothing.
- `receive` returns `None` once the server closes the socket.
- `socket.close(1000, "")` closes it from your side. A page may close only with 1000 or 3000 to 4999.

If the page is open in a `Tab`, use `tab.websocket("/live")` instead. In a `tab.frame()?` the socket then gets the cookies of a page inside another, which `session.websocket` cannot know.

The socket opens on an HTTP/2 connection the session already has to that host, if the server allows it, as in Chrome. Otherwise it gets a connection of its own. Chrome, Edge, Brave and Opera can open one. Python and Node.js have no WebSockets.

## Keep responses in a cache, in Rust

A session can keep responses in memory as Chrome's HTTP cache does, so a script or image shared by many pages of one site is downloaded once. As in Chrome, another site's pages download their own copy. It is off unless you say how many bytes it may hold:

```rust,no_run
use twinr::{Browser, Os, Session};

fn cached() -> Result<Session, twinr::Error> {
    Session::builder()
        .browser(Browser::Chrome)
        .os(Os::Linux)
        .cache(64 * 1024 * 1024)
        .build()
}
```

`page.cached` says whether an answer came from it. `.cache_mode(CacheMode::Reload)` on a request goes to the server whatever is kept. A stream is kept once you have read it to its end, unless it is larger than the session's body limit.

- `CacheMode::ForceCache` takes what is kept, however old, and asks the server only for what is missing.
- `CacheMode::OnlyIfCached` never asks the server. What is missing fails with `Error::NotCached`.
- `session.cache_entries()` lists what is kept: its URL, size, when it was received, whether it is still fresh, and the site it was loaded for.
- `session.invalidate_cached(&url)` drops one URL, and `session.clear_cache()` everything. What is still downloading then is not kept either.

## Watch, block or answer requests, in Rust

`on_event` gives you a session that reports its requests. `intercept` gives you one that asks you about each request first, and lets you block, answer or [change](#change-a-request-in-rust) it. Their tabs do the same. The session you called them on does not change, and they share cookies, cache and connections:

```rust,no_run
use twinr::{Decision, Load, NetworkEvent, RequestKind, Session};

fn watched(session: &Session) -> Session {
    session
        .intercept(async |request| match request.kind {
            RequestKind::Load(Load::Image | Load::Font) => Decision::Block,
            _ => Decision::Continue,
        })
        .on_event(|event| {
            if let NetworkEvent::Started(request) = event {
                println!("{} {}", request.method, request.url);
            }
        })
}
```

- Each request has an `id`. A redirect keeps it and sends `Started` again. A CORS `OPTIONS` request has its own.
- To know when the network is quiet, add the `id` to a set on `Started` and remove it on `Finished` or `Failed`. It is quiet when the set is empty.
- `Received` comes only for a `.stream()`. An answer from the cache or from `Fulfill` has no `Sent`.
- `intercept` asks again at each redirect, but not for a retry or a CORS `OPTIONS`.
- `Decision::Block` fails the request with `Error::Blocked`. `Decision::Fulfill` answers it with a status, headers and body of yours. CORS, cookies and redirects treat that answer as the server's, so a cross-origin fetch needs its `access-control-allow-origin`. The cache never keeps it.
- Events hold URLs, cookies and other headers in full. Printing one with `{:?}` leaves out paths and values.
- `on_event` runs on the request's own task, so pass the event on and return. A second call replaces the first callback.
- WebSockets are not reported or intercepted.

## Change a request, in Rust

`Decision::Change` sends a request with another URL, method, headers or body. What you leave out stays as it was:

```rust,no_run
use twinr::{Changes, Decision, Field, Session};

fn changed(session: &Session) -> Session {
    session.intercept(async |request| {
        if request.url.path() != "/app.js" {
            return Decision::Continue;
        }
        let mut url = request.url.clone();
        url.set_path("/v2/app.js");
        let headers = request.headers.into_iter().chain([Field::new("x-own", "1")]);
        Decision::Change(Changes::new().url(url).headers(headers))
    })
}
```

The request stays what it was, so a server cannot tell from its form that you changed it: a script is still a script, with the same `sec-fetch-*`, `accept`, priority and header order. We checked this against Chromium 159, where DevTools' `Fetch.continueRequest` does the same.

- **CORS** judges the request the page made. A header or method you set causes no `OPTIONS` request, and one the page set still does. The answer must allow the page only if the page's own request needed that.
- **The page** sees the URL it asked for, in `Response::url` and `Tab::current`. `Response::attempts` has the URL that was sent.
- **Private addresses, certificates and cookies** go by the new URL. A page on `https` still cannot load `http://`.
- **`headers` replaces `request.headers`**, which are the ones set by you or the page. The browser and the cookie jar still add theirs, such as `user-agent`, `accept` and `cookie`, unless you name them. To leave out one of the browser's, such as `origin`, use `Changes::without`.
- **Every header is allowed on every request**, with two exceptions. These fail the request with `Error::InvalidHeader`: `host`, `content-length`, `connection`, `keep-alive`, `te`, `trailer`, `transfer-encoding`, `upgrade`, `set-cookie`, `cookie2` and `proxy-*`. These are ignored, and the session's own go out: `sec-fetch-dest`, `sec-fetch-mode`, `sec-fetch-site`, `sec-fetch-user` and `sec-fetch-storage-access`. `Changes::check` tells you in advance.
- **Another origin** gets no cookies, no `authorization` and no `sensitive_header` of the first one, even if you repeat them in `headers`, now or after a redirect. Values of your own do go there.
- **A redirect** starts at the new URL, with your method and body but without your headers, and `intercept` asks you again. So your `authorization` and `cookie` never follow a redirect by themselves.
- **`referer`** stays the page's if you do not name it, and is left out where the page's policy would trim it. One you name goes out whole, on redirects too. `request.headers` has it, so drop it from the list if you send the request to another origin and want the policy kept.
