# Proxies

Give each session its own proxy, and match the language to the proxy's country:

```python
session = Session(
    browser="chrome",
    os="windows",
    locale="de-DE",
    proxy="http://user:pass@proxy.example:8080",
)
```

```js
const german = new Session({
  browser: "chrome",
  os: "windows",
  locale: "de-DE",
  proxy: "http://user:pass@proxy.example:8080",
});
```

```rust,no_run
use twinr::{Browser, Os, Session};

fn german() -> Result<Session, twinr::Error> {
    Session::builder()
        .browser(Browser::Chrome)
        .os(Os::Windows)
        .locale("de-DE")
        .proxy("http://user:pass@proxy.example:8080")
        .build()
}
```

Everything the session sends goes through the proxy. If the proxy fails, the request fails, and never goes out directly.

| Address | Who looks up the name of the site |
|---|---|
| `http://`, `https://` | You, to refuse private addresses. The proxy gets the address |
| `socks5://` | You. The proxy gets the address |
| `socks5h://` | You, to refuse private addresses. The proxy gets the address |

So with all of them, your own DNS server sees the names of the sites you visit. To avoid that, [allow private addresses](untrusted.md#private-networks): twinr then skips its own lookup with `http://`, `https://` and `socks5h://`, and the proxy gets the name. Do it only for sites you trust, as a redirect can then lead into the proxy's own network.

Some proxies turn addresses down. In Rust, `.name_to_proxy(true)` keeps the check here and then gives the proxy the name. The proxy looks it up again, so a hostile name can still lead into the proxy's own network, never into yours.

## Encrypt the way to the proxy

With `http://` and SOCKS5, anyone between you and the proxy can read your proxy login and the names or addresses of the sites. An `https://` proxy hides both:

```python
session = Session(
    browser="chrome",
    os="linux",
    proxy="https://user:pass@proxy.example",
)
```

- The port is 443 when you leave it out.
- The proxy's certificate is always checked. A bad one is a `ProxyTls` error, and the proxy is told nothing. If your proxy has a certificate of its own, [trust it](servers.md#certificates) as you would a site's.
- twinr greets the proxy as Chrome does. When the proxy speaks HTTP/2, one connection carries every site.
- Your connection to an `https://` site stays encrypted from you to the site, inside the proxy's. The proxy still sees which addresses you go to.

## Change the exit after a block

Many proxy services give you one exit address for as long as the username carries the same id. Give each session its own id, and make a new session after a block:

```python
from uuid import uuid4

def new_session():
    return Session(
        browser="chrome",
        os="linux",
        proxy=f"http://user-session-{uuid4().hex}:pass@proxy.example:8080",
    )

session = new_session()
```

```js
import { randomUUID } from "node:crypto";

function newSession() {
  const id = randomUUID();
  return new Session({
    browser: "chrome",
    os: "linux",
    proxy: `http://user-session-${id}:pass@proxy.example:8080`,
  });
}
```

How the id goes into the username differs between services. [`examples/proxy.rs`](../../crates/twinr/examples/proxy.rs) does the same in Rust.

## Another proxy for one request, in Rust

`.proxy(url)` on a request takes the place of the session's, and `.no_proxy()` goes without one. The cookies stay the same, so the site sees one visitor at two addresses.

## Good habits

- Keep one identity per login: the same proxy country, language and browser.
- Do not share one proxy address between many sessions on the same site.
- A refused proxy login is a `ProxyRefused` error with status 407. In Node.js it is `ProxyRefusedError`.
