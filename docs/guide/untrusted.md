# Addresses you do not trust

When someone else chooses the address, it may point into your own network. twinr refuses that unless you allow it.

## Private networks

A session refuses `localhost`, private networks, cloud metadata addresses and every other address that is not public. It looks the name up, checks what it gets, and connects only to what passed. It does so again after every redirect. A Rust [WebSocket](pages.md#open-a-websocket-in-rust) is checked the same way.

```python
from twinr import errors

try:
    session.get("http://169.254.169.254/latest/meta-data/")
except errors.PrivateAddress as refused:
    print("refused", refused.host)
```

```js
import { PrivateAddressError } from "@stophy/twinr";

try {
  await session.get("http://169.254.169.254/latest/meta-data/");
} catch (error) {
  if (!(error instanceof PrivateAddressError)) throw error;
  console.log("refused", error.host);
}
```

```rust,no_run
use twinr::{Error, Session};

async fn read(session: &Session, url: &str) {
    match session.get(url).send().await {
        Ok(page) => println!("{}", page.status),
        Err(Error::PrivateAddress { host, .. }) => println!("refused {host}"),
        Err(error) => println!("{error}"),
    }
}
```

`via` on the error is the site whose redirect led there, if one did.

**With a proxy** the same holds: twinr looks the name up, checks it, and gives the proxy the address it checked, `socks5h://` included. In Rust, `.name_to_proxy(true)` gives it the name instead, once checked.

To reach your own test server, allow private addresses for that session:

| | |
|---|---|
| Python | `allow_private_addresses=True` |
| Node.js | `allowPrivateAddresses: true` |
| Rust | `.private_addresses(PrivateAddresses::Allow)` |

`PrivateAddresses::AllowPinned`, in Rust, allows only the hosts you gave an address yourself. A proxy gets that address, not the name.

### What twinr guarantees, and what it cannot

Unless you allow private addresses:

- Every connection goes to an address that was checked, or the proxy is given that address. twinr never looks the name up a second time in between, so a DNS answer that changes cannot slip past.
- This holds for every page, redirect, `OPTIONS` request and WebSocket, and however the address is written: `2130706433`, `0x7f000001` and `[::ffff:127.0.0.1]` are all `127.0.0.1`.
- A name with both public and private addresses is refused through an `http://`, `https://` or `socks5h://` proxy. Directly or through `socks5://`, only its public addresses are used.

twinr cannot see:

- what a proxy does once it has the address. Use one you trust;
- an internal service on a public address, or a NAT64 gateway on a prefix of your own.

Allowing private addresses gives all of this up: any URL or redirect can then reach your network. If your server fetches addresses from strangers, also block private ranges in its network, with a firewall or egress rules, as [OWASP advises](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).

## Give a host an address yourself

`resolve` takes the place of DNS for the hosts you name, as curl's `--resolve` does:

```python
session = Session(
    browser="chrome", os="linux",
    resolve={"shop.example": ["10.0.0.5"]},
    allow_private_addresses=True,
)
```

```js
const lab = new Session({
  browser: "chrome", os: "linux",
  resolve: { "shop.example": ["10.0.0.5"] },
  allowPrivateAddresses: true,
});
```

In Rust, use `.resolve(host, addresses)`.

To look up every name yourself, in Rust, give the session a resolver with a function of yours, such as one that asks another process. twinr keeps each answer for 60 seconds and still refuses private addresses in it:

```rust,no_run
use std::{io, net::IpAddr};
use twinr::{Browser, Os, Resolver, Session};

async fn ask(host: String) -> io::Result<Vec<IpAddr>> {
    Err(io::Error::new(io::ErrorKind::NotFound, host))
}

fn session() -> Result<Session, twinr::Error> {
    let resolver = Resolver::with_lookup(ask);
    Session::builder().browser(Browser::Chrome).os(Os::Linux).resolver(&resolver).build()
}
```

With a proxy, the function is asked for the proxy's own name too.

Encrypted DNS hides the names you look up, but blocks nothing. It is the check on every address that keeps a request out of your network.

With private addresses allowed, an `http://`, `https://` or `socks5h://` proxy gets the name and looks it up itself, so `resolve` has no effect there.

## Keep your keys on their site

When a redirect goes to another scheme, host or port, twinr drops `authorization`, `cookie` and `proxy-authorization`. Name any other header that holds a secret, and it is dropped too:

```python
session = Session(browser="chrome", os="linux", sensitive_headers=["x-api-key"])
```

```js
const keyed = new Session({ browser: "chrome", os: "linux", sensitiveHeaders: ["x-api-key"] });
```

In Rust, use `.sensitive_header("x-api-key")`.

The body is not dropped: a 307 or 308 sends it on to the new address, as in a browser. If it holds a secret, set `redirect` to [`"same-origin"` or `"manual"`](requests.md#redirects).

## Large bodies

A body over 20 MiB fails, counted both as it arrives and after decompression. So a small file that unpacks to gigabytes cannot fill your memory. Set your own limit in bytes:

```python
session = Session(browser="chrome", os="linux", max_body_size=2 * 1024 * 1024)
```

```js
const small = new Session({ browser: "chrome", os: "linux", maxBodySize: 2 * 1024 * 1024 });
```

In Rust, `.max_body_size(..)` works on the session and on one request. The session's limit also holds for each WebSocket message, but not for a [stream](requests.md#read-a-body-as-it-arrives-in-rust).

## Stop before the body, in Rust

`on_head` sees the status and headers of each response before its body is read, and can stop it there:

```rust,no_run
use std::ops::ControlFlow;
use twinr::{Response, Session};

async fn html_only(session: &Session, url: &str) -> Result<Response, twinr::Error> {
    session
        .get(url)
        .on_head(|_status, headers| {
            let html = headers.iter().any(|field| {
                field.name.eq_ignore_ascii_case(b"content-type")
                    && field.value.starts_with(b"text/html")
            });
            if html {
                ControlFlow::Continue(())
            } else {
                ControlFlow::Break(())
            }
        })
        .send()
        .await
}
```

A request it stops fails with `Error::Cancelled`. It sees redirects too, so let their status through if yours do not say `text/html`.
