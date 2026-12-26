# twinr

[![PyPI](https://img.shields.io/pypi/v/twinr)](https://pypi.org/project/twinr/) [![npm](https://img.shields.io/npm/v/@stophy/twinr)](https://www.npmjs.com/package/@stophy/twinr) [![crates.io](https://img.shields.io/crates/v/twinr)](https://crates.io/crates/twinr) [![CI](https://github.com/stophydotdev/twinr/actions/workflows/ci.yml/badge.svg)](https://github.com/stophydotdev/twinr/actions/workflows/ci.yml) [![MIT license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

An HTTP client that sends the same bytes as a real browser, for Python, Node.js and Rust. Use it when a page loads in your browser but your code gets a 403.

- **Looks like the browser it names.** The TLS handshake, HTTP/2 frames, header order and client hints are those of Chrome, Edge, Brave, Opera, Firefox or Safari.
- **Tells you when you are blocked.** Ask any response for its verdict, which names the bot wall that answered instead of the page.
- **Fast.** From Python, 12 times the requests per second of curl_cffi and 1.3 times those of wreq-python, for less CPU.
- **Safer by default.** Private addresses are refused after every redirect, and your credentials stay with the site you sent them to.
- **One engine.** The Python and Node.js packages call the Rust core. Nothing to compile on Linux and macOS, or on Windows with Node.js.

![Requests per second, CPU per request and cold start of twinr, wreq, primp and curl_cffi](docs/speed.svg)

Measured before 0.2.0, with 64 requests at once on one session, against a server on the same machine. [Benchmarks](docs/benchmarks.md) has every number, how we measured it and where we lose.

twinr does not run JavaScript. For a page that needs it, use a browser such as [stophwright](https://github.com/stophydotdev/stophwright), then [hand its cookies to twinr](docs/guide/cookies.md#take-over-from-a-real-browser).

In Rust, twinr also sends [the `fetch` and script requests of a page](docs/guide/pages.md#send-a-pages-own-requests-in-rust) as Chrome does, and opens [WebSockets](docs/guide/pages.md#open-a-websocket-in-rust) as Chrome, Edge, Brave and Opera do. Python and Node.js have neither.

## Quick start

### Python

```bash
pip install twinr
```

```python
from twinr.blocking import Session

with Session(browser="chrome", os="linux") as session:
    page = session.get("https://quotes.toscrape.com")
    print(page.status, page.verdict)
    print(page.text)
```

`twinr.Session` is the same for `asyncio`.

### Node.js

```bash
npm install @stophy/twinr
```

```js
import { Session } from "@stophy/twinr";

const session = new Session({ browser: "chrome", os: "linux" });
const page = await session.get("https://quotes.toscrape.com");
console.log(page.status, page.verdict.kind);
console.log(page.text());
```

### Rust

```bash
cargo add twinr
cargo add tokio --features macros,rt-multi-thread
```

```rust
use twinr::{Browser, Os, Session};

#[tokio::main]
async fn main() -> Result<(), twinr::Error> {
    let session = Session::builder()
        .browser(Browser::Chrome)
        .os(Os::Linux)
        .build()?;
    let page = session.get("https://quotes.toscrape.com").send().await?;
    println!("{} {:?}", page.status, page.verdict());
    println!("{}", page.text());
    Ok(())
}
```

**Coming from requests, httpx, curl_cffi or fetch?** [Switching](docs/switching.md) lists what to change and what behaves differently.

## What a site can check

Bot walls read how a client connects before they read what it asks for. A `User-Agent` changes none of this. Each client with its newest Chrome on Linux, compared with a real Chrome of the same version, measured before 0.2.0:

| What a site can check | twinr | wreq-python | wreq-js | primp | curl_cffi |
|---|---|---|---|---|---|
| Newest Chrome | **159** | 154 | 149 | 158 | 154 |
| TLS handshake (JA4) | same | same | same | same | same |
| HTTP/2 settings (Akamai fingerprint) | same | same | same | same | same |
| Order of the headers | same | same | same | **differs** | **differs** |
| Connections for 64 requests at once, where Chrome opens 1 | **1** | 64 | 53 to 64 | **1** | 64 |

On 27 live sites, 24 of them behind bot walls, twinr got the page on 13. So did Chrome itself, after running the page's JavaScript. The other clients got 10 to 12. All requests left from one datacenter address, which 12 of the sites refuse whatever the client.

The headers are not a perfect copy of Google Chrome's: [what a site can still notice](docs/benchmarks.md#what-a-site-can-still-notice).

## Know when you are blocked

A wall often answers with a normal status. The verdict tells you:

| Verdict | What it means |
|---|---|
| `Ok` | No sign of a block. A 404 is `Ok` too, so check the status |
| `Walled` | A bot wall answered. Names the vendor, such as Cloudflare, Akamai or DataDome, and the rule that matched |
| `Throttled` | You are too fast. Says how long to wait, if the site did |
| `Refused` | A 403, 418 or 999 from no wall we know |
| `Hollow` | A page with nothing to see, usually because it needs JavaScript |

The verdict is `page.verdict` in Python and Node.js, and `page.verdict()` in Rust. `twinr::verdict` in Rust judges a response from any client.

## Documentation

- [Quick start](docs/guide/quick-start.md): installing, and reading a first page
- [Choosing the browser](docs/guide/browsers.md): which browsers, versions and systems, and the language
- [Knowing when a site blocked you](docs/guide/verdicts.md): the five verdicts, and what to do about each
- [Requests and responses](docs/guide/requests.md): headers, forms, JSON, text, redirects, and in Rust streams and large uploads
- [Pages, WebSockets and the cache](docs/guide/pages.md): in Rust, the requests a page makes, WebSockets, Chrome's cache, and watching, blocking or changing requests
- [Cookies and logins](docs/guide/cookies.md): saving them, and taking over from a real browser
- [Proxies](docs/guide/proxies.md): one per session, with its language
- [Many requests at once](docs/guide/many-requests.md): parallel requests, and a limit for each site
- [Addresses you do not trust](docs/guide/untrusted.md): private networks, redirects and large bodies
- [Crawling a site](docs/guide/crawling.md), in Rust: scope, `robots.txt`, sitemaps, stopping and going on
- [Errors](docs/guide/errors.md): what can fail, timeouts and retries
- [Running on a server](docs/guide/servers.md): platforms, Docker, certificates, forking
- [Switching](docs/switching.md) from requests, httpx, curl_cffi or fetch
- [Benchmarks](docs/benchmarks.md): every number, how we measured it, where we lose and what a site can still notice
- [llms-full.txt](llms-full.txt): all of it in one file, for AI tools

More about each package: [Python](packages/python/README.md), [Node.js](packages/node/README.md), [Rust](crates/twinr/README.md) and its [API reference](https://docs.rs/twinr). What changed: [changelog](CHANGELOG.md).

## Platforms

| | Versions | Linux, x64 and arm64 | macOS, x64 and arm64 | Windows, x64 |
|---|---|---|---|---|
| Python | 3.10 and later | yes | yes | no |
| Node.js | 20 and later | yes | yes | yes |

Linux means glibc 2.28 or later, or musl. Rust 1.100 or later [compiles BoringSSL](docs/guide/servers.md#building-from-source) on your machine.

## Contributing

The most useful thing to send is a [detection report](https://github.com/stophydotdev/twinr/issues/new?template=detection_report.yml): a page that blocks twinr and lets the real browser through. [CONTRIBUTING.md](.github/CONTRIBUTING.md) has the rest.

## License

[MIT](LICENSE). The names twinr and Stophy and the logo are [trademarks](.github/TRADEMARK.md). [Stophy](https://stophy.dev) uses twinr for every page it reads without a browser. Please respect the terms of the websites you visit.
