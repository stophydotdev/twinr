<p align="center">
  <a href="https://stophy.dev"><img src=".github/icon.svg" width="80" height="80" alt="twinr logo"></a>
</p>

<h1 align="center">twinr</h1>

<p align="center">An HTTP client that sends the same bytes as a real browser.<br>Rust, Node.js and Python, on one engine.</p>

<p align="center">
  <a href="https://github.com/stophydotdev/twinr/actions/workflows/ci.yml"><img src="https://github.com/stophydotdev/twinr/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://crates.io/crates/twinr"><img src="https://img.shields.io/crates/v/twinr.svg" alt="crates.io"></a>
  <a href="https://www.npmjs.com/package/@stophy/twinr"><img src="https://img.shields.io/npm/v/@stophy/twinr.svg" alt="npm"></a>
  <a href="https://pypi.org/project/twinr/"><img src="https://img.shields.io/pypi/v/twinr.svg" alt="PyPI"></a>
</p>

<p align="center">
  <a href="https://stophy.dev"><strong>Stophy</strong></a> ·
  <a href="https://docs.rs/twinr">Docs</a> ·
  <a href="packages/node/README.md">Node.js</a> ·
  <a href="packages/python/README.md">Python</a> ·
  <a href="bench/results.md">Benchmarks</a>
</p>

If a page loads in your browser but your code gets a 403, the request usually gave itself away before the first header. Bot walls such as Cloudflare, Akamai and DataDome read the TLS handshake, the HTTP/2 frames and the header order, and a `User-Agent` alone doesn't change those.

twinr sends the same TLS `ClientHello`, HTTP/2 settings, header order and client hints as Chrome, Firefox or Safari, byte for byte. Every response can also be judged, so you know when a wall answered instead of the page. [Stophy](https://stophy.dev) uses twinr for every page it reads without a browser.

twinr does not run JavaScript. A wall that scores the page with a script needs a real browser. Pass that browser's cookies and `User-Agent` to a twinr session and continue from there.

```ts
import { Session } from "@stophy/twinr";

const session = new Session({ browser: "chrome", os: "linux" });
const page = await session.get("https://example.com");
console.log(page.verdict.kind, page.text());
```

## Install

```sh
cargo add twinr             # Rust
npm install @stophy/twinr   # Node.js 20+
pip install twinr           # Python 3.10+
```

Prebuilt for Linux (x64 and arm64, glibc and musl), macOS (x64 and arm64), and Windows x64 on npm. A source build needs a C++ compiler and libclang.

## Features

- Chrome 155 to 159, Edge, Brave, Opera, Firefox 160 to 162 and Safari 27, each compared in CI with bytes captured from the real browser.
- A verdict on any response, worked out only when you ask: `Ok`, `Walled`, `Throttled`, `Refused` or `Hollow`. It names the wall, such as Cloudflare, Akamai, DataDome, HUMAN, Kasada, Imperva or AWS WAF.
- One HTTP/2 connection per origin and proxy, shared by parallel requests; requests sent without cookies get their own, as in Chrome.
- Sessions built from a real browser's `User-Agent`, with its cookies imported.
- HTTP and SOCKS5 proxies with logins. By default hosts are looked up on your machine first, to refuse private addresses.
- A per-site concurrency limiter, a shared DNS cache and a shared memory cap for response bodies.
- Private and loopback addresses are refused on every redirect, and credentials are dropped when a redirect leaves the origin.
- Its BoringSSL is symbol-prefixed, so it links next to `boring` or `wreq` in one binary.

## Sessions

A session is one browser identity for its whole life: profile, cookie jar, connection pool, proxy and locale. A retry after a block is a new session, usually with another proxy.

```python
from twinr import Session

async with Session(browser="chrome", os="windows", proxy="socks5h://user:pass@proxy.example:1080") as session:
    page = await session.get("https://example.com")
    print(page.verdict, page.text)
```

```rust
let session = Session::builder().browser(Browser::Chrome).os(Os::Linux).build()?;
let page = session.get("https://example.com/").send().await?;
```

## Verdicts

| Verdict | Means |
|---|---|
| `Ok` | The page answered |
| `Walled { vendor, signal }` | A bot wall answered. `signal` names the rule |
| `Throttled { retry_after }` | A 429, or a 503 with a valid `Retry-After` |
| `Refused` | A 403, 418 or 999 with no known wall |
| `Hollow` | A small HTML page with nothing visible, such as a JavaScript shell |

`page.verdict()` in Rust, `page.verdict` in Node.js and Python. `twinr::verdict(status, &headers, &body)` judges a response from any client.

## Compared

64 requests in flight on one session against a local HTTPS server, on one 4-core machine, median of 5 runs. The method is in [bench/method.md](bench/method.md).

| Client | Newest Chrome | Header order | req/s | CPU µs/req | Cold start |
|---|---|---|--:|--:|--:|
| twinr, Rust | 159 | matches | 102,999 | 17.3 | 8.2 ms |
| twinr, Python | 159 | matches | 86,165 | 19.5 | 64.0 ms |
| twinr, Node.js | 159 | matches | 58,312 | 25.0 | 64.8 ms |
| wreq-python 0.13.0 | 154 | matches | 64,953 | 27.0 | 62.8 ms |
| wreq-js 3.3.0 | 149 | matches | 39,470 | 46.4 | 74.6 ms |
| primp 2.0.2 | 158 | differs | 20,195 | 86.6 | 89.4 ms |
| curl_cffi 0.17.1 | 154 | differs | 7,052 | 141.8 | 107.2 ms |

On 27 live sites behind bot walls, fetched once with no retries, twinr got the real page on 13, the same as Chrome after running the page's JavaScript. Per-site results are in [bench/sites-results.md](bench/sites-results.md).

## Docs

- [Rust](crates/twinr/README.md), with [examples](crates/twinr/examples) and [docs.rs](https://docs.rs/twinr)
- [Node.js](packages/node/README.md) and [Python](packages/python/README.md)
- [Browser profiles](crates/twinr/profiles/README.md)
- [llms.txt](llms.txt), the API on one page for coding agents
- [Changelog](CHANGELOG.md)

## Contributing

The most useful report is a [detection report](https://github.com/stophydotdev/twinr/issues/new?template=detection_report.yml): a page that blocks twinr while the real browser gets through. Read [CONTRIBUTING.md](.github/CONTRIBUTING.md) first. `cargo xtask ci` runs every check CI runs.

## License

[MIT](LICENSE). The twinr and Stophy names and logo are covered by [TRADEMARK.md](.github/TRADEMARK.md). Use twinr for public data, testing, research and your own accounts, within each site's terms and the law.
