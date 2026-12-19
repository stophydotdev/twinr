<p align="center">
  <a href="https://stophy.dev">
    <img src=".github/icon.svg" width="80" height="80" alt="twinr logo">
  </a>
</p>

<h1 align="center">twinr</h1>

<p align="center"><strong>The HTTP client that looks like a real browser, down to the bytes.</strong><br>Rust, Node.js and Python, on one engine.</p>

<p align="center">
  <a href="https://github.com/stophydotdev/twinr/actions/workflows/ci.yml"><img src="https://github.com/stophydotdev/twinr/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://crates.io/crates/twinr"><img src="https://img.shields.io/crates/v/twinr.svg" alt="crates.io"></a>
  <a href="https://www.npmjs.com/package/@stophy/twinr"><img src="https://img.shields.io/npm/v/@stophy/twinr.svg" alt="npm"></a>
  <a href="https://pypi.org/project/twinr/"><img src="https://img.shields.io/pypi/v/twinr.svg" alt="PyPI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT"></a>
</p>

twinr sends the same TLS `ClientHello`, HTTP/2 frames, HTTP/1.1 head, header order and client hints as a real Chrome or Firefox, byte for byte, and tells you on every response whether a bot wall answered instead of the page. The engine is Rust; the Node.js and Python packages run the same engine, so all three send the same bytes.

## Install

```sh
cargo add twinr                 # Rust
npm install @stophy/twinr       # Node.js 20+, ESM and CommonJS, typed
pip install twinr               # Python 3.10+, asyncio and blocking, typed
```

Prebuilt for Linux (x64 and arm64, glibc and musl) and macOS (x64 and arm64), and for Windows x64 on npm. Building from source needs a C++ compiler and libclang, for bindgen; no CMake. `BORING_BSSL_PATH` points a build at a BoringSSL that an earlier build wrote with `BORING_BSSL_INSTALL_DIR`, so the C++ compiles once per machine.

## Features

- **Byte-for-byte browsers.** The newest releases as data: Chrome 155–159, Edge 159, Brave 159, Opera 142, Firefox 160–162, Safari 27 on macOS and iOS, each checked in CI against the real browser: byte for byte, or field by field against a third-party capture for Chrome on Windows and macOS and Safari on iOS.
- **A verdict on every response.** `Ok`, `Walled { vendor, signal }`, `Throttled`, `Refused` or `Hollow`, for Cloudflare, Akamai, DataDome, HUMAN, Kasada, Imperva, AWS WAF and 10 more. A 200 with a challenge page is `Walled`, not content.
- **One connection, like Chrome.** Parallel requests to an origin share one HTTP/2 connection.
- **Cookie handoff.** Build a session from a real browser's `User-Agent` and import its cookies, so a clearance it earned keeps working.
- **Proxies.** `http://` (CONNECT), `socks5://` and `socks5h://`, with login.
- **Built for scale.** A per-site adaptive limiter, a shared DNS cache, client-hint memory, a shared body memory budget, per-request deadlines and per-attempt telemetry.
- **Works next to other TLS stacks.** twinr's BoringSSL is symbol-prefixed, so it links into a binary that already has `boring` or `wreq`.
- **Safe by default.** Private and loopback addresses are refused on every redirect hop; bodies and timeouts are bounded.

## Quick start

```rust
use twinr::{Browser, Os, Session, Verdict};

#[tokio::main]
async fn main() -> Result<(), twinr::Error> {
    let session = Session::builder().browser(Browser::Chrome).os(Os::Linux).build()?;
    let page = session.get("https://example.com/").send().await?;
    match page.verdict {
        Verdict::Ok => println!("{}", page.text()),
        Verdict::Walled { vendor, signal } => println!("blocked by {vendor:?} ({signal})"),
        other => println!("{} {other:?}", page.status),
    }
    Ok(())
}
```

```ts
import { Session } from "@stophy/twinr";

const session = new Session({ browser: "chrome", os: "linux" });
const page = await session.get("https://example.com");
if (page.verdict.kind === "ok") console.log(page.text());
```

```python
from twinr import Ok, Session

async with Session(browser="chrome", os="linux") as session:
    page = await session.get("https://example.com")
    if page.verdict == Ok():
        print(page.text)
```

## Sessions

A session is one browser identity for life: its profile, cookie jar, connection pool, proxy and locale. Pick the browser by name and version, or by a real browser's exact `User-Agent`:

```ts
const named = new Session({ browser: "chrome", os: "windows", version: 157, locale: "de-DE" });
const fromBrowser = new Session({ userAgent: navigatorUserAgent, userAgentData });
fromBrowser.importCookies(await browserContext.cookies());
```

A setting that contradicts the profile fails at build. A retry after a block is a new session, usually with another proxy.

## Proxies

```python
Session(browser="chrome", os="linux", proxy="socks5h://user:pass@de.proxy.example:1080")
```

A refused tunnel is `ProxyRefused` with the proxy's status; a broken one is `ProxyFailed`.

## Verdicts

| Verdict | Means |
|---|---|
| `Ok` | The page answered |
| `Walled { vendor, signal }` | A bot wall answered; `signal` names the rule, stable enough to log |
| `Throttled { retry_after }` | A 429, or a 503 with `Retry-After` |
| `Refused` | A 403, 418 or 999 with no known wall |
| `Hollow` | A small 200 HTML page with nothing visible: a JavaScript shell |

`twinr::verdict(status, &headers, &body)` judges a response any client fetched.

## At scale

| | Rust | Node.js | Python |
|---|---|---|---|
| Session timeouts, body and redirect limits, retries | ✅ | ✅ | ✅ |
| `Limiter`: in-flight limit per site, learned and shared | ✅ | ✅ | ✅ |
| `HintMemory`: send the client hints a site asked for up front | ✅ | ✅ | ✅ |
| Shared DNS cache and `resolve` pins | ✅ | ✅ | ✅ |
| Per-request `timeout`, `header_timeout`, `max_body_size` | ✅ | | |
| `BodyBudget`: a memory cap shared across sessions | ✅ | | |
| `Response::attempts`: protocol, reuse, time to headers, wire bytes | ✅ | | |

## Compared

From [bench/results.md](bench/results.md): one 4-core machine, one local HTTPS server, the median of 5 runs, 64 requests in flight on one session.

| Client | Newest Chrome | Header order | req/s | CPU µs/req | Cold start |
|---|---|---|--:|--:|--:|
| **twinr** (Rust) | 159 | ✅ | **102,999** | **17.3** | **8.2 ms** |
| **twinr** (Python) | 159 | ✅ | 86,165 | 19.5 | 64.0 ms |
| **twinr** (Node.js) | 159 | ✅ | 58,312 | 25.0 | 64.8 ms |
| wreq-python 0.13.0 | 154 | ✅ | 64,953 | 27.0 | 62.8 ms |
| wreq-js 3.3.0 | 149 | ✅ | 39,470 | 46.4 | 74.6 ms |
| primp 2.0.2 | 158 | ❌ | 20,195 | 86.6 | 89.4 ms |
| curl_cffi 0.17.1 | 154 | ❌ | 7,052 | 141.8 | 107.2 ms |

On 27 live sites behind bot walls, fetched from a datacenter address with a fresh session and no retries, twinr got the real page on **13/27**, as many as real Chrome after running its JavaScript; curl_cffi and primp 11, wreq-js 12, wreq-python 10. Each page is in [bench/sites-results.md](bench/sites-results.md).

## What it won't do

twinr runs no JavaScript. Walls that score a page with a JavaScript sensor need a real browser: use one, then hand its cookies to a twinr session built from its `User-Agent`. twinr never rotates proxies or switches a session's profile; that choice stays yours.

## FAQ

**Which browsers and systems?** Chrome 155–159, Edge 159, Brave 159, Opera 142 and Firefox 160–162 on Linux, Chrome 155–157 on Windows, Chrome 155–158 and Safari 27 on macOS, Safari 27 on iOS. `Browser::versions_for(os)` lists them; any other version fails with `NoProfile`.

**How do I know it matches?** CI compares every profile with the real browser's captured bytes, and `bench/` checks live fingerprints on tls.peet.ws. A setting BoringSSL can't send fails the build as a typed `Gap`.

**Does it do HTTP/3?** No. twinr is built for scraping through proxies, and Chrome doesn't use QUIC through a `CONNECT` proxy.

## Documentation

- [Node.js package](packages/node/README.md) · [Python package](packages/python/README.md) · [Rust crate](crates/twinr/README.md), its [examples](crates/twinr/examples) and [docs.rs](https://docs.rs/twinr)
- [Profiles](crates/twinr/profiles/README.md): where each browser version comes from
- [Benchmarks](bench/results.md) and their [method](bench/method.md) · [Qualification](#qualification)
- [llms.txt](llms.txt): the API on one page, for coding agents
- [Changelog](CHANGELOG.md)

## Qualification

What is known about twinr, and how. **Golden**: bytes compared with a real browser's capture, for that browser, version and OS only. **Tested**: a deterministic test in `cargo xtask ci`, no network. **Measured**: one machine, with its method.

| Kind | Area | Fails when |
|---|---|---|
| Golden | Every profile (`every_profile_sends_what_its_browser_sent_but_its_known_gaps`) | ClientHello, HTTP/2 preface, SETTINGS, `WINDOW_UPDATE`, PRIORITY or header order differ from `<major>.capture.json` |
| Golden | Windows and macOS (`os_capture`) | A persona differs from that OS's capture, or from the Linux profile beyond its OS values |
| Golden | Extension order, header slots, HTTP/2 wire | Chrome's per-connection shuffle is lost, an added header leaves Chrome's slot, or a connection's frames differ |
| Tested | Hostile HTTP/2 peers and floods (`twinr-h2 hostile`) | A request has no typed outcome by its deadline, unsent output reaches 2 MiB, or a flood is not ended with `ENHANCE_YOUR_CALM` |
| Tested | Faults, cancellation, stream lifecycle, connections, interop | A request gets the wrong typed outcome or another response's bytes, a stream or connection outlives its owner, or the `h2` crate's server fails a request |
| Measured | [`bench/results.md`](bench/results.md) ([method](bench/method.md)) | 81,458 req/s at 21.4 µs CPU per request with 64 in flight; 44.4 KiB per idle session; live JA4, Akamai HTTP/2 and header order match Chrome 159 |

Limits these tests hold: a field block of at most 1,024 CONTINUATION frames and 1 MiB; reading stops while 1 MiB of output is unsent; 1,000 frames that move no request forward per 10 seconds; 1,024 frames per poll of the driver.

Not claimed: detection rates against production bot defences, soak runs longer than a benchmark, loom models, and HTTP/3.

## Contributing

The most useful report is a [detection report](https://github.com/stophydotdev/twinr/issues/new?template=detection_report.yml): a page that catches twinr, and whether the real browser passes there. Read [CONTRIBUTING.md](.github/CONTRIBUTING.md) first; `cargo xtask ci` runs every check CI runs.

## License

[MIT](LICENSE). The license doesn't cover the twinr and Stophy names or logo ([TRADEMARK.md](.github/TRADEMARK.md)). Use twinr to collect public data, test, research and automate your own accounts, within each site's terms and the law where you run it.
