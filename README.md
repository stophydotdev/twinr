<p align="center">
  <a href="https://stophy.dev">
    <img src=".github/icon.svg" width="80" height="80" alt="twinr logo">
  </a>
</p>

<h1 align="center">twinr</h1>

<p align="center">The HTTP client that looks like a real browser, down to the bytes.</p>

<p align="center">
  <a href="https://github.com/stophydotdev/twinr/actions/workflows/ci.yml"><img src="https://github.com/stophydotdev/twinr/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT licensed"></a>
</p>

<p align="center">
  <a href="https://github.com/stophydotdev/twinr/discussions"><strong>Discussions</strong></a> ·
  <a href="https://github.com/stophydotdev/twinr/issues/new?template=detection_report.yml">Report a detection</a> ·
  <a href=".github/CONTRIBUTING.md">Contributing</a> ·
  <a href="https://stophy.dev">Stophy</a>
</p>

twinr is an HTTP client for scraping, in Rust, with packages for Node.js and Python. Its TLS handshake, HTTP/2 frames, HTTP/1.1 request heads, header order and client hints match a real browser byte for byte, and every response comes back with a verdict on whether a bot wall stopped it.

> [!NOTE]
> twinr is pre-alpha and not yet on crates.io, npm or PyPI. Chrome 100 to 159 and Firefox 115 to 162 work on Linux, and Chrome 145 to 157 on Windows and 145 to 158 on macOS, over HTTP/2 and HTTP/1.1. Safari is next.

## What makes it different

- **Proven byte for byte.** For every profile, CI sends requests through twinr and compares them with bytes captured from the real browser: the `ClientHello`, HTTP/2 SETTINGS, `WINDOW_UPDATE` and priorities, each header's HPACK encoding, and each HTTP/1.1 head. When BoringSSL can't send what a profile says, you get a typed `Gap` before twinr connects, not a quiet mismatch.
- **A verdict on every response.** `Ok`, `Hollow`, `Walled { vendor, signal }`, `Refused` or `Throttled { retry_after }`, covering Cloudflare (Turnstile gates included), Akamai, DataDome, HUMAN, Kasada, Imperva, AWS WAF (CloudFront blocks included), Fastly, Vercel, Sucuri, Anubis and plain captcha gates, with Radware AppWall as `Other`. `twinr::verdict(status, headers, body)` judges a response fetched by any client. What to do next stays your call.
- **Measured against the others.** On one server and machine, twinr matched real Chrome 159 on JA4, the Akamai HTTP/2 fingerprint and header order; curl_cffi and primp each sent their headers in an order their Chrome doesn't. See [Performance](#performance).

## Quick start

Until the crate is published, depend on it by git. Building BoringSSL needs `cmake`, `curl`, `git` and a C++ compiler.

```toml
[dependencies]
twinr = { git = "https://github.com/stophydotdev/twinr" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

```rust
use twinr::{Browser, Os, Session, Verdict};

#[tokio::main]
async fn main() -> Result<(), twinr::Error> {
    let session = Session::builder().browser(Browser::Chrome).os(Os::Linux).build()?;
    let page = session.get("https://example.com/").send().await?;
    match page.verdict {
        Verdict::Ok => println!("{}", page.text()),
        other => println!("{} {other:?}", page.status),
    }
    Ok(())
}
```

[`packages/node`](packages/node/README.md) is `@stophy/twinr` for ESM and CommonJS, and [`packages/python`](packages/python/README.md) is `twinr` for asyncio, with `twinr.blocking` for scripts. Both take the same browser, OS and version, return the same verdicts, and raise one error class per `twinr::Error` variant. Each README says how to build it.

## Sessions

A session is one browser identity for life: one profile, its cookie jar, its connection pool, its proxy and its locale. It refuses settings that contradict the profile, like a `de-DE` locale with an `en-US` `accept-language`. A retry after a block is a new session, never a profile switch.

```rust
let session = Session::builder()
    .browser(Browser::Chrome)
    .os(Os::Windows)
    .version(157) // leave it out for the newest
    .proxy("socks5h://user:pass@de.proxy.example:1080")
    .locale("de-DE")
    .build()?;
```

Each method has a shortcut, and a request takes query parameters, a form or JSON body, auth, and its own timeout and redirect rule:

```rust
let found = session.get("https://shop.example/search").query([("q", "lamp")]).send().await?;
let login = session.post("https://shop.example/login").form([("user", "ann")]).send().await?;
let api = session
    .put("https://api.example/items/1")
    .json(&serde_json::json!({ "price": 9 }))
    .bearer_auth(token)
    .timeout(Duration::from_secs(10))
    .send()
    .await?;
let hop = session.get("https://example.com/old").follow_redirects(false).send().await?;
```

Proxies are `http://` with `CONNECT`, `socks5://` or `socks5h://`, each with an optional username and password. The cookie jar follows Chrome: public-suffix checks, `__Host-` and `__Secure-` prefixes, SameSite and Chrome's cookie order. `import_cookies` and `export_cookies` speak the DevTools format, so clearance cookies a real browser earned carry over.

Sessions are bounded by default: body size limits on the wire and while decoding, connect and request timeouts, and an idle pool with a cap of one HTTP/2 connection per origin or up to six HTTP/1.1 ones, as Chrome opens. HTTP/1.1 responses are parsed strictly: both `Content-Length` and `Transfer-Encoding`, an invalid length, an obs-fold or a bare CR is refused rather than guessed at.

## Crawling

With the `crawl` feature, a session walks a site, respecting `robots.txt`, reading sitemaps, and saving a checkpoint to resume from:

```rust
use twinr::crawl::{Robots, Scope};

let mut crawl = session
    .crawl("https://shop.com/")
    .scope(Scope::Site)
    .max_pages(10_000)
    .robots(Robots::Respect)
    .sitemaps(true)
    .build()?;
while let Some(page) = crawl.next().await {
    let page = page?;
    println!("{} {:?}", page.response.url, page.response.verdict);
}
crawl.save("shop.ckpt").await?;
```

## Profiles

A profile is one JSON file per browser release in [`profiles/`](profiles/), made from that release's own build, with the real browser's golden capture beside it. A new browser version is a new file, not a new version of twinr.

| Browser | Linux | Windows | macOS |
|---|---|---|---|
| Chrome | 100 to 159 | 145 to 157 | 145 to 158 |
| Firefox | 115 to 162 | | |

`Browser::versions_for(os)` lists them. A version not captured on that OS fails with `Error::NoProfile`; nothing falls back to another OS's values. [profiles/README.md](profiles/README.md) says where each build came from, how the OS values were captured, how to capture a release, and what the patched BoringSSL adds.

## Performance

From [bench/results.md](bench/results.md), method in [bench/method.md](bench/method.md): one 4-core AMD EPYC 9684X VM on Linux 6.18.66, shared with another workload; twinr at git cfb7d20 with uncommitted changes; the median of 5 runs per client against one local HTTPS server. Higher req/s is better; lower CPU, cold start and memory are better.

| Client | Runs through | Newest Chrome vs the real one | req/s, sequential | req/s, 64 in flight | req/s, 32 sessions × 8 | CPU µs/req, 64 in flight | Cold start, ms | KiB per idle session |
|---|---|---|---:|---:|---:|---:|---:|---:|
| **twinr** | Rust | 159: matches | **17,568** | **87,475** | **127,911** | **15.7** | **5.8** | **44.6** |
| curl_cffi 0.17.1 | Python | 154: header order differs | 2,204 | 7,908 | 6,663 | 126.4 | 91.8 | 92.5 |
| wreq-python 0.13.0 | Python | 154: matches | 5,152 | 65,420 | 64,454 | 24.8 | 56.5 | 106.5 |
| primp 2.0.2 | Python | 158: header order differs | 4,571 | 19,563 | 19,388 | 80.9 | 84.1 | 122.3 |
| **twinr-node** | Node.js | 159: matches | 4,848 | 61,232 | 49,656 | 26.8 | 48.2 | 49.1 |
| wreq-js 3.3.0 | Node.js | 149: matches | 3,390 | 40,523 | 37,730 | 42.4 | 72.3 | 65.0 |

twinr's first row is its Rust API; every other row goes through a Python or Node binding, whose interpreter and FFI costs are part of its numbers. twinr also classifies every response for bot walls, and that work is in its numbers.

## What it won't do

twinr does not run JavaScript. Vendors that score a page with a JS sensor, like Kasada, DataDome and Akamai Bot Manager, need a real browser. Pair twinr with [stophium](https://github.com/stophydotdev/stophium) and import the cookies it earns. twinr never rotates exits or switches a session's profile; that stays your call.

## Documentation

- [Profiles](profiles/README.md): where each version comes from, its OS values, and how a release is captured
- [Qualification](QUALIFICATION.md): what golden tests, tests and measurements establish, and what is not claimed
- [Benchmarks](bench/results.md) and their [method](bench/method.md)
- [AGENTS.md](AGENTS.md): layout, gates and design rules for contributors and coding agents
- [llms.txt](docs/llms.txt): the API and its rules on one page, for coding agents

## Crates

| Crate | Folder | What it does |
|---|---|---|
| `twinr` | `crates/core/` | Profiles, sessions, HTTP/1.1, cookies, redirects, decoding, the connection pool, crawling and verdicts |
| `twinr-tls` | `crates/tls/` | BoringSSL connector driven by a `TlsSpec`, the `ClientHello` parser, and safe wrappers for the BoringSSL calls the `boring` crate lacks, such as ALPS and `trust_anchors` |
| `twinr-h2` | `crates/h2/` | HTTP/2 frames, HPACK and a client connection, written from scratch |
| `twinr-h3` | `crates/h3/` | The QUIC Initial, transport parameters and HTTP/3 frames a profile describes |
| `twinr-capture` | `crates/capture/` | Records the TLS, HTTP/2 and HTTP/1.1 bytes a real browser sends |
| `twinr-node`, `twinr-python` | `packages/` | The napi-rs and PyO3 bindings behind `@stophy/twinr` and `twinr` |

The `boring` crates on the [`vendor/boring-5.6.1`](https://github.com/stophydotdev/twinr/tree/vendor/boring-5.6.1) branch fetch BoringSSL from crates.io, check its SHA-256 and apply [the patches in `tls/boringssl/`](crates/tls/boringssl/) that older Chrome and Firefox `ClientHello`s need. A crate depending on twinr by git needs only `cmake`, `curl`, `git` and a C++ compiler; one that also uses crates.io `boring` must `[patch]` it to that branch.

## Contributing

There is one maintainer, so small, focused changes are the ones that get merged.

- The most useful thing you can send is a [detection report](https://github.com/stophydotdev/twinr/issues/new?template=detection_report.yml): a page that catches twinr, and whether the real browser passes there.
- Read [CONTRIBUTING.md](.github/CONTRIBUTING.md) before you open a pull request. `cargo xtask ci` runs every check CI runs.
- Put ideas and questions in [Discussions](https://github.com/stophydotdev/twinr/discussions).

## License

The source code is licensed under the [MIT License](LICENSE). The license doesn't cover the twinr and Stophy names or logo: fork freely, under your own name. See [TRADEMARK.md](.github/TRADEMARK.md).

Use twinr to collect public data, test, research and automate your own accounts, within each site's terms and the law where you run it.
