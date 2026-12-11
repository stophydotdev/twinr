<p align="center">
  <a href="https://stophy.dev">
    <img src=".github/icon.svg" width="80" height="80" alt="twinr logo">
  </a>
</p>

<h1 align="center">twinr</h1>

<p align="center">The HTTP client that looks like a real browser, down to the bytes.</p>

<p align="center">
  <a href="https://github.com/stophydotdev/twinr/discussions"><strong>Discussions</strong></a> ·
  <a href="https://github.com/stophydotdev/twinr/issues/new?template=detection_report.yml">Report a detection</a> ·
  <a href=".github/CONTRIBUTING.md">Contributing</a> ·
  <a href="https://stophy.dev">Stophy</a>
</p>

twinr is a Rust HTTP client for scraping. Its TLS handshake, HTTP/2 frames, HTTP/1.1 request heads, header order and client hints match a real browser, so a bot wall sees a browser instead of a script. Most protected pages then load over plain HTTP, without paying for a headless browser.

> [!NOTE]
> twinr is pre-alpha. Chrome 100 through 159 and Firefox 115 through 162 work today over HTTP/2 and HTTP/1.1, by TLS and by plain `http`, each captured from the real build on Linux. Safari and SOCKS5 are next.

## What you get

- **One identity, end to end.** A browser profile describes a whole browser: `ClientHello`, HTTP/2 SETTINGS and priorities, HPACK choices, header order, HTTP/1.1 header order and casing, client hints, locale and timezone. A session holds one profile and refuses settings that contradict it, like a `de-DE` locale with an `en-US` `accept-language`.
- **Profiles are data.** A profile is one JSON file per browser release in `profiles/`, with each operating system's header values in one more file, so a new browser version is a new file, not a new version of twinr.
- **Proven against real bytes.** `twinr-capture` records what a real browser sends. Golden tests compare what twinr sends with those captures field by field, down to each header's HPACK encoding and each HTTP/1.1 head byte for byte.
- **No silent differences.** Before it connects, twinr builds a `ClientHello` in memory and checks it against the profile. If the TLS library can't send exactly what the profile says, you get a typed `Gap` instead of a quiet mismatch.
- **A browser's cookie jar.** Public-suffix checks, `__Host-` and `__Secure-` prefixes, SameSite, Chrome's cookie order, and import and export in the DevTools format, so clearance cookies a real browser earned carry over.
- **Knows when it's blocked.** Every response comes back with a verdict: `Ok`, `Hollow`, `Walled { vendor, signal }`, `Refused` or `Throttled { retry_after }`, covering Cloudflare (including Turnstile gates), Akamai, DataDome, HUMAN, Kasada, Imperva, AWS WAF (CloudFront blocks included), Fastly, Vercel, Sucuri, Anubis and plain captcha gates, with Radware AppWall as `Other`. `twinr::verdict(status, headers, body)` judges a response fetched by any client the same way. What to do next stays your call.
- **Bounded by default.** Body size limits on the wire and while decoding, connect and request timeouts, and an idle connection pool with a cap: one HTTP/2 connection per origin, or up to six HTTP/1.1 ones as Chrome opens. HTTP/1.1 responses are parsed strictly: both `Content-Length` and `Transfer-Encoding`, an invalid length, an obs-fold or a bare CR is refused rather than guessed at.

## How it compares

Chromium 156 measured by [tls.peet.ws](https://tls.peet.ws/api/all):

| | Real Chromium 156 | twinr |
|---|---|---|
| Akamai HTTP/2 | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` | identical |
| JA4 | `t13d1517h2_8daaf6152771_cb7bf5808d99` | identical |
| peetprint | `fc97c1cdfb1409c9a9326c1b726d1dee` | identical |

All 19 `ClientHello` extensions go out, ALPS and `trust_anchors` included. The plain JA3 hash changes with every connection for both, because Chrome shuffles its extension order each time.

Firefox 153 (ESR), driven there through geckodriver, measured the same way:

| | Real Firefox 153 | twinr |
|---|---|---|
| Akamai HTTP/2 | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` | identical |
| JA4 | `t13d1617h2_86a278354501_3cbfd9057e0d` | identical |
| peetprint | `fd4547eeb41f073156b7bc8125a79a3c` | identical |
| Header order | `:method, :path, :authority, :scheme, user-agent, …, priority, te` | identical |

Firefox sends its extensions in one order and no GREASE, so its JA3 stays the same from one connection to the next.

`twinr-h2` against the `h2` crate, same server, median of 5 runs (`cargo run --release -p twinr-h2 --example bench`):

| | twinr-h2 | h2 |
|---|---|---|
| Client CPU per small request, one connection | 7.4 µs | 10.6 µs |
| Requests per second, 64 connections on 4 cores | 218k | 199k |
| Memory per idle connection | 17.0 KB | 19.7 KB |
| Client CPU per GiB downloaded | 640 ms | 560 ms |

## Profiles

`profiles/` holds one JSON file per browser release, each captured from the real build with its golden capture beside it, and every one is bundled into the crate:

| Browser | Linux | Windows | macOS |
|---|---|---|---|
| Chrome | 100 to 159 | 145 to 157 | 145 to 158 |
| Firefox | 115 to 162 | | |

`Browser::versions_for(os)` lists them. Asking for another version on an OS fails with `Error::NoProfile` naming the range there; leaving out the version picks the newest captured on that OS. [profiles/README.md](profiles/README.md) says where each build came from, how the OS values were captured, how to capture a release, and what the patched BoringSSL adds.

## What it won't do

twinr does not run JavaScript. Vendors that score a page with a JS sensor, like Kasada, DataDome and Akamai Bot Manager, need a real browser. Pair twinr with [stophium](https://github.com/stophydotdev/stophium) and import the cookies it earns.

## Try it

```rust
use twinr::{Browser, Os, Session};

let session = Session::builder()
    .browser(Browser::Chrome)
    .os(Os::Linux)
    .version(159) // leave it out for the newest
    .proxy("http://user:pass@de.proxy.example:8000")
    .locale("de-DE")
    .build()?;

let page = session.get("https://example.com").send().await?;
println!("{} {:?}", page.status, page.verdict);
```

### Node.js and Python

[`packages/node`](packages/node/README.md) is `@stophy/twinr` for ESM and CommonJS, and [`packages/python`](packages/python/README.md) is `twinr` for asyncio, with `twinr.blocking` for scripts. Both take the same browser, OS and version, return the same verdicts, and raise one error class per `twinr::Error` variant. Neither is published yet; each README says how to build it.

## Crates

| Crate | What it does |
|---|---|
| `twinr` (`core/`) | Profiles, sessions, HTTP/1.1, cookies, redirects, decoding, the connection pool, and verdicts: ok, hollow, walled or throttled |
| `twinr-tls` (`tls/`) | BoringSSL connector driven by a `TlsSpec`, the `ClientHello` parser, and safe wrappers for the BoringSSL calls the `boring` crate lacks, such as ALPS and `trust_anchors` |
| `twinr-h2` (`h2/`) | HTTP/2 frames, HPACK and a client connection, written from scratch |
| `twinr-capture` (`capture/`) | Records the TLS, HTTP/2 and HTTP/1.1 bytes a real browser sends |
| `twinr-node` (`packages/node/`) | The napi-rs binding behind the Node.js package `@stophy/twinr` |

`twinr-tls` needs the patched BoringSSL. A project that depends on twinr builds it the same way: run `cargo xtask boringssl` in a twinr checkout at the same commit, then set `BORING_BSSL_SOURCE_PATH` to that checkout's `target/boringssl` and `BORING_BSSL_ASSUME_PATCHED=1` in your own `.cargo/config.toml`, as twinr's does. Against stock BoringSSL, `twinr-tls` does not compile.

## Contributing

There is one maintainer, so small, focused changes are the ones that get merged.

- The most useful thing you can send is a [detection report](https://github.com/stophydotdev/twinr/issues/new?template=detection_report.yml): a page that catches twinr, and whether the real browser passes there.
- Read [CONTRIBUTING.md](.github/CONTRIBUTING.md) before you open a pull request. `cargo xtask ci` runs every check CI runs.
- Put ideas and questions in [Discussions](https://github.com/stophydotdev/twinr/discussions).

## License

The source code is licensed under the [MIT License](LICENSE). The license doesn't cover the twinr and Stophy names or logo: fork freely, under your own name. See [TRADEMARK.md](.github/TRADEMARK.md).

Use twinr to collect public data, test, research and automate your own accounts, within each site's terms and the law where you run it.
