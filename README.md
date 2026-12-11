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
> twinr is pre-alpha. Chrome 100 through 159 work today over HTTP/2 and HTTP/1.1, by TLS and by plain `http`, each captured from the real build on Linux. Firefox, Safari and SOCKS5 are next.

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

`twinr-h2` against the `h2` crate, same server, median of 5 runs (`cargo run --release -p twinr-h2 --example bench`):

| | twinr-h2 | h2 |
|---|---|---|
| Client CPU per small request, one connection | 7.4 µs | 10.6 µs |
| Requests per second, 64 connections on 4 cores | 218k | 199k |
| Memory per idle connection | 17.0 KB | 19.7 KB |
| Client CPU per GiB downloaded | 640 ms | 560 ms |

## Profiles

`profiles/chrome/` holds Chrome 100 through 159, one file per major release, each made by `cargo xtask profiles 100..=159` from the release's own build: Chromium snapshots at each branch point for 100 to 112, the last Chrome for Testing build of each major from 113, and Debian's Chromium 156.0.8078.129 for 156. Every profile has the real browser's golden capture beside it, and a golden test sends each profile through twinr and compares the bytes.

Those builds brand themselves `Chromium` in `sec-ch-ua`, as Chrome for Testing does, and the profiles keep what they sent. Every profile is bundled into the crate.

Each version runs only on the operating systems it was captured on:

| `Os` | Versions | OS values from |
|---|---|---|
| `Linux` | 100 to 159 | `chrome/os.json`, the Linux builds above |
| `Windows` | 145 to 157 | `chrome/<major>.windows.json`, from Google Chrome on Windows |
| `MacOs` | 145 to 158 | `chrome/<major>.macos.json`, from Google Chrome on macOS |

`Browser::versions_for(os)` lists them. Asking for any other version on an OS fails with `Error::NoProfile` naming the range there; leaving out the version picks the newest captured on that OS. Nothing falls back to another OS's values.

The Windows and macOS values come from [leyline-http](https://github.com/manaforged/leyline-http)'s raw [tls.peet.ws](https://tls.peet.ws/api/all) captures of each release. For each one a test checks that JA4, the sorted JA3, the Akamai HTTP/2 fingerprint and the order of request headers match the Linux capture of the same major, so only the user agent's platform token and `sec-ch-ua-platform` differ. Those captures carry no high-entropy client hints. Where the captured user agent settles one, twinr sends it: `sec-ch-ua-arch: "x86"` and `sec-ch-ua-bitness: "64"` on Windows (`Win64; x64`), and `sec-ch-ua-bitness: "64"` on macOS. The rest stay out when a server asks for them with `Accept-CH`, rather than sending a guess: `sec-ch-ua-platform-version` on both, because it differs from machine to machine, and `sec-ch-ua-arch` on macOS, because Chrome reports `Intel Mac OS X` on Apple silicon too. Our own captures, below, fill them as each release is captured.

### Capturing a release

The [`capture`](.github/workflows/capture.yml) workflow captures Chrome for Testing itself on `ubuntu-latest`, `windows-latest` and `macos-latest` (Apple silicon). Run it from the Actions tab, or:

```sh
gh workflow run capture.yml -f majors=159,160
```

On each runner `cargo xtask capture <major> <directory>` downloads that major's last Chrome for Testing build, starts `twinr-capture --client-hints` and points Chrome at it headless. The server answers with `Accept-CH` and `Critical-CH` naming every high-entropy hint, so Chrome repeats the navigation with its platform version, architecture and bitness. It then captures again headful (under Xvfb on Linux) to compare. A landing job collects the captures and runs `cargo xtask land <major> <directory>`, which writes:

- `chrome/<major>.json` and `<major>.capture.json` from the Linux captures, as `cargo xtask profiles` does;
- `chrome/<major>.<os>.json` and `<major>.<os>.capture.json` for Windows and macOS, with `twinr-capture os-values`. It reads every placeholder in the Linux profile from that OS's captures, then makes a profile from them and refuses the OS unless the result equals the Linux profile, so the release differs there only in those values. A golden test then sends each OS persona through twinr and compares it with that OS's capture byte for byte, HPACK included.

It prints whether headful sent the same as headless on each OS, runs the golden tests and opens a pull request with the files. A pull request opened with the workflow's token starts no other workflow: close and reopen it to run CI. The repository must allow GitHub Actions to create pull requests (Settings, Actions, General).

[`release-watch`](.github/workflows/release-watch.yml) runs daily. When Chrome for Testing's stable major has no profile and no open capture pull request, it runs `capture` for it, and opens an issue if that fails.

Stock BoringSSL 5.6.1 cannot send two things older releases did, so those profiles accept them as gaps:

| Releases | What differs |
|---|---|
| 100 to 123 | No `padding` extension: Chrome filled a short `ClientHello` to 512 bytes, so JA4 counts one extension fewer when the browser would have padded. |
| 100 to 151 | A GREASE value leads `signature_algorithms`, which Chrome added only in 152. JA4 is unchanged; the bytes and peetprint are not. |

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

### TypeScript

`packages/node` is the Node.js package, `@stophy/twinr`, for ESM and CommonJS. It is not on npm yet: build it with `npm install && npm run build` there. `browser` and `os` are typed from the profiles bundled, so a typo fails type-checking.

```ts
import { Session, TwinrError } from "@stophy/twinr";

const session = new Session({
  browser: "chrome",
  os: "linux",
  version: 159, // leave it out for the newest
  locale: "de-DE",
  proxy: "http://user:pass@de.proxy.example:8000",
});

const page = await session.get("https://example.com");
switch (page.verdict.kind) {
  case "walled":
    console.log(page.verdict.vendor, page.verdict.signal);
    break;
  case "throttled":
    console.log(`retry in ${page.verdict.retryAfter} s`);
    break;
}
console.log(page.status, page.text());
```

Errors are classes named for each `twinr::Error` variant, such as `NoProfileError`, all extending `TwinrError` with the variant's name in `code`.

### Python

`packages/python` wraps the same core for asyncio code, with `twinr.blocking` for scripts and notebooks. `browser` and `os` are literal types generated from `profiles/`, so a type checker catches a typo; `version` defaults to the newest bundled release.

```python
from twinr import Session, Walled, Throttled

async with Session(browser="chrome", os="linux", version=159, locale="de-DE",
                   proxy="http://user:pass@de.proxy.example:8000") as session:
    page = await session.get("https://example.com")
    match page.verdict:
        case Walled(vendor=vendor): ...
        case Throttled(retry_after=seconds): ...

from twinr.blocking import Session   # scripts and notebooks
page = Session(browser="chrome", os="linux").get("https://example.com")
```

Build it with `maturin develop` in `packages/python`. Linux and macOS only for now.

## Crates

| Crate | What it does |
|---|---|
| `twinr` (`core/`) | Profiles, sessions, HTTP/1.1, cookies, redirects, decoding, the connection pool, and verdicts: ok, hollow, walled or throttled |
| `twinr-tls` (`tls/`) | BoringSSL connector driven by a `TlsSpec`, the `ClientHello` parser, and safe wrappers for the BoringSSL calls the `boring` crate lacks, such as ALPS and `trust_anchors` |
| `twinr-h2` (`h2/`) | HTTP/2 frames, HPACK and a client connection, written from scratch |
| `twinr-capture` (`capture/`) | Records the TLS, HTTP/2 and HTTP/1.1 bytes a real browser sends |
| `twinr-node` (`packages/node/`) | The napi-rs binding behind the Node.js package `@stophy/twinr` |

## Contributing

There is one maintainer, so small, focused changes are the ones that get merged.

- The most useful thing you can send is a [detection report](https://github.com/stophydotdev/twinr/issues/new?template=detection_report.yml): a page that catches twinr, and whether the real browser passes there.
- Read [CONTRIBUTING.md](.github/CONTRIBUTING.md) before you open a pull request. `cargo xtask ci` runs every check CI runs.
- Put ideas and questions in [Discussions](https://github.com/stophydotdev/twinr/discussions).

## License

The source code is licensed under the [MIT License](LICENSE). The license doesn't cover the twinr and Stophy names or logo: fork freely, under your own name. See [TRADEMARK.md](.github/TRADEMARK.md).

Use twinr to collect public data, test, research and automate your own accounts, within each site's terms and the law where you run it.
