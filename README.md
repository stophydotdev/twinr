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

twinr is a Rust HTTP client for scraping. Its TLS handshake, HTTP/2 frames, header order and client hints match a real browser, so a bot wall sees a browser instead of a script. Most protected pages then load over plain HTTP, without paying for a headless browser.

> [!NOTE]
> twinr is pre-alpha. One persona works today, Chromium 156 on Linux, over HTTP/2. Firefox, Safari, HTTP/1.1, SOCKS5 and the Node and Python packages are next.

## What you get

- **One identity, end to end.** A persona describes a whole browser: `ClientHello`, HTTP/2 SETTINGS and priorities, HPACK choices, header order, client hints, locale and timezone. A session holds one persona and refuses settings that contradict it, like a `de-DE` locale with an `en-US` `accept-language`.
- **Personas are data.** A persona is a JSON file in `personas/`, so a new browser version is a new file, not a new version of twinr.
- **Proven against real bytes.** `twinr-capture` records what a real browser sends. Golden tests compare what twinr sends with those captures field by field, down to each header's HPACK encoding.
- **No silent differences.** Before it connects, twinr builds a `ClientHello` in memory and checks it against the persona. If the TLS library can't send exactly what the persona says, you get a typed `Gap` instead of a quiet mismatch.
- **A browser's cookie jar.** Public-suffix checks, `__Host-` and `__Secure-` prefixes, SameSite, Chrome's cookie order, and import and export in the DevTools format, so clearance cookies a real browser earned carry over.
- **Knows when it's blocked.** Every response comes back with a verdict: `Ok`, `Hollow`, `Walled { vendor, signal }` or `Throttled { retry_after }`, covering Cloudflare (including Turnstile gates), Akamai, DataDome, HUMAN, Kasada, Imperva and AWS WAF. What to do next stays your call.
- **Bounded by default.** Body size limits on the wire and while decoding, connect and request timeouts, and an idle connection pool with a cap.

## How it compares

Chromium 156 measured by [tls.peet.ws](https://tls.peet.ws/api/all):

| | Real Chromium 156 | twinr |
|---|---|---|
| Akamai HTTP/2 | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` | identical |
| JA4 | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `t13d1515h2_8daaf6152771_e4c2b8c727f2` |

The JA4 is two extensions short: ALPS and `trust_anchors`. BoringSSL can send both, but the `boring` crate has no safe API for them yet, so a Chromium session must accept those two gaps explicitly. Closing them is the next step.

`twinr-h2` against the `h2` crate, same server, median of 5 runs (`cargo run --release -p twinr-h2 --example bench`):

| | twinr-h2 | h2 |
|---|---|---|
| Client CPU per small request, one connection | 7.4 µs | 10.6 µs |
| Requests per second, 64 connections on 4 cores | 218k | 199k |
| Memory per idle connection | 17.0 KB | 19.7 KB |
| Client CPU per GiB downloaded | 640 ms | 560 ms |

## What it won't do

twinr does not run JavaScript. Vendors that score a page with a JS sensor, like Kasada, DataDome and Akamai Bot Manager, need a real browser. Pair twinr with [stophium](https://github.com/stophydotdev/stophium) and import the cookies it earns.

## Try it

```rust
use twinr::{ExtensionType, Gap, Persona, Session};

let persona = Persona::from_json(&std::fs::read_to_string("personas/chromium-156-linux.json")?)?;
let session = Session::builder(persona)
    .proxy("http://user:pass@de.proxy.example:8000")
    .locale("de-DE")
    .accept_tls_gaps([
        Gap::MissingExtension(ExtensionType(0x44cd)),
        Gap::MissingExtension(ExtensionType(0xca34)),
    ])
    .build()?;

let page = session.get("https://example.com").send().await?;
println!("{} {:?}", page.status, page.verdict);
```

## Crates

| Crate | What it does |
|---|---|
| `twinr` (`core/`) | Personas, sessions, cookies, redirects, decoding, the connection pool |
| `twinr-tls` (`tls/`) | BoringSSL connector driven by a `TlsSpec`, and the `ClientHello` parser |
| `twinr-h2` (`h2/`) | HTTP/2 frames, HPACK and a client connection, written from scratch |
| `twinr-verdict` (`verdict/`) | Classifies a response as ok, hollow, walled or throttled |
| `twinr-capture` (`capture/`) | Records the TLS and HTTP/2 bytes a real browser sends |

## Contributing

There is one maintainer, so small, focused changes are the ones that get merged.

- The most useful thing you can send is a [detection report](https://github.com/stophydotdev/twinr/issues/new?template=detection_report.yml): a page that catches twinr, and whether the real browser passes there.
- Read [CONTRIBUTING.md](.github/CONTRIBUTING.md) before you open a pull request. `cargo xtask ci` runs every check CI runs.
- Put ideas and questions in [Discussions](https://github.com/stophydotdev/twinr/discussions).

## License

The source code is licensed under the [MIT License](LICENSE). The license doesn't cover the twinr and Stophy names or logo: fork freely, under your own name. See [TRADEMARK.md](.github/TRADEMARK.md).

Use twinr to collect public data, test, research and automate your own accounts, within each site's terms and the law where you run it.
