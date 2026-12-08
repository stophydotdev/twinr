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

twinr is a Rust HTTP client for scraping. Its TLS handshake, HTTP/2 frames, header order and client hints match a real Chrome, Firefox, Safari or Edge, so a bot wall sees a browser instead of a script. Most protected pages then load over plain HTTP, without paying for a headless browser.

> [!NOTE]
> twinr is pre-alpha. Nothing here works yet. This README describes what v0.1 is being built to do.

## What you get

- **One identity, end to end.** A persona describes a whole browser: `ClientHello`, HTTP/2 SETTINGS and priorities, header order, client hints, locale and timezone. A session holds one persona and refuses settings that contradict it, like a German exit with an `en-US` locale.
- **Fresh on release day.** Personas are data, not code. CI captures each new browser release from the real browser and opens a pull request, so a new Chrome means a new JSON file, not a new version of twinr.
- **Proven against real bytes.** Every persona has golden tests that compare what twinr sends with what the real browser sent, byte for byte.
- **Clearance that carries over.** Import the cookies a real browser earned past a challenge, and twinr reuses them on the same persona and exit.
- **Knows when it's blocked.** Every response comes back with a verdict: `Ok`, `Hollow`, `Walled { vendor }` or `Throttled { retry_after }`. What to do next stays your call.
- **Every core, no waiting.** Built on tokio's multi-threaded runtime with a connection pool per persona and exit, so one process keeps every CPU busy.
- **Any language.** One Rust core, with Node and Python packages that call it directly.

## What it won't do

twinr does not run JavaScript. Vendors that score a page with a JS sensor, like Kasada, DataDome and Akamai Bot Manager, need a real browser. Pair twinr with [stophium](https://github.com/stophydotdev/stophium): it reads the same persona files, so a cookie it earns works in twinr.

## Try it

Coming with v0.1:

```rust
let session = twinr::Session::builder()
    .persona("chrome-158-windows")
    .proxy("http://user:pass@de.proxy.example:8000")
    .build()?;

let page = session.get("https://example.com").send().await?;
```

## Contributing

There is one maintainer, so small, focused changes are the ones that get merged.

- The most useful thing you can send is a [detection report](https://github.com/stophydotdev/twinr/issues/new?template=detection_report.yml): a page that catches twinr, and whether the real browser passes there.
- Read [CONTRIBUTING.md](.github/CONTRIBUTING.md) before you open a pull request. `cargo xtask ci` runs every check CI runs.
- Put ideas and questions in [Discussions](https://github.com/stophydotdev/twinr/discussions).

## License

The source code is licensed under the [MIT License](LICENSE). The license doesn't cover the twinr and Stophy names or logo: fork freely, under your own name. See [TRADEMARK.md](.github/TRADEMARK.md).

Use twinr to collect public data, test, research and automate your own accounts, within each site's terms and the law where you run it.
