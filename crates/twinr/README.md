# twinr

[![crates.io](https://img.shields.io/crates/v/twinr)](https://crates.io/crates/twinr) [![docs.rs](https://img.shields.io/docsrs/twinr)](https://docs.rs/twinr) [![CI](https://github.com/stophydotdev/twinr/actions/workflows/ci.yml/badge.svg)](https://github.com/stophydotdev/twinr/actions/workflows/ci.yml) [![MIT license](https://img.shields.io/badge/license-MIT-blue)](https://github.com/stophydotdev/twinr/blob/main/LICENSE)

An HTTP client for Rust that sends the same bytes as a real browser. Use it when a page loads in your browser but your code gets a 403.

- **Looks like the browser it names.** The TLS handshake, HTTP/2 frames, header order and client hints are those of Chrome, Edge, Brave, Opera, Firefox or Safari.
- **Tells you when you are blocked.** Ask any response for its verdict, which names the bot wall that answered instead of the page.
- **Fast.** 103,000 requests per second on one session, for 17 µs of CPU each, measured before 0.2.0.
- **Bounded.** Limits on time, size, connections and memory, and private addresses refused after every redirect.
- **A crawler,** with `robots.txt`, sitemaps, and a file to go on from.

twinr does not run JavaScript. For a page that needs it, use a browser such as [stophwright](https://github.com/stophydotdev/stophwright), then [hand its cookies to twinr](https://github.com/stophydotdev/twinr/blob/main/docs/guide/cookies.md#take-over-from-a-real-browser).

## Quick start

```bash
cargo add twinr
cargo add tokio --features macros,rt-multi-thread
```

```rust
use twinr::{Browser, Os, Session, Verdict};

#[tokio::main]
async fn main() -> Result<(), twinr::Error> {
    let session = Session::builder()
        .browser(Browser::Chrome)
        .os(Os::Linux)
        .build()?;
    let page = session.get("https://quotes.toscrape.com").send().await?;
    match page.verdict() {
        Verdict::Ok => println!("{}", page.text()),
        Verdict::Walled { vendor, signal } => println!("blocked by {vendor:?}: {signal}"),
        Verdict::Throttled { retry_after } => println!("too fast, wait {retry_after:?}"),
        Verdict::Refused | Verdict::Hollow => println!("no page: {}", page.status),
    }
    Ok(())
}
```

The first build compiles BoringSSL, which needs a C++ compiler and libclang and takes a few minutes. [Building from source](https://github.com/stophydotdev/twinr/blob/main/docs/guide/servers.md#building-from-source) says how to do it only once.

A session is one browser for its whole life: its fingerprint, cookies, connections, proxy and language. To try again after a block, make a new one. Clones share everything, and `fork()` everything but the cookies.

## Browsers

Chrome 155 to 159 on Linux, Windows and macOS. Edge 159, Brave 159, Opera 142 and Firefox 160 to 162 on Linux. Safari 27 on macOS and iOS.

You get the newest unless you set `version`. If twinr cannot send a browser's TLS handshake exactly, `build` fails and names the gap.

## What to know

| | |
|---|---|
| `Session::builder()` | The browser, proxy, language, limits, and what sessions share |
| `session.get(url).send()` | One request, with its own `timeout`, `header_timeout`, `max_body_size`, `proxy` and `on_head` |
| `session.tab()` | A tab that remembers its page, so links and forms send what a browser sends |
| `tab.fetch`, `tab.load`, `tab.frame` | [The requests the open page makes](https://github.com/stophydotdev/twinr/blob/main/docs/guide/pages.md#send-a-pages-own-requests-in-rust). Chrome only, with its CORS rules and preflights |
| `.stream()` | [The body as it arrives](https://github.com/stophydotdev/twinr/blob/main/docs/guide/requests.md#read-a-body-as-it-arrives-in-rust), or the events of a `text/event-stream` |
| `Session::builder().cache(bytes)` | [Chrome's HTTP cache](https://github.com/stophydotdev/twinr/blob/main/docs/guide/pages.md#keep-responses-in-a-cache-in-rust), off unless you ask |
| `session.websocket(url, page)` | [A WebSocket](https://github.com/stophydotdev/twinr/blob/main/docs/guide/pages.md#open-a-websocket-in-rust), as a script on `page` opens one. Chrome, Edge, Brave and Opera |
| `session.intercept(...)` | [Block, answer or change](https://github.com/stophydotdev/twinr/blob/main/docs/guide/pages.md#change-a-request-in-rust) a request before it goes out |
| `Limiter` | Learns how many requests at once each site takes. Share it between sessions |
| `BodyBudget` | One memory limit for the bodies of all sessions |
| `HintMemory`, `Resolver` | What sites asked for, and DNS answers, shared between sessions |
| `page.verdict()` | Whether a wall, a refusal, a throttle or an empty page answered. It reads the page at each call |
| `twinr::verdict` | Judges a response from any client |
| `page.attempts` | Every try, with its protocol, time to headers and bytes |
| `twinr::crawl` | The crawler, behind the feature `crawl` |

[`examples/`](https://github.com/stophydotdev/twinr/tree/main/crates/twinr/examples) has a request with its verdict, a proxy that keeps its exit, a fork with imported cookies, a WebSocket and a crawl. [docs.rs](https://docs.rs/twinr) lists every item.

## Why some parts are its own

A common crate would change what twinr sends or accepts:

- **HTTP/2 and BoringSSL.** The public ones send [other bytes](https://github.com/stophydotdev/twinr/blob/main/crates/twinr/profiles/BORINGSSL.md) than the browsers. twinr's BoringSSL has a prefix on every name, so one program can also link `boring` or `wreq`.
- **Cookie jar.** `cookie_store` has no `Priority` and does not drop cookies in Chrome's order when a site has too many.
- **HTTP/1.1 parser.** `httparse` accepts line ends that twinr refuses, and heads of any size.
- **Resolver.** Chrome on Linux asks the system and keeps each answer 60 seconds. twinr does the same, and connects to the very address it checked.

## Documentation

- [Quick start](https://github.com/stophydotdev/twinr/blob/main/docs/guide/quick-start.md): installing, and reading a first page
- [Choosing the browser](https://github.com/stophydotdev/twinr/blob/main/docs/guide/browsers.md): which browsers, versions and systems, and the language
- [Knowing when a site blocked you](https://github.com/stophydotdev/twinr/blob/main/docs/guide/verdicts.md): the five verdicts, and what to do about each
- [Requests and responses](https://github.com/stophydotdev/twinr/blob/main/docs/guide/requests.md): headers, forms, JSON, text, redirects, streams and large uploads
- [Pages, WebSockets and the cache](https://github.com/stophydotdev/twinr/blob/main/docs/guide/pages.md): the requests a page makes, WebSockets, Chrome's cache, and watching, blocking or changing requests
- [Cookies and logins](https://github.com/stophydotdev/twinr/blob/main/docs/guide/cookies.md): saving them, and taking over from a real browser
- [Proxies](https://github.com/stophydotdev/twinr/blob/main/docs/guide/proxies.md): one per session, with its language
- [Many requests at once](https://github.com/stophydotdev/twinr/blob/main/docs/guide/many-requests.md): parallel requests, and a limit for each site
- [Addresses you do not trust](https://github.com/stophydotdev/twinr/blob/main/docs/guide/untrusted.md): private networks, redirects and large bodies
- [Crawling a site](https://github.com/stophydotdev/twinr/blob/main/docs/guide/crawling.md): scope, `robots.txt`, sitemaps, stopping and going on
- [Errors](https://github.com/stophydotdev/twinr/blob/main/docs/guide/errors.md): what can fail, timeouts and retries
- [Running on a server](https://github.com/stophydotdev/twinr/blob/main/docs/guide/servers.md): platforms, Docker, certificates, building
- [Switching](https://github.com/stophydotdev/twinr/blob/main/docs/switching.md) from reqwest or wreq
- [Benchmarks](https://github.com/stophydotdev/twinr/blob/main/docs/benchmarks.md): every number, how we measured it, where we lose and what a site can still notice
- [llms-full.txt](https://raw.githubusercontent.com/stophydotdev/twinr/main/llms-full.txt): all of it in one file, for AI tools
- The other packages: [Python](https://github.com/stophydotdev/twinr/blob/main/packages/python/README.md) and [Node.js](https://github.com/stophydotdev/twinr/blob/main/packages/node/README.md)

Tested on Linux and macOS, and on Windows. Needs Rust 1.100 or later.

## License

[MIT](https://github.com/stophydotdev/twinr/blob/main/LICENSE). The names twinr and Stophy and the logo are [trademarks](https://github.com/stophydotdev/twinr/blob/main/.github/TRADEMARK.md). Please respect the terms of the websites you visit.
