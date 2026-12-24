# twinr

The HTTP client that looks like a real browser, down to the bytes.

[![crates.io](https://img.shields.io/crates/v/twinr.svg)](https://crates.io/crates/twinr) [![docs.rs](https://img.shields.io/docsrs/twinr)](https://docs.rs/twinr) [![MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/stophydotdev/twinr/blob/main/LICENSE)

```toml
[dependencies]
twinr = "0.2"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

```rust
use std::time::Duration;
use twinr::{Browser, Os, Session, Verdict};

#[tokio::main]
async fn main() -> Result<(), twinr::Error> {
    let session = Session::builder()
        .browser(Browser::Chrome)
        .os(Os::Linux)
        .proxy("socks5h://user:pass@de.proxy.example:1080")
        .build()?;
    let page = session
        .get("https://example.com/")
        .header_timeout(Duration::from_secs(4))
        .send()
        .await?;
    if let Verdict::Walled { vendor, signal } = page.verdict() {
        println!("blocked by {vendor:?}: {signal}");
    }
    Ok(())
}
```

- **Profiles are data.** Chrome 155 to 159, Edge 159, Brave 159, Opera 142 and Firefox 160 to 162 on Linux, Chrome 155 to 157 on Windows, Chrome 155 to 158 and Safari 27 on macOS, and Safari 27 on iOS, one JSON file per release in `profiles/`, golden-tested against bytes captured from that release.
- **No silent differences.** If BoringSSL can't send a profile's `ClientHello` exactly, `build` fails with a typed `Gap`.
- **Verdicts.** `Ok`, `Hollow`, `Walled { vendor, signal }`, `Refused` or `Throttled { retry_after }` from `Response::verdict`, which reads the page only when called; `twinr::verdict` judges any client's response the same way.
- **Cookie handoff.** `SessionBuilder::user_agent` picks the profile a real browser's `User-Agent` names, so cookies it earned keep working.
- **Built for scrapers.** Per-request `timeout`, `header_timeout` and `max_body_size`; a `BodyBudget` shared across sessions; a `Limiter` that learns each site's limit; `HintMemory`; a shared DNS `Resolver`; and `Response::attempts` with protocol, connection reuse, time to headers and wire bytes for every try.
- **Links next to other TLS stacks.** twinr's BoringSSL is built with every symbol prefixed, so one binary can also link `boring` or `wreq`.
- **Bounded.** Body limits on the wire and decoded, timeouts, a capped pool, strict HTTP/1.1 parsing, and private addresses refused on every redirect hop.

Some parts twinr keeps instead of a common crate, because the crate would change what twinr does:

- **Cookie jar.** `cookie_store` has no `Priority` attribute and no Chrome eviction (per-site and per-jar limits, emptied in priority rounds), which `import_cookies` and `export_cookies` keep.
- **HTTP/1.1 response parser.** `httparse` accepts a head with bare `LF` line endings, which twinr refuses along with obs-folds, bare `CR`, `NUL` and heads past Chrome's 256 KiB.
- **Resolver.** Chrome on Linux asks `getaddrinfo`, which reports no TTL, and keeps each answer 60 seconds; twinr does the same. `hickory-resolver` would resolve without the system's `nsswitch`, and the answer that passes the private-address check is the address twinr connects to, through a proxy too.

| Feature | Default | Adds |
|---|---|---|
| `crawl` | off | `twinr::crawl`: scopes, `robots.txt`, sitemaps and checkpoints |

Building needs a C++ compiler and libclang for BoringSSL, no CMake; set `BORING_BSSL_PATH` to reuse one built with `BORING_BSSL_INSTALL_DIR`. [`examples/`](https://github.com/stophydotdev/twinr/tree/main/crates/twinr/examples) has a GET with its verdict, a sticky proxy session, a fork with imported cookies and a crawl. The [repository](https://github.com/stophydotdev/twinr) has the Node.js and Python packages and the benchmarks. MIT licensed.
