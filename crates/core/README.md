# twinr

An HTTP client for scraping whose TLS, HTTP/2 and HTTP/1.1 bytes match a real browser's, with a verdict on every response.

```toml
[dependencies]
twinr = "0.1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

```rust
use twinr::{Browser, Os, Session, Verdict};

#[tokio::main]
async fn main() -> Result<(), twinr::Error> {
    let session = Session::builder()
        .browser(Browser::Chrome)
        .os(Os::Linux)
        .version(159) // leave it out for the newest
        .locale("de-DE")
        .build()?;
    let page = session.get("https://example.com/").send().await?;
    if let Verdict::Walled { vendor, signal } = page.verdict {
        println!("blocked by {vendor:?}: {signal}");
    }
    Ok(())
}
```

- **Profiles are data.** Chrome 100 to 159 on Linux, 145 to 157 on Windows and 145 to 158 on macOS, and Firefox 115 to 162 on Linux, are bundled, one JSON file per release, and golden tests compare each with bytes captured from that release.
- **No silent differences.** If BoringSSL can't send a profile's `ClientHello` exactly, `build` fails with a typed `Gap`.
- **Verdicts.** `Ok`, `Hollow`, `Walled { vendor, signal }`, `Refused` or `Throttled { retry_after }` on every response; `twinr::verdict(status, headers, body)` judges any client's response the same way.
- **One identity per session.** A session holds one profile for life, with its cookie jar, pool, proxy (`http://`, `socks5://`, `socks5h://`) and locale, and refuses settings that contradict the profile.
- **Bounded.** Body size limits on the wire and while decoding, connect and request timeouts, a capped idle pool and strict HTTP/1.1 parsing. Hosts that resolve to private addresses are refused on every redirect hop unless `SessionBuilder::private_addresses` allows them.

| Feature | Default | Adds |
|---|---|---|
| `crawl` | off | `twinr::crawl`: scopes, `robots.txt`, sitemaps and checkpoints |

Building needs `cmake`, `curl`, `git` and a C++ compiler for BoringSSL. A crate that also uses crates.io `boring` must `[patch]` it to twinr's `vendor/boring-5.6.1` branch.

The [repository](https://github.com/stophydotdev/twinr) has the benchmarks against curl_cffi, wreq and primp, [QUALIFICATION.md](https://github.com/stophydotdev/twinr/blob/main/QUALIFICATION.md), and the Node.js and Python packages. MIT licensed.
