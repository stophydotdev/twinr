//! One binary, two BoringSSLs: twinr's, built with every symbol prefixed `TWINR_`, and wreq's
//! (`btls-sys`), unprefixed. Each client fetches the same pages; any failure exits non-zero.

use twinr::{Browser, Os, Session};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

const URLS: [&str; 2] = ["https://example.com/", "https://www.cloudflare.com/"];

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let twinr = Session::builder()
        .browser(Browser::Chrome)
        .os(Os::Linux)
        .build()?;
    let wreq = wreq::Client::builder().build()?;
    for url in URLS {
        let page = twinr.get(url).send().await?;
        println!("twinr {url} {} {:?}", page.status, page.verdict());
        let response = wreq.get(url).send().await?;
        println!("wreq  {url} {}", response.status());
    }
    Ok(())
}
