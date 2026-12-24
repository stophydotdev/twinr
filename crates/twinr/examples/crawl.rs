//! `cargo run -p twinr --features crawl --example crawl -- https://example.com/` crawls a site as
//! Firefox on Linux, 100 pages at most, reading its sitemaps and obeying its `robots.txt`, and
//! prints each page's verdict.
#![expect(clippy::print_stdout, reason = "an example prints what it fetched")]

use twinr::crawl::{Robots, Scope};
use twinr::{Browser, Os, Session};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let seed = std::env::args().nth(1);
    let seed = seed.as_deref().unwrap_or("https://example.com/");
    let session = Session::builder()
        .browser(Browser::Firefox)
        .os(Os::Linux)
        .build()?;
    let mut crawl = session
        .crawl(seed)
        .scope(Scope::Site)
        .max_pages(100)
        .robots(Robots::Respect)
        .sitemaps(true)
        .build()?;
    while let Some(page) = crawl.next().await {
        match page {
            Ok(page) => println!("{} {:?}", page.response.url, page.response.verdict()),
            Err(error) => println!("failed: {error}"),
        }
    }
    println!("{:?}", crawl.stats());
    Ok(())
}
