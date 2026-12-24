//! `cargo run -p twinr --example get -- https://example.com/` fetches a page as Chrome on Linux
//! and prints its verdict: the page, or the bot wall that answered instead.
#![expect(clippy::print_stdout, reason = "an example prints what it fetched")]

use twinr::{Browser, Os, Session, Verdict};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::args().nth(1);
    let url = url.as_deref().unwrap_or("https://example.com/");
    let session = Session::builder()
        .browser(Browser::Chrome)
        .os(Os::Linux)
        .build()?;
    let page = session.get(url).send().await?;
    match page.verdict() {
        Verdict::Ok => println!("{} ok: {} characters", page.status, page.text().len()),
        Verdict::Walled { vendor, signal } => println!("walled by {vendor:?} ({signal})"),
        other @ (Verdict::Hollow | Verdict::Refused | Verdict::Throttled { .. }) => {
            println!("{} {other:?}", page.status);
        }
    }
    Ok(())
}
