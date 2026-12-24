//! `cargo run -p twinr --example fork -- cookies.json https://example.com/` reads a page as an
//! account whose cookies a real browser exported, in the `DevTools` format of
//! `Network.getAllCookies`.
//! The fork shares the session's connections but not its cookies.
#![expect(clippy::print_stdout, reason = "an example prints what it fetched")]

use twinr::{Browser, Cookie, Os, Session};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let (Some(cookies), Some(url)) = (args.next(), args.next()) else {
        return Err("usage: fork <cookies.json> <url>".into());
    };
    let cookies: Vec<Cookie> = serde_json::from_str(&std::fs::read_to_string(cookies)?)?;
    let shared = Session::builder()
        .browser(Browser::Chrome)
        .os(Os::MacOs)
        .build()?;
    let account = shared.fork();
    account.import_cookies(cookies)?;
    let signed_in = account.get(&url).send().await?;
    let anonymous = shared.get(&url).send().await?;
    println!(
        "with cookies: {} {:?}",
        signed_in.status,
        signed_in.verdict()
    );
    println!("without: {} {:?}", anonymous.status, anonymous.verdict());
    Ok(())
}
