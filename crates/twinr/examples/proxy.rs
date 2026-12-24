//! `TWINR_PROXY='http://user-NAME-session-{id}:PASSWORD@gate.example.com:7000' cargo run -p twinr
//! --example proxy` reads two pages through one sticky proxy exit.
//!
//! A sticky proxy keeps one exit while the username carries the same session id, so one twinr
//! session maps to one id. After a block, build a new session with a new id.
#![expect(clippy::print_stdout, reason = "an example prints what it fetched")]

use std::time::{SystemTime, UNIX_EPOCH};

use twinr::{Browser, Os, Session};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let template = std::env::var("TWINR_PROXY")?;
    let sticky = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    let proxy = template.replace("{id}", &sticky.to_string());
    let session = Session::builder()
        .browser(Browser::Chrome)
        .os(Os::Windows)
        .locale("de-DE")
        .proxy(proxy)
        .build()?;
    for url in ["https://api.ipify.org/", "https://api.ipify.org/"] {
        let page = session.get(url).send().await?;
        println!(
            "{} {:?}: exit {}",
            page.status,
            page.verdict(),
            page.text().trim()
        );
    }
    Ok(())
}
