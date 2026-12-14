//! `twinr-bench <scenario> ...` runs the scenarios `bench/run.py` runs for every client, through
//! twinr's Rust API on tokio's default multi-thread runtime, and prints one JSON line. The
//! persona is the newest bundled Chrome on Linux.
//!
//! - `run <url> <ca.pem> <body bytes> <sessions> <in flight> <warmup s> <measure s>`
//! - `cold <url> <ca.pem> <body bytes>`: one session, one request
//! - `burst <url> <ca.pem> <body bytes> <in flight>`: one new session, every request at once
//! - `idle <url> <ca.pem> <body bytes> <sessions>`: holds the sessions until stdin closes
//! - `peet`: prints what <https://tls.peet.ws/api/all> saw
//! - `page <url> <prefix>` and `judge <prefix>`: see [`sites`]

#[path = "../../local.rs"]
mod local;
mod measure;
mod sites;

use local::{Target, print};
use twinr::{Browser, Os, PrivateAddresses, Roots, Session};

pub(crate) type BoxError = Box<dyn std::error::Error + Send + Sync>;

fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        match args.as_slice() {
            ["peet"] => print(&peet().await?),
            ["page", url, prefix] => sites::page(url, prefix).await,
            ["judge", prefix] => print(&sites::judge(prefix)?),
            _ => local::local(&args).await,
        }
    })
}

fn session(roots: Roots) -> Result<Session, BoxError> {
    let session = Session::builder()
        .browser(Browser::Chrome)
        .os(Os::Linux)
        .roots(roots)
        .private_addresses(PrivateAddresses::Allow)
        .build()?;
    Ok(session)
}

fn trusting(target: &Target) -> Result<Session, BoxError> {
    session(Roots::Pem(std::fs::read(&target.ca)?))
}

async fn fetch(session: &Session, target: &Target) -> bool {
    let page = session.get(&target.url).send().await;
    matches!(page, Ok(page) if page.status == 200 && page.body.len() == target.body_bytes)
}

async fn peet() -> Result<String, BoxError> {
    let page = session(Roots::System)?
        .get("https://tls.peet.ws/api/all")
        .send()
        .await?;
    Ok(page.text().replace('\n', ""))
}
