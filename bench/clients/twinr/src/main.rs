//! `twinr-bench <scenario> ...` runs the scenarios `bench/run.py` runs for every client, which
//! [`bench_harness`] lists, through twinr's Rust API, and these. The persona is the newest bundled
//! Chrome on Linux.
//!
//! - `resolved <url> <ca.pem> <body bytes> <rounds>`: a new session's first response for `url`
//!   by a public DNS name, looking the name up per session and through one shared cache
//! - `hinted <url> <ca.pem> <body bytes> <rounds>`: for `url` answering with `critical-ch`, a new
//!   session's first response, alone and sharing a [`twinr::HintMemory`] an earlier session filled
//! - `peet`: prints what <https://tls.peet.ws/api/all> saw
//! - `page <url> <prefix>` and `judge <prefix>`: see [`sites`]

mod dns;
mod hints;
mod sites;

use bench_harness::{BoxError, Client, Target, print, scenario};
use twinr::{Browser, Os, PrivateAddresses, Roots, Session};

fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        if scenario::<Twinr>(&args).await? {
            return Ok(());
        }
        match args.as_slice() {
            ["resolved", url, ca, body, rounds] => {
                print(&dns::resolved(&Target::new(url, ca, body)?, rounds.parse()?).await?)
            }
            ["hinted", url, ca, body, rounds] => {
                print(&hints::hinted(&Target::new(url, ca, body)?, rounds.parse()?).await?)
            }
            ["peet"] => print(&peet().await?),
            ["page", url, prefix] => sites::page(url, prefix).await,
            ["judge", prefix] => print(&sites::judge(prefix)?),
            _ => Err("usage: twinr-bench run|cold|burst|idle|peet|page|judge ...".into()),
        }
    })
}

#[derive(Clone)]
struct Twinr(Session);

impl Client for Twinr {
    fn trusting(ca: Vec<u8>) -> Result<Self, BoxError> {
        Ok(Self(builder(Roots::Pem(ca)).build()?))
    }

    async fn get(&self, url: &str) -> Option<(u16, usize)> {
        let page = self.0.get(url).send().await.ok()?;
        Some((page.status, page.body.len()))
    }
}

fn builder(roots: Roots) -> twinr::SessionBuilder {
    Session::builder()
        .browser(Browser::Chrome)
        .os(Os::Linux)
        .roots(roots)
        .private_addresses(PrivateAddresses::Allow)
}

async fn peet() -> Result<String, BoxError> {
    let session = builder(Roots::System).build()?;
    let page = session.get("https://tls.peet.ws/api/all").send().await?;
    Ok(page.text().replace('\n', ""))
}
