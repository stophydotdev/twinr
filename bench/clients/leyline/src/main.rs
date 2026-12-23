//! `leyline-bench <scenario> ...` runs the scenarios [`bench_harness`] lists through leyline-http
//! with its newest Chrome on Linux.
//!
//! `leyline-bench page <url> <prefix>` fetches one page through leyline-http with its newest Chrome
//! on Linux, a fresh session and no retries, and writes `<prefix>.head` and `<prefix>.body` as every
//! client does for `bench/sites.py`. HTTP/3 is left out: a fresh session's first request goes over
//! HTTP/2 or HTTP/1.1 either way. The host is dialled on its IPv4 addresses only, as every other
//! client here dials it: leyline's Happy Eyeballs tries IPv6 first, and this host's IPv6 route
//! times out leyline's connects. `BENCH_PROXY`, when set, is the proxy every page goes through.

use std::fmt::Write as _;
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::Duration;

use bench_harness::{BoxError, Client, scenario};
use leyline::{Browser, Platform, Session, Tls};

fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        if scenario::<Leyline>(&args).await? {
            return Ok(());
        }
        let ["page", url, prefix] = args.as_slice() else {
            return Err("usage: leyline-bench run|cold|burst|idle|page ...".into());
        };
        page(url, prefix).await
    })
}

#[derive(Clone)]
struct Leyline(Session);

impl Client for Leyline {
    fn trusting(ca: Vec<u8>) -> Result<Self, BoxError> {
        let tls = Tls::new().env_roots(false).system_roots(false).ca_pem(ca);
        let builder = Session::builder().tls(tls);
        let builder = builder.browser(Browser::Chrome159);
        Ok(Self(builder.platform(Platform::Linux).build()?))
    }

    async fn get(&self, url: &str) -> Option<(u16, usize)> {
        let page = self.0.get(url).await.ok()?;
        let status = page.status().as_u16();
        Some((status, page.bytes().await.ok()?.len()))
    }
}

async fn page(url: &str, prefix: &str) -> Result<(), BoxError> {
    let mut builder = Session::builder();
    if let Ok(proxy) = std::env::var("BENCH_PROXY") {
        builder = builder.proxy(proxy);
    } else {
        let host = url.split('/').nth(2).ok_or("no host in the url")?;
        let ipv4: Vec<SocketAddr> = (host, 443)
            .to_socket_addrs()?
            .filter(SocketAddr::is_ipv4)
            .collect();
        builder = builder.resolve(host, ipv4);
    }
    let session = builder
        .browser(Browser::Chrome159)
        .platform(Platform::Linux)
        .timeout(Duration::from_secs(30))
        .retry(0)
        .build()?;
    let response = session.get(url).await?;
    let mut head = format!("{} {}\n", response.status().as_u16(), response.url());
    for (name, value) in response.headers() {
        writeln!(
            head,
            "{name}: {}",
            String::from_utf8_lossy(value.as_bytes())
        )?;
    }
    std::fs::write(format!("{prefix}.head"), head)?;
    std::fs::write(format!("{prefix}.body"), response.bytes().await?)?;
    Ok(())
}
