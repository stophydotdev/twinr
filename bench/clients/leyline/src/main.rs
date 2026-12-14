//! `leyline-bench page <url> <prefix>` fetches one page through leyline-http with its newest Chrome
//! on Linux, a fresh session and no retries, and writes `<prefix>.head` and `<prefix>.body` as every
//! client does for `bench/sites.py`. HTTP/3 is left out: a fresh session's first request goes over
//! HTTP/2 or HTTP/1.1 either way. The host is dialled on its IPv4 addresses only, as every other
//! client here dials it: leyline's Happy Eyeballs tries IPv6 first, and this host's IPv6 route
//! times out leyline's connects. `BENCH_PROXY`, when set, is the proxy every page goes through.

#[path = "../../local.rs"]
mod local;
#[path = "../../twinr/src/measure.rs"]
mod measure;

use std::fmt::Write as _;
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::Duration;

use leyline::{Browser, Platform, Session};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    match args.as_slice() {
        ["page", url, prefix] => runtime.block_on(page(url, prefix)),
        _ => runtime.block_on(local::local(&args)),
    }
}

fn trusting(target: &local::Target) -> Result<Session, BoxError> {
    let tls = leyline::Tls::default()
        .system_roots(false)
        .env_roots(false)
        .ca_pem(std::fs::read(&target.ca)?);
    Ok(Session::builder()
        .browser(Browser::Chrome158)
        .platform(Platform::Linux)
        .tls(tls)
        .retry(0)
        .build()?)
}

async fn fetch(session: &Session, target: &local::Target) -> bool {
    let Ok(response) = session.get(target.url.as_str()).await else {
        return false;
    };
    response.status().as_u16() == 200
        && response
            .bytes()
            .await
            .is_ok_and(|body| body.len() == target.body_bytes)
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
        .browser(Browser::Chrome158)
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
