//! The two scenarios `bench/sites.py` runs through twinr's Rust API: `page` fetches a site's home
//! page with a fresh session and no retries, `judge` applies [`twinr::verdict`] to what any client
//! wrote, so every client is scored by the same rules. `BENCH_PROXY`, when set, is the proxy every
//! page goes through.

use std::fmt::Write as _;
use std::time::Duration;

use bench_harness::BoxError;
use twinr::{Browser, Field, Os, Session, Verdict, verdict};

const TIMEOUT: Duration = Duration::from_secs(30);
const PROXY: &str = "BENCH_PROXY";

/// Writes `<prefix>.head`, the status and final URL then one `name: value` line per header, and
/// `<prefix>.body`, the decoded body.
pub(crate) async fn page(url: &str, prefix: &str) -> Result<(), BoxError> {
    let mut builder = Session::builder()
        .browser(Browser::Chrome)
        .os(Os::Linux)
        .retries(0)
        .timeout(TIMEOUT);
    if let Ok(proxy) = std::env::var(PROXY) {
        builder = builder.proxy(proxy);
    }
    let session = builder.build()?;
    let page = session.get(url).send().await?;
    let mut head = format!("{} {}\n", page.status, page.url);
    for field in &page.headers {
        let name = String::from_utf8_lossy(&field.name);
        let value = String::from_utf8_lossy(&field.value);
        writeln!(head, "{}: {value}", name.to_lowercase())?;
    }
    std::fs::write(format!("{prefix}.head"), head)?;
    std::fs::write(format!("{prefix}.body"), &page.body)?;
    Ok(())
}

/// The verdict on the page `page` or another client wrote at `prefix`, as `<kind> [vendor signal]`.
pub(crate) fn judge(prefix: &str) -> Result<String, BoxError> {
    let head = std::fs::read_to_string(format!("{prefix}.head"))?;
    let body = std::fs::read(format!("{prefix}.body"))?;
    let mut lines = head.lines();
    let first = lines.next().ok_or("empty head")?;
    let status = first.split(' ').next().unwrap_or_default().parse()?;
    let headers: Vec<Field> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| Field::new(name.to_owned(), value.trim_start().to_owned()))
        .collect();
    Ok(match verdict(status, &headers, &body) {
        Verdict::Walled { vendor, signal } => format!("walled {vendor:?} {signal}"),
        Verdict::Throttled { .. } => "throttled".to_owned(),
        Verdict::Refused => "refused".to_owned(),
        Verdict::Hollow => "hollow".to_owned(),
        Verdict::Ok => "ok".to_owned(),
    })
}
