//! `twinr-bench <scenario> ...` runs the scenarios `bench/run.py` runs for every client, through
//! twinr's Rust API on tokio's default multi-thread runtime, and prints one JSON line. The
//! persona is the newest bundled Chrome on Linux.
//!
//! - `run <url> <ca.pem> <body bytes> <sessions> <in flight> <warmup s> <measure s>`
//! - `cold <url> <ca.pem> <body bytes>`: one session, one request
//! - `burst <url> <ca.pem> <body bytes> <in flight>`: one new session, every request at once
//! - `idle <url> <ca.pem> <body bytes> <sessions>`: holds the sessions until stdin closes
//! - `resolved <url> <ca.pem> <body bytes> <rounds>`: a new session's first response for `url`
//!   by a public DNS name, looking the name up per session and through one shared cache
//! - `hinted <url> <ca.pem> <body bytes> <rounds>`: for `url` answering with `critical-ch`, a new
//!   session's first response, alone and sharing a [`twinr::HintMemory`] an earlier session filled
//! - `peet`: prints what <https://tls.peet.ws/api/all> saw
//! - `page <url> <prefix>` and `judge <prefix>`: see [`sites`]

mod dns;
mod hints;
mod measure;
mod sites;

use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::task::JoinSet;
use twinr::{Browser, Os, PrivateAddresses, Roots, Session};

use crate::measure::{Tally, cpu_seconds, rss_kib};

pub(crate) type BoxError = Box<dyn std::error::Error + Send + Sync>;

const SETTLE: Duration = Duration::from_millis(500);

struct Target {
    url: String,
    ca: String,
    body_bytes: usize,
}

fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        match args.as_slice() {
            ["run", url, ca, body, sessions, in_flight, warmup, measure] => {
                let target = Arc::new(target(url, ca, body)?);
                let shape = (sessions.parse()?, in_flight.parse()?);
                let phases = (seconds(warmup)?, seconds(measure)?);
                print(&run(target, shape, phases).await?)
            }
            ["cold", url, ca, body] => print(&cold(&target(url, ca, body)?).await?),
            ["burst", url, ca, body, in_flight] => {
                print(&burst(Arc::new(target(url, ca, body)?), in_flight.parse()?).await?)
            }
            ["idle", url, ca, body, sessions] => {
                idle(&target(url, ca, body)?, sessions.parse()?).await
            }
            ["resolved", url, ca, body, rounds] => {
                print(&dns::resolved(&target(url, ca, body)?, rounds.parse()?).await?)
            }
            ["hinted", url, ca, body, rounds] => {
                print(&hints::hinted(&target(url, ca, body)?, rounds.parse()?).await?)
            }
            ["peet"] => print(&peet().await?),
            ["page", url, prefix] => sites::page(url, prefix).await,
            ["judge", prefix] => print(&sites::judge(prefix)?),
            _ => Err("usage: twinr-bench run|cold|idle|peet|page|judge ...".into()),
        }
    })
}

fn target(url: &str, ca: &str, body: &str) -> Result<Target, BoxError> {
    let (url, ca, body_bytes) = (url.to_owned(), ca.to_owned(), body.parse()?);
    Ok(Target {
        url,
        ca,
        body_bytes,
    })
}

fn seconds(text: &str) -> Result<Duration, BoxError> {
    Ok(Duration::try_from_secs_f64(text.parse()?)?)
}

fn print(line: &str) -> Result<(), BoxError> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}")?;
    out.flush()?;
    Ok(())
}

fn session(roots: Roots) -> Result<Session, BoxError> {
    Ok(builder(roots).build()?)
}

fn builder(roots: Roots) -> twinr::SessionBuilder {
    Session::builder()
        .browser(Browser::Chrome)
        .os(Os::Linux)
        .roots(roots)
        .private_addresses(PrivateAddresses::Allow)
}

fn trusting(target: &Target) -> Result<Session, BoxError> {
    session(Roots::Pem(std::fs::read(&target.ca)?))
}

async fn fetch(session: &Session, target: &Target) -> bool {
    let page = session.get(&target.url).send().await;
    matches!(page, Ok(page) if page.status == 200 && page.body.len() == target.body_bytes)
}

async fn run(
    target: Arc<Target>,
    (sessions, in_flight): (usize, usize),
    (warmup, measure): (Duration, Duration),
) -> Result<String, BoxError> {
    let sessions = (0..sessions)
        .map(|_| trusting(&target))
        .collect::<Result<Vec<_>, _>>()?;
    for session in &sessions {
        fetch(session, &target).await;
    }
    phase(&sessions, &target, in_flight, Instant::now() + warmup).await?;
    let (cpu, start) = (cpu_seconds()?, Instant::now());
    let tally = phase(&sessions, &target, in_flight, start + measure).await?;
    let (elapsed, cpu) = (start.elapsed(), cpu_seconds()? - cpu);
    Ok(tally.summary(elapsed, cpu))
}

async fn phase(
    sessions: &[Session],
    target: &Arc<Target>,
    in_flight: usize,
    until: Instant,
) -> Result<Tally, BoxError> {
    let mut workers = JoinSet::new();
    for session in sessions {
        for _ in 0..in_flight {
            workers.spawn(worker(session.clone(), Arc::clone(target), until));
        }
    }
    let mut tally = Tally::default();
    while let Some(done) = workers.join_next().await {
        tally.merge(done?);
    }
    Ok(tally)
}

async fn worker(session: Session, target: Arc<Target>, until: Instant) -> Tally {
    let mut tally = Tally::default();
    while Instant::now() < until {
        let start = Instant::now();
        if fetch(&session, &target).await {
            tally.latencies.push(start.elapsed());
        } else {
            tally.errors += 1;
        }
    }
    tally
}

async fn cold(target: &Target) -> Result<String, BoxError> {
    let start = Instant::now();
    let session = trusting(target)?;
    let errors = u8::from(!fetch(&session, target).await);
    let millis = start.elapsed().as_secs_f64() * 1e3;
    Ok(format!(
        "{{\"session_ms\": {millis:.3}, \"errors\": {errors}}}"
    ))
}

async fn burst(target: Arc<Target>, in_flight: usize) -> Result<String, BoxError> {
    let session = trusting(&target)?;
    let mut requests = JoinSet::new();
    for _ in 0..in_flight {
        let (session, target) = (session.clone(), Arc::clone(&target));
        requests.spawn(async move { fetch(&session, &target).await });
    }
    let mut errors = 0_u32;
    while let Some(good) = requests.join_next().await {
        errors += u32::from(!good?);
    }
    Ok(format!("{{\"errors\": {errors}}}"))
}

async fn idle(target: &Target, count: usize) -> Result<(), BoxError> {
    let mut errors = 0_u32;
    let first = trusting(target)?;
    errors += u32::from(!fetch(&first, target).await);
    tokio::time::sleep(SETTLE).await;
    let baseline = rss_kib()?;
    let mut held = Vec::with_capacity(count);
    for _ in 0..count {
        let session = trusting(target)?;
        errors += u32::from(!fetch(&session, target).await);
        held.push(session);
    }
    tokio::time::sleep(SETTLE).await;
    let loaded = rss_kib()?;
    print(&format!(
        "{{\"sessions\": {count}, \"baseline_kib\": {baseline}, \"loaded_kib\": {loaded}, \"errors\": {errors}}}"
    ))?;
    tokio::io::stdin().read_to_end(&mut Vec::new()).await?;
    drop(held);
    Ok(())
}

async fn peet() -> Result<String, BoxError> {
    let page = session(Roots::System)?
        .get("https://tls.peet.ws/api/all")
        .send()
        .await?;
    Ok(page.text().replace('\n', ""))
}
