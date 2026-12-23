//! The scenarios `bench/run.py` runs for every client, for one in Rust, on tokio's default
//! multi-thread runtime. Each prints one JSON line.
//!
//! - `run <url> <ca.pem> <body bytes> <sessions> <in flight> <warmup s> <measure s>`
//! - `cold <url> <ca.pem> <body bytes>`: one session, one request
//! - `burst <url> <ca.pem> <body bytes> <in flight>`: one new session, every request at once
//! - `idle <url> <ca.pem> <body bytes> <sessions>`: holds the sessions until stdin closes

mod measure;

use std::future::Future;
use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::task::JoinSet;

use crate::measure::{Tally, cpu_seconds, rss_kib};

/// Any error a benchmark client ends with.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

const SETTLE: Duration = Duration::from_millis(500);

/// One session of the client measured.
pub trait Client: Clone + Send + Sync + 'static {
    /// A session with the client's newest Chrome that trusts the PEM bundle `ca`.
    ///
    /// # Errors
    ///
    /// The client refused the settings.
    fn trusting(ca: Vec<u8>) -> Result<Self, BoxError>;

    /// The status and body length `url` answered with, if it answered.
    fn get(&self, url: &str) -> impl Future<Output = Option<(u16, usize)>> + Send;
}

/// The page every client fetches, the certificate to trust and the length to expect.
#[derive(Debug)]
pub struct Target {
    /// The page.
    pub url: String,
    /// The path of a PEM file.
    pub ca: String,
    /// The page's exact length.
    pub body_bytes: usize,
}

impl Target {
    /// Reads the three arguments every scenario starts with.
    ///
    /// # Errors
    ///
    /// `body` is not a number.
    pub fn new(url: &str, ca: &str, body: &str) -> Result<Self, BoxError> {
        let (url, ca, body_bytes) = (url.to_owned(), ca.to_owned(), body.parse()?);
        Ok(Self {
            url,
            ca,
            body_bytes,
        })
    }
}

/// Runs the scenario `args` name through `C`; false when they name none of these.
///
/// # Errors
///
/// An argument is unreadable or the client could not be built.
pub async fn scenario<C: Client>(args: &[&str]) -> Result<bool, BoxError> {
    match args {
        ["run", url, ca, body, sessions, in_flight, warmup, measure] => {
            let target = Arc::new(Target::new(url, ca, body)?);
            let shape = (sessions.parse()?, in_flight.parse()?);
            let phases = (seconds(warmup)?, seconds(measure)?);
            print(&run::<C>(target, shape, phases).await?)?;
        }
        ["cold", url, ca, body] => print(&cold::<C>(&Target::new(url, ca, body)?).await?)?,
        ["burst", url, ca, body, in_flight] => {
            let target = Arc::new(Target::new(url, ca, body)?);
            print(&burst::<C>(target, in_flight.parse()?).await?)?;
        }
        ["idle", url, ca, body, sessions] => {
            idle::<C>(&Target::new(url, ca, body)?, sessions.parse()?).await?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// Prints `line` and flushes it, for `bench/run.py` waits for it.
///
/// # Errors
///
/// Standard output is closed.
pub fn print(line: &str) -> Result<(), BoxError> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}")?;
    out.flush()?;
    Ok(())
}

fn seconds(text: &str) -> Result<Duration, BoxError> {
    Ok(Duration::try_from_secs_f64(text.parse()?)?)
}

fn session<C: Client>(target: &Target) -> Result<C, BoxError> {
    C::trusting(std::fs::read(&target.ca)?)
}

async fn fetch<C: Client>(session: &C, target: &Target) -> bool {
    session.get(&target.url).await == Some((200, target.body_bytes))
}

async fn run<C: Client>(
    target: Arc<Target>,
    (sessions, in_flight): (usize, usize),
    (warmup, measure): (Duration, Duration),
) -> Result<String, BoxError> {
    let sessions = (0..sessions)
        .map(|_| session::<C>(&target))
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

async fn phase<C: Client>(
    sessions: &[C],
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

async fn worker<C: Client>(session: C, target: Arc<Target>, until: Instant) -> Tally {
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

async fn cold<C: Client>(target: &Target) -> Result<String, BoxError> {
    let start = Instant::now();
    let session = session::<C>(target)?;
    let errors = u8::from(!fetch(&session, target).await);
    let millis = start.elapsed().as_secs_f64() * 1e3;
    Ok(format!(
        "{{\"session_ms\": {millis:.3}, \"errors\": {errors}}}"
    ))
}

async fn burst<C: Client>(target: Arc<Target>, in_flight: usize) -> Result<String, BoxError> {
    let session = session::<C>(&target)?;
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

async fn idle<C: Client>(target: &Target, count: usize) -> Result<(), BoxError> {
    let mut errors = 0_u32;
    let first = session::<C>(target)?;
    errors += u32::from(!fetch(&first, target).await);
    tokio::time::sleep(SETTLE).await;
    let baseline = rss_kib()?;
    let mut held = Vec::with_capacity(count);
    for _ in 0..count {
        let session = session::<C>(target)?;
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
