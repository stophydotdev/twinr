use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{BoxError, Session, fetch, trusting};
use crate::measure::{Tally, cpu_seconds, rss_kib};
use tokio::io::AsyncReadExt;
use tokio::task::JoinSet;

const SETTLE: Duration = Duration::from_millis(500);

pub(crate) struct Target {
    pub(crate) url: String,
    pub(crate) ca: String,
    pub(crate) body_bytes: usize,
}

pub(crate) async fn local(args: &[&str]) -> Result<(), BoxError> {
    match args {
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
        ["idle", url, ca, body, sessions] => idle(&target(url, ca, body)?, sessions.parse()?).await,
        _ => Err("usage: run|cold|idle|burst ...".into()),
    }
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

pub(crate) fn print(line: &str) -> Result<(), BoxError> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}")?;
    out.flush()?;
    Ok(())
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
