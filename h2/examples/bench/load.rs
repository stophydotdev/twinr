//! One measured run in its own process: `client <twinr|h2> <scenario> <port> <server pid>`.
//! It prints one line of `metric=value` pairs for the parent to collect.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::BoxError;
use crate::clients::{Conn, Kind, Target};
use crate::server::SMALL_BODY;
use crate::sys::{self, Cpu};

const WARM_UP: Duration = Duration::from_millis(500);
const MEASURE: Duration = Duration::from_secs(3);
const DOWNLOAD: usize = 1 << 30;
const IDLE_CONNECTIONS: u32 = 1_000;

pub(crate) const SCENARIOS: [&str; 4] = ["one-conn", "many-conns", "download", "idle"];

pub(crate) fn run(args: &[String]) -> Result<(), BoxError> {
    let [kind, scenario, port, server_pid] = args else {
        return Err("usage: client <twinr|h2> <scenario> <port> <server pid>".into());
    };
    let kind = Kind::parse(kind)?;
    let addr = SocketAddr::from(([127, 0, 0, 1], port.parse()?));
    let target = Arc::new(Target::new(addr, server_pid.parse()?));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;
    let line = runtime.block_on(async move {
        match scenario.as_str() {
            "one-conn" => throughput(kind, target, 1, 128).await,
            "many-conns" => throughput(kind, target, 64, 8).await,
            "download" => download(kind, &target).await,
            "idle" => idle(kind, &target).await,
            other => Err(format!("unknown scenario {other}").into()),
        }
    })?;
    writeln!(std::io::stdout().lock(), "{line}")?;
    Ok(())
}

#[derive(Clone, Copy)]
struct Window {
    start: Instant,
    end: Instant,
}

#[derive(Default)]
struct Tally {
    latencies: Vec<u32>,
    errors: u32,
}

async fn throughput(
    kind: Kind,
    target: Arc<Target>,
    connections: usize,
    workers: usize,
) -> Result<String, BoxError> {
    let mut conns = Vec::with_capacity(connections);
    for _ in 0..connections {
        conns.push(Conn::open(kind, &target).await?);
    }
    let start = Instant::now() + WARM_UP;
    let window = Window {
        start,
        end: start + MEASURE,
    };
    let tasks: Vec<_> = conns
        .iter()
        .flat_map(|conn| std::iter::repeat_n(conn, workers))
        .map(|conn| tokio::spawn(worker(conn.clone(), Arc::clone(&target), window)))
        .collect();
    tokio::time::sleep_until(window.start.into()).await;
    let before = Cpu::now(target.server_pid)?;
    tokio::time::sleep_until(window.end.into()).await;
    let cpu = Cpu::now(target.server_pid)?.since(before);
    let mut all = Tally::default();
    for task in tasks {
        let tally = task.await?;
        all.latencies.extend(tally.latencies);
        all.errors += tally.errors;
    }
    all.latencies.sort_unstable();
    let requests = u32::try_from(all.latencies.len())?;
    let per_request = |micros: f64| micros / f64::from(requests.max(1));
    Ok(format!(
        "rps={:.0} p50_us={} p99_us={} client_cpu_us_per_req={:.2} server_cpu_us_per_req={:.2} \
         client_cores={:.2} errors={}",
        f64::from(requests) / MEASURE.as_secs_f64(),
        sys::percentile(&all.latencies, 50),
        sys::percentile(&all.latencies, 99),
        per_request(cpu.client_micros),
        per_request(cpu.server_micros),
        cpu.client_micros / 1e6 / MEASURE.as_secs_f64(),
        all.errors,
    ))
}

async fn worker(conn: Conn, target: Arc<Target>, window: Window) -> Tally {
    let mut tally = Tally::default();
    loop {
        let started = Instant::now();
        if started >= window.end {
            return tally;
        }
        let result = conn.get(&target, "/small").await;
        let done = Instant::now();
        match result {
            Ok(SMALL_BODY) if started >= window.start && done <= window.end => {
                let micros = done.duration_since(started).as_micros();
                tally
                    .latencies
                    .push(u32::try_from(micros).unwrap_or(u32::MAX));
            }
            Ok(SMALL_BODY) => {}
            Ok(_) | Err(_) => tally.errors += 1,
        }
    }
}

async fn download(kind: Kind, target: &Target) -> Result<String, BoxError> {
    let conn = Conn::open(kind, target).await?;
    let warm_up = conn.get(target, "/big/67108864").await?;
    let before = Cpu::now(target.server_pid)?;
    let started = Instant::now();
    let len = conn.get(target, "/big/1073741824").await?;
    let elapsed = started.elapsed().as_secs_f64();
    let cpu = Cpu::now(target.server_pid)?.since(before);
    let errors = u32::from(warm_up != 1 << 26) + u32::from(len != DOWNLOAD);
    Ok(format!(
        "mib_per_s={:.0} client_cpu_ms_per_gib={:.0} server_cpu_ms_per_gib={:.0} errors={errors}",
        1024.0 / elapsed,
        cpu.client_micros / 1e3,
        cpu.server_micros / 1e3,
    ))
}

async fn idle(kind: Kind, target: &Target) -> Result<String, BoxError> {
    let first = Conn::open(kind, target).await?;
    let mut errors = u32::from(first.get(target, "/small").await? != SMALL_BODY);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let before = sys::rss_kib()?;
    let mut conns = Vec::new();
    for _ in 0..IDLE_CONNECTIONS {
        let conn = Conn::open(kind, target).await?;
        errors += u32::from(conn.get(target, "/small").await? != SMALL_BODY);
        conns.push(conn);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let after = sys::rss_kib()?;
    let grown = u32::try_from(after.saturating_sub(before))?;
    Ok(format!(
        "rss_bytes_per_conn={:.0} errors={errors}",
        f64::from(grown) * 1024.0 / f64::from(IDLE_CONNECTIONS)
    ))
}
