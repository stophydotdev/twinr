//! Compares twinr-h2's client with the `h2` crate's client against one `h2` server over loopback
//! TCP, plaintext h2c.
//!
//! `cargo run --release -p twinr-h2 --example bench [runs] [scenario]` starts the server as a
//! child process, then runs every scenario, or just the one named, `runs` times per client
//! (default 5), alternating which client goes first. Each run is a fresh child process, so its
//! CPU time and RSS belong to that client alone.

mod net;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use bytes::Bytes;
use net::{Conn, SMALL_BODY, Target, server};
use serde as _;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

const SCENARIOS: [&str; 4] = ["one-conn", "many-conns", "download", "idle"];
const CLIENTS: [&str; 2] = ["twinr", "h2"];
const MEASURE: Duration = Duration::from_secs(3);
const IDLE_CONNECTIONS: u32 = 1_000;
/// Linux counts process CPU time in `USER_HZ` ticks, 100 per second on x86-64 and arm64.
const MICROS_PER_TICK: f64 = 10_000.0;

fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["server"] => server(),
        ["client", kind, scenario, port, pid] => client(kind, scenario, port.parse()?, pid),
        [] => compare(5, None),
        [runs] => compare(runs.parse()?, None),
        [runs, only] => compare(runs.parse()?, Some(only)),
        _ => Err("usage: bench [runs] [scenario]".into()),
    }
}

fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder.worker_threads(4).enable_all().build()
}

/// One measured run in its own process, printing one line of `metric=value` pairs.
fn client(kind: &str, scenario: &str, port: u16, server_pid: &str) -> Result<(), BoxError> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let target: &'static Target = Box::leak(Box::new(Target {
        addr,
        authority: Bytes::from(addr.to_string()),
        server_pid: server_pid.to_owned(),
    }));
    let line = runtime()?.block_on(async move {
        match scenario {
            "one-conn" => throughput(kind, target, 1, 128).await,
            "many-conns" => throughput(kind, target, 64, 8).await,
            "download" => download(kind, target).await,
            "idle" => idle(kind, target).await,
            other => Err(format!("unknown scenario {other}").into()),
        }
    })?;
    writeln!(std::io::stdout().lock(), "{line}")?;
    Ok(())
}

/// CPU time used so far by this process and by the server, in microseconds.
fn cpu(target: &Target) -> Result<[f64; 2], BoxError> {
    let micros = |pid: &str| -> Result<f64, BoxError> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
        let (_, after_name) = stat.rsplit_once(')').ok_or("unreadable stat")?;
        let mut fields = after_name
            .split_whitespace()
            .skip(11)
            .map(str::parse::<f64>);
        let mut next = || fields.next().ok_or("short stat");
        Ok((next()?? + next()??) * MICROS_PER_TICK)
    };
    Ok([micros("self")?, micros(&target.server_pid)?])
}

async fn throughput(
    kind: &str,
    target: &'static Target,
    connections: usize,
    workers: usize,
) -> Result<String, BoxError> {
    let mut conns = Vec::with_capacity(connections);
    for _ in 0..connections {
        conns.push(Conn::open(kind, target).await?);
    }
    let start = Instant::now() + Duration::from_millis(500);
    let window = (start, start + MEASURE);
    let tasks: Vec<_> = conns
        .iter()
        .flat_map(|conn| std::iter::repeat_n(conn, workers))
        .map(|conn| tokio::spawn(worker(conn.clone(), target, window)))
        .collect();
    tokio::time::sleep_until(window.0.into()).await;
    let [client_before, server_before] = cpu(target)?;
    tokio::time::sleep_until(window.1.into()).await;
    let [client_after, server_after] = cpu(target)?;
    let (mut latencies, mut errors) = (Vec::new(), 0);
    for task in tasks {
        let (mut more, failed) = task.await?;
        latencies.append(&mut more);
        errors += failed;
    }
    latencies.sort_unstable();
    let requests = f64::from(u32::try_from(latencies.len())?);
    let percentile = |pct: usize| latencies.get(latencies.len() * pct / 100).copied();
    Ok(format!(
        "rps={:.0} p50_us={} p99_us={} client_cpu_us_per_req={:.2} server_cpu_us_per_req={:.2} \
         client_cores={:.2} errors={errors}",
        requests / MEASURE.as_secs_f64(),
        percentile(50).unwrap_or(0),
        percentile(99).unwrap_or(0),
        (client_after - client_before) / requests.max(1.0),
        (server_after - server_before) / requests.max(1.0),
        (client_after - client_before) / 1e6 / MEASURE.as_secs_f64(),
    ))
}

/// GETs `/small` in a loop, timing the requests that fall inside the measured window.
async fn worker(conn: Conn, target: &Target, (start, end): (Instant, Instant)) -> (Vec<u32>, u32) {
    let (mut latencies, mut errors) = (Vec::new(), 0);
    let mut started = Instant::now();
    while started < end {
        let result = conn.get(target, "/small").await;
        let done = Instant::now();
        let micros = u32::try_from(done.duration_since(started).as_micros()).unwrap_or(u32::MAX);
        match result {
            Ok(SMALL_BODY) if started >= start && done <= end => latencies.push(micros),
            Ok(SMALL_BODY) => {}
            Ok(_) | Err(_) => errors += 1,
        }
        started = done;
    }
    (latencies, errors)
}

async fn download(kind: &str, target: &Target) -> Result<String, BoxError> {
    let conn = Conn::open(kind, target).await?;
    let warm_up = conn.get(target, "/big/67108864").await?;
    let [client_before, server_before] = cpu(target)?;
    let started = Instant::now();
    let len = conn.get(target, "/big/1073741824").await?;
    let elapsed = started.elapsed().as_secs_f64();
    let [client_after, server_after] = cpu(target)?;
    let errors = u32::from(warm_up != 1 << 26) + u32::from(len != 1 << 30);
    Ok(format!(
        "mib_per_s={:.0} client_cpu_ms_per_gib={:.0} server_cpu_ms_per_gib={:.0} errors={errors}",
        1024.0 / elapsed,
        (client_after - client_before) / 1e3,
        (server_after - server_before) / 1e3,
    ))
}

async fn idle(kind: &str, target: &Target) -> Result<String, BoxError> {
    let first = Conn::open(kind, target).await?;
    let mut errors = u32::from(first.get(target, "/small").await? != SMALL_BODY);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let before = rss_kib()?;
    let mut conns = Vec::new();
    for _ in 0..IDLE_CONNECTIONS {
        let conn = Conn::open(kind, target).await?;
        errors += u32::from(conn.get(target, "/small").await? != SMALL_BODY);
        conns.push(conn);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let grown = f64::from(u32::try_from(rss_kib()?.saturating_sub(before))?);
    let per_conn = grown * 1024.0 / f64::from(IDLE_CONNECTIONS);
    Ok(format!("rss_bytes_per_conn={per_conn:.0} errors={errors}"))
}

fn rss_kib() -> Result<u64, BoxError> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let line = status.lines().find_map(|line| line.strip_prefix("VmRSS:"));
    Ok(line
        .ok_or("no VmRSS")?
        .trim()
        .trim_end_matches("kB")
        .trim()
        .parse()?)
}

/// Starts the server, runs every chosen scenario per client in alternating order, so warm-up
/// and drift favour neither, and prints each metric's median and range.
fn compare(runs: usize, only: Option<&str>) -> Result<(), BoxError> {
    let exe = std::env::current_exe()?;
    let mut command = Command::new(&exe);
    let mut server = command
        .arg("server")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut port = String::new();
    BufReader::new(server.stdout.take().ok_or("no server stdout")?).read_line(&mut port)?;
    let (port, pid) = (port.trim().to_owned(), server.id().to_string());
    let chosen = SCENARIOS
        .into_iter()
        .enumerate()
        .filter(|(_, name)| only.is_none_or(|only| only == *name));
    let plan = chosen.flat_map(|scenario| {
        let order = |run: usize| [run % 2, 1 - run % 2];
        (0..runs).flat_map(order).map(move |side| (scenario, side))
    });
    let mut samples: BTreeMap<(usize, String), [Vec<f64>; 2]> = BTreeMap::new();
    for ((index, scenario), side) in plan {
        let kind = CLIENTS.get(side).copied().ok_or("no such client")?;
        let output = Command::new(&exe)
            .args(["client", kind, scenario, &port, &pid])
            .output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("{kind} {scenario} failed: {stderr}").into());
        }
        let line = String::from_utf8(output.stdout)?;
        writeln!(
            std::io::stdout().lock(),
            "{scenario} {kind} {}",
            line.trim()
        )?;
        for (name, value) in line
            .split_whitespace()
            .filter_map(|pair| pair.split_once('='))
        {
            let sides = samples.entry((index, name.to_owned())).or_default();
            sides
                .get_mut(side)
                .ok_or("no such client")?
                .push(value.parse()?);
        }
    }
    drop(server.stdin.take());
    server.wait()?;
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "\n| scenario | metric | twinr-h2 median [min-max] | h2 median [min-max] |"
    )?;
    writeln!(out, "|---|---|---|---|")?;
    for ((index, name), [twinr, h2]) in &mut samples {
        let scenario = SCENARIOS.get(*index).copied().unwrap_or_default();
        writeln!(
            out,
            "| {scenario} | {name} | {} | {} |",
            spread(twinr),
            spread(h2)
        )?;
    }
    Ok(())
}

/// The median and range of samples, as `median [min-max]`.
fn spread(samples: &mut [f64]) -> String {
    samples.sort_by(f64::total_cmp);
    let at = |index: usize| samples.get(index).copied().unwrap_or(0.0);
    let (median, min, max) = (
        at(samples.len() / 2),
        at(0),
        at(samples.len().saturating_sub(1)),
    );
    let digits = if median >= 100.0 { 0 } else { 2 };
    format!("{median:.digits$} [{min:.digits$}-{max:.digits$}]")
}
