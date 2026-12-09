//! The parent: starts the server, runs every scenario per client in alternating order, and
//! prints each metric's median and range.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use crate::BoxError;
use crate::clients::Kind;
use crate::load::SCENARIOS;
use crate::sys::spread;

struct Metric {
    scenario: &'static str,
    name: String,
    twinr: Vec<f64>,
    h2: Vec<f64>,
}

pub(crate) fn run(runs: usize, only: Option<&str>) -> Result<(), BoxError> {
    let exe = std::env::current_exe()?;
    let mut server = Command::new(&exe)
        .arg("server")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let result = run_all(&exe, &mut server, runs, only);
    drop(server.stdin.take());
    server.wait()?;
    print(&result?)
}

fn run_all(
    exe: &Path,
    server: &mut Child,
    runs: usize,
    only: Option<&str>,
) -> Result<Vec<Metric>, BoxError> {
    let mut port = String::new();
    BufReader::new(server.stdout.take().ok_or("no server stdout")?).read_line(&mut port)?;
    let port = port.trim().to_owned();
    let pid = server.id().to_string();
    let mut metrics = Vec::new();
    let chosen = SCENARIOS
        .into_iter()
        .filter(|scenario| only.is_none_or(|only| only == *scenario));
    let plan = chosen.flat_map(|scenario| {
        (0..runs).flat_map(move |run| alternating(run).map(|kind| (scenario, kind)))
    });
    for (scenario, kind) in plan {
        let line = run_one(exe, [kind.name(), scenario, &port, &pid])?;
        writeln!(
            std::io::stdout().lock(),
            "{scenario} {} {line}",
            kind.name()
        )?;
        record(&mut metrics, scenario, kind, &line)?;
    }
    Ok(metrics)
}

/// Both clients, the first one swapping each run so warm-up and drift favour neither.
const fn alternating(run: usize) -> [Kind; 2] {
    if run.is_multiple_of(2) {
        [Kind::Twinr, Kind::H2]
    } else {
        [Kind::H2, Kind::Twinr]
    }
}

fn run_one(exe: &Path, args: [&str; 4]) -> Result<String, BoxError> {
    let output = Command::new(exe).arg("client").args(args).output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("{args:?} failed: {stderr}").into());
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

fn record(
    metrics: &mut Vec<Metric>,
    scenario: &'static str,
    kind: Kind,
    line: &str,
) -> Result<(), BoxError> {
    for pair in line.split_whitespace() {
        let (name, value) = pair.split_once('=').ok_or("metric without a value")?;
        let value: f64 = value.parse()?;
        let position = metrics
            .iter()
            .position(|metric| metric.scenario == scenario && metric.name == name);
        let index = position.unwrap_or(metrics.len());
        if position.is_none() {
            metrics.push(Metric {
                scenario,
                name: name.to_owned(),
                twinr: Vec::new(),
                h2: Vec::new(),
            });
        }
        let metric = metrics.get_mut(index).ok_or("metric vanished")?;
        match kind {
            Kind::Twinr => metric.twinr.push(value),
            Kind::H2 => metric.h2.push(value),
        }
    }
    Ok(())
}

fn print(metrics: &[Metric]) -> Result<(), BoxError> {
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "\n| scenario | metric | twinr-h2 median [min-max] | h2 median [min-max] |"
    )?;
    writeln!(out, "|---|---|---|---|")?;
    for metric in metrics {
        let mut twinr = metric.twinr.clone();
        let mut h2 = metric.h2.clone();
        writeln!(
            out,
            "| {} | {} | {} | {} |",
            metric.scenario,
            metric.name,
            spread(&mut twinr),
            spread(&mut h2)
        )?;
    }
    Ok(())
}
