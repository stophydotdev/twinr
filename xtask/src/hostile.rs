use std::fs;
use std::io::Write;
use std::process::Command;

use crate::Problems;

/// cargo-fuzz needs a nightly; this one is pinned so CI and local runs build the same targets.
const NIGHTLY: &str = "+nightly-2026-12-10";
const DEFAULT_SECONDS: u32 = 30;
const PROVEN_PACKAGES: &[&str] = &["twinr-h2"];

/// Runs every target in `fuzz/` for `seconds` each, debug assertions on, from its checked-in
/// seeds plus whatever earlier runs added to `fuzz/corpus/`. A crash lands in `fuzz/artifacts/`.
pub(crate) fn fuzz(seconds: Option<&str>) -> Result<(), Problems> {
    let seconds = seconds.map_or(Ok(DEFAULT_SECONDS), str::parse);
    let seconds = seconds.map_err(|_| vec!["usage: cargo xtask fuzz [seconds]".to_owned()])?;
    let listed = Command::new("cargo")
        .args([NIGHTLY, "fuzz", "list", "--fuzz-dir", "fuzz"])
        .output()
        .map_err(|error| vec![format!("cargo fuzz list: {error}")])?;
    if !listed.status.success() {
        return Err(vec![String::from_utf8_lossy(&listed.stderr).into_owned()]);
    }
    let listed = String::from_utf8_lossy(&listed.stdout).into_owned();
    let mut summary = Vec::new();
    for target in listed.split_whitespace() {
        let corpus = format!("fuzz/corpus/{target}");
        fs::create_dir_all(&corpus).map_err(|error| vec![format!("{corpus}: {error}")])?;
        let seeds = format!("fuzz/seeds/{target}");
        let time = format!("-max_total_time={seconds}");
        let run = Command::new("cargo")
            .args([
                NIGHTLY,
                "fuzz",
                "run",
                "--fuzz-dir",
                "fuzz",
                "--debug-assertions",
            ])
            .args([target, &corpus, &seeds, "--", &time, "-timeout=10"])
            .output()
            .map_err(|error| vec![format!("cargo fuzz run {target}: {error}")])?;
        let log = String::from_utf8_lossy(&run.stderr);
        let done = log.lines().rfind(|line| line.starts_with("Done "));
        summary.push(format!("{target}: {}", done.unwrap_or("no summary")));
        if !run.status.success() {
            let lines: Vec<&str> = log.lines().collect();
            let tail = lines.get(lines.len().saturating_sub(60)..);
            summary.push(format!(
                "{target} failed:\n{}",
                tail.unwrap_or_default().join("\n")
            ));
            return Err(summary);
        }
    }
    report(&summary)
}

/// Checks every Kani harness: the `#[cfg(kani)]` proofs next to the code they bound.
pub(crate) fn kani() -> Result<(), Problems> {
    for package in PROVEN_PACKAGES {
        let status = Command::new("cargo")
            .args(["kani", "--package", package])
            .status();
        if !status.is_ok_and(|status| status.success()) {
            return Err(vec![format!("cargo kani --package {package} failed")]);
        }
    }
    Ok(())
}

fn report(lines: &[String]) -> Result<(), Problems> {
    let mut stdout = std::io::stdout().lock();
    for line in lines {
        writeln!(stdout, "{line}").map_err(|error| vec![error.to_string()])?;
    }
    Ok(())
}
