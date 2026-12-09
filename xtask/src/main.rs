//! Repository gates: `cargo xtask ci` runs every gate, `cargo xtask repo` runs the fast ones.

mod pr;
mod repo;

use std::io::Write;
use std::process::{Command, ExitCode};

type Problems = Vec<String>;

const CI_STEPS: &[&str] = &[
    "cargo fmt --all --check",
    "cargo clippy --workspace --all-targets --all-features --locked -- -D warnings",
    "cargo nextest run --workspace --locked --no-tests=pass",
    "cargo deny check",
    "cargo-machete .",
    "typos",
    "cargo build --locked --package twinr",
];

fn main() -> ExitCode {
    let result = match std::env::args().nth(1).as_deref() {
        Some("ci") => ci(),
        Some("repo") => repo::check(),
        _ => Err(vec!["usage: cargo xtask ci | repo".to_owned()]),
    };
    let Err(problems) = result else {
        return ExitCode::SUCCESS;
    };
    let mut stderr = std::io::stderr().lock();
    for problem in problems {
        if writeln!(stderr, "{problem}").is_err() {
            break;
        }
    }
    ExitCode::FAILURE
}

fn ci() -> Result<(), Problems> {
    repo::check()?;
    pr::check()?;
    for step in CI_STEPS {
        let mut words = step.split_whitespace();
        let program = words.next().unwrap_or_default();
        let status = Command::new(program)
            .args(words)
            .status()
            .map_err(|error| vec![format!("{program}: {error}")])?;
        if !status.success() {
            return Err(vec![format!("failed: {step}")]);
        }
    }
    Ok(())
}
