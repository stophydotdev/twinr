//! Repository gates: `cargo xtask ci` runs every gate, `cargo xtask repo` runs the fast ones.
//! `cargo xtask advisories` checks the BoringSSL revision and dependency tree against current advisories
//! and prints a report only when it finds something. `cargo xtask boringssl` checks the BoringSSL
//! patch boring-sys builds with is `crates/twinr-tls/boringssl`'s; `ci` runs it. `cargo xtask fuzz [seconds]` runs every fuzz
//! target, 30 seconds each by default, and `cargo xtask kani` checks every Kani proof; both need the
//! tools the fuzz job in CI installs. `cargo xtask profiles [firefox] 100..=159` captures Chrome or
//! Firefox releases into browser profiles, a dev tool that downloads each build and needs `curl`,
//! `unzip` or `tar`, and `df`. `cargo xtask capture` records one release on this machine's OS, and
//! `cargo xtask land` turns the Linux, Windows and macOS captures of a release into its profile
//! files; `.github/workflows/capture.yml` runs both. `cargo xtask subresources 155..=159` adds
//! to each profile how its browser's pages fetch and load scripts. `cargo xtask roots [commit]` writes the
//! Chrome Root Store at a Chromium commit, the recorded one by default, into `crates/twinr-tls/roots/`.

mod advisories;
mod boringssl;
mod errors;
mod hostile;
mod pr;
mod profiles;
mod repo;
mod roots;
mod scripts;

use std::io::Write;
use std::process::{Command, ExitCode};

type Problems = Vec<String>;

const CI_STEPS: &[&str] = &[
    "cargo fmt --all --check",
    "cargo fmt --manifest-path fuzz/Cargo.toml --check",
    "cargo clippy --workspace --all-targets --all-features --locked -- -D warnings",
    "cargo nextest run --workspace --all-features --locked --no-tests=pass",
    "cargo deny check",
    "cargo-machete .",
    "typos",
    "python3 xtask/llms.py --check",
    "cargo build --locked --package twinr",
    "python3 xtask/notices.py target/notices/THIRD_PARTY_NOTICES",
];

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let result = match args.next().as_deref() {
        Some("ci") => ci(),
        Some("repo") => repo::check(),
        Some("advisories") => advisories::run(),
        Some("boringssl") => boringssl::check(),
        Some("profiles") => profiles::run(&args.collect::<Vec<_>>()),
        Some("fuzz") => hostile::fuzz(args.next().as_deref()),
        Some("kani") => hostile::kani(),
        Some("capture") => profiles::capture(&args.collect::<Vec<_>>()),
        Some("land") => profiles::land(&args.collect::<Vec<_>>()),
        Some("subresources") => profiles::subresources(&args.collect::<Vec<_>>()),
        Some("roots") => roots::run(&args.collect::<Vec<_>>()),
        _ => Err(vec![
            "usage: cargo xtask ci | repo | advisories | boringssl | fuzz [seconds] | kani | profiles [firefox] <from>..=<to> | capture | land | subresources | roots [commit]"
                .to_owned(),
        ]),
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
    boringssl::check()?;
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
