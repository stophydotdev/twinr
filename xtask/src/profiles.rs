mod fetch;
mod record;

use std::io::Write;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{fs, io};

use crate::Problems;

const USAGE: &str = "usage: cargo xtask profiles <from>..=<to> (Chrome majors, 100 or later)";
const WORK: &str = "/tmp/twinr-profiles";
const PROFILES: &str = "profiles/chrome";
const BASE: &str = "profiles/chrome/156.json";
const OS_VALUES: &str = "profiles/chrome/os.json";
const OS: &str = "linux";

pub(crate) fn run(range: Option<&str>) -> Result<(), Problems> {
    let majors = range
        .and_then(parse)
        .ok_or_else(|| vec![USAGE.to_owned()])?;
    build_capture()?;
    let mut sources = fetch::Sources::default();
    let problems: Problems = majors
        .filter_map(|major| {
            let made = profile(major, &mut sources);
            made.err()
                .map(|problem| format!("chrome {major}: {problem}"))
        })
        .collect();
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

fn parse(range: &str) -> Option<RangeInclusive<u32>> {
    let (from, to) = range.split_once("..=").unwrap_or((range, range));
    let (from, to) = (from.parse().ok()?, to.parse().ok()?);
    (100 <= from && from <= to).then_some(from..=to)
}

fn profile(major: u32, sources: &mut fetch::Sources) -> Result<(), String> {
    if format!("{PROFILES}/{major}.json") == BASE {
        return Err(format!(
            "{BASE} is the base every other profile derives from; remake it by hand"
        ));
    }
    let run = Path::new(WORK).join(major.to_string());
    let captured = fs::read_dir(&run).is_ok_and(|mut entries| entries.next().is_some());
    if captured {
        say(&format!(
            "chrome {major}: reusing the captures in {}",
            run.display()
        ));
    } else {
        let browser = Path::new(WORK).join("browser");
        let profile = Path::new(WORK).join("profile");
        let recorded = fetch::download(major, sources, &browser)
            .and_then(|chrome| record::navigate(major, &chrome, &run, &profile));
        for scratch in [&browser, &profile] {
            fs::remove_dir_all(scratch).ok();
        }
        if recorded.is_err() {
            fs::remove_dir_all(&run).ok();
        }
        recorded?;
    }
    generate(major, &run)
}

fn generate(major: u32, run: &Path) -> Result<(), String> {
    let mut captures: Vec<PathBuf> = fs::read_dir(run)
        .map_err(|error| format!("{}: {error}", run.display()))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    captures.sort_by_key(|path| sequence(path));
    let profile = format!("{PROFILES}/{major}.json");
    let golden = format!("{PROFILES}/{major}.capture.json");
    let made = Command::new(record::capture_binary())
        .args([
            "profile",
            "--base",
            BASE,
            "--os-values",
            OS_VALUES,
            "--os",
            OS,
        ])
        .args(["--out", &profile, "--golden", &golden])
        .args(&captures)
        .status()
        .map_err(|error| format!("twinr-capture profile: {error}"))?;
    if made.success() {
        say(&format!("chrome {major}: wrote {profile} and {golden}"));
        Ok(())
    } else {
        Err("twinr-capture profile failed".to_owned())
    }
}

fn sequence(path: &Path) -> Option<u32> {
    let stem = path.file_stem()?.to_str()?;
    stem.rsplit('-').next()?.parse().ok()
}

fn build_capture() -> Result<(), Problems> {
    let built = Command::new("cargo")
        .args(["build", "--quiet", "--locked", "--package", "twinr-capture"])
        .status()
        .map_err(|error| vec![format!("cargo build: {error}")])?;
    if built.success() {
        Ok(())
    } else {
        Err(vec![
            "cargo build --package twinr-capture failed".to_owned(),
        ])
    }
}

fn say(line: &str) {
    writeln!(io::stdout().lock(), "{line}").ok();
}
