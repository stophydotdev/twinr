mod fetch;
mod record;

use std::io::Write;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{fs, io};

use record::Window;

use crate::Problems;

const USAGE: &str = "usage: cargo xtask profiles <from>..=<to> (Chrome majors, 100 or later)
       cargo xtask capture <major> <directory> [--headful]
       cargo xtask land <major> <directory holding linux/, windows/, macos/ and <os>-headful/>";
const PROFILES: &str = "profiles/chrome";
const BASE: &str = "profiles/chrome/156.json";
const OS_VALUES: &str = "profiles/chrome/os.json";
const LINUX: &str = "linux";
const HEADFUL: &str = "-headful";

pub(crate) fn run(range: Option<&str>) -> Result<(), Problems> {
    crate::boringssl::prepare()?;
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

/// Captures Chrome `major` on this machine into a directory, for `land` on another.
pub(crate) fn capture(args: &[String]) -> Result<(), Problems> {
    crate::boringssl::prepare()?;
    let usage = || vec![USAGE.to_owned()];
    let (major, run, window) = match args {
        [major, run] => (major, run, Window::Headless),
        [major, run, flag] if flag == "--headful" => (major, run, Window::Headful),
        _ => return Err(usage()),
    };
    let major = major.parse().map_err(|_| usage())?;
    build_capture()?;
    record(
        major,
        &mut fetch::Sources::default(),
        window,
        Path::new(run),
    )
    .map_err(|problem| vec![format!("chrome {major}: {problem}")])
}

/// Writes the profile of Chrome `major` from its Linux captures, then each other OS's values and
/// golden capture from that OS's, and says whether each headful capture differs from headless.
pub(crate) fn land(args: &[String]) -> Result<(), Problems> {
    crate::boringssl::prepare()?;
    let [major, root] = args else {
        return Err(vec![USAGE.to_owned()]);
    };
    let fail = |problem: String| vec![format!("chrome {major}: {problem}")];
    let root = Path::new(root);
    build_capture()?;
    let linux = root.join(LINUX);
    if linux.is_dir() {
        refuse_base(major).map_err(fail)?;
        generate(major, &linux).map_err(fail)?;
    }
    let mut systems: Vec<String> = fs::read_dir(root)
        .map_err(|error| fail(format!("{}: {error}", root.display())))?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|os| os != LINUX)
        .collect();
    systems.sort();
    for os in systems {
        let captures = captures(&root.join(&os)).map_err(fail)?;
        if let Some(os) = os.strip_suffix(HEADFUL) {
            let differs = os_values(major, os, &captures, false).err();
            let verdict = differs.map_or_else(
                || "the same".to_owned(),
                |why| format!("not the same: {why}"),
            );
            say(&format!(
                "chrome {major} on {os}: headful sends {verdict} as headless"
            ));
        } else {
            os_values(major, &os, &captures, true).map_err(fail)?;
            say(&format!(
                "chrome {major}: wrote {PROFILES}/{major}.{os}.json and its capture"
            ));
        }
    }
    Ok(())
}

fn parse(range: &str) -> Option<RangeInclusive<u32>> {
    let (from, to) = range.split_once("..=").unwrap_or((range, range));
    let (from, to) = (from.parse().ok()?, to.parse().ok()?);
    (100 <= from && from <= to).then_some(from..=to)
}

fn work() -> PathBuf {
    std::env::temp_dir().join("twinr-profiles")
}

fn refuse_base(major: impl std::fmt::Display) -> Result<(), String> {
    if format!("{PROFILES}/{major}.json") == BASE {
        return Err(format!(
            "{BASE} is the base every other profile derives from; remake it by hand"
        ));
    }
    Ok(())
}

fn profile(major: u32, sources: &mut fetch::Sources) -> Result<(), String> {
    refuse_base(major)?;
    let run = work().join(major.to_string());
    let captured = fs::read_dir(&run).is_ok_and(|mut entries| entries.next().is_some());
    if captured {
        say(&format!(
            "chrome {major}: reusing the captures in {}",
            run.display()
        ));
    } else {
        record(major, sources, Window::Headless, &run)?;
    }
    generate(&major.to_string(), &run)
}

fn record(
    major: u32,
    sources: &mut fetch::Sources,
    window: Window,
    run: &Path,
) -> Result<(), String> {
    let browser = work().join("browser");
    let profile = work().join(format!("profile-{}", std::process::id()));
    let recorded = fetch::download(major, sources, &browser)
        .and_then(|chrome| record::navigate(major, (&chrome, window), run, &profile));
    for scratch in [&browser, &profile] {
        fs::remove_dir_all(scratch).ok();
    }
    if recorded.is_err() {
        fs::remove_dir_all(run).ok();
    }
    recorded
}

fn captures(run: &Path) -> Result<Vec<PathBuf>, String> {
    let mut captures: Vec<PathBuf> = fs::read_dir(run)
        .map_err(|error| format!("{}: {error}", run.display()))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    captures.sort_by_key(|path| sequence(path));
    Ok(captures)
}

fn generate(major: &str, run: &Path) -> Result<(), String> {
    let profile = format!("{PROFILES}/{major}.json");
    let golden = format!("{PROFILES}/{major}.capture.json");
    let made = Command::new(record::capture_binary())
        .args(["profile", "--base", BASE, "--os-values", OS_VALUES])
        .args(["--os", LINUX, "--out", &profile, "--golden", &golden])
        .args(captures(run)?)
        .status()
        .map_err(|error| format!("twinr-capture profile: {error}"))?;
    if made.success() {
        say(&format!("chrome {major}: wrote {profile} and {golden}"));
        Ok(())
    } else {
        Err("twinr-capture profile failed".to_owned())
    }
}

fn os_values(major: &str, os: &str, captures: &[PathBuf], write: bool) -> Result<(), String> {
    let mut command = Command::new(record::capture_binary());
    command.args([
        "os-values",
        "--profile",
        &format!("{PROFILES}/{major}.json"),
        "--os",
        os,
    ]);
    if write {
        command.args(["--out", &format!("{PROFILES}/{major}.{os}.json")]);
        command.args(["--golden", &format!("{PROFILES}/{major}.{os}.capture.json")]);
    }
    let made = command
        .args(captures)
        .output()
        .map_err(|error| format!("twinr-capture os-values: {error}"))?;
    if made.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&made.stderr).trim().to_owned())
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
