mod browser;
mod chrome;
mod download;
mod family;
mod firefox;
mod record;
mod subresources;
mod update;

use std::io::Write;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{fs, io};

use browser::Browser;
use record::Window;

use crate::Problems;

const USAGE: &str = "usage: cargo xtask profiles [chrome|firefox|edge|brave|opera] <from>..=<to> (Chrome 100 or later, Firefox 115 or later)
       cargo xtask capture [chrome|firefox|edge|brave|opera] <major> <directory> [--headful]
       cargo xtask land [chrome|firefox|edge|brave|opera] <major> <directory holding linux/, windows/, macos/ and <os>-headful/>
       cargo xtask subresources [chrome|edge|brave|opera] <from>..=<to>";
const LINUX: &str = "linux";
const HEADFUL: &str = "-headful";

pub(crate) fn run(args: &[String]) -> Result<(), Problems> {
    let (browser, args) = Browser::take(args);
    let majors = args
        .first()
        .and_then(|range| parse(range, browser.oldest()))
        .ok_or_else(|| vec![USAGE.to_owned()])?;
    build_capture()?;
    let mut sources = chrome::Sources::default();
    let name = browser.name();
    let problems: Problems = majors
        .filter_map(|major| {
            let made = profile(browser, major, &mut sources);
            made.err()
                .map(|problem| format!("{name} {major}: {problem}"))
        })
        .collect();
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// Captures a release on this machine into a directory, for `land` on another.
pub(crate) fn capture(args: &[String]) -> Result<(), Problems> {
    let usage = || vec![USAGE.to_owned()];
    let (browser, args) = Browser::take(args);
    let (major, run, window) = match args {
        [major, run] => (major, run, Window::Headless),
        [major, run, flag] if flag == "--headful" => (major, run, Window::Headful),
        _ => return Err(usage()),
    };
    let major = major.parse().map_err(|_| usage())?;
    build_capture()?;
    let mut sources = chrome::Sources::default();
    record((browser, major), &mut sources, window, Path::new(run))
        .map_err(|problem| vec![format!("{} {major}: {problem}", browser.name())])
}

/// Writes the profile of a release from its Linux captures, then each other OS's values and
/// golden capture from that OS's, and says whether each headful capture differs from headless.
pub(crate) fn land(args: &[String]) -> Result<(), Problems> {
    let (browser, args) = Browser::take(args);
    let [major, root] = args else {
        return Err(vec![USAGE.to_owned()]);
    };
    let name = browser.name();
    let fail = |problem: String| vec![format!("{name} {major}: {problem}")];
    let root = Path::new(root);
    build_capture()?;
    let linux = root.join(LINUX);
    if linux.is_dir() {
        refuse_base(browser, major).map_err(fail)?;
        generate(browser, major, &linux).map_err(fail)?;
    }
    let mut systems: Vec<String> = fs::read_dir(root)
        .map_err(|error| fail(format!("{}: {error}", root.display())))?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|os| os != LINUX)
        .collect();
    systems.sort();
    let profiles = browser.profiles();
    for os in systems {
        let captures = captures(&root.join(&os)).map_err(fail)?;
        if let Some(os) = os.strip_suffix(HEADFUL) {
            let differs = os_values((browser, major), os, &captures, false).err();
            let verdict = differs.map_or_else(
                || "the same".to_owned(),
                |why| format!("not the same: {why}"),
            );
            say(&format!(
                "{name} {major} on {os}: headful sends {verdict} as headless"
            ));
        } else {
            os_values((browser, major), &os, &captures, true).map_err(fail)?;
            say(&format!(
                "{name} {major}: wrote {profiles}/{major}.{os}.json and its capture"
            ));
        }
    }
    Ok(())
}

/// Adds to each release's profile how its pages fetch and load scripts, with golden captures.
pub(crate) fn subresources(args: &[String]) -> Result<(), Problems> {
    subresources::run(args)
}

fn parse(range: &str, oldest: u32) -> Option<RangeInclusive<u32>> {
    let (from, to) = range.split_once("..=").unwrap_or((range, range));
    let (from, to) = (from.parse().ok()?, to.parse().ok()?);
    (oldest <= from && from <= to).then_some(from..=to)
}

fn work() -> PathBuf {
    std::env::temp_dir().join("twinr-profiles")
}

fn refuse_base(browser: Browser, major: impl std::fmt::Display) -> Result<(), String> {
    let base = browser.base();
    if format!("{}/{major}.json", browser.profiles()) == base {
        return Err(format!(
            "{base} is the base every other profile derives from; remake it by hand"
        ));
    }
    Ok(())
}

fn profile(browser: Browser, major: u32, sources: &mut chrome::Sources) -> Result<(), String> {
    refuse_base(browser, major)?;
    let run = work().join(format!("{}-{major}", browser.name()));
    let captured = fs::read_dir(&run).is_ok_and(|mut entries| entries.next().is_some());
    if captured {
        let name = browser.name();
        say(&format!(
            "{name} {major}: reusing the captures in {}",
            run.display()
        ));
    } else {
        record((browser, major), sources, Window::Headless, &run)?;
    }
    generate(browser, &major.to_string(), &run)
}

fn record(
    (browser, major): (Browser, u32),
    sources: &mut chrome::Sources,
    window: Window,
    run: &Path,
) -> Result<(), String> {
    let unpacked = work().join("browser");
    let profile = work().join(format!("profile-{}", std::process::id()));
    let build = match browser {
        Browser::Chrome => chrome::download(major, sources, &unpacked),
        Browser::Firefox => firefox::download(major, &unpacked),
        Browser::Edge | Browser::Brave | Browser::Opera => {
            family::download(browser, major, &unpacked)
        }
    };
    let recorded =
        build.and_then(|build| record::navigate((browser, major), (&build, window), run, &profile));
    for scratch in [&unpacked, &profile] {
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

fn generate(browser: Browser, major: &str, run: &Path) -> Result<(), String> {
    let profiles = browser.profiles();
    let profile = format!("{profiles}/{major}.json");
    let golden = format!("{profiles}/{major}.capture.json");
    let os_values = format!("{profiles}/os.json");
    let made = Command::new(record::capture_binary())
        .args([
            "profile",
            "--base",
            browser.base(),
            "--browser",
            browser.name(),
            "--os-values",
            &os_values,
        ])
        .args(["--os", LINUX, "--out", &profile, "--golden", &golden])
        .args(captures(run)?)
        .status()
        .map_err(|error| format!("twinr-capture profile: {error}"))?;
    if made.success() {
        say(&format!(
            "{} {major}: wrote {profile} and {golden}",
            browser.name()
        ));
        Ok(())
    } else {
        Err("twinr-capture profile failed".to_owned())
    }
}

fn os_values(
    (browser, major): (Browser, &str),
    os: &str,
    captures: &[PathBuf],
    write: bool,
) -> Result<(), String> {
    let profiles = browser.profiles();
    let mut command = Command::new(record::capture_binary());
    let profile = format!("{profiles}/{major}.json");
    command.args(["os-values", "--profile", &profile, "--os", os]);
    if write {
        command.args(["--out", &format!("{profiles}/{major}.{os}.json")]);
        command.args(["--golden", &format!("{profiles}/{major}.{os}.capture.json")]);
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
