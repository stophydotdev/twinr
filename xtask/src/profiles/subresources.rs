use std::fs;
use std::process::Command;

use super::browser::Browser;
use super::{USAGE, build_capture, chrome, family, parse, record, say, work};
use crate::Problems;

/// Captures what a page of each release fetches and loads on this machine, and writes it into the
/// profile the release already has, whose navigation it leaves as it is.
pub(super) fn run(args: &[String]) -> Result<(), Problems> {
    let (browser, args) = Browser::take(args);
    let range = args.first();
    let majors = range
        .and_then(|range| parse(range, browser.oldest()))
        .filter(|_| browser.is_chromium())
        .ok_or_else(|| vec![USAGE.to_owned()])?;
    build_capture()?;
    let mut sources = chrome::Sources::default();
    let name = browser.name();
    let problems: Problems = majors
        .filter_map(|major| add(browser, major, &mut sources).err())
        .map(|problem| format!("{name}: {problem}"))
        .collect();
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

fn add(browser: Browser, major: u32, sources: &mut chrome::Sources) -> Result<(), String> {
    let run = work().join(format!("{}-{major}-subresources", browser.name()));
    let unpacked = work().join("browser");
    let scratch = work().join(format!("profile-{}", std::process::id()));
    fs::remove_dir_all(&run).ok();
    let build = if browser == Browser::Chrome {
        chrome::download(major, sources, &unpacked)
    } else {
        family::download(browser, major, &unpacked)
    };
    let recorded =
        build.and_then(|build| record::subresources((browser, major), &build, &run, &scratch));
    for used in [&unpacked, &scratch] {
        fs::remove_dir_all(used).ok();
    }
    recorded?;
    let golden = format!("{}/{major}", browser.profiles());
    let profile = format!("{golden}.json");
    let made = Command::new(record::capture_binary())
        .args(["subresources", "--profile", &profile, "--golden", &golden])
        .arg(&run)
        .status()
        .map_err(|error| format!("twinr-capture subresources: {error}"))?;
    if !made.success() {
        return Err(format!("{major}: twinr-capture subresources failed"));
    }
    say(&format!(
        "{} {major}: wrote its subresources",
        browser.name()
    ));
    Ok(())
}
