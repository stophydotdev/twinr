use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

use serde_json::Value;

use super::say;

const KNOWN_GOOD: &str =
    "https://googlechromelabs.github.io/chrome-for-testing/known-good-versions-with-downloads.json";
const MILESTONES: &str =
    "https://chromiumdash.appspot.com/fetch_milestones?only_branched=true&num=1000";
const SNAPSHOT_LIST: &str = "https://www.googleapis.com/storage/v1/b/chromium-browser-snapshots/o?delimiter=/&fields=prefixes&prefix=Linux_x64/";
const SNAPSHOT_ZIP: &str =
    "https://commondatastorage.googleapis.com/chromium-browser-snapshots/Linux_x64";
const FIRST_FOR_TESTING: u32 = 113;
const SNAPSHOTS_TRIED: usize = 8;
const HUNDREDS_SEARCHED: u64 = 4;
const MIN_FREE_BYTES: u64 = 600 << 20;
const SPACE_CHECKS: usize = 24;
const SPACE_WAIT: Duration = Duration::from_secs(5);

/// A browser build unpacked on this machine.
pub(super) struct Build {
    pub(super) binary: PathBuf,
    /// The build as `--version` prints it, for systems where the browser prints nothing.
    pub(super) label: String,
    /// Where the capture server writes the authority the build trusts, for a browser with no
    /// switch to ignore certificate errors.
    pub(super) ca: Option<PathBuf>,
}

struct Host {
    platform: &'static str,
    binary: String,
}

fn host() -> Result<Host, String> {
    let mac = "Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing";
    let (platform, binary) = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => ("linux64", "chrome-linux64/chrome".to_owned()),
        ("macos", "aarch64") => ("mac-arm64", format!("chrome-mac-arm64/{mac}")),
        ("macos", "x86_64") => ("mac-x64", format!("chrome-mac-x64/{mac}")),
        ("windows", "x86_64") => ("win64", "chrome-win64/chrome.exe".to_owned()),
        (os, arch) => return Err(format!("no Chrome for Testing for {os} on {arch}")),
    };
    Ok(Host { platform, binary })
}

#[derive(Default)]
pub(super) struct Sources {
    known_good: Option<Value>,
    milestones: Option<Value>,
}

pub(super) fn download(major: u32, sources: &mut Sources, into: &Path) -> Result<Build, String> {
    room_for_a_browser()?;
    let host = host()?;
    let candidates = if major >= FIRST_FOR_TESTING {
        let known_good = cached(&mut sources.known_good, KNOWN_GOOD)?;
        for_testing(major, host.platform, known_good)?
    } else if host.platform == "linux64" {
        snapshots(major, cached(&mut sources.milestones, MILESTONES)?)?
    } else {
        return Err(format!(
            "before {FIRST_FOR_TESTING} only Linux snapshots exist"
        ));
    };
    fs::create_dir_all(into).map_err(|error| format!("{}: {error}", into.display()))?;
    let archive = into.join("chrome.zip");
    let fetched = candidates.iter().find(|(build, url)| {
        say(&format!("chrome {major}: downloading {build}"));
        succeeds(Command::new("curl").arg("-sSfLo").arg(&archive).arg(url))
    });
    let Some((label, _)) = fetched else {
        return Err("no build downloaded".to_owned());
    };
    let unpacked = unpack(&archive, into);
    fs::remove_file(&archive).ok();
    if !unpacked {
        return Err("unpacking the archive failed".to_owned());
    }
    let binary = [host.binary.as_str(), "chrome-linux/chrome"]
        .map(|binary| into.join(binary))
        .into_iter()
        .find(|binary| binary.is_file())
        .ok_or_else(|| "the archive holds no chrome binary".to_owned())?;
    Ok(Build {
        binary,
        label: label.clone(),
        ca: None,
    })
}

fn unpack(archive: &Path, into: &Path) -> bool {
    if cfg!(windows) {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let tar = Path::new(&root).join("System32").join("tar.exe");
        return succeeds(
            Command::new(tar)
                .arg("-xf")
                .arg(archive)
                .arg("-C")
                .arg(into),
        );
    }
    let unzip = |patterns: &[&str]| {
        let mut unzip = Command::new("unzip");
        unzip
            .arg("-q")
            .arg(archive)
            .args(patterns)
            .arg("-d")
            .arg(into);
        succeeds(&mut unzip)
    };
    if cfg!(target_os = "linux") {
        unzip(&["-x", "*/locales/*"]) && unzip(&["*/locales/en-US.pak"])
    } else {
        unzip(&[])
    }
}

fn for_testing(
    major: u32,
    platform: &str,
    known_good: &Value,
) -> Result<Vec<(String, String)>, String> {
    let numbers = |version: &str| -> Vec<u32> {
        version
            .split('.')
            .filter_map(|part| part.parse().ok())
            .collect()
    };
    let on_host = |entry: &Value| {
        let downloads = entry.pointer("/downloads/chrome")?.as_array()?;
        let download = downloads.iter().find(|item| {
            item.get("platform")
                .is_some_and(|listed| listed == platform)
        })?;
        Some((
            entry.get("version")?.as_str()?.to_owned(),
            download.get("url")?.as_str()?.to_owned(),
        ))
    };
    let versions = known_good
        .get("versions")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let latest = versions
        .iter()
        .filter_map(on_host)
        .filter(|(version, _)| numbers(version).first() == Some(&major))
        .max_by_key(|(version, _)| numbers(version));
    let (version, url) =
        latest.ok_or_else(|| format!("no Chrome for Testing {major} for {platform}"))?;
    Ok(vec![(format!("Google Chrome for Testing {version}"), url)])
}

fn snapshots(major: u32, milestones: &Value) -> Result<Vec<(String, String)>, String> {
    let milestones = milestones.as_array().map_or(&[][..], Vec::as_slice);
    let branch = milestones
        .iter()
        .find(|milestone| {
            milestone
                .get("milestone")
                .is_some_and(|number| *number == major)
        })
        .and_then(|milestone| milestone.get("chromium_main_branch_position")?.as_u64())
        .ok_or_else(|| format!("chromiumdash lists no branch position for {major}"))?;
    let mut positions = Vec::new();
    for hundred in branch / 100..branch / 100 + HUNDREDS_SEARCHED {
        let listed = json(&format!("{SNAPSHOT_LIST}{hundred}"))?;
        let prefixes = listed
            .get("prefixes")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        positions.extend(prefixes.iter().filter_map(|prefix| {
            let position = prefix.as_str()?.strip_prefix("Linux_x64/")?;
            position.trim_end_matches('/').parse::<u64>().ok()
        }));
    }
    positions.retain(|position| *position >= branch);
    positions.sort_unstable();
    let build = |position: u64| {
        let name = format!("snapshot {position} (branch base {branch})");
        (name, format!("{SNAPSHOT_ZIP}/{position}/chrome-linux.zip"))
    };
    Ok(positions
        .into_iter()
        .take(SNAPSHOTS_TRIED)
        .map(build)
        .collect())
}

fn cached<'a>(slot: &'a mut Option<Value>, url: &str) -> Result<&'a Value, String> {
    if slot.is_none() {
        *slot = Some(json(url)?);
    }
    slot.as_ref()
        .ok_or_else(|| format!("{url}: nothing fetched"))
}

fn json(url: &str) -> Result<Value, String> {
    let fetched = Command::new("curl")
        .args(["-sSfL", url])
        .output()
        .map_err(|error| format!("curl: {error}"))?;
    if !fetched.status.success() {
        return Err(format!("curl {url} failed"));
    }
    serde_json::from_slice(&fetched.stdout).map_err(|error| format!("{url}: {error}"))
}

pub(super) fn room_for_a_browser() -> Result<(), String> {
    if !cfg!(target_os = "linux") {
        return Ok(());
    }
    let scratch = std::env::temp_dir();
    let mut free = free_bytes(&scratch)?;
    for _ in 0..SPACE_CHECKS {
        if free >= MIN_FREE_BYTES {
            return Ok(());
        }
        thread::sleep(SPACE_WAIT);
        free = free_bytes(&scratch)?;
    }
    Err(format!(
        "{} MiB free, under {} MiB",
        free >> 20,
        MIN_FREE_BYTES >> 20
    ))
}

fn free_bytes(path: &Path) -> Result<u64, String> {
    Command::new("sync").status().ok();
    let df = Command::new("df")
        .args(["--output=avail", "-B1"])
        .arg(path)
        .output()
        .map_err(|error| format!("df: {error}"))?;
    let text = String::from_utf8_lossy(&df.stdout);
    let available = text.lines().nth(1).map(str::trim);
    available
        .and_then(|bytes| bytes.parse().ok())
        .ok_or_else(|| format!("df printed {text:?}"))
}

pub(super) fn succeeds(command: &mut Command) -> bool {
    command.status().is_ok_and(|status| status.success())
}
