use std::path::Path;
use std::process::Command;

use serde_json::Value;

use super::browser::Browser;
use super::download::{Build, fetch_unpacked, room_for_a_browser, succeeds, text, unpacking};
use super::{family, say, update};

const MILESTONES: &str =
    "https://chromiumdash.appspot.com/fetch_milestones?only_branched=true&num=1000";
const SNAPSHOT_LIST: &str = "https://www.googleapis.com/storage/v1/b/chromium-browser-snapshots/o?delimiter=/&fields=prefixes&prefix=Linux_x64/";
const SNAPSHOT_ZIP: &str =
    "https://commondatastorage.googleapis.com/chromium-browser-snapshots/Linux_x64";
const FIRST_RELEASE: u32 = 113;
const SNAPSHOTS_TRIED: usize = 8;
const HUNDREDS_SEARCHED: u64 = 4;

#[derive(Default)]
pub(super) struct Sources {
    milestones: Option<Value>,
}

/// Google Chrome `major` for this machine, or before [`FIRST_RELEASE`] a Chromium snapshot of it for Linux.
pub(super) fn download(major: u32, sources: &mut Sources, into: &Path) -> Result<Build, String> {
    if !cfg!(target_os = "linux") {
        return update::download(major, into);
    }
    if major >= FIRST_RELEASE {
        return family::download(Browser::Chrome, major, into);
    }
    room_for_a_browser()?;
    let candidates = snapshots(major, cached(&mut sources.milestones, MILESTONES)?)?;
    let announced = candidates.into_iter().inspect(|(build, _)| {
        say(&format!("chrome {major}: downloading {build}"));
    });
    let label = fetch_unpacked(into, "chrome.zip", announced, unpack)?
        .ok_or_else(|| "no build downloaded".to_owned())?;
    Ok(Build {
        binary: into.join("chrome-linux/chrome"),
        label,
        ca: None,
    })
}

fn unpack(archive: &Path, into: &Path) -> Result<(), String> {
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
    unpacking(unzip(&["-x", "*/locales/*"]) && unzip(&["*/locales/en-US.pak"]))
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
    serde_json::from_slice(&text(url)?).map_err(|error| format!("{url}: {error}"))
}
