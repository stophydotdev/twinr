//! Downloads Google Chrome, Edge, Brave or Opera for Linux, whose own release channels publish a
//! `.deb` of every build: dl.google.com, packages.microsoft.com, Brave's GitHub releases and
//! get.geo.opera.com.

use std::path::Path;
use std::process::Command;

use super::browser::Browser;
use super::download::{Build, fetch_unpacked, room_for_a_browser, succeeds, text};
use super::say;

const CHROME_VERSIONS: &str = "https://versionhistory.googleapis.com/v1/chrome/platforms/linux/channels/stable/versions?pageSize=1000";
const CHROME_POOL: &str =
    "https://dl.google.com/linux/chrome/deb/pool/main/g/google-chrome-stable/";
const EDGE_POOL: &str =
    "https://packages.microsoft.com/repos/edge/pool/main/m/microsoft-edge-stable/";
const BRAVE_RELEASES: &str =
    "https://api.github.com/repos/brave/brave-browser/releases?per_page=100";
const OPERA_RELEASES: &str = "https://get.geo.opera.com/pub/opera/desktop/";

/// Downloads the newest Linux build of `browser` `major` into `into`. Brave's major is its
/// Chromium's, which its user agent reports; Edge's and Opera's are their own.
pub(super) fn download(browser: Browser, major: u32, into: &Path) -> Result<Build, String> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err(format!(
            "{} is captured on x86_64 Linux only",
            browser.name()
        ));
    }
    room_for_a_browser()?;
    let (version, url, binary) = match browser {
        Browser::Chrome => {
            let version = newest(&listing(CHROME_VERSIONS, "\"version\": \"", "\"")?, major)?;
            let url = format!("{CHROME_POOL}google-chrome-stable_{version}-1_amd64.deb");
            (version, url, "opt/google/chrome/chrome")
        }
        Browser::Edge => {
            let version = newest(
                &listing(EDGE_POOL, "microsoft-edge-stable_", "-1_amd64.deb")?,
                major,
            )?;
            let url = format!("{EDGE_POOL}microsoft-edge-stable_{version}-1_amd64.deb");
            (version, url, "opt/microsoft/msedge/msedge")
        }
        Browser::Brave => {
            let version = brave(major)?;
            let url = format!(
                "https://github.com/brave/brave-browser/releases/download/v{version}/brave-browser_{version}_amd64.deb"
            );
            (version, url, "opt/brave.com/brave/brave")
        }
        Browser::Opera => {
            let version = newest(&listing(OPERA_RELEASES, "href=\"", "/\"")?, major)?;
            let url = format!("{OPERA_RELEASES}{version}/linux/opera-stable_{version}_amd64.deb");
            (version, url, "usr/lib/x86_64-linux-gnu/opera-stable/opera")
        }
        Browser::Firefox => return Err("firefox is not downloaded here".to_owned()),
    };
    say(&format!(
        "{} {major}: downloading {version}",
        browser.name()
    ));
    let unpack = |archive: &Path, folder: &Path| {
        let extracted = succeeds(Command::new("dpkg-deb").arg("-x").arg(archive).arg(folder));
        extracted
            .then_some(())
            .ok_or_else(|| "dpkg-deb -x failed".to_owned())
    };
    fetch_unpacked(into, "browser.deb", [((), url.clone())], unpack)?
        .ok_or_else(|| format!("{url} did not download"))?;
    Ok(Build {
        binary: into.join(binary),
        label: format!("{} {version}", browser.name()),
        ca: None,
    })
}

/// Every version in `page` between `before` and `after`.
fn listing(url: &str, before: &str, after: &str) -> Result<Vec<String>, String> {
    let page = String::from_utf8_lossy(&text(url)?).into_owned();
    let versions = page.split(before).skip(1).filter_map(|rest| {
        let (version, _) = rest.split_once(after)?;
        version
            .chars()
            .all(|c| c.is_ascii_digit() || c == '.')
            .then(|| version.to_owned())
    });
    Ok(versions.collect())
}

/// The highest of `versions` whose first number is `major`.
fn newest(versions: &[String], major: u32) -> Result<String, String> {
    let of_major: Vec<String> = versions
        .iter()
        .filter(|version| numbers(version).first() == Some(&major))
        .cloned()
        .collect();
    newest_of(&of_major).ok_or_else(|| format!("no build of major {major}"))
}

fn newest_of(versions: &[String]) -> Option<String> {
    versions
        .iter()
        .max_by_key(|version| numbers(version))
        .cloned()
}

fn numbers(version: &str) -> Vec<u32> {
    version
        .split('.')
        .filter_map(|part| part.parse().ok())
        .collect()
}

/// The newest Brave release, not a nightly or beta, built on Chromium `major`.
fn brave(major: u32) -> Result<String, String> {
    let page: serde_json::Value = serde_json::from_slice(&text(BRAVE_RELEASES)?)
        .map_err(|error| format!("Brave's releases: {error}"))?;
    let marker = format!("(Chromium {major}.");
    let releases = page.as_array().into_iter().flatten().filter_map(|release| {
        let name = release["name"].as_str()?;
        let stable = name.starts_with("Release ") && name.contains(&marker);
        let version = release["tag_name"].as_str()?.strip_prefix('v')?;
        stable.then(|| version.to_owned())
    });
    let releases: Vec<String> = releases.collect();
    newest_of(&releases).ok_or_else(|| format!("no Brave release on Chromium {major}"))
}
