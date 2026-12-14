//! Downloads a Firefox release from ftp.mozilla.org, the archive Mozilla keeps of every build.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::download::{
    Build, fetch_unpacked, room_for_a_browser, succeeds, text, unpacking, untar,
};
use super::say;

const RELEASES: &str = "https://ftp.mozilla.org/pub/firefox/releases/";
const CA: &str = "ca.der";

struct Host {
    platform: &'static str,
    archives: Vec<String>,
    binary: &'static str,
    distribution: &'static str,
}

fn host(version: &str) -> Result<Host, String> {
    let host = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Host {
            platform: "linux-x86_64",
            archives: vec![
                format!("firefox-{version}.tar.xz"),
                format!("firefox-{version}.tar.bz2"),
            ],
            binary: "firefox/firefox",
            distribution: "firefox/distribution",
        },
        ("macos", _) => Host {
            platform: "mac",
            archives: vec![format!("Firefox%20{version}.dmg")],
            binary: "Firefox.app/Contents/MacOS/firefox",
            distribution: "Firefox.app/Contents/Resources/distribution",
        },
        ("windows", "x86_64") => Host {
            platform: "win64",
            archives: vec![format!("Firefox%20Setup%20{version}.exe")],
            binary: "core/firefox.exe",
            distribution: "core/distribution",
        },
        (os, arch) => return Err(format!("no Firefox build for {os} on {arch}")),
    };
    Ok(host)
}

/// Downloads the newest build of Firefox `major` into `into`, an ESR build when the major had
/// one, and has it trust the authority the capture server writes to the build's `ca`.
pub(super) fn download(major: u32, into: &Path) -> Result<Build, String> {
    room_for_a_browser()?;
    let version = release(major)?;
    let host = host(&version)?;
    say(&format!("firefox {major}: downloading {version}"));
    let base = format!("{RELEASES}{version}/{}/en-US/", host.platform);
    let urls = host
        .archives
        .iter()
        .map(|file| ((), format!("{base}{file}")));
    fetch_unpacked(into, "firefox-archive", urls, unpack)?
        .ok_or_else(|| format!("no build of {version} downloaded"))?;
    let ca = into.join(CA);
    let distribution = into.join(host.distribution);
    fs::create_dir_all(&distribution).map_err(|error| format!("{error}"))?;
    let install = [ca.display().to_string()];
    let policies = serde_json::json!({ "policies": { "Certificates": { "Install": install } } });
    fs::write(distribution.join("policies.json"), policies.to_string())
        .map_err(|error| format!("policies.json: {error}"))?;
    Ok(Build {
        binary: into.join(host.binary),
        label: format!("Mozilla Firefox {version}"),
        ca: Some(ca),
    })
}

/// The newest release of `major` on ftp.mozilla.org: its newest ESR build if it had one, since
/// that is the build people on that major run, else its last point release.
fn release(major: u32) -> Result<String, String> {
    let listed = text(RELEASES)?;
    let listing = String::from_utf8_lossy(&listed);
    let versions: Vec<&str> = listing
        .split("href=\"/pub/firefox/releases/")
        .skip(1)
        .filter_map(|rest| rest.split_once("/\"").map(|(version, _)| version))
        .collect();
    let numbers = |version: &str| -> Option<Vec<u32>> {
        let plain = version.strip_suffix("esr").unwrap_or(version);
        plain.split('.').map(|part| part.parse().ok()).collect()
    };
    let of_major = |esr: bool| {
        let builds = versions.iter().filter(move |version| {
            let numbers = numbers(version);
            version.ends_with("esr") == esr && numbers.is_some_and(|n| n.first() == Some(&major))
        });
        builds.max_by_key(|version| numbers(version)).copied()
    };
    let newest = of_major(true).or_else(|| of_major(false));
    newest
        .map(str::to_owned)
        .ok_or_else(|| format!("ftp.mozilla.org lists no Firefox {major}"))
}

fn unpack(archive: &Path, into: &Path) -> Result<(), String> {
    let unpacked = if cfg!(windows) {
        let output = format!("-o{}", into.display());
        succeeds(Command::new("7z").args(["x", "-y", &output]).arg(archive))
    } else if cfg!(target_os = "macos") {
        let mount: PathBuf = into.join("mounted");
        let attached = succeeds(
            Command::new("hdiutil")
                .args(["attach", "-nobrowse", "-readonly", "-mountpoint"])
                .arg(&mount)
                .arg(archive),
        );
        if !attached {
            return Err("hdiutil could not attach the disk image".to_owned());
        }
        let copied = succeeds(
            Command::new("cp")
                .arg("-R")
                .arg(mount.join("Firefox.app"))
                .arg(into),
        );
        let detached = succeeds(
            Command::new("hdiutil")
                .args(["detach", "-force"])
                .arg(&mount),
        );
        copied && detached
    } else {
        untar("tar", archive, into)
    };
    unpacking(unpacked)
}
