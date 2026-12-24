//! Downloads Google Chrome for Windows or macOS from the service its own updater asks, which still
//! offers the last stable build of past majors.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;

use super::download::{Build, fetch_unpacked, succeeds, text_posted, unpacking, untar};
use super::say;

const SERVICE: &str = "https://tools.google.com/service/update2";
const DOWNLOADS: &str = "https://dl.google.com/";
const SEVEN_ZIP: &[u8] = b"7z\xbc\xaf\x27\x1c";
/// The installer program ahead of the archive it carries is a few dozen kilobytes.
const PROGRAM_AT_MOST: u64 = 16 << 20;

/// Downloads the last stable Google Chrome `major` for this machine into `into`.
pub(super) fn download(major: u32, into: &Path) -> Result<Build, String> {
    let (system, app, binary) = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => (
            r#"platform="win" version="10.0.26100" arch="x64""#,
            r#"appid="{8A69D345-D564-463C-AFF1-A69D9E530F96}" ap="x64-stable-statsdef_1""#,
            "Chrome-bin/chrome.exe",
        ),
        ("macos", "aarch64") => (
            r#"platform="mac" version="15.0" arch="arm64""#,
            r#"appid="com.google.Chrome""#,
            "Google Chrome.app/Contents/MacOS/Google Chrome",
        ),
        (os, arch) => return Err(format!("no Google Chrome for {os} on {arch}")),
    };
    let asked = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><request protocol="3.0"><os {system}/><app {app} version=""><updatecheck targetversionprefix="{major}."/></app></request>"#
    );
    let answer = text_posted(SERVICE, &asked)?;
    let (version, url) = offered(&String::from_utf8_lossy(&answer))
        .ok_or_else(|| format!("Google offers no Chrome {major} for this system"))?;
    say(&format!("chrome {major}: downloading {version}"));
    fetch_unpacked(into, "chrome.installer", [((), url.clone())], unpack)?
        .ok_or_else(|| format!("{url} did not download"))?;
    Ok(Build {
        binary: into.join(binary),
        label: format!("Google Chrome {version}"),
        ca: None,
    })
}

/// The version `answer` offers and where its installer is.
fn offered(answer: &str) -> Option<(String, String)> {
    let after = |from: &str, before: &str| -> Option<String> {
        let (_, rest) = answer.split_once(from)?;
        let (value, _) = rest.split_once('"')?;
        Some(format!("{before}{value}"))
    };
    let version = after("<manifest version=\"", "")?;
    let folder = after(&format!("codebase=\"{DOWNLOADS}"), DOWNLOADS)?;
    let package = answer.split_once("<package ")?.1;
    let (_, named) = package.split_once(" name=\"")?;
    let (name, _) = named.split_once('"')?;
    Some((version, format!("{folder}{name}")))
}

fn unpack(installer: &Path, into: &Path) -> Result<(), String> {
    if cfg!(windows) {
        let archive = carried(installer, into)
            .map_err(|error| format!("{}: {error}", installer.display()))?;
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let tar = Path::new(&root).join("System32").join("tar.exe");
        let worked = untar(tar, &archive, into);
        fs::remove_file(&archive).ok();
        return unpacking(worked);
    }
    let image = into.join("image");
    let mut attach = Command::new("hdiutil");
    attach
        .args(["attach", "-quiet", "-nobrowse", "-readonly", "-mountpoint"])
        .arg(&image)
        .arg(installer);
    if !succeeds(&mut attach) {
        return unpacking(false);
    }
    let app = "Google Chrome.app";
    let mut copy = Command::new("ditto");
    let worked = succeeds(copy.arg(image.join(app)).arg(into.join(app)));
    let mut detach = Command::new("hdiutil");
    succeeds(detach.args(["detach", "-quiet"]).arg(&image));
    unpacking(worked)
}

/// The 7z archive the Windows installer `program` carries, written next to it.
fn carried(program: &Path, into: &Path) -> io::Result<PathBuf> {
    let mut program = File::open(program)?;
    let mut head = Vec::new();
    program
        .by_ref()
        .take(PROGRAM_AT_MOST)
        .read_to_end(&mut head)?;
    let start = head
        .windows(SEVEN_ZIP.len())
        .position(|bytes| bytes == SEVEN_ZIP)
        .ok_or_else(|| io::Error::other("no 7z archive in it"))?;
    program.seek(SeekFrom::Start(
        u64::try_from(start).map_err(io::Error::other)?,
    ))?;
    let archive = into.join("chrome.7z");
    io::copy(&mut program, &mut File::create(&archive)?)?;
    Ok(archive)
}
