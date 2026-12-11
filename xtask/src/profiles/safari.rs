//! Safari ships with macOS, so a capture runs the Safari the machine has.

use std::path::Path;
use std::process::Command;

use super::fetch::Build;

const APP: &str = "/Applications/Safari.app";

/// The Safari installed here, if its major is `major`; it trusts the authority the capture
/// server writes to the build's `ca` once `record` adds it to the system keychain.
pub(super) fn installed(major: u32, scratch: &Path) -> Result<Build, String> {
    if !cfg!(target_os = "macos") {
        return Err("Safari runs only on macOS".to_owned());
    }
    let read = Command::new("defaults")
        .args([
            "read",
            &format!("{APP}/Contents/Info"),
            "CFBundleShortVersionString",
        ])
        .output()
        .map_err(|error| format!("defaults: {error}"))?;
    let version = String::from_utf8_lossy(&read.stdout).trim().to_owned();
    let installed = version
        .split('.')
        .next()
        .and_then(|first| first.parse::<u32>().ok());
    if installed != Some(major) {
        return Err(format!("this machine has Safari {version}, not {major}"));
    }
    std::fs::create_dir_all(scratch).map_err(|error| format!("{}: {error}", scratch.display()))?;
    Ok(Build {
        binary: Path::new(APP).join("Contents/MacOS/Safari"),
        label: format!("Safari {version}"),
        ca: Some(scratch.join("ca.der")),
    })
}
