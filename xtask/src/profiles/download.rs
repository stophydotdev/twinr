use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

const MIN_FREE_BYTES: u64 = 600 << 20;
const SPACE_CHECKS: usize = 24;
const SPACE_WAIT: Duration = Duration::from_secs(5);

pub(super) struct Build {
    pub(super) binary: PathBuf,
    /// For systems where the browser's `--version` prints nothing.
    pub(super) label: String,
    /// For a browser with no switch to ignore certificate errors.
    pub(super) ca: Option<PathBuf>,
}

pub(super) fn fetch_unpacked<T>(
    into: &Path,
    archive: &str,
    candidates: impl IntoIterator<Item = (T, String)>,
    unpack: impl FnOnce(&Path, &Path) -> Result<(), String>,
) -> Result<Option<T>, String> {
    fs::create_dir_all(into).map_err(|error| format!("{}: {error}", into.display()))?;
    let archive = into.join(archive);
    let fetched = candidates
        .into_iter()
        .find(|(_, url)| succeeds(Command::new("curl").arg("-sSfLo").arg(&archive).arg(url)));
    let Some((build, _)) = fetched else {
        return Ok(None);
    };
    let unpacked = unpack(&archive, into);
    fs::remove_file(&archive).ok();
    unpacked.map(|()| Some(build))
}

pub(super) fn unpacking(worked: bool) -> Result<(), String> {
    worked
        .then_some(())
        .ok_or_else(|| "unpacking the archive failed".to_owned())
}

pub(super) fn untar(program: impl AsRef<std::ffi::OsStr>, archive: &Path, into: &Path) -> bool {
    succeeds(
        Command::new(program)
            .arg("-xf")
            .arg(archive)
            .arg("-C")
            .arg(into),
    )
}

pub(super) fn text(url: &str) -> Result<Vec<u8>, String> {
    let fetched = Command::new("curl")
        .args(["-sSfL", url])
        .output()
        .map_err(|error| format!("curl: {error}"))?;
    if !fetched.status.success() {
        return Err(format!("curl {url} failed"));
    }
    Ok(fetched.stdout)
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
