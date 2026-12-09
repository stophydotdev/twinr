use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use super::say;

const FIRST_HEADLESS_NEW: u32 = 109;
const NAVIGATIONS: usize = 2;
const PATIENCE: Duration = Duration::from_secs(30);
const SETTLE: Duration = Duration::from_secs(3);
const GRACE: Duration = Duration::from_secs(5);

pub(super) fn capture_binary() -> PathBuf {
    let target =
        std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| "target".into(), PathBuf::from);
    target.join("debug").join("twinr-capture")
}

pub(super) fn navigate(
    major: u32,
    chrome: &Path,
    run: &Path,
    profile: &Path,
) -> Result<(), String> {
    let build = Command::new(chrome)
        .arg("--version")
        .output()
        .map_err(|error| format!("{}: {error}", chrome.display()))?;
    let build = String::from_utf8_lossy(&build.stdout).trim().to_owned();
    say(&format!("chrome {major}: {build}"));
    let mut server = Command::new(capture_binary())
        .args([
            "--listen",
            "127.0.0.1:0",
            "--client-hints",
            "--browser",
            &build,
            "--out",
        ])
        .arg(run)
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| format!("twinr-capture: {error}"))?;
    let lines = server.stdout.take().map(lines);
    let recorded = lines
        .ok_or_else(|| "twinr-capture has no stdout".to_owned())
        .and_then(|lines| browse(major, chrome, profile, &lines));
    stop(&mut server);
    recorded
}

fn browse(
    major: u32,
    chrome: &Path,
    profile: &Path,
    lines: &Receiver<String>,
) -> Result<(), String> {
    let banner = lines
        .recv_timeout(GRACE)
        .map_err(|_| "twinr-capture did not start")?;
    let url = banner
        .split_whitespace()
        .find(|word| word.starts_with("https://"))
        .ok_or_else(|| format!("unexpected banner {banner:?}"))?;
    let headless = if major >= FIRST_HEADLESS_NEW {
        "--headless=new"
    } else {
        "--headless=chrome"
    };
    let mut browser = Command::new(chrome)
        .args([
            headless,
            "--no-sandbox",
            "--ignore-certificate-errors",
            "--no-first-run",
        ])
        .args(["--disable-field-trial-config", "--lang=en-US"])
        .arg(format!("--user-data-dir={}", profile.display()))
        .arg(url)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("{}: {error}", chrome.display()))?;
    let deadline = Instant::now() + PATIENCE;
    let mut navigations = 0;
    while navigations < NAVIGATIONS {
        let left = deadline.saturating_duration_since(Instant::now());
        let Ok(line) = lines.recv_timeout(left) else {
            break;
        };
        say(&line);
        navigations += usize::from(line.contains(" path=/ ") && line.ends_with("error=-"));
    }
    thread::sleep(SETTLE);
    for line in lines.try_iter() {
        say(&line);
    }
    stop(&mut browser);
    if navigations == 0 {
        return Err("no navigation captured".to_owned());
    }
    Ok(())
}

fn lines(stdout: ChildStdout) -> Receiver<String> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut lines = BufReader::new(stdout).lines().map_while(Result::ok);
        lines.try_for_each(|line| sender.send(line)).ok();
    });
    receiver
}

fn stop(child: &mut Child) {
    let pid = child.id().to_string();
    Command::new("kill").args(["-TERM", &pid]).status().ok();
    let deadline = Instant::now() + GRACE;
    while Instant::now() < deadline {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
    child.kill().ok();
    child.wait().ok();
}
