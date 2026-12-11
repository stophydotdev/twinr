use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use super::fetch::Build;
use super::say;

const FIRST_HEADLESS_NEW: u32 = 109;
const NAVIGATIONS: usize = 2;
const PLAIN_HOST: &str = "h1.test";
const PATIENCE: Duration = Duration::from_secs(30);
const SETTLE: Duration = Duration::from_secs(3);
const GRACE: Duration = Duration::from_secs(5);

pub(super) fn capture_binary() -> PathBuf {
    let target =
        std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| "target".into(), PathBuf::from);
    let binary = format!("twinr-capture{}", std::env::consts::EXE_SUFFIX);
    target.join("debug").join(binary)
}

/// How Chrome runs while it is captured.
#[derive(Clone, Copy)]
pub(super) enum Window {
    Headless,
    Headful,
}

/// The Chrome a profile is recorded from.
struct Chrome<'a> {
    major: u32,
    binary: &'a Path,
    window: Window,
    profile: &'a Path,
}

/// Records `chrome`'s navigations into `run`: over HTTP/2, then over HTTP/1.1 by TLS and by plain
/// `http` to a host other than `localhost`, which Chrome would treat as a secure context.
pub(super) fn navigate(
    major: u32,
    (chrome, window): (&Build, Window),
    run: &Path,
    profile: &Path,
) -> Result<(), String> {
    let printed = Command::new(&chrome.binary)
        .arg("--version")
        .output()
        .map_err(|error| format!("{}: {error}", chrome.binary.display()))?;
    let printed = String::from_utf8_lossy(&printed.stdout).trim().to_owned();
    let build = if printed.is_empty() {
        chrome.label.clone()
    } else {
        printed
    };
    say(&format!("chrome {major}: {build}"));
    let chrome = Chrome {
        major,
        binary: &chrome.binary,
        window,
        profile,
    };
    for mode in ["--client-hints", "--http1"] {
        let mut server = Command::new(capture_binary())
            .args([
                "--listen",
                "127.0.0.1:0",
                mode,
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
            .and_then(|lines| visit(&chrome, &lines, mode == "--http1"));
        stop(&mut server);
        recorded?;
    }
    Ok(())
}

/// Opens the capture server's page, which over HTTP/2 asks for client hints so Chrome navigates
/// twice, and over HTTP/1.1 submits a form, once by TLS and once by plain `http`.
fn visit(chrome: &Chrome<'_>, lines: &Receiver<String>, http1: bool) -> Result<(), String> {
    let banner = lines
        .recv_timeout(GRACE)
        .map_err(|_| "twinr-capture did not start")?;
    let url = banner
        .split_whitespace()
        .find(|word| word.starts_with("https://"))
        .ok_or_else(|| format!("unexpected banner {banner:?}"))?;
    if !http1 {
        return browse(chrome, lines, url, NAVIGATIONS);
    }
    browse(chrome, lines, url, 1)?;
    let plain = url.replacen("https://localhost", &format!("http://{PLAIN_HOST}"), 1);
    browse(chrome, lines, &plain, 1)
}

fn browse(
    chrome: &Chrome<'_>,
    lines: &Receiver<String>,
    url: &str,
    expected: usize,
) -> Result<(), String> {
    let headless = match chrome.window {
        Window::Headful => None,
        Window::Headless if chrome.major >= FIRST_HEADLESS_NEW => Some("--headless=new"),
        Window::Headless => Some("--headless=chrome"),
    };
    let keychain = cfg!(target_os = "macos").then_some("--use-mock-keychain");
    let user_data = chrome.profile.join(url.replace([':', '/'], "-"));
    let mut browser = Command::new(chrome.binary)
        .args(headless.into_iter().chain(keychain))
        .args([
            "--no-sandbox",
            "--ignore-certificate-errors",
            "--no-first-run",
        ])
        .args(["--disable-field-trial-config", "--lang=en-US"])
        .arg(format!("--host-resolver-rules=MAP {PLAIN_HOST} 127.0.0.1"))
        .arg(format!("--user-data-dir={}", user_data.display()))
        .arg(url)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("{}: {error}", chrome.binary.display()))?;
    let deadline = Instant::now() + PATIENCE;
    let mut navigations = 0;
    while navigations < expected {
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
        return Err(format!("no navigation to {url} captured"));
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
    if cfg!(unix) {
        let pid = child.id().to_string();
        Command::new("kill").args(["-TERM", &pid]).status().ok();
    }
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
