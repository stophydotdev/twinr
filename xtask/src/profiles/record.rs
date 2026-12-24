use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use super::browser::Browser;
use super::download::Build;
use super::say;

const FIRST_HEADLESS_NEW: u32 = 109;
const PLAIN_HOST: &str = "h1.test";
/// The other site a page that shows its subresources reaches.
const CROSS_HOST: &str = "cross.test";
const LOADED_LAST: [&str; 5] = [
    "/beacon",
    "/cross-beacon",
    "/nested-get",
    "/frame-post",
    "/cross-frame-post",
];
/// Firefox's preferences for a capture: `h1.test` resolves to this machine, a plain `http`
/// address stays plain, and no first-run page opens beside the capture. None changes what Firefox
/// sends the capture server.
const FIREFOX_PREFS: &str = r#"user_pref("network.dns.localDomains", "h1.test");
user_pref("dom.security.https_first", false);
user_pref("dom.security.https_first_schemeless", false);
user_pref("browser.aboutwelcome.enabled", false);
user_pref("browser.startup.homepage_override.mstone", "ignore");
"#;
const PATIENCE: Duration = Duration::from_secs(30);
const SETTLE: Duration = Duration::from_secs(3);
const GRACE: Duration = Duration::from_secs(5);

pub(super) fn capture_binary() -> PathBuf {
    let target =
        std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| "target".into(), PathBuf::from);
    let binary = format!("twinr-capture{}", std::env::consts::EXE_SUFFIX);
    target.join("debug").join(binary)
}

/// How the browser runs while it is captured.
#[derive(Clone, Copy)]
pub(super) enum Window {
    Headless,
    Headful,
}

/// The browser build a profile is recorded from.
struct Run<'a> {
    browser: Browser,
    major: u32,
    binary: &'a Path,
    window: Window,
    profile: &'a Path,
}

/// Records the navigations of `browser` `major` into `run`: over HTTP/2, then over HTTP/1.1 by
/// TLS and by plain `http` to a host other than `localhost`, which a browser would treat as a
/// secure context, then, by a browser built on Chromium, over HTTP/2 with session tickets.
pub(super) fn navigate(
    (browser, major): (Browser, u32),
    (build, window): (&Build, Window),
    run: &Path,
    profile: &Path,
) -> Result<(), String> {
    let label = label((browser, major), build)?;
    let started = Run {
        browser,
        major,
        binary: &build.binary,
        window,
        profile,
    };
    let resuming = browser
        .is_chromium()
        .then_some(&["--client-hints", "--resume"][..]);
    let modes = [&["--client-hints"][..], &["--http1"]];
    for flags in modes.into_iter().chain(resuming) {
        serving((build, &label), flags, run, |lines| {
            visit(&started, lines, flags.contains(&"--http1"))
        })?;
    }
    Ok(())
}

/// Records what a page of `browser` `major` fetches and loads into a folder of `run` for each mode
/// `twinr-capture subresources` reads.
pub(super) fn subresources(
    (browser, major): (Browser, u32),
    build: &Build,
    run: &Path,
    profile: &Path,
) -> Result<(), String> {
    let label = label((browser, major), build)?;
    for (mode, flags) in [
        ("h2", &[][..]),
        ("h2-hinted", &["--client-hints"]),
        ("http1", &["--http1"]),
        ("http1-hinted", &["--http1", "--client-hints"]),
        ("http1-insecure", &["--http1"]),
    ] {
        let flags = [&["--subresources"], flags].concat();
        let started = Run {
            browser,
            major,
            binary: &build.binary,
            window: Window::Headless,
            profile: &profile.join(mode),
        };
        serving((build, &label), &flags, &run.join(mode), |lines| {
            let secure = address(lines)?;
            let insecure = (mode == "http1-insecure").then(|| plain(&secure));
            browse(&started, lines, &insecure.unwrap_or(secure), &LOADED_LAST)
        })?;
    }
    Ok(())
}

/// The build as its `--version` prints it, or as its download names it. Chrome on Windows opens a
/// window for `--version` instead, so there it is never asked.
fn label((browser, major): (Browser, u32), build: &Build) -> Result<String, String> {
    let printed = if cfg!(windows) {
        String::new()
    } else {
        let asked = Command::new(&build.binary).arg("--version").output();
        let asked = asked.map_err(|error| format!("{}: {error}", build.binary.display()))?;
        String::from_utf8_lossy(&asked.stdout).trim().to_owned()
    };
    let label = if printed.is_empty() {
        build.label.clone()
    } else {
        printed
    };
    let name = browser.name();
    say(&format!("{name} {major}: {label}"));
    Ok(label)
}

/// Runs the capture server with `flags`, writing to `run`, while `visit` reads its lines.
fn serving(
    (build, label): (&Build, &str),
    flags: &[&str],
    run: &Path,
    visit: impl FnOnce(&Receiver<String>) -> Result<(), String>,
) -> Result<(), String> {
    let mut command = Command::new(capture_binary());
    command.args(["--listen", "127.0.0.1:0", "--browser", label]);
    if let Some(ca) = &build.ca {
        command.arg("--trust").arg(ca);
    }
    let mut server = command
        .args(flags)
        .arg("--out")
        .arg(run)
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| format!("twinr-capture: {error}"))?;
    let lines = server.stdout.take().map(lines);
    let recorded = lines
        .ok_or_else(|| "twinr-capture has no stdout".to_owned())
        .and_then(|lines| visit(&lines));
    stop(&mut server);
    recorded
}

/// Opens the capture server's page, which over HTTP/2 asks for client hints so Chrome navigates
/// twice, and over HTTP/1.1 submits a form, once by TLS and once by plain `http`.
fn visit(run: &Run<'_>, lines: &Receiver<String>, http1: bool) -> Result<(), String> {
    let url = address(lines)?;
    if !http1 {
        return browse(run, lines, &url, &vec!["/"; run.browser.navigations()]);
    }
    browse(run, lines, &url, &["/"])?;
    browse(run, lines, &plain(&url), &["/"])
}

fn address(lines: &Receiver<String>) -> Result<String, String> {
    let banner = lines
        .recv_timeout(GRACE)
        .map_err(|_| "twinr-capture did not start")?;
    let mut words = banner.split_whitespace();
    let url = words.find(|word| word.starts_with("https://"));
    url.map(str::to_owned)
        .ok_or_else(|| format!("unexpected banner {banner:?}"))
}

fn plain(url: &str) -> String {
    url.replacen("https://localhost", &format!("http://{PLAIN_HOST}"), 1)
}

/// Opens `url` until each of `awaited`'s paths is captured, or patience ends.
fn browse(
    run: &Run<'_>,
    lines: &Receiver<String>,
    url: &str,
    awaited: &[&str],
) -> Result<(), String> {
    let user_data = run.profile.join(url.replace([':', '/'], "-"));
    let mut launched = if run.browser.is_chromium() {
        chrome(run, &user_data)
    } else {
        firefox(run, &user_data)?
    };
    let mut browser = launched
        .arg(url)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("{}: {error}", run.binary.display()))?;
    let deadline = Instant::now() + PATIENCE;
    let mut left_out = awaited.to_vec();
    while !left_out.is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        let Ok(line) = lines.recv_timeout(left) else {
            break;
        };
        say(&line);
        let sent = |path: &&str| line.contains(&format!(" path={path} "));
        let seen = left_out.iter().position(sent);
        if let Some(seen) = seen.filter(|_| line.ends_with("error=-")) {
            left_out.swap_remove(seen);
        }
    }
    thread::sleep(SETTLE);
    for line in lines.try_iter() {
        say(&line);
    }
    stop(&mut browser);
    if left_out.len() == awaited.len() {
        return Err(format!("no request for {awaited:?} of {url} captured"));
    }
    Ok(())
}

fn chrome(run: &Run<'_>, user_data: &Path) -> Command {
    let headless = match run.window {
        Window::Headful => None,
        Window::Headless if run.major >= FIRST_HEADLESS_NEW => Some("--headless=new"),
        Window::Headless => Some("--headless=chrome"),
    };
    let keychain = cfg!(target_os = "macos").then_some("--use-mock-keychain");
    let mut command = Command::new(run.binary);
    command
        .args(headless.into_iter().chain(keychain))
        .args([
            "--no-sandbox",
            "--ignore-certificate-errors",
            "--no-first-run",
        ])
        .args(["--disable-field-trial-config", "--lang=en-US"])
        .arg(format!(
            "--host-resolver-rules=MAP {PLAIN_HOST} 127.0.0.1, MAP {CROSS_HOST} 127.0.0.1"
        ))
        .arg(format!("--user-data-dir={}", user_data.display()));
    command
}

/// Firefox with a fresh profile holding [`FIREFOX_PREFS`]. It trusts the capture server through
/// the policy its download installed.
fn firefox(run: &Run<'_>, user_data: &Path) -> Result<Command, String> {
    fs::create_dir_all(user_data).map_err(|error| format!("{}: {error}", user_data.display()))?;
    fs::write(user_data.join("user.js"), FIREFOX_PREFS)
        .map_err(|error| format!("user.js: {error}"))?;
    let headless = matches!(run.window, Window::Headless).then_some("--headless");
    let mut command = Command::new(run.binary);
    command
        .args(headless)
        .args(["--no-remote", "--profile"])
        .arg(user_data);
    Ok(command)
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
