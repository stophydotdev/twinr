use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use super::browser::Browser;
use super::fetch::Build;
use super::say;

const FIRST_HEADLESS_NEW: u32 = 109;
const PLAIN_HOST: &str = "h1.test";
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
    ca: Option<&'a Path>,
    window: Window,
    profile: &'a Path,
}

/// Records the navigations of `browser` `major` into `run`: over HTTP/2, then over HTTP/1.1 by
/// TLS and by plain `http` to a host other than `localhost`, which a browser would treat as a
/// secure context.
pub(super) fn navigate(
    (browser, major): (Browser, u32),
    (build, window): (&Build, Window),
    run: &Path,
    profile: &Path,
) -> Result<(), String> {
    let printed = Command::new(&build.binary)
        .arg("--version")
        .output()
        .map_err(|error| format!("{}: {error}", build.binary.display()))?;
    let printed = String::from_utf8_lossy(&printed.stdout).trim().to_owned();
    let label = if printed.is_empty() {
        build.label.clone()
    } else {
        printed
    };
    let name = browser.name();
    say(&format!("{name} {major}: {label}"));
    let started = Run {
        browser,
        major,
        binary: &build.binary,
        ca: build.ca.as_deref(),
        window,
        profile,
    };
    for mode in ["--client-hints", "--http1"] {
        let mut command = Command::new(capture_binary());
        command.args(["--listen", "127.0.0.1:0", mode, "--browser", &label]);
        if let Some(ca) = &build.ca {
            command.arg("--trust").arg(ca);
        }
        let mut server = command
            .arg("--out")
            .arg(run)
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|error| format!("twinr-capture: {error}"))?;
        let lines = server.stdout.take().map(lines);
        let recorded = lines
            .ok_or_else(|| "twinr-capture has no stdout".to_owned())
            .and_then(|lines| visit(&started, &lines, mode == "--http1"));
        stop(&mut server);
        recorded?;
    }
    Ok(())
}

/// Opens the capture server's page, which over HTTP/2 asks for client hints so Chrome navigates
/// twice, and over HTTP/1.1 submits a form, once by TLS and once by plain `http`.
fn visit(run: &Run<'_>, lines: &Receiver<String>, http1: bool) -> Result<(), String> {
    let banner = lines
        .recv_timeout(GRACE)
        .map_err(|_| "twinr-capture did not start")?;
    let url = banner
        .split_whitespace()
        .find(|word| word.starts_with("https://"))
        .ok_or_else(|| format!("unexpected banner {banner:?}"))?;
    if !http1 {
        return browse(run, lines, url, run.browser.navigations());
    }
    browse(run, lines, url, 1)?;
    let plain = url.replacen("https://localhost", &format!("http://{PLAIN_HOST}"), 1);
    browse(run, lines, &plain, 1)
}

fn browse(
    run: &Run<'_>,
    lines: &Receiver<String>,
    url: &str,
    expected: usize,
) -> Result<(), String> {
    let user_data = run.profile.join(url.replace([':', '/'], "-"));
    let mut launched = match run.browser {
        Browser::Chrome => chrome(run, &user_data),
        Browser::Firefox => firefox(run, &user_data)?,
        Browser::Safari => safari(run)?,
    };
    let mut browser = launched
        .arg(url)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("{}: {error}", run.binary.display()))?;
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
    if run.browser == Browser::Safari {
        Command::new("osascript")
            .args(["-e", "quit app \"Safari\""])
            .status()
            .ok();
    }
    if navigations == 0 {
        return Err(format!("no navigation to {url} captured"));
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
        .arg(format!("--host-resolver-rules=MAP {PLAIN_HOST} 127.0.0.1"))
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

/// Safari, through `open`, once the system keychain trusts the authority the capture server just
/// wrote: Safari has no profile of its own to trust it in. Needs passwordless `sudo`, as CI has.
fn safari(run: &Run<'_>) -> Result<Command, String> {
    let ca = run.ca.ok_or("Safari needs the capture authority")?;
    let trusted = Command::new("sudo")
        .args([
            "security",
            "add-trusted-cert",
            "-d",
            "-r",
            "trustRoot",
            "-k",
        ])
        .arg("/Library/Keychains/System.keychain")
        .arg(ca)
        .status();
    if !trusted.is_ok_and(|status| status.success()) {
        return Err("the system keychain refused the capture authority".to_owned());
    }
    let mut command = Command::new("open");
    command.args(["-W", "-a", "Safari"]);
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
