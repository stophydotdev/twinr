//! `twinr-capture [--listen 127.0.0.1:8443] [--out captures] [--browser LABEL] [--trust CA.der]
//! [--client-hints] [--http1] [--extended-connect] [--subresources] [--resume | --resume-tls12]` serves HTTPS, and plain
//! HTTP on the same port, and writes one JSON capture per connection. Open
//! `https://localhost:8443/` in the browser to capture, telling it to accept the certificate or to
//! trust the authority `--trust` writes in DER.
//! `--http1` offers HTTP/1.1 over TLS in place of HTTP/2. `--extended-connect` lets the page at
//! `/websocket` open its sockets over HTTP/2. `--subresources` serves pages that fetch, load
//! scripts and styles, and frame others. `--resume` issues session tickets, so the browser's second connection resumes;
//! `--resume-tls12` does it over TLS 1.2.
//!
//! `twinr-capture profile --base PROFILE [--browser NAME] --os-values OS_JSON --os OS --out PROFILE
//! [--golden NAME.capture.json] CAPTURE...` makes a browser profile from the captures of one
//! build, and copies its golden captures: HTTP/2 to `NAME.capture.json`, HTTP/1.1 by TLS and by
//! plain `http` to `NAME.http1.capture.json` and `NAME.plain.capture.json`, and the ClientHello that
//! resumed to `NAME.resumed.capture.json`.
//!
//! `twinr-capture os-values --profile PROFILE --os OS [--out OS_JSON] [--golden CAPTURE]
//! CAPTURE...` reads what the same build puts in that profile on another operating system, checks
//! it differs there in nothing else, and writes those values and its golden capture.
//!
//! `twinr-capture subresources --profile PROFILE --golden NAME DIRECTORY` reads how a profile's
//! browser sends its pages' own requests from `--subresources` captures in a folder of DIRECTORY
//! for each mode. It writes that to `NAME.page.json`, unless the release before sends the same, and
//! the golden captures of each mode beside it, such as `NAME.h2.frames.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use twinr_capture::Capture;
use twinr_capture::profile::{OsProfile, Profile, Subresources};
use twinr_capture::server::CaptureServer;

const USAGE: &str = "usage: twinr-capture [--listen 127.0.0.1:8443] [--out captures] [--browser LABEL] [--trust CA.der] [--client-hints] [--http1] [--extended-connect] [--subresources] [--resume | --resume-tls12]
       twinr-capture profile --base PROFILE [--browser NAME] --os-values OS_JSON --os OS --out PROFILE [--golden NAME.capture.json] CAPTURE...
       twinr-capture os-values --profile PROFILE --os OS [--out OS_JSON] [--golden CAPTURE] CAPTURE...
       twinr-capture subresources --profile PROFILE --golden NAME DIRECTORY";

const SWITCHES: [&str; 6] = [
    "--client-hints",
    "--http1",
    "--extended-connect",
    "--subresources",
    "--resume",
    "--resume-tls12",
];

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let ran = match args.first().map(String::as_str) {
        Some("profile") => profile(args.split_off(1)),
        Some("os-values") => os_values(args.split_off(1)),
        Some("subresources") => subresources(&args.split_off(1)),
        _ => serve(args),
    };
    if let Err(error) = ran {
        writeln!(io::stderr().lock(), "{error}").ok();
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn serve(args: Vec<String>) -> Result<(), Box<dyn Error>> {
    let mut listen = "127.0.0.1:8443".to_owned();
    let mut out = PathBuf::from("captures");
    let (mut browser, mut trust) = (None, None);
    let mut switches = BTreeSet::new();
    let mut args = args.into_iter();
    while let Some(flag) = args.next() {
        if SWITCHES.contains(&flag.as_str()) {
            switches.insert(flag);
            continue;
        }
        let value = args.next().ok_or(USAGE)?;
        match flag.as_str() {
            "--listen" => listen = value,
            "--out" => out = PathBuf::from(value),
            "--browser" => browser = Some(value),
            "--trust" => trust = Some(PathBuf::from(value)),
            _ => return Err(USAGE.into()),
        }
    }
    let mut server = CaptureServer::bind(&listen)?;
    if switches.contains("--client-hints") {
        server = server.ask_client_hints();
    }
    if switches.contains("--http1") {
        server = server.http1();
    }
    if switches.contains("--extended-connect") {
        server = server.extended_connect();
    }
    if switches.contains("--subresources") {
        server = server.subresources();
    }
    if switches.contains("--resume") {
        server = server.resume();
    }
    if switches.contains("--resume-tls12") {
        server = server.resume_tls12()?;
    }
    if let Some(browser) = browser {
        server = server.browser(browser);
    }
    if let Some(trust) = trust {
        fs::write(trust, server.certificate())?;
    }
    let port = server.local_addr()?.port();
    let into = out.display();
    writeln!(
        io::stdout().lock(),
        "capturing https://localhost:{port}/ into {into}"
    )?;
    Ok(server.serve(&out)?)
}

fn profile(args: Vec<String>) -> Result<(), Box<dyn Error>> {
    let (mut flags, captures) = parse(
        args,
        &[
            "--base",
            "--browser",
            "--os-values",
            "--os",
            "--out",
            "--golden",
        ],
    )?;
    let mut take = |flag: &str| flags.remove(flag).ok_or(USAGE);
    let (base, os_values, os, out) = (
        take("--base")?,
        take("--os-values")?,
        take("--os")?,
        take("--out")?,
    );
    let (mut base, os_values) = (fs::read_to_string(base)?, fs::read_to_string(os_values)?);
    if let Some(browser) = flags.remove("--browser") {
        let mut renamed: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&base)?;
        renamed.insert("browser".to_owned(), browser.into());
        base = serde_json::to_string(&renamed)?;
    }
    let profile = Profile::new(&base, &os_values, &os, &captures)?;
    let mut stderr = io::stderr().lock();
    for note in &profile.notes {
        writeln!(stderr, "{out}: {note}")?;
    }
    fs::write(&out, profile.json)?;
    let Some(path) = flags.remove("--golden") else {
        return Ok(());
    };
    let name = path.strip_suffix(".capture.json").ok_or(USAGE)?;
    let goldens = [
        (Some(profile.golden), path.clone()),
        (profile.http1_golden, format!("{name}.http1.capture.json")),
        (profile.plain_golden, format!("{name}.plain.capture.json")),
    ];
    for (index, file) in goldens {
        if let Some(capture) = index.and_then(|index| captures.get(index)) {
            fs::write(file, capture.to_json()?)?;
        }
    }
    let resumed = profile.resumed_golden.and_then(|index| captures.get(index));
    if let Some(resumed) = resumed {
        let mut hello = resumed.clone();
        hello.http2 = None;
        fs::write(format!("{name}.resumed.capture.json"), hello.to_json()?)?;
    }
    Ok(())
}

fn os_values(args: Vec<String>) -> Result<(), Box<dyn Error>> {
    let (mut flags, captures) = parse(args, &["--profile", "--os", "--out", "--golden"])?;
    let mut take = |flag: &str| flags.remove(flag).ok_or(USAGE);
    let (profile, os) = (fs::read_to_string(take("--profile")?)?, take("--os")?);
    let made = OsProfile::new(&profile, &os, &captures)?;
    if let Some(out) = flags.remove("--out") {
        fs::write(out, &made.json)?;
    }
    if let Some(path) = flags.remove("--golden") {
        let capture = captures.get(made.golden).ok_or(USAGE)?;
        fs::write(path, capture.to_json()?)?;
    }
    Ok(())
}

fn subresources(args: &[String]) -> Result<(), Box<dyn Error>> {
    let [flag, profile, golden, name, directory] = args else {
        return Err(USAGE.into());
    };
    if (flag.as_str(), golden.as_str()) != ("--profile", "--golden") {
        return Err(USAGE.into());
    }
    let mut captures = BTreeMap::new();
    for mode in Subresources::MODES {
        let read = |entry: io::Result<fs::DirEntry>| -> Result<Capture, Box<dyn Error>> {
            Ok(Capture::from_json(&fs::read_to_string(entry?.path())?)?)
        };
        let files = fs::read_dir(Path::new(directory).join(mode))?;
        captures.insert(mode.to_owned(), files.map(read).collect::<Result<_, _>>()?);
    }
    let made = Subresources::new(&fs::read_to_string(profile)?, &captures)?;
    let page = PathBuf::from(format!("{name}.page.json"));
    if earlier_page(&page)?.as_ref() == Some(&made.json) {
        if page.exists() {
            fs::remove_file(&page)?;
        }
    } else {
        fs::write(&page, made.json)?;
    }
    for (golden, sent) in made.goldens {
        let json = serde_json::to_string_pretty(&sent)? + "\n";
        fs::write(format!("{name}.{golden}.json"), json)?;
    }
    Ok(())
}

/// The page data the release before `page`'s has, `MAJOR.page.json` beside it: the newest older one.
fn earlier_page(page: &Path) -> Result<Option<String>, Box<dyn Error>> {
    let major = |path: &Path| -> Option<u32> {
        let name = path.file_name()?.to_str()?;
        name.strip_suffix(".page.json")?.parse().ok()
    };
    let directory = page.parent().unwrap_or(Path::new("."));
    let files = fs::read_dir(directory)?.collect::<Result<Vec<_>, _>>()?;
    let pages = files.iter().map(fs::DirEntry::path);
    let older = pages.filter(|path| major(path).is_some_and(|older| Some(older) < major(page)));
    let earlier = older.max_by_key(|path| major(path));
    Ok(earlier.map(fs::read_to_string).transpose()?)
}

type Parsed = (BTreeMap<String, String>, Vec<Capture>);

fn parse(args: Vec<String>, known: &[&str]) -> Result<Parsed, Box<dyn Error>> {
    let (mut flags, mut captures) = (BTreeMap::new(), Vec::new());
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if known.contains(&arg.as_str()) {
            flags.insert(arg, args.next().ok_or(USAGE)?);
        } else {
            captures.push(Capture::from_json(&fs::read_to_string(&arg)?)?);
        }
    }
    Ok((flags, captures))
}
