//! `twinr-capture [--listen 127.0.0.1:8443] [--out captures] [--browser LABEL] [--trust CA.der]
//! [--client-hints] [--http1]` serves HTTPS, and plain HTTP on the same port, and writes one JSON
//! capture per connection. Open `https://localhost:8443/` in the browser to capture, telling it to
//! accept the certificate or to trust the authority `--trust` writes in DER.
//! `--http1` offers HTTP/1.1 over TLS in place of HTTP/2.
//!
//! `twinr-capture profile --base PROFILE [--browser NAME] --os-values OS_JSON --os OS --out PROFILE
//! [--golden NAME.capture.json] CAPTURE...` makes a browser profile from the captures of one
//! build, and copies its golden captures: HTTP/2 to `NAME.capture.json`, and HTTP/1.1 by TLS and by
//! plain `http` to `NAME.http1.capture.json` and `NAME.plain.capture.json`.
//!
//! `twinr-capture os-values --profile PROFILE --os OS [--out OS_JSON] [--golden CAPTURE]
//! CAPTURE...` reads what the same build puts in that profile on another operating system, checks
//! it differs there in nothing else, and writes those values and its golden capture.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use twinr_capture::Capture;
use twinr_capture::profile::{OsProfile, Profile};
use twinr_capture::server::CaptureServer;

const USAGE: &str = "usage: twinr-capture [--listen 127.0.0.1:8443] [--out captures] [--browser LABEL] [--trust CA.der] [--client-hints] [--http1]
       twinr-capture profile --base PROFILE [--browser NAME] --os-values OS_JSON --os OS --out PROFILE [--golden NAME.capture.json] CAPTURE...
       twinr-capture os-values --profile PROFILE --os OS [--out OS_JSON] [--golden CAPTURE] CAPTURE...";

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let ran = match args.first().map(String::as_str) {
        Some("profile") => profile(args.split_off(1)),
        Some("os-values") => os_values(args.split_off(1)),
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
    let (mut client_hints, mut http1) = (false, false);
    let mut args = args.into_iter();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--client-hints" => client_hints = true,
            "--http1" => http1 = true,
            _ => {}
        }
        if matches!(flag.as_str(), "--client-hints" | "--http1") {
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
    if client_hints {
        server = server.ask_client_hints();
    }
    if http1 {
        server = server.http1();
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
