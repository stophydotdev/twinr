//! `twinr-capture [--listen 127.0.0.1:8443] [--out captures] [--browser LABEL] [--client-hints]
//! [--http1]` serves HTTPS, and plain HTTP on the same port, and writes one JSON capture per
//! connection. Open `https://localhost:8443/` in the browser to capture, telling it to accept the
//! self-signed certificate. `--http1` offers HTTP/1.1 over TLS in place of HTTP/2.
//!
//! `twinr-capture profile --base PROFILE --os-values OS_JSON --os OS --out PROFILE
//! [--golden NAME.capture.json] CAPTURE...` makes a browser profile from the captures of one
//! build, and copies its golden captures: HTTP/2 to `NAME.capture.json`, and HTTP/1.1 by TLS and by
//! plain `http` to `NAME.http1.capture.json` and `NAME.plain.capture.json`.

use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use twinr_capture::Capture;
use twinr_capture::profile::Profile;
use twinr_capture::server::CaptureServer;

const USAGE: &str = "usage: twinr-capture [--listen 127.0.0.1:8443] [--out captures] [--browser LABEL] [--client-hints] [--http1]
       twinr-capture profile --base PROFILE --os-values OS_JSON --os OS --out PROFILE [--golden NAME.capture.json] CAPTURE...";

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let ran = if args.first().is_some_and(|command| command == "profile") {
        profile(args.split_off(1))
    } else {
        serve(args)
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
    let mut browser = None;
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
    let port = server.local_addr()?.port();
    let into = out.display();
    writeln!(
        io::stdout().lock(),
        "capturing https://localhost:{port}/ into {into}"
    )?;
    Ok(server.serve(&out)?)
}

fn profile(args: Vec<String>) -> Result<(), Box<dyn Error>> {
    let (mut base, mut os_values, mut os, mut out, mut golden) = (None, None, None, None, None);
    let mut captures = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let slot = match arg.as_str() {
            "--base" => &mut base,
            "--os-values" => &mut os_values,
            "--os" => &mut os,
            "--out" => &mut out,
            "--golden" => &mut golden,
            _ => {
                captures.push(Capture::from_json(&fs::read_to_string(&arg)?)?);
                continue;
            }
        };
        *slot = Some(args.next().ok_or(USAGE)?);
    }
    let (Some(base), Some(os_values), Some(os), Some(out)) = (base, os_values, os, out) else {
        return Err(USAGE.into());
    };
    let (base, os_values) = (fs::read_to_string(base)?, fs::read_to_string(os_values)?);
    let profile = Profile::new(&base, &os_values, &os, &captures)?;
    let mut stderr = io::stderr().lock();
    for note in &profile.notes {
        writeln!(stderr, "{out}: {note}")?;
    }
    fs::write(&out, profile.json)?;
    let Some(path) = golden else {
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
