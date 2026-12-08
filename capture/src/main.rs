//! `twinr-capture`: serves HTTPS on a local port and writes one JSON capture per connection.
//!
//! `twinr-capture [--listen 127.0.0.1:8443] [--out captures]`, then open `https://localhost:8443/` in the
//! browser to capture, telling it to accept the self-signed certificate.

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use twinr_capture::server::CaptureServer;

const USAGE: &str = "usage: twinr-capture [--listen 127.0.0.1:8443] [--out captures]";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            writeln!(io::stderr().lock(), "{message}").ok();
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut listen = "127.0.0.1:8443".to_owned();
    let mut out = PathBuf::from("captures");
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().ok_or(USAGE)?;
        match flag.as_str() {
            "--listen" => listen = value,
            "--out" => out = PathBuf::from(value),
            _ => return Err(USAGE.to_owned()),
        }
    }
    let server = CaptureServer::bind(&listen).map_err(|error| error.to_string())?;
    let port = server
        .local_addr()
        .map_err(|error| error.to_string())?
        .port();
    writeln!(
        io::stdout().lock(),
        "capturing https://localhost:{port}/ into {}",
        out.display()
    )
    .map_err(|error| error.to_string())?;
    server.serve(&out).map_err(|error| error.to_string())
}
