//! `twinr-capture [--listen 127.0.0.1:8443] [--out captures]` serves HTTPS and writes one JSON
//! capture per connection. Open `https://localhost:8443/` in the browser to capture, telling it to
//! accept the self-signed certificate.

use std::error::Error;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use twinr_capture::server::CaptureServer;

const USAGE: &str = "usage: twinr-capture [--listen 127.0.0.1:8443] [--out captures]";

fn main() -> ExitCode {
    if let Err(error) = run() {
        writeln!(io::stderr().lock(), "{error}").ok();
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run() -> Result<(), Box<dyn Error>> {
    let mut listen = "127.0.0.1:8443".to_owned();
    let mut out = PathBuf::from("captures");
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().ok_or(USAGE)?;
        match flag.as_str() {
            "--listen" => listen = value,
            "--out" => out = PathBuf::from(value),
            _ => return Err(USAGE.into()),
        }
    }
    let server = CaptureServer::bind(&listen)?;
    let port = server.local_addr()?.port();
    let into = out.display();
    writeln!(
        io::stdout().lock(),
        "capturing https://localhost:{port}/ into {into}"
    )?;
    Ok(server.serve(&out)?)
}
