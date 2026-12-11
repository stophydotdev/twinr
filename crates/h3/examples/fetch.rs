//! Fetches a URL over HTTP/3 with Chrome 159's QUIC, TLS and HTTP/3, and prints the status,
//! the headers and the body's length.
//!
//! `cargo run -p twinr-h3 --example fetch -- https://www.google.com/`

use std::io::{self, Write as _};
use std::net::ToSocketAddrs;
use std::time::{Duration, Instant};

use serde::Deserialize;
use tokio::net::UdpSocket;
use twinr_h2::{Field, Request};
use twinr_h3::{H3Spec, Persona, QuicSpec, connect};
use twinr_tls::{Roots, TlsConnector, TlsSpec};

#[derive(Deserialize)]
struct Spec {
    quic: QuicSpec,
    h3: H3Spec,
    quic_tls: TlsSpec,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::args().nth(1).ok_or("usage: fetch <https url>")?;
    let rest = url.strip_prefix("https://").ok_or("https only")?;
    let (host, path) = rest
        .split_once('/')
        .map_or((rest, "/".to_owned()), |(host, path)| {
            (host, format!("/{path}"))
        });
    let spec: Spec = serde_json::from_str(include_str!("../testdata/chrome159.json"))?;
    let tls = TlsConnector::new(&spec.quic_tls, &Roots::System)?;
    let address = (host, 443).to_socket_addrs()?.next().ok_or("no address")?;
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    socket.connect(address).await?;
    let persona = Persona {
        tls: &tls,
        quic: &spec.quic,
        h3: &spec.h3,
    };
    let started = Instant::now();
    let (client, driver) = connect(socket, host, persona, Duration::from_secs(10)).await?;
    let handshake = started.elapsed();
    tokio::spawn(driver.run());
    let request = Request::new("GET", "https", host.to_owned(), path)
        .header("user-agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36")
        .header("accept", "*/*")
        .header("priority", "u=1, i");
    let response = client.send(request, 256 << 20).await?;
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "{address} handshake {handshake:?}, total {:?}",
        started.elapsed()
    )?;
    writeln!(out, "status {}", response.status)?;
    for Field { name, value } in &response.headers {
        let (name, value) = (
            String::from_utf8_lossy(name),
            String::from_utf8_lossy(value),
        );
        writeln!(out, "{name}: {value}")?;
    }
    writeln!(out, "body {} bytes", response.body.len())?;
    Ok(())
}
