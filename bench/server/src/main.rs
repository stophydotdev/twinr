//! `bench-server <cert.pem>` serves one fixed HTML page on every path over TLS and HTTP/2 only,
//! with a fresh self-signed certificate for `localhost` and `localtest.me`, a public name whose DNS
//! answers `127.0.0.1`, it writes to `cert.pem` for clients to
//! trust. It prints `<https port> <stats port> <page bytes>`; each connection to the stats port
//! reads `<requests> <connections> <open connections> <failed handshakes>`. `/critical-ch`
//! answers with `accept-ch` and `critical-ch` naming the high-entropy client hints, as a site
//! that needs them does, and `/rtt/<ms>/critical-ch` the same `<ms>` milliseconds late, to stand for
//! a server that far away.

use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use rustls::ServerConfig;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, server};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

const PAGE: &[u8] = include_bytes!("page.html");
const MAX_CONCURRENT_STREAMS: u32 = 256;
const HINTS: &str = "sec-ch-ua-arch, sec-ch-ua-bitness, sec-ch-ua-full-version-list, sec-ch-ua-model, sec-ch-ua-platform-version";

#[derive(Default)]
struct Counters {
    requests: AtomicU64,
    connections: AtomicU64,
    open: AtomicU64,
    failed: AtomicU64,
}

fn main() -> Result<(), BoxError> {
    let cert_path = std::env::args()
        .nth(1)
        .ok_or("usage: bench-server <cert.pem>")?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_io()
        .enable_time()
        .build()?;
    runtime.block_on(serve(&cert_path))
}

async fn serve(cert_path: &str) -> Result<(), BoxError> {
    let acceptor = TlsAcceptor::from(Arc::new(tls_config(cert_path)?));
    let https = match TcpListener::bind("[::]:0").await {
        Ok(both_families) => both_families,
        Err(_) => TcpListener::bind("0.0.0.0:0").await?,
    };
    let stats = TcpListener::bind("127.0.0.1:0").await?;
    let counters = Arc::new(Counters::default());
    let (https_port, stats_port) = (https.local_addr()?.port(), stats.local_addr()?.port());
    writeln!(
        std::io::stdout().lock(),
        "{https_port} {stats_port} {}",
        PAGE.len()
    )?;
    tokio::spawn(report(stats, Arc::clone(&counters)));
    loop {
        let (tcp, _) = https.accept().await?;
        tcp.set_nodelay(true)?;
        tokio::spawn(connection(acceptor.clone(), tcp, Arc::clone(&counters)));
    }
}

#[expect(
    deprecated,
    reason = "ring has no post-quantum key exchange, so every client agrees on X25519 here; \
              aws-lc-rs would add a CMake build the benchmark machine has no disk for"
)]
fn tls_config(cert_path: &str) -> Result<ServerConfig, BoxError> {
    let key = rcgen::KeyPair::generate()?;
    let names = ["localhost", "localtest.me", "127.0.0.1", "::1"].map(str::to_owned);
    let certificate = rcgen::CertificateParams::new(names)?.self_signed(&key)?;
    std::fs::write(cert_path, certificate.pem())?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![certificate.der().clone()], key)?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}

async fn connection(acceptor: TlsAcceptor, tcp: TcpStream, counters: Arc<Counters>) {
    counters.connections.fetch_add(1, Ordering::Relaxed);
    counters.open.fetch_add(1, Ordering::Relaxed);
    match handshake(acceptor, tcp).await {
        Ok(h2) => serve_streams(h2, &counters).await,
        Err(_) => {
            counters.failed.fetch_add(1, Ordering::Relaxed);
        }
    }
    counters.open.fetch_sub(1, Ordering::Relaxed);
}

type Connection = h2::server::Connection<server::TlsStream<TcpStream>, Bytes>;

async fn handshake(acceptor: TlsAcceptor, tcp: TcpStream) -> Result<Connection, BoxError> {
    let tls = acceptor.accept(tcp).await?;
    let mut builder = h2::server::Builder::new();
    builder.max_concurrent_streams(MAX_CONCURRENT_STREAMS);
    Ok(builder.handshake(tls).await?)
}

async fn serve_streams(mut h2: Connection, counters: &Counters) {
    while let Some(Ok((request, respond))) = h2.accept().await {
        let path = request.uri().path();
        let hinted = path.ends_with("/critical-ch");
        let late = path
            .strip_prefix("/rtt/")
            .and_then(|rest| rest.split('/').next()?.parse().ok());
        let answered = match late {
            Some(millis) => {
                drop(tokio::spawn(answer_late(respond, hinted, millis)));
                true
            }
            None => answer(respond, hinted).is_ok(),
        };
        counters
            .requests
            .fetch_add(u64::from(answered), Ordering::Relaxed);
    }
}

async fn answer_late(respond: h2::server::SendResponse<Bytes>, hinted: bool, millis: u64) {
    tokio::time::sleep(std::time::Duration::from_millis(millis)).await;
    answer(respond, hinted).ok();
}

fn answer(mut respond: h2::server::SendResponse<Bytes>, hinted: bool) -> Result<(), BoxError> {
    let mut head = http::Response::builder()
        .status(200)
        .header("content-type", "text/html; charset=utf-8")
        .header("content-length", PAGE.len());
    if hinted {
        head = head.header("accept-ch", HINTS).header("critical-ch", HINTS);
    }
    let head = head.body(())?;
    let mut body = respond.send_response(head, false)?;
    body.send_data(Bytes::from_static(PAGE), true)?;
    Ok(())
}

async fn report(stats: TcpListener, counters: Arc<Counters>) -> Result<(), BoxError> {
    loop {
        let (mut peer, _) = stats.accept().await?;
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let line = format!(
            "{} {} {} {}\n",
            read(&counters.requests),
            read(&counters.connections),
            read(&counters.open),
            read(&counters.failed),
        );
        peer.write_all(line.as_bytes()).await?;
    }
}
