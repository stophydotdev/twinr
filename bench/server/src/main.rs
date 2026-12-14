//! `bench-server <cert.pem>` serves one fixed HTML page on every path over TLS and HTTP/2 only,
//! with a fresh self-signed certificate for `localhost` it writes to `cert.pem` for clients to
//! trust. It prints `<https port> <stats port> <page bytes>`; each connection to the stats port
//! reads `<requests> <connections> <open connections> <failed handshakes>`.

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

#[derive(Default)]
struct Counters {
    api: bool,
    sequence: AtomicU64,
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
        .build()?;
    runtime.block_on(serve(&cert_path))
}

async fn serve(cert_path: &str) -> Result<(), BoxError> {
    let acceptor = TlsAcceptor::from(Arc::new(tls_config(cert_path)?));
    let https = TcpListener::bind("[::]:0").await?;
    let stats = TcpListener::bind("127.0.0.1:0").await?;
    let api = std::env::var_os("BENCH_API").is_some();
    let counters = Arc::new(Counters {
        api,
        ..Counters::default()
    });
    let (https_port, stats_port) = (https.local_addr()?.port(), stats.local_addr()?.port());
    writeln!(
        std::io::stdout().lock(),
        "{https_port} {stats_port} {}",
        if api { API_PAGE.len() } else { PAGE.len() }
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
    let names = ["localhost", "127.0.0.1", "::1"].map(str::to_owned);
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
    while let Some(Ok((_, respond))) = h2.accept().await {
        let answered = answer(respond, counters).is_ok();
        counters
            .requests
            .fetch_add(u64::from(answered), Ordering::Relaxed);
    }
}

const API_PAGE: &[u8] = &[b'x'; 8192];

fn answer(
    mut respond: h2::server::SendResponse<Bytes>,
    counters: &Counters,
) -> Result<(), BoxError> {
    let (page, head) = if counters.api {
        let sequence = counters.sequence.fetch_add(1, Ordering::Relaxed);
        let head = http::Response::builder()
            .header("x-request-id", sequence)
            .header("etag", format!("\"{sequence}\""))
            .header("cache-control", "no-store")
            .header("content-type", "application/octet-stream");
        (API_PAGE, head)
    } else {
        (
            PAGE,
            http::Response::builder().header("content-type", "text/html; charset=utf-8"),
        )
    };
    let head = head
        .status(200)
        .header("content-length", page.len())
        .body(())?;
    let mut body = respond.send_response(head, false)?;
    body.send_data(Bytes::from_static(page), true)?;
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
