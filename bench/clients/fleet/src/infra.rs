//! `fleet-infra <cert.pem> [page bytes]` stands in for the web and the exits a scraping fleet
//! reads through: an HTTPS origin speaking HTTP/2 only, a plain HTTP/1.1 origin, and a proxy that
//! takes any login. The proxy tunnels `CONNECT host:443` to the HTTPS origin and any other
//! `CONNECT` to the plain one, and forwards an absolute-form request to the plain origin as a
//! forward proxy does. Every origin answers every path with one HTML page. It writes the HTTPS
//! origin's self-signed certificate, for `1.1.1.1` and `localhost`, to `cert.pem` and prints
//! `{"proxy": port, "http": port, "https": port}`.

use std::io::Write;
use std::sync::Arc;

use bytes::Bytes;
use rustls::ServerConfig;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use twinr as _;

#[path = "measure.rs"]
mod measure;

use measure::BoxError;

const MAX_HEAD: usize = 16 * 1024;

fn main() -> Result<(), BoxError> {
    let mut args = std::env::args().skip(1);
    let cert = args.next().ok_or("usage: fleet-infra <cert.pem> [page bytes]")?;
    let bytes: usize = args.next().map_or(Ok(8192), |text| text.parse())?;
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_io().build()?;
    runtime.block_on(serve(&cert, Bytes::from(page(bytes))))
}

/// An HTML page of `bytes` bytes with enough words that no wall or shell rule fires.
fn page(bytes: usize) -> Vec<u8> {
    let mut html = b"<!doctype html><html><head><title>Fleet page</title></head><body>".to_vec();
    let sentence = b"<p>A product page with a title, a price, a description and reviews from buyers.</p>";
    while html.len() + sentence.len() + 14 < bytes {
        html.extend_from_slice(sentence);
    }
    html.extend_from_slice(b"</body></html>");
    html.resize(bytes.max(html.len()), b' ');
    html
}

async fn serve(cert: &str, page: Bytes) -> Result<(), BoxError> {
    let acceptor = TlsAcceptor::from(Arc::new(tls_config(cert)?));
    let https = TcpListener::bind("127.0.0.1:0").await?;
    let http = TcpListener::bind("127.0.0.1:0").await?;
    let proxy = TcpListener::bind("127.0.0.1:0").await?;
    let ports = (proxy.local_addr()?.port(), http.local_addr()?.port(), https.local_addr()?.port());
    writeln!(
        std::io::stdout().lock(),
        "{{\"proxy\": {}, \"http\": {}, \"https\": {}}}",
        ports.0, ports.1, ports.2
    )?;
    tokio::spawn(accept_https(https, acceptor, page.clone()));
    tokio::spawn(accept_http(http, page));
    loop {
        let (client, _) = proxy.accept().await?;
        client.set_nodelay(true)?;
        tokio::spawn(tunnel(client, ports.1, ports.2));
    }
}

fn tls_config(cert: &str) -> Result<ServerConfig, BoxError> {
    let key = rcgen::KeyPair::generate()?;
    let names = ["1.1.1.1", "localhost"].map(str::to_owned);
    let certificate = rcgen::CertificateParams::new(names)?.self_signed(&key)?;
    std::fs::write(cert, certificate.pem())?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![certificate.der().clone()], key)?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}

async fn accept_https(listener: TcpListener, acceptor: TlsAcceptor, page: Bytes) {
    while let Ok((tcp, _)) = listener.accept().await {
        tokio::spawn(serve_h2(acceptor.clone(), tcp, page.clone()));
    }
}

async fn serve_h2(acceptor: TlsAcceptor, tcp: TcpStream, page: Bytes) -> Result<(), BoxError> {
    tcp.set_nodelay(true)?;
    let tls = acceptor.accept(tcp).await?;
    let mut connection = h2::server::Builder::new()
        .max_concurrent_streams(256)
        .initial_window_size(1 << 20)
        .handshake(tls)
        .await?;
    while let Some(accepted) = connection.accept().await {
        let (_, mut respond) = accepted?;
        let head = http::Response::builder()
            .status(200)
            .header("content-type", "text/html; charset=utf-8")
            .header("content-length", page.len())
            .body(())?;
        let mut body = respond.send_response(head, false)?;
        body.send_data(page.clone(), true)?;
    }
    Ok(())
}

async fn accept_http(listener: TcpListener, page: Bytes) {
    while let Ok((tcp, _)) = listener.accept().await {
        tokio::spawn(serve_http1(tcp, page.clone()));
    }
}

/// Answers every request on a kept-alive connection; requests carry no body.
async fn serve_http1(mut tcp: TcpStream, page: Bytes) -> Result<(), BoxError> {
    tcp.set_nodelay(true)?;
    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {}\r\n\r\n",
        page.len()
    );
    let answer = [head.as_bytes(), &page].concat();
    let mut unread = Vec::new();
    loop {
        while !unread.windows(4).any(|end| end == b"\r\n\r\n") {
            if !fill(&mut tcp, &mut unread).await? {
                return Ok(());
            }
        }
        let end = unread.windows(4).position(|end| end == b"\r\n\r\n").unwrap_or_default();
        unread.drain(..end + 4);
        tcp.write_all(&answer).await?;
    }
}

async fn fill(tcp: &mut TcpStream, unread: &mut Vec<u8>) -> Result<bool, BoxError> {
    let mut chunk = [0; 4096];
    let read = tcp.read(&mut chunk).await?;
    unread.extend_from_slice(chunk.get(..read).unwrap_or_default());
    if unread.len() > MAX_HEAD {
        return Err("head too long".into());
    }
    Ok(read > 0)
}

async fn tunnel(mut client: TcpStream, http: u16, https: u16) -> Result<(), BoxError> {
    let mut head = Vec::new();
    while !head.windows(4).any(|end| end == b"\r\n\r\n") {
        if !fill(&mut client, &mut head).await? {
            return Ok(());
        }
    }
    let text = String::from_utf8_lossy(&head);
    let connect = text.strip_prefix("CONNECT ").and_then(|rest| rest.split(' ').next());
    let port = match connect {
        Some(authority) if authority.ends_with(":443") => https,
        _ => http,
    };
    let mut origin = TcpStream::connect(("127.0.0.1", port)).await?;
    origin.set_nodelay(true)?;
    if connect.is_some() {
        client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
    } else {
        origin.write_all(&head).await?;
    }
    copy_bidirectional(&mut client, &mut origin).await?;
    Ok(())
}
