//! Test helpers: a parsed ClientHello, a raw capture of one, and a local TLS server.

mod hello;
mod server;

pub(crate) use hello::{ClientHello, is_grease};
pub(crate) use server::{CertificateCounter, Server};

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

use crate::{TlsConnector, TlsSpec};

pub(crate) const CHROMIUM_156: &str = include_str!("../testdata/chromium-156-linux.json");

pub(crate) fn chromium_156() -> TlsSpec {
    serde_json::from_str(CHROMIUM_156).unwrap()
}

/// Dials a local listener with `connector` and returns the first TLS record it sends.
pub(crate) async fn capture(connector: &TlsConnector, server_name: &str) -> ClientHello {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut header = [0_u8; 5];
        socket.read_exact(&mut header).await.unwrap();
        let mut record = header.to_vec();
        record.resize(
            5 + usize::from(u16::from_be_bytes([header[3], header[4]])),
            0,
        );
        socket.read_exact(&mut record[5..]).await.unwrap();
        record
    });
    let stream = TcpStream::connect(address).await.unwrap();
    let handshake = connector.connect(server_name, stream);
    let (record, _) = tokio::join!(server, handshake);
    ClientHello::parse(&record.unwrap()).unwrap()
}
