//! Test helpers: the Chromium 156 spec, a raw capture of a ClientHello, and a local TLS server.

mod server;

pub(crate) use server::{Alps, CertificateCounter, Server};

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

use crate::hello::{ClientHello, HelloRecords, read_client_hello};
use crate::spec::Extension;
use crate::{AlpsCodepoint, Error, Gap, Roots, TlsConnector, TlsSpec};

pub(crate) const CHROMIUM_156: &str = include_str!("../testdata/chromium-156-linux.json");

pub(crate) const ALPS: u16 = 0x44cd;
pub(crate) const TRUST_ANCHORS: u16 = 0xca34;

pub(crate) fn chromium_156() -> TlsSpec {
    serde_json::from_str(CHROMIUM_156).unwrap()
}

pub(crate) fn without(mut spec: TlsSpec, kinds: &[u16]) -> TlsSpec {
    spec.extensions
        .retain(|extension| !kinds.contains(&extension.kind().0));
    spec
}

/// `spec` with its ALPS at `at`.
pub(crate) fn alps_at(mut spec: TlsSpec, at: AlpsCodepoint) -> TlsSpec {
    for extension in &mut spec.extensions {
        if let Extension::ApplicationSettings { codepoint, .. } = extension {
            *codepoint = at;
        }
    }
    spec
}

/// The gaps building a connector for `spec` reports; empty when it builds.
pub(crate) fn gaps(spec: &TlsSpec) -> Vec<Gap> {
    match TlsConnector::new(spec, &Roots::System) {
        Err(Error::Unsupported(gaps)) => gaps,
        Err(error) => panic!("{error}"),
        Ok(_) => Vec::new(),
    }
}

/// Dials a local listener with `connector` and returns the ClientHello records it sends.
pub(crate) async fn capture(
    connector: &TlsConnector,
    server_name: &str,
) -> (HelloRecords, ClientHello) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(read_records(listener));
    let stream = TcpStream::connect(address).await.unwrap();
    let handshake = connector.connect(server_name, stream);
    let (records, _) = tokio::join!(server, handshake);
    let records = records.unwrap();
    let hello = ClientHello::parse(&records.message).unwrap();
    (records, hello)
}

async fn read_records(listener: TcpListener) -> HelloRecords {
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut wire = Vec::new();
    loop {
        let mut chunk = [0_u8; 4096];
        let read = socket.read(&mut chunk).await.unwrap();
        wire.extend_from_slice(&chunk[..read]);
        if let Ok(records) = read_client_hello(&mut wire.as_slice()) {
            return records;
        }
    }
}
