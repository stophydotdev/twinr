pub(crate) mod wire;

use boring::x509::X509VerifyError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::testing::{CertificateCounter, Server, stock_chromium};
use crate::{Alpn, Error, Roots, TlsConnector, negotiated_alpn};

#[tokio::test]
async fn handshake_verifies_and_decompresses_a_compressed_certificate() {
    let compressions = CertificateCounter::default();
    let server = Server::new("example.test", Some(compressions.clone()));
    let (address, peer) = server.serve_once().await;
    let roots = Roots::Pem(server.certificate_pem.clone());
    let connector = TlsConnector::new(&stock_chromium(), &roots).unwrap();
    let socket = TcpStream::connect(address).await.unwrap();
    let mut stream = connector.connect("example.test", socket).await.unwrap();

    assert_eq!(negotiated_alpn(&stream), Some(Alpn::H2));
    stream.write_all(b"ping").await.unwrap();
    let mut echo = [0_u8; 4];
    stream.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"ping");
    assert_eq!(compressions.count(), 1);
    peer.await.unwrap();
}

async fn rejection(server: &Server, roots: Roots, host: &str) -> Error {
    let (address, _peer) = server.serve_once().await;
    let connector = TlsConnector::new(&stock_chromium(), &roots).unwrap();
    let socket = TcpStream::connect(address).await.unwrap();
    connector.connect(host, socket).await.err().unwrap()
}

#[tokio::test]
async fn untrusted_misnamed_or_common_name_only_certificates_are_rejected() {
    let server = Server::new("example.test", None);
    let pinned = || Roots::Pem(server.certificate_pem.clone());
    let common_name_only = Server::common_name_only("example.test");
    let cases = [
        (
            rejection(&server, Roots::System, "example.test").await,
            X509VerifyError::DEPTH_ZERO_SELF_SIGNED_CERT,
        ),
        (
            rejection(&server, pinned(), "other.test").await,
            X509VerifyError::HOSTNAME_MISMATCH,
        ),
        (
            rejection(
                &common_name_only,
                Roots::Pem(common_name_only.certificate_pem.clone()),
                "example.test",
            )
            .await,
            X509VerifyError::HOSTNAME_MISMATCH,
        ),
    ];
    for (error, expected) in cases {
        assert!(
            matches!(error, Error::Certificate(reason) if reason == expected.error_string()),
            "{error} is not {expected:?}"
        );
    }
}

#[tokio::test]
async fn a_peer_closing_after_the_client_hello_is_a_handshake_error() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut header = [0_u8; 5];
        socket.read_exact(&mut header).await.unwrap();
    });
    let connector = TlsConnector::new(&stock_chromium(), &Roots::System).unwrap();
    let socket = TcpStream::connect(address).await.unwrap();
    let result = connector.connect("example.test", socket).await;
    peer.await.unwrap();
    assert!(matches!(result, Err(Error::Handshake(_))), "{result:?}");
}

#[test]
fn roots_without_a_certificate_are_refused() {
    let result = TlsConnector::new(&stock_chromium(), &Roots::Pem(b"not a pem".to_vec()));
    assert!(matches!(result, Err(Error::NoRoots)));
}
