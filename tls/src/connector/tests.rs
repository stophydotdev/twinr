pub(crate) mod wire;

use boring::x509::X509VerifyError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::testing::{Alps, CertificateCounter, Server, alps_at, chromium_156};
use crate::{Alpn, AlpsCodepoint, Error, Roots, TlsConnector, TlsStream, negotiated_alpn};

async fn ping(stream: &mut TlsStream<TcpStream>) {
    stream.write_all(b"ping").await.unwrap();
    let mut echo = [0_u8; 4];
    stream.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"ping");
}

#[tokio::test]
async fn handshake_verifies_and_decompresses_a_compressed_certificate() {
    let compressions = CertificateCounter::default();
    let server = Server::new("example.test", Some(compressions.clone()));
    let (address, peer) = server.serve_once().await;
    let roots = Roots::Pem(server.certificate_pem.clone());
    let connector = TlsConnector::new(&chromium_156(), &roots).unwrap();
    let socket = TcpStream::connect(address).await.unwrap();
    let mut stream = connector.connect("example.test", socket).await.unwrap();

    assert_eq!(negotiated_alpn(&stream), Some(Alpn::H2));
    assert_eq!(twinr_ffi::peer_application_settings(stream.ssl()), None);
    ping(&mut stream).await;
    assert_eq!(compressions.count(), 1);
    assert_eq!(
        peer.await.unwrap(),
        None,
        "a server without ALPS negotiates none"
    );
}

#[tokio::test]
async fn alps_is_negotiated_with_a_server_that_speaks_it_at_the_spec_codepoint() {
    for codepoint in [AlpsCodepoint::New, AlpsCodepoint::Old] {
        let alps = Alps {
            new_codepoint: codepoint == AlpsCodepoint::New,
            settings: b"server settings",
        };
        let server = Server::with_alps("example.test", alps);
        let (address, peer) = server.serve_once().await;
        let roots = Roots::Pem(server.certificate_pem.clone());
        let connector = TlsConnector::new(&alps_at(chromium_156(), codepoint), &roots).unwrap();
        let socket = TcpStream::connect(address).await.unwrap();
        let mut stream = connector.connect("example.test", socket).await.unwrap();

        assert_eq!(negotiated_alpn(&stream), Some(Alpn::H2));
        assert_eq!(
            twinr_ffi::peer_application_settings(stream.ssl()),
            Some(alps.settings)
        );
        ping(&mut stream).await;
        assert_eq!(peer.await.unwrap(), Some(Vec::new()), "{codepoint:?}");
    }
}

async fn rejection(server: &Server, roots: Roots, host: &str) -> Error {
    let (address, _peer) = server.serve_once().await;
    let connector = TlsConnector::new(&chromium_156(), &roots).unwrap();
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
    let connector = TlsConnector::new(&chromium_156(), &Roots::System).unwrap();
    let socket = TcpStream::connect(address).await.unwrap();
    let result = connector.connect("example.test", socket).await;
    peer.await.unwrap();
    assert!(matches!(result, Err(Error::Handshake(_))), "{result:?}");
}

#[test]
fn roots_without_a_certificate_are_refused() {
    let result = TlsConnector::new(&chromium_156(), &Roots::Pem(b"not a pem".to_vec()));
    assert!(matches!(result, Err(Error::NoRoots)));
}
