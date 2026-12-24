use std::collections::HashSet;
use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boring::pkey::PKey;
use boring::ssl::{
    AlpnError, CertificateCompressionAlgorithm, CertificateCompressor, Ssl, SslAcceptor, SslMethod,
    select_next_proto,
};
use boring::x509::{X509, X509VerifyError};
use rcgen::{CertificateParams, DnType, KeyPair};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

use crate::hello::is_grease;
use crate::testing::{chromium_156, hello, replaced};
use crate::{
    Alpn, AlpsCodepoint, Error, Roots, TlsConnector, TlsSpec, TlsStream, ffi, negotiated_alpn,
};

const SERVER_SETTINGS: &[u8] = b"server settings";

#[derive(Clone, Default)]
struct Counter(Arc<AtomicUsize>);

impl CertificateCompressor for Counter {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = true;
    const CAN_DECOMPRESS: bool = false;

    fn compress<W: Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let params = brotli::enc::BrotliEncoderParams::default();
        brotli::BrotliCompress(&mut &input[..], output, &params).map(|_| ())
    }
}

struct Server {
    certificate_pem: Vec<u8>,
    compressions: Counter,
    acceptor: SslAcceptor,
    alps: Option<AlpsCodepoint>,
}

impl Server {
    fn new(host: &str, san: bool, alps: Option<AlpsCodepoint>) -> Self {
        let key = KeyPair::generate().unwrap();
        let names: Vec<String> = san.then(|| host.to_owned()).into_iter().collect();
        let mut params = CertificateParams::new(names).unwrap();
        params.distinguished_name.push(DnType::CommonName, host);
        let certificate = X509::from_der(params.self_signed(&key).unwrap().der()).unwrap();
        let compressions = Counter::default();
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        let private_key = PKey::private_key_from_der(&key.serialize_der()).unwrap();
        acceptor.set_private_key(&private_key).unwrap();
        acceptor.set_certificate(&certificate).unwrap();
        acceptor.set_alpn_select_callback(|_, offered| {
            select_next_proto(b"\x02h2", offered).ok_or(AlpnError::NOACK)
        });
        let counting = compressions.clone();
        acceptor
            .add_certificate_compression_algorithm(counting)
            .unwrap();
        Self {
            certificate_pem: certificate.to_pem().unwrap(),
            compressions,
            acceptor: acceptor.build(),
            alps,
        }
    }

    fn roots(&self) -> Roots {
        Roots::Pem(self.certificate_pem.clone())
    }

    async fn handshake(
        &self,
        spec: &TlsSpec,
        roots: Roots,
        host: &str,
    ) -> (Result<TlsStream<TcpStream>, Error>, Option<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut ssl = Ssl::new(self.acceptor.context()).unwrap();
        if let Some(codepoint) = self.alps {
            ffi::set_alps_use_new_codepoint(&mut ssl, codepoint == AlpsCodepoint::New);
            ffi::add_application_settings(&mut ssl, b"h2", SERVER_SETTINGS).unwrap();
        }
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let builder = tokio_boring::SslStreamBuilder::new(ssl, socket);
            let stream = builder.accept().await.ok()?;
            ffi::peer_application_settings(stream.ssl()).map(<[u8]>::to_vec)
        });
        let connector = TlsConnector::new(spec, &roots).unwrap();
        let socket = TcpStream::connect(address).await.unwrap();
        let stream = connector.connect(host, socket).await;
        (stream, peer.await.unwrap())
    }
}

#[tokio::test]
async fn handshakes_decompress_the_certificate_and_send_the_spec_alps_settings_at_its_codepoint() {
    for alps in [None, Some(AlpsCodepoint::New), Some(AlpsCodepoint::Old)] {
        let server = Server::new("example.test", true, alps);
        let codepoint = serde_json::to_string(&alps.unwrap_or(AlpsCodepoint::New)).unwrap();
        let spec = replaced(&[
            ("\"new\"", &codepoint),
            (r#""settings": """#, r#""settings": "c0ffee""#),
        ]);
        let (stream, sent) = server
            .handshake(&spec, server.roots(), "example.test")
            .await;
        let stream = stream.unwrap();
        assert_eq!(negotiated_alpn(&stream), Some(Alpn::H2));
        assert_eq!(server.compressions.0.load(Ordering::SeqCst), 1);
        let received = ffi::peer_application_settings(stream.ssl());
        assert_eq!(received, alps.map(|_| SERVER_SETTINGS), "{alps:?}");
        assert_eq!(sent, alps.map(|_| vec![0xc0, 0xff, 0xee]), "{alps:?}");
    }
}

#[tokio::test]
async fn untrusted_misnamed_or_common_name_only_certificates_are_rejected() {
    let named = Server::new("example.test", true, None);
    let common_name_only = Server::new("example.test", false, None);
    let cases = [
        (
            &named,
            Roots::System,
            "example.test",
            X509VerifyError::DEPTH_ZERO_SELF_SIGNED_CERT,
        ),
        (
            &named,
            named.roots(),
            "other.test",
            X509VerifyError::HOSTNAME_MISMATCH,
        ),
        (
            &common_name_only,
            common_name_only.roots(),
            "example.test",
            X509VerifyError::HOSTNAME_MISMATCH,
        ),
    ];
    for (server, roots, host, expected) in cases {
        let (result, _) = server.handshake(&chromium_156(), roots, host).await;
        let error = result.err().unwrap();
        assert!(
            matches!(error, Error::Certificate(reason) if reason == expected.error_string()),
            "{error} is not {expected:?}"
        );
    }
}

#[tokio::test]
async fn a_host_that_ends_in_a_dot_is_verified_without_it_as_chrome_does() {
    let server = Server::new("example.test", true, None);
    let (result, _) = server
        .handshake(&chromium_156(), server.roots(), "example.test.")
        .await;
    assert!(result.is_ok(), "{:?}", result.err());
}

#[tokio::test]
async fn a_peer_closing_after_the_client_hello_is_a_handshake_error() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.read_exact(&mut [0_u8; 5]).await.unwrap();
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

#[test]
fn each_connection_permutes_the_extensions_anew() {
    let connector = TlsConnector::new(&chromium_156(), &Roots::System).unwrap();
    let orders: HashSet<Vec<u16>> = (0..8)
        .map(|_| {
            let sent = hello(&connector, "example.test");
            let kinds = sent.extensions().iter().map(|extension| extension.kind);
            kinds.filter(|kind| !is_grease(*kind)).collect()
        })
        .collect();
    assert!(
        orders.len() >= 4,
        "8 connections sent {} orders",
        orders.len()
    );
}

#[test]
fn an_ip_address_goes_out_without_server_name_as_browsers_send_it() {
    let connector = TlsConnector::new(&chromium_156(), &Roots::System).unwrap();
    assert_eq!(hello(&connector, "127.0.0.1").extension(0), None);
    assert!(hello(&connector, "example.test").extension(0).is_some());
}

#[test]
fn the_grease_key_share_is_one_zero_byte_for_the_first_grease_group() {
    let connector = TlsConnector::new(&chromium_156(), &Roots::System).unwrap();
    let sent = hello(&connector, "example.test");
    let (groups, shares) = (sent.extension(10).unwrap(), sent.extension(51).unwrap());
    assert_eq!(shares[2..4], groups[2..4]);
    assert_eq!(shares[4..7], [0, 1, 0]);
}
