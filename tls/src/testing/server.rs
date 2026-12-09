//! A local TLS server with a fresh self-signed certificate, so handshake tests need no network.

use std::io::{self, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boring::asn1::Asn1Time;
use boring::bn::BigNum;
use boring::ec::{EcGroup, EcKey};
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::{PKey, Private};
use boring::ssl::{
    AlpnError, CertificateCompressionAlgorithm, CertificateCompressor, SslAcceptor, SslMethod,
    select_next_proto,
};
use boring::x509::extension::SubjectAlternativeName;
use boring::x509::{X509, X509NameBuilder};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

/// A brotli certificate compressor that counts how often the server used it.
#[derive(Clone, Default)]
pub(crate) struct CertificateCounter(Arc<AtomicUsize>);

impl CertificateCounter {
    pub(crate) fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

impl CertificateCompressor for CertificateCounter {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = true;
    const CAN_DECOMPRESS: bool = false;

    fn compress<W: Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let mut reader = input;
        brotli::BrotliCompress(
            &mut reader,
            output,
            &brotli::enc::BrotliEncoderParams::default(),
        )
        .map(|_| ())
    }
}

pub(crate) struct Server {
    pub(crate) certificate_pem: Vec<u8>,
    acceptor: SslAcceptor,
}

impl Server {
    /// A server for `host` that answers ALPN with h2 and, given a counter, compresses its certificate.
    pub(crate) fn new(host: &str, compressor: Option<CertificateCounter>) -> Self {
        Self::build(host, true, compressor)
    }

    /// A server whose certificate names `host` only in its subject common name, without a SAN.
    pub(crate) fn common_name_only(host: &str) -> Self {
        Self::build(host, false, None)
    }

    fn build(host: &str, san: bool, compressor: Option<CertificateCounter>) -> Self {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let certificate = self_signed(host, san, &key);
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_private_key(&key).unwrap();
        acceptor.set_certificate(&certificate).unwrap();
        acceptor.set_alpn_select_callback(|_, offered| {
            select_next_proto(b"\x02h2", offered).ok_or(AlpnError::NOACK)
        });
        if let Some(compressor) = compressor {
            acceptor
                .add_certificate_compression_algorithm(compressor)
                .unwrap();
        }
        Self {
            certificate_pem: certificate.to_pem().unwrap(),
            acceptor: acceptor.build(),
        }
    }

    /// Accepts one connection, completes the handshake and echoes one message back.
    pub(crate) async fn serve_once(&self) -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let acceptor = self.acceptor.clone();
        (address, tokio::spawn(echo_once(listener, acceptor)))
    }
}

async fn echo_once(listener: TcpListener, acceptor: SslAcceptor) {
    let (socket, _) = listener.accept().await.unwrap();
    let Ok(mut stream) = tokio_boring::accept(&acceptor, socket).await else {
        return;
    };
    let mut message = [0_u8; 4];
    if stream.read_exact(&mut message).await.is_ok() {
        stream.write_all(&message).await.unwrap();
    }
}

fn self_signed(host: &str, san: bool, key: &PKey<Private>) -> X509 {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, host).unwrap();
    let name = name.build();
    let mut certificate = X509::builder().unwrap();
    certificate.set_version(2).unwrap();
    let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
    certificate.set_serial_number(&serial).unwrap();
    certificate.set_subject_name(&name).unwrap();
    certificate.set_issuer_name(&name).unwrap();
    certificate.set_pubkey(key).unwrap();
    certificate
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    certificate
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    if san {
        let names = SubjectAlternativeName::new()
            .dns(host)
            .build(&certificate.x509v3_context(None, None))
            .unwrap();
        certificate.append_extension(&names).unwrap();
    }
    certificate.sign(key, MessageDigest::sha256()).unwrap();
    certificate.build()
}
