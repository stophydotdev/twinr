use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::testing::{self, CertificateCounter, ClientHello, Server, is_grease};
use crate::{
    Alpn, CertCompression, CipherSuite, Error, Extension, ExtensionOrder, ExtensionType, Gap,
    Invalid, NamedGroup, Padding, PskMode, Roots, SignatureScheme, TlsConnector, TlsSpec,
    negotiated_alpn,
};

const ALPS: u16 = 0x44cd;
const TRUST_ANCHORS: u16 = 0xca34;

fn without(mut spec: TlsSpec, kinds: &[u16]) -> TlsSpec {
    spec.extensions
        .retain(|extension| !kinds.contains(&extension.kind().0));
    spec
}

fn stock_chromium() -> TlsSpec {
    without(testing::chromium_156(), &[ALPS, TRUST_ANCHORS])
}

fn gaps(spec: &TlsSpec) -> Vec<Gap> {
    match TlsConnector::new(spec, &Roots::System) {
        Err(Error::Unsupported(gaps)) => gaps,
        Err(error) => panic!("{error}"),
        Ok(_) => Vec::new(),
    }
}

fn after_grease(list: &[u16]) -> Vec<u16> {
    assert!(is_grease(list[0]), "{list:04x?} does not start with GREASE");
    list[1..].to_vec()
}

fn assert_carries(hello: &ClientHello, extension: &Extension) {
    let raw = |codepoints: &[u16]| codepoints.to_vec();
    match extension {
        Extension::SupportedGroups { groups } | Extension::KeyShare { groups } => {
            let sent = if extension.kind().0 == 10 {
                hello.list(10)
            } else {
                hello.key_share_groups()
            };
            let groups: Vec<u16> = groups.iter().map(|group| group.0).collect();
            assert_eq!(after_grease(&sent), groups);
        }
        Extension::SignatureAlgorithms { schemes } => {
            let schemes: Vec<u16> = schemes.iter().map(|scheme| scheme.0).collect();
            assert_eq!(after_grease(&hello.list(13)), schemes);
        }
        Extension::Alpn { protocols } => {
            let ids: Vec<Vec<u8>> = protocols
                .iter()
                .map(|protocol| protocol.id().to_vec())
                .collect();
            assert_eq!(hello.protocols(16), ids);
        }
        Extension::CompressCertificate { algorithms } => {
            assert_eq!(algorithms, &[CertCompression::Brotli]);
            assert_eq!(hello.list(27), raw(&[2]));
        }
        Extension::PskKeyExchangeModes { .. } => assert_eq!(hello.body(45), [1, 1]),
        Extension::SupportedVersions => {
            assert_eq!(after_grease(&hello.list(43)), raw(&[0x0304, 0x0303]));
        }
        Extension::ServerName => assert_eq!(hello.server_name(), b"example.test"),
        Extension::EcPointFormats => assert_eq!(hello.body(11), [1, 0]),
        Extension::RenegotiationInfo => assert_eq!(hello.body(0xff01), [0]),
        Extension::StatusRequest => assert_eq!(hello.body(5), [1, 0, 0, 0, 0]),
        Extension::ExtendedMasterSecret
        | Extension::SessionTicket
        | Extension::SignedCertificateTimestamp => {
            assert_eq!(hello.body(extension.kind().0), [0_u8; 0]);
        }
        Extension::EncryptedClientHello => assert_ne!(hello.body(0xfe0d), [0_u8; 0]),
        Extension::ApplicationSettings { .. }
        | Extension::TrustAnchors { .. }
        | Extension::RecordSizeLimit { .. }
        | Extension::DelegatedCredentials { .. } => panic!("stock BoringSSL sent {extension:?}"),
    }
}

#[test]
fn stock_boring_cannot_send_chromium_alps_or_trust_anchors() {
    assert_eq!(
        gaps(&testing::chromium_156()),
        [
            Gap::MissingExtension(ExtensionType(ALPS)),
            Gap::MissingExtension(ExtensionType(TRUST_ANCHORS)),
        ]
    );
}

#[tokio::test]
async fn client_hello_carries_every_field_of_the_spec() {
    let spec = stock_chromium();
    let connector = TlsConnector::new(&spec, &Roots::System).unwrap();
    let hello = testing::capture(&connector, "example.test").await;

    assert_eq!(hello.record_version, 0x0301);
    assert_eq!(hello.legacy_version, 0x0303);
    assert_eq!(hello.session_id_length, 32);
    let suites: Vec<u16> = spec.cipher_suites.iter().map(|suite| suite.0).collect();
    assert_eq!(after_grease(&hello.cipher_suites), suites);

    let kinds = hello.kinds();
    let (first, last) = (&hello.extensions[0], &hello.extensions[kinds.len() - 1]);
    assert!(is_grease(first.0) && first.1.is_empty());
    assert!(is_grease(last.0) && last.1.len() == 1);
    let mut sent = kinds[1..kinds.len() - 1].to_vec();
    let mut listed: Vec<u16> = spec
        .extensions
        .iter()
        .map(|extension| extension.kind().0)
        .collect();
    sent.sort_unstable();
    listed.sort_unstable();
    assert_eq!(sent, listed);
    for extension in &spec.extensions {
        assert_carries(&hello, extension);
    }
}

#[tokio::test]
async fn permuted_order_changes_per_connection() {
    let connector = TlsConnector::new(&stock_chromium(), &Roots::System).unwrap();
    let first = testing::capture(&connector, "example.test").await.kinds();
    let second = testing::capture(&connector, "example.test").await.kinds();
    assert_ne!(first[1..first.len() - 1], second[1..second.len() - 1]);
}

fn listed(spec: TlsSpec) -> TlsSpec {
    let mut spec = without(spec, &[0xfe0d]);
    spec.extensions.insert(1, Extension::EncryptedClientHello);
    TlsSpec {
        grease: false,
        extension_order: ExtensionOrder::Listed,
        padding: Padding::Never,
        ..spec
    }
}

#[tokio::test]
async fn listed_order_goes_out_as_listed() {
    let spec = listed(stock_chromium());
    let connector = TlsConnector::new(&spec, &Roots::System).unwrap();
    let hello = testing::capture(&connector, "example.test").await;
    let listed: Vec<u16> = spec
        .extensions
        .iter()
        .map(|extension| extension.kind().0)
        .collect();
    assert_eq!(hello.kinds(), listed);
    assert!(!hello.cipher_suites.iter().copied().any(is_grease));
}

#[test]
fn listed_order_boringssl_cannot_produce_is_a_gap() {
    let mut spec = listed(stock_chromium());
    spec.extensions.swap(0, 1);
    assert_eq!(gaps(&spec), [Gap::ExtensionOrder]);
}

#[test]
fn permuting_without_grease_is_a_padding_gap() {
    let spec = TlsSpec {
        grease: false,
        ..stock_chromium()
    };
    assert_eq!(gaps(&spec), [Gap::Padding]);
}

#[test]
fn settings_only_a_patched_boringssl_can_send_are_gaps() {
    let mut spec = stock_chromium();
    spec.cipher_suites.push(CipherSuite(0xc008));
    spec.padding = Padding::To512;
    spec.extensions.retain(|extension| extension.kind().0 != 23);
    spec.extensions
        .push(Extension::RecordSizeLimit { limit: 0x4001 });
    spec.extensions.push(Extension::DelegatedCredentials {
        schemes: vec![SignatureScheme(0x0403)],
    });
    for extension in &mut spec.extensions {
        if let Extension::SupportedGroups { groups } = extension {
            groups.push(NamedGroup(0x0100));
        } else if let Extension::KeyShare { groups } = extension {
            groups.push(NamedGroup(0x0017));
        } else if let Extension::PskKeyExchangeModes { modes } = extension {
            modes.insert(0, PskMode::PskKe);
        } else if let Extension::CompressCertificate { algorithms } = extension {
            algorithms.push(CertCompression::Zstd);
        }
    }
    assert_eq!(
        gaps(&spec),
        [
            Gap::MissingExtension(ExtensionType(28)),
            Gap::MissingExtension(ExtensionType(34)),
            Gap::ExtraExtension(ExtensionType(23)),
            Gap::CipherSuite(CipherSuite(0xc008)),
            Gap::KeyShares,
            Gap::Group(NamedGroup(0x0100)),
            Gap::PskModes,
            Gap::CertCompression(CertCompression::Zstd),
            Gap::Padding,
        ]
    );
}

#[test]
fn contradictory_specs_are_invalid() {
    let mut duplicate = stock_chromium();
    duplicate.extensions.push(Extension::ServerName);
    let mut unoffered_share = stock_chromium();
    for extension in &mut unoffered_share.extensions {
        if let Extension::KeyShare { groups } = extension {
            groups.reverse();
        }
    }
    for (spec, expected) in [
        (duplicate, Invalid::DuplicateExtension(ExtensionType(0))),
        (unoffered_share, Invalid::KeyShareNotOffered),
    ] {
        let Err(Error::Invalid(invalid)) = TlsConnector::new(&spec, &Roots::System) else {
            panic!("{expected:?} was accepted");
        };
        assert_eq!(invalid, expected);
    }
}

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

#[tokio::test]
async fn untrusted_or_misnamed_certificates_are_rejected() {
    let server = Server::new("example.test", None);
    let pinned = Roots::Pem(server.certificate_pem.clone());
    for (roots, host) in [(Roots::System, "example.test"), (pinned, "other.test")] {
        let (address, _peer) = server.serve_once().await;
        let connector = TlsConnector::new(&stock_chromium(), &roots).unwrap();
        let socket = TcpStream::connect(address).await.unwrap();
        let result = connector.connect(host, socket).await;
        assert!(matches!(result, Err(Error::Certificate(_))), "{host}");
    }
}

#[test]
fn roots_without_a_certificate_are_refused() {
    let result = TlsConnector::new(&stock_chromium(), &Roots::Pem(b"not a pem".to_vec()));
    assert!(matches!(result, Err(Error::NoRoots)));
}
