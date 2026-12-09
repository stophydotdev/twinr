//! What a connector puts on the wire, read back over TCP with the shared parser.

use std::collections::HashSet;

use crate::hello::{
    ClientHello, Codepoint, Ech, ExtensionBody, ExtensionView, Hex, KeyShare, StatusRequest,
    is_grease,
};
use crate::spec::Extension;
use crate::testing::{self, alps_at, chromium_156, without};
use crate::{AlpsCodepoint, ExtensionOrder, Roots, TlsConnector, TlsSpec};

/// The `trust_anchors` data real Chromium 156 sent, from `personas/captures/chromium-156-linux-1.json`.
const CHROMIUM_TRUST_ANCHORS: &str = "00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df13021408839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d679090404d679090504d679090604d679090704d679090804d679090a04d679090b04d679090c04d679090d04d679090f";

fn view(hello: &ClientHello, kind: u16) -> ExtensionBody {
    let extension = hello.extensions().iter().find(|sent| sent.kind == kind);
    ExtensionView::new(extension.unwrap()).body
}

fn greased(values: &[u16]) -> Vec<Codepoint> {
    std::iter::once(Codepoint::Grease)
        .chain(values.iter().copied().map(Codepoint::Value))
        .collect()
}

fn share(group: u16, length: usize) -> KeyShare {
    let group = Codepoint::from(group);
    KeyShare { group, length }
}

/// What Chromium 156 sends for each extension, key share lengths included.
fn expected(extension: &Extension) -> ExtensionBody {
    let empty = Hex::default;
    match extension {
        Extension::ServerName => ExtensionBody::ServerNames(vec!["example.test".to_owned()]),
        Extension::ExtendedMasterSecret | Extension::SignedCertificateTimestamp => {
            ExtensionBody::Data(empty())
        }
        Extension::RenegotiationInfo => ExtensionBody::RenegotiatedConnection(empty()),
        Extension::SupportedGroups { .. } => {
            ExtensionBody::Groups(greased(&[0x11ec, 0x001d, 0x0017, 0x0018]))
        }
        Extension::EcPointFormats => ExtensionBody::Formats(vec![0]),
        Extension::SessionTicket => ExtensionBody::Ticket(empty()),
        Extension::Alpn { .. } => ExtensionBody::Protocols(vec!["h2".into(), "http/1.1".into()]),
        Extension::StatusRequest => ExtensionBody::StatusRequest(StatusRequest {
            status_type: 1,
            responder_id_list: empty(),
            request_extensions: empty(),
        }),
        Extension::SignatureAlgorithms { schemes } => {
            let schemes: Vec<u16> = schemes.iter().map(|scheme| scheme.0).collect();
            ExtensionBody::Algorithms(greased(&schemes))
        }
        Extension::KeyShare { .. } => {
            ExtensionBody::KeyShares(vec![share(0x0a0a, 1), share(0x11ec, 1216), share(0x1d, 32)])
        }
        Extension::PskKeyExchangeModes { .. } => ExtensionBody::Modes(vec![1]),
        Extension::SupportedVersions => ExtensionBody::Versions(greased(&[0x0304, 0x0303])),
        Extension::CompressCertificate { .. } => {
            ExtensionBody::Algorithms(vec![Codepoint::Value(2)])
        }
        Extension::ApplicationSettings { .. } => ExtensionBody::Protocols(vec!["h2".into()]),
        Extension::TrustAnchors { .. } => {
            ExtensionBody::Data(CHROMIUM_TRUST_ANCHORS.parse().unwrap())
        }
        Extension::EncryptedClientHello
        | Extension::RecordSizeLimit { .. }
        | Extension::DelegatedCredentials { .. } => panic!("no fixed body for {extension:?}"),
    }
}

/// The first 16-bit value after a list's 16-bit length: where BoringSSL puts GREASE.
fn first_listed(hello: &ClientHello, kind: u16) -> [u8; 2] {
    let data = hello.extension(kind).unwrap();
    [data[2], data[3]]
}

#[tokio::test]
async fn client_hello_carries_every_field_of_the_spec() {
    let spec = chromium_156();
    let connector = TlsConnector::new(&spec, &Roots::System).unwrap();
    let (records, hello) = testing::capture(&connector, "example.test").await;

    assert_eq!(records.record_version, 0x0301);
    assert_eq!(hello.legacy_version, 0x0303);
    assert_eq!(hello.session_id.len(), 32);
    assert_eq!(hello.compression_methods, [0]);
    let suites: Vec<u16> = spec.cipher_suites.iter().map(|suite| suite.0).collect();
    let sent: Vec<Codepoint> = hello
        .cipher_suites
        .iter()
        .copied()
        .map(Codepoint::from)
        .collect();
    assert_eq!(sent, greased(&suites));

    let extensions = hello.extensions();
    let (first, last) = (&extensions[0], &extensions[extensions.len() - 1]);
    assert!(is_grease(first.kind) && first.data.is_empty());
    assert!(is_grease(last.kind) && last.data == [0]);
    let mut kinds: Vec<u16> = extensions[1..extensions.len() - 1]
        .iter()
        .map(|extension| extension.kind)
        .collect();
    let mut listed: Vec<u16> = spec
        .extensions
        .iter()
        .map(|listed| listed.kind().0)
        .collect();
    kinds.sort_unstable();
    listed.sort_unstable();
    assert_eq!(kinds, listed);
    for extension in spec
        .extensions
        .iter()
        .filter(|extension| extension.kind().0 != 0xfe0d)
    {
        assert_eq!(
            view(&hello, extension.kind().0),
            expected(extension),
            "{extension:?}"
        );
    }
    assert!(matches!(
        view(&hello, 0xfe0d),
        ExtensionBody::Ech(Ech::Outer {
            kdf: 1,
            aead: 1,
            enc_length: 32,
            ..
        })
    ));

    assert_eq!(first_listed(&hello, 51), first_listed(&hello, 10));
    let key_share = hello.extension(51).unwrap();
    assert_eq!(
        key_share[4..7],
        [0, 1, 0],
        "the GREASE key share is one zero byte"
    );
}

#[tokio::test]
async fn alps_goes_out_at_the_old_codepoint_when_the_spec_names_it() {
    let spec = alps_at(chromium_156(), AlpsCodepoint::Old);
    let connector = TlsConnector::new(&spec, &Roots::System).unwrap();
    let (_, hello) = testing::capture(&connector, "example.test").await;
    assert_eq!(
        view(&hello, 17_513),
        ExtensionBody::Protocols(vec!["h2".into()])
    );
    assert_eq!(hello.extension(17_613), None);
}

#[tokio::test]
async fn permuted_order_changes_per_connection() {
    let connector = TlsConnector::new(&chromium_156(), &Roots::System).unwrap();
    let mut orders = HashSet::new();
    for _ in 0..8 {
        let (_, hello) = testing::capture(&connector, "example.test").await;
        let order: Vec<u16> = hello
            .extensions()
            .iter()
            .map(|sent| sent.kind)
            .filter(|kind| !is_grease(*kind))
            .collect();
        orders.insert(order);
    }
    assert!(
        orders.len() >= 4,
        "8 connections sent only {} orders",
        orders.len()
    );
}

pub(crate) fn listed(spec: TlsSpec) -> TlsSpec {
    let mut spec = without(spec, &[0xfe0d]);
    spec.extensions.insert(1, Extension::EncryptedClientHello);
    TlsSpec {
        grease: false,
        extension_order: ExtensionOrder::Listed,
        ..spec
    }
}

#[tokio::test]
async fn listed_order_goes_out_as_listed() {
    let spec = listed(chromium_156());
    let connector = TlsConnector::new(&spec, &Roots::System).unwrap();
    let (_, hello) = testing::capture(&connector, "example.test").await;
    let sent: Vec<u16> = hello.extensions().iter().map(|sent| sent.kind).collect();
    let listed: Vec<u16> = spec
        .extensions
        .iter()
        .map(|listed| listed.kind().0)
        .collect();
    assert_eq!(sent, listed);
    assert!(!hello.cipher_suites.iter().copied().any(is_grease));
}

#[tokio::test]
async fn an_ip_address_goes_out_without_server_name_as_browsers_send_it() {
    let connector = TlsConnector::new(&chromium_156(), &Roots::System).unwrap();
    let (_, hello) = testing::capture(&connector, "127.0.0.1").await;
    assert_eq!(hello.extension(0), None);
    let (_, named) = testing::capture(&connector, "example.test").await;
    assert!(named.extension(0).is_some());
}
