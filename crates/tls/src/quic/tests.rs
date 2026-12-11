use boring::pkey::PKey;
use boring::ssl::{AlpnError, Ssl, SslAcceptor, SslMethod, select_next_proto};
use boring::x509::X509;
use rcgen::{CertificateParams, KeyPair};

use crate::ffi::{self, Level, QuicEvents};
use crate::hello::{ClientHello, ExtensionView, Hex, kind};
use crate::{Alpn, Error, Invalid, Roots, TlsConnector, TlsSpec};

const HOST: &str = "example.test";
const SERVER_PARAMETERS: &[u8] = b"\x00\x09server-id";
/// An outer ECH extension's bytes besides its payload: type, KDF, AEAD, config ID, a 32-byte
/// `enc` and two lengths, plus the payload's 16-byte AEAD tag. BoringSSL pads the GREASE
/// payload's plaintext to a multiple of 32 bytes from 128 to 224.
const ECH_OVERHEAD: usize = 1 + 2 + 2 + 1 + 2 + 32 + 2 + 16;

fn chrome_159_quic() -> TlsSpec {
    serde_json::from_str(include_str!("../../testdata/chrome-159-quic.json")).unwrap()
}

fn hex(text: &str) -> Vec<u8> {
    serde_json::from_value::<Hex>(text.into()).unwrap().0
}

fn chrome_159_hello() -> ClientHello {
    let text = include_str!("../../testdata/chrome-159-quic-hello.hex").trim();
    ClientHello::parse(&hex(text)).unwrap()
}

fn sorted(hello: &ClientHello) -> Vec<(u16, Vec<u8>)> {
    let mut extensions: Vec<_> = (hello.extensions().iter())
        .map(|extension| (extension.kind, extension.data.clone()))
        .collect();
    extensions.sort();
    extensions
}

#[test]
fn chromes_quic_client_hello_comes_out_apart_from_what_it_draws() {
    let chrome = chrome_159_hello();
    let connector = TlsConnector::new(&chrome_159_quic(), &Roots::System).unwrap();
    let parameters = chrome.extension(kind::QUIC_TRANSPORT_PARAMETERS).unwrap();
    let ours = super::client_hello(connector.ssl(HOST).unwrap(), parameters).unwrap();
    assert_eq!(ours.legacy_version, chrome.legacy_version);
    assert_eq!(ours.compression_methods, chrome.compression_methods);
    assert_eq!(ours.cipher_suites, chrome.cipher_suites);
    assert_eq!(ours.session_id, chrome.session_id);
    let ech_payloads = [128, 160, 192, 224].map(|padded| ECH_OVERHEAD + padded);
    for ((kind, data), (chrome_kind, chrome_data)) in sorted(&ours).iter().zip(sorted(&chrome)) {
        assert_eq!(*kind, chrome_kind);
        match *kind {
            kind::ENCRYPTED_CLIENT_HELLO => {
                assert!(ech_payloads.contains(&data.len()), "{}", data.len());
                assert!(ech_payloads.contains(&chrome_data.len()));
            }
            kind::KEY_SHARE => assert_eq!(data.len(), chrome_data.len()),
            _ => assert_eq!(*data, chrome_data, "{kind:#06x}"),
        }
    }
    assert_eq!(sorted(&ours).len(), sorted(&chrome).len());
    let shares = |hello: &ClientHello| {
        let extension = hello
            .extensions()
            .iter()
            .find(|e| e.kind == kind::KEY_SHARE);
        format!("{:?}", ExtensionView::new(extension.unwrap()).body)
            .split("length")
            .count()
    };
    assert_eq!(shares(&ours), shares(&chrome));
}

#[test]
fn quic_and_tcp_specs_refuse_the_other_transport() {
    let quic = TlsConnector::new(&chrome_159_quic(), &Roots::System).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let (client, _server) = tokio::io::duplex(64);
    let tcp = runtime.block_on(quic.connect(HOST, client));
    assert!(matches!(tcp, Err(Error::Invalid(Invalid::WrongTransport))));
    let tcp_spec = crate::testing::chromium_156();
    let tcp_connector = TlsConnector::new(&tcp_spec, &Roots::System).unwrap();
    let refused = tcp_connector.quic(HOST, &[]).err().unwrap();
    assert!(matches!(refused, Error::Invalid(Invalid::WrongTransport)));
    let mut h3_over_tcp = tcp_spec;
    for extension in &mut h3_over_tcp.extensions {
        if let crate::Extension::Alpn { protocols } = extension {
            protocols.push(Alpn::H3);
        }
    }
    let h3_refused = TlsConnector::new(&h3_over_tcp, &Roots::System)
        .err()
        .unwrap();
    assert!(matches!(
        h3_refused,
        Error::Invalid(Invalid::AlpnTransport(Alpn::H3))
    ));
}

struct Server {
    ssl: Ssl,
    certificate_pem: Vec<u8>,
}

fn server(host: &str) -> Server {
    let key = KeyPair::generate().unwrap();
    let params = CertificateParams::new(vec![host.to_owned()]).unwrap();
    let certificate = X509::from_der(params.self_signed(&key).unwrap().der()).unwrap();
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    let private_key = PKey::private_key_from_der(&key.serialize_der()).unwrap();
    acceptor.set_private_key(&private_key).unwrap();
    acceptor.set_certificate(&certificate).unwrap();
    acceptor.set_alpn_select_callback(|_, offered| {
        select_next_proto(b"\x02h3", offered).ok_or(AlpnError::NOACK)
    });
    let mut ssl = Ssl::new(acceptor.build().context()).unwrap();
    ffi::set_quic(&mut ssl, SERVER_PARAMETERS, false).unwrap();
    ffi::add_application_settings(&mut ssl, b"h3", b"").unwrap();
    Server {
        ssl,
        certificate_pem: certificate.to_pem().unwrap(),
    }
}

/// Hands the client each message at its level, advancing between them as BoringSSL reads only
/// at its current level, and collects what it produced.
fn deliver(
    client: &mut super::QuicTls,
    messages: Vec<(Level, Vec<u8>)>,
) -> Result<QuicEvents, Error> {
    let mut produced = QuicEvents::default();
    client.advance()?;
    let mut collect = |events: QuicEvents| {
        produced.write.extend(events.write);
        produced.handshake.extend(events.handshake);
    };
    collect(client.take_events());
    for (level, bytes) in messages {
        client.provide(level, &bytes)?;
        client.advance()?;
        collect(client.take_events());
    }
    Ok(produced)
}

/// The server's side of [`deliver`]: its replies, with the read secrets it derived kept.
fn serve(
    server: &mut Server,
    messages: Vec<(Level, Vec<u8>)>,
    read: &mut Vec<ffi::Secret>,
) -> Vec<(Level, Vec<u8>)> {
    let mut replies = Vec::new();
    for (level, bytes) in messages {
        ffi::provide_quic_data(&mut server.ssl, level, &bytes).unwrap();
        ffi::do_handshake(&mut server.ssl).unwrap();
        let events = ffi::take_events(&mut server.ssl);
        read.extend(events.read);
        replies.extend(events.handshake);
    }
    replies
}

/// Runs a client and a server handshake against each other in memory, passing each side's
/// CRYPTO bytes to the other at their level, until neither has anything to say.
fn handshake(trusted: bool) -> (super::QuicTls, Server, Result<(), Error>) {
    let mut server = server(HOST);
    let roots = if trusted {
        Roots::Pem(server.certificate_pem.clone())
    } else {
        Roots::System
    };
    let connector = TlsConnector::new(&chrome_159_quic(), &roots).unwrap();
    let mut client = connector.quic(HOST, b"\x0f\x00").unwrap();
    let mut client_written = Vec::new();
    let mut server_read = Vec::new();
    let mut to_client = Vec::new();
    for _ in 0..8 {
        let events = match deliver(&mut client, to_client) {
            Ok(events) => events,
            Err(error) => return (client, server, Err(error)),
        };
        client_written.extend(events.write);
        to_client = serve(&mut server, events.handshake, &mut server_read);
    }
    let levels: Vec<Level> = client_written.iter().map(|secret| secret.level).collect();
    assert_eq!(levels, [Level::Handshake, Level::Application]);
    assert_eq!(
        client_written, server_read,
        "the server reads with the keys we write with"
    );
    (client, server, Ok(()))
}

#[test]
fn a_quic_handshake_verifies_the_server_and_trades_transport_parameters() {
    let (client, server, result) = handshake(true);
    result.unwrap();
    assert!(client.is_done());
    assert_eq!(client.alpn(), Some(Alpn::H3));
    assert_eq!(client.peer_transport_parameters(), SERVER_PARAMETERS);
    assert_eq!(ffi::peer_quic_transport_params(&server.ssl), b"\x0f\x00");
}

#[test]
fn an_untrusted_quic_server_fails_verification_with_an_alert() {
    let (mut client, _, result) = handshake(false);
    assert!(matches!(result, Err(Error::Certificate(_))), "{result:?}");
    assert!(client.take_events().alert.is_some());
}

#[test]
fn chacha20_header_protection_matches_rfc_9001_appendix_a5() {
    let key = hex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4");
    let sample = hex("5e5cd55c41f69080575d7999c25a5bfb");
    let mask = ffi::chacha20_mask(&key.try_into().unwrap(), &sample.try_into().unwrap());
    assert_eq!(mask.to_vec(), hex("aefefe7d03"));
}
