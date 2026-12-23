use std::collections::HashSet;

use crate::tls::hello::{Ech, ExtensionBody, ExtensionView};
use crate::tls::testing::{firefox_153, gaps, hello};
use crate::tls::{Roots, TlsConnector};

#[test]
fn firefox_sends_its_whole_client_hello() {
    assert_eq!(gaps(&firefox_153()), Vec::new());
    let connector = TlsConnector::new(&firefox_153(), &Roots::System).unwrap();
    let sent = hello(&connector, "example.test");
    let kinds: Vec<u16> = sent
        .extensions()
        .iter()
        .map(|extension| extension.kind)
        .collect();
    let spec = firefox_153();
    let listed = spec.extensions.iter().map(|listed| listed.kind().0);
    assert_eq!(kinds, listed.collect::<Vec<_>>());
    assert_eq!(
        sent.cipher_suites.get(..3),
        Some([0x1301, 0x1303, 0x1302].as_slice())
    );
}

#[test]
fn ech_grease_keeps_its_length_and_picks_either_aead() {
    let connector = TlsConnector::new(&firefox_153(), &Roots::System).unwrap();
    let aeads: HashSet<u16> = (0..32)
        .map(|_| {
            let sent = hello(&connector, "a-much-longer-name.example.test");
            let ech = sent
                .extensions()
                .iter()
                .find(|extension| extension.kind == 0xfe0d);
            let ExtensionBody::Ech(Ech::Outer {
                aead,
                payload_length,
                ..
            }) = ExtensionView::new(ech.unwrap()).body
            else {
                panic!("no outer ECH");
            };
            assert_eq!(payload_length, 239);
            aead
        })
        .collect();
    assert_eq!(aeads, HashSet::from([1, 3]));
}

#[tokio::test]
#[ignore = "needs the network; TWINR_LIVE_HOSTS=a.example,b.example names the hosts"]
async fn firefox_handshakes_with_live_servers() {
    let hosts = std::env::var("TWINR_LIVE_HOSTS").unwrap_or_else(|_| "tls.peet.ws".to_owned());
    let connector = TlsConnector::new(&firefox_153(), &Roots::System).unwrap();
    let mut failed = Vec::new();
    for host in hosts.split(',') {
        let stream = tokio::net::TcpStream::connect((host, 443)).await.unwrap();
        let handshake = connector.connect(host, stream).await;
        failed.extend(handshake.err().map(|error| format!("{host}: {error}")));
    }
    assert!(failed.is_empty(), "{failed:#?}");
}
