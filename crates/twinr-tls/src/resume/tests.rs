use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use boring::asn1::Asn1Time;
use boring::pkey::{PKey, PKeyRef, Private};
use boring::ssl::{Ssl, SslAcceptor, SslMethod, SslVersion};
use boring::x509::{X509, X509Builder};
use rcgen::{CertificateParams, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

use super::Tickets;
use crate::check::client_hello;
use crate::hello::kind;
use crate::testing::{chromium_156, firefox_153};
use crate::{Error, Roots, TlsConnector, TlsSpec, TlsStream};

const HOST: &str = "example.test";

struct Certified {
    certificate: X509,
    key: PKey<Private>,
}

impl Certified {
    fn new() -> Self {
        let key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(vec![HOST.to_owned()]).unwrap();
        let certificate = params.self_signed(&key).unwrap();
        Self {
            certificate: X509::from_der(certificate.der()).unwrap(),
            key: PKey::private_key_from_der(&key.serialize_der()).unwrap(),
        }
    }

    /// The same names and key, valid until `seconds` from now.
    fn valid_for(&self, seconds: u64) -> Self {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let ends = i64::try_from(now.as_secs() + seconds).unwrap();
        let key: &PKeyRef<Private> = &self.key;
        let mut builder: X509Builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        let name = self.certificate.subject_name();
        builder.set_subject_name(name).unwrap();
        builder.set_issuer_name(name).unwrap();
        builder.set_pubkey(key).unwrap();
        let start = Asn1Time::from_unix(ends - 3600).unwrap();
        builder.set_not_before(&start).unwrap();
        let end = Asn1Time::from_unix(ends).unwrap();
        builder.set_not_after(&end).unwrap();
        let names = boring::x509::extension::SubjectAlternativeName::new()
            .dns(HOST)
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(&names).unwrap();
        builder
            .sign(key, boring::hash::MessageDigest::sha256())
            .unwrap();
        Self {
            certificate: builder.build(),
            key: self.key.clone(),
        }
    }

    fn acceptor(&self, newest: SslVersion) -> SslAcceptor {
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_private_key(&self.key).unwrap();
        acceptor.set_certificate(&self.certificate).unwrap();
        acceptor.set_max_proto_version(Some(newest)).unwrap();
        acceptor.build()
    }

    fn connector(&self, spec: &TlsSpec) -> Arc<TlsConnector> {
        let roots = Roots::Pem(self.certificate.to_pem().unwrap());
        Arc::new(TlsConnector::new(spec, &roots).unwrap())
    }
}

fn resuming(spec: TlsSpec) -> TlsSpec {
    TlsSpec {
        resumption: true,
        ..spec
    }
}

/// Connects `tickets` to `server` and reads one byte, which the tickets arrive before.
async fn visit(tickets: &Tickets, server: &SslAcceptor) -> Result<TlsStream<DuplexStream>, Error> {
    let (near, far) = duplex(1 << 16);
    let ssl = Ssl::new(server.context()).unwrap();
    tokio::spawn(async move {
        let accepting = tokio_boring::SslStreamBuilder::new(ssl, far).accept();
        if let Ok(mut stream) = accepting.await {
            stream.write_all(b"!").await.ok();
            stream.read_u8().await.ok();
        }
    });
    let mut stream = tickets.connect(near).await?;
    assert_eq!(stream.read_u8().await.unwrap(), b'!');
    Ok(stream)
}

async fn resumed(tickets: &Tickets, server: &SslAcceptor) -> bool {
    visit(tickets, server).await.unwrap().ssl().session_reused()
}

/// Whether the next ClientHello offers a TLS 1.3 ticket, and the length of its TLS 1.2 one. The
/// tickets used up are put back.
fn offers(tickets: &Tickets) -> (bool, usize) {
    let kept = tickets.kept.lock().clone();
    let hello = client_hello(tickets.ssl().unwrap()).unwrap();
    *tickets.kept.lock() = kept;
    let ticket = hello.extension(kind::SESSION_TICKET).unwrap();
    (
        hello.extension(kind::PRE_SHARED_KEY).is_some(),
        ticket.len(),
    )
}

#[tokio::test]
async fn a_second_connection_resumes_at_either_version_and_verifies_its_certificate() {
    let certified = Certified::new();
    let connector = certified.connector(&resuming(chromium_156()));
    for version in [SslVersion::TLS1_3, SslVersion::TLS1_2] {
        let server = certified.acceptor(version);
        let tickets = Tickets::new(Arc::clone(&connector), HOST);
        assert_eq!(offers(&tickets), (false, 0));
        assert!(!resumed(&tickets, &server).await);
        let (psk, ticket) = offers(&tickets);
        assert_eq!((psk, ticket > 0), (version == SslVersion::TLS1_3, !psk));
        let stream = visit(&tickets, &server).await.unwrap();
        assert!(stream.ssl().session_reused());
        assert_eq!(stream.ssl().verify_result(), Ok(()));
    }
}

#[tokio::test]
async fn a_tls13_ticket_is_offered_once_and_the_last_two_are_kept() {
    let certified = Certified::new();
    let server = certified.acceptor(SslVersion::TLS1_3);
    let connector = certified.connector(&resuming(chromium_156()));
    let tickets = Tickets::new(connector, HOST);
    for _ in 0..2 {
        visit(&tickets, &server).await.unwrap();
    }
    assert!(tickets.kept.lock().iter().all(Option::is_some));
    let offered = [(); 3].map(|()| tickets.kept.take());
    let ids: Vec<_> = offered.iter().flatten().map(|one| one.id()).collect();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1]);
    assert_eq!(offers(&tickets), (false, 0));
}

#[tokio::test]
async fn a_refused_ticket_falls_back_to_a_full_handshake_that_verifies() {
    let certified = Certified::new();
    let connector = certified.connector(&resuming(chromium_156()));
    for version in [SslVersion::TLS1_3, SslVersion::TLS1_2] {
        let tickets = Tickets::new(Arc::clone(&connector), HOST);
        let first = certified.acceptor(version);
        visit(&tickets, &first).await.unwrap();
        assert_ne!(offers(&tickets), (false, 0));
        let other_keys = certified.acceptor(version);
        assert!(!resumed(&tickets, &other_keys).await);
        assert!(resumed(&tickets, &other_keys).await);

        let impostor = Certified::new().acceptor(version);
        assert_ne!(offers(&tickets), (false, 0));
        let refused = visit(&tickets, &impostor).await;
        assert!(matches!(refused, Err(Error::Certificate(_))), "{refused:?}");
        assert_eq!(offers(&tickets), (false, 0));
    }
}

#[tokio::test]
async fn a_ticket_is_not_offered_once_its_certificate_expires() {
    let certified = Certified::new().valid_for(3);
    let server = certified.acceptor(SslVersion::TLS1_3);
    let connector = certified.connector(&resuming(chromium_156()));
    let tickets = Tickets::new(connector, HOST);
    visit(&tickets, &server).await.unwrap();
    assert_eq!(offers(&tickets), (true, 0));
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(offers(&tickets), (false, 0));
    let expired = visit(&tickets, &server).await;
    assert!(matches!(expired, Err(Error::Certificate(_))), "{expired:?}");
}

#[tokio::test]
async fn tickets_stay_with_their_owner_and_a_spec_without_resumption_keeps_none() {
    let certified = Certified::new();
    let server = certified.acceptor(SslVersion::TLS1_3);
    let connector = certified.connector(&resuming(chromium_156()));
    let [one, other] = [(); 2].map(|()| Tickets::new(Arc::clone(&connector), HOST));
    visit(&one, &server).await.unwrap();
    assert_eq!(offers(&one), (true, 0));
    assert_eq!(offers(&other), (false, 0));

    for spec in [chromium_156(), firefox_153()] {
        let tickets = Tickets::new(certified.connector(&spec), HOST);
        visit(&tickets, &server).await.unwrap();
        assert!(tickets.kept.take().is_none());
        assert!(!resumed(&tickets, &server).await);
    }
}
