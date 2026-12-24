use std::io::ErrorKind;

use boring::ssl::{Ssl, SslContext, SslMethod, SslVersion};
use rcgen::{CertificateParams, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

use super::keys::{Keys, log};
use super::{RecordStream, install};
use crate::connector::TlsStream;

const APPLICATION: u8 = 23;

type Records<'a> = &'a [(u8, &'a [u8])];

fn context(ciphers: Option<&str>, newest: SslVersion) -> SslContext {
    let key = KeyPair::generate().unwrap();
    let params = CertificateParams::new(vec!["example.test".to_owned()]).unwrap();
    let certificate = params.self_signed(&key).unwrap();
    let mut builder = SslContext::builder(SslMethod::tls()).unwrap();
    let certificate = boring::x509::X509::from_der(certificate.der()).unwrap();
    let key = boring::pkey::PKey::private_key_from_der(&key.serialize_der()).unwrap();
    builder.set_certificate(&certificate).unwrap();
    builder.set_private_key(&key).unwrap();
    builder.set_max_proto_version(Some(newest)).unwrap();
    if let Some(ciphers) = ciphers {
        builder.set_cipher_list(ciphers).unwrap();
    }
    install(&mut builder);
    builder.build()
}

fn ssl(context: &SslContext) -> Ssl {
    let mut ssl = Ssl::new(context).unwrap();
    log(&mut ssl);
    ssl
}

/// Both ends of a connection, the client's first, through a pipe of `room` bytes.
async fn connected(
    newest: SslVersion,
    room: usize,
) -> (TlsStream<DuplexStream>, TlsStream<DuplexStream>) {
    let context = context(None, newest);
    let (near, far) = duplex(room);
    let client = tokio_boring::SslStreamBuilder::new(ssl(&context), near).connect();
    let server = tokio_boring::SslStreamBuilder::new(ssl(&context), far).accept();
    let (client, server) = tokio::join!(client, server);
    (client.unwrap(), server.unwrap())
}

fn numbered(length: usize) -> Vec<u8> {
    let bytes = 0..length;
    bytes.map(|at| u8::try_from(at % 251).unwrap()).collect()
}

/// A client past its first ticket, and a server whose records the test seals itself.
struct Forged {
    client: RecordStream<DuplexStream>,
    keys: Keys,
    server: TlsStream<DuplexStream>,
}

impl Forged {
    async fn new() -> Self {
        let (client, mut server) = connected(SslVersion::TLS1_3, 1 << 20).await;
        server.write_all(b"!").await.unwrap();
        let mut client = RecordStream::new(client);
        assert!(client.took_over());
        assert_eq!(client.read_u8().await.unwrap(), b'!');
        Self {
            client,
            keys: Keys::of_server(server.ssl_mut()),
            server,
        }
    }

    async fn waits(&mut self) -> bool {
        let brief = std::time::Duration::from_millis(20);
        let read = tokio::time::timeout(brief, self.client.read_u8());
        read.await.is_err()
    }

    async fn send(&mut self, records: Records<'_>) {
        let mut out = Vec::new();
        for (kind, content) in records {
            self.keys.seal(*kind, content, &mut out).unwrap();
        }
        self.raw(&out).await;
    }

    async fn raw(&mut self, bytes: &[u8]) {
        self.server.get_mut().write_all(bytes).await.unwrap();
    }

    /// The error the client reads, and the alert it sends for it.
    async fn refused(mut self) -> Vec<u8> {
        let error = self.client.read_u8().await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData, "{error}");
        self.client.shutdown().await.unwrap();
        let mut sent = Vec::new();
        self.server.get_mut().read_to_end(&mut sent).await.unwrap();
        self.keys.reading().open(&mut sent).unwrap().to_vec()
    }
}

#[tokio::test]
async fn data_crosses_both_ways_whatever_the_reads_the_pipe_and_the_version() {
    for step in [1_000, 1 << 16] {
        echoed(SslVersion::TLS1_3, 1 << 20, step).await;
        echoed(SslVersion::TLS1_3, 777, step).await;
        echoed(SslVersion::TLS1_2, 1 << 14, step).await;
    }
}

async fn echoed(newest: SslVersion, room: usize, step: usize) {
    let data = numbered(300_000);
    let (client, server) = connected(newest, room).await;
    let client = RecordStream::new(client);
    assert_eq!(client.took_over(), newest == SslVersion::TLS1_3);
    let (mut from, mut to) = tokio::io::split(server);
    let echo = tokio::spawn(async move { tokio::io::copy(&mut from, &mut to).await });
    let (mut reader, mut writer) = tokio::io::split(client);
    let writing = async {
        writer.write_all(&data).await.unwrap();
        writer.flush().await.unwrap();
    };
    let reading = async {
        let (mut read, mut part) = (Vec::new(), vec![0; step]);
        while read.len() < data.len() {
            let length = reader.read(&mut part).await.unwrap();
            assert_ne!(length, 0);
            read.extend_from_slice(&part[..length]);
        }
        read
    };
    let ((), read) = tokio::join!(writing, reading);
    assert!(read == data, "{newest:?} {room} {step}");
    writer.shutdown().await.unwrap();
    assert_eq!(echo.await.unwrap().unwrap(), 300_000);
}

#[tokio::test]
async fn an_idle_stream_holds_no_buffer_and_a_part_of_a_record_only_itself() {
    let mut forged = Forged::new().await;
    let mut record = Vec::new();
    forged.keys.seal(APPLICATION, b"late", &mut record).unwrap();
    forged.raw(&record[..9]).await;
    assert!(forged.waits().await);
    assert_eq!(forged.client.own.as_ref().unwrap().inbound.capacity(), 9);
    forged.raw(&record[9..]).await;
    let mut late = [0; 4];
    forged.client.read_exact(&mut late).await.unwrap();
    assert_eq!(&late, b"late");
    assert!(forged.waits().await);
    assert_eq!(forged.client.own.as_ref().unwrap().inbound.capacity(), 0);
}

#[tokio::test]
async fn a_key_update_changes_the_keys_and_its_answer_waits_for_the_next_write() {
    let mut forged = Forged::new().await;
    for asked in [1, 1, 0] {
        forged.send(&[(22, &[24, 0, 0, 1, asked])]).await;
        forged.keys.rotate_write();
        forged.send(&[(APPLICATION, b"new key")]).await;
        let mut read = [0; 7];
        forged.client.read_exact(&mut read).await.unwrap();
        assert_eq!(&read, b"new key");
    }
    let own = forged.client.own.as_ref().unwrap();
    assert_eq!((own.outbound.len(), own.rules.update_owed), (0, true));
    forged.client.write_all(b"ping").await.unwrap();
    let mut sent = vec![0; 27 + 26];
    forged.server.get_mut().read_exact(&mut sent).await.unwrap();
    let (update, data) = sent.split_at_mut(27);
    let update = forged.keys.reading().open(update).unwrap();
    assert_eq!(update, [24, 0, 0, 1, 0, 22]);
    forged.keys.update_read().unwrap();
    let data = forged.keys.reading().open(data).unwrap();
    assert_eq!(data, b"ping\x17");
}

#[tokio::test]
async fn a_peer_that_breaks_the_rules_hears_the_alert_boringssl_sends() {
    let empty: Records<'_> = &[(APPLICATION, &[][..]); 33];
    let canceled: Records<'_> = &[(21, &[1, 90][..]); 5];
    let updates: Records<'_> = &[(22, &[24, 0, 0, 1, 2])];
    let long = vec![0; 1 + (16 << 10)];
    let cases: [(Records<'_>, &[u8]); 12] = [
        (&[(22, &[4, 0, 0, 0])], &[2, 50, 21]),
        (empty, &[2, 10, 21]),
        (canceled, &[2, 10, 21]),
        (updates, &[2, 50, 21]),
        (&[(APPLICATION, &long)], &[2, 22, 21]),
        (&[(0, b"")], &[2, 51, 21]),
        (&[(20, &[1])], &[2, 10, 21]),
        (&[(22, &[4, 0]), (APPLICATION, b"x")], &[2, 10, 21]),
        (&[(22, &[24, 0, 0, 1, 0, 4])], &[2, 10, 21]),
        (&[(22, &[4, 255, 0, 0])], &[2, 47, 21]),
        (&[(21, &[1, 0, 0])], &[2, 50, 21]),
        (&[(21, &[2, 40])], &[1, 0, 21]),
    ];
    for (records, alert) in cases {
        let mut forged = Forged::new().await;
        forged.send(records).await;
        assert_eq!(forged.refused().await, alert, "{:?}", records[0]);
    }
}

#[tokio::test]
async fn a_forged_header_or_body_is_refused_before_anything_is_handed_over() {
    for (at, flip, alert) in [(2, 1, 70), (3, 0x7f, 22), (9, 1, 20)] {
        let mut forged = Forged::new().await;
        let mut record = Vec::new();
        forged.keys.seal(APPLICATION, b"data", &mut record).unwrap();
        record[at] ^= flip;
        forged.raw(&record).await;
        assert_eq!(forged.refused().await, [2, alert, 21]);
    }
}

#[tokio::test]
async fn data_before_a_bad_record_is_read_first() {
    let mut forged = Forged::new().await;
    forged.send(&[(APPLICATION, b"good"), (20, b"bad")]).await;
    let mut read = [0; 64];
    assert_eq!(forged.client.read(&mut read).await.unwrap(), 4);
    assert!(forged.client.read(&mut read).await.is_err());
    assert!(forged.client.write_all(b"x").await.is_err());
}

#[tokio::test]
async fn an_answer_still_goes_out_after_the_peers_fatal_alert() {
    let mut forged = Forged::new().await;
    forged.send(&[(APPLICATION, b"ping"), (21, &[2, 40])]).await;
    let mut read = [0; 64];
    assert_eq!(forged.client.read(&mut read).await.unwrap(), 4);
    forged.client.write_all(b"pong").await.unwrap();
    let mut sent = [0; 26];
    forged.server.get_mut().read_exact(&mut sent).await.unwrap();
    assert_eq!(forged.keys.reading().open(&mut sent).unwrap(), b"pong\x17");
    assert_eq!(forged.refused().await, [1, 0, 21]);
}

#[tokio::test]
async fn a_close_ends_the_stream() {
    let mut forged = Forged::new().await;
    forged.send(&[(APPLICATION, b"end"), (21, &[1, 0])]).await;
    let mut rest = Vec::new();
    forged.client.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, b"end");
}

#[tokio::test]
async fn tickets_between_key_updates_do_not_reset_their_limit() {
    let ticket = [4, 0, 0, 14, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0];
    let mut forged = Forged::new().await;
    for _ in 0..33 {
        forged.send(&[(22, &ticket), (22, &[24, 0, 0, 1, 0])]).await;
        forged.keys.rotate_write();
    }
    assert_eq!(forged.refused().await, [2, 10, 21]);
}

#[tokio::test]
async fn a_flood_of_tickets_is_passed_over_unread() {
    let ticket = [4, 0, 0, 14, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0];
    let malformed = [4, 0, 0, 1, 0];
    let mut forged = Forged::new().await;
    forged
        .send(&[(22, &ticket.repeat(32)), (22, &malformed)])
        .await;
    assert!(forged.waits().await);
    let mut few = Forged::new().await;
    few.send(&[(22, &ticket), (22, &malformed)]).await;
    assert_eq!(few.refused().await, [2, 50, 21]);
}
