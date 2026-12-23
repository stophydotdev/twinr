use std::sync::Arc;

use rcgen::{CertificateParams, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

use super::{READ_AHEAD, TlsStream};
use crate::tls::ffi::{Context, Stream};
use crate::tls::testing::{chromium_156, pem};
use crate::tls::{Alpn, Roots, TlsConnector};

const HOST: &str = "example.test";

/// Both ends of a connection over a transport that holds `room` bytes each way.
async fn pair(room: usize) -> (TlsStream<DuplexStream>, TlsStream<DuplexStream>) {
    let key = KeyPair::generate().unwrap();
    let params = CertificateParams::new(vec![HOST.to_owned()]).unwrap();
    let certificate = params.self_signed(&key).unwrap();
    let mut context = Context::server(Alpn::H2).unwrap();
    let key = key.serialize_der();
    context.set_identity(certificate.der(), &key).unwrap();
    let server = Stream::server(&Arc::new(context), None).unwrap();
    let roots = Roots::Pem(pem(certificate.der()));
    let connector = TlsConnector::new(&chromium_156(), &roots).unwrap();
    let (near, far) = duplex(room);
    let (client, server) = tokio::join!(
        connector.connect(HOST, near),
        TlsStream::handshake(far, server)
    );
    (client.unwrap(), server.unwrap())
}

fn bytes(length: usize) -> Vec<u8> {
    let each = (0..length).map(|at| u8::try_from(at % 251).unwrap());
    each.collect()
}

#[tokio::test]
async fn bytes_cross_whole_both_ways_through_a_transport_that_takes_a_few_at_a_time() {
    let (mut client, mut server) = pair(100).await;
    let sent = bytes(5 * READ_AHEAD + 7);
    let mut answer = vec![0; sent.len()];
    let echo = async {
        let mut heard = Vec::new();
        server.read_to_end(&mut heard).await.unwrap();
        server.write_all(&heard).await.unwrap();
        server.shutdown().await.unwrap();
        heard
    };
    let ask = async {
        client.write_all(&sent).await.unwrap();
        client.shutdown().await.unwrap();
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
    };
    let (heard, ()) = tokio::join!(echo, ask);
    assert!(heard == sent && answer == sent);
}

#[tokio::test]
async fn an_idle_connection_holds_no_buffer() {
    let (mut client, mut server) = pair(4 * READ_AHEAD).await;
    let sent = bytes(3 * READ_AHEAD);
    server.write_all(&sent).await.unwrap();
    server.flush().await.unwrap();
    let mut first = [0; 5];
    client.read_exact(&mut first).await.unwrap();
    assert_eq!(first, sent[..5]);
    let mut rest = vec![0; sent.len() - 5];
    client.read_exact(&mut rest).await.unwrap();
    assert!(rest == sent[5..]);
    for stream in [&mut client, &mut server] {
        let pipe = stream.tls.pipe();
        assert_eq!((pipe.incoming.capacity(), pipe.outgoing.capacity()), (0, 0));
    }
}

#[tokio::test]
async fn a_record_changed_on_the_way_fails_the_read() {
    let (mut client, mut server) = pair(READ_AHEAD).await;
    server.write_all(b"as sent").await.unwrap();
    server.flush().await.unwrap();
    let mut records = Vec::with_capacity(READ_AHEAD);
    client.io.read_buf(&mut records).await.unwrap();
    *records.last_mut().unwrap() ^= 1;
    client.tls.pipe().incoming = records;
    let failed = client.read(&mut [0; 16]).await.unwrap_err();
    assert!(failed.to_string().contains("DECRYPTION_FAILED"), "{failed}");
}
