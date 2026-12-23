use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use twinr::h2::frame::{Frame, PREFACE};
use twinr::tls::hello::read_client_hello;

use super::{CaptureServer, DEADLINE, MAX_CONNECTIONS, provider, slot};
use crate::capture::tests::chromium_156;
use crate::http2::PAGE;
use crate::tls::ClientHello;
use crate::{Capture, Error};

type Client = StreamOwned<ClientConnection, TcpStream>;

fn connect(server: &CaptureServer) -> Client {
    let mut roots = RootCertStore::empty();
    roots.add(server.certificate().clone()).unwrap();
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let connection =
        ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap()).unwrap();
    let socket = TcpStream::connect(server.local_addr().unwrap()).unwrap();
    StreamOwned::new(connection, socket)
}

fn captured(deadline: Duration, client: impl FnOnce(&CaptureServer)) -> Result<Capture, Error> {
    let server = CaptureServer {
        deadline,
        ..CaptureServer::bind("127.0.0.1:0").unwrap()
    };
    thread::scope(|scope| {
        let capturing = scope.spawn(|| server.capture_next());
        client(&server);
        capturing.join().unwrap()
    })
}

fn next_frame(client: &mut Client, buffer: &mut BytesMut) -> Frame {
    loop {
        if let Some(frame) = Frame::parse(buffer, 1 << 14).unwrap() {
            return frame;
        }
        let mut chunk = [0; 4096];
        let read = client.read(&mut chunk).unwrap();
        assert_ne!(read, 0, "the server closed early");
        buffer.extend_from_slice(&chunk[..read]);
    }
}

#[test]
fn acknowledges_each_settings_as_it_arrives_then_captures_and_answers_the_request() {
    let (golden, _, _) = chromium_156().remove(0);
    let golden_http2 = golden.http2.unwrap();
    let raw = &golden_http2.raw.0;
    let settings_end = PREFACE.len() + 9 + golden_http2.frames[0].length;
    let settings_twice = [&raw[..settings_end], &raw[PREFACE.len()..settings_end]].concat();
    let rest = &raw[settings_end..];
    let capture = captured(DEADLINE, |server| {
        let mut client = connect(server);
        client.write_all(&settings_twice).unwrap();
        let mut buffer = BytesMut::new();
        for expected in [
            Frame::Settings(Vec::new()),
            Frame::SettingsAck,
            Frame::SettingsAck,
        ] {
            assert_eq!(next_frame(&mut client, &mut buffer), expected);
        }
        client.write_all(rest).unwrap();
        let mut response = buffer.to_vec();
        client.read_to_end(&mut response).ok();
        assert!(response.windows(PAGE.len()).any(|window| window == PAGE));
    })
    .unwrap();
    assert_eq!(capture.error, None);
    let http2 = capture.http2.unwrap();
    assert_eq!(http2.raw.0, [settings_twice.as_slice(), rest].concat());
    assert_eq!(http2.frames[1..], golden_http2.frames);
    let fingerprints = capture.fingerprints.as_ref().unwrap();
    assert_eq!(fingerprints.akamai, golden.fingerprints.unwrap().akamai);
    assert!(fingerprints.ja4.starts_with("t13d"));
    let records = capture.tls.as_ref().unwrap().records.0.as_slice();
    let records = read_client_hello(&mut &*records).unwrap();
    let hello = ClientHello::parse(&records.message).unwrap();
    assert_eq!(hello.to_bytes().unwrap(), records.message);
}

#[test]
fn concurrent_captures_are_capped_whichever_threads_take_the_slots() {
    let open = Arc::<AtomicUsize>::default();
    let (racers, taken) = (Barrier::new(4 * MAX_CONNECTIONS), Mutex::new(Vec::new()));
    let race = || {
        racers.wait();
        taken.lock().unwrap().extend(slot(&open));
    };
    thread::scope(|scope| {
        for _ in 0..4 * MAX_CONNECTIONS {
            scope.spawn(race);
        }
    });
    let slots = taken.into_inner().unwrap();
    assert_eq!(slots.len(), MAX_CONNECTIONS);
    assert!(slot(&open).is_none());
    drop(slots);
    assert!(slot(&open).is_some());
}

fn trickle(mut sink: impl Write, bytes: &[u8]) {
    for byte in bytes {
        if sink.write_all(&[*byte]).is_err() {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn a_client_that_trickles_its_hello_or_request_is_cut_off_at_the_deadline() {
    let hello_started = Instant::now();
    let hello = [&[22, 3, 1, 0x40, 0][..], &[0; 25]].concat();
    let refused = captured(Duration::from_millis(300), |server| {
        trickle(
            TcpStream::connect(server.local_addr().unwrap()).unwrap(),
            &hello,
        );
    });
    assert!(matches!(refused, Err(Error::Hello(_))), "{refused:?}");
    assert!(hello_started.elapsed() < Duration::from_secs(2));

    let request_started = Instant::now();
    let capture = captured(Duration::from_millis(500), |server| {
        trickle(connect(server), PREFACE);
    });
    assert!(capture.unwrap().error.is_some());
    assert!(request_started.elapsed() < Duration::from_secs(2));
}
