use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::thread;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use twinr_h2::frame::{
    Frame, Headers, PREFACE, Priority, PriorityFrame, Setting, SettingId, StreamId, Weight,
    WindowIncrement, WindowUpdate,
};

use super::{CaptureServer, MAX_CONNECTIONS, Slot, capture_within, provider};
use crate::http2::{PAGE, Priority as Shown, Representation};
use crate::tls::Hex;
use crate::{Capture, Error};

type Client = StreamOwned<ClientConnection, TcpStream>;

/// A request in the shape Chrome sends, with every HPACK representation: indexed fields, a Huffman
/// `:authority` with incremental indexing, a never-indexed Huffman literal name, and a plain literal
/// without indexing. The strings come from RFC 7541 Appendix C.4.
const HEADER_BLOCK: &str =
    "82418cf1e3c2e5f23a6ba0ab90f4ff8784108825a849e95ba97d7f8925a849e95bb8e8b4bf0f04032a2f2a";

fn encode(frames: &[Frame]) -> Vec<u8> {
    let mut bytes = BytesMut::new();
    for frame in frames {
        frame.encode(&mut bytes);
    }
    bytes.to_vec()
}

fn stream(id: u32) -> StreamId {
    StreamId::new(id).unwrap()
}

fn settings() -> Frame {
    let values = [(0x1, 65_536), (0x2, 0), (0x4, 6_291_456), (0x6, 262_144)];
    Frame::Settings(
        values
            .map(|(id, value)| Setting::new(SettingId(id), value).unwrap())
            .to_vec(),
    )
}

fn request() -> Frame {
    Frame::Headers(Headers {
        stream_id: stream(1),
        priority: Some(Priority {
            exclusive: true,
            dependency: None,
            weight: Weight::from_wire(255),
        }),
        block: Bytes::from(HEADER_BLOCK.parse::<Hex>().unwrap().0),
        end_stream: true,
        end_headers: true,
        pad_len: None,
    })
}

fn first_flight() -> Vec<u8> {
    let window = Frame::WindowUpdate(WindowUpdate {
        stream_id: None,
        increment: WindowIncrement::new(15_663_105).unwrap(),
    });
    let priority = Frame::Priority(PriorityFrame {
        stream_id: stream(3),
        priority: Priority {
            exclusive: false,
            dependency: None,
            weight: Weight::from_wire(200),
        },
    });
    [
        PREFACE.to_vec(),
        encode(&[settings(), window, priority, request()]),
    ]
    .concat()
}

/// Connects as an h2 client trusting `server`'s certificate.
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

fn read_page(client: &mut Client) -> Bytes {
    let mut buffer = BytesMut::new();
    loop {
        if let Frame::Data(data) = next_frame(client, &mut buffer) {
            return data.payload;
        }
    }
}

/// Runs `client` against a fresh server and returns what the server captured.
fn captured(client: impl FnOnce(&mut Client) + Send + 'static) -> Result<Capture, Error> {
    let server = Arc::new(CaptureServer::bind("127.0.0.1:0").unwrap());
    let capturing = thread::spawn({
        let server = Arc::clone(&server);
        move || server.capture_next()
    });
    let mut connection = connect(&server);
    client(&mut connection);
    connection.conn.send_close_notify();
    connection.flush().ok();
    capturing.join().unwrap()
}

#[test]
fn captures_a_client_connection_end_to_end() {
    let capture = captured(|client| {
        client.write_all(&first_flight()).unwrap();
        assert_eq!(read_page(client), PAGE);
    })
    .unwrap();
    assert_eq!(capture.error, None);
    assert_eq!(
        capture.fingerprints.akamai.as_deref(),
        Some("1:65536;2:0;4:6291456;6:262144|15663105|3:0:0:201|m,a,s,p")
    );
    assert!(capture.fingerprints.ja4.starts_with("t13d"));
    let http2 = capture.http2.as_ref().unwrap();
    assert_eq!(http2.raw.0, first_flight());
    let names: Vec<&str> = http2
        .frames
        .iter()
        .map(|frame| frame.name.as_str())
        .collect();
    assert_eq!(names, ["SETTINGS", "WINDOW_UPDATE", "PRIORITY", "HEADERS"]);
    let request = http2.request().unwrap();
    let exclusive = Shown {
        exclusive: true,
        depends_on: 0,
        weight: 256,
    };
    assert_eq!(request.priority, Some(exclusive));
    let fields: Vec<_> = request
        .fields
        .iter()
        .map(|field| {
            (
                field.name.as_str(),
                field.value.as_str(),
                field.hpack,
                field.index,
            )
        })
        .collect();
    assert_eq!(
        fields,
        [
            (":method", "GET", Representation::Indexed, Some(2)),
            (
                ":authority",
                "www.example.com",
                Representation::IncrementalIndexing,
                Some(1)
            ),
            (":scheme", "https", Representation::Indexed, Some(7)),
            (":path", "/", Representation::Indexed, Some(4)),
            (
                "custom-key",
                "custom-value",
                Representation::NeverIndexed,
                None
            ),
            ("accept", "*/*", Representation::WithoutIndexing, Some(19)),
        ]
    );
    let records = crate::tls::read_client_hello(&mut capture.tls.records.0.as_slice()).unwrap();
    assert_eq!(
        capture.tls.client_hello().unwrap().to_bytes().unwrap(),
        records.message
    );
    assert_eq!(
        Capture::from_json(&capture.to_json().unwrap()).unwrap(),
        capture
    );
}

#[test]
fn each_client_settings_is_acknowledged_as_it_arrives() {
    let capture = captured(|client| {
        client
            .write_all(&[PREFACE.to_vec(), encode(&[settings(), settings()])].concat())
            .unwrap();
        let mut buffer = BytesMut::new();
        assert!(
            matches!(next_frame(client, &mut buffer), Frame::Settings(values) if values.is_empty())
        );
        assert_eq!(next_frame(client, &mut buffer), Frame::SettingsAck);
        assert_eq!(next_frame(client, &mut buffer), Frame::SettingsAck);
        client.write_all(&encode(&[request()])).unwrap();
        assert!(matches!(next_frame(client, &mut buffer), Frame::Headers(_)));
    })
    .unwrap();
    assert_eq!(capture.error, None);
}

#[test]
fn a_frame_over_the_advertised_size_is_refused_from_its_header() {
    let capture = captured(|client| {
        let oversized = [0x01, 0x00, 0x00, 0x00, 0, 0, 0, 0, 1];
        client
            .write_all(&[PREFACE.as_slice(), &oversized].concat())
            .unwrap();
        client.flush().unwrap();
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).ok();
    })
    .unwrap();
    let error = capture.error.unwrap();
    assert!(error.contains("SETTINGS_MAX_FRAME_SIZE"), "{error}");
    assert_eq!(capture.fingerprints.akamai, None);
}

#[test]
fn concurrent_captures_are_capped() {
    let open = Arc::new(AtomicUsize::new(0));
    let slots: Vec<Slot> = (0..MAX_CONNECTIONS)
        .map(|_| Slot::take(&open).unwrap())
        .collect();
    assert!(Slot::take(&open).is_none());
    drop(slots);
    assert!(Slot::take(&open).is_some());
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
fn a_client_that_trickles_its_hello_is_cut_off_at_the_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let client = thread::spawn(move || {
        let hello = [&[22, 3, 1, 0x40, 0][..], &[0; 25]].concat();
        trickle(TcpStream::connect(address).unwrap(), &hello);
    });
    let (socket, _) = listener.accept().unwrap();
    let server = CaptureServer::bind("127.0.0.1:0").unwrap();
    let started = Instant::now();
    let config = Arc::clone(&server.config);
    let result = capture_within(socket, config, Duration::from_millis(300));
    assert!(matches!(result, Err(Error::Hello(_))), "{result:?}");
    assert!(started.elapsed() < Duration::from_secs(2));
    client.join().unwrap();
}

#[test]
fn a_client_that_trickles_its_request_is_cut_off_at_the_deadline() {
    let server = Arc::new(CaptureServer::bind("127.0.0.1:0").unwrap());
    let capturing = thread::spawn({
        let server = Arc::clone(&server);
        move || {
            let (socket, _) = server.listener.accept().unwrap();
            let config = Arc::clone(&server.config);
            capture_within(socket, config, Duration::from_millis(500))
        }
    });
    let mut client = connect(&server);
    let started = Instant::now();
    trickle(&mut client, PREFACE.as_slice());
    let capture = capturing.join().unwrap().unwrap();
    assert!(capture.error.is_some());
    assert!(started.elapsed() < Duration::from_secs(2));
}
