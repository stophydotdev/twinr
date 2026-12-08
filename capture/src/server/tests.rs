use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::thread;

use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use super::{CaptureServer, provider};
use crate::hex;
use crate::http2::frame::{DATA, END_STREAM, HEADERS, RawFrame, SETTINGS, encode};
use crate::http2::{PAGE, PREFACE, Priority, Representation};

const PRIORITY: u8 = 0x2;
const WINDOW_UPDATE: u8 = 0x8;

/// A request in the shape Chrome sends, with every HPACK representation: indexed fields, a Huffman
/// `:authority` with incremental indexing, a never-indexed Huffman literal name, and a plain literal
/// without indexing. The strings come from RFC 7541 Appendix C.4.
const HEADER_BLOCK: &str =
    "82418cf1e3c2e5f23a6ba0ab90f4ff8784108825a849e95ba97d7f8925a849e95bb8e8b4bf0f04032a2f2a";

fn client_frames() -> Vec<u8> {
    let settings = hex::decode("000100010000000200000000000400600000000600040000").unwrap();
    let headers = [
        hex::decode("80000000ff").unwrap(),
        hex::decode(HEADER_BLOCK).unwrap(),
    ]
    .concat();
    [
        PREFACE.to_vec(),
        encode(SETTINGS, 0, 0, &settings).unwrap(),
        encode(WINDOW_UPDATE, 0, 0, &15_663_105_u32.to_be_bytes()).unwrap(),
        encode(PRIORITY, 0, 3, &[0, 0, 0, 0, 200]).unwrap(),
        encode(HEADERS, 0x25, 1, &headers).unwrap(),
    ]
    .concat()
}

fn read_page(source: &mut impl Read) -> Vec<u8> {
    loop {
        let frame = RawFrame::read(source).unwrap();
        if frame.kind == DATA && frame.flags & END_STREAM != 0 {
            return frame.payload;
        }
    }
}

/// Connects as an h2 client trusting `server`'s certificate, sends [`client_frames`], and returns the page.
fn fetch_page(server: &CaptureServer) -> Vec<u8> {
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
    let mut client = StreamOwned::new(connection, socket);
    client.write_all(&client_frames()).unwrap();
    let page = read_page(&mut client);
    client.conn.send_close_notify();
    client.flush().unwrap();
    page
}

#[test]
fn captures_a_client_connection_end_to_end() {
    let server = Arc::new(CaptureServer::bind("127.0.0.1:0").unwrap());
    let capturing = thread::spawn({
        let server = Arc::clone(&server);
        move || server.capture_next()
    });
    assert_eq!(fetch_page(&server), PAGE);

    let capture = capturing.join().unwrap().unwrap();
    assert_eq!(capture.error, None);
    assert_eq!(
        capture.fingerprints.akamai.as_deref(),
        Some("1:65536;2:0;4:6291456;6:262144|15663105|3:0:0:201|m,a,s,p")
    );
    assert!(capture.fingerprints.ja4.starts_with("t13d"));
    let http2 = capture.http2.as_ref().unwrap();
    let names: Vec<&str> = http2
        .frames
        .iter()
        .map(|frame| frame.name.as_str())
        .collect();
    assert_eq!(names, ["SETTINGS", "WINDOW_UPDATE", "PRIORITY", "HEADERS"]);
    let request = http2.request().unwrap();
    assert_eq!(
        request.priority,
        Some(Priority {
            exclusive: true,
            depends_on: 0,
            weight: 256
        })
    );
    let fields: Vec<_> = request
        .fields
        .iter()
        .map(|field| {
            let shown = (field.name.as_str(), field.value.as_str(), field.hpack);
            (shown, field.index, field.name_huffman, field.value_huffman)
        })
        .collect();
    assert_eq!(
        fields,
        [
            (
                (":method", "GET", Representation::Indexed),
                Some(2),
                None,
                None
            ),
            (
                (
                    ":authority",
                    "www.example.com",
                    Representation::IncrementalIndexing
                ),
                Some(1),
                None,
                Some(true)
            ),
            (
                (":scheme", "https", Representation::Indexed),
                Some(7),
                None,
                None
            ),
            ((":path", "/", Representation::Indexed), Some(4), None, None),
            (
                ("custom-key", "custom-value", Representation::NeverIndexed),
                None,
                Some(true),
                Some(true)
            ),
            (
                ("accept", "*/*", Representation::WithoutIndexing),
                Some(19),
                None,
                Some(false)
            ),
        ]
    );

    let hello = capture.tls.client_hello().unwrap();
    let records = crate::tls::read_client_hello(&mut capture.tls.records.0.as_slice()).unwrap();
    assert_eq!(hello.to_bytes().unwrap(), records.message);
    assert_eq!(
        crate::Capture::from_json(&capture.to_json().unwrap()).unwrap(),
        capture
    );
}
