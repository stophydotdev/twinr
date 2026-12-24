use std::fs;
use std::sync::Arc;
use std::thread;

use boring::x509::X509;
use twinr_capture::Capture;
use twinr_capture::http2::{Body, Frame};
use twinr_capture::server::CaptureServer;
use twinr_capture::websocket::frames;
use twinr_h2::frame::kind;
use twinr_tls::Roots;

use super::http2;
use crate::tests::profiles::{byte_captured, directory, profile};
use crate::tests::server::Proxy;
use crate::{Browser, Message, PrivateAddresses, Session};

const END_STREAM: u8 = 0x1;

/// A WebSocket a page's script opens: its path, its subprotocols and what it sends.
type Opened = (&'static str, &'static [&'static str], Vec<Message>);

fn script() -> [Opened; 2] {
    let messages = vec![
        "hello".into(),
        "hello".into(),
        "twinr ".repeat(40).into(),
        vec![0, 1, 2, 255].into(),
    ];
    let named = ("/chat?room=1", &["chat", "v2"][..], messages.clone());
    [("/socket", &[], messages), named]
}

/// Opens the page at `path` and, on its connection, what its script opens, through a
/// proxy.
async fn reopened(
    (browser, major): (Browser, u32),
    path: &str,
    script: impl IntoIterator<Item = Opened>,
) -> (Capture, u16) {
    let server = CaptureServer::bind("127.0.0.1:0").unwrap();
    let server = Arc::new(server.extended_connect());
    let pem = X509::from_der(server.certificate()).unwrap().to_pem();
    let port = server.local_addr().unwrap().port();
    let proxy = Proxy::start(port, None).await;
    let session = Session::builder()
        .persona(profile(browser, major))
        .roots(Roots::Pem(pem.unwrap()))
        .private_addresses(PrivateAddresses::Allow)
        .proxy(proxy.url())
        .build()
        .unwrap();
    let capturing = thread::spawn(move || server.capture_next());
    let page = format!("https://localhost:{port}{path}");
    session.get(&page).send().await.unwrap();
    for (url, protocols, messages) in script {
        let socket = session.websocket(url, &page);
        let socket = socket.protocols(protocols.iter().copied()).connect();
        let mut socket = socket.await.unwrap();
        assert_eq!(socket.protocol(), protocols.first().copied());
        for message in messages {
            socket.send(message).await.unwrap();
        }
        assert_eq!(socket.close(1000, "done").await.unwrap().code, 1000);
    }
    assert_eq!(proxy.connects().len(), 1);
    (capturing.join().unwrap().unwrap(), port)
}

fn golden(browser: Browser, major: u32, kind: &str) -> Capture {
    let path = directory(browser).join(format!("{major}.{kind}.capture.json"));
    Capture::from_json(&fs::read_to_string(path).unwrap()).unwrap()
}

/// The frames after the page's request that carry no WebSocket bytes.
fn heads(capture: &Capture) -> Vec<Frame> {
    let after = capture.http2.as_ref().unwrap().after.iter();
    after
        .filter(|frame| frame.kind != kind::DATA)
        .cloned()
        .collect()
}

/// The WebSocket frames one stream carried, unmasked. How they share DATA frames depends on how
/// fast the browser's script and network ran, except that the last one ends the stream.
fn sent(capture: &Capture, stream: u32) -> Vec<(u8, Vec<u8>)> {
    let after = capture.http2.as_ref().unwrap().after.iter();
    let data: Vec<&Frame> = after
        .filter(|frame| frame.kind == kind::DATA && frame.stream_id == stream)
        .collect();
    let (last, before) = data.split_last().unwrap();
    assert_eq!(last.flags, END_STREAM);
    assert!(before.iter().all(|frame| frame.flags == 0));
    let bytes = data.iter().flat_map(|frame| {
        let Body::Payload(payload) = &frame.body else {
            panic!("{frame:?}")
        };
        payload.0.clone()
    });
    let frames = frames(&bytes.collect::<Vec<u8>>()).unwrap().into_iter();
    frames.map(|frame| (frame.first, frame.payload)).collect()
}

/// Gives the golden's `accept-language`, whose weight Brave draws at random, the value sent.
fn languages_as_sent(golden_heads: &mut [Frame], sent_heads: &[Frame]) {
    for (golden, ours) in golden_heads.iter_mut().zip(sent_heads) {
        let (Body::Headers(captured), Body::Headers(sent)) = (&mut golden.body, &ours.body) else {
            continue;
        };
        let language = |name: &str| name == "accept-language";
        let weight = sent.fields.iter().find(|field| language(&field.name));
        let slot = captured
            .fields
            .iter_mut()
            .find(|field| language(&field.name));
        slot.unwrap().value.clone_from(&weight.unwrap().value);
    }
}

async fn check(browser: Browser, major: u32) {
    let golden = golden(browser, major, "websocket-h2");
    let (ours, port) = reopened((browser, major), "/websocket", script()).await;
    assert_eq!(ours.error, None);
    let (sent_heads, mut captured_heads) = (heads(&ours), heads(&golden));
    if browser == Browser::Brave {
        languages_as_sent(&mut captured_heads, &sent_heads);
    }
    http2::compare_frames(&sent_heads, &captured_heads, port);
    for stream in [3, 5] {
        assert_eq!(sent(&ours, stream), sent(&golden, stream), "{browser}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_chromium_persona_opens_one_over_http2_byte_for_byte_as_its_browser_did() {
    let captured = byte_captured()
        .filter(|(browser, major)| profile(*browser, *major).headers.websocket_h2.is_some());
    let captured: Vec<(Browser, u32)> = captured.collect();
    assert_eq!(captured.len(), 8);
    for (browser, major) in captured {
        check(browser, major).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_large_message_is_cut_into_data_frames_where_chrome_cuts_it() {
    let large: Opened = ("/large", &[], vec![vec![0; 17_000].into()]);
    let (ours, _) = reopened((Browser::Chrome, 159), "/large", [large]).await;
    let golden = golden(Browser::Chrome, 159, "websocket-h2-large");
    let cuts = |capture: &Capture| -> Vec<(usize, u8)> {
        let after = capture.http2.as_ref().unwrap().after.iter();
        let data = after.filter(|frame| frame.kind == kind::DATA);
        data.map(|frame| (frame.length, frame.flags)).collect()
    };
    assert_eq!(cuts(&golden), [(16_375, 0), (633, 0), (12, END_STREAM)]);
    assert_eq!(cuts(&ours), cuts(&golden));
}
