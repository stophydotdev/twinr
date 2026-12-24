use std::fs;
use std::sync::Arc;
use std::thread;

use boring::x509::X509;
use twinr_capture::Capture;
use twinr_capture::server::CaptureServer;
use twinr_capture::websocket::frames;
use twinr_tls::Roots;

use super::tls;
use crate::tests::profiles::{byte_captured, directory, profile};
use crate::tests::server::Proxy;
use crate::{Browser, Closed, Cookie, Message, PrivateAddresses, Session};

/// The capture without what each connection draws at random: the key, and Brave's
/// `Accept-Language` weight.
fn settled(browser: Browser, head: &str) -> String {
    head.replace("HeadlessChrome/", "Chrome/")
        .split_inclusive("\r\n")
        .map(|line| match line.split_once(": ") {
            Some(("Sec-WebSocket-Key", key)) => format!("key of {}\r\n", key.trim_end().len()),
            Some(("Accept-Language", _)) if browser == Browser::Brave => "language\r\n".to_owned(),
            _ => line.to_owned(),
        })
        .collect()
}

/// Opens the capture's WebSocket from its page and sends what the page sent.
async fn reopened(browser: Browser, major: u32, golden: &Capture) -> Capture {
    let request = &golden.http1.as_ref().unwrap()[0];
    let page = request.header("origin").unwrap();
    let url = page.replacen("http", "ws", 1) + request.target();
    let server = Arc::new(CaptureServer::bind("127.0.0.1:0").unwrap().http1());
    let pem = X509::from_der(server.certificate()).unwrap().to_pem();
    let proxy = Proxy::start(server.local_addr().unwrap().port(), None).await;
    let session = Session::builder()
        .persona(profile(browser, major))
        .roots(Roots::Pem(pem.unwrap()))
        .private_addresses(PrivateAddresses::Allow)
        .proxy(proxy.url())
        .build()
        .unwrap();
    let host = request.header("host").unwrap().split(':').next().unwrap();
    let cookie = format!(r#"{{"name":"twinr","value":"1","domain":"{host}"}}"#);
    let cookie: Cookie = serde_json::from_str(&cookie).unwrap();
    session.import_cookies([cookie]).unwrap();
    let capturing = thread::spawn(move || server.capture_next());
    let socket = session.websocket(&url, &format!("{page}/websocket"));
    let mut socket = socket.protocols(["chat", "v2"]).connect().await.unwrap();
    assert_eq!(socket.protocol(), Some("chat"));
    for text in ["hello", "hello", &"twinr ".repeat(40)] {
        socket.send(text).await.unwrap();
    }
    let bytes = Message::from(vec![0, 1, 2, 255]);
    socket.send(bytes).await.unwrap();
    let closed = socket.close(1000, "done").await.unwrap();
    let reason = String::new();
    assert_eq!(closed, Closed { code: 1000, reason });
    capturing.join().unwrap().unwrap()
}

/// Compares what twinr sends with one capture.
async fn check(browser: Browser, major: u32, kind: &str) {
    let path = directory(browser).join(format!("{major}.{kind}.capture.json"));
    let golden = Capture::from_json(&fs::read_to_string(path).unwrap()).unwrap();
    let ours = reopened(browser, major, &golden).await;
    assert_eq!(ours.error, None);
    let request = |capture: &Capture| capture.http1.as_ref().unwrap()[0].clone();
    let (sent, expected) = (request(&ours), request(&golden));
    assert_eq!(
        settled(browser, &sent.head),
        settled(browser, &expected.head),
        "{browser} {major} {kind}"
    );
    let unmasked = |body: &[u8]| -> Vec<(u8, Vec<u8>)> {
        let frames = frames(body).unwrap().into_iter();
        frames.map(|frame| (frame.first, frame.payload)).collect()
    };
    assert_eq!(unmasked(&sent.body.0), unmasked(&expected.body.0));
    let ja4 = |capture: &Capture| capture.fingerprints.as_ref().map(|seen| seen.ja4.clone());
    assert_eq!(ja4(&ours), ja4(&golden));
    if let (Some(ours), Some(golden)) = (&ours.tls, &golden.tls) {
        tls::compare(ours, golden, &profile(browser, major).tls);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_websocket_persona_opens_one_byte_for_byte_as_its_browser_did() {
    let captured = byte_captured()
        .filter(|(browser, major)| !profile(*browser, *major).headers.websocket.is_empty());
    let captured: Vec<(Browser, u32)> = captured.collect();
    assert_eq!(captured.len(), 8);
    for (browser, major) in captured {
        check(browser, major, "websocket").await;
        check(browser, major, "websocket-plain").await;
    }
}
