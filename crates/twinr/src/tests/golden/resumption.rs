use std::fs;

use twinr_capture::Capture;
use twinr_capture::server::CaptureServer;
use twinr_capture::tls::{Codepoint, ExtensionBody, Hex, TlsCapture};

use super::{Capturing, tls};
use crate::tests::profiles::{directory, every_profile, profile, session};
use crate::{Browser, Session};

const GREASE_THEN_PSK: [Codepoint; 2] = [Codepoint::Grease, Codepoint::Value(41)];

fn golden(browser: Browser, major: u32, kind: &str) -> Option<Capture> {
    let path = directory(browser).join(format!("{major}.{kind}.capture.json"));
    let text = fs::read_to_string(path).ok()?;
    Some(Capture::from_json(&text).unwrap())
}

/// The capture of a second visit to a server that issued tickets on the first.
async fn revisit(server: CaptureServer, browser: Browser, major: u32) -> (Capture, Capture) {
    let capturing = Capturing::of(server);
    let session = session(browser, major, capturing.roots.clone());
    let first = capturing.capture(&session, Session::get).await;
    (first, capturing.capture(&session, Session::get).await)
}

/// `hello` with its TLS 1.2 ticket, which is random, zeroed.
fn without_ticket(capture: &Capture) -> TlsCapture {
    let mut hello = capture.tls.clone().unwrap();
    for view in &mut hello.extensions {
        if let ExtensionBody::Ticket(Hex(ticket)) = &mut view.body {
            ticket.fill(0);
        }
    }
    hello
}

fn matches(ours: &Capture, golden: &Capture, (browser, major): (Browser, u32)) {
    assert_eq!(ours.error, None);
    let spec = profile(browser, major).tls;
    tls::compare(&without_ticket(ours), &without_ticket(golden), &spec);
    let ja4 = |capture: &Capture| capture.fingerprints.clone().unwrap().ja4;
    assert_eq!(ja4(ours), ja4(golden));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_visit_resumes_tls13_as_the_browser_did_and_only_where_it_was_captured() {
    let captured = every_profile().filter_map(|(browser, major)| {
        let golden = golden(browser, major, "resumed");
        let resumes = profile(browser, major).tls.resumption;
        assert_eq!(resumes, golden.is_some(), "{browser} {major}");
        Some((golden?, (browser, major)))
    });
    for (golden, of) in captured {
        resumes_tls13_as(&golden, of).await;
    }
}

async fn resumes_tls13_as(golden: &Capture, (browser, major): (Browser, u32)) {
    let server = CaptureServer::bind("127.0.0.1:0").unwrap().resume();
    let (first, second) = revisit(server, browser, major).await;
    let order = |capture: &Capture| tls::order(capture.tls.as_ref().unwrap());
    assert!(!order(&first).ends_with(&GREASE_THEN_PSK));
    for capture in [&second, golden] {
        assert!(order(capture).ends_with(&GREASE_THEN_PSK));
    }
    matches(&second, golden, (browser, major));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_visit_resumes_tls12_as_chrome_did() {
    let captured = every_profile().filter_map(|(browser, major)| {
        let golden = golden(browser, major, "resumed-tls12")?;
        Some((browser, major, golden))
    });
    let mut compared = 0;
    for (browser, major, golden) in captured {
        let server = CaptureServer::bind("127.0.0.1:0").unwrap();
        let server = server.resume_tls12().unwrap();
        let (_, second) = revisit(server, browser, major).await;
        matches(&second, &golden, (browser, major));
        compared += 1;
    }
    assert!(compared > 0);
}
