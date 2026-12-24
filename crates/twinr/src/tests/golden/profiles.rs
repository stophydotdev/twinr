use std::io::Write;

use twinr_capture::Capture;
use twinr_capture::tls::{Codepoint, TlsCapture};
use twinr_tls::Padding;

use super::{Capturing, matches};
use crate::tests::os_captures;
use crate::tests::profiles::{byte_captured, captured, directory, profile, session};
use crate::{Browser, PrivateAddresses, Session};

/// How many connections may go by before one draws the browser's ECH GREASE payload length; each
/// misses with odds 3 in 4.
const DRAWS: usize = 64;

fn ech_length(tls: Option<&TlsCapture>) -> Option<usize> {
    let ech = Codepoint::Value(0xfe0d);
    let mut extensions = tls?.extensions.iter();
    extensions
        .find(|view| view.kind == ech)
        .map(|view| view.length)
}

/// Our capture for `major`. A padded ClientHello's length, and so its padding, turns on the ECH
/// GREASE payload length BoringSSL draws per connection, so a padding profile reconnects until it
/// draws the browser's.
async fn ours(
    capturing: &Capturing,
    (browser, major): (Browser, u32),
    golden: &Capture,
) -> Capture {
    let pads = profile(browser, major).tls.padding == Padding::To512;
    for _ in 0..DRAWS {
        let session = session(browser, major, capturing.roots.clone());
        let ours = capturing.capture(&session, Session::get).await;
        if !pads || ech_length(ours.tls.as_ref()) == ech_length(golden.tls.as_ref()) {
            return ours;
        }
    }
    panic!(
        "{browser} {major}: no ECH GREASE payload as long as the browser's in {DRAWS} connections"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn every_byte_captured_profile_sends_what_its_browser_sent() {
    let capturing = Capturing::start();
    for (browser, major) in byte_captured() {
        let golden = captured(browser, major);
        let ours = ours(&capturing, (browser, major), &golden).await;
        let fingerprints = ours.fingerprints.as_ref().unwrap();
        writeln!(
            std::io::stdout().lock(),
            "{browser} {major}: ja4={} akamai={}",
            fingerprints.ja4,
            fingerprints.akamai.as_deref().unwrap_or("-"),
        )
        .unwrap();
        matches(&ours, &golden, &profile(browser, major), capturing.port);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_os_we_captured_sends_what_its_browser_sent_there() {
    let capturing = Capturing::start();
    let browsers = Browser::ALL.iter().copied();
    let systems = browsers.flat_map(|browser| {
        let ours = os_captures::ours(browser).into_iter();
        ours.map(move |(major, os)| (browser, major, os))
    });
    for (browser, major, os) in systems {
        let session = Session::builder()
            .browser(browser)
            .os(os)
            .version(major)
            .roots(capturing.roots.clone())
            .private_addresses(PrivateAddresses::Allow)
            .build()
            .unwrap();
        let sent = capturing.capture(&session, Session::get).await;
        let path = directory(browser).join(format!("{major}.{os}.capture.json"));
        let captured = Capture::from_json(&std::fs::read_to_string(path).unwrap()).unwrap();
        matches(&sent, &captured, session.persona(), capturing.port);
    }
}
