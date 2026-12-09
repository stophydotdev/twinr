//! What a Chromium 156 session sends, captured in-process and compared with what real Chromium
//! 156 sent to the same capture server.
//!
//! Per-connection variance is not a mismatch: GREASE values, the extension permutation, randoms,
//! key share bytes and the ECH GREASE config id and payload length. The session leaves out the two
//! accepted gaps, ALPS and `trust_anchors`; it sends `Chrome/` where headless Chromium sent
//! `HeadlessChrome/`, and the capture's port differs.

use std::io::Write;
use std::sync::Arc;
use std::thread;

use boring::x509::X509;
use twinr_capture::Capture;
use twinr_capture::http2::{Body, Frame, HeaderBlock, HeaderField};
use twinr_capture::server::CaptureServer;
use twinr_capture::tls::{Codepoint, Ech, ExtensionBody, ExtensionView, TlsCapture};
use twinr_tls::Roots;

use super::chromium_session;
use crate::{Cookie, RequestBuilder, Session};

const GOLDEN: &str = include_str!("../../../personas/captures/chromium-156-linux-1.json");
const GAP_EXTENSIONS: [u16; 2] = [0x44cd, 0xca34];
const VARIES: [&str; 2] = [":authority", "user-agent"];

/// Runs `request` against a fresh capture server and returns what it recorded.
async fn capture(request: impl FnOnce(&Session, &str) -> RequestBuilder) -> Capture {
    let server = Arc::new(CaptureServer::bind("127.0.0.1:0").unwrap());
    let url = format!("https://localhost:{}/", server.local_addr().unwrap().port());
    let pem = X509::from_der(server.certificate())
        .unwrap()
        .to_pem()
        .unwrap();
    let capturing = thread::spawn({
        let server = Arc::clone(&server);
        move || server.capture_next()
    });
    let session = chromium_session(Roots::Pem(pem)).build().unwrap();
    let page = request(&session, &url).send().await.unwrap();
    assert_eq!(page.status, 200);
    capturing.join().unwrap().unwrap()
}

fn kinds(tls: &TlsCapture) -> Vec<Codepoint> {
    let mut kinds: Vec<Codepoint> = tls
        .extensions
        .iter()
        .map(|extension| extension.kind)
        .filter(|kind| !GAP_EXTENSIONS.map(Codepoint::Value).contains(kind))
        .collect();
    kinds.sort_by_key(|kind| format!("{kind:?}"));
    kinds
}

/// The view with what varies per connection zeroed: the ECH GREASE config id and payload length.
fn stable(view: &ExtensionView) -> ExtensionView {
    let mut view = view.clone();
    if let ExtensionBody::Ech(Ech::Outer {
        config_id,
        payload_length,
        ..
    }) = &mut view.body
    {
        *config_id = 0;
        *payload_length = 0;
        view.length = 0;
    }
    view
}

fn compare_tls(ours: &TlsCapture, golden: &TlsCapture) {
    assert_eq!(ours.record_version, golden.record_version);
    assert_eq!(ours.legacy_version, golden.legacy_version);
    assert_eq!(ours.session_id_length, golden.session_id_length);
    assert_eq!(ours.cipher_suites, golden.cipher_suites);
    assert_eq!(ours.compression_methods, golden.compression_methods);
    assert_eq!(kinds(ours), kinds(golden), "extension set minus the gaps");
    let named = golden
        .extensions
        .iter()
        .filter(|view| view.kind != Codepoint::Grease);
    for expected in named {
        let found = ours
            .extensions
            .iter()
            .find(|sent| sent.kind == expected.kind);
        match expected.kind {
            Codepoint::Value(kind) if GAP_EXTENSIONS.contains(&kind) => assert!(found.is_none()),
            Codepoint::Value(_) | Codepoint::Grease => {
                assert_eq!(
                    found.map(stable),
                    Some(stable(expected)),
                    "{}",
                    expected.name
                );
            }
        }
    }
    let grease_ends = |tls: &TlsCapture| {
        let first = tls.extensions.first().map(|view| (view.kind, view.length));
        (first, tls.extensions.last().cloned())
    };
    assert_eq!(grease_ends(ours), grease_ends(golden));
}

fn header_block(frame: &Frame) -> Option<&HeaderBlock> {
    match &frame.body {
        Body::Headers(block) => Some(block),
        Body::Settings(_) | Body::Increment(_) | Body::Priority(_) | Body::Payload(_) => None,
    }
}

fn compare_http2(ours: &Capture, golden: &Capture) {
    let (ours, golden) = (ours.http2.as_ref().unwrap(), golden.http2.as_ref().unwrap());
    assert_eq!(ours.preface, golden.preface);
    let names = |frames: &[Frame]| -> Vec<String> {
        frames
            .iter()
            .map(|frame| {
                format!(
                    "{} flags={} stream={}",
                    frame.name, frame.flags, frame.stream_id
                )
            })
            .collect()
    };
    assert_eq!(names(&ours.frames), names(&golden.frames));
    for (sent, expected) in ours.frames.iter().zip(&golden.frames) {
        let head = |frame: &Frame| (frame.kind, frame.name.clone(), frame.flags, frame.stream_id);
        assert_eq!(head(sent), head(expected));
        let (Some(sent), Some(expected)) = (header_block(sent), header_block(expected)) else {
            assert_eq!(sent, expected, "{}", expected.name);
            continue;
        };
        assert_eq!(sent.priority, expected.priority);
        assert_eq!(sent.pad_length, expected.pad_length);
        assert_eq!(sent.table_size_updates, expected.table_size_updates);
        let fields: Vec<HeaderField> = sent
            .fields
            .iter()
            .zip(&expected.fields)
            .map(|(field, expected_field)| stable_field(field, expected_field))
            .collect();
        assert_eq!(fields, expected.fields);
    }
}

/// `field` with the golden value where the session differs by design: the port in `:authority`,
/// and `Chrome/` for `HeadlessChrome/` in `user-agent`.
fn stable_field(field: &HeaderField, golden: &HeaderField) -> HeaderField {
    let mut field = field.clone();
    if VARIES.contains(&field.name.as_str()) {
        field.value.clone_from(&golden.value);
    }
    field
}

#[tokio::test(flavor = "multi_thread")]
async fn a_chromium_session_sends_what_chromium_sent() {
    let ours = capture(Session::get).await;
    let golden = Capture::from_json(GOLDEN).unwrap();
    assert_eq!(ours.error, None);
    compare_tls(&ours.tls, &golden.tls);
    compare_http2(&ours, &golden);
    assert_eq!(ours.fingerprints.akamai, golden.fingerprints.akamai);
    assert_eq!(
        ours.header("user-agent"),
        golden
            .header("user-agent")
            .map(|agent| agent.replace("HeadlessChrome/", "Chrome/"))
            .as_deref()
    );
    writeln!(
        std::io::stdout().lock(),
        "ours:   ja4={} ja3_sorted={} akamai={:?}\ngolden: ja4={} ja3_sorted={} akamai={:?}",
        ours.fingerprints.ja4,
        ours.fingerprints.ja3_sorted_hash,
        ours.fingerprints.akamai,
        golden.fingerprints.ja4,
        golden.fingerprints.ja3_sorted_hash,
        golden.fingerprints.akamai,
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn extra_headers_and_cookies_take_their_template_slots() {
    let ours = capture(|session, url| {
        let jar = [("a", "1"), ("b", "2")].map(|(name, value)| Cookie {
            name: name.to_owned(),
            value: value.to_owned(),
            domain: "localhost".to_owned(),
            path: "/".to_owned(),
            expires: -1.0,
            http_only: false,
            secure: true,
            same_site: None,
        });
        session.import_cookies(jar).unwrap();
        session
            .get(url)
            .header("x-extra", "1")
            .header("Referer", "https://example.com/")
    })
    .await;
    let request = ours.http2.as_ref().unwrap().request().unwrap();
    let names: Vec<&str> = request
        .fields
        .iter()
        .map(|field| field.name.as_str())
        .collect();
    let tail = &names[names.len() - 8..];
    assert_eq!(
        tail,
        [
            "sec-fetch-dest",
            "referer",
            "accept-encoding",
            "accept-language",
            "cookie",
            "cookie",
            "priority",
            "x-extra"
        ]
    );
    assert_eq!(ours.header("referer"), Some("https://example.com/"));
}
