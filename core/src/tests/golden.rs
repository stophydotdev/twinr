//! What a Chromium 156 session sends, captured in-process and compared with what real Chromium
//! 156 sent to the same capture server.
//!
//! Per-connection variance is not a mismatch: GREASE values, the extension permutation, randoms,
//! key share bytes and the ECH GREASE config id and payload length. The session sends `Chrome/`
//! where headless Chromium sent `HeadlessChrome/`, and the capture's port differs.

mod http2;
mod tls;

use std::io::Write;
use std::sync::Arc;
use std::thread;

use boring::x509::X509;
use twinr_capture::Capture;
use twinr_capture::http2::{HeaderField, Representation};
use twinr_capture::server::CaptureServer;
use twinr_h2::hpack::huffman_len;
use twinr_tls::Roots;

use super::chromium_session;
use crate::{Cookie, RequestBuilder, Session};

const GOLDEN: &str = include_str!("../../../personas/captures/chromium-156-linux-1.json");

/// A capture server, a session that trusts it, and the URL that reaches it.
struct Capturing {
    server: Arc<CaptureServer>,
    session: Session,
    url: String,
    port: u16,
}

impl Capturing {
    fn start() -> Self {
        let server = Arc::new(CaptureServer::bind("127.0.0.1:0").unwrap());
        let port = server.local_addr().unwrap().port();
        let pem = X509::from_der(server.certificate())
            .unwrap()
            .to_pem()
            .unwrap();
        let session = chromium_session(Roots::Pem(pem)).build().unwrap();
        Self {
            server,
            session,
            url: format!("https://localhost:{port}/"),
            port,
        }
    }

    /// Sends `request` on a fresh connection and returns what the server recorded of it. The
    /// server closes each connection after one request, so each capture is a new handshake.
    async fn capture(&self, request: impl FnOnce(&Session, &str) -> RequestBuilder) -> Capture {
        let capturing = thread::spawn({
            let server = Arc::clone(&self.server);
            move || server.capture_next()
        });
        let page = request(&self.session, &self.url).send().await.unwrap();
        assert_eq!(page.status, 200);
        capturing.join().unwrap().unwrap()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_chromium_session_sends_what_chromium_sent() {
    let capturing = Capturing::start();
    let ours = capturing.capture(Session::get).await;
    let golden = Capture::from_json(GOLDEN).unwrap();
    assert_eq!(ours.error, None);
    tls::compare(&ours.tls, &golden.tls);
    http2::compare(&ours, &golden, capturing.port);
    assert_eq!(ours.fingerprints.ja4, golden.fingerprints.ja4);
    assert_eq!(
        ours.fingerprints.ja3_sorted_hash,
        golden.fingerprints.ja3_sorted_hash
    );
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
        "ours:   ja4={} ja3_sorted={} extensions={} akamai={:?}\ngolden: ja4={} ja3_sorted={} extensions={} akamai={:?}",
        ours.fingerprints.ja4,
        ours.fingerprints.ja3_sorted_hash,
        ours.tls.extensions.len(),
        ours.fingerprints.akamai,
        golden.fingerprints.ja4,
        golden.fingerprints.ja3_sorted_hash,
        golden.tls.extensions.len(),
        golden.fingerprints.akamai,
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn each_connection_permutes_the_extensions_anew() {
    let capturing = Capturing::start();
    let golden = Capture::from_json(GOLDEN).unwrap();
    let mut orders = Vec::new();
    for _ in 0..4 {
        let ours = capturing.capture(Session::get).await;
        tls::compare(&ours.tls, &golden.tls);
        orders.push(tls::order(&ours.tls));
    }
    let first = orders.first().unwrap();
    assert!(
        orders.iter().any(|order| order != first),
        "four connections, one extension order"
    );
}

/// The field a header block sends for `name: value` under the Chromium persona's HPACK policy: a
/// literal with incremental indexing, its name from the static table at `index` or else literal,
/// Huffman-coded when that is shorter.
fn literal(name: &str, value: &str, index: Option<usize>) -> HeaderField {
    let shorter = |text: &str| huffman_len(text.as_bytes()) < text.len();
    HeaderField {
        name: name.to_owned(),
        value: value.to_owned(),
        hpack: Representation::IncrementalIndexing,
        index,
        name_huffman: index.is_none().then(|| shorter(name)),
        value_huffman: Some(shorter(value)),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn extra_headers_and_cookies_take_their_template_slots() {
    let capturing = Capturing::start();
    let ours = capturing
        .capture(|session, url| {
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
    let tail = &request.fields[request.fields.len() - 8..];
    let site = request
        .fields
        .iter()
        .find(|field| field.name == "sec-fetch-site")
        .unwrap();
    assert_eq!(site.value, "cross-site");
    assert_eq!(
        tail,
        [
            literal("sec-fetch-dest", "document", None),
            literal("referer", "https://example.com/", Some(51)),
            literal("accept-encoding", "gzip, deflate, br, zstd", Some(16)),
            literal("accept-language", "en-US,en;q=0.9", Some(17)),
            literal("cookie", "a=1", Some(32)),
            literal("cookie", "b=2", Some(32)),
            literal("priority", "u=0, i", None),
            literal("x-extra", "1", None),
        ]
    );
}
