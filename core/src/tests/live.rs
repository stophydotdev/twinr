//! One request to a public fingerprinting service, run by hand: it needs the network.

use std::io::Write;

use twinr_capture::Capture;
use twinr_tls::Roots;

use super::chromium_session;

const GOLDEN: &str = include_str!("../../../personas/captures/chromium-156-linux-1.json");

/// Chromium 156's JA4 up to its extension hash: TLS 1.3, SNI, 15 ciphers, 17 extensions, h2,
/// then the hash of its sorted ciphers.
const CHROME_JA4: &str = "t13d1517h2_8daaf6152771_";

/// The session's: the same, with two extensions fewer, ALPS and `trust_anchors`, which stock
/// BoringSSL cannot send. The extension hash after it differs from Chrome's for the same reason.
const SESSION_JA4: &str = "t13d1515h2_8daaf6152771_";

#[tokio::test]
#[ignore = "needs the network; run with --run-ignored only to read the live fingerprints"]
async fn live_fingerprints_from_tls_peet_ws() {
    let golden = Capture::from_json(GOLDEN).unwrap();
    assert!(golden.fingerprints.ja4.starts_with(CHROME_JA4));
    let session = chromium_session(Roots::System).build().unwrap();
    let page = session
        .get("https://tls.peet.ws/api/all")
        .send()
        .await
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&page.body).unwrap();
    writeln!(
        std::io::stdout().lock(),
        "status={} verdict={:?}\nja4={}\nja3_hash={}\nakamai={}\nakamai_hash={}\npeetprint_hash={}\nuser_agent={}",
        page.status,
        page.verdict,
        report["tls"]["ja4"],
        report["tls"]["ja3_hash"],
        report["http2"]["akamai_fingerprint"],
        report["http2"]["akamai_fingerprint_hash"],
        report["tls"]["peetprint_hash"],
        report["user_agent"],
    )
    .unwrap();
    assert_eq!(page.status, 200);
    let ja4 = report["tls"]["ja4"].as_str().unwrap();
    assert!(ja4.starts_with(SESSION_JA4), "{ja4}");
    assert_eq!(
        report["http2"]["akamai_fingerprint"].as_str(),
        golden.fingerprints.akamai.as_deref()
    );
}
