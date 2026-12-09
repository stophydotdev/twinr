//! One request to a public fingerprinting service, run by hand: it needs the network.

use std::io::Write;

use twinr_tls::Roots;

use super::chromium_session;

#[tokio::test]
#[ignore = "needs the network; run with --run-ignored only to read the live fingerprints"]
async fn live_fingerprints_from_tls_peet_ws() {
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
}
