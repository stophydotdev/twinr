//! Requests to public sites, run by hand: they need the network.

use std::io::Write;

use tokio::net::TcpStream;
use twinr_capture::Capture;
use twinr_tls::{Roots, TlsConnector};

use super::{chromium, chromium_session};

const GOLDEN: &str = include_str!("../../../personas/captures/chromium-156-linux-1.json");

/// Chromium 156's JA4: TLS 1.3, SNI, 15 ciphers, 17 extensions, h2, then the hashes of its sorted
/// ciphers and of its sorted extensions with its signature schemes.
const CHROME_JA4: &str = "t13d1517h2_8daaf6152771_cb7bf5808d99";

/// What tls.peet.ws reported as `peetprint_hash` for real Chromium 156 on Linux.
const CHROME_PEETPRINT: &str = "fc97c1cdfb1409c9a9326c1b726d1dee";

#[tokio::test]
#[ignore = "needs the network; run with --run-ignored only to read the live fingerprints"]
async fn live_fingerprints_from_tls_peet_ws() {
    let golden = Capture::from_json(GOLDEN).unwrap();
    assert_eq!(golden.fingerprints.ja4, CHROME_JA4);
    let session = chromium_session(Roots::System).build().unwrap();
    let page = session
        .get("https://tls.peet.ws/api/all")
        .send()
        .await
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&page.body).unwrap();
    let extensions = report["tls"]["extensions"].as_array().map_or(0, Vec::len);
    writeln!(
        std::io::stdout().lock(),
        "status={} verdict={:?}\nja4={}\nja3_hash={}\npeetprint_hash={}\nextensions={extensions}\nakamai={}\nakamai_hash={}\nuser_agent={}",
        page.status,
        page.verdict,
        report["tls"]["ja4"],
        report["tls"]["ja3_hash"],
        report["tls"]["peetprint_hash"],
        report["http2"]["akamai_fingerprint"],
        report["http2"]["akamai_fingerprint_hash"],
        report["user_agent"],
    )
    .unwrap();
    assert_eq!(page.status, 200);
    assert_eq!(report["tls"]["ja4"].as_str(), Some(CHROME_JA4));
    assert_eq!(
        report["tls"]["peetprint_hash"].as_str(),
        Some(CHROME_PEETPRINT)
    );
    assert_eq!(
        report["http2"]["akamai_fingerprint"].as_str(),
        golden.fingerprints.akamai.as_deref()
    );
}

/// The length of the ALPS settings `host` sent the Chromium persona's handshake, if it
/// negotiated ALPS.
async fn alps_from(host: &str) -> Option<usize> {
    let connector = TlsConnector::new(&chromium().tls, &Roots::System).unwrap();
    let socket = TcpStream::connect((host, 443)).await.unwrap();
    let stream = connector.connect(host, socket).await.unwrap();
    twinr_tls::ffi::peer_application_settings(stream.ssl()).map(<[u8]>::len)
}

#[tokio::test]
#[ignore = "needs the network; run with --run-ignored only to check ordinary handshakes"]
async fn live_handshakes_with_ordinary_sites() {
    let session = chromium_session(Roots::System).build().unwrap();
    for host in ["www.google.com", "www.cloudflare.com"] {
        let page = session
            .get(&format!("https://{host}/"))
            .send()
            .await
            .unwrap();
        writeln!(
            std::io::stdout().lock(),
            "{host} status={} verdict={:?} alps_settings_from_server={:?}",
            page.status,
            page.verdict,
            alps_from(host).await,
        )
        .unwrap();
        assert!(page.status < 500, "{host}: {}", page.status);
    }
}
