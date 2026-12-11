use std::io::Write;

use tokio::net::TcpStream;
use twinr_capture::Capture;
use twinr_tls::{Roots, TlsConnector};

use super::profiles::{captured, golden, session};
use super::{chromium, chromium_session};

const GOLDEN: &str = include_str!("../../../profiles/chrome/156.capture.json");

const CHROME_JA4: &str = "t13d1517h2_8daaf6152771_cb7bf5808d99";

const CHROME_PEETPRINT: &str = "fc97c1cdfb1409c9a9326c1b726d1dee";

#[tokio::test]
#[ignore = "needs the network; run with --run-ignored only to read the live fingerprints"]
async fn live_fingerprints_from_tls_peet_ws() {
    let golden = Capture::from_json(GOLDEN).unwrap();
    assert_eq!(golden.fingerprints.as_ref().unwrap().ja4, CHROME_JA4);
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
        golden.fingerprints.as_ref().unwrap().akamai.as_deref()
    );
}

#[tokio::test]
#[ignore = "needs the network; TWINR_LIVE_PROFILES=100,120,159 names the Chrome profiles, 156 by default"]
async fn live_fingerprints_of_each_profile_match_its_browser() {
    let majors = std::env::var("TWINR_LIVE_PROFILES").unwrap_or_else(|_| "156".to_owned());
    let mut differ = Vec::new();
    for major in majors
        .split(',')
        .map(|major| major.trim().parse::<u32>().unwrap())
    {
        let page = session(major, Roots::System)
            .get("https://tls.peet.ws/api/all")
            .send()
            .await
            .unwrap();
        let report: serde_json::Value = serde_json::from_slice(&page.body).unwrap();
        let (ja4, akamai) = (
            &report["tls"]["ja4"],
            &report["http2"]["akamai_fingerprint"],
        );
        let browser = captured(major).fingerprints.unwrap();
        let sendable = golden(major).fingerprints.unwrap();
        writeln!(
            std::io::stdout().lock(),
            "chrome {major}: status={} ja4={ja4} peetprint={} akamai={akamai}\n  browser on localhost: ja4={} akamai={}",
            page.status,
            report["tls"]["peetprint_hash"],
            browser.ja4,
            browser.akamai.as_deref().unwrap_or("-"),
        )
        .unwrap();
        let same =
            ja4.as_str() == Some(&sendable.ja4) && akamai.as_str() == sendable.akamai.as_deref();
        differ.extend((!same).then_some(major));
    }
    assert_eq!(
        differ,
        Vec::<u32>::new(),
        "live fingerprints that differ from the browser's"
    );
}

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
