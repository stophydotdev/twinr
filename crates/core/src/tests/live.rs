use std::io::Write;

use tokio::net::TcpStream;
use twinr_capture::Capture;
use twinr_tls::{Roots, TlsConnector};

use super::profiles::{captured, session};
use super::{chromium, chromium_session};
use crate::Browser;

const GOLDEN: &str = include_str!("../../../../profiles/chrome/156.capture.json");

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

/// The header names of the first HEADERS frame tls.peet.ws saw, in order.
fn header_order(report: &serde_json::Value) -> Vec<&str> {
    let frames = report["http2"]["sent_frames"]
        .as_array()
        .into_iter()
        .flatten();
    let mut headers = frames.filter(|frame| frame["frame_type"] == "HEADERS");
    let fields = headers.next().and_then(|frame| frame["headers"].as_array());
    let names = fields
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str);
    names
        .map(|field| field.split(": ").next().unwrap_or(field))
        .collect()
}

/// The profile `entry` names: `firefox-153`, or a bare major for Chrome.
fn named(entry: &str) -> (Browser, u32) {
    let (browser, major) = entry
        .trim()
        .split_once('-')
        .unwrap_or(("chrome", entry.trim()));
    let browser = Browser::ALL
        .iter()
        .find(|known| known.to_string() == browser);
    (*browser.unwrap(), major.parse().unwrap())
}

#[tokio::test]
#[ignore = "needs the network; TWINR_LIVE_PROFILES=100,159,firefox-153 names the profiles, 156 by default"]
async fn live_fingerprints_of_each_profile_match_its_browser() {
    let entries = std::env::var("TWINR_LIVE_PROFILES").unwrap_or_else(|_| "156".to_owned());
    let mut differ = Vec::new();
    for (browser, major) in entries.split(',').map(named) {
        let page = session(browser, major, Roots::System)
            .get("https://tls.peet.ws/api/all")
            .send()
            .await
            .unwrap();
        let report: serde_json::Value = serde_json::from_slice(&page.body).unwrap();
        let (ja4, akamai) = (
            &report["tls"]["ja4"],
            &report["http2"]["akamai_fingerprint"],
        );
        let golden = captured(browser, major);
        let request = golden.http2.as_ref().and_then(|http2| http2.request());
        let golden_order: Vec<&str> = request
            .into_iter()
            .flat_map(|block| block.fields.iter().map(|field| field.name.as_str()))
            .collect();
        let order = header_order(&report);
        let captured = golden.fingerprints.unwrap();
        writeln!(
            std::io::stdout().lock(),
            "{browser} {major}: status={} ja4={ja4} peetprint={} akamai={akamai}\n  browser on localhost: ja4={} akamai={}",
            page.status,
            report["tls"]["peetprint_hash"],
            captured.ja4,
            captured.akamai.as_deref().unwrap_or("-"),
        )
        .unwrap();
        writeln!(
            std::io::stdout().lock(),
            "  header order: {}",
            order.join(",")
        )
        .unwrap();
        let same = ja4.as_str() == Some(&captured.ja4)
            && akamai.as_str() == captured.akamai.as_deref()
            && order == golden_order;
        differ.extend((!same).then(|| format!("{browser} {major}")));
    }
    assert_eq!(
        differ,
        Vec::<String>::new(),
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
