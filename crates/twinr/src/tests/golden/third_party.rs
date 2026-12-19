//! Profiles checked against a third-party capture: leyline-http's tls.peet.ws JSON of a real
//! browser, `profiles/<browser>/third-party.<os>.json`, which shows its JA4, Akamai HTTP/2
//! fingerprint, user agent and header order but not its bytes. A session of each such profile
//! is captured here and must show the same.

use std::collections::BTreeMap;
use std::fs;

use serde::Deserialize;

use super::Capturing;
use crate::tests::profiles::{byte_captured, directory, golden_os, profile};
use crate::{Browser, Os, PrivateAddresses, Session};

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Seen {
    ja4: String,
    akamai: String,
    user_agent: String,
    headers: String,
}

/// The `third-party.<os>.json` files a browser's folder must hold: one for each OS whose values
/// no byte capture backs, Chrome's Windows and macOS among them.
pub(crate) fn files(browser: Browser) -> Vec<String> {
    let captured: Vec<String> = fs::read_dir(directory(browser))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".capture.json"))
        .collect();
    let os_of = |name: &str| {
        let stem = name.strip_suffix(".capture.json")?;
        Some(
            stem.split_once('.')
                .map_or(golden_os(browser), |(_, os)| os.to_owned()),
        )
    };
    let backed: Vec<String> = captured.iter().filter_map(|name| os_of(name)).collect();
    let has = |os: &&Os| browser.versions_for(**os).next().is_some();
    let mut systems: Vec<String> = Os::ALL
        .iter()
        .filter(has)
        .map(|os| os.key().to_owned())
        .collect();
    systems.retain(|os| !backed.contains(os));
    systems
        .iter()
        .map(|os| format!("third-party.{os}.json"))
        .collect()
}

/// Every bundled profile without a byte capture of its own.
fn third_party() -> Vec<(Browser, u32)> {
    let byte: Vec<(Browser, u32)> = byte_captured().collect();
    let all = Browser::ALL.iter().flat_map(|&browser| {
        browser
            .versions()
            .map(move |major| (browser, u32::from(major)))
    });
    all.filter(|profile| !byte.contains(profile)).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn every_third_party_profile_sends_what_its_capture_shows() {
    let capturing = Capturing::start();
    for (browser, major) in third_party() {
        let os = golden_os(browser);
        let path = directory(browser).join(format!("third-party.{os}.json"));
        let seen: BTreeMap<u32, Seen> =
            serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let seen = &seen[&major];
        let session = Session::builder()
            .persona(profile(browser, major))
            .roots(capturing.roots.clone())
            .private_addresses(PrivateAddresses::Allow)
            .build()
            .unwrap();
        let ours = capturing.capture(&session, Session::get).await;
        let label = format!("{browser} {major}");
        let fingerprints = ours.fingerprints.as_ref().unwrap();
        assert_eq!(fingerprints.ja4, seen.ja4, "{label}");
        assert_eq!(
            fingerprints.akamai.as_deref(),
            Some(seen.akamai.as_str()),
            "{label}"
        );
        assert_eq!(
            ours.header("user-agent"),
            Some(seen.user_agent.as_str()),
            "{label}"
        );
        let request = ours.http2.as_ref().unwrap().request().unwrap();
        let names = request.fields.iter().map(|field| field.name.as_str());
        let names: Vec<&str> = names.filter(|name| !name.starts_with(':')).collect();
        assert_eq!(names.join(", "), seen.headers, "{label}");
    }
}
