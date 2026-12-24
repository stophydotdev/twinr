use std::collections::BTreeMap;
use std::fs;

use serde::Deserialize;

use super::profiles::{captured, directory, golden_os};
use crate::catalog::persona;
use crate::{Browser, Os};

/// What leyline-http's tls.peet.ws captures of Chrome on each OS show: a third-party capture,
/// checked field by field rather than byte for byte.
const CAPTURES: [(Os, &str); 2] = [
    (
        Os::Windows,
        include_str!("../../profiles/chrome/third-party.windows.json"),
    ),
    (
        Os::MacOs,
        include_str!("../../profiles/chrome/third-party.macos.json"),
    ),
];

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Seen {
    capture: String,
    ja4: String,
    akamai: String,
    user_agent: String,
    sec_ch_ua: String,
    sec_ch_ua_platform: String,
    headers: String,
}

fn seen() -> Vec<(u16, Os, Seen)> {
    let per_os = CAPTURES.iter().map(|(os, text)| {
        let seen: BTreeMap<u16, Seen> = serde_json::from_str(text).unwrap();
        seen.into_iter().map(|(major, seen)| (major, *os, seen))
    });
    per_os.flatten().collect()
}

/// Each `<major>.<os>.capture.json` in `profiles/<browser>`: the golden capture of the browser on
/// that OS its OS values were read from.
pub(crate) fn ours(browser: Browser) -> Vec<(u16, Os)> {
    let names = fs::read_dir(directory(browser)).unwrap().map(|entry| {
        let name = entry.unwrap().file_name();
        name.to_string_lossy().into_owned()
    });
    let pairs = names.filter_map(|name| {
        let (major, rest) = name.strip_suffix(".capture.json")?.split_once('.')?;
        let os = Os::ALL.iter().find(|os| os.key() == rest)?;
        Some((major.parse().ok()?, *os))
    });
    pairs.collect()
}

pub(crate) fn os_files(browser: Browser) -> Vec<String> {
    let golden = golden_os(browser);
    let others = Os::ALL.iter().filter(|os| os.key() != golden);
    let pairs = others.flat_map(|&os| browser.versions_for(os).map(move |major| (major, os)));
    pairs
        .map(|(major, os)| format!("{major}.{os}.json"))
        .collect()
}

#[test]
fn every_os_file_has_a_capture_and_every_capture_a_file() {
    let seen = seen().into_iter().map(|(major, os, _)| (major, os));
    let mut captured: Vec<String> = seen
        .chain(ours(Browser::Chrome))
        .map(|(major, os)| format!("{major}.{os}.json"))
        .collect();
    let mut files = os_files(Browser::Chrome);
    captured.sort();
    captured.dedup();
    files.sort();
    assert_eq!(files, captured);
}

#[test]
fn each_third_party_os_capture_matches_the_linux_profile_of_its_version_and_the_persona_on_that_os()
{
    for (major, os, seen) in seen() {
        let key = format!("chrome {major} on {os}");
        let linux = captured(Browser::Chrome, major.into())
            .fingerprints
            .unwrap();
        let from = &seen.capture;
        assert_eq!(linux.ja4, seen.ja4, "{key} from {from}");
        assert_eq!(linux.akamai, Some(seen.akamai), "{key} from {from}");
        let persona = persona(Browser::Chrome, os, Some(major)).unwrap();
        let template = persona.headers.navigation.iter();
        let sent: Vec<&str> = template
            .filter(|(_, value)| value.is_some())
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(sent.join(", "), seen.headers, "{key} from {from}");
        let full_version = from.split('-').nth(1).unwrap_or_default();
        let hint = |name: &str| {
            let mut hints = persona.headers.client_hints.iter();
            hints
                .find(|(hint, _)| hint.as_str() == name)
                .map(|(_, value)| value.clone())
        };
        let quoted = format!("\"{full_version}\"");
        assert_eq!(
            hint("sec-ch-ua-full-version"),
            Some(quoted.clone()),
            "{key}"
        );
        let list = hint("sec-ch-ua-full-version-list").unwrap_or_default();
        assert!(list.contains(&format!("v={quoted}")), "{key}: {list}");
        let brands = |text: &str| -> Vec<String> {
            let named = text.split(", ").map(|brand| brand.split(';').next());
            named
                .map(|name| name.unwrap_or_default().to_owned())
                .collect()
        };
        assert_eq!(brands(&list), brands(&seen.sec_ch_ua), "{key}");
        let header = |name| persona.navigation_header(name);
        assert_eq!(header("sec-ch-ua"), Some(seen.sec_ch_ua.as_str()));
        let http1 = persona.headers.http1.iter();
        let mut http1 = http1.filter(|(name, _)| name.eq_ignore_ascii_case("sec-ch-ua"));
        let http1 = http1.next().and_then(|(_, value)| value.as_deref());
        assert_eq!(http1, Some(seen.sec_ch_ua.as_str()), "{key} over HTTP/1.1");
        assert_eq!(header("user-agent"), Some(seen.user_agent.as_str()));
        assert_eq!(
            header("sec-ch-ua-platform"),
            Some(seen.sec_ch_ua_platform.as_str())
        );
    }
}
