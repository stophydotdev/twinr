use std::collections::BTreeMap;

use serde::Deserialize;

use super::profiles::captured;
use crate::catalog::persona;
use crate::{Browser, Os};

const CAPTURES: [(Os, &str); 2] = [
    (Os::Windows, include_str!("os_captures/windows.json")),
    (Os::MacOs, include_str!("os_captures/macos.json")),
];

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Seen {
    capture: String,
    ja4: String,
    akamai: String,
    user_agent: String,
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

pub(crate) fn os_files() -> Vec<String> {
    let others = Os::ALL.iter().filter(|&&os| os != Os::Linux);
    let pairs = others.flat_map(|&os| {
        Browser::Chrome
            .versions_for(os)
            .map(move |major| (major, os))
    });
    pairs
        .map(|(major, os)| format!("{major}.{os}.json"))
        .collect()
}

#[test]
fn every_os_file_has_a_capture_and_every_capture_a_file() {
    let seen = seen().into_iter();
    let mut captured: Vec<String> = seen
        .map(|(major, os, _)| format!("{major}.{os}.json"))
        .collect();
    let mut files = os_files();
    captured.sort();
    files.sort();
    assert_eq!(files, captured);
}

#[test]
fn each_os_capture_matches_the_linux_profile_of_its_version_and_the_persona_on_that_os() {
    for (major, os, seen) in seen() {
        let key = format!("chrome {major} on {os}");
        let linux = captured(major.into()).fingerprints.unwrap();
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
        let header = |name| persona.navigation_header(name);
        assert_eq!(header("user-agent"), Some(seen.user_agent.as_str()));
        assert_eq!(
            header("sec-ch-ua-platform"),
            Some(seen.sec_ch_ua_platform.as_str())
        );
    }
}
