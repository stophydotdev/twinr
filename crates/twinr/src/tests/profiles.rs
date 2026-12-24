use std::fs;
use std::path::{Path, PathBuf};

use twinr_capture::Capture;
use twinr_capture::profile::Subresources;
use twinr_tls::Roots;

use crate::{Browser, Persona, PrivateAddresses, Session};

/// Every bundled profile: each browser and major.
pub(crate) fn every_profile() -> impl Iterator<Item = (Browser, u32)> {
    let browsers = Browser::ALL.iter().copied();
    browsers.flat_map(|browser| {
        browser
            .versions()
            .map(move |major| (browser, u32::from(major)))
    })
}

/// Every profile with a `<major>.capture.json`, the bytes of the real browser: all but those
/// checked against a third-party capture.
pub(crate) fn byte_captured() -> impl Iterator<Item = (Browser, u32)> {
    every_profile().filter(|(browser, major)| {
        directory(*browser)
            .join(format!("{major}.capture.json"))
            .exists()
    })
}

pub(crate) fn directory(browser: Browser) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("profiles/{browser}"))
}

pub(crate) fn http1_profiles() -> impl Iterator<Item = (Browser, u32)> {
    byte_captured().filter(|(browser, major)| !profile(*browser, *major).headers.http1.is_empty())
}

pub(crate) fn profile(browser: Browser, major: u32) -> Persona {
    let read = |name: &str| fs::read_to_string(directory(browser).join(name)).unwrap();
    let profile = read(&format!("{major}.json"));
    let page = pages(browser).rfind(|since| *since <= major);
    let page = page.map(|since| read(&format!("{since}.page.json")));
    let profile = (&*profile, page.as_deref());
    Persona::from_profile(profile, &read("os.json"), &golden_os(browser)).unwrap()
}

/// The majors whose pages send otherwise than the release before, oldest first.
fn pages(browser: Browser) -> impl DoubleEndedIterator<Item = u32> {
    let has = |major: &u32| {
        directory(browser)
            .join(format!("{major}.page.json"))
            .exists()
    };
    let majors = browser.versions().map(u32::from).filter(has);
    majors.collect::<Vec<_>>().into_iter()
}

/// The operating system a browser's `<major>.capture.json` was taken on: the one its `os.json`
/// holds, Linux for Chrome and Firefox and macOS for Safari.
pub(crate) fn golden_os(browser: Browser) -> String {
    let os_values = fs::read_to_string(directory(browser).join("os.json")).unwrap();
    let named: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&os_values).unwrap();
    let [os] = named.keys().collect::<Vec<_>>()[..] else {
        panic!("{browser}'s os.json holds one operating system: {os_values}")
    };
    os.clone()
}

pub(crate) fn session(browser: Browser, major: u32, roots: Roots) -> Session {
    Session::builder()
        .persona(profile(browser, major))
        .roots(roots)
        .private_addresses(PrivateAddresses::Allow)
        .build()
        .unwrap_or_else(|error| panic!("{browser} {major}: {error}"))
}

pub(crate) fn captured(browser: Browser, major: u32) -> Capture {
    let path = directory(browser).join(format!("{major}.capture.json"));
    Capture::from_json(&fs::read_to_string(path).unwrap()).unwrap()
}

/// The golden files of each profile that holds how its browser's pages send requests.
fn subresources(browser: Browser) -> impl Iterator<Item = String> {
    let captured = every_profile().filter(move |(of, major)| {
        *of == browser && profile(browser, *major).subresources.is_some()
    });
    captured.flat_map(|(_, major)| {
        Subresources::golden_names().map(move |(_, name)| format!("{major}.{name}.json"))
    })
}

fn resumed(browser: Browser) -> impl Iterator<Item = String> {
    let captured = every_profile()
        .filter(move |(of, major)| *of == browser && profile(browser, *major).tls.resumption);
    captured.map(|(_, major)| format!("{major}.resumed.capture.json"))
}

fn websockets(browser: Browser) -> impl Iterator<Item = String> {
    let captured = every_profile().filter(move |(of, major)| {
        *of == browser && !profile(browser, *major).headers.websocket.is_empty()
    });
    captured.flat_map(|(_, major)| {
        let h2 = profile(browser, major).headers.websocket_h2;
        let h2 = h2.map(|_| "websocket-h2");
        let kinds = ["websocket", "websocket-plain"].into_iter().chain(h2);
        kinds.map(move |kind| format!("{major}.{kind}.capture.json"))
    })
}

#[test]
fn every_profile_has_a_golden_capture() {
    for &browser in Browser::ALL {
        let mut files: Vec<String> = fs::read_dir(directory(browser))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        files.sort();
        let bundled = every_profile().filter(|(of, _)| *of == browser);
        let profiles = bundled.map(|(_, major)| format!("{major}.json"));
        let golden = byte_captured().filter(|(of, _)| *of == browser);
        let goldens = golden.map(|(_, major)| format!("{major}.capture.json"));
        let http1 = http1_profiles().filter(|(of, _)| *of == browser);
        let chrome = [
            "156.capture-2.json",
            "159.accept-ch.json",
            "159.critical-ch.json",
            "159.resumed-tls12.capture.json",
            "159.websocket-h2-large.capture.json",
        ];
        let safari = ["27.link.capture.json", "27.form.capture.json"];
        let third_party = super::golden::third_party::files(browser);
        let extras = chrome.into_iter().filter(|_| browser == Browser::Chrome);
        let extras = extras.chain(safari.into_iter().filter(|_| browser == Browser::Safari));
        let os_captures = super::os_captures::ours(browser).into_iter();
        let mut expected: Vec<String> = profiles
            .chain(goldens)
            .chain(http1.flat_map(|(_, major)| {
                ["http1", "plain"].map(|kind| format!("{major}.{kind}.capture.json"))
            }))
            .chain(resumed(browser))
            .chain(websockets(browser))
            .chain(subresources(browser))
            .chain(pages(browser).map(|major| format!("{major}.page.json")))
            .chain(extras.chain(["os.json"]).map(str::to_owned))
            .chain(third_party)
            .chain(super::os_captures::os_files(browser))
            .chain(os_captures.map(|(major, os)| format!("{major}.{os}.capture.json")))
            .collect();
        expected.sort();
        assert_eq!(files, expected, "{browser}");
    }
}
