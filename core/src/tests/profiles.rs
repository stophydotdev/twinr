use std::fs;
use std::path::{Path, PathBuf};

use twinr_capture::Capture;
use twinr_tls::Roots;

use crate::{Browser, Persona, PrivateAddresses, Session};

pub(crate) fn majors() -> impl Iterator<Item = u32> {
    Browser::Chrome.versions().map(u32::from)
}

pub(crate) fn directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../profiles/chrome")
}

pub(crate) fn http1_majors() -> impl Iterator<Item = u32> {
    majors().filter(|major| !profile(*major).headers.http1.is_empty())
}

pub(crate) fn profile(major: u32) -> Persona {
    let read = |name: &str| fs::read_to_string(directory().join(name)).unwrap();
    let profile = read(&format!("{major}.json"));
    Persona::from_profile(&profile, &read("os.json"), "linux").unwrap()
}

pub(crate) fn session(major: u32, roots: Roots) -> Session {
    Session::builder()
        .persona(profile(major))
        .roots(roots)
        .private_addresses(PrivateAddresses::Allow)
        .build()
        .unwrap_or_else(|error| panic!("chrome {major}: {error}"))
}

pub(crate) fn captured(major: u32) -> Capture {
    let path = directory().join(format!("{major}.capture.json"));
    Capture::from_json(&fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn every_profile_has_a_golden_capture() {
    let mut files: Vec<String> = fs::read_dir(directory())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    files.sort();
    let os_captures = super::os_captures::ours().into_iter();
    let mut expected: Vec<String> = majors()
        .flat_map(|major| [format!("{major}.json"), format!("{major}.capture.json")])
        .chain(http1_majors().flat_map(|major| {
            ["http1", "plain"].map(|kind| format!("{major}.{kind}.capture.json"))
        }))
        .chain(
            [
                "156.capture-2.json",
                "159.accept-ch.json",
                "159.critical-ch.json",
                "os.json",
            ]
            .map(str::to_owned),
        )
        .chain(super::os_captures::os_files())
        .chain(os_captures.map(|(major, os)| format!("{major}.{os}.capture.json")))
        .collect();
    expected.sort();
    assert_eq!(files, expected);
}
