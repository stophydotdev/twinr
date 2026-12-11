use std::fs;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

use twinr_capture::Capture;
use twinr_capture::fingerprint::Fingerprints;
use twinr_capture::tls::{ClientHello, Codepoint, ExtensionBody};
use twinr_tls::hello::{kind, read_client_hello};
use twinr_tls::{Gap, Roots};

use crate::{Browser, Persona, PrivateAddresses, Session};

const UNGREASED: &[Gap] = &[Gap::SignatureAlgorithmsGrease];
const PADDED_UNGREASED: &[Gap] = &[Gap::Padding, Gap::SignatureAlgorithmsGrease];

const GAPS: [(RangeInclusive<u32>, &[Gap]); 2] =
    [(100..=123, PADDED_UNGREASED), (124..=151, UNGREASED)];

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

pub(crate) fn accepted_gaps(major: u32) -> &'static [Gap] {
    let range = GAPS.iter().find(|(range, _)| range.contains(&major));
    range.map_or(&[], |(_, gaps)| gaps)
}

pub(crate) fn session(major: u32, roots: Roots) -> Session {
    Session::builder()
        .persona(profile(major))
        .roots(roots)
        .accept_tls_gaps(accepted_gaps(major).to_vec())
        .private_addresses(PrivateAddresses::Allow)
        .build()
        .unwrap()
}

pub(crate) fn captured(major: u32) -> Capture {
    let path = directory().join(format!("{major}.capture.json"));
    Capture::from_json(&fs::read_to_string(path).unwrap()).unwrap()
}

pub(crate) fn golden(major: u32) -> Capture {
    sendable(major, captured(major))
}

/// What a session can send of `golden`, a capture of Chrome `major`, given the gaps it accepts.
pub(crate) fn sendable(major: u32, mut golden: Capture) -> Capture {
    let gaps = accepted_gaps(major);
    if gaps.contains(&Gap::Padding) {
        golden = without_padding(golden);
    }
    if gaps.contains(&Gap::SignatureAlgorithmsGrease) {
        let signature_algorithms = Codepoint::Value(kind::SIGNATURE_ALGORITHMS);
        let mut views = golden.tls.as_mut().unwrap().extensions.iter_mut();
        let view = views
            .find(|view| view.kind == signature_algorithms)
            .unwrap();
        let ExtensionBody::Algorithms(schemes) = &mut view.body else {
            panic!("chrome {major}: signature_algorithms holds no schemes");
        };
        schemes.insert(0, Codepoint::Grease);
        view.length += 2;
    }
    golden
}

fn without_padding(mut golden: Capture) -> Capture {
    let padding = Codepoint::Value(kind::PADDING);
    let tls = golden.tls.as_mut().unwrap();
    let records = read_client_hello(&mut tls.records.0.as_slice()).unwrap();
    let mut hello = ClientHello::parse(&records.message).unwrap();
    if let Some(extensions) = &mut hello.extensions {
        extensions.retain(|extension| extension.kind != kind::PADDING);
    }
    tls.extensions.retain(|view| view.kind != padding);
    let request = golden.http2.as_ref().map(|http2| http2.frames.as_slice());
    golden.fingerprints = Some(Fingerprints::new(&hello, request).unwrap());
    golden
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
