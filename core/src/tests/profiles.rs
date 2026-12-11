use std::fs;
use std::path::{Path, PathBuf};

use twinr_capture::Capture;
use twinr_capture::fingerprint::Fingerprints;
use twinr_capture::tls::{ClientHello, Codepoint, ExtensionBody};
use twinr_tls::hello::{kind, read_client_hello};
use twinr_tls::{Gap, Roots};

use crate::{Persona, PrivateAddresses, Session};

const UNGREASED: &[Gap] = &[Gap::SignatureAlgorithmsGrease];
const PADDED_UNGREASED: &[Gap] = &[Gap::Padding, Gap::SignatureAlgorithmsGrease];

pub(crate) const PROFILES: [(u32, &[Gap]); 60] = [
    (100, PADDED_UNGREASED),
    (101, PADDED_UNGREASED),
    (102, PADDED_UNGREASED),
    (103, PADDED_UNGREASED),
    (104, PADDED_UNGREASED),
    (105, PADDED_UNGREASED),
    (106, PADDED_UNGREASED),
    (107, PADDED_UNGREASED),
    (108, PADDED_UNGREASED),
    (109, PADDED_UNGREASED),
    (110, PADDED_UNGREASED),
    (111, PADDED_UNGREASED),
    (112, PADDED_UNGREASED),
    (113, PADDED_UNGREASED),
    (114, PADDED_UNGREASED),
    (115, PADDED_UNGREASED),
    (116, PADDED_UNGREASED),
    (117, PADDED_UNGREASED),
    (118, PADDED_UNGREASED),
    (119, PADDED_UNGREASED),
    (120, PADDED_UNGREASED),
    (121, PADDED_UNGREASED),
    (122, PADDED_UNGREASED),
    (123, PADDED_UNGREASED),
    (124, UNGREASED),
    (125, UNGREASED),
    (126, UNGREASED),
    (127, UNGREASED),
    (128, UNGREASED),
    (129, UNGREASED),
    (130, UNGREASED),
    (131, UNGREASED),
    (132, UNGREASED),
    (133, UNGREASED),
    (134, UNGREASED),
    (135, UNGREASED),
    (136, UNGREASED),
    (137, UNGREASED),
    (138, UNGREASED),
    (139, UNGREASED),
    (140, UNGREASED),
    (141, UNGREASED),
    (142, UNGREASED),
    (143, UNGREASED),
    (144, UNGREASED),
    (145, UNGREASED),
    (146, UNGREASED),
    (147, UNGREASED),
    (148, UNGREASED),
    (149, UNGREASED),
    (150, UNGREASED),
    (151, UNGREASED),
    (152, &[]),
    (153, &[]),
    (154, &[]),
    (155, &[]),
    (156, &[]),
    (157, &[]),
    (158, &[]),
    (159, &[]),
];

pub(crate) fn directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../profiles/chrome")
}

pub(crate) fn http1_majors() -> impl Iterator<Item = u32> {
    let majors = PROFILES.iter().map(|(major, _)| *major);
    majors.filter(|major| !profile(*major).headers.http1.is_empty())
}

pub(crate) fn profile(major: u32) -> Persona {
    let read = |name: &str| fs::read_to_string(directory().join(name)).unwrap();
    let profile = read(&format!("{major}.json"));
    Persona::from_profile(&profile, &read("os.json"), "linux").unwrap()
}

pub(crate) fn accepted_gaps(major: u32) -> &'static [Gap] {
    let row = PROFILES.iter().find(|(listed, _)| *listed == major);
    row.map_or(&[], |(_, gaps)| gaps)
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
    let mut golden = captured(major);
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
fn every_profile_has_a_row_and_a_golden_capture() {
    let mut files: Vec<String> = fs::read_dir(directory())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    files.sort();
    let mut expected: Vec<String> = PROFILES
        .iter()
        .flat_map(|(major, _)| [format!("{major}.json"), format!("{major}.capture.json")])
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
        .collect();
    expected.sort();
    assert_eq!(files, expected);
}
