use std::fmt::Write as _;
use std::fs;

use boring::nid::Nid;
use boring::x509::X509;

use super::chrome::{CHROME, store};
use super::holds_hashed_certificate;

const MANIFEST: &str = include_str!("../../../roots/chrome.json");

const ISRG_ROOT_X1: &str = "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6";

const DIGICERT_GLOBAL_ROOT_G2: &str =
    "cb3ccbb76031e5e0138f8dd39a23f9de47ffc35e43c1144cea27d46a5ab1cb5f";

fn common_name(certificate: &X509) -> String {
    let mut names = certificate.subject_name().entries_by_nid(Nid::COMMONNAME);
    let name = names.next().and_then(|entry| entry.data().as_utf8().ok());
    name.map_or_else(String::new, |name| name.to_string())
}

#[test]
fn every_chrome_root_parses_under_its_own_sha256_and_the_count_matches_the_source() {
    for (name, der) in CHROME {
        X509::from_der(der).unwrap_or_else(|error| panic!("{name}: {error}"));
        let hex = boring::sha::sha256(der)
            .iter()
            .fold(String::new(), |mut hex, byte| {
                write!(hex, "{byte:02x}").unwrap();
                hex
            });
        assert_eq!(hex, *name);
    }
    let manifest: serde_json::Value = serde_json::from_str(MANIFEST).unwrap();
    assert_eq!(
        manifest["roots"].as_u64(),
        Some(CHROME.len().try_into().unwrap())
    );
    let cutoffs = manifest["logged_before"].as_object().unwrap();
    assert!(
        cutoffs
            .keys()
            .all(|root| CHROME.iter().any(|(name, _)| name == root))
    );
    assert!(store().is_some());
}

#[test]
fn the_chrome_store_holds_todays_roots_and_not_the_distrusted_ones() {
    for known in [ISRG_ROOT_X1, DIGICERT_GLOBAL_ROOT_G2] {
        assert!(CHROME.iter().any(|(name, _)| *name == known), "{known}");
    }
    let names: Vec<String> = CHROME
        .iter()
        .map(|(_, der)| common_name(&X509::from_der(der).unwrap()))
        .collect();
    assert!(names.iter().any(|name| name == "ISRG Root X1"), "{names:?}");
    for distrusted in [
        "Entrust Root Certification Authority - G2",
        "Chambers of Commerce Root - 2008",
        "TrustCor RootCert CA-1",
        "E-Tugra Certification Authority",
    ] {
        assert!(!names.iter().any(|name| name == distrusted), "{distrusted}");
    }
}

#[test]
fn only_a_hashed_certificate_file_counts_as_a_system_root() {
    let dir = std::env::temp_dir().join(format!("twinr-roots-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    assert!(!holds_hashed_certificate(&dir));
    fs::write(dir.join("README"), "not a root").unwrap();
    fs::create_dir(dir.join("0123abcd.0")).unwrap();
    assert!(!holds_hashed_certificate(&dir));
    fs::write(dir.join("89abcdef.1"), "a root").unwrap();
    assert!(holds_hashed_certificate(&dir));
    assert!(!holds_hashed_certificate(&dir.join("missing")));
    fs::remove_dir_all(dir).unwrap();
}
