use super::{Trusted, base64, certificates, trusted, version};

const TEXTPROTO: &str = r#"
version_major: 45

# CN=Plain
trust_anchors {
  sha256_hex: "aa"
  crs_root_id: 3
  ev_policy_oids: "2.23.140.1.1"
}

# CN=Constrained from 153
trust_anchors {
  sha256_hex: "bb"
  constraints: {
    sct_not_after_sec: 1820966399
    min_version: "153.0.8010.0"
  }
  constraints: {
    max_version_exclusive: "153.0.8010.0"
  }
}

# CN=Gone from 140
trust_anchors {
  sha256_hex: "cc"
  constraints: {
    max_version_exclusive: "140.0.0.0"
  }
}

additional_certs {
  sha256_hex: "dd"
  tls_trust_anchor: true
}
"#;

#[test]
fn version_constraints_pick_the_roots_and_a_cutoff_is_kept() {
    let at = |text| trusted(TEXTPROTO, &version(text).unwrap()).unwrap();
    let plain = Trusted {
        sha256: "aa".to_owned(),
        logged_before: None,
    };
    let cutoff = Some(1_820_966_399);
    assert_eq!(
        at("MAJOR=161\nMINOR=0\nBUILD=8219\nPATCH=0\n"),
        [
            plain,
            Trusted {
                sha256: "bb".to_owned(),
                logged_before: cutoff
            }
        ]
    );
    let old: Vec<String> = at("139.0.1.2")
        .into_iter()
        .map(|root| root.sha256)
        .collect();
    assert_eq!(old, ["aa", "bb", "cc"]);
}

#[test]
fn a_constraint_xtask_cannot_honour_fails() {
    let names = TEXTPROTO.replace(
        "sct_not_after_sec: 1820966399",
        "permitted_dns_names: \"a\"",
    );
    let failed = trusted(&names, &[161]).unwrap_err();
    assert!(failed.contains("permitted_dns_names"), "{failed}");
}

#[test]
fn each_certificate_is_keyed_by_the_hash_line_before_it() {
    let hash = "55926084ec963a64b96e2abe01ce0ba86a64fbfebcc7aab5afc155b37fd76066";
    let pem = format!(
        "# Header\n\n# {hash}\nCertificate:\n    Data:\n-----BEGIN CERTIFICATE-----\naGVs\nbG8=\n-----END CERTIFICATE-----\n"
    );
    let found = certificates(&pem).unwrap();
    assert_eq!(found.get(hash).map(Vec::as_slice), Some(&b"hello"[..]));
    assert!(certificates("-----BEGIN CERTIFICATE-----\naGVs\n-----END CERTIFICATE-----").is_err());
}

#[test]
fn base64_decodes_every_tail_length() {
    assert_eq!(base64("aGVsbG8gd29ybGQ="), Some(b"hello world".to_vec()));
    assert_eq!(base64("YQ==\n"), Some(b"a".to_vec()));
    assert_eq!(base64("+/8A"), Some(vec![0xfb, 0xff, 0]));
    assert_eq!(base64("a-b"), None);
}
