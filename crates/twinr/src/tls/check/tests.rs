use crate::tls::check::{PROBE_HOST, compare};
use crate::tls::hello::{is_grease, kind};
use crate::tls::spec::Extension;
use crate::tls::testing::{alps_at, chromium_156, gaps, hello, replaced, without};
use crate::tls::{
    Alpn, AlpsCodepoint, CertCompression, CipherSuite, Error, ExtensionOrder, ExtensionType, Gap,
    Invalid, Roots, TlsConnector, TlsSpec, TlsVersion,
};

const SUPPORTED_GROUPS: &str = r#"["0x11ec", "0x001d", "0x0017", "0x0018"]"#;
const KEY_SHARES: &str = r#"["0x11ec", "0x001d"]"#;
const ALPS_H2: &str = r#"{ "protocol": "h2", "settings": "" }"#;
const SCHEMES: &str = r#""0x0904", "0x0905", "0x0906", "0x0403", "0x0804", "0x0401", "0x0503", "0x0805", "0x0501", "0x0806", "0x0601""#;

const CHROMIUM_SUITES: &str = "sends cipher suites GREASE 0x1301 0x1302 0x1303 0xc02b 0xc02f 0xc02c 0xc030 0xcca9 0xcca8 0xc013 0xc014 0x009c 0x009d 0x002f 0x0035";

fn named(gaps: &[Gap]) -> Vec<String> {
    let name = |gap: &Gap| {
        if let Gap::ExtensionData(view) = gap {
            format!("sends other {}", view.name)
        } else {
            gap.to_string()
        }
    };
    gaps.iter().map(name).collect()
}

fn listed() -> TlsSpec {
    let mut spec = without(chromium_156(), &[0xfe0d]);
    let ech = Extension::EncryptedClientHello {
        payload_length: None,
        random_aead: false,
    };
    spec.extensions.insert(1, ech);
    TlsSpec {
        grease: false,
        extension_order: ExtensionOrder::Listed,
        ..spec
    }
}

#[test]
fn what_stock_boringssl_sends_otherwise_is_named() {
    let mut all_non_empty = TlsSpec {
        min_version: TlsVersion::Tls13,
        grease: false,
        ..without(chromium_156(), &[23, 0xff01, 11, 35, 18])
    };
    all_non_empty.cipher_suites.truncate(3);
    let mut reordered = listed();
    reordered.extensions.swap(0, 1);
    let tls12_only = TlsSpec {
        max_version: TlsVersion::Tls12,
        ..without(chromium_156(), &[51, 43, 45])
    };
    for (spec, expected) in [
        (chromium_156(), vec![]),
        (alps_at(AlpsCodepoint::Old), vec![]),
        (listed(), vec![]),
        (all_non_empty, vec![]),
        (
            replaced(&[(r#""0x0035"]"#, r#""0x0035", "0x008c"]"#)]),
            vec![CHROMIUM_SUITES],
        ),
        (reordered, vec![]),
        (
            replaced(&[(r#""grease": true"#, r#""grease": false"#)]),
            vec!["cannot follow this padding policy"],
        ),
        (
            replaced(&[(r#"["h2", "http/1.1"]"#, "[]"), (ALPS_H2, "")]),
            vec![
                "cannot send application_layer_protocol_negotiation (0x0010)",
                "cannot send application_settings (0x44cd)",
            ],
        ),
        (
            replaced(&[(r#"["brotli"]"#, "[]")]),
            vec!["cannot send compress_certificate (0x001b)"],
        ),
        (
            replaced(&[(SCHEMES, "")]),
            vec!["sends other signature_algorithms"],
        ),
        (
            replaced(&[(r#""0x0018"]"#, r#""0x0018", "0x0042"]"#)]),
            vec!["unknown group 0x0042"],
        ),
        (
            replaced(&[
                (SUPPORTED_GROUPS, r#"["0x0042"]"#),
                (KEY_SHARES, r#"["0x0042"]"#),
            ]),
            vec![
                "unknown group 0x0042",
                "sends other supported_groups",
                "sends other key_share",
            ],
        ),
        (
            replaced(&[(r#""0x0904", "#, r#""0x0904", "0x0101", "#)]),
            vec!["unknown signature scheme 0x0101"],
        ),
        (
            tls12_only,
            vec![
                "sends cipher suites GREASE 0xc02b 0xc02f 0xc02c 0xc030 0xcca9 0xcca8 0xc013 0xc014 0x009c 0x009d 0x002f 0x0035",
                "sends other supported_groups",
                "sends other signature_algorithms",
                "cannot send application_settings (0x44cd)",
                "cannot send encrypted_client_hello (0xfe0d)",
            ],
        ),
    ] {
        assert_eq!(named(&gaps(&spec)), expected, "{spec:?}");
    }
}

#[test]
fn boringssl_sends_its_default_suites_when_the_spec_has_none_below_tls13() {
    let mut tls13_only = chromium_156();
    tls13_only.cipher_suites.truncate(3);
    let defaults = gaps(&tls13_only);
    assert!(
        matches!(&defaults[..], [Gap::CipherSuites(sent)] if sent.len() > 4),
        "{defaults:?}"
    );
}

#[test]
fn settings_boringssl_cannot_send_are_gaps() {
    let spec = replaced(&[
        (r#""0x0035"]"#, r#""0x0035", "0xc007"]"#),
        (r#"{ "type": "extended_master_secret" },"#, ""),
        (r#"["psk_dhe_ke"]"#, r#"["psk_ke", "psk_dhe_ke"]"#),
        (r#""0x0018"]"#, r#""0x0018", "0x0042"]"#),
    ]);
    assert_eq!(
        named(&gaps(&spec)),
        [
            "unknown cipher suite 0xc007",
            "unknown group 0x0042",
            "sends other psk_key_exchange_modes",
            "cannot leave out extended_master_secret (0x0017)",
        ]
    );
}

#[test]
fn a_spec_that_starts_no_handshake_is_a_gap_beside_the_others() {
    let mut tls10 = TlsSpec {
        min_version: TlsVersion::Tls10,
        max_version: TlsVersion::Tls10,
        cipher_suites: vec![CipherSuite(0xc02b), CipherSuite(0xc02f)],
        ..without(chromium_156(), &[27, 43, 45, 51, 0xfe0d])
    };
    let alone = gaps(&tls10);
    assert!(
        matches!(&alone[..], [Gap::NoClientHello(reason)] if reason.contains("NO_CIPHERS_AVAILABLE")),
        "{alone:?}"
    );
    tls10.cipher_suites.push(CipherSuite(0xfefe));
    let beside = gaps(&tls10);
    assert!(
        matches!(
            &beside[..],
            [Gap::CipherSuite(CipherSuite(0xfefe)), Gap::NoClientHello(_)]
        ),
        "{beside:?}"
    );
}

#[test]
fn other_trust_anchors_or_alps_than_were_sent_are_gaps() {
    let connector = TlsConnector::new(&chromium_156(), &Roots::System).unwrap();
    let sent = hello(&connector, PROBE_HOST);
    let other_anchors = vec!["sends other trust_anchors"];
    for (listed, expected) in [
        (
            replaced(&[(
                r#""82df130201", "82df130206""#,
                r#""82df130206", "82df130201""#,
            )]),
            other_anchors.clone(),
        ),
        (
            replaced(&[(r#", "d679090f"]"#, "]")]),
            other_anchors.clone(),
        ),
        (
            replaced(&[(r#""d679090f"]"#, r#""d679090f", "2a"]"#)]),
            other_anchors,
        ),
        (
            replaced(&[(
                ALPS_H2,
                r#"{ "protocol": "h2", "settings": "" }, { "protocol": "http/1.1", "settings": "" }"#,
            )]),
            vec!["sends other application_settings"],
        ),
        (
            alps_at(AlpsCodepoint::Old),
            vec![
                "cannot send application_settings_old (0x4469)",
                "cannot leave out application_settings (0x44cd)",
            ],
        ),
    ] {
        assert_eq!(named(&compare(&listed, &sent, &[])), expected);
    }
}

#[test]
fn contradictory_specs_are_invalid() {
    let server_name = r#"{ "type": "server_name" },"#;
    let oversized_trust_anchor = format!(r#""d679090f", "{}"]"#, "01".repeat(256));
    for (spec, expected) in [
        (
            replaced(&[(server_name, &server_name.repeat(2))]),
            Invalid::DuplicateExtension(ExtensionType(0)),
        ),
        (
            replaced(&[(KEY_SHARES, r#"["0x001d", "0x11ec"]"#)]),
            Invalid::KeyShareNotOffered,
        ),
        (
            replaced(&[(r#"["brotli"]"#, r#"["brotli", "brotli"]"#)]),
            Invalid::DuplicateCertCompression(CertCompression::Brotli),
        ),
        (
            replaced(&[(r#"["h2", "http/1.1"]"#, r#"["http/1.1"]"#)]),
            Invalid::ApplicationSettingsNotOffered(Alpn::H2),
        ),
        (
            replaced(&[(r#""d679090f"]"#, &oversized_trust_anchor)]),
            Invalid::TrustAnchorTooLong,
        ),
        (
            replaced(&[
                (r#""min_version": "TLSv1.2""#, r#""min_version": "TLSv1.3""#),
                (r#""max_version": "TLSv1.3""#, r#""max_version": "TLSv1.2""#),
            ]),
            Invalid::VersionRange,
        ),
    ] {
        let Err(Error::Invalid(invalid)) = TlsConnector::new(&spec, &Roots::System) else {
            panic!("{expected:?} was accepted");
        };
        assert_eq!(invalid, expected);
    }
}

#[test]
fn a_trust_anchor_id_boringssl_refuses_fails_the_build() {
    let spec = replaced(&[(r#""d679090f"]"#, r#""d679090f", "82"]"#)]);
    let result = TlsConnector::new(&spec, &Roots::System);
    assert!(
        matches!(&result, Err(Error::Tls(stack)) if stack.to_string().contains("INVALID_TRUST_ANCHOR_LIST")),
        "{:?}",
        result.err()
    );
}

#[test]
fn signature_algorithms_can_leave_out_their_grease_scheme() {
    let ungreased = replaced(&[(
        r#""type": "signature_algorithms","#,
        r#""type": "signature_algorithms", "grease": false,"#,
    )]);
    let connector = TlsConnector::new(&ungreased, &Roots::System).unwrap();
    let sent = hello(&connector, PROBE_HOST);
    let schemes = sent.extension(13).unwrap();
    assert_eq!(schemes.get(2..4), Some(&[0x09, 0x04][..]));
    assert!(
        sent.extensions()
            .iter()
            .any(|extension| is_grease(extension.kind))
    );
    let json = serde_json::to_string(&ungreased).unwrap();
    assert!(json.contains(r#""grease":false"#));
    assert!(
        !serde_json::to_string(&chromium_156())
            .unwrap()
            .contains(r#""grease":true}"#)
    );
}

#[test]
fn safaris_ecdhe_3des_suites_and_repeated_scheme_go_out_as_listed() {
    let safari_like = replaced(&[
        (r#""0x0035"]"#, r#""0x0035", "0xc008", "0xc012", "0x000a"]"#),
        (r#""0x0805", "0x0501""#, r#""0x0805", "0x0805", "0x0501""#),
        (
            r#""type": "signature_algorithms","#,
            r#""type": "signature_algorithms", "grease": false,"#,
        ),
    ]);
    let connector = TlsConnector::new(&safari_like, &Roots::System).unwrap();
    let sent = hello(&connector, PROBE_HOST);
    let suites = sent
        .cipher_suites
        .iter()
        .filter(|suite| !is_grease(**suite));
    let tail: Vec<u16> = suites.copied().skip(15).collect();
    assert_eq!(tail, [0xc008, 0xc012, 0x000a]);
    let schemes = sent.extension(13).unwrap();
    let repeated = [0x08, 0x05, 0x08, 0x05, 0x05, 0x01];
    assert!(
        schemes.windows(6).any(|at| at == repeated),
        "{schemes:02x?}"
    );
}

#[test]
fn a_short_client_hello_pads_to_512_bytes_only_when_the_spec_says_so() {
    let classical = [
        (SUPPORTED_GROUPS, r#"["0x001d", "0x0017", "0x0018"]"#),
        (KEY_SHARES, r#"["0x001d"]"#),
    ];
    let trimmed = |edits: &[(&str, &str)]| without(replaced(edits), &[0xca34, 0xfe0d]);
    let unpadded = trimmed(&classical);
    let padded = trimmed(&[classical[0], classical[1], (r#""never""#, r#""to512""#)]);
    let length = |spec: &TlsSpec| {
        let sent = hello(
            &TlsConnector::new(spec, &Roots::System).unwrap(),
            PROBE_HOST,
        );
        let padding = sent.extension(kind::PADDING).map(<[u8]>::len);
        (sent.to_bytes().unwrap().len(), padding)
    };
    let (short, none) = length(&unpadded);
    assert!((0x100..0x200).contains(&short) && none.is_none(), "{short}");
    assert_eq!(length(&padded), (0x200, Some(0x200 - short - 4)));
}
