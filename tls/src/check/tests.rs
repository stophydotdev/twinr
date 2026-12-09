mod data;

use crate::connector::tests::wire::listed;
use crate::hello::Codepoint;
use crate::spec::Extension;
use crate::testing::{ALPS, chromium_156, gaps, without};
use crate::{
    Alpn, CertCompression, CipherSuite, Error, ExtensionType, Gap, Invalid, NamedGroup, Padding,
    PskMode, Roots, SignatureScheme, TlsConnector, TlsSpec, TlsVersion, TrustAnchorId,
};

fn changed(change: impl FnOnce(&mut TlsSpec)) -> TlsSpec {
    let mut spec = chromium_156();
    change(&mut spec);
    spec
}

fn each_extension(change: impl Fn(&mut Extension)) -> TlsSpec {
    changed(|spec| spec.extensions.iter_mut().for_each(change))
}

fn greased_suites(spec: &TlsSpec) -> Vec<Codepoint> {
    std::iter::once(Codepoint::Grease)
        .chain(
            spec.cipher_suites
                .iter()
                .map(|suite| Codepoint::Value(suite.0)),
        )
        .collect()
}

/// The kinds of the extensions each gap says went out with other data.
fn data_kinds(gaps: &[Gap]) -> Vec<Codepoint> {
    gaps.iter()
        .filter_map(|gap| {
            if let Gap::ExtensionData(view) = gap {
                Some(view.kind)
            } else {
                None
            }
        })
        .collect()
}

#[test]
fn chromium_156_alps_and_trust_anchors_included_has_no_gaps() {
    assert_eq!(gaps(&chromium_156()), []);
}

#[test]
fn listed_order_boringssl_cannot_produce_is_a_gap() {
    let mut spec = listed(chromium_156());
    spec.extensions.swap(0, 1);
    assert_eq!(gaps(&spec), [Gap::ExtensionOrder]);
}

#[test]
fn permuting_without_grease_pads_only_when_an_extension_is_empty() {
    let with_empty = TlsSpec {
        grease: false,
        ..chromium_156()
    };
    assert_eq!(gaps(&with_empty), [Gap::Padding]);
    let mut all_non_empty = TlsSpec {
        min_version: TlsVersion::Tls13,
        grease: false,
        ..without(chromium_156(), &[23, 0xff01, 11, 35, 18])
    };
    all_non_empty.cipher_suites.truncate(3);
    assert_eq!(gaps(&all_non_empty), []);
}

#[test]
fn tls13_suites_in_another_order_are_a_gap() {
    let spec = changed(|spec| spec.cipher_suites.swap(0, 2));
    assert_eq!(
        gaps(&spec),
        [Gap::CipherSuites(greased_suites(&chromium_156()))]
    );
}

#[test]
fn boringssl_defaults_and_dropped_psk_suites_are_gaps() {
    let defaults = gaps(&changed(|spec| spec.cipher_suites.truncate(3)));
    assert!(
        matches!(&defaults[..], [Gap::CipherSuites(sent)] if sent.len() > 4),
        "{defaults:?}"
    );
    let psk = changed(|spec| spec.cipher_suites.push(CipherSuite(0x008c)));
    assert_eq!(
        gaps(&psk),
        [Gap::CipherSuites(greased_suites(&chromium_156()))]
    );
}

#[test]
fn a_tls12_only_spec_shows_what_boringssl_drops() {
    let spec = TlsSpec {
        max_version: TlsVersion::Tls12,
        ..without(chromium_156(), &[51, 43, 45])
    };
    let found = gaps(&spec);
    assert!(
        matches!(&found[0], Gap::CipherSuites(sent) if !sent.contains(&Codepoint::Value(0x1301)))
    );
    assert!(
        found.contains(&Gap::MissingExtension(ExtensionType(0xfe0d))),
        "{found:?}"
    );
    assert_eq!(
        data_kinds(&found),
        [Codepoint::Value(10), Codepoint::Value(13)]
    );
}

#[test]
fn empty_lists_are_gaps_rather_than_defaults() {
    let no_alpn = each_extension(|extension| {
        if let Extension::Alpn { protocols } | Extension::ApplicationSettings { protocols, .. } =
            extension
        {
            protocols.clear();
        }
    });
    assert_eq!(
        gaps(&no_alpn),
        [
            Gap::MissingExtension(ExtensionType(16)),
            Gap::MissingExtension(ExtensionType(ALPS)),
        ]
    );
    let no_compression = each_extension(|extension| {
        if let Extension::CompressCertificate { algorithms } = extension {
            algorithms.clear();
        }
    });
    assert_eq!(
        gaps(&no_compression),
        [Gap::MissingExtension(ExtensionType(27))]
    );
    let no_schemes = each_extension(|extension| {
        if let Extension::SignatureAlgorithms { schemes } = extension {
            schemes.clear();
        }
    });
    assert_eq!(data_kinds(&gaps(&no_schemes)), [Codepoint::Value(13)]);
}

#[test]
fn unknown_groups_and_schemes_are_named_not_hidden_behind_an_error() {
    let unknown = NamedGroup(0x0100);
    let one_unknown = each_extension(|extension| {
        if let Extension::SupportedGroups { groups } = extension {
            groups.push(unknown);
        }
    });
    assert_eq!(gaps(&one_unknown), [Gap::Group(unknown)]);
    let only_unknown = each_extension(|extension| {
        if let Extension::SupportedGroups { groups } | Extension::KeyShare { groups } = extension {
            *groups = vec![unknown];
        }
    });
    assert_eq!(gaps(&only_unknown).first(), Some(&Gap::Group(unknown)));
    let scheme = SignatureScheme(0x0101);
    let unknown_scheme = each_extension(|extension| {
        if let Extension::SignatureAlgorithms { schemes } = extension {
            schemes.insert(1, scheme);
        }
    });
    assert_eq!(gaps(&unknown_scheme), [Gap::SignatureScheme(scheme)]);
}

#[test]
fn settings_only_a_patched_boringssl_can_send_are_gaps() {
    let mut spec = chromium_156();
    spec.cipher_suites.push(CipherSuite(0xc008));
    spec.padding = Padding::To512;
    spec.extensions.retain(|extension| extension.kind().0 != 23);
    spec.extensions
        .push(Extension::RecordSizeLimit { limit: 0x4001 });
    spec.extensions.push(Extension::DelegatedCredentials {
        schemes: vec![SignatureScheme(0x0403)],
    });
    for extension in &mut spec.extensions {
        if let Extension::KeyShare { groups } = extension {
            groups.push(NamedGroup(0x0017));
        } else if let Extension::PskKeyExchangeModes { modes } = extension {
            modes.insert(0, PskMode::PskKe);
        } else if let Extension::CompressCertificate { algorithms } = extension {
            algorithms.push(CertCompression::Zstd);
        }
    }
    let found = gaps(&spec);
    assert_eq!(
        found[..6],
        [
            Gap::CipherSuite(CipherSuite(0xc008)),
            Gap::CertCompression(CertCompression::Zstd),
            Gap::Padding,
            Gap::MissingExtension(ExtensionType(28)),
            Gap::MissingExtension(ExtensionType(34)),
            Gap::ExtraExtension(ExtensionType(23)),
        ]
    );
    assert_eq!(
        data_kinds(&found[6..]),
        [Codepoint::Value(51), Codepoint::Value(45)]
    );
}

#[test]
fn contradictory_specs_are_invalid() {
    let mut duplicate = chromium_156();
    duplicate.extensions.push(Extension::ServerName);
    let unoffered_share = each_extension(|extension| {
        if let Extension::KeyShare { groups } = extension {
            groups.reverse();
        }
    });
    let repeated_algorithm = each_extension(|extension| {
        if let Extension::CompressCertificate { algorithms } = extension {
            algorithms.push(CertCompression::Brotli);
        }
    });
    let repeated_scheme = each_extension(|extension| {
        if let Extension::SignatureAlgorithms { schemes } = extension {
            schemes.push(SignatureScheme(0x0403));
        }
    });
    let alps_without_alpn = each_extension(|extension| {
        if let Extension::Alpn { protocols } = extension {
            protocols.retain(|protocol| *protocol != Alpn::H2);
        }
    });
    let oversized_trust_anchor = each_extension(|extension| {
        if let Extension::TrustAnchors { ids } = extension {
            ids.push(TrustAnchorId(vec![1; 256]));
        }
    });
    for (spec, expected) in [
        (duplicate, Invalid::DuplicateExtension(ExtensionType(0))),
        (unoffered_share, Invalid::KeyShareNotOffered),
        (
            repeated_algorithm,
            Invalid::DuplicateCertCompression(CertCompression::Brotli),
        ),
        (
            repeated_scheme,
            Invalid::DuplicateSignatureScheme(SignatureScheme(0x0403)),
        ),
        (
            alps_without_alpn,
            Invalid::ApplicationSettingsNotOffered(Alpn::H2),
        ),
        (oversized_trust_anchor, Invalid::TrustAnchorTooLong),
    ] {
        let Err(Error::Invalid(invalid)) = TlsConnector::new(&spec, &Roots::System) else {
            panic!("{expected:?} was accepted");
        };
        assert_eq!(invalid, expected);
    }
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
    tls10.extensions.push(Extension::CompressCertificate {
        algorithms: vec![CertCompression::Zstd],
    });
    let beside = gaps(&tls10);
    assert!(
        matches!(
            &beside[..],
            [
                Gap::CertCompression(CertCompression::Zstd),
                Gap::NoClientHello(_)
            ]
        ),
        "{beside:?}"
    );
}
