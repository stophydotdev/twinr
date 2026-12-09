//! The ClientHello: everything but per-connection variance matches the golden one.

use twinr_capture::tls::{Codepoint, Ech, ExtensionBody, ExtensionView, TlsCapture};

/// ALPS and `trust_anchors`, which the session leaves out.
const GAP_EXTENSIONS: [u16; 2] = [0x44cd, 0xca34];

/// The extensions in the order sent, GREASE included.
pub(super) fn order(tls: &TlsCapture) -> Vec<Codepoint> {
    tls.extensions
        .iter()
        .map(|extension| extension.kind)
        .collect()
}

/// The extensions sent, minus the gaps, as a sorted multiset: the order is permuted per
/// connection, which `each_connection_permutes_the_extensions_anew` checks.
fn kinds(tls: &TlsCapture) -> Vec<Codepoint> {
    let mut kinds: Vec<Codepoint> = order(tls)
        .into_iter()
        .filter(|kind| !GAP_EXTENSIONS.map(Codepoint::Value).contains(kind))
        .collect();
    kinds.sort_by_key(|kind| format!("{kind:?}"));
    kinds
}

/// The view with what varies per connection zeroed: the ECH GREASE config id and payload length.
fn stable(view: &ExtensionView) -> ExtensionView {
    let mut view = view.clone();
    if let ExtensionBody::Ech(Ech::Outer {
        config_id,
        payload_length,
        ..
    }) = &mut view.body
    {
        *config_id = 0;
        *payload_length = 0;
        view.length = 0;
    }
    view
}

pub(super) fn compare(ours: &TlsCapture, golden: &TlsCapture) {
    assert_eq!(ours.record_version, golden.record_version);
    assert_eq!(ours.legacy_version, golden.legacy_version);
    assert_eq!(ours.session_id_length, golden.session_id_length);
    assert_eq!(ours.cipher_suites, golden.cipher_suites);
    assert_eq!(ours.compression_methods, golden.compression_methods);
    assert_eq!(kinds(ours), kinds(golden), "extension set minus the gaps");
    let named = golden
        .extensions
        .iter()
        .filter(|view| view.kind != Codepoint::Grease);
    for expected in named {
        let found = ours
            .extensions
            .iter()
            .find(|sent| sent.kind == expected.kind);
        match expected.kind {
            Codepoint::Value(kind) if GAP_EXTENSIONS.contains(&kind) => assert!(found.is_none()),
            Codepoint::Value(_) | Codepoint::Grease => {
                assert_eq!(
                    found.map(stable),
                    Some(stable(expected)),
                    "{}",
                    expected.name
                );
            }
        }
    }
    let grease_ends = |tls: &TlsCapture| {
        let first = tls.extensions.first().map(|view| (view.kind, view.length));
        (first, tls.extensions.last().cloned())
    };
    assert_eq!(grease_ends(ours), grease_ends(golden));
}
