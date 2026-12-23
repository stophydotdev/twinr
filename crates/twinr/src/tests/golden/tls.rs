use crate::tls::{Extension, ExtensionOrder, ExtensionType, TlsSpec};
use twinr_capture::tls::{Codepoint, Ech, ExtensionBody, ExtensionView, TlsCapture};

pub(super) fn order(tls: &TlsCapture) -> Vec<Codepoint> {
    tls.extensions
        .iter()
        .map(|extension| extension.kind)
        .collect()
}

fn kinds(tls: &TlsCapture) -> Vec<Codepoint> {
    let mut kinds = order(tls);
    kinds.sort_by_key(|kind| format!("{kind:?}"));
    kinds
}

/// `view` without what the spec lets vary per connection: the ECH GREASE config ID, its payload
/// length unless the spec fixes it, and its AEAD when the spec picks one at random.
fn stable(view: &ExtensionView, spec: &TlsSpec) -> ExtensionView {
    let mut view = view.clone();
    let shape = spec.extension(ExtensionType(0xfe0d));
    let (fixed, random_aead) = match shape {
        Some(Extension::EncryptedClientHello {
            payload_length,
            random_aead,
        }) => (payload_length.is_some(), *random_aead),
        _ => (false, false),
    };
    if let ExtensionBody::Ech(Ech::Outer {
        config_id,
        payload_length,
        aead,
        ..
    }) = &mut view.body
    {
        *config_id = 0;
        if !fixed {
            *payload_length = 0;
            view.length = 0;
        }
        if random_aead {
            *aead = 0;
        }
    }
    view
}

/// Compares our ClientHello with the browser's, in order where `spec` lists its extensions.
pub(super) fn compare(ours: &TlsCapture, golden: &TlsCapture, spec: &TlsSpec) {
    if spec.extension_order == ExtensionOrder::Listed {
        assert_eq!(order(ours), order(golden), "extension order");
    }
    assert_eq!(ours.record_version, golden.record_version);
    assert_eq!(ours.legacy_version, golden.legacy_version);
    assert_eq!(ours.session_id_length, golden.session_id_length);
    assert_eq!(ours.cipher_suites, golden.cipher_suites);
    assert_eq!(ours.compression_methods, golden.compression_methods);
    assert_eq!(kinds(ours), kinds(golden), "extension set");
    let named = golden
        .extensions
        .iter()
        .filter(|view| view.kind != Codepoint::Grease);
    for expected in named {
        let found = ours
            .extensions
            .iter()
            .find(|sent| sent.kind == expected.kind);
        assert_eq!(
            found.map(|view| stable(view, spec)),
            Some(stable(expected, spec)),
            "{}",
            expected.name
        );
    }
    let grease_ends = |tls: &TlsCapture| {
        let first = tls.extensions.first().map(|view| (view.kind, view.length));
        (first, tls.extensions.last().map(|view| stable(view, spec)))
    };
    assert_eq!(grease_ends(ours), grease_ends(golden));
}
