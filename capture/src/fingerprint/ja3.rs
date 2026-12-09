//! JA3: the ClientHello as `version,ciphers,extensions,groups,point formats`.

use crate::fingerprint::{decoded, extension_kinds, values, without_grease};
use crate::tls::{ClientHello, ExtensionBody, kind};

/// The JA3 string of `hello` with GREASE removed. `sorted` orders the extensions by type,
/// which undoes the per-connection extension permutation Chrome applies.
#[must_use]
pub fn ja3(hello: &ClientHello, sorted: bool) -> String {
    let mut extensions = extension_kinds(hello);
    if sorted {
        extensions.sort_unstable();
    }
    let groups = if let Some(ExtensionBody::Groups(groups)) = decoded(hello, kind::SUPPORTED_GROUPS)
    {
        values(&groups)
    } else {
        Vec::new()
    };
    let formats =
        if let Some(ExtensionBody::Formats(formats)) = decoded(hello, kind::EC_POINT_FORMATS) {
            formats
        } else {
            Vec::new()
        };
    format!(
        "{},{},{},{},{}",
        hello.legacy_version,
        dashed(&without_grease(hello.cipher_suites.iter().copied())),
        dashed(&extensions),
        dashed(&groups),
        dashed(&formats),
    )
}

fn dashed<T: ToString>(values: &[T]) -> String {
    values
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("-")
}
