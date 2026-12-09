//! JA3: the ClientHello as `version,ciphers,extensions,groups,point formats`.

use crate::fingerprint::{listed, without_grease};
use crate::tls::ClientHello;
use crate::tls::codepoint::{EC_POINT_FORMATS, SUPPORTED_GROUPS};
use crate::wire::Reader;

/// The JA3 string of `hello` with GREASE removed. `sorted` orders the extensions by type,
/// which undoes the per-connection extension permutation Chrome applies.
#[must_use]
pub fn ja3(hello: &ClientHello, sorted: bool) -> String {
    let mut extensions = without_grease(hello.extensions.iter().map(|extension| extension.kind));
    if sorted {
        extensions.sort_unstable();
    }
    let formats = hello
        .extension(EC_POINT_FORMATS)
        .and_then(|data| Reader::new(data).vec8().ok())
        .unwrap_or_default();
    format!(
        "{},{},{},{},{}",
        hello.legacy_version,
        dashed(&without_grease(hello.cipher_suites.iter().copied())),
        dashed(&extensions),
        dashed(&listed(hello, SUPPORTED_GROUPS)),
        dashed(formats),
    )
}

fn dashed<T: ToString>(values: &[T]) -> String {
    values
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("-")
}
