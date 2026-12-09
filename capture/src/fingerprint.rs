//! JA3, JA4 and Akamai fingerprints of a capture.

mod akamai;
mod ja3;
mod ja4;
mod md5;

pub use akamai::akamai;
pub use ja3::ja3;
pub use ja4::ja4;
use serde::{Deserialize, Serialize};

use crate::http2::Frame;
use crate::tls::{ClientHello, Codepoint, ExtensionBody, ExtensionView, is_grease};

/// The fingerprints of one connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fingerprints {
    /// The JA3 string: `version,ciphers,extensions,groups,point formats` in decimal, GREASE removed.
    pub ja3: String,
    /// MD5 of [`Fingerprints::ja3`], the usual JA3 fingerprint. Changes per connection when the
    /// client permutes its extensions.
    pub ja3_hash: String,
    /// [`Fingerprints::ja3`] with the extensions sorted, stable across a client's extension
    /// permutations.
    pub ja3_sorted: String,
    /// MD5 of [`Fingerprints::ja3_sorted`].
    pub ja3_sorted_hash: String,
    /// The JA4 TLS client fingerprint.
    pub ja4: String,
    /// The Akamai HTTP/2 fingerprint, when the client sent a whole request.
    pub akamai: Option<String>,
}

impl Fingerprints {
    /// Computes every fingerprint from the ClientHello and, when the client sent a whole request
    /// that decoded, its HTTP/2 frames.
    #[must_use]
    pub fn new(hello: &ClientHello, request: Option<&[Frame]>) -> Self {
        let in_wire_order = ja3(hello, false);
        let sorted = ja3(hello, true);
        Self {
            ja3_hash: md5::hex(&in_wire_order),
            ja3: in_wire_order,
            ja3_sorted_hash: md5::hex(&sorted),
            ja3_sorted: sorted,
            ja4: ja4(hello),
            akamai: request.and_then(akamai),
        }
    }
}

fn without_grease(values: impl IntoIterator<Item = u16>) -> Vec<u16> {
    values
        .into_iter()
        .filter(|value| !is_grease(*value))
        .collect()
}

fn extension_kinds(hello: &ClientHello) -> Vec<u16> {
    without_grease(hello.extensions().iter().map(|extension| extension.kind))
}

/// The data of the client's extension of type `kind`, decoded, when the whole extension parsed.
fn decoded(hello: &ClientHello, kind: u16) -> Option<ExtensionBody> {
    let extension = hello
        .extensions()
        .iter()
        .find(|extension| extension.kind == kind)?;
    Some(ExtensionView::new(extension).body)
}

/// The non-GREASE values of a decoded list.
fn values(codepoints: &[Codepoint]) -> Vec<u16> {
    codepoints
        .iter()
        .filter_map(|codepoint| match codepoint {
            Codepoint::Value(value) => Some(*value),
            Codepoint::Grease => None,
        })
        .collect()
}
