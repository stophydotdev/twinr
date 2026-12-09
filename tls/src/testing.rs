//! Test helpers: the Chromium 156 spec, edits of it, and what building a connector for one finds.

use crate::hello::ClientHello;
use crate::{AlpsCodepoint, Error, Gap, Roots, TlsConnector, TlsSpec, check};

pub(crate) const CHROMIUM_156: &str = include_str!("../testdata/chromium-156-linux.json");

pub(crate) fn chromium_156() -> TlsSpec {
    serde_json::from_str(CHROMIUM_156).unwrap()
}

/// Chromium 156 with each `(from, to)` replaced once in its JSON, in order.
pub(crate) fn replaced(edits: &[(&str, &str)]) -> TlsSpec {
    let json = edits
        .iter()
        .fold(CHROMIUM_156.to_owned(), |json, (from, to)| {
            assert!(json.contains(from), "{from}");
            json.replacen(from, to, 1)
        });
    serde_json::from_str(&json).unwrap()
}

pub(crate) fn alps_at(codepoint: AlpsCodepoint) -> TlsSpec {
    let codepoint = serde_json::to_string(&codepoint).unwrap();
    replaced(&[("\"new\"", &codepoint)])
}

pub(crate) fn without(mut spec: TlsSpec, kinds: &[u16]) -> TlsSpec {
    spec.extensions
        .retain(|extension| !kinds.contains(&extension.kind().0));
    spec
}

/// The gaps building a connector for `spec` reports; empty when it builds.
pub(crate) fn gaps(spec: &TlsSpec) -> Vec<Gap> {
    match TlsConnector::new(spec, &Roots::System) {
        Err(Error::Unsupported(gaps)) => gaps,
        Err(error) => panic!("{error}"),
        Ok(_) => Vec::new(),
    }
}

/// The ClientHello `connector` sends `host`, generated in memory as the self-check does.
pub(crate) fn hello(connector: &TlsConnector, host: &str) -> ClientHello {
    check::client_hello(connector.ssl(host).unwrap()).unwrap()
}
