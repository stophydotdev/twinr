use crate::tls::hello::ClientHello;
use crate::tls::{AlpsCodepoint, Error, Gap, Roots, TlsConnector, TlsSpec, check};

/// The PEM block for a DER certificate.
pub(crate) fn pem(der: &[u8]) -> Vec<u8> {
    let lines: Vec<String> = der
        .chunks(48)
        .map(|chunk| data_encoding::BASE64.encode(chunk))
        .collect();
    let body = lines.join("\n");
    format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n").into_bytes()
}

pub(crate) const CHROMIUM_156: &str = include_str!("../../testdata/tls/chromium-156-linux.json");

pub(crate) fn chromium_156() -> TlsSpec {
    serde_json::from_str(CHROMIUM_156).unwrap()
}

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

pub(crate) fn gaps(spec: &TlsSpec) -> Vec<Gap> {
    match TlsConnector::new(spec, &Roots::System) {
        Err(Error::Unsupported(gaps)) => gaps,
        Err(error) => panic!("{error}"),
        Ok(_) => Vec::new(),
    }
}

pub(crate) fn hello(connector: &TlsConnector, host: &str) -> ClientHello {
    check::client_hello(connector.connection(host).unwrap()).unwrap()
}

pub(crate) const FIREFOX_153: &str = include_str!("../../testdata/tls/firefox-153-linux.json");

pub(crate) fn firefox_153() -> TlsSpec {
    serde_json::from_str(FIREFOX_153).unwrap()
}
