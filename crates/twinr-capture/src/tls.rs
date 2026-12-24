//! The TLS half of a capture, read with `twinr-tls`'s ClientHello parser, re-exported here.

use serde::{Deserialize, Serialize};
pub use twinr_tls::hello::{
    ClientHello, Codepoint, Ech, ExtensionBody, ExtensionView, HelloRecords, Hex, Identity,
};

/// The TLS half of a capture.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsCapture {
    /// The records that carried the ClientHello, byte for byte; the fields below are read from
    /// them, and random bytes they reduce to lengths stay here.
    pub records: Hex,
    /// The record-layer version: 769 (`0x0301`) from browsers.
    pub record_version: u16,
    /// `legacy_version`: 771 (`0x0303`) from every TLS 1.3 client.
    pub legacy_version: u16,
    /// Length of `legacy_session_id`, whose bytes are random.
    pub session_id_length: usize,
    /// Cipher suites in wire order.
    pub cipher_suites: Vec<Codepoint>,
    /// Compression methods in wire order.
    pub compression_methods: Vec<u8>,
    /// Every extension in wire order.
    pub extensions: Vec<ExtensionView>,
}

impl TlsCapture {
    /// Shows `hello`, the ClientHello parsed from `records`.
    #[must_use]
    pub fn new(records: &HelloRecords, hello: &ClientHello) -> Self {
        Self {
            records: Hex(records.bytes.clone()),
            record_version: records.record_version,
            legacy_version: hello.legacy_version,
            session_id_length: hello.session_id.len(),
            cipher_suites: hello
                .cipher_suites
                .iter()
                .map(|&suite| suite.into())
                .collect(),
            compression_methods: hello.compression_methods.clone(),
            extensions: hello.extensions().iter().map(ExtensionView::new).collect(),
        }
    }
}
