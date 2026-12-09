//! The TLS half of a capture: the raw records and a readable view of the ClientHello in them.

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::tls::{ClientHello, Codepoint, ExtensionView, HelloRecords, Hex, read_client_hello};

/// The TLS half of a capture.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsCapture {
    /// The TLS records that carried the ClientHello, byte for byte as the client sent them.
    /// Every other field is read from these bytes, and random bytes the view reduces to lengths stay here.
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
                .copied()
                .map(Codepoint::from)
                .collect(),
            compression_methods: hello.compression_methods.clone(),
            extensions: hello.extensions().iter().map(ExtensionView::new).collect(),
        }
    }

    /// Parses the ClientHello again from [`TlsCapture::records`], with every byte, for byte-level comparisons.
    ///
    /// # Errors
    ///
    /// [`Error::Hello`] if the records are not one whole ClientHello.
    pub fn client_hello(&self) -> Result<ClientHello, Error> {
        let records = read_client_hello(&mut self.records.0.as_slice())?;
        Ok(ClientHello::parse(&records.message)?)
    }
}

#[cfg(test)]
mod tests {
    use crate::golden;

    #[test]
    fn saved_chromium_client_hellos_round_trip_byte_for_byte() {
        for (capture, records, hello) in golden::chromium_156() {
            assert_eq!(records.bytes, capture.tls.records.0);
            assert_eq!(hello.to_bytes().unwrap(), records.message);
            assert_eq!(capture.tls.client_hello().unwrap(), hello);
            assert_eq!(hello.cipher_suites.len(), 16);
            assert_eq!(hello.extensions().len(), 19);
        }
    }
}
