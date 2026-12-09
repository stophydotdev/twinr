//! One connection's capture and its JSON form.

use serde::{Deserialize, Serialize};

use crate::fingerprint::Fingerprints;
use crate::http2::Http2Capture;
use crate::tls::{ClientHello, HelloRecords, TlsCapture};
use crate::{Error, json};

/// Everything one connection showed of its client: fingerprints, the ClientHello, and the HTTP/2 frames.
///
/// This is the golden format: `personas/captures/*.json` hold one each, written by [`Capture::to_json`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capture {
    /// JA3, JA4 and Akamai fingerprints.
    pub fingerprints: Fingerprints,
    /// The raw ClientHello records and the view parsed from them.
    pub tls: TlsCapture,
    /// The HTTP/2 preface and frames, or `None` when the handshake failed or the client did not negotiate h2.
    pub http2: Option<Http2Capture>,
    /// Why the connection ended before its first request was answered, if it did: a failed handshake,
    /// an idle preconnect timing out, or a protocol error. The fields above hold what arrived first.
    pub error: Option<String>,
}

impl Capture {
    /// Assembles a capture from the ClientHello records, the ClientHello parsed from them, the HTTP/2
    /// exchange, and the error that cut the connection short, if any.
    #[must_use]
    pub fn new(
        records: &HelloRecords,
        hello: &ClientHello,
        http2: Option<Http2Capture>,
        error: Option<Error>,
    ) -> Self {
        let frames = http2
            .as_ref()
            .map_or(&[][..], |http2| http2.frames.as_slice());
        Self {
            fingerprints: Fingerprints::new(hello, frames),
            tls: TlsCapture::new(records, hello),
            http2,
            error: error.map(|error| error.to_string()),
        }
    }

    /// The capture as pretty JSON, with short arrays and objects folded onto one line, ending in a newline.
    ///
    /// # Errors
    ///
    /// [`Error::Json`] if serialization fails.
    pub fn to_json(&self) -> Result<String, Error> {
        Ok(json::fold(&serde_json::to_string_pretty(self)?))
    }

    /// Reads a capture written by [`Capture::to_json`].
    ///
    /// # Errors
    ///
    /// [`Error::Json`] if `text` is not a capture.
    pub fn from_json(text: &str) -> Result<Self, Error> {
        Ok(serde_json::from_str(text)?)
    }

    /// The first request's header value for `name`, if the client sent a request with that header.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        let request = self.http2.as_ref()?.request()?;
        request
            .fields
            .iter()
            .find(|field| field.name == name)
            .map(|field| field.value.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::Capture;
    use crate::golden;

    #[test]
    fn saved_captures_rebuild_from_their_raw_bytes() {
        for (text, (saved, records, hello)) in
            golden::CHROMIUM_156.iter().zip(golden::chromium_156())
        {
            let rebuilt = Capture::new(&records, &hello, saved.http2.clone(), None);
            assert_eq!(rebuilt, saved);
            assert_eq!(rebuilt.to_json().unwrap(), *text);
        }
    }

    #[test]
    fn extension_order_varies_per_connection_and_sorted_fingerprints_do_not() {
        let [first, second] = golden::CHROMIUM_156.map(|text| Capture::from_json(text).unwrap());
        assert_ne!(first.fingerprints.ja3_hash, second.fingerprints.ja3_hash);
        assert_eq!(
            first.fingerprints.ja3_hash,
            "b9f1726d3f4c62a8deef04aa2dbb1ee2"
        );
        for capture in [&first, &second] {
            let fingerprints = &capture.fingerprints;
            assert_eq!(
                fingerprints.ja3_sorted_hash,
                "bd4930bd9b000ee684830e44bab76fdf"
            );
            assert_eq!(
                fingerprints.akamai.as_deref(),
                Some("1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p")
            );
        }
        assert_eq!(first.http2, second.http2);
    }
}
