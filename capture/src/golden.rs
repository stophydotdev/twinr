//! The saved Chromium 156 captures the tests read.

use crate::Capture;
use crate::tls::{ClientHello, HelloRecords, read_client_hello};

/// `personas/captures/chromium-156-linux-{1,2}.json`: two top-level navigations by headless
/// Chromium 156.0.8078.129 on Linux, each with a fresh profile, run with `--headless --no-sandbox
/// --disable-gpu --ignore-certificate-errors --dump-dom https://localhost:8443/`.
pub(crate) const CHROMIUM_156: [&str; 2] = [
    include_str!("../../personas/captures/chromium-156-linux-1.json"),
    include_str!("../../personas/captures/chromium-156-linux-2.json"),
];

/// Each saved capture with the ClientHello records and message re-read from its raw bytes.
pub(crate) fn chromium_156() -> Vec<(Capture, HelloRecords, ClientHello)> {
    CHROMIUM_156
        .iter()
        .map(|text| {
            let capture = Capture::from_json(text).unwrap();
            let records = read_client_hello(&mut capture.tls.records.0.as_slice()).unwrap();
            let hello = ClientHello::parse(&records.message).unwrap();
            (capture, records, hello)
        })
        .collect()
}
