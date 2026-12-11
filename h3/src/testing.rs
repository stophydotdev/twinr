//! Test helpers: hex, a reproducible [`Random`] and the Chrome spec.

use std::fmt::Write as _;

use serde::Deserialize;

use crate::{H3Spec, QuicSpec, Random};

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

/// `SplitMix64`: the same numbers on every run.
pub(crate) struct Seeded(pub u64);

impl Random for Seeded {
    fn u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            *byte = self.u64().to_le_bytes()[0];
        }
    }
}

/// The QUIC and HTTP/3 halves of the Chrome 159 spec.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChromeSpec {
    pub quic: QuicSpec,
    pub h3: H3Spec,
}

pub(crate) fn chrome_spec() -> ChromeSpec {
    serde_json::from_str(include_str!("../testdata/chrome159.json")).unwrap()
}
