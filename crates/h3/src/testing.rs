//! Test helpers: hex, a reproducible [`Random`], and the Chrome capture and specs.

use std::collections::VecDeque;
use std::fmt::Write as _;

use serde::Deserialize;

use crate::{H3Spec, QuicSpec, Random};

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

pub(crate) fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    let pairs = digits
        .chunks(2)
        .map(|pair| std::str::from_utf8(pair).unwrap());
    pairs
        .map(|pair| u8::from_str_radix(pair, 16).unwrap())
        .collect()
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

/// Replays values recovered from a capture: `words` for [`Random::u64`], `bytes` for
/// [`Random::fill`], and so for [`Random::u32`].
#[derive(Default)]
pub(crate) struct Scripted {
    pub words: VecDeque<u64>,
    pub bytes: VecDeque<u8>,
}

impl Random for Scripted {
    fn u64(&mut self) -> u64 {
        self.words.pop_front().expect("script ran out of words")
    }

    fn fill(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            *byte = self.bytes.pop_front().expect("script ran out of bytes");
        }
    }
}

/// What `crates/h3/capture` recorded from Chrome.
#[derive(Deserialize)]
pub(crate) struct Capture {
    pub browser: String,
    pub first_flight: Vec<String>,
    pub control: String,
    pub request: String,
}

pub(crate) fn chrome_capture() -> Capture {
    serde_json::from_str(include_str!("../testdata/chrome159.capture.json")).unwrap()
}

/// The QUIC and HTTP/3 halves of the Chrome 159 spec.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChromeSpec {
    pub quic: QuicSpec,
    pub h3: H3Spec,
    pub quic_tls: twinr_tls::TlsSpec,
}

pub(crate) fn chrome_spec() -> ChromeSpec {
    serde_json::from_str(include_str!("../testdata/chrome159.json")).unwrap()
}
