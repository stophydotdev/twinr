//! Test support shared by the unit tests and the end-to-end tests below: the Chromium persona,
//! body encoders, and in-process servers.

mod connections;
mod golden;
mod headers;
mod live;
mod navigation;
mod server;

use std::io::Read;

use flate2::Compression;
use flate2::read::{DeflateEncoder, GzEncoder, ZlibEncoder};
use twinr_tls::Roots;

use crate::{Persona, Session, SessionBuilder};

pub(crate) const CHROMIUM_156: &str = include_str!("../../personas/chromium-156-linux.json");

pub(crate) const PAGE: &[u8] =
    b"<!doctype html><title>twinr</title><p>decoded, decoded, decoded</p>";

pub(crate) fn chromium() -> Persona {
    Persona::from_json(CHROMIUM_156).unwrap()
}

/// A Chromium 156 session that trusts `roots`.
pub(crate) fn chromium_session(roots: Roots) -> SessionBuilder {
    Session::builder(chromium()).roots(roots)
}

fn read_all(mut encoder: impl Read) -> Vec<u8> {
    let mut out = Vec::new();
    encoder.read_to_end(&mut out).unwrap();
    out
}

pub(crate) fn gzip(raw: &[u8]) -> Vec<u8> {
    read_all(GzEncoder::new(raw, Compression::default()))
}

/// [`PAGE`] encoded with `coding`; `raw-deflate` is deflate without the zlib wrapper.
pub(crate) fn encoded(coding: &str) -> Vec<u8> {
    let level = Compression::default();
    match coding {
        "gzip" => gzip(PAGE),
        "deflate" => read_all(ZlibEncoder::new(PAGE, level)),
        "raw-deflate" => read_all(DeflateEncoder::new(PAGE, level)),
        "br" => read_all(brotli::CompressorReader::new(PAGE, 4096, 11, 22)),
        "zstd" => {
            ruzstd::encoding::compress_to_vec(PAGE, ruzstd::encoding::CompressionLevel::Fastest)
        }
        _ => PAGE.to_vec(),
    }
}
