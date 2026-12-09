//! Test support shared by the unit tests and the end-to-end tests below: the Chromium persona,
//! body encoders, and in-process servers.

mod connections;
mod golden;
mod headers;
mod hints;
mod limits;
mod live;
mod navigation;
mod redirects;
mod server;

use std::io::Write;

use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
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

/// [`PAGE`] encoded with `coding`; `raw-deflate` is deflate without the zlib wrapper.
pub(crate) fn encoded(coding: &str) -> Vec<u8> {
    let mut out = Vec::new();
    match coding {
        "gzip" => finish(GzEncoder::new(out, Compression::default())),
        "deflate" => finish(ZlibEncoder::new(out, Compression::default())),
        "raw-deflate" => finish(DeflateEncoder::new(out, Compression::default())),
        "br" => {
            let params = brotli::enc::BrotliEncoderParams::default();
            brotli::BrotliCompress(&mut &PAGE[..], &mut out, &params).unwrap();
            out
        }
        "zstd" => {
            ruzstd::encoding::compress_to_vec(PAGE, ruzstd::encoding::CompressionLevel::Fastest)
        }
        _ => PAGE.to_vec(),
    }
}

trait Finish: Write {
    fn done(self) -> Vec<u8>;
}

impl Finish for GzEncoder<Vec<u8>> {
    fn done(self) -> Vec<u8> {
        self.finish().unwrap()
    }
}

impl Finish for ZlibEncoder<Vec<u8>> {
    fn done(self) -> Vec<u8> {
        self.finish().unwrap()
    }
}

impl Finish for DeflateEncoder<Vec<u8>> {
    fn done(self) -> Vec<u8> {
        self.finish().unwrap()
    }
}

fn finish(mut encoder: impl Finish) -> Vec<u8> {
    encoder.write_all(PAGE).unwrap();
    encoder.done()
}
