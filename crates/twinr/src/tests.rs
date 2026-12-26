mod addresses;
mod cancellation;
mod charsets;
mod connections;
mod cors;
mod deadlines;
mod forks;
mod frames;
mod golden;
mod headers;
mod hints;
mod http1;
mod https_proxies;
mod idle;
mod live;
mod navigation;
mod network;
pub(crate) mod os_captures;
pub(crate) mod profiles;
mod redirects;
mod resolver;
mod resumption;
mod retries;
mod roots;
mod routes;
pub(crate) mod server;
mod settings;
pub(crate) mod socks;
mod subresources;
mod tabs;
mod uploads;
mod websocket;

use std::io::Read;

use flate2::Compression;
use flate2::read::{DeflateEncoder, GzEncoder, ZlibEncoder};
use twinr_tls::Roots;

use crate::{Persona, PrivateAddresses, Session, SessionBuilder};

pub(crate) const CHROME_156: &str = include_str!("../profiles/chrome/156.json");
pub(crate) const CHROME_PAGE: &str = include_str!("../profiles/chrome/155.page.json");
pub(crate) const OS_VALUES: &str = include_str!("../profiles/chrome/os.json");

pub(crate) const PAGE: &[u8] =
    b"<!doctype html><title>twinr</title><p>decoded, decoded, decoded</p>";

pub(crate) fn chromium() -> Persona {
    Persona::from_profile((CHROME_156, Some(CHROME_PAGE)), OS_VALUES, "linux").unwrap()
}

pub(crate) fn chromium_session(roots: Roots) -> SessionBuilder {
    Session::builder()
        .persona(chromium())
        .roots(roots)
        .private_addresses(PrivateAddresses::Allow)
}

fn read_all(mut encoder: impl Read) -> Vec<u8> {
    let mut out = Vec::new();
    encoder.read_to_end(&mut out).unwrap();
    out
}

pub(crate) fn gzip(raw: &[u8]) -> Vec<u8> {
    read_all(GzEncoder::new(raw, Compression::default()))
}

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
