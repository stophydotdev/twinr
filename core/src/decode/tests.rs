use std::io::Write;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;

use super::decode;
use crate::Error;
use crate::tests::{PAGE, encoded};

const LIMIT: usize = 1024 * 1024;

fn gzip(raw: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(raw).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn every_advertised_coding_decodes() {
    for coding in ["gzip", "deflate", "br", "zstd", "identity"] {
        let body = Bytes::from(encoded(coding));
        assert_eq!(decode(body, coding, LIMIT).unwrap(), PAGE, "{coding}");
    }
    let raw = Bytes::from(encoded("raw-deflate"));
    assert_eq!(decode(raw, "deflate", LIMIT).unwrap(), PAGE);
}

#[test]
fn stacked_codings_decode_last_first_and_unknown_ones_pass_through() {
    let gzip_then_zstd = Bytes::from(ruzstd::encoding::compress_to_vec(
        &encoded("gzip")[..],
        ruzstd::encoding::CompressionLevel::Fastest,
    ));
    assert_eq!(decode(gzip_then_zstd, "gzip, zstd", LIMIT).unwrap(), PAGE);
    let unknown = Bytes::from(encoded("gzip"));
    assert_eq!(
        decode(unknown.clone(), "gzip, sdch", LIMIT).unwrap(),
        unknown
    );
    assert!(matches!(
        decode(Bytes::from_static(b"not gzip"), "gzip", LIMIT),
        Err(Error::Decode { coding: "gzip", .. })
    ));
}

#[test]
fn an_unknown_inner_coding_keeps_the_body_even_when_the_outer_one_is_malformed() {
    let body = Bytes::from_static(b"not gzip at all");
    assert_eq!(decode(body.clone(), "sdch, gzip", LIMIT).unwrap(), body);
    assert_eq!(decode(body.clone(), "gzip, identity", LIMIT).unwrap(), body);
}

#[test]
fn two_zstd_frames_decode_back_to_back() {
    let frame = encoded("zstd");
    let body = Bytes::from([frame.clone(), frame].concat());
    assert_eq!(decode(body, "zstd", LIMIT).unwrap(), [PAGE, PAGE].concat());
}

#[test]
fn zstd_skippable_frames_are_skipped() {
    let skippable = [
        &0x184D_2A53_u32.to_le_bytes()[..],
        &3_u32.to_le_bytes(),
        b"abc",
    ]
    .concat();
    let body = Bytes::from([skippable.clone(), encoded("zstd"), skippable].concat());
    assert_eq!(decode(body, "zstd", LIMIT).unwrap(), PAGE);
}

#[test]
fn a_zip_bomb_stops_at_the_limit_in_every_layer() {
    let zeros = vec![0_u8; 8 * LIMIT];
    let bomb = gzip(&zeros);
    assert!(bomb.len() < LIMIT / 16, "{}", bomb.len());
    assert!(matches!(
        decode(Bytes::from(bomb.clone()), "gzip", LIMIT),
        Err(Error::BodyTooLarge { limit: LIMIT })
    ));
    let nested = Bytes::from(gzip(&bomb));
    assert!(matches!(
        decode(nested, "gzip, gzip", LIMIT),
        Err(Error::BodyTooLarge { limit: LIMIT })
    ));
    let zstd_bomb =
        ruzstd::encoding::compress_to_vec(&zeros[..], ruzstd::encoding::CompressionLevel::Fastest);
    assert!(matches!(
        decode(Bytes::from(zstd_bomb), "zstd", LIMIT),
        Err(Error::BodyTooLarge { limit: LIMIT })
    ));
    let exact = Bytes::from(gzip(&zeros[..LIMIT]));
    assert_eq!(decode(exact, "gzip", LIMIT).unwrap().len(), LIMIT);
}

/// One zstd frame holding `a` in a raw block, its header asking for a `2^window_log` byte window.
fn zstd_frame(window_log: u8) -> Bytes {
    let window_descriptor = (window_log - 10) << 3;
    let last_raw_block_of_one = [0x09, 0x00, 0x00];
    Bytes::from(
        [
            &0xFD2F_B528_u32.to_le_bytes()[..],
            &[0x00, window_descriptor],
            &last_raw_block_of_one,
            b"a",
        ]
        .concat(),
    )
}

#[test]
fn a_zstd_window_past_8_mib_is_refused() {
    assert_eq!(decode(zstd_frame(23), "zstd", LIMIT).unwrap(), "a");
    assert!(matches!(
        decode(zstd_frame(24), "zstd", LIMIT),
        Err(Error::Decode { coding: "zstd", .. })
    ));
}
