use std::io::Write;

use flate2::Compression;
use flate2::write::ZlibEncoder;

use super::{MAX_INFLATED_BYTES, inflate};

const ZLIB: u16 = 1;

fn zlib(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn a_zlib_certificate_inflates_up_to_one_mebibyte_and_no_further() {
    let certificate = vec![7_u8; MAX_INFLATED_BYTES];
    let inflated = inflate(ZLIB, &zlib(&certificate), MAX_INFLATED_BYTES);
    assert_eq!(inflated, Some(certificate));
    let bomb = zlib(&vec![0_u8; MAX_INFLATED_BYTES + 1]);
    for length in [MAX_INFLATED_BYTES, MAX_INFLATED_BYTES + 1] {
        assert_eq!(inflate(ZLIB, &bomb, length), None);
    }
    assert_eq!(inflate(ZLIB, b"not zlib", 8), None);
}

#[test]
fn a_certificate_inflates_only_to_the_length_the_server_declared() {
    let certificate = vec![7_u8; 3_000];
    let mut brotli = Vec::new();
    let params = brotli::enc::BrotliEncoderParams::default();
    brotli::BrotliCompress(&mut certificate.as_slice(), &mut brotli, &params).unwrap();
    for (algorithm, compressed) in [(ZLIB, zlib(&certificate)), (2, brotli)] {
        for (length, inflates) in [(2_999, false), (3_000, true), (3_001, false)] {
            let inflated = inflate(algorithm, &compressed, length);
            assert_eq!(inflated.is_some(), inflates, "{algorithm} to {length}");
        }
        assert_eq!(inflate(4, &compressed, 3_000), None);
    }
}
