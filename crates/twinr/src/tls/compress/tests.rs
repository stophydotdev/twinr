use std::io::Write;

use boring::ssl::CertificateCompressor;
use flate2::Compression;
use flate2::write::ZlibEncoder;

use super::{MAX_INFLATED_BYTES, Zlib};

fn zlib(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn a_zlib_certificate_inflates_up_to_one_mebibyte_and_no_further() {
    let certificate = vec![7_u8; MAX_INFLATED_BYTES];
    let mut inflated = Vec::new();
    Zlib.decompress(&zlib(&certificate), &mut inflated).unwrap();
    assert_eq!(inflated, certificate);
    let bomb = zlib(&vec![0_u8; MAX_INFLATED_BYTES + 1]);
    assert!(Zlib.decompress(&bomb, &mut Vec::new()).is_err());
    assert!(Zlib.decompress(b"not zlib", &mut Vec::new()).is_err());
}
