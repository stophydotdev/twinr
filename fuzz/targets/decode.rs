//! Undoes one or two content codings on an arbitrary body under a body limit. The first byte
//! picks the codings and the second the limit; nothing decoded may exceed it.

#![no_main]

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use twinr::fuzzing::decode;

const CODINGS: [&str; 8] = [
    "gzip",
    "deflate",
    "br",
    "zstd",
    "gzip, br",
    "zstd, gzip",
    "deflate, deflate",
    "x-gzip, zstd",
];

fuzz_target!(|data: &[u8]| {
    let Some((&[pick, limit], body)) = data.split_first_chunk::<2>() else {
        return;
    };
    let coding = CODINGS.iter().cycle().nth(usize::from(pick)).copied();
    let limit = usize::from(limit) * 256;
    let body = Bytes::copy_from_slice(body);
    if let Ok(decoded) = decode(body, coding.unwrap_or_default(), limit) {
        assert!(
            decoded.len() <= limit,
            "{} bytes past {limit}",
            decoded.len()
        );
    }
});
