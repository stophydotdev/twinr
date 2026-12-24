//! Undoes one or two content codings on an arbitrary body under a body limit, whole and then as it
//! streams in. The first byte picks the codings and the second the limit; nothing decoded may
//! exceed it. The next four, over and over, cut the body: each is a chunk's length and whether
//! the decoder is asked for what it holds back after it. Streamed, the body must decode to the
//! same bytes, or fail as it does whole.

#![no_main]

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use twinr::fuzzing::{decode, decode_streamed};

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
    let Some((&[pick, limit, cuts @ ..], body)) = data.split_first_chunk::<6>() else {
        return;
    };
    let coding = CODINGS.iter().cycle().nth(usize::from(pick)).copied();
    let coding = coding.unwrap_or_default();
    let limit = usize::from(limit) * 256;
    let mut left = body;
    let mut chunks = Vec::new();
    for cut in cuts.iter().cycle() {
        if left.is_empty() {
            break;
        }
        let (chunk, rest) = left.split_at(left.len().min(usize::from(cut >> 1) + 1));
        chunks.push((chunk, cut & 1 == 1));
        left = rest;
    }
    let (streamed, failed) = decode_streamed(&chunks, coding, limit);
    assert!(
        streamed.len() <= limit,
        "{} bytes past {limit}",
        streamed.len()
    );
    match decode(Bytes::copy_from_slice(body), coding, limit) {
        Ok(whole) => {
            assert!(whole.len() <= limit, "{} bytes past {limit}", whole.len());
            assert!(!failed, "only the streamed body failed");
            assert!(whole == streamed, "the streamed body decoded differently");
        }
        Err(error) => assert!(failed, "only the whole body failed: {error}"),
    }
});
