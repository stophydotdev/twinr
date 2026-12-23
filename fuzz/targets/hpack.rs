//! Decodes arbitrary field blocks with one HPACK decoder, as one connection would. The first
//! byte sets the table size we advertised and the second how the rest splits into blocks.

#![no_main]

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use twinr::h2::hpack::{Decoder, Representation};

fuzz_target!(|data: &[u8]| {
    let Some((&[limit, block_len], blocks)) = data.split_first_chunk::<2>() else {
        return;
    };
    let limit = u32::from(limit) * 64;
    let mut decoder = Decoder::new(limit);
    let mut representations = Vec::new();
    for block in blocks.chunks(usize::from(block_len).max(1)) {
        let block = Bytes::copy_from_slice(block);
        if decoder
            .decode_representations(block, &mut representations)
            .is_err()
        {
            break;
        }
    }
    for representation in representations {
        if let Representation::SizeUpdate(size) = representation {
            assert!(u32::try_from(size).is_ok_and(|size| size <= limit));
        }
    }
});
