//! Splits arbitrary bytes into HTTP/2 frames and decodes each one. Every frame that decodes
//! encodes back to bytes that decode to the same frame.

#![no_main]

use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use twinr::h2::frame::{Frame, MIN_MAX_FRAME_SIZE};

fuzz_target!(|data: &[u8]| {
    let mut buf = BytesMut::from(data);
    while let Ok(Some((head, payload))) = Frame::split(&mut buf, MIN_MAX_FRAME_SIZE) {
        let Ok(frame) = Frame::decode(head, payload) else {
            continue;
        };
        let mut wire = BytesMut::new();
        frame.encode(&mut wire);
        assert_eq!(Frame::parse(&mut wire, MIN_MAX_FRAME_SIZE), Ok(Some(frame)));
        assert!(wire.is_empty(), "{} bytes left over", wire.len());
    }
});
