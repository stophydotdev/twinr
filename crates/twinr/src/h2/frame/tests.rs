use bytes::{Bytes, BytesMut};

use super::*;
use crate::h2::hex;

fn decode(text: &str) -> Result<Option<Frame>, FrameError> {
    Frame::parse(&mut BytesMut::from(&hex(text)[..]), MIN_MAX_FRAME_SIZE)
}

#[test]
fn every_frame_type_round_trips_byte_for_byte() {
    for frame in [
        "000009 00 09 00000001 03 68656c6c6f 000000",
        "00000a 01 2c 00000005 02 80000003 ff 8284 0000",
        "000005 02 00 00000007 80000003 ff",
        "000004 03 00 00000001 00000008",
        "00000c 04 00 00000000 0001 00010000 0a0a 00000007",
        "000000 04 01 00000000",
        "000005 05 04 00000001 00000002 82",
        "000008 06 01 00000000 3132333435363738",
        "000011 07 00 00000000 00000009 0000000b 736c6f7720646f776e",
        "000004 08 00 00000000 00ef0001",
        "000002 09 00 00000005 8284",
        "000002 fa 03 00000000 6869",
    ] {
        let decoded = decode(frame).unwrap().unwrap();
        let mut encoded = BytesMut::new();
        decoded.encode(&mut encoded);
        assert_eq!(encoded[..], hex(frame), "{decoded:?}");
    }
}

#[test]
fn wire_details_decode_exactly() {
    let Some(Frame::Headers(headers)) = decode("000006 01 25 00000001 80000000 ff 82").unwrap()
    else {
        panic!("expected HEADERS");
    };
    let priority = headers.priority.unwrap();
    assert!(priority.exclusive && priority.dependency.is_none());
    assert_eq!(
        (priority.weight.get(), &headers.block[..]),
        (256, &[0x82][..])
    );
    assert!(headers.end_stream && headers.end_headers);
    assert_eq!(decode("000008 06 00 000000").unwrap(), None);
    assert_eq!(decode("000008 06 00 00000000 616263").unwrap(), None);
    let Some(Frame::Data(data)) = decode("000000 00 01 80000003").unwrap() else {
        panic!("expected DATA");
    };
    assert!(
        data.stream_id.get() == 3 && data.end_stream,
        "the reserved bit is ignored"
    );
    let Some(Frame::Data(padded)) = decode("000003 00 08 00000001 02 6162").unwrap() else {
        panic!("expected DATA");
    };
    assert_eq!((padded.payload.len(), padded.flow_len()), (0, 3));
    assert!(decode("000006 04 00 00000000 fafa ffffffff").is_ok());
    let mut unread = BytesMut::from(&hex("000001 01 45 00000001 82 72657374")[..]);
    let (head, _) = Frame::split(&mut unread, MIN_MAX_FRAME_SIZE)
        .unwrap()
        .unwrap();
    assert_eq!(
        (head.kind, head.flags, head.stream_id),
        (kind::HEADERS, 0x45, 1)
    );
    assert_eq!(&unread[..], b"rest");
}

#[test]
fn malformed_frames_are_rejected_with_their_code() {
    let (protocol, size) = (ErrorCode::PROTOCOL_ERROR, ErrorCode::FRAME_SIZE_ERROR);
    for (frame, code) in [
        ("004001 00 00 00000001", size),
        ("000000 00 00 00000000", protocol),
        ("000008 06 00 00000001 6162636465666768", protocol),
        ("000000 04 00 00000001", protocol),
        ("000000 09 04 00000000", protocol),
        ("000004 02 00 00000001 00000000", size),
        ("000003 03 00 00000001 000008", size),
        ("000006 04 01 00000000 0001 00000000", size),
        ("000005 04 00 00000000 0001 000000", size),
        ("000007 06 00 00000000 61626364656667", size),
        ("000007 07 00 00000000 00000001 000000", size),
        ("000005 08 00 00000000 00000001 00", size),
        ("000004 01 20 00000001 00000000", size),
        ("000003 00 08 00000001 03 6162", protocol),
        ("000006 04 00 00000000 0002 00000002", protocol),
        (
            "000006 04 00 00000000 0004 80000000",
            ErrorCode::FLOW_CONTROL_ERROR,
        ),
        ("000006 04 00 00000000 0005 00001000", protocol),
        ("000005 02 00 00000003 00000003 10", protocol),
        ("000004 08 00 00000000 00000000", protocol),
    ] {
        let error = decode(frame).unwrap_err();
        assert_eq!((error.code, error.stream_id), (code, None), "{frame}");
    }
    let settings = |count: usize| {
        let length = format!("{:06x}", count * 6);
        decode(&format!(
            "{length} 04 00 00000000 {}",
            "0003 00000064 ".repeat(count)
        ))
    };
    assert!(settings(32).is_ok());
    let flood = settings(33).unwrap_err();
    assert_eq!(flood.code, ErrorCode::ENHANCE_YOUR_CALM);
    let on_stream = decode("000004 08 00 00000001 00000000").unwrap_err();
    assert_eq!(
        (on_stream.code, on_stream.stream_id),
        (protocol, StreamId::new(1))
    );
}

#[test]
fn field_blocks_split_into_continuations_of_at_least_the_smallest_frame() {
    let (first, middle) = ((kind::HEADERS, 0x1), (kind::CONTINUATION, 0));
    let last = (kind::CONTINUATION, 0x4);
    for (max_frame_size, len, expected) in [
        (
            MIN_MAX_FRAME_SIZE,
            40_000,
            &[(first, 16_384), (middle, 16_384), (last, 7_232)][..],
        ),
        (0, 20_000, &[(first, 16_384), (last, 3_616)]),
    ] {
        let headers = Headers {
            stream_id: StreamId::new(1).unwrap(),
            priority: None,
            block: Bytes::from(vec![0x82; len]),
            end_stream: true,
            end_headers: true,
            pad_len: None,
        };
        let mut buf = BytesMut::new();
        encode_field_block(&mut buf, &headers, max_frame_size);
        let (mut heads, mut joined) = (Vec::new(), Vec::new());
        while let Some((head, payload)) = Frame::split(&mut buf, MIN_MAX_FRAME_SIZE).unwrap() {
            heads.push(((head.kind, head.flags), head.length));
            joined.extend_from_slice(&payload);
        }
        assert_eq!(
            (heads.as_slice(), joined),
            (expected, headers.block.to_vec())
        );
    }
}

#[test]
fn values_stay_in_range() {
    assert_eq!(Weight::new(256).unwrap().0, 0xff);
    assert_eq!(Weight::from_wire(0).get(), 1);
    assert!(Weight::new(0).is_none() && Weight::new(257).is_none());
    assert!(StreamId::new(MAX_31_BIT + 1).is_none());
    assert!(WindowIncrement::new(0).is_none());
}
