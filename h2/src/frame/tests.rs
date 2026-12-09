use bytes::{Bytes, BytesMut};

use super::*;

fn id(n: u32) -> StreamId {
    StreamId::new(n).unwrap()
}

fn round_trip(frame: &Frame) -> Frame {
    let mut buf = BytesMut::new();
    frame.encode(&mut buf);
    let decoded = Frame::parse(&mut buf, MIN_MAX_FRAME_SIZE).unwrap().unwrap();
    assert!(buf.is_empty());
    decoded
}

fn decode(bytes: &[u8]) -> Result<Option<Frame>, FrameError> {
    Frame::parse(&mut BytesMut::from(bytes), MIN_MAX_FRAME_SIZE)
}

fn code(bytes: &[u8]) -> ErrorCode {
    decode(bytes).unwrap_err().code
}

#[test]
fn every_frame_type_round_trips() {
    let priority = Priority {
        exclusive: true,
        dependency: Some(id(3)),
        weight: Weight::new(256).unwrap(),
    };
    let frames = [
        Frame::Data(Data {
            stream_id: id(1),
            payload: Bytes::from_static(b"hello"),
            end_stream: true,
            pad_len: Some(3),
        }),
        Frame::Headers(Headers {
            stream_id: id(5),
            priority: Some(priority),
            block: Bytes::from_static(b"\x82\x84"),
            end_stream: false,
            end_headers: true,
            pad_len: Some(2),
        }),
        Frame::Priority(PriorityFrame {
            stream_id: id(7),
            priority,
        }),
        Frame::Reset(Reset {
            stream_id: id(1),
            code: ErrorCode::CANCEL,
        }),
        Frame::Settings(vec![
            Setting::new(SettingId::HEADER_TABLE_SIZE, 65_536).unwrap(),
            Setting::new(SettingId(0x0a0a), 7).unwrap(),
        ]),
        Frame::SettingsAck,
        Frame::PushPromise(PushPromise {
            stream_id: id(1),
            promised: id(2),
            block: Bytes::from_static(b"\x82"),
            end_headers: true,
            pad_len: None,
        }),
        Frame::Ping(Ping {
            ack: true,
            payload: *b"12345678",
        }),
        Frame::GoAway(GoAway {
            last_stream_id: Some(id(9)),
            code: ErrorCode::ENHANCE_YOUR_CALM,
            debug: Bytes::from_static(b"slow down"),
        }),
        Frame::WindowUpdate(WindowUpdate {
            stream_id: None,
            increment: WindowIncrement::new(15_663_105).unwrap(),
        }),
        Frame::Continuation(Continuation {
            stream_id: id(5),
            block: Bytes::from_static(b"\x87"),
            end_headers: false,
        }),
        Frame::Unknown(Unknown {
            head: FrameHead {
                length: 2,
                kind: 0xfa,
                flags: 0x3,
                stream_id: 0,
            },
            payload: Bytes::from_static(b"hi"),
        }),
    ];
    for frame in frames {
        assert_eq!(round_trip(&frame), frame);
    }
}

#[test]
fn headers_priority_is_exact_on_the_wire() {
    let frame = Frame::Headers(Headers {
        stream_id: id(1),
        priority: Some(Priority {
            exclusive: true,
            dependency: None,
            weight: Weight::new(256).unwrap(),
        }),
        block: Bytes::from_static(b"\x82"),
        end_stream: true,
        end_headers: true,
        pad_len: None,
    });
    let mut buf = BytesMut::new();
    frame.encode(&mut buf);
    assert_eq!(
        &buf[..],
        b"\x00\x00\x06\x01\x25\x00\x00\x00\x01\x80\x00\x00\x00\xff\x82"
    );
}

#[test]
fn partial_frames_wait_for_more_bytes() {
    assert_eq!(decode(b"\x00\x00\x08\x06\x00\x00\x00").unwrap(), None);
    assert_eq!(
        decode(b"\x00\x00\x08\x06\x00\x00\x00\x00\x00abc").unwrap(),
        None
    );
}

#[test]
fn reserved_stream_bit_is_ignored() {
    let frame = decode(b"\x00\x00\x00\x00\x01\x80\x00\x00\x03")
        .unwrap()
        .unwrap();
    let Frame::Data(data) = frame else {
        panic!("expected DATA, got {frame:?}");
    };
    assert_eq!(data.stream_id, id(3));
    assert!(data.end_stream);
}

#[test]
fn frames_longer_than_the_limit_are_rejected() {
    let mut header = BytesMut::from(&b"\x00\x40\x01\x00\x00\x00\x00\x00\x01"[..]);
    let error = Frame::parse(&mut header, MIN_MAX_FRAME_SIZE).unwrap_err();
    assert_eq!(error.code, ErrorCode::FRAME_SIZE_ERROR);
}

#[test]
fn stream_rules_are_enforced() {
    assert_eq!(
        code(b"\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
        ErrorCode::PROTOCOL_ERROR
    );
    assert_eq!(
        code(b"\x00\x00\x08\x06\x00\x00\x00\x00\x01abcdefgh"),
        ErrorCode::PROTOCOL_ERROR
    );
    assert_eq!(
        code(b"\x00\x00\x00\x04\x00\x00\x00\x00\x01"),
        ErrorCode::PROTOCOL_ERROR
    );
    assert_eq!(
        code(b"\x00\x00\x00\x09\x04\x00\x00\x00\x00"),
        ErrorCode::PROTOCOL_ERROR
    );
}

#[test]
fn sizes_are_enforced() {
    assert_eq!(
        code(b"\x00\x00\x04\x02\x00\x00\x00\x00\x01\x00\x00\x00\x00"),
        ErrorCode::FRAME_SIZE_ERROR
    );
    assert_eq!(
        code(b"\x00\x00\x03\x03\x00\x00\x00\x00\x01\x00\x00\x08"),
        ErrorCode::FRAME_SIZE_ERROR
    );
    assert_eq!(
        code(b"\x00\x00\x06\x04\x01\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00"),
        ErrorCode::FRAME_SIZE_ERROR
    );
    assert_eq!(
        code(b"\x00\x00\x05\x04\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00"),
        ErrorCode::FRAME_SIZE_ERROR
    );
    assert_eq!(
        code(b"\x00\x00\x07\x06\x00\x00\x00\x00\x00abcdefg"),
        ErrorCode::FRAME_SIZE_ERROR
    );
    assert_eq!(
        code(b"\x00\x00\x07\x07\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00"),
        ErrorCode::FRAME_SIZE_ERROR
    );
    assert_eq!(
        code(b"\x00\x00\x05\x08\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00"),
        ErrorCode::FRAME_SIZE_ERROR
    );
    assert_eq!(
        code(b"\x00\x00\x04\x01\x20\x00\x00\x00\x01\x00\x00\x00\x00"),
        ErrorCode::FRAME_SIZE_ERROR
    );
}

#[test]
fn padding_must_leave_room_for_content() {
    assert_eq!(
        code(b"\x00\x00\x03\x00\x08\x00\x00\x00\x01\x03ab"),
        ErrorCode::PROTOCOL_ERROR
    );
    let frame = decode(b"\x00\x00\x03\x00\x08\x00\x00\x00\x01\x02ab")
        .unwrap()
        .unwrap();
    let Frame::Data(data) = frame else {
        panic!("expected DATA, got {frame:?}");
    };
    assert!(data.payload.is_empty());
    assert_eq!(data.flow_len(), 3);
}

#[test]
fn setting_values_are_range_checked() {
    let push_two = b"\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x02";
    assert_eq!(code(push_two), ErrorCode::PROTOCOL_ERROR);
    let huge_window = b"\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x04\x80\x00\x00\x00";
    assert_eq!(code(huge_window), ErrorCode::FLOW_CONTROL_ERROR);
    let tiny_frames = b"\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x05\x00\x00\x10\x00";
    assert_eq!(code(tiny_frames), ErrorCode::PROTOCOL_ERROR);
    let unknown = b"\x00\x00\x06\x04\x00\x00\x00\x00\x00\xfa\xfa\xff\xff\xff\xff";
    assert!(decode(unknown).is_ok());
}

#[test]
fn zero_increments_and_self_dependencies_are_protocol_errors() {
    let on_stream = decode(b"\x00\x00\x04\x08\x00\x00\x00\x00\x01\x00\x00\x00\x00");
    let on_stream = on_stream.unwrap_err();
    assert_eq!(on_stream.code, ErrorCode::PROTOCOL_ERROR);
    assert_eq!(on_stream.stream_id, Some(id(1)));
    let on_connection = decode(b"\x00\x00\x04\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00");
    assert_eq!(on_connection.unwrap_err().stream_id, None);
    assert_eq!(
        code(b"\x00\x00\x05\x02\x00\x00\x00\x00\x03\x00\x00\x00\x03\x10"),
        ErrorCode::PROTOCOL_ERROR
    );
}

#[test]
fn long_field_blocks_split_into_continuations() {
    let block = vec![0x82; 40_000];
    let head = BlockHead {
        stream_id: id(1),
        priority: None,
        end_stream: true,
    };
    let mut buf = BytesMut::new();
    encode_field_block(&mut buf, head, &block, MIN_MAX_FRAME_SIZE);
    let frames: Vec<Frame> =
        std::iter::from_fn(|| Frame::parse(&mut buf, MIN_MAX_FRAME_SIZE).unwrap()).collect();
    let [
        Frame::Headers(first),
        Frame::Continuation(second),
        Frame::Continuation(third),
    ] = frames.as_slice()
    else {
        panic!("unexpected frames {frames:?}");
    };
    assert!(first.end_stream && !first.end_headers);
    assert!(!second.end_headers && third.end_headers);
    assert_eq!(
        [&first.block[..], &second.block, &third.block].concat(),
        block
    );
}

#[test]
fn field_blocks_never_split_below_the_smallest_frame_size() {
    let head = BlockHead {
        stream_id: id(1),
        priority: None,
        end_stream: true,
    };
    let mut buf = BytesMut::new();
    encode_field_block(&mut buf, head, &vec![0x82; 20_000], 0);
    let frames: Vec<Frame> =
        std::iter::from_fn(|| Frame::parse(&mut buf, MIN_MAX_FRAME_SIZE).unwrap()).collect();
    let [Frame::Headers(first), Frame::Continuation(last)] = frames.as_slice() else {
        panic!("unexpected frames {frames:?}");
    };
    assert_eq!((first.block.len(), last.block.len()), (16_384, 3_616));
}

#[test]
fn split_keeps_flags_the_typed_frame_drops() {
    let mut buf = BytesMut::from(&b"\x00\x00\x01\x01\x45\x00\x00\x00\x01\x82rest"[..]);
    let (head, payload) = Frame::split(&mut buf, MIN_MAX_FRAME_SIZE).unwrap().unwrap();
    assert_eq!(
        (head.kind, head.flags, head.stream_id),
        (kind::HEADERS, 0x45, 1)
    );
    let Frame::Headers(headers) = Frame::decode(head, payload).unwrap() else {
        panic!("expected HEADERS");
    };
    assert!(headers.end_stream && headers.end_headers);
    assert_eq!(&buf[..], b"rest");
}

#[test]
fn weights_count_from_one() {
    assert_eq!(Weight::new(256).unwrap().wire(), 0xff);
    assert_eq!(Weight::from_wire(0).get(), 1);
    assert!(Weight::new(0).is_none());
    assert!(Weight::new(257).is_none());
    assert!(StreamId::new(MAX_31_BIT + 1).is_none());
    assert!(WindowIncrement::new(0).is_none());
}
