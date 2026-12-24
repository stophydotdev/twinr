use bytes::{Bytes, BytesMut};

use super::super::super::Wanted;
use super::super::super::body::{Events, Whole};
use super::{COPY_BELOW, Inbound};
use crate::Error;
use crate::frame::ErrorCode;

fn finish(inbound: Inbound, events: Events) -> Bytes {
    inbound.end(None);
    let Events::Buffered(mut whole) = events else {
        panic!("not buffered");
    };
    let Ok(Ok(Whole { body, .. })) = whole.try_recv() else {
        panic!("no body");
    };
    body
}

#[test]
fn each_payload_is_charged_as_it_arrives_and_a_refusal_resets_the_stream() {
    let charged = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = std::sync::Arc::clone(&charged);
    let charge = super::Charge(Box::new(move |bytes| {
        seen.lock().unwrap().push(bytes);
        bytes < 10
    }));
    let (mut inbound, _events) = Inbound::new(Wanted::Buffered(1 << 20, Some(charge)), None);
    inbound.push(Bytes::from_static(b"abc")).unwrap();
    inbound.push(Bytes::from_static(b"de")).unwrap();
    let refused = inbound.push(Bytes::from(vec![0; 10]));
    assert!(matches!(
        refused,
        Err((ErrorCode::CANCEL, Error::BodyTooLarge(_)))
    ));
    assert_eq!(*charged.lock().unwrap(), [3, 2, 10]);
}

#[test]
fn a_buffered_body_notes_when_bytes_last_arrived_before_it_is_whole() {
    let (mut inbound, events) = Inbound::new(Wanted::Buffered(1 << 20, None), None);
    let Events::Buffered(whole) = &events else {
        panic!("not buffered");
    };
    assert_eq!(whole.arrived(), None);
    inbound.touch();
    let touched = whole.arrived();
    assert!(touched.is_some());
    inbound.push(Bytes::from_static(b"abc")).unwrap();
    assert!(whole.arrived() >= touched);
    assert_eq!(finish(inbound, events), "abc");
}

#[test]
fn a_large_body_in_one_frame_is_handed_over_without_a_copy() {
    let (mut inbound, events) = Inbound::new(Wanted::Buffered(1 << 20, None), None);
    let frame = Bytes::from(vec![1; COPY_BELOW]);
    inbound.count(frame.len(), true).unwrap();
    inbound.push(frame.clone()).unwrap();
    inbound.push(Bytes::new()).unwrap();
    let body = finish(inbound, events);
    assert_eq!(body.as_ptr(), frame.as_ptr());
}

#[test]
fn held_small_bodies_do_not_pin_read_buffers() {
    const PAYLOAD: [u8; COPY_BELOW - 1] = [1; COPY_BELOW - 1];
    let mut held = Vec::new();
    let mut pinned = 0;
    for _ in 0..64 {
        let mut read = BytesMut::with_capacity(16 * 1024);
        let capacity = read.capacity();
        read.extend_from_slice(&PAYLOAD);
        let (mut inbound, events) = Inbound::new(Wanted::Buffered(1 << 20, None), None);
        inbound.push(read.split().freeze()).unwrap();
        held.push(finish(inbound, events));
        pinned += capacity * usize::from(!read.try_reclaim(capacity));
    }
    assert!(held.iter().all(|body| body.as_ref() == PAYLOAD));
    assert_eq!(pinned, 0);
}

#[test]
fn small_chunks_of_an_unread_stream_do_not_pin_read_buffers() {
    let (mut inbound, _unread) = Inbound::new(Wanted::Streamed(None), None);
    for _ in 0..64 {
        let mut read = BytesMut::with_capacity(16 * 1024);
        let capacity = read.capacity();
        read.extend_from_slice(b"a");
        inbound.push(read.split().freeze()).unwrap();
        inbound.flush().unwrap();
        assert!(read.try_reclaim(capacity));
    }
}

#[test]
fn frames_are_joined_in_order_into_one_buffer() {
    let (mut inbound, events) = Inbound::new(Wanted::Buffered(1 << 20, None), Some(9));
    for frame in ["abc", "", "de", "fghi"] {
        inbound.count(frame.len(), frame == "fghi").unwrap();
        inbound.push(Bytes::from(frame)).unwrap();
    }
    assert_eq!(finish(inbound, events), "abcdefghi");
}

#[test]
fn the_limit_admits_its_last_byte_and_refuses_the_next() {
    let (mut inbound, events) = Inbound::new(Wanted::Buffered(4, None), None);
    inbound.push(Bytes::from("ab")).unwrap();
    inbound.push(Bytes::from("cd")).unwrap();
    let (code, error) = inbound.push(Bytes::from("e")).unwrap_err();
    assert_eq!(code, ErrorCode::CANCEL);
    assert!(matches!(error, Error::BodyTooLarge(4)), "{error:?}");
    assert_eq!(finish(inbound, events), "abcd");
}

#[test]
fn a_declared_length_reserves_at_most_a_mebibyte() {
    let (mut inbound, _events) = Inbound::new(Wanted::Buffered(usize::MAX, None), Some(u64::MAX));
    for frame in ["ab", "cd"] {
        inbound.count(frame.len(), false).unwrap();
        inbound.push(Bytes::from(frame)).unwrap();
    }
    let super::Sink::Buffered(buffer) = &inbound.sink else {
        panic!("not buffered");
    };
    assert!(buffer.pieces.capacity() <= super::MAX_PRESIZE + 4);
}
