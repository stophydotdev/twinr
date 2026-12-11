use std::sync::atomic::Ordering::Relaxed;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::AsyncWriteExt;

use super::super::peer::{headers, id, reset, send, start};
use super::super::{chrome_like, get, spec, within};
use super::{HELD_BOUND, beside_healthy, ok_head, repeated};
use crate::Error;
use crate::frame::{Continuation, ErrorCode, Frame};

fn fragment(stream: u32, block: Bytes, end_stream: bool) -> Frame {
    let mut head = headers(stream, block, end_stream);
    if let Frame::Headers(head) = &mut head {
        head.end_headers = false;
    }
    head
}

fn continuation(stream: u32, block: Bytes, end_headers: bool) -> Frame {
    Frame::Continuation(Continuation {
        stream_id: id(stream),
        block,
        end_headers,
    })
}

/// Opens a field block on stream 1 and sends `times` CONTINUATION frames that never end it.
async fn endless_block(piece: Bytes, times: usize) {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let request = send(&client, get("/"));
    peer.expect_headers(1).await;
    let (_reader, mut writer, held) = peer.split();
    let mut frames = repeated(&[fragment(1, Bytes::from_static(b"\x88"), true)], 1);
    frames.extend(repeated(&[continuation(1, piece, false)], times));
    writer.write_all(&frames).await.ok();
    let error = within(request).await.unwrap().unwrap_err();
    let calm = ErrorCode::ENHANCE_YOUR_CALM;
    let calmed = matches!(error, Error::Protocol { code, .. } if code == calm);
    assert!(calmed, "{error:?}");
    let peak = held.peak_bytes.load(Relaxed);
    assert!(peak < HELD_BOUND, "held {peak} bytes");
}

#[tokio::test(start_paused = true)]
async fn an_empty_continuation_flood_ends_the_connection() {
    beside_healthy(endless_block(Bytes::new(), 10_000)).await;
}

#[tokio::test(start_paused = true)]
async fn a_growing_continuation_flood_ends_the_connection_before_holding_more_than_a_mebibyte() {
    beside_healthy(endless_block(Bytes::from(vec![0x40; 16_384]), 100)).await;
}

#[tokio::test(start_paused = true)]
async fn one_headers_frame_past_a_mebibyte_ends_the_connection() {
    let large_frames = spec(|json| {
        let settings = json["settings"].as_array_mut().unwrap();
        settings.push(serde_json::json!([5, 4_194_304]));
    });
    let (client, mut peer) = start(&large_frames, &[]).await;
    let request = send(&client, get("/"));
    peer.expect_headers(1).await;
    let (_reader, mut writer, _held) = peer.split();
    let block = Bytes::from(vec![0x40; (1 << 20) + 1]);
    writer
        .write_all(&repeated(&[headers(1, block, true)], 1))
        .await
        .ok();
    let error = within(request).await.unwrap().unwrap_err();
    let calm = ErrorCode::ENHANCE_YOUR_CALM;
    assert!(
        matches!(error, Error::Protocol { code, .. } if code == calm),
        "{error:?}"
    );
}

fn hpack_int(out: &mut BytesMut, value: usize) {
    if value < 127 {
        out.put_u8(u8::try_from(value).unwrap());
        return;
    }
    out.put_u8(127);
    let mut rest = value - 127;
    while rest >= 128 {
        out.put_u8(u8::try_from(rest % 128).unwrap() | 0x80);
        rest /= 128;
    }
    out.put_u8(u8::try_from(rest).unwrap());
}

#[tokio::test(start_paused = true)]
async fn a_huge_header_block_resets_only_its_stream() {
    beside_healthy(huge_header_block()).await;
}

async fn huge_header_block() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let request = send(&client, get("/"));
    peer.expect_headers(1).await;
    let mut block = BytesMut::from(&b"\x88\x00\x06x-huge"[..]);
    hpack_int(&mut block, 300_000);
    block.put_bytes(b'y', 300_000);
    let mut pieces = block.freeze();
    let mut frames = vec![fragment(1, pieces.split_to(16_384), true)];
    while pieces.len() > 16_384 {
        frames.push(continuation(1, pieces.split_to(16_384), false));
    }
    frames.push(continuation(1, pieces, true));
    peer.write(&frames).await;
    assert_eq!(peer.next().await, reset(1, ErrorCode::PROTOCOL_ERROR));
    let error = within(request).await.unwrap().unwrap_err();
    assert!(matches!(error, Error::Malformed(_)), "{error:?}");
    let after = send(&client, get("/after"));
    peer.expect_headers(3).await;
    peer.write(&[ok_head(3, true)]).await;
    assert_eq!(within(after).await.unwrap().unwrap().status, 200);
}
