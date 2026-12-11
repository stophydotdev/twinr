use std::sync::atomic::Ordering::Relaxed;

use bytes::Bytes;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use super::super::peer::{data, id, reset, send, start};
use super::super::{chrome_like, get, within};
use super::{DEADLINE, HELD_BOUND, beside_healthy, ok_head, repeated};
use crate::Error;
use crate::frame::{ErrorCode, Frame, GoAway, Ping, WindowIncrement, WindowUpdate};

const PING: Frame = Frame::Ping(Ping {
    ack: false,
    payload: [7; 8],
});

/// Floods `frames` without reading the client's replies, checks the client stopped taking
/// bytes with its held bytes bounded, then reads again and answers the request.
async fn unread_flood(frames: &[Frame], times: usize, expect_stall: bool) {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let request = send(&client, get("/"));
    peer.expect_headers(1).await;
    let (mut reader, mut writer, held) = peer.split();
    let flood = repeated(frames, times);
    let flooding = tokio::spawn(async move {
        writer.write_all(&flood).await.unwrap();
        writer
    });
    tokio::time::sleep(DEADLINE).await;
    assert_eq!(flooding.is_finished(), !expect_stall);
    let peak = held.peak_bytes.load(Relaxed);
    assert!(peak < HELD_BOUND, "held {peak} bytes");
    tokio::spawn(async move { tokio::io::copy(&mut reader, &mut tokio::io::sink()).await });
    let mut answering = within(flooding).await.unwrap();
    answering
        .write_all(&repeated(&[ok_head(1, true)], 1))
        .await
        .unwrap();
    assert_eq!(within(request).await.unwrap().unwrap().status, 200);
}

#[tokio::test(start_paused = true)]
async fn a_ping_flood_stalls_at_a_bounded_backlog_and_the_request_completes() {
    beside_healthy(unread_flood(&[PING], 300_000, true)).await;
}

#[tokio::test(start_paused = true)]
async fn a_settings_flood_stalls_at_a_bounded_backlog_and_the_request_completes() {
    beside_healthy(unread_flood(&[Frame::Settings(Vec::new())], 300_000, true)).await;
}

#[tokio::test(start_paused = true)]
async fn a_window_update_flood_holds_nothing_and_the_request_completes() {
    let one = WindowIncrement::new(1).unwrap();
    let update = |stream_id| {
        Frame::WindowUpdate(WindowUpdate {
            stream_id,
            increment: one,
        })
    };
    let both = [update(None), update(Some(id(1)))];
    beside_healthy(unread_flood(&both, 100_000, false)).await;
}

#[tokio::test(start_paused = true)]
async fn an_empty_data_flood_queues_nothing_for_the_body() {
    beside_healthy(empty_data_flood()).await;
}

async fn empty_data_flood() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let request = send(&client, get("/"));
    peer.expect_headers(1).await;
    peer.write(&[ok_head(1, false)]).await;
    let mut response = within(request).await.unwrap().unwrap();
    peer.write_raw(&repeated(&[data(1, "", false)], 200_000))
        .await;
    peer.write(&[data(1, "end", true), PING]).await;
    while !matches!(peer.next().await, Frame::Ping(Ping { ack: true, .. })) {}
    let queued = response
        .body
        .events
        .as_ref()
        .map_or(0, mpsc::UnboundedReceiver::len);
    assert!(queued <= 2, "{queued} body events queued");
    assert_eq!(within(response.body.read_all()).await.unwrap(), "end");
}

#[tokio::test(start_paused = true)]
async fn a_data_flood_past_the_stream_window_resets_only_that_stream() {
    beside_healthy(data_flood()).await;
}

async fn data_flood() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let request = send(&client, get("/"));
    peer.expect_headers(1).await;
    peer.write(&[ok_head(1, false)]).await;
    let mut response = within(request).await.unwrap().unwrap();
    let full = Bytes::from(vec![b'a'; 16_384]);
    peer.write_raw(&repeated(&[data(1, full, false)], 512))
        .await;
    assert_eq!(peer.next().await, reset(1, ErrorCode::FLOW_CONTROL_ERROR));
    let mut delivered = 0;
    let error = loop {
        match within(response.body.chunk()).await {
            Some(Ok(chunk)) => delivered += chunk.len(),
            ended => break ended,
        }
    };
    assert!(matches!(error, Some(Err(Error::Malformed(_)))), "{error:?}");
    assert!(delivered <= 6_291_456, "{delivered} bytes past the window");
    let after = send(&client, get("/after"));
    peer.expect_headers(3).await;
    peer.write(&[ok_head(3, true)]).await;
    assert_eq!(within(after).await.unwrap().unwrap().status, 200);
}

#[tokio::test(start_paused = true)]
async fn a_goaway_loop_refuses_new_work_and_drains_the_processed_stream() {
    beside_healthy(goaway_loop()).await;
}

async fn goaway_loop() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let first = send(&client, get("/first"));
    peer.expect_headers(1).await;
    let second = send(&client, get("/second"));
    peer.expect_headers(3).await;
    let go_away = Frame::GoAway(GoAway {
        last_stream_id: Some(id(1)),
        code: ErrorCode::NO_ERROR,
        debug: Bytes::new(),
    });
    peer.write_raw(&repeated(&[go_away], 10_000)).await;
    assert!(matches!(within(second).await.unwrap(), Err(Error::Refused)));
    assert!(matches!(client.send(get("/")).await, Err(Error::Refused)));
    peer.write(&[ok_head(1, true)]).await;
    assert_eq!(within(first).await.unwrap().unwrap().status, 200);
    within(&mut peer.driver).await.unwrap().unwrap();
    assert_eq!(peer.held.streams.load(Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn rapid_resets_fail_each_request_and_free_every_stream() {
    beside_healthy(rapid_resets()).await;
}

async fn rapid_resets() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let requests: Vec<_> = (0..1_000).map(|_| send(&client, get("/"))).collect();
    for _ in 0..requests.len() {
        let Frame::Headers(head) = peer.next().await else {
            panic!("expected HEADERS");
        };
        peer.write(&[reset(head.stream_id.get(), ErrorCode::CANCEL)])
            .await;
    }
    for request in requests {
        let result = within(request).await.unwrap();
        let cancelled = matches!(result, Err(Error::Reset(ErrorCode::CANCEL)));
        assert!(cancelled, "{result:?}");
    }
    assert_eq!(peer.held.streams.load(Relaxed), 0);
    let after = send(&client, get("/after"));
    peer.expect_headers(2_001).await;
    peer.write(&[ok_head(2_001, true)]).await;
    assert_eq!(within(after).await.unwrap().unwrap().status, 200);
}
