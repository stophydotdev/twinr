use std::sync::atomic::Ordering::Relaxed;

use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use super::super::super::conn::idle::IDLE_FRAMES;
use super::super::super::driver::FRAMES_PER_POLL;
use super::super::peer::{block, data, headers, id, reset, send, start};
use super::super::{chrome_like, get, within};
use super::{DEADLINE, HELD_BOUND, beside_healthy, ok_head, repeated};
use crate::Error;
use crate::frame::{
    ErrorCode, Frame, GoAway, MIN_MAX_FRAME_SIZE, Ping, WindowIncrement, WindowUpdate,
};

const PING: Frame = Frame::Ping(Ping {
    ack: false,
    payload: [7; 8],
});

/// Floods `frames` at a request, after its response head when `with_head`, without reading the
/// client's replies, and checks the flood ends with `ENHANCE_YOUR_CALM` on both sides once the
/// client handled no more than its idle frame budget, well before the deadline.
async fn calmed(frames: &[Frame], times: usize, with_head: bool) {
    let began = Instant::now();
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let request = send(&client, get("/"));
    peer.expect_headers(1).await;
    if with_head {
        peer.write(&[ok_head(1, false)]).await;
    }
    let (mut reader, mut writer, held) = peer.split();
    let flood = repeated(frames, times);
    let flooding = tokio::spawn(async move { writer.write_all(&flood).await.ok() });
    let outcome = match within(request).await.unwrap() {
        Ok(mut response) => within(response.body.read_all()).await.map(drop),
        Err(error) => Err(error),
    };
    let calm = |code| code == ErrorCode::ENHANCE_YOUR_CALM;
    let typed = matches!(outcome, Err(Error::Protocol { code, .. }) if calm(code));
    assert!(typed, "{outcome:?}");
    let mut sent = BytesMut::new();
    while within(reader.read_buf(&mut sent)).await.unwrap() > 0 {}
    let sent = std::iter::from_fn(|| Frame::parse(&mut sent, MIN_MAX_FRAME_SIZE).unwrap());
    let replies: Vec<_> = sent.collect();
    let told = matches!(replies.last(), Some(Frame::GoAway(go_away)) if calm(go_away.code));
    assert!(told, "last frame sent: {:?}", replies.last());
    let handled = held.frames.load(Relaxed);
    let budget = usize::try_from(IDLE_FRAMES).unwrap() + 8;
    assert!(handled <= budget, "handled {handled} frames");
    let peak = held.peak_bytes.load(Relaxed);
    assert!(peak < HELD_BOUND, "held {peak} bytes");
    assert!(
        began.elapsed() < DEADLINE / 10,
        "took {:?}",
        began.elapsed()
    );
    within(flooding).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_ping_flood_ends_calmly_after_the_idle_frame_budget() {
    beside_healthy(calmed(&[PING], 300_000, false)).await;
}

#[tokio::test(start_paused = true)]
async fn a_settings_flood_ends_calmly_after_the_idle_frame_budget() {
    beside_healthy(calmed(&[Frame::Settings(Vec::new())], 300_000, false)).await;
}

#[tokio::test(start_paused = true)]
async fn a_window_update_flood_ends_calmly_after_the_idle_frame_budget() {
    let one = WindowIncrement::new(1).unwrap();
    let update = |stream_id| {
        Frame::WindowUpdate(WindowUpdate {
            stream_id,
            increment: one,
        })
    };
    let both = [update(None), update(Some(id(1)))];
    beside_healthy(calmed(&both, 100_000, false)).await;
}

#[tokio::test(start_paused = true)]
async fn an_empty_data_flood_ends_calmly_after_the_idle_frame_budget() {
    beside_healthy(calmed(&[data(1, "", false)], 200_000, true)).await;
}

#[tokio::test(start_paused = true)]
async fn an_informational_head_flood_ends_calmly_after_the_idle_frame_budget() {
    let early_hints = headers(1, block(&[(":status", "103")]), false);
    beside_healthy(calmed(&[early_hints], 100_000, false)).await;
}

#[tokio::test(start_paused = true)]
async fn a_goaway_loop_ends_calmly_after_the_idle_frame_budget() {
    let go_away = Frame::GoAway(GoAway {
        last_stream_id: Some(id(1)),
        code: ErrorCode::NO_ERROR,
        debug: Bytes::new(),
    });
    beside_healthy(calmed(&[go_away], 10_000, false)).await;
}

#[tokio::test(start_paused = true)]
async fn a_body_in_tiny_frames_is_handled_a_bounded_batch_per_poll() {
    beside_healthy(tiny_frames()).await;
}

async fn tiny_frames() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let request = send(&client, get("/"));
    peer.expect_headers(1).await;
    peer.write(&[ok_head(1, false)]).await;
    let mut response = within(request).await.unwrap().unwrap();
    let held = Arc::clone(&peer.held);
    let body = tokio::spawn(async move { within(response.body.read_all()).await });
    peer.write_raw(&repeated(&[data(1, "x", false)], 100_000))
        .await;
    peer.write(&[data(1, "", true)]).await;
    assert_eq!(body.await.unwrap().unwrap().len(), 100_000);
    let peak = held.peak_frames_per_poll.load(Relaxed);
    assert_eq!(peak, FRAMES_PER_POLL);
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
