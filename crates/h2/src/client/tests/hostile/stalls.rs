use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use tokio::io::AsyncWriteExt;

use super::super::peer::{data, reset, send, start};
use super::super::{chrome_like, get, within};
use super::{DEADLINE, HELD_BOUND, beside_healthy, ok_head, repeated};
use crate::Error;
use crate::client::driver::CLOSE_DEADLINE;
use crate::frame::{ErrorCode, SettingId};

#[tokio::test(start_paused = true)]
async fn a_zero_window_that_never_opens_ends_at_the_deadline_and_frees_the_stream() {
    beside_healthy(zero_window()).await;
}

async fn zero_window() {
    let shut = [(SettingId::INITIAL_WINDOW_SIZE, 0)];
    let (client, mut peer) = start(&chrome_like(), &shut).await;
    let upload = get("/upload").with_body(vec![0; 1 << 20]);
    let sent = tokio::time::timeout(DEADLINE, client.send(upload)).await;
    assert!(sent.is_err(), "{sent:?}");
    peer.expect_headers(1).await;
    assert_eq!(peer.next().await, reset(1, ErrorCode::CANCEL));
    assert_eq!(peer.held.streams.load(Relaxed), 0);
    let peak = peer.held.peak_bytes.load(Relaxed);
    assert!(peak < HELD_BOUND, "held {peak} bytes");
    let after = send(&client, get("/after"));
    peer.expect_headers(3).await;
    peer.write(&[ok_head(3, true)]).await;
    assert_eq!(within(after).await.unwrap().unwrap().status, 200);
}

#[tokio::test(start_paused = true)]
async fn a_slow_body_ends_at_the_deadline_and_dropping_it_frees_the_stream() {
    beside_healthy(slow_body()).await;
}

async fn slow_body() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let request = send(&client, get("/"));
    peer.expect_headers(1).await;
    peer.write(&[ok_head(1, false)]).await;
    let mut response = within(request).await.unwrap().unwrap();
    let (_reader, mut writer, held) = peer.split();
    let drip = tokio::spawn(async move {
        let byte = repeated(&[data(1, "x", false)], 1);
        while writer.write_all(&byte).await.is_ok() {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    let read = tokio::time::timeout(DEADLINE, response.body.read_all()).await;
    assert!(read.is_err(), "{read:?}");
    drop(response);
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(held.streams.load(Relaxed), 0);
    drip.abort();
}

#[tokio::test(start_paused = true)]
async fn a_flood_of_one_byte_data_frames_reaches_an_unread_body_as_a_few_chunks() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let pending = send(&client, get("/"));
    peer.expect_headers(1).await;
    let mut frames = vec![ok_head(1, false)];
    frames.extend((0..10_000).map(|_| data(1, "x", false)));
    frames.push(data(1, "", true));
    peer.write(&frames).await;
    let mut response = within(pending).await.unwrap().unwrap();
    let (mut chunks, mut bytes) = (0, 0);
    while let Some(chunk) = within(response.body.chunk()).await {
        (chunks, bytes) = (chunks + 1, bytes + chunk.unwrap().len());
    }
    assert_eq!(bytes, 10_000);
    assert!(chunks <= 100, "{chunks} chunks");
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_stops_reading_cannot_hold_a_failed_connection_open() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let long = "x".repeat(2_000);
    let requests: Vec<_> = (0..100)
        .map(|index| send(&client, get(&format!("/{index}/{long}"))))
        .collect();
    tokio::time::sleep(Duration::from_millis(10)).await;
    peer.write_raw(&[0, 0, 0, 0, 0, 0, 0, 0, 0]).await;
    let early = CLOSE_DEADLINE.checked_sub(Duration::from_secs(1)).unwrap();
    let held = tokio::time::timeout(early, &mut peer.driver).await;
    assert!(
        held.is_err(),
        "the driver gave up on its GOAWAY early: {held:?}"
    );
    let ended = tokio::time::timeout(CLOSE_DEADLINE, &mut peer.driver).await;
    let ended = ended
        .expect("the driver outlived its close deadline")
        .unwrap();
    assert!(
        matches!(
            ended,
            Err(Error::Protocol {
                code: ErrorCode::PROTOCOL_ERROR,
                ..
            })
        ),
        "{ended:?}"
    );
    for request in requests {
        assert!(within(request).await.unwrap().is_err());
    }
}
