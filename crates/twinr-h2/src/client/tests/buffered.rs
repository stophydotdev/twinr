use std::sync::atomic::Ordering;

use serde_json::{Value, json};
use tokio::task::JoinHandle;

use super::peer::{block, data, headers, id, reset, start};
use super::{chrome_like, get, spec, within};
use crate::frame::{ErrorCode, Frame, WindowIncrement, WindowUpdate};
use crate::{Client, Error, Field, Response};

const OK: (&str, &str) = (":status", "200");

fn send_buffered(client: &Client, limit: usize) -> JoinHandle<Result<Response, Error>> {
    let client = client.clone();
    tokio::spawn(async move { client.send_buffered(get("/"), limit).await })
}

#[tokio::test]
async fn the_driver_gives_credit_back_at_the_spec_share_as_frames_arrive() {
    let quarter = spec(|json| {
        json["settings"] = json!([[4, 65535]]);
        json["connection_window_increment"] = Value::Null;
        json["window_update_percent"] = 25.into();
    });
    let (client, mut peer) = start(&quarter, &[]).await;
    let pending = send_buffered(&client, usize::MAX);
    peer.expect_headers(1).await;
    peer.write(&[
        headers(1, block(&[OK]), false),
        data(1, vec![1; 16_383], false),
        data(1, vec![2], false),
    ])
    .await;
    let mut response = within(pending).await.unwrap().unwrap();
    let increment = WindowIncrement::new(16_384).unwrap();
    for stream_id in [None, Some(id(1))] {
        let update = WindowUpdate {
            stream_id,
            increment,
        };
        assert_eq!(peer.frame().await, Frame::WindowUpdate(update), "unread");
    }
    peer.write(&[data(1, vec![3; 5], true)]).await;
    let body = within(response.body.read_all()).await.unwrap();
    assert_eq!(body.len(), 16_389);
    assert_eq!((body[16_382], body[16_383], body[16_384]), (1, 2, 3));
    assert!(response.body.chunk().await.is_none());
}

#[tokio::test]
async fn a_body_past_the_limit_is_cancelled_by_the_driver() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let pending = send_buffered(&client, 10);
    peer.expect_headers(1).await;
    peer.write(&[headers(1, block(&[OK]), false), data(1, "12345", false)])
        .await;
    peer.write(&[data(1, "123456", false)]).await;
    assert_eq!(peer.next().await, reset(1, ErrorCode::CANCEL));
    let mut response = within(pending).await.unwrap().unwrap();
    let read = within(response.body.read_all()).await;
    assert!(matches!(read, Err(Error::BodyTooLarge(10))), "{read:?}");

    let exact = send_buffered(&client, 10);
    peer.expect_headers(3).await;
    let trailer_block = block(&[("grpc-status", "0")]);
    peer.write(&[
        headers(3, block(&[OK]), false),
        data(3, "12345", false),
        data(3, "67890", false),
        headers(3, trailer_block, true),
    ])
    .await;
    let mut whole = within(exact).await.unwrap().unwrap();
    let body = within(whole.body.read_all()).await.unwrap();
    assert_eq!(body, "1234567890", "exactly the limit");
    let trailers = [Field::new("grpc-status", "0")];
    assert_eq!(whole.body.trailers(), Some(&trailers[..]));
}

#[tokio::test]
async fn dropping_an_unfinished_buffered_body_cancels_its_stream() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let pending = send_buffered(&client, usize::MAX);
    peer.expect_headers(1).await;
    peer.write(&[headers(1, block(&[OK]), false), data(1, "partial", false)])
        .await;
    drop(within(pending).await.unwrap().unwrap());
    assert_eq!(peer.next().await, reset(1, ErrorCode::CANCEL));
}

#[tokio::test]
async fn an_idle_connection_holds_no_buffers_and_still_answers_the_next_request() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    for stream in [1, 3] {
        let pending = send_buffered(&client, usize::MAX);
        peer.expect_headers(stream).await;
        assert_ne!(peer.held.allocated.load(Ordering::Relaxed), 0);
        let head = headers(stream, block(&[OK]), false);
        peer.write(&[head, data(stream, vec![7; 2_000], true)])
            .await;
        let mut response = within(pending).await.unwrap().unwrap();
        assert_eq!(response.body.read_all().await.unwrap(), vec![7; 2_000]);
        within(peer.held.emptied()).await;
    }
}
