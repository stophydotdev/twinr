use bytes::Bytes;

use super::peer::{block, data, get, headers, reset, spawn_send, start, within};
use super::{chrome_like, chrome_like_json, spec};
use crate::frame::{ErrorCode, Frame, Ping, WindowIncrement, WindowUpdate};
use crate::{Error, Field, Request};

const OK: (&str, &str) = (":status", "200");

#[tokio::test]
async fn bodies_shorter_than_content_length_fail() {
    let (client, mut peer) = start(&chrome_like(), Vec::new()).await;
    let pending = spawn_send(&client, get("/"));
    peer.expect_headers(1).await;
    let head = block(&[OK, ("content-length", "5")]);
    peer.write_all(&[headers(1, head, false), data(1, "abc", true)])
        .await;
    let mut response = within(pending).await.unwrap().unwrap();
    let error = within(response.body.read_all()).await.unwrap_err();
    assert!(matches!(error, Error::Malformed(_)), "{error:?}");
    assert_eq!(peer.next().await, reset(1, ErrorCode::PROTOCOL_ERROR));
}

#[tokio::test]
async fn bodies_longer_than_content_length_fail() {
    let (client, mut peer) = start(&chrome_like(), Vec::new()).await;
    let pending = spawn_send(&client, get("/"));
    peer.expect_headers(1).await;
    let head = block(&[OK, ("content-length", "2")]);
    peer.write_all(&[headers(1, head, false), data(1, "abc", true)])
        .await;
    let mut response = within(pending).await.unwrap().unwrap();
    let error = within(response.body.read_all()).await.unwrap_err();
    assert!(matches!(error, Error::Malformed(_)), "{error:?}");
    assert_eq!(peer.next().await, reset(1, ErrorCode::PROTOCOL_ERROR));
}

#[tokio::test]
async fn responses_without_content_skip_content_length() {
    let (client, mut peer) = start(&chrome_like(), Vec::new()).await;
    let head_request = Request::new("HEAD", "https", "example.com", "/");
    let head = spawn_send(&client, head_request);
    peer.expect_headers(1).await;
    peer.write(&headers(1, block(&[OK, ("content-length", "5")]), true))
        .await;
    let mut response = within(head).await.unwrap().unwrap();
    assert!(within(response.body.read_all()).await.unwrap().is_empty());
    let conditional = spawn_send(&client, get("/"));
    peer.expect_headers(3).await;
    let not_modified = block(&[(":status", "304"), ("content-length", "5")]);
    peer.write(&headers(3, not_modified, true)).await;
    assert_eq!(within(conditional).await.unwrap().unwrap().status, 304);
}

#[tokio::test]
async fn dropped_bodies_give_unread_bytes_back_to_the_connection() {
    let mut json = chrome_like_json();
    json["settings"] = serde_json::json!([[4, 65535]]);
    json["connection_window_increment"] = serde_json::Value::Null;
    let (client, mut peer) = start(&spec(json), Vec::new()).await;
    let pending = spawn_send(&client, get("/"));
    peer.expect_headers(1).await;
    let chunk = Bytes::from(vec![0; 16_384]);
    let ping = Ping {
        ack: false,
        payload: *b"in order",
    };
    peer.write_all(&[
        headers(1, block(&[OK]), false),
        data(1, chunk.clone(), false),
        data(1, chunk.clone(), false),
        data(1, chunk, false),
        data(1, vec![0; 16_383], false),
        Frame::Ping(ping),
    ])
    .await;
    let response = within(pending).await.unwrap().unwrap();
    assert_eq!(peer.frame().await, Frame::Ping(Ping { ack: true, ..ping }));
    drop(response);
    let returned = WindowUpdate {
        stream_id: None,
        increment: WindowIncrement::new(65_535).unwrap(),
    };
    assert_eq!(peer.frame().await, Frame::WindowUpdate(returned));
    assert_eq!(peer.frame().await, reset(1, ErrorCode::CANCEL));
}

#[tokio::test]
async fn informational_heads_never_pass_for_the_final_head() {
    let (client, mut peer) = start(&chrome_like(), Vec::new()).await;
    let pending = spawn_send(&client, get("/"));
    peer.expect_headers(1).await;
    let early_hints = block(&[(":status", "103"), ("link", "</a.css>; rel=preload")]);
    peer.write_all(&[
        headers(1, early_hints, false),
        headers(1, block(&[(":status", "100")]), false),
        headers(1, block(&[OK, ("x-final", "yes")]), false),
        data(1, "ok", false),
        headers(1, block(&[(":status", "100")]), true),
    ])
    .await;
    let mut response = within(pending).await.unwrap().unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(response.headers, [Field::new("x-final", "yes")]);
    assert_eq!(
        &within(response.body.chunk()).await.unwrap().unwrap()[..],
        b"ok"
    );
    let late = within(response.body.chunk()).await.unwrap().unwrap_err();
    assert!(matches!(late, Error::Malformed(_)), "{late:?}");
}

#[tokio::test]
async fn switching_protocols_is_malformed() {
    let (client, mut peer) = start(&chrome_like(), Vec::new()).await;
    let pending = spawn_send(&client, get("/"));
    peer.expect_headers(1).await;
    peer.write(&headers(1, block(&[(":status", "101")]), false))
        .await;
    let error = within(pending).await.unwrap().unwrap_err();
    assert!(matches!(error, Error::Malformed(_)), "{error:?}");
    assert_eq!(peer.next().await, reset(1, ErrorCode::PROTOCOL_ERROR));
}

#[tokio::test]
async fn field_lists_past_our_max_header_list_size_reset_the_stream() {
    let mut json = chrome_like_json();
    json["settings"] = serde_json::json!([[1, 65_536], [2, 0], [4, 6_291_456], [6, 100]]);
    let (client, mut peer) = start(&spec(json), Vec::new()).await;
    let first = spawn_send(&client, get("/"));
    peer.expect_headers(1).await;
    let mut oversized = b"\x88\x40\x07x-small\x011".to_vec();
    oversized.extend_from_slice(&block(&[("x-big", &"a".repeat(100))]));
    peer.write(&headers(1, oversized.into(), true)).await;
    let error = within(first).await.unwrap().unwrap_err();
    assert!(matches!(error, Error::Malformed(_)), "{error:?}");
    assert_eq!(peer.next().await, reset(1, ErrorCode::PROTOCOL_ERROR));
    let second = spawn_send(&client, get("/"));
    peer.expect_headers(3).await;
    peer.write(&headers(3, Bytes::from_static(b"\x88\xbe"), true))
        .await;
    let response = within(second).await.unwrap().unwrap();
    assert_eq!(response.headers, [Field::new("x-small", "1")]);
}
