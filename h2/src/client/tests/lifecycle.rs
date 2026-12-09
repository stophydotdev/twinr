use std::time::Duration;

use bytes::Bytes;
use tokio::io::AsyncWriteExt;

use super::peer::{block, get, headers, id, reset, setting, spawn_send, start, within};
use super::{chrome_like, chrome_like_json, spec};
use crate::frame::{ErrorCode, Frame, GoAway, PushPromise, SettingId};
use crate::{Error, connect};

const ZERO_WINDOW_UPDATE_ON_STREAM_1: &[u8] =
    b"\x00\x00\x04\x08\x00\x00\x00\x00\x01\x00\x00\x00\x00";

fn is_go_away(frame: &Frame, code: ErrorCode) -> bool {
    matches!(frame, Frame::GoAway(go_away) if go_away.code == code)
}

#[tokio::test]
async fn cancelled_requests_reset_their_stream_and_free_the_slot() {
    let one = vec![setting(SettingId::MAX_CONCURRENT_STREAMS, 1)];
    let (client, mut peer) = start(&chrome_like(), one).await;
    let first = spawn_send(&client, get("/first"));
    peer.expect_headers(1).await;
    first.abort();
    assert_eq!(peer.next().await, reset(1, ErrorCode::CANCEL));
    let _second = spawn_send(&client, get("/second"));
    peer.expect_headers(3).await;
}

#[tokio::test]
async fn cancelled_queued_requests_let_the_connection_finish() {
    let none = vec![setting(SettingId::MAX_CONCURRENT_STREAMS, 0)];
    let (client, mut peer) = start(&chrome_like(), none).await;
    let queued = spawn_send(&client, get("/"));
    tokio::time::sleep(Duration::from_millis(20)).await;
    queued.abort();
    drop(client);
    within(&mut peer.driver).await.unwrap().unwrap();
}

#[tokio::test]
async fn peer_eof_fails_requests_while_writes_are_blocked() {
    let (client_io, mut server) = tokio::io::duplex(4_096);
    let (client, driver) = connect(client_io, &chrome_like());
    tokio::spawn(driver);
    let upload = spawn_send(&client, get("/upload").with_body(vec![0; 1 << 20]));
    tokio::time::sleep(Duration::from_millis(20)).await;
    server.shutdown().await.unwrap();
    let result = within(upload).await.unwrap();
    assert!(matches!(result, Err(Error::Closed)), "{result:?}");
}

#[tokio::test]
async fn goaway_read_with_a_stream_end_keeps_refused_requests_off_the_wire() {
    let one = vec![setting(SettingId::MAX_CONCURRENT_STREAMS, 1)];
    let (client, mut peer) = start(&chrome_like(), one).await;
    let first = spawn_send(&client, get("/first"));
    peer.expect_headers(1).await;
    let second = spawn_send(&client, get("/second"));
    tokio::time::sleep(Duration::from_millis(20)).await;
    let go_away = GoAway {
        last_stream_id: Some(id(1)),
        code: ErrorCode::NO_ERROR,
        debug: Bytes::new(),
    };
    peer.write_all(&[
        headers(1, block(&[(":status", "200")]), true),
        Frame::GoAway(go_away),
    ])
    .await;
    assert_eq!(within(first).await.unwrap().unwrap().status, 200);
    assert!(matches!(within(second).await.unwrap(), Err(Error::Refused)));
    drop(client);
    let rest = peer.rest().await;
    assert!(
        !rest.iter().any(|frame| matches!(frame, Frame::Headers(_))),
        "a refused request went out: {rest:?}"
    );
}

#[tokio::test]
async fn zero_window_updates_reset_only_their_stream() {
    let (client, mut peer) = start(&chrome_like(), Vec::new()).await;
    let first = spawn_send(&client, get("/first"));
    peer.expect_headers(1).await;
    peer.write_raw(ZERO_WINDOW_UPDATE_ON_STREAM_1).await;
    assert_eq!(peer.next().await, reset(1, ErrorCode::PROTOCOL_ERROR));
    let error = within(first).await.unwrap().unwrap_err();
    assert!(matches!(error, Error::Malformed(_)), "{error:?}");
    let _second = spawn_send(&client, get("/second"));
    peer.expect_headers(3).await;
}

#[tokio::test]
async fn frames_on_server_streams_never_promised_are_connection_errors() {
    let (client, mut peer) = start(&chrome_like(), Vec::new()).await;
    let pending = spawn_send(&client, get("/"));
    peer.expect_headers(1).await;
    peer.write(&reset(2, ErrorCode::CANCEL)).await;
    assert!(is_go_away(&peer.next().await, ErrorCode::PROTOCOL_ERROR));
    let error = within(pending).await.unwrap().unwrap_err();
    assert!(matches!(error, Error::Protocol { .. }), "{error:?}");
}

#[tokio::test]
async fn push_promises_must_reserve_a_new_server_stream() {
    let mut json = chrome_like_json();
    json["settings"] = serde_json::json!([[1, 65_536], [2, 1], [4, 6_291_456], [6, 262_144]]);
    let (client, mut peer) = start(&spec(json), Vec::new()).await;
    let pending = spawn_send(&client, get("/"));
    peer.expect_headers(1).await;
    let promise = |promised| {
        Frame::PushPromise(PushPromise {
            stream_id: id(1),
            promised: id(promised),
            block: Bytes::from_static(b"\x82\x84\x87"),
            end_headers: true,
            pad_len: None,
        })
    };
    peer.write(&promise(2)).await;
    assert_eq!(peer.next().await, reset(2, ErrorCode::CANCEL));
    peer.write(&promise(1)).await;
    assert!(is_go_away(&peer.next().await, ErrorCode::PROTOCOL_ERROR));
    let error = within(pending).await.unwrap().unwrap_err();
    assert!(matches!(error, Error::Protocol { .. }), "{error:?}");
}
