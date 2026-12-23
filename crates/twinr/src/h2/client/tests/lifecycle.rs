use std::time::Duration;

use bytes::Bytes;
use serde_json::json;
use tokio::io::AsyncWriteExt;

use super::peer::{block, headers, id, reset, send, start};
use super::{chrome_like, get, spec, within};
use crate::h2::frame::{ErrorCode, Frame, GoAway, Ping, PushPromise, Setting, SettingId};
use crate::h2::{Error, connect};

fn is_go_away(frame: &Frame, code: ErrorCode) -> bool {
    matches!(frame, Frame::GoAway(go_away) if go_away.code == code)
}

#[tokio::test]
async fn cancelled_requests_reset_their_stream_and_free_the_slot_for_a_queued_one() {
    let one_stream = spec(|json| json["assumed_max_concurrent_streams"] = 1.into());
    let (client, mut peer) = start(&one_stream, &[]).await;
    let first = send(&client, get("/first"));
    peer.expect_headers(1).await;
    let _queued = send(&client, get("/second"));
    tokio::time::sleep(Duration::from_millis(20)).await;
    first.abort();
    assert_eq!(peer.next().await, reset(1, ErrorCode::CANCEL));
    peer.expect_headers(3).await;
}

#[tokio::test]
async fn cancelled_queued_requests_let_the_connection_finish() {
    let (client, mut peer) = start(&chrome_like(), &[(SettingId::MAX_CONCURRENT_STREAMS, 0)]).await;
    let queued = send(&client, get("/"));
    tokio::time::sleep(Duration::from_millis(20)).await;
    queued.abort();
    drop(client);
    within(&mut peer.driver).await.unwrap().unwrap();
}

#[tokio::test]
async fn a_peer_allowing_no_streams_refuses_requests_and_closes_the_connection_to_new_ones() {
    let (client, mut peer) = start(&chrome_like(), &[(SettingId::MAX_CONCURRENT_STREAMS, 0)]).await;
    let queued = send(&client, get("/"));
    assert!(matches!(within(queued).await.unwrap(), Err(Error::Refused)));
    assert!(!client.is_open());
    drop(client);
    within(&mut peer.driver).await.unwrap().unwrap();
}

#[tokio::test]
async fn only_the_last_value_of_a_setting_in_one_frame_counts() {
    let streams = SettingId::MAX_CONCURRENT_STREAMS;
    let (client, mut peer) = start(&chrome_like(), &[(streams, 0), (streams, 100)]).await;
    let answered = send(&client, get("/"));
    peer.expect_headers(1).await;
    peer.write(&[headers(1, block(&[(":status", "200")]), true)])
        .await;
    assert_eq!(within(answered).await.unwrap().unwrap().status, 200);
    assert!(client.is_open());
}

#[tokio::test]
async fn peer_eof_fails_requests_while_writes_are_blocked() {
    let (client_io, mut server) = tokio::io::duplex(4_096);
    let (client, driver) = connect(client_io, &chrome_like());
    tokio::spawn(driver);
    let upload = send(&client, get("/upload").with_body(vec![0; 1 << 20]));
    tokio::time::sleep(Duration::from_millis(20)).await;
    server.shutdown().await.unwrap();
    let result = within(upload).await.unwrap();
    assert!(matches!(result, Err(Error::Closed)), "{result:?}");
}

#[tokio::test]
async fn goaway_refuses_queued_and_new_requests_and_drains_the_connection() {
    let (client, mut peer) = start(&chrome_like(), &[(SettingId::MAX_CONCURRENT_STREAMS, 2)]).await;
    let first = send(&client, get("/first"));
    peer.expect_headers(1).await;
    let unprocessed = send(&client, get("/second"));
    peer.expect_headers(3).await;
    let queued = send(&client, get("/third"));
    tokio::time::sleep(Duration::from_millis(20)).await;
    let (last_stream_id, code, debug) = (Some(id(1)), ErrorCode::NO_ERROR, Bytes::new());
    let go_away = Frame::GoAway(GoAway {
        last_stream_id,
        code,
        debug,
    });
    peer.write(&[go_away, headers(1, block(&[(":status", "200")]), true)])
        .await;
    assert_eq!(within(first).await.unwrap().unwrap().status, 200);
    for refused in [unprocessed, queued] {
        assert!(matches!(
            within(refused).await.unwrap(),
            Err(Error::Refused)
        ));
    }
    within(&mut peer.driver).await.unwrap().unwrap();
    assert!(!client.is_open());
    assert!(matches!(client.send(get("/")).await, Err(Error::Refused)));
    let rest = peer.rest().await;
    let leaked = rest.iter().any(|frame| matches!(frame, Frame::Headers(_)));
    assert!(!leaked, "a refused request went out: {rest:?}");
}

#[tokio::test]
async fn stream_errors_reset_one_stream_and_connection_errors_end_all() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let first = send(&client, get("/first"));
    peer.expect_headers(1).await;
    let zero_window_update = b"\x00\x00\x04\x08\x00\x00\x00\x00\x01\x00\x00\x00\x00";
    peer.write_raw(zero_window_update).await;
    assert_eq!(peer.next().await, reset(1, ErrorCode::PROTOCOL_ERROR));
    let malformed = within(first).await.unwrap().unwrap_err();
    assert!(matches!(malformed, Error::Malformed(_)), "{malformed:?}");

    let second = send(&client, get("/second"));
    peer.expect_headers(3).await;
    peer.write(&[reset(3, ErrorCode::INTERNAL_ERROR)]).await;
    let reset_by_peer = within(second).await.unwrap().unwrap_err();
    let internal = matches!(reset_by_peer, Error::Reset(ErrorCode::INTERNAL_ERROR));
    assert!(internal, "{reset_by_peer:?}");

    let third = send(&client, get("/third"));
    peer.expect_headers(5).await;
    peer.write(&[reset(2, ErrorCode::CANCEL)]).await;
    assert!(is_go_away(&peer.next().await, ErrorCode::PROTOCOL_ERROR));
    let error = within(third).await.unwrap().unwrap_err();
    assert!(matches!(error, Error::Protocol { .. }), "{error:?}");
}

#[tokio::test]
async fn push_promises_must_reserve_a_new_even_stream() {
    for second in [2, 1] {
        assert!(matches!(
            promise_twice(second).await,
            Error::Protocol { .. }
        ));
    }
}

async fn promise_twice(second: u32) -> Error {
    let push = spec(|json| json["settings"] = json!([[1, 65_536], [2, 1], [4, 6_291_456]]));
    let (client, mut peer) = start(&push, &[]).await;
    let pending = send(&client, get("/"));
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
    peer.write(&[promise(2)]).await;
    assert_eq!(peer.next().await, reset(2, ErrorCode::CANCEL));
    peer.write(&[promise(second)]).await;
    assert!(is_go_away(&peer.next().await, ErrorCode::PROTOCOL_ERROR));
    within(pending).await.unwrap().unwrap_err()
}

#[tokio::test]
async fn protocol_violations_end_the_connection() {
    let mut unfinished = headers(1, block(&[(":status", "200")]), false);
    if let Frame::Headers(head) = &mut unfinished {
        head.end_headers = false;
    }
    let ping = Frame::Ping(Ping {
        ack: false,
        payload: [0; 8],
    });
    let push = Setting::new(SettingId::ENABLE_PUSH, 1).unwrap();
    let promise = Frame::PushPromise(PushPromise {
        stream_id: id(1),
        promised: id(2),
        block: Bytes::from_static(b"\x82"),
        end_headers: true,
        pad_len: None,
    });
    for frames in [
        vec![unfinished, ping],
        vec![Frame::Settings(vec![push])],
        vec![promise],
    ] {
        assert!(
            matches!(violation(&frames).await, Error::Protocol { .. }),
            "{frames:?}"
        );
    }
}

async fn violation(frames: &[Frame]) -> Error {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let pending = send(&client, get("/"));
    peer.expect_headers(1).await;
    peer.write(frames).await;
    assert!(is_go_away(&peer.next().await, ErrorCode::PROTOCOL_ERROR));
    within(pending).await.unwrap().unwrap_err()
}

#[tokio::test]
async fn invalid_requests_are_rejected_before_sending() {
    let (client, _driver) = connect(tokio::io::duplex(64).0, &chrome_like());
    for request in [
        get("/").header("Content-Type", "text/html"),
        get("/").header("connection", "keep-alive"),
        get("/").header("te", "gzip"),
        get("/").header("x-a", "line\r\nbreak"),
        get("/").header("x-a", " padded"),
        get(""),
    ] {
        let error = client.send(request).await.unwrap_err();
        assert!(matches!(error, Error::InvalidRequest(_)), "{error:?}");
    }
}

thread_local! {
    static RUNTIME: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
}

#[test]
fn a_runtime_dropped_as_its_thread_ends_fails_its_requests_without_a_panic() {
    let asking = async {
        let (client, mut peer) = start(&chrome_like(), &[]).await;
        for stream_id in [1, 3, 5, 7] {
            drop(send(&client, get("/")));
            peer.expect_headers(stream_id).await;
        }
        tokio::spawn(async move {
            let _peer = peer;
            std::future::pending::<()>().await;
        });
    };
    let thread = std::thread::spawn(|| RUNTIME.with(|runtime| runtime.block_on(asking)));
    thread.join().unwrap();
}
