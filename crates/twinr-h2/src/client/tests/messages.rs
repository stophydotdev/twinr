use bytes::Bytes;
use serde_json::{Value, json};

use super::peer::{block, data, headers, id, reset, send, start};
use super::{chrome_like, get, spec, within};
use crate::frame::{Continuation, ErrorCode, Frame, Headers, Ping, WindowIncrement, WindowUpdate};
use crate::{Error, Field, Request};

const OK: (&str, &str) = (":status", "200");

fn is_malformed<T>(result: &Result<T, Error>) -> bool {
    matches!(result, Err(Error::Malformed(_)))
}

#[tokio::test]
async fn content_length_is_enforced_unless_the_response_has_no_content() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    for (stream, body) in [(1, "abc"), (3, "abcdefg")] {
        let pending = send(&client, get("/"));
        peer.expect_headers(stream).await;
        let head = block(&[OK, ("content-length", "5")]);
        peer.write(&[headers(stream, head, false), data(stream, body, true)])
            .await;
        let mut response = within(pending).await.unwrap().unwrap();
        assert!(
            is_malformed(&within(response.body.read_all()).await),
            "{body}"
        );
        assert_eq!(peer.next().await, reset(stream, ErrorCode::PROTOCOL_ERROR));
    }
    let head_request = send(&client, Request::new("HEAD", "https", "example.com", "/"));
    peer.expect_headers(5).await;
    peer.write(&[headers(5, block(&[OK, ("content-length", "5")]), true)])
        .await;
    let mut response = within(head_request).await.unwrap().unwrap();
    assert!(within(response.body.read_all()).await.unwrap().is_empty());
    let conditional = send(&client, get("/"));
    peer.expect_headers(7).await;
    let not_modified = block(&[(":status", "304"), ("content-length", "5")]);
    peer.write(&[headers(7, not_modified, true)]).await;
    assert_eq!(within(conditional).await.unwrap().unwrap().status, 304);
}

#[tokio::test]
async fn dropped_bodies_give_unread_bytes_back_to_the_connection() {
    let small_windows = spec(|json| {
        json["settings"] = json!([[4, 65535]]);
        json["connection_window_increment"] = Value::Null;
    });
    let (client, mut peer) = start(&small_windows, &[]).await;
    let pending = send(&client, get("/"));
    peer.expect_headers(1).await;
    let chunk = Bytes::from(vec![0; 16_384]);
    let ping = Ping {
        ack: false,
        payload: *b"in order",
    };
    peer.write(&[
        headers(1, block(&[OK]), false),
        data(1, chunk.clone(), false),
        data(1, chunk.clone(), false),
        data(1, chunk.clone(), false),
        data(1, vec![0; 16_383], false),
        Frame::Ping(ping),
    ])
    .await;
    let response = within(pending).await.unwrap().unwrap();
    assert_eq!(peer.frame().await, Frame::Ping(Ping { ack: true, ..ping }));
    drop(response);
    assert_eq!(peer.frame().await, connection_window_update(65_535));
    assert_eq!(peer.frame().await, reset(1, ErrorCode::CANCEL));
    let late = data(1, chunk, false);
    peer.write(&[late.clone(), late.clone(), late]).await;
    let returned = peer.frame().await;
    assert_eq!(
        returned,
        connection_window_update(32_768),
        "DATA after a reset still counts"
    );
}

#[tokio::test]
async fn window_updates_wait_until_the_spec_share_of_the_window_is_read() {
    let quarter = spec(|json| {
        json["settings"] = json!([[4, 65535]]);
        json["connection_window_increment"] = Value::Null;
        json["window_update_percent"] = 25.into();
    });
    let (client, mut peer) = start(&quarter, &[]).await;
    let pending = send(&client, get("/"));
    peer.expect_headers(1).await;
    peer.write(&[
        headers(1, block(&[OK]), false),
        data(1, vec![0; 16_383], false),
    ])
    .await;
    let mut response = within(pending).await.unwrap().unwrap();
    within(response.body.chunk()).await.unwrap().unwrap();
    peer.write(&[data(1, vec![0], false)]).await;
    within(response.body.chunk()).await.unwrap().unwrap();
    let increment = WindowIncrement::new(16_384).unwrap();
    for stream_id in [None, Some(id(1))] {
        let update = WindowUpdate {
            stream_id,
            increment,
        };
        assert_eq!(peer.frame().await, Frame::WindowUpdate(update));
    }
}

#[tokio::test]
async fn the_connection_returns_its_bytes_at_its_own_share_of_the_window() {
    let split = spec(|json| {
        json["settings"] = json!([[4, 65535]]);
        json["connection_window_increment"] = Value::Null;
        json["window_update_percent"] = 25.into();
        json["connection_window_update_percent"] = 50.into();
    });
    let (client, mut peer) = start(&split, &[]).await;
    let pending = send(&client, get("/"));
    peer.expect_headers(1).await;
    peer.write(&[
        headers(1, block(&[OK]), false),
        data(1, vec![0; 16_384], false),
    ])
    .await;
    let mut response = within(pending).await.unwrap().unwrap();
    within(response.body.chunk()).await.unwrap().unwrap();
    let stream = |increment| {
        Frame::WindowUpdate(WindowUpdate {
            stream_id: Some(id(1)),
            increment: WindowIncrement::new(increment).unwrap(),
        })
    };
    assert_eq!(
        peer.frame().await,
        stream(16_384),
        "a quarter returns the stream's"
    );
    peer.write(&[data(1, vec![0; 16_384], false)]).await;
    within(response.body.chunk()).await.unwrap().unwrap();
    assert_eq!(
        peer.frame().await,
        connection_window_update(32_768),
        "half returns the connection's"
    );
    assert_eq!(peer.frame().await, stream(16_384));
}

fn connection_window_update(increment: u32) -> Frame {
    Frame::WindowUpdate(WindowUpdate {
        stream_id: None,
        increment: WindowIncrement::new(increment).unwrap(),
    })
}

#[tokio::test]
async fn informational_heads_never_pass_for_the_final_head() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let pending = send(&client, get("/"));
    peer.expect_headers(1).await;
    let early_hints = block(&[(":status", "103"), ("link", "</a.css>; rel=preload")]);
    peer.write(&[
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
    assert!(is_malformed(&within(response.body.chunk()).await.unwrap()));
    assert_eq!(peer.next().await, reset(1, ErrorCode::PROTOCOL_ERROR));

    let switching = send(&client, get("/"));
    peer.expect_headers(3).await;
    peer.write(&[headers(3, block(&[(":status", "101")]), false)])
        .await;
    assert!(is_malformed(&within(switching).await.unwrap()));
    assert_eq!(peer.next().await, reset(3, ErrorCode::PROTOCOL_ERROR));
    let ended = send(&client, get("/"));
    peer.expect_headers(5).await;
    peer.write(&[headers(5, block(&[(":status", "103")]), true)])
        .await;
    assert!(is_malformed(&within(ended).await.unwrap()));
    assert_eq!(peer.next().await, reset(5, ErrorCode::PROTOCOL_ERROR));
    let open_trailers = send(&client, get("/"));
    peer.expect_headers(7).await;
    let trailers = headers(7, block(&[("x-checksum", "42")]), false);
    peer.write(&[headers(7, block(&[OK]), false), trailers])
        .await;
    let mut unfinished = within(open_trailers).await.unwrap().unwrap();
    assert!(is_malformed(&within(unfinished.body.read_all()).await));
    assert_eq!(peer.next().await, reset(7, ErrorCode::PROTOCOL_ERROR));
}

#[tokio::test]
async fn field_lists_past_our_max_header_list_size_reset_the_stream() {
    let small_list = spec(|json| json["settings"] = json!([[1, 65_536], [2, 0], [6, 100]]));
    let (client, mut peer) = start(&small_list, &[]).await;
    let first = send(&client, get("/"));
    peer.expect_headers(1).await;
    let mut oversized = b"\x88\x40\x07x-small\x011".to_vec();
    oversized.extend_from_slice(&block(&[("x-big", &"a".repeat(100))]));
    peer.write(&[headers(1, oversized.into(), true)]).await;
    assert!(is_malformed(&within(first).await.unwrap()));
    assert_eq!(peer.next().await, reset(1, ErrorCode::PROTOCOL_ERROR));
    let second = send(&client, get("/"));
    peer.expect_headers(3).await;
    peer.write(&[headers(3, Bytes::from_static(b"\x88\xbe"), true)])
        .await;
    let response = within(second).await.unwrap().unwrap();
    assert_eq!(response.headers, [Field::new("x-small", "1")]);
}

#[tokio::test]
async fn field_blocks_span_continuations_and_trailers_end_the_body() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let pending = send(&client, get("/").header("x-big", "a".repeat(60_000)));
    let opening = peer.next().await;
    assert!(matches!(
        opening,
        Frame::Headers(Headers {
            end_headers: false,
            ..
        })
    ));
    let middle = peer.next().await;
    assert!(matches!(
        middle,
        Frame::Continuation(Continuation {
            end_headers: false,
            ..
        })
    ));
    let last = peer.next().await;
    assert!(matches!(
        last,
        Frame::Continuation(Continuation {
            end_headers: true,
            ..
        })
    ));
    let head = block(&[OK, ("x-a", "1")]);
    let partial = Frame::Headers(Headers {
        stream_id: id(1),
        priority: None,
        block: head.slice(..3),
        end_stream: false,
        end_headers: false,
        pad_len: None,
    });
    let rest = Frame::Continuation(Continuation {
        stream_id: id(1),
        block: head.slice(3..),
        end_headers: true,
    });
    let trailers = headers(1, block(&[("x-checksum", "42")]), true);
    peer.write(&[partial, rest, data(1, "hello world", false), trailers])
        .await;
    let mut response = within(pending).await.unwrap().unwrap();
    assert_eq!(response.headers, [Field::new("x-a", "1")]);
    assert_eq!(&response.body.read_all().await.unwrap()[..], b"hello world");
    assert_eq!(
        response.body.trailers().unwrap(),
        [Field::new("x-checksum", "42")]
    );
}

#[tokio::test]
async fn a_head_that_ends_the_stream_short_of_its_content_length_is_malformed() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let answer = send(&client, get("/"));
    peer.expect_headers(1).await;
    let head = block(&[(":status", "200"), ("content-length", "5")]);
    peer.write(&[headers(1, head, true)]).await;
    let failed = within(answer).await.unwrap();
    assert!(matches!(failed, Err(Error::Malformed(_))), "{failed:?}");
}
