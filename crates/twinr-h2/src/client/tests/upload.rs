use bytes::Bytes;

use super::peer::{Peer, block, data, headers, id, reset, send, start};
use super::{chrome_like, within};
use crate::frame::{ErrorCode, Frame, SettingId, WindowIncrement, WindowUpdate};
use crate::{Error, Request, Upload, upload};

const OK: (&str, &str) = (":status", "200");

fn post() -> (Upload, Request) {
    let (writer, uploading) = upload();
    let request = Request {
        upload: Some(uploading),
        ..Request::new("POST", "https", "example.com", "/")
    };
    (writer, request)
}

async fn next_data(peer: &mut Peer) -> (Bytes, bool) {
    let Frame::Data(data) = peer.next().await else {
        panic!("expected DATA")
    };
    (data.payload, data.end_stream)
}

#[tokio::test]
async fn a_write_returns_once_the_peers_window_let_it_out_and_an_empty_one_ends_the_body() {
    let window = [(SettingId::INITIAL_WINDOW_SIZE, 4)];
    let (client, mut peer) = start(&chrome_like(), &window).await;
    let (mut writer, request) = post();
    let answer = send(&client, request);
    let Frame::Headers(head) = peer.next().await else {
        panic!("expected HEADERS")
    };
    assert!(!head.end_stream);
    let writing = tokio::spawn(async move {
        writer.write(Bytes::from_static(b"abcdef"), false).await?;
        writer.write(Bytes::new(), true).await
    });
    assert_eq!(next_data(&mut peer).await, ("abcd".into(), false));
    assert!(!writing.is_finished());
    let more = WindowUpdate {
        stream_id: Some(id(1)),
        increment: WindowIncrement::new(100).unwrap(),
    };
    peer.write(&[Frame::WindowUpdate(more)]).await;
    assert_eq!(next_data(&mut peer).await, ("ef".into(), false));
    assert_eq!(next_data(&mut peer).await, (Bytes::new(), true));
    within(writing).await.unwrap().unwrap();
    peer.write(&[headers(1, block(&[OK]), true)]).await;
    assert_eq!(within(answer).await.unwrap().unwrap().status, 200);
    assert!(client.idle_since().is_some());
}

#[tokio::test]
async fn an_upload_dropped_before_its_end_resets_the_stream() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let (mut writer, request) = post();
    let answer = send(&client, request);
    peer.expect_headers(1).await;
    within(writer.write("part".into(), false)).await.unwrap();
    assert_eq!(next_data(&mut peer).await, ("part".into(), false));
    drop(writer);
    assert!(matches!(peer.next().await, Frame::Reset(reset) if reset.code == ErrorCode::CANCEL));
    assert!(within(answer).await.unwrap().is_err());
}

#[tokio::test]
async fn a_server_that_answers_early_and_resets_stops_the_upload_but_not_its_answer() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let (mut writer, request) = post();
    let answer = send(&client, request);
    peer.expect_headers(1).await;
    let early = [
        headers(1, block(&[OK]), false),
        data(1, "no", true),
        reset(1, ErrorCode::NO_ERROR),
    ];
    peer.write(&early).await;
    let mut answer = within(answer).await.unwrap().unwrap();
    assert_eq!(answer.body.chunk().await.unwrap().unwrap(), "no");
    assert!(answer.body.chunk().await.is_none());
    drop(answer);
    drop(send(
        &client,
        Request::new("GET", "https", "example.com", "/"),
    ));
    peer.expect_headers(3).await;
    let late = within(writer.write("more".into(), true)).await;
    assert!(matches!(late, Err(Error::Closed)), "{late:?}");
}

#[tokio::test]
async fn an_upload_whose_request_never_opened_a_stream_says_so() {
    let (client, _peer) = start(&chrome_like(), &[(SettingId::MAX_CONCURRENT_STREAMS, 0)]).await;
    let (mut writer, request) = post();
    let answer = send(&client, request);
    tokio::task::yield_now().await;
    answer.abort();
    assert!(within(writer.opened()).await.is_err());
}

#[tokio::test]
async fn the_empty_end_of_a_body_that_filled_the_connections_window_needs_no_credit() {
    let window = [(SettingId::INITIAL_WINDOW_SIZE, 1_000_000)];
    let (client, mut peer) = start(&chrome_like(), &window).await;
    let (mut writer, request) = post();
    let _answer = send(&client, request);
    peer.expect_headers(1).await;
    let writing = tokio::spawn(async move {
        writer.write(vec![b'x'; 65_535].into(), false).await?;
        writer.write(Bytes::new(), true).await
    });
    let mut got = 0;
    while got < 65_535 {
        got += next_data(&mut peer).await.0.len();
    }
    assert_eq!(within(next_data(&mut peer)).await, (Bytes::new(), true));
    within(writing).await.unwrap().unwrap();
}

#[tokio::test]
async fn an_upload_goes_after_the_body_and_after_a_write_given_up_on() {
    let window = [(SettingId::INITIAL_WINDOW_SIZE, 1)];
    let (client, mut peer) = start(&chrome_like(), &window).await;
    let (mut writer, mut request) = post();
    request.body = "abc".into();
    let _answer = send(&client, request);
    peer.expect_headers(1).await;
    let soon = std::time::Duration::from_millis(50);
    let given_up = tokio::time::timeout(soon, writer.write("def".into(), false)).await;
    assert!(given_up.is_err());
    let writing = tokio::spawn(async move { writer.write("ghi".into(), true).await });
    let more = WindowUpdate {
        stream_id: Some(id(1)),
        increment: WindowIncrement::new(100).unwrap(),
    };
    let mut got = Vec::from(next_data(&mut peer).await.0);
    tokio::time::sleep(soon).await;
    peer.write(&[Frame::WindowUpdate(more)]).await;
    while got.len() < 9 {
        got.extend(next_data(&mut peer).await.0);
    }
    assert_eq!(got, b"abcdefghi");
    within(writing).await.unwrap().unwrap();
}
