use std::time::Duration;

use tokio::time::{Instant, timeout};

use super::peer::{DEFLATE, Peer, frame};
use super::{failure, open};
use crate::{Closed, WebSocketError};

#[tokio::test]
async fn closing_drops_late_messages_and_returns_the_servers_answer() {
    let opening = [frame(0x81, b"late"), frame(0x88, &[0x03, 0xe9])].concat();
    let peer = Peer::start("", opening).await;
    let closed = open(&peer).await.close(3001, "done").await.unwrap();
    let reason = String::new();
    assert_eq!(closed, Closed { code: 1001, reason });
    let sent = peer.frames().await;
    assert_eq!((sent.len(), sent[0].first), (1, 0x88));
    let told = [&3001_u16.to_be_bytes()[..], b"done"].concat();
    assert_eq!(sent[0].payload, told);

    let broken = [frame(0xc1, &[0xff; 3]), frame(0x88, b"")].concat();
    let inflated = Peer::start(DEFLATE, broken).await;
    let uninflated = open(&inflated).await.close(1000, "").await.unwrap();
    assert_eq!(uninflated.code, 1005);

    let silent = Peer::start("", frame(0x88, b"")).await;
    let uncoded = open(&silent).await.close(1005, "").await.unwrap();
    assert_eq!(uncoded.code, 1005);
    assert_eq!(silent.frames().await[0].payload, b"");
}

#[tokio::test]
async fn a_page_may_close_only_with_its_own_codes_and_a_short_reason() {
    let long = "x".repeat(124);
    let given = [
        (1001, ""),
        (2999, ""),
        (5000, ""),
        (1005, "x"),
        (1000, &long),
    ];
    for (code, reason) in given {
        let peer = Peer::start("", "").await;
        let refused = failure(open(&peer).await.close(code, reason).await);
        assert!(matches!(refused, WebSocketError::InvalidClose(told) if told == code));
    }
}

#[tokio::test]
async fn a_server_that_never_finishes_closing_is_given_up_on() {
    let silent = Peer::start("", "").await;
    let socket = open(&silent).await;
    let lingering = Peer::start("", frame(0x88, b"")).await;
    let mut answered = open(&lingering).await;
    tokio::time::pause();
    let started = Instant::now();
    let failed = failure(socket.close(1000, "").await);
    assert!(matches!(failed, WebSocketError::CloseTimeout), "{failed:?}");
    assert_eq!(started.elapsed().as_secs(), 10);
    assert_eq!(answered.receive().await.unwrap(), None);
    assert_eq!(started.elapsed().as_secs(), 12);
}

#[tokio::test]
async fn a_receive_cancelled_while_closing_is_finished_by_the_next() {
    let lingering = Peer::start("", frame(0x88, b"")).await;
    let mut socket = open(&lingering).await;
    tokio::time::pause();
    let started = Instant::now();
    let cancelled = timeout(Duration::from_secs(1), socket.receive()).await;
    assert!(cancelled.is_err());
    for _ in 0..2 {
        assert_eq!(socket.receive().await.unwrap(), None);
        assert_eq!(started.elapsed().as_secs(), 3);
    }
    let sent = lingering.frames().await;
    assert_eq!((sent.len(), sent[0].first), (1, 0x88));
}

#[tokio::test]
async fn a_connection_that_ends_without_a_close_frame_is_lost() {
    let peer = Peer::hanging_up(Vec::new()).await;
    let mut socket = open(&peer).await;
    let lost = failure(socket.receive().await);
    assert!(matches!(lost, WebSocketError::Lost(_)), "{lost:?}");
    let ended = failure(socket.receive().await);
    assert!(matches!(ended, WebSocketError::Closed), "{ended:?}");
}
