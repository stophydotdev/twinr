use std::io::Write;

use flate2::Compression;
use flate2::write::DeflateEncoder;

use super::peer::{DEFLATE, Peer, frame};
use super::{PAGE, failure, open};
use crate::tests::chromium_session;
use crate::{Error, Roots, WebSocketError};

const LIMIT: usize = 100_000;

/// Each server frame Chrome 159 refuses, with the reason it closed with, as recorded from it.
#[tokio::test]
async fn broken_frames_fail_with_the_close_chrome_sends() {
    let generic = "WebSocket Protocol Error";
    let bit = "Invalid reserved bit";
    let unfinished = [frame(0x01, b"a"), frame(0x81, b"b")].concat();
    let recompressed = [frame(0x41, &[0xca]), frame(0xc0, &[0x48])].concat();
    for (extra, opening, reason) in [
        ("", frame(0x88, &[0x03, 0xed]), ""),
        ("", frame(0x88, &[0x03]), ""),
        (
            "",
            frame(0x88, &[3, 0xe8, 0xff]),
            "Invalid UTF-8 in Close frame",
        ),
        (
            "",
            frame(0x81, &[0xff, 0xfe]),
            "Invalid UTF-8 in text frame",
        ),
        ("", frame(0xa1, b"x"), bit),
        ("", frame(0xc1, b"x"), bit),
        ("", frame(0x83, b"x"), "Unknown opcode"),
        ("", frame(0x89, &[0; 126]), generic),
        ("", frame(0x09, b"x"), generic),
        ("", frame(0x80, b"x"), "Unexpected continuation"),
        ("", unfinished, "Previous data frame unfinished"),
        (
            "",
            vec![0x81, 0x81, 0, 0, 0, 0, 65],
            "Masked frame from server",
        ),
        ("", vec![0x81, 126, 0, 1, 65], generic),
        ("", vec![0x82, 127, 128, 0, 0, 0, 0, 0, 0, 0], generic),
        (DEFLATE, frame(0xc1, &[0xff, 0xff, 0xff]), generic),
        (DEFLATE, frame(0xc9, b"x"), bit),
        (DEFLATE, recompressed, generic),
    ] {
        let peer = Peer::start(extra, opening).await;
        let mut socket = open(&peer).await;
        let broken = failure(socket.receive().await);
        assert!(
            matches!(broken, WebSocketError::Protocol(why) if why == reason),
            "{broken:?}"
        );
        let ended = failure(socket.send("x").await);
        assert!(matches!(ended, WebSocketError::Closed), "{ended:?}");
        let sent = peer.frames().await;
        assert_eq!((sent.len(), sent[0].first), (1, 0x88), "{reason}");
        let told = [&[0x03, 0xea], reason.as_bytes()].concat();
        assert_eq!(sent[0].payload, told);
    }
}

#[tokio::test]
async fn a_message_past_the_limit_is_refused_by_its_header_its_sum_or_its_inflated_size() {
    let mut bomb = DeflateEncoder::new(Vec::new(), Compression::best());
    bomb.write_all(&vec![0; 50_000_000]).unwrap();
    let bomb = frame(0xc2, &bomb.finish().unwrap());
    assert!(bomb.len() < LIMIT);
    let announced = [&[0x82, 127][..], &(1_u64 << 40).to_be_bytes()].concat();
    let summed = [frame(0x02, &vec![0; LIMIT]), frame(0x80, b"x")].concat();
    for (extra, opening, codes) in [
        ("", announced, &[1009_u16][..]),
        ("", summed, &[1009]),
        (DEFLATE, bomb, &[1009]),
        ("", frame(0x82, &vec![0; LIMIT]), &[]),
    ] {
        let peer = Peer::start(extra, opening).await;
        let session = chromium_session(Roots::Chrome).max_body_size(LIMIT);
        let session = session.build().unwrap();
        let socket = session.websocket(&peer.url(), PAGE).connect().await;
        let received = socket.unwrap().receive().await;
        let refused = matches!(
            received,
            Err(Error::WebSocket(WebSocketError::TooLarge { limit: LIMIT }))
        );
        assert_eq!(
            (received.is_ok(), refused),
            (codes.is_empty(), !codes.is_empty())
        );
        let sent: Vec<u8> = peer
            .frames()
            .await
            .into_iter()
            .flat_map(|frame| frame.payload)
            .collect();
        let told: Vec<u8> = codes.iter().flat_map(|code| code.to_be_bytes()).collect();
        assert_eq!(sent, told);
    }
}

/// The peer reads nothing until it has written its message, so a `send` that did not read
/// meanwhile would wait for ever.
#[tokio::test]
async fn both_sides_sending_at_once_do_not_wait_on_each_other() {
    let flood = vec![1; 15_000_000];
    let peer = Peer::start("", frame(0x82, &flood)).await;
    let mut socket = open(&peer).await;
    socket.send(vec![2; 15_000_000]).await.unwrap();
    assert_eq!(socket.receive().await.unwrap(), Some(flood.into()));
}
