use std::future::{Future, poll_fn};
use std::io::Write;
use std::task::Poll;
use std::time::Duration;

use flate2::write::DeflateEncoder;
use flate2::{Compress, Compression, FlushCompress};
use tokio::time::timeout;
use twinr_capture::websocket::ClientFrame;
use zlib_rs::{Inflate, InflateFlush};

use super::peer::{DEFLATE, Peer, frame};
use super::{failure, open};
use crate::{Closed, Message, WebSocketError};

const NORMAL: &[u8] = &[0x03, 0xe8];

/// `message` as a server compresses it on `stream`, without the four bytes every message ends in.
fn deflated(stream: &mut Compress, message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len() + 1024);
    stream
        .compress_vec(message, &mut out, FlushCompress::Sync)
        .unwrap();
    out.truncate(out.len() - 4);
    out
}

#[tokio::test]
async fn fragments_join_around_pings_and_pings_are_answered_in_order() {
    let (head, tail) = "snow ☃".as_bytes().split_at(6);
    let opening = [
        frame(0x01, head),
        frame(0x89, b"a"),
        frame(0x00, b""),
        frame(0x8a, b"unasked"),
        frame(0x89, b"b"),
        frame(0x80, tail),
        frame(0x82, &vec![7; 70_000]),
        frame(0x88, NORMAL),
    ];
    let peer = Peer::start("", opening.concat()).await;
    let mut socket = open(&peer).await;
    for expected in [Message::from("snow ☃"), vec![7; 70_000].into()] {
        assert_eq!(socket.receive().await.unwrap(), Some(expected));
    }
    assert_eq!(socket.receive().await.unwrap(), None);
    let sent = peer.frames().await;
    let sent: Vec<(u8, &[u8])> = sent.iter().map(|f| (f.first, &f.payload[..])).collect();
    assert_eq!(sent, [(0x8a, &b"a"[..]), (0x8a, b"b"), (0x88, NORMAL)]);
}

#[tokio::test]
async fn compressed_messages_share_a_window_and_a_final_block_does_not_end_the_stream() {
    let mut server = Compress::new(Compression::default(), false);
    let long = "the same words again and again ".repeat(50);
    let [first, second] = [(); 2].map(|()| deflated(&mut server, long.as_bytes()));
    assert!(second.len() < first.len(), "the window is shared");
    let (head, tail) = first.split_at(5);
    let mut ended = DeflateEncoder::new(Vec::new(), Compression::default());
    ended.write_all(b"final").unwrap();
    let ended = [ended.finish().unwrap(), vec![0]].concat();
    let opening = [
        frame(0x41, head),
        frame(0x80, tail),
        frame(0xc1, &second),
        frame(0x81, b"plain"),
        frame(0xc2, &ended),
    ];
    let peer = Peer::start(DEFLATE, opening.concat()).await;
    let mut socket = open(&peer).await;
    for expected in [
        Message::from(long.as_str()),
        long.as_str().into(),
        "plain".into(),
        b"final".to_vec().into(),
    ] {
        assert_eq!(socket.receive().await.unwrap(), Some(expected));
    }
}

#[tokio::test]
async fn what_is_sent_inflates_to_the_message_within_the_window_the_server_allows() {
    let long = noise();
    for (extra, shared, bits) in [
        ("", true, 15),
        ("; client_no_context_takeover", false, 15),
        ("; client_max_window_bits=9", true, 9),
        ("; client_max_window_bits=8", true, 8),
    ] {
        let sent = sent_under(extra, &long).await;
        let firsts: Vec<u8> = sent.iter().map(|frame| frame.first).collect();
        assert_eq!(firsts, [0xc1, 0xc1, 0xc1, 0x42, 0x80, 0x88], "{extra}");
        assert_eq!(sent[0].payload != sent[1].payload, shared, "{extra}");
        assert_eq!(sent[2].payload, [0]);
        let joined = [&sent[3].payload[..], &sent[4].payload].concat();
        let payloads = [&sent[0].payload[..], &sent[1].payload, &joined];
        let messages = [&b"hello hello"[..], b"hello hello", &long];
        assert_eq!(inflated(payloads, shared, bits), messages, "{extra}");
    }
}

/// The frames of three short messages and `long`, to a server that accepts compression with the
/// parameters in `extra`.
async fn sent_under(extra: &str, long: &[u8]) -> Vec<ClientFrame> {
    let extra = format!("Sec-WebSocket-Extensions: permessage-deflate{extra}\r\n");
    let peer = Peer::start(&extra, frame(0x88, NORMAL)).await;
    let mut socket = open(&peer).await;
    for text in ["hello hello", "hello hello", ""] {
        socket.send(text).await.unwrap();
    }
    socket.send(long.to_vec()).await.unwrap();
    assert_eq!(socket.receive().await.unwrap(), None);
    peer.frames().await
}

/// Bytes that compress only by referring 700 back, which a small window does not reach.
fn noise() -> Vec<u8> {
    let (mut seed, mut noise) = (1_u32, Vec::new());
    for at in 0..200_000 {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let fresh = seed.to_be_bytes()[0];
        let repeated = (at % 1_000 >= 700).then(|| noise[at - 700]);
        noise.push(repeated.unwrap_or(fresh));
    }
    noise
}

/// Each of `payloads` decompressed, in one window when it is `shared`.
fn inflated(payloads: [&[u8]; 3], shared: bool, bits: u8) -> [Vec<u8>; 3] {
    let mut window = Inflate::new(false, bits);
    payloads.map(|payload| {
        if !shared {
            window = Inflate::new(false, bits);
        }
        inflate(&mut window, payload)
    })
}

fn inflate(stream: &mut Inflate, payload: &[u8]) -> Vec<u8> {
    let whole = [payload, &[0, 0, 0xff, 0xff]].concat();
    let (mut out, before) = (vec![0; 300_000], stream.total_out());
    stream
        .decompress(&whole, &mut out, InflateFlush::SyncFlush)
        .unwrap();
    out.truncate(usize::try_from(stream.total_out() - before).unwrap());
    out
}

#[tokio::test]
async fn cancelled_calls_lose_and_repeat_nothing() {
    let opening = [frame(0x81, b"one"), frame(0x01, b"tw")].concat();
    let peer = Peer::start("", opening).await;
    let mut socket = open(&peer).await;
    assert_eq!(socket.receive().await.unwrap(), Some("one".into()));
    for _ in 0..3 {
        let waited = timeout(Duration::from_millis(5), socket.receive()).await;
        assert!(waited.is_err());
    }
    let large = vec![1; 10_000_000];
    let sending = timeout(Duration::ZERO, socket.send(large.clone())).await;
    assert!(sending.is_err(), "10 MB fit in the socket's buffer");
    socket.send("after").await.unwrap();
    drop(socket);
    let sent = peer.frames().await;
    let (after, pieces) = sent.split_last().unwrap();
    assert_eq!(after.payload, b"after");
    let joined: Vec<u8> = pieces.iter().flat_map(|f| f.payload.clone()).collect();
    assert_eq!(joined, large);
}

#[tokio::test]
async fn a_send_cancelled_behind_an_unsent_message_queues_nothing() {
    let peer = Peer::start("", "").await;
    let mut socket = open(&peer).await;
    let large = vec![1; 10_000_000];
    for _ in 0..3 {
        let mut sending = Box::pin(socket.send(large.clone()));
        let waits = poll_fn(|cx| Poll::Ready(sending.as_mut().poll(cx).is_pending())).await;
        assert!(waits, "10 MB fit in the socket's buffer");
    }
    socket.send("after").await.unwrap();
    drop(socket);
    let sent = peer.frames().await;
    let length: usize = sent.iter().map(|frame| frame.payload.len()).sum();
    assert_eq!(length, large.len() + b"after".len());
}

#[tokio::test]
async fn a_send_that_fails_leaves_what_the_server_said_to_be_received() {
    let opening = [frame(0x81, b"one"), frame(0x88, NORMAL)].concat();
    let peer = Peer::hanging_up(opening).await;
    let mut socket = open(&peer).await;
    let lost = failure(socket.send(vec![0; 10_000_000]).await);
    assert!(matches!(lost, WebSocketError::Lost(_)), "{lost:?}");
    assert_eq!(socket.receive().await.unwrap(), Some("one".into()));
    assert_eq!(socket.receive().await.unwrap(), None);
    assert_eq!(socket.closed().unwrap().code, 1000);
}

#[tokio::test]
async fn a_server_close_is_answered_and_ends_the_messages() {
    let closing = [&[0x0f, 0xa0][..], b"bye"].concat();
    let opening = [frame(0x88, &closing), frame(0x81, b"late")].concat();
    let peer = Peer::start("", opening).await;
    let mut socket = open(&peer).await;
    assert_eq!(socket.closed(), None);
    assert_eq!(socket.receive().await.unwrap(), None);
    assert_eq!(socket.receive().await.unwrap(), None);
    let (code, reason) = (4000, "bye".to_owned());
    assert_eq!(socket.closed(), Some(&Closed { code, reason }));
    assert!(socket.send("too late").await.is_err());
    let sent = peer.frames().await;
    assert_eq!((sent.len(), sent[0].first), (1, 0x88));
    assert_eq!(sent[0].payload, closing);
}
