use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep};

use super::peer::{Peer, block, data, headers, start};
use super::{chrome_like, get};
use crate::h2::frame::{Data, Frame};
use crate::h2::{Client, Error};

const IDLE: Duration = Duration::from_millis(300);
const OK: (&str, &str) = (":status", "200");

type Read = (Option<Result<Bytes, Error>>, Instant);

/// A buffered GET whose body is read within [`IDLE`], answered with a head and no body yet:
/// what the read got and when it gave up or finished.
async fn answered() -> (Client, Peer, JoinHandle<Read>) {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let asking = client.clone();
    let read = tokio::spawn(async move {
        let mut response = asking.send_buffered(get("/"), usize::MAX).await.unwrap();
        let read = response.body.read_all_within(IDLE).await;
        (read, Instant::now())
    });
    peer.expect_headers(1).await;
    peer.write(&[headers(1, block(&[OK]), false)]).await;
    (client, peer, read)
}

#[tokio::test(start_paused = true)]
async fn a_body_trickling_in_frame_by_frame_is_read_whole() {
    let (_client, mut peer, read) = answered().await;
    for last in [false, false, false, false, false, true] {
        sleep(IDLE * 2 / 3).await;
        peer.write(&[data(1, vec![7; 5], last)]).await;
    }
    assert_eq!(read.await.unwrap().0.unwrap().unwrap(), vec![7; 30]);
}

#[tokio::test(start_paused = true)]
async fn one_frame_trickling_in_piece_by_piece_is_read_whole() {
    let (_client, mut peer, read) = answered().await;
    let mut wire = BytesMut::new();
    data(1, vec![7; 40], true).encode(&mut wire);
    let (header, payload) = wire.split_at(9);
    peer.write_raw(header).await;
    for piece in payload.chunks(5) {
        sleep(IDLE * 2 / 3).await;
        peer.write_raw(piece).await;
    }
    assert_eq!(read.await.unwrap().0.unwrap().unwrap(), vec![7; 40]);
}

#[tokio::test(start_paused = true)]
async fn a_stalled_body_gives_up_one_idle_after_its_last_byte_to_the_instant() {
    let (_client, mut peer, read) = answered().await;
    sleep(IDLE * 2 / 3).await;
    peer.write(&[data(1, vec![1; 3], false)]).await;
    let last = Instant::now();
    let (got, at) = read.await.unwrap();
    assert!(got.is_none(), "{got:?}");
    assert_eq!(at, last + IDLE);
}

/// Writes `pieces` one by one, `every` apart, and keeps the peer open.
async fn trickled(mut peer: Peer, pieces: Vec<Bytes>, every: Duration) -> Peer {
    for piece in pieces {
        sleep(every).await;
        peer.write_raw(&piece).await;
    }
    peer
}

/// `frame` as it goes on the wire, cut after its 9-byte header and then every 5 bytes.
fn pieces(frame: &Frame) -> Vec<Bytes> {
    let mut wire = BytesMut::new();
    frame.encode(&mut wire);
    let header = wire.split_to(9).freeze();
    let mut cut = vec![header];
    cut.extend(wire.chunks(5).map(Bytes::copy_from_slice));
    cut
}

#[tokio::test(start_paused = true)]
async fn a_second_frame_trickling_in_after_a_first_one_is_still_progress() {
    let (_client, mut peer, read) = answered().await;
    let (first, mut second) = (
        pieces(&data(1, vec![7; 40], false)),
        pieces(&data(1, vec![8; 20], true)),
    );
    peer.write_raw(&first[0]).await;
    for piece in &first[1..] {
        sleep(IDLE * 2 / 3).await;
        peer.write_raw(piece).await;
    }
    let header = second.remove(0);
    let opening = [header.as_ref(), second.remove(0).as_ref()].concat();
    for piece in std::iter::once(Bytes::from(opening)).chain(second) {
        sleep(IDLE * 2 / 3).await;
        peer.write_raw(&piece).await;
    }
    let body = read.await.unwrap().0.unwrap().unwrap();
    assert_eq!(body, [vec![7; 40], vec![8; 20]].concat());
}

#[tokio::test(start_paused = true)]
async fn padding_trickling_in_without_payload_is_not_progress() {
    let (_client, peer, read) = answered().await;
    let started = Instant::now();
    let padded = Frame::Data(Data {
        stream_id: super::peer::id(1),
        payload: Bytes::new(),
        end_stream: false,
        pad_len: Some(200),
    });
    let trickle = tokio::spawn(trickled(peer, pieces(&padded), IDLE / 3));
    let (got, at) = read.await.unwrap();
    assert!(got.is_none(), "{got:?}");
    assert_eq!(at, started + IDLE, "the padding never reset the idle timer");
    trickle.abort();
}

#[tokio::test(start_paused = true)]
async fn whole_frames_without_payload_are_not_progress() {
    for pad_len in [None, Some(9)] {
        let (_client, peer, read) = answered().await;
        let started = Instant::now();
        let empty = Frame::Data(Data {
            stream_id: super::peer::id(1),
            payload: Bytes::new(),
            end_stream: false,
            pad_len,
        });
        let empties = std::iter::repeat_n(pieces(&empty).concat().into(), 9);
        let trickle = tokio::spawn(trickled(peer, empties.collect(), IDLE / 3));
        let (got, at) = read.await.unwrap();
        assert!(got.is_none(), "{got:?}");
        assert_eq!(at, started + IDLE, "{pad_len:?}");
        trickle.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn a_body_already_whole_is_read_even_with_no_idle_time_left() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let asking = client.clone();
    let sent = tokio::spawn(async move { asking.send_buffered(get("/"), usize::MAX).await });
    peer.expect_headers(1).await;
    peer.write(&[headers(1, block(&[OK]), false), data(1, vec![9; 4], true)])
        .await;
    let mut response = sent.await.unwrap().unwrap();
    sleep(IDLE).await;
    let read = response.body.read_all_within(Duration::ZERO).await;
    assert_eq!(read.unwrap().unwrap(), vec![9; 4]);
}
