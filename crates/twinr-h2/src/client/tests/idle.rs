use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep};

use super::peer::{Peer, block, data, headers, start};
use super::{chrome_like, get};
use crate::{Client, Error};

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
