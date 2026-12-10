mod blocks;
mod floods;
mod stalls;

use std::time::Duration;

use bytes::BytesMut;

use super::peer::{block, data, headers, send, start};
use super::{chrome_like, get, within};
use crate::frame::Frame;

/// Twice the 1 MiB of unsent output at which the driver stops reading.
const HELD_BOUND: usize = 2 << 20;

/// How long a hostile request may run before its caller gives up on it.
const DEADLINE: Duration = Duration::from_secs(30);

fn repeated(frames: &[Frame], times: usize) -> BytesMut {
    let mut once = BytesMut::new();
    for frame in frames {
        frame.encode(&mut once);
    }
    let mut out = BytesMut::with_capacity(once.len() * times);
    for _ in 0..times {
        out.extend_from_slice(&once);
    }
    out
}

fn ok_head(stream: u32, end_stream: bool) -> Frame {
    headers(stream, block(&[(":status", "200")]), end_stream)
}

/// Runs `attack` beside a second connection whose requests must all succeed meanwhile.
async fn beside_healthy(attack: impl Future<Output = ()>) {
    tokio::join!(attack, healthy());
}

async fn healthy() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    for stream in [1, 3, 5] {
        let request = send(&client, get("/healthy"));
        peer.expect_headers(stream).await;
        peer.write(&[ok_head(stream, false), data(stream, "healthy", true)])
            .await;
        let mut response = within(request).await.unwrap().unwrap();
        assert_eq!(within(response.body.read_all()).await.unwrap(), "healthy");
        tokio::task::yield_now().await;
    }
}
