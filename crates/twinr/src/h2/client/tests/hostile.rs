mod blocks;
mod floods;
mod stalls;

use std::time::Duration;

use bytes::BytesMut;
use tokio::task::JoinHandle;

use super::peer::{Peer, block, data, headers, send, start};
use super::{chrome_like, get, within};
use crate::h2::frame::{ErrorCode, Frame};
use crate::h2::{Client, Error, H2Spec, Response};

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

/// A connection under `spec` whose first request, a GET of `/`, the peer saw on stream 1.
async fn requested(spec: &H2Spec) -> (Client, Peer, JoinHandle<Result<Response, Error>>) {
    let (client, mut peer) = start(spec, &[]).await;
    let request = send(&client, get("/"));
    peer.expect_headers(1).await;
    (client, peer, request)
}

/// A Chrome-like connection whose first request got a `200` head on stream 1, its body to come.
async fn responded() -> (Client, Peer, Response) {
    let (client, mut peer, request) = requested(&chrome_like()).await;
    peer.write(&[ok_head(1, false)]).await;
    let response = within(request).await.unwrap().unwrap();
    (client, peer, response)
}

/// Checks that the connection still serves a request, on `stream`.
async fn still_serves(client: &Client, peer: &mut Peer, stream: u32) {
    let after = send(client, get("/after"));
    peer.expect_headers(stream).await;
    peer.write(&[ok_head(stream, true)]).await;
    assert_eq!(within(after).await.unwrap().unwrap().status, 200);
}

const fn is_calm(error: &Error) -> bool {
    matches!(
        error,
        Error::Protocol {
            code: ErrorCode::ENHANCE_YOUR_CALM,
            ..
        }
    )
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
