mod closing;
mod extended;
mod handshake;
mod hostile;
mod messages;
mod peer;
mod proxied;
mod tab;

use crate::{Error, Session, WebSocket, WebSocketError};
use peer::Peer;

const PAGE: &str = "http://localhost/";

/// A session that may dial this machine.
fn session() -> Session {
    super::chromium_session(crate::Roots::Chrome)
        .build()
        .unwrap()
}

async fn open(peer: &Peer) -> WebSocket {
    let socket = session().websocket(&peer.url(), PAGE).connect().await;
    socket.unwrap()
}

#[track_caller]
fn failure<T: std::fmt::Debug>(result: Result<T, Error>) -> WebSocketError {
    match result {
        Err(Error::WebSocket(error)) => error,
        other => panic!("{other:?}"),
    }
}
