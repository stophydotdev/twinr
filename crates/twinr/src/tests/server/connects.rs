use std::future::poll_fn;
use std::sync::Mutex;

use bytes::Bytes;
use h2::RecvStream;
use h2::server::SendResponse;
use tokio::sync::mpsc;

use super::Server;

/// An extended `CONNECT` a test answers itself.
pub(crate) type Connect = (http::Request<RecvStream>, SendResponse<Bytes>);

pub(super) struct Connects {
    pub(super) sent: mpsc::UnboundedSender<Connect>,
    received: Mutex<mpsc::UnboundedReceiver<Connect>>,
}

impl Connects {
    pub(super) fn new() -> Self {
        let (sent, received) = mpsc::unbounded_channel();
        let received = Mutex::new(received);
        Self { sent, received }
    }
}

impl Server {
    /// The next extended `CONNECT` a client sent.
    pub(crate) async fn connect(&self) -> Connect {
        let received = &self.shared.connects.received;
        let next = poll_fn(|cx| received.lock().unwrap().poll_recv(cx)).await;
        next.unwrap()
    }
}
