use std::future::pending;
use std::sync::{Arc, Mutex};

use boring::base64::encode_block;
use boring::sha::sha1;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use twinr_capture::websocket::{ClientFrame, frames};

pub(super) const DEFLATE: &str = "Sec-WebSocket-Extensions: permessage-deflate\r\n";

/// A server of one plain TCP connection. It answers the handshake with `101` and `extra` header
/// lines, writes `opening` at once, and keeps every byte the client sends after its handshake
/// until the client closes; it never closes first. It writes and reads in turn, never at once.
pub(super) struct Peer {
    pub(super) port: u16,
    head: Arc<Mutex<String>>,
    received: JoinHandle<Vec<u8>>,
}

/// What a [`Peer`] does once it has written its opening.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Then {
    Read,
    HangUp,
}

impl Peer {
    pub(super) async fn start(extra: &str, opening: impl Into<Vec<u8>>) -> Self {
        Self::serve(switched(extra), opening.into(), Then::Read).await
    }

    /// Ends its side of the connection after `opening` and never reads.
    pub(super) async fn hanging_up(opening: Vec<u8>) -> Self {
        Self::serve(switched(""), opening, Then::HangUp).await
    }

    /// Answers with the head `answer` makes of the client's key.
    pub(super) async fn answering(answer: impl FnOnce(&str) -> String + Send + 'static) -> Self {
        Self::serve(answer, Vec::new(), Then::Read).await
    }

    async fn serve(
        answer: impl FnOnce(&str) -> String + Send + 'static,
        opening: Vec<u8>,
        then: Then,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let head = Arc::new(Mutex::new(String::new()));
        let seen = Arc::clone(&head);
        let received = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let request = read_head(&mut tcp).await;
            let key = request.split("Sec-WebSocket-Key: ").nth(1).unwrap();
            let answer = answer(key.split("\r\n").next().unwrap());
            *seen.lock().unwrap() = request;
            tcp.write_all(answer.as_bytes()).await.ok();
            tcp.write_all(&opening).await.ok();
            finish(tcp, then).await
        });
        Self {
            port,
            head,
            received,
        }
    }

    pub(super) fn url(&self) -> String {
        format!("ws://localhost:{}/socket", self.port)
    }

    /// The handshake the client sent.
    pub(super) fn head(&self) -> String {
        self.head.lock().unwrap().clone()
    }

    /// Every frame the client sent, once it has closed.
    pub(super) async fn frames(self) -> Vec<ClientFrame> {
        frames(&self.received.await.unwrap()).unwrap()
    }
}

fn switched(extra: &str) -> impl FnOnce(&str) -> String + Send + use<> {
    let extra = extra.to_owned();
    move |key| {
        let accept = accept(key);
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n{extra}\r\n"
        )
    }
}

pub(super) fn accept(key: &str) -> String {
    let suffix = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    encode_block(&sha1(format!("{key}{suffix}").as_bytes()))
}

/// What the client sends from here on.
async fn finish(mut tcp: TcpStream, then: Then) -> Vec<u8> {
    if then == Then::HangUp {
        tcp.shutdown().await.ok();
        pending::<()>().await;
    }
    let mut received = Vec::new();
    tcp.read_to_end(&mut received).await.ok();
    received
}

async fn read_head(tcp: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(tcp.read_u8().await.unwrap());
    }
    String::from_utf8(head).unwrap()
}

/// A server's frame: its `first` byte, then `payload` after the shortest length that holds it.
pub(super) fn frame(first: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![first];
    match u16::try_from(payload.len()) {
        Ok(short @ ..=125) => frame.push(short.to_be_bytes()[1]),
        Ok(length) => {
            frame.push(126);
            frame.extend(length.to_be_bytes());
        }
        Err(_) => {
            frame.push(127);
            frame.extend(u64::try_from(payload.len()).unwrap().to_be_bytes());
        }
    }
    frame.extend_from_slice(payload);
    frame
}
