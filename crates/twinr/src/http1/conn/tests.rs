use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

use super::Conn;
use crate::http1::Http1Error;
use crate::http1::body::Park;

type Parked = Arc<Mutex<Option<Conn>>>;

fn parking() -> (Park, Parked) {
    let parked = Parked::default();
    let into = Arc::clone(&parked);
    (
        Box::new(move |conn| *into.lock().unwrap() = Some(conn)),
        parked,
    )
}

/// Sends a request, `answer` coming back, the server closing after it when `close`; reads the
/// body, which must be `ok`, and tells whether the connection was parked.
async fn parked_after(answer: &'static [u8], close: bool) -> bool {
    let (ours, mut server) = duplex(1 << 16);
    let request = b"GET / HTTP/1.1\r\nHost: h1.test\r\n\r\n";
    let serving = async {
        let mut seen = vec![0; request.len()];
        server.read_exact(&mut seen).await.unwrap();
        assert_eq!(seen, request);
        server.write_all(answer).await.unwrap();
        if close {
            server.shutdown().await.unwrap();
        }
    };
    let (park, parked) = parking();
    let exchange = Conn::new(ours).exchange(park, request, false);
    let (exchanged, ()) = tokio::join!(exchange, serving);
    let (head, mut body) = exchanged.unwrap();
    assert_eq!(head.status, 200);
    let mut read = Vec::new();
    while let Some(chunk) = body.chunk().await {
        read.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(read, b"ok");
    parked.lock().unwrap().is_some()
}

#[tokio::test]
async fn informational_heads_pass_and_a_finished_body_parks_the_connection() {
    let answer = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n";
    assert!(parked_after(answer, false).await);
}

#[tokio::test]
async fn a_connection_that_closes_frames_by_close_or_is_http10_is_not_parked() {
    for (answer, close) in [
        (
            &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"[..],
            false,
        ),
        (b"HTTP/1.1 200 OK\r\n\r\nok", true),
        (b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok", false),
    ] {
        assert!(!parked_after(answer, close).await);
    }
}

#[tokio::test]
async fn an_empty_body_parks_the_connection_before_it_is_read() {
    let (ours, mut server) = duplex(1 << 16);
    server
        .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
        .await
        .unwrap();
    let (park, parked) = parking();
    let (head, _unread) = Conn::new(ours)
        .exchange(park, b"GET /", false)
        .await
        .unwrap();
    assert_eq!(head.status, 204);
    assert!(parked.lock().unwrap().is_some());
}

/// Reads a five-byte request, answers `answer` and closes.
async fn read_then_answer(mut server: DuplexStream, answer: &[u8]) {
    let mut request = [0; 5];
    server.read_exact(&mut request).await.unwrap();
    server.write_all(answer).await.unwrap();
}

#[tokio::test]
async fn failing_before_any_response_byte_is_lost_and_after_is_not() {
    for (answer, lost) in [(&b""[..], true), (b"HTTP/1.1 2", false)] {
        let (ours, server) = duplex(1 << 16);
        let exchange = Conn::new(ours).exchange(parking().0, b"GET /", false);
        let (exchanged, ()) = tokio::join!(exchange, read_then_answer(server, answer));
        let failed = exchanged.map(|_| ()).unwrap_err();
        let is_lost = matches!(failed, Http1Error::Lost(_));
        assert_eq!(is_lost, lost, "{failed:?}");
    }
}

#[tokio::test]
async fn switching_protocols_is_refused() {
    let (ours, mut server) = duplex(1 << 16);
    let upgrade = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n";
    server.write_all(upgrade).await.unwrap();
    let exchanged = Conn::new(ours).exchange(parking().0, b"GET /", false).await;
    assert!(matches!(exchanged, Err(Http1Error::Malformed(_))));
}

#[tokio::test]
async fn an_idle_connection_the_server_closed_is_not_reusable() {
    let (ours, server) = duplex(64);
    let mut conn = Conn::new(ours);
    assert!(conn.is_reusable());
    drop(server);
    assert!(!conn.is_reusable());
}
