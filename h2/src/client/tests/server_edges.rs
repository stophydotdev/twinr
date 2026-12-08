use std::future::poll_fn;
use std::time::Duration;

use bytes::Bytes;
use h2::server::{self, SendResponse};
use tokio::io::DuplexStream;
use tokio::sync::oneshot;

use super::chrome_like;
use super::server::{HttpRequest, reply, start};
use crate::frame::ErrorCode;
use crate::{Error, Request, connect};

fn get(path: &str) -> Request {
    Request::new("GET", "https", "example.com", path.to_owned())
}

async fn big_headers(request: HttpRequest, mut respond: SendResponse<Bytes>) {
    let received = request
        .headers()
        .get("x-big")
        .map_or(0, http::HeaderValue::len);
    let digits: String = (0..60_000_u32)
        .filter_map(|index| char::from_digit(index % 10, 10))
        .collect();
    let response = http::Response::builder()
        .header("x-big", digits)
        .header("x-received", received.to_string())
        .body(())
        .unwrap();
    respond.send_response(response, true).unwrap();
}

#[tokio::test]
async fn long_field_blocks_use_continuation_both_ways() {
    let client = start(&chrome_like(), server::Builder::new(), big_headers);
    let value: String = (0..60_000_u32)
        .filter_map(|index| char::from_digit(10 + index % 26, 36))
        .collect();
    let response = client.send(get("/").header("x-big", value)).await.unwrap();
    let field = |name: &str| {
        response
            .headers
            .iter()
            .find(|field| field.name == name)
            .unwrap()
            .value
            .clone()
    };
    assert_eq!(field("x-received"), "60000");
    assert_eq!(field("x-big").len(), 60_000);
}

async fn refuse_with_reset(request: HttpRequest, mut respond: SendResponse<Bytes>) {
    drop(request);
    respond.send_reset(h2::Reason::INTERNAL_ERROR);
}

#[tokio::test]
async fn peer_resets_reach_the_request() {
    let client = start(&chrome_like(), server::Builder::new(), refuse_with_reset);
    let error = client.send(get("/")).await.unwrap_err();
    assert!(
        matches!(error, Error::Reset(ErrorCode::INTERNAL_ERROR)),
        "{error:?}"
    );
}

async fn endless(
    request: HttpRequest,
    mut respond: SendResponse<Bytes>,
    reset: oneshot::Sender<h2::Reason>,
) {
    drop(request);
    let mut stream = respond
        .send_response(http::Response::new(()), false)
        .unwrap();
    while stream
        .send_data(Bytes::from(vec![0; 16_384]), false)
        .is_ok()
    {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let reason = poll_fn(|cx| stream.poll_reset(cx)).await.unwrap();
    reset.send(reason).unwrap();
}

#[tokio::test]
async fn dropping_an_unfinished_body_cancels_the_stream() {
    let (reset_tx, reset_rx) = oneshot::channel();
    let reset_tx = std::sync::Arc::new(std::sync::Mutex::new(Some(reset_tx)));
    let handler = move |request, respond| {
        let reset = reset_tx.lock().unwrap().take().unwrap();
        endless(request, respond, reset)
    };
    let client = start(&chrome_like(), server::Builder::new(), handler);
    let mut response = client.send(get("/stream")).await.unwrap();
    assert!(response.body.chunk().await.unwrap().is_ok());
    drop(response);
    let reason = tokio::time::timeout(Duration::from_secs(5), reset_rx).await;
    assert_eq!(reason.unwrap().unwrap(), h2::Reason::CANCEL);
}

async fn answer_once_then_go_away(io: DuplexStream) {
    let mut connection = server::handshake(io).await.unwrap();
    let (_request, mut respond) = connection.accept().await.unwrap().unwrap();
    reply(&mut respond, Bytes::from_static(b"last"));
    connection.graceful_shutdown();
    drain(connection).await;
}

async fn drain(mut connection: server::Connection<DuplexStream, Bytes>) {
    while let Some(Ok(_)) = connection.accept().await {}
}

#[tokio::test]
async fn goaway_refuses_new_requests() {
    let (client_io, server_io) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(answer_once_then_go_away(server_io));
    let (client, driver) = connect(client_io, &chrome_like());
    let driver = tokio::spawn(driver);
    let mut response = client.send(get("/")).await.unwrap();
    assert_eq!(&response.body.read_all().await.unwrap()[..], b"last");
    drop(response);
    tokio::time::timeout(Duration::from_secs(5), driver)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(!client.is_open());
    assert!(matches!(client.send(get("/")).await, Err(Error::Refused)));
    server.await.unwrap();
}

#[tokio::test]
async fn pings_are_answered() {
    let (client_io, server_io) = tokio::io::duplex(1 << 16);
    let (_client, driver) = connect(client_io, &chrome_like());
    tokio::spawn(driver);
    let mut connection = server::handshake(server_io).await.unwrap();
    let mut ping_pong = connection.ping_pong().unwrap();
    tokio::spawn(drain(connection));
    let pong = tokio::time::timeout(Duration::from_secs(5), ping_pong.ping(h2::Ping::opaque()));
    pong.await.unwrap().unwrap();
}

#[tokio::test]
async fn invalid_requests_are_rejected_before_sending() {
    let (client_io, _server_io) = tokio::io::duplex(1 << 16);
    let (client, _driver) = connect(client_io, &chrome_like());
    for request in [
        get("/").header("Content-Type", "text/html"),
        get("/").header("connection", "keep-alive"),
        get("/").header("te", "gzip"),
        get("/").header("x-a", "line\r\nbreak"),
        get("/").header("x-a", " padded"),
        get(""),
    ] {
        let error = client.send(request).await.unwrap_err();
        assert!(matches!(error, Error::InvalidRequest(_)), "{error:?}");
    }
}
