use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use h2::RecvStream;
use h2::server::{self, SendResponse};
use tokio::io::DuplexStream;

use super::{chrome_like, chrome_like_json, spec};
use crate::{Client, Field, H2Spec, Request, connect};

pub(super) type HttpRequest = http::Request<RecvStream>;

pub(super) fn start<H, F>(spec: &H2Spec, builder: server::Builder, handler: H) -> Client
where
    H: Fn(HttpRequest, SendResponse<Bytes>) -> F + Clone + Send + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    let (client_io, server_io) = tokio::io::duplex(1 << 16);
    tokio::spawn(serve(server_io, builder, handler));
    let (client, driver) = connect(client_io, spec);
    tokio::spawn(driver);
    client
}

async fn serve<H, F>(io: DuplexStream, builder: server::Builder, handler: H)
where
    H: Fn(HttpRequest, SendResponse<Bytes>) -> F + Clone + Send + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    let mut connection = builder.handshake::<_, Bytes>(io).await.unwrap();
    while let Some(Ok((request, respond))) = connection.accept().await {
        tokio::spawn(handler(request, respond));
    }
}

pub(super) async fn read_body(request: HttpRequest) -> Vec<u8> {
    let mut body = request.into_body();
    let mut all = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        body.flow_control().release_capacity(chunk.len()).unwrap();
        all.extend_from_slice(&chunk);
    }
    all
}

pub(super) fn reply(respond: &mut SendResponse<Bytes>, body: Bytes) {
    let mut stream = respond
        .send_response(http::Response::new(()), false)
        .unwrap();
    stream.send_data(body, true).unwrap();
}

async fn echo(request: HttpRequest, mut respond: SendResponse<Bytes>) {
    let path = request.uri().path().to_owned();
    let size = read_body(request).await.len();
    reply(&mut respond, Bytes::from(format!("{path} {size}")));
}

async fn with_trailers(request: HttpRequest, mut respond: SendResponse<Bytes>) {
    let ordered =
        request.headers().get("x-first").is_some() && request.headers().get("x-second").is_some();
    let response = http::Response::builder()
        .header("x-ordered", ordered.to_string())
        .body(())
        .unwrap();
    let mut stream = respond.send_response(response, false).unwrap();
    stream
        .send_data(Bytes::from_static(b"hello world"), false)
        .unwrap();
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-checksum", http::HeaderValue::from_static("42"));
    stream.send_trailers(trailers).unwrap();
}

fn get(path: &str) -> Request {
    Request::new("GET", "https", "example.com", path.to_owned())
}

async fn send_text(client: &Client, request: Request) -> String {
    let mut response = client.send(request).await.unwrap();
    assert_eq!(response.status, 200);
    let body = response.body.read_all().await.unwrap();
    String::from_utf8(body.to_vec()).unwrap()
}

#[tokio::test]
async fn headers_body_and_trailers_round_trip() {
    let client = start(&chrome_like(), server::Builder::new(), with_trailers);
    let request = get("/").header("x-first", "1").header("x-second", "2");
    let mut response = client.send(request).await.unwrap();
    assert_eq!(response.headers, [Field::new("x-ordered", "true")]);
    assert_eq!(&response.body.read_all().await.unwrap()[..], b"hello world");
    assert_eq!(
        response.body.trailers().unwrap(),
        [Field::new("x-checksum", "42")]
    );
}

#[tokio::test]
async fn request_bodies_wait_for_the_peer_windows() {
    let client = start(&chrome_like(), server::Builder::new(), echo);
    let upload = get("/upload").with_body(vec![7; 1 << 20]);
    assert_eq!(send_text(&client, upload).await, "/upload 1048576");
}

#[tokio::test]
async fn a_zero_header_table_works_with_h2() {
    let mut json = chrome_like_json();
    json["settings"] = serde_json::json!([[1, 0], [2, 0], [4, 6_291_456], [6, 262_144]]);
    let client = start(&spec(json), server::Builder::new(), echo);
    for _ in 0..3 {
        assert_eq!(send_text(&client, get("/table")).await, "/table 0");
    }
}

async fn big_download(request: HttpRequest, mut respond: SendResponse<Bytes>) {
    drop(request);
    reply(&mut respond, Bytes::from(vec![1; 3 << 20]));
}

#[tokio::test]
async fn downloads_past_our_windows_send_window_updates() {
    let mut json = chrome_like_json();
    json["settings"] = serde_json::json!([[4, 65535]]);
    json["connection_window_increment"] = serde_json::Value::Null;
    let client = start(&spec(json), server::Builder::new(), big_download);
    let mut response = client.send(get("/big")).await.unwrap();
    let body = tokio::time::timeout(Duration::from_secs(20), response.body.read_all());
    assert_eq!(body.await.unwrap().unwrap().len(), 3 << 20);
}

#[derive(Clone, Default)]
struct InFlight {
    now: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
}

async fn slow(in_flight: InFlight, mut respond: SendResponse<Bytes>) {
    let now = in_flight.now.fetch_add(1, Ordering::SeqCst) + 1;
    in_flight.peak.fetch_max(now, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(20)).await;
    in_flight.now.fetch_sub(1, Ordering::SeqCst);
    reply(&mut respond, Bytes::from_static(b"done"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_queue_behind_the_peer_concurrency_limit() {
    let in_flight = InFlight::default();
    let mut limit = server::Builder::new();
    limit.max_concurrent_streams(2);
    let handler = {
        let in_flight = in_flight.clone();
        move |_request, respond| slow(in_flight.clone(), respond)
    };
    let client = start(&chrome_like(), limit, handler);
    assert_eq!(send_text(&client, get("/warm-up")).await, "done");
    let tasks: Vec<_> = (0..16)
        .map(|_| tokio::spawn(get_root(client.clone())))
        .collect();
    for task in tasks {
        assert_eq!(task.await.unwrap(), "done");
    }
    assert_eq!(in_flight.peak.load(Ordering::SeqCst), 2);
}

async fn get_root(client: Client) -> String {
    send_text(&client, get("/")).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_connection_serves_many_threads_at_once() {
    let client = start(&chrome_like(), server::Builder::new(), echo);
    let tasks: Vec<_> = (0..8)
        .map(|worker| tokio::spawn(many_requests(client.clone(), worker)))
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
}

async fn many_requests(client: Client, worker: usize) {
    for round in 0..50 {
        let path = format!("/{worker}/{round}");
        let body = vec![0; round * 100];
        let reply = send_text(&client, get(&path).with_body(body)).await;
        assert_eq!(reply, format!("{path} {}", round * 100));
    }
}
