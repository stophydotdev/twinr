use bytes::Bytes;
use h2::RecvStream;
use h2::server::{self, SendResponse};
use serde_json::{Value, json};
use tokio::io::DuplexStream;

use super::peer::{block, data, headers, id, send};
use super::{chrome_like, get, spec, within};
use crate::h2::frame::{Frame, SettingId, WindowIncrement, WindowUpdate};
use crate::h2::{Client, H2Spec, connect};

fn start(spec: &H2Spec) -> Client {
    let (client_io, server_io) = tokio::io::duplex(1 << 16);
    tokio::spawn(serve(server_io));
    let (client, driver) = connect(client_io, spec);
    tokio::spawn(driver);
    client
}

async fn serve(io: DuplexStream) {
    let mut connection = server::handshake(io).await.unwrap();
    while let Some(Ok((request, respond))) = connection.accept().await {
        tokio::spawn(answer(request, respond));
    }
}

async fn answer(request: http::Request<RecvStream>, mut respond: SendResponse<Bytes>) {
    let path = request.uri().path().to_owned();
    let size = read_body(request).await;
    let body = if path == "/big" {
        vec![1; 3 << 20]
    } else {
        format!("{path} {size}").into_bytes()
    };
    reply(&mut respond, body);
}

async fn read_body(request: http::Request<RecvStream>) -> usize {
    let mut body = request.into_body();
    let mut size = 0;
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        body.flow_control().release_capacity(chunk.len()).unwrap();
        size += chunk.len();
    }
    size
}

fn reply(respond: &mut SendResponse<Bytes>, body: impl Into<Bytes>) {
    let head = http::Response::new(());
    let mut stream = respond.send_response(head, false).unwrap();
    stream.send_data(body.into(), true).unwrap();
}

async fn text(client: &Client, path: &str, upload: Vec<u8>) -> String {
    let mut response = within(client.send(get(path).with_body(upload)))
        .await
        .unwrap();
    assert_eq!(response.status, 200);
    let body = within(response.body.read_all()).await.unwrap();
    String::from_utf8(body.to_vec()).unwrap()
}

async fn many_requests(client: Client, worker: usize) {
    for round in 0..50 {
        let path = format!("/{worker}/{round}");
        let reply = text(&client, &path, vec![0; round * 100]).await;
        assert_eq!(reply, format!("{path} {}", round * 100));
    }
}

#[tokio::test]
async fn blocked_uploads_resume_independently_of_newer_streams() {
    let settings = [(SettingId::INITIAL_WINDOW_SIZE, 0)];
    let (client, mut peer) = super::peer::start(&chrome_like(), &settings).await;
    let first = send(&client, get("/first").with_body("one"));
    peer.expect_headers(1).await;
    let second = send(&client, get("/second").with_body("two"));
    peer.expect_headers(3).await;
    let empty = send(&client, get("/empty"));
    peer.expect_headers(5).await;
    let answer = |stream| headers(stream, block(&[(":status", "200")]), true);
    peer.write(&[answer(5)]).await;
    assert_eq!(within(empty).await.unwrap().unwrap().status, 200);
    for (stream, payload, pending) in [(3, "two", second), (1, "one", first)] {
        let credit = WindowUpdate {
            stream_id: Some(id(stream)),
            increment: WindowIncrement::new(3).unwrap(),
        };
        peer.write(&[Frame::WindowUpdate(credit)]).await;
        assert_eq!(peer.next().await, data(stream, payload, true));
        peer.write(&[answer(stream)]).await;
        assert_eq!(within(pending).await.unwrap().unwrap().status, 200);
    }
}

#[tokio::test]
async fn a_zero_header_table_and_small_windows_work_with_h2() {
    let spec = spec(|json| {
        json["settings"] = json!([[1, 0], [2, 0], [4, 65_535], [6, 262_144]]);
        json["connection_window_increment"] = Value::Null;
    });
    let client = start(&spec);
    for _ in 0..3 {
        assert_eq!(text(&client, "/table", Vec::new()).await, "/table 0");
    }
    let mut download = client.send(get("/big")).await.unwrap();
    assert_eq!(
        within(download.body.read_all()).await.unwrap().len(),
        3 << 20
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_connection_serves_many_threads_and_uploads_past_the_windows() {
    let client = start(&chrome_like());
    let upload = text(&client, "/upload", vec![7; 1 << 20]);
    let workers = (0..8).map(|worker| tokio::spawn(many_requests(client.clone(), worker)));
    let workers: Vec<_> = workers.collect();
    assert_eq!(upload.await, "/upload 1048576");
    for worker in workers {
        worker.await.unwrap();
    }
}
