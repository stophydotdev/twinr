//! The client against the `h2` crate's server.

use bytes::Bytes;
use h2::RecvStream;
use h2::server::{self, SendResponse};
use serde_json::{Value, json};
use tokio::io::DuplexStream;

use super::{chrome_like, get, spec, within};
use crate::{Client, H2Spec, connect};

/// Connects a client following `spec` to an `h2` server.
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

/// `/big` sends 3 MiB; any other path answers with itself and the size of the body it got.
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
