use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use super::{chrome_like, chrome_like_json, hex, spec};
use crate::frame::PREFACE;
use crate::{Error, H2Spec, Request, Response, connect};

async fn expect(server: &mut DuplexStream, expected: &str) {
    let expected = hex(expected);
    let mut actual = vec![0; expected.len()];
    server.read_exact(&mut actual).await.unwrap();
    assert_eq!(format!("{actual:02x?}"), format!("{expected:02x?}"));
}

async fn send(server: &mut DuplexStream, frames: &str) {
    server.write_all(&hex(frames)).await.unwrap();
}

fn start(spec: &H2Spec) -> (crate::Client, DuplexStream) {
    let (client_io, server) = tokio::io::duplex(1 << 16);
    let (client, driver) = connect(client_io, spec);
    tokio::spawn(driver);
    (client, server)
}

fn request(
    client: &crate::Client,
    request: Request,
) -> tokio::task::JoinHandle<Result<Response, Error>> {
    let client = client.clone();
    tokio::spawn(async move { client.send(request).await })
}

const CHROME_SETTINGS: &str =
    "000018 04 00 00000000  0001 00010000  0002 00000000  0004 00600000  0006 00040000";
const CHROME_WINDOW_UPDATE: &str = "000004 08 00 00000000  00ef0001";

#[tokio::test]
async fn chrome_like_connection_is_byte_exact() {
    let (client, mut server) = start(&chrome_like());
    let page =
        Request::new("GET", "https", "www.example.com", "/").header("custom-key", "custom-value");
    let first = request(&client, page.clone());
    let mut preface = [0; 24];
    server.read_exact(&mut preface).await.unwrap();
    assert_eq!(&preface, PREFACE);
    expect(&mut server, CHROME_SETTINGS).await;
    expect(&mut server, CHROME_WINDOW_UPDATE).await;
    expect(
        &mut server,
        "00002a 01 25 00000001  80000000 ff
         82  41 8c f1 e3 c2 e5 f2 3a 6b a0 ab 90 f4 ff  87  84
         40 88 25 a8 49 e9 5b a9 7d 7f  89 25 a8 49 e9 5b b8 e8 b4 bf",
    )
    .await;

    send(
        &mut server,
        "000000 04 00 00000000  000008 06 00 00000000 0102030405060708",
    )
    .await;
    expect(
        &mut server,
        "000000 04 01 00000000  000008 06 01 00000000 0102030405060708",
    )
    .await;

    let second = request(&client, page);
    expect(
        &mut server,
        "00000a 01 25 00000003  80000001 ff  82 bf 87 84 be",
    )
    .await;

    send(
        &mut server,
        "000001 01 04 00000001 88  000002 00 01 00000001 6869",
    )
    .await;
    let mut response = first.await.unwrap().unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(&response.body.read_all().await.unwrap()[..], b"hi");

    send(&mut server, "000004 03 00 00000003 00000007").await;
    assert!(matches!(second.await.unwrap(), Err(Error::Refused)));

    drop((client, response));
    let mut rest = Vec::new();
    server.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty(), "unexpected trailing bytes {rest:02x?}");
}

#[tokio::test]
async fn a_request_sent_before_the_driver_runs_goes_out_before_any_settings_ack() {
    let (client_io, mut server) = tokio::io::duplex(1 << 16);
    let (client, driver) = connect(client_io, &chrome_like());
    send(&mut server, "000000 04 00 00000000").await;
    let _pending = request(&client, Request::new("GET", "https", "a.example", "/"));
    tokio::task::yield_now().await;
    tokio::spawn(driver);
    let mut preface = [0; 24];
    server.read_exact(&mut preface).await.unwrap();
    expect(&mut server, CHROME_SETTINGS).await;
    expect(&mut server, CHROME_WINDOW_UPDATE).await;
    let mut head = [0; 9];
    server.read_exact(&mut head).await.unwrap();
    assert_eq!(
        head[3], 0x01,
        "expected HEADERS, got frame head {head:02x?}"
    );
}

#[tokio::test]
async fn firefox_like_priority_frames_and_pseudo_order() {
    let mut json = chrome_like_json();
    json["priority_frames"] = serde_json::json!([
        { "stream_id": 3, "priority": { "exclusive": false, "dependency": null, "weight": 201 } },
        { "stream_id": 13, "priority": { "exclusive": false, "dependency": 3, "weight": 241 } }
    ]);
    json["headers_priority"] =
        serde_json::json!({ "exclusive": false, "dependency": { "stream": 13 }, "weight": 42 });
    json["pseudo_order"] = serde_json::json!([":method", ":path", ":authority", ":scheme"]);
    let (client, mut server) = start(&spec(json));
    let pending = request(
        &client,
        Request::new("GET", "https", "www.example.com", "/"),
    );
    let mut preface = [0; 24];
    server.read_exact(&mut preface).await.unwrap();
    expect(&mut server, CHROME_SETTINGS).await;
    expect(&mut server, CHROME_WINDOW_UPDATE).await;
    expect(&mut server, "000005 02 00 00000003  00000000 c8").await;
    expect(&mut server, "000005 02 00 0000000d  00000003 f0").await;
    expect(
        &mut server,
        "000016 01 25 0000000f  0000000d 29  82 84 41 8c f1 e3 c2 e5 f2 3a 6b a0 ab 90 f4 ff 87",
    )
    .await;
    drop(server);
    assert!(pending.await.unwrap().is_err());
}
