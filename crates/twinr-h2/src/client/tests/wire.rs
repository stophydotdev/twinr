use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use super::peer::send;
use super::{chrome_like, spec, within};
use crate::{Error, H2Spec, Request, connect, hex};

const OPENING: &str = "505249202a20485454502f322e300d0a0d0a534d0d0a0d0a
    000018 04 00 00000000  0001 00010000  0002 00000000  0004 00600000  0006 00040000
    000004 08 00 00000000  00ef0001";

async fn expect(server: &mut DuplexStream, expected: &str) {
    let expected = hex(expected);
    let mut actual = vec![0; expected.len()];
    within(server.read_exact(&mut actual)).await.unwrap();
    assert_eq!(format!("{actual:02x?}"), format!("{expected:02x?}"));
}

async fn send_hex(server: &mut DuplexStream, frames: &str) {
    server.write_all(&hex(frames)).await.unwrap();
}

fn idle_connect(spec: &H2Spec) -> (crate::Client, crate::Driver<DuplexStream>, DuplexStream) {
    let (client_io, server) = tokio::io::duplex(1 << 16);
    let (client, driver) = connect(client_io, spec);
    (client, driver, server)
}

#[tokio::test]
async fn chrome_like_connection_is_byte_exact() {
    let (client, driver, mut server) = idle_connect(&chrome_like());
    send_hex(&mut server, "000000 04 00 00000000").await;
    let page =
        Request::new("GET", "https", "www.example.com", "/").header("custom-key", "custom-value");
    let first = send(&client, page.clone());
    tokio::task::yield_now().await;
    tokio::spawn(driver);
    expect(&mut server, OPENING).await;
    let request = "00002a 01 25 00000001  80000000 ff
        82  41 8c f1 e3 c2 e5 f2 3a 6b a0 ab 90 f4 ff  87  84
        40 88 25 a8 49 e9 5b a9 7d 7f  89 25 a8 49 e9 5b b8 e8 b4 bf";
    expect(&mut server, request).await;
    expect(&mut server, "000000 04 01 00000000").await;

    send_hex(&mut server, "000008 06 00 00000000 0102030405060708").await;
    expect(&mut server, "000008 06 01 00000000 0102030405060708").await;
    let second = send(&client, page);
    expect(
        &mut server,
        "00000a 01 25 00000003  80000001 ff  82 bf 87 84 be",
    )
    .await;

    send_hex(
        &mut server,
        "000001 01 04 00000001 88  000002 00 01 00000001 6869",
    )
    .await;
    let mut response = within(first).await.unwrap().unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(&response.body.read_all().await.unwrap()[..], b"hi");
    send_hex(&mut server, "000004 03 00 00000003 00000007").await;
    assert!(matches!(within(second).await.unwrap(), Err(Error::Refused)));

    drop((client, response));
    let mut rest = Vec::new();
    within(server.read_to_end(&mut rest)).await.unwrap();
    assert!(rest.is_empty(), "unexpected trailing bytes {rest:02x?}");
}

#[tokio::test]
async fn firefox_like_priority_frames_and_pseudo_order() {
    let spec = spec(|json| {
        json["priority_frames"] = json!([
            { "stream_id": 3, "priority": { "exclusive": false, "dependency": null, "weight": 201 } },
            { "stream_id": 13, "priority": { "exclusive": false, "dependency": 3, "weight": 241 } }
        ]);
        json["headers_priority"] =
            json!({ "exclusive": false, "dependency": { "stream": 13 }, "weight": 42 });
        json["pseudo_order"] = json!([":method", ":path", ":authority", ":scheme"]);
    });
    let (client, driver, mut server) = idle_connect(&spec);
    tokio::spawn(driver);
    let pending = send(
        &client,
        Request::new("GET", "https", "www.example.com", "/"),
    );
    expect(&mut server, OPENING).await;
    expect(&mut server, "000005 02 00 00000003  00000000 c8").await;
    expect(&mut server, "000005 02 00 0000000d  00000003 f0").await;
    let request = "000016 01 25 0000000f  0000000d 29
        82 84 41 8c f1 e3 c2 e5 f2 3a 6b a0 ab 90 f4 ff 87";
    expect(&mut server, request).await;
    drop(server);
    assert!(within(pending).await.unwrap().is_err());
}

/// The priority block of the next frame, a request's HEADERS.
async fn priority(server: &mut DuplexStream) -> String {
    let mut head = [0; 9];
    within(server.read_exact(&mut head)).await.unwrap();
    let mut payload = vec![0; usize::from(head[1]) << 8 | usize::from(head[2])];
    within(server.read_exact(&mut payload)).await.unwrap();
    let block = payload[..5]
        .iter()
        .fold(0_u64, |block, byte| block << 8 | u64::from(*byte));
    format!("{block:010x}")
}

/// The parents and weights Chromium 159's net log showed for a page's scripts and fetches: a
/// script tag, two async ones, then, with the first answered, two fetches and an async script.
#[tokio::test]
async fn a_request_depends_on_the_last_open_stream_at_least_as_heavy() {
    let (client, driver, mut server) = idle_connect(&chrome_like());
    tokio::spawn(driver);
    send_hex(&mut server, "000000 04 00 00000000").await;
    expect(&mut server, OPENING).await;
    expect(&mut server, "000000 04 01 00000000").await;
    let request = |weight: u16| {
        let mut request = Request::new("GET", "https", "a", "/");
        request.weight = Some(weight.try_into().unwrap());
        request
    };
    let script = send(&client, request(220));
    assert_eq!(priority(&mut server).await, "80000000db");
    let mut open = Vec::new();
    for (weight, expected) in [(147, "8000000192"), (147, "8000000392")] {
        open.push(send(&client, request(weight)));
        assert_eq!(priority(&mut server).await, expected);
    }
    send_hex(&mut server, "000001 01 05 00000001 88").await;
    within(script).await.unwrap().unwrap();
    for (weight, expected) in [
        (220, "80000000db"),
        (220, "80000007db"),
        (147, "8000000592"),
    ] {
        open.push(send(&client, request(weight)));
        assert_eq!(priority(&mut server).await, expected);
    }
}
