use std::future::poll_fn;
use std::num::NonZeroU32;
use std::sync::atomic::Ordering;

use bytes::{Bytes, BytesMut};
use tokio::task::JoinHandle;

use super::peer::{Peer, block, data, headers, id, reset, send, start};
use super::{chrome_like, get, within};
use crate::frame::{ErrorCode, Frame, GoAway, Setting, SettingId, WindowUpdate};
use crate::{Client, Error, Request, Tunnel};

const ALLOWED: (SettingId, u32) = (SettingId::ENABLE_CONNECT_PROTOCOL, 1);
const OK: (&str, &str) = (":status", "200");
const MAX_DATA: NonZeroU32 = NonZeroU32::new(1_000).unwrap();

fn opening(client: &Client) -> JoinHandle<Result<Tunnel, Error>> {
    let client = client.clone();
    let request = Request::new("CONNECT", "https", "example.com", "/chat");
    tokio::spawn(async move { client.open_tunnel(request, "websocket", MAX_DATA).await })
}

/// A connection whose stream 1 is an open tunnel.
async fn tunnel(settings: &[(SettingId, u32)]) -> (Client, Peer, Tunnel) {
    let (client, mut peer) = start(&chrome_like(), &[&[ALLOWED], settings].concat()).await;
    let opening = opening(&client);
    peer.expect_headers(1).await;
    peer.write(&[headers(1, block(&[OK]), false)]).await;
    let tunnel = within(opening).await.unwrap().unwrap();
    (client, peer, tunnel)
}

async fn write(tunnel: &mut Tunnel, bytes: &[u8], last: bool) -> Result<(), Error> {
    let mut bytes = BytesMut::from(bytes);
    within(poll_fn(|cx| tunnel.poll_write(cx, &mut bytes, last))).await
}

async fn read(tunnel: &mut Tunnel) -> Result<Bytes, Error> {
    let mut into = BytesMut::new();
    within(poll_fn(|cx| tunnel.poll_read(cx, &mut into))).await?;
    Ok(into.freeze())
}

#[tokio::test]
async fn connect_names_its_protocol_after_the_other_pseudo_headers_and_leaves_the_stream_open() {
    let (client, mut peer) = start(&chrome_like(), &[ALLOWED]).await;
    let _opening = opening(&client);
    let Frame::Headers(head) = peer.next().await else {
        panic!("expected HEADERS")
    };
    assert!(!head.end_stream);
    let mut fields = Vec::new();
    let mut decoder = crate::hpack::Decoder::new(65_536);
    decoder.decode(head.block, &mut fields).unwrap();
    let names: Vec<_> = fields.iter().map(|field| field.name.as_ref()).collect();
    let expected = [":method", ":authority", ":scheme", ":path", ":protocol"];
    assert_eq!(names, expected.map(str::as_bytes));
    assert_eq!(fields[4].value, "websocket");
}

#[tokio::test]
async fn a_tunnel_to_a_host_needs_no_leave_and_names_neither_scheme_nor_path() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let request = Request::new("CONNECT", "https", "example.com:443", "/").header("a", "b");
    let asking = client.clone();
    let connecting = tokio::spawn(async move { asking.connect_through(request, MAX_DATA).await });
    let Frame::Headers(head) = peer.next().await else {
        panic!("expected HEADERS")
    };
    assert!(!head.end_stream);
    let mut fields = Vec::new();
    let mut decoder = crate::hpack::Decoder::new(65_536);
    decoder.decode(head.block, &mut fields).unwrap();
    let names: Vec<_> = fields.iter().map(|field| field.name.as_ref()).collect();
    assert_eq!(names, [":method", ":authority", "a"].map(str::as_bytes));
    peer.write(&[headers(1, block(&[OK]), false)]).await;
    let mut tunnel = within(connecting).await.unwrap().unwrap();
    write(&mut tunnel, b"hello", false).await.unwrap();
    assert_eq!(peer.next().await, data(1, "hello", false));
    let refused = within(client.connect_through(get("/"), MAX_DATA)).await;
    assert!(matches!(refused, Err(Error::InvalidRequest(_))));
    drop(tunnel);
    assert_eq!(peer.next().await, reset(1, ErrorCode::CANCEL));
}

#[tokio::test]
async fn only_a_connect_opens_a_tunnel() {
    let (client, mut peer, _tunnel) = tunnel(&[]).await;
    let opened = within(client.open_tunnel(get("/"), "websocket", MAX_DATA)).await;
    assert!(matches!(opened, Err(Error::InvalidRequest(_))));
    drop(send(&client, get("/")));
    peer.expect_headers(3).await;
}

#[tokio::test]
async fn a_peer_that_never_allowed_it_is_sent_no_connect() {
    let (client, mut peer) = start(&chrome_like(), &[]).await;
    let refused = within(opening(&client)).await.unwrap();
    assert!(matches!(refused, Err(Error::InvalidRequest(_))));
    drop(send(&client, get("/")));
    peer.expect_headers(1).await;
}

#[tokio::test]
async fn bytes_go_out_in_capped_frames_and_the_last_one_ends_the_stream() {
    let (client, mut peer, mut tunnel) = tunnel(&[]).await;
    write(&mut tunnel, &[1; 1_500], false).await.unwrap();
    assert_eq!(peer.next().await, data(1, vec![1; 1_000], false));
    assert_eq!(peer.next().await, data(1, vec![1; 500], false));
    write(&mut tunnel, b"bye", true).await.unwrap();
    assert_eq!(peer.next().await, data(1, "bye", true));
    assert!(client.idle_since().is_none());
    peer.write(&[data(1, "so long", true)]).await;
    assert_eq!(read(&mut tunnel).await.unwrap(), "so long");
    assert_eq!(read(&mut tunnel).await.unwrap(), "");
    assert!(client.idle_since().is_some());
    drop(tunnel);
    drop(send(&client, get("/")));
    peer.expect_headers(3).await;
}

#[tokio::test]
async fn a_write_waits_for_the_peers_window_and_holds_up_no_other_stream() {
    let (client, mut peer, mut tunnel) = tunnel(&[(SettingId::INITIAL_WINDOW_SIZE, 10)]).await;
    let mut bytes = BytesMut::from(&[1; 15][..]);
    let writing = tokio::spawn(async move {
        let written = poll_fn(|cx| tunnel.poll_write(cx, &mut bytes, false)).await;
        (written, tunnel)
    });
    assert_eq!(peer.next().await, data(1, vec![1; 10], false));
    let mut post = get("/post");
    post.body = Bytes::from_static(b"body");
    let answer = send(&client, post);
    peer.expect_headers(3).await;
    assert_eq!(peer.next().await, data(3, "body", true));
    peer.write(&[headers(3, block(&[OK]), true)]).await;
    assert_eq!(within(answer).await.unwrap().unwrap().status, 200);
    assert!(!writing.is_finished());
    let update = WindowUpdate {
        stream_id: Some(id(1)),
        increment: crate::frame::WindowIncrement::new(100).unwrap(),
    };
    peer.write(&[Frame::WindowUpdate(update)]).await;
    assert_eq!(peer.next().await, data(1, vec![1; 5], false));
    within(writing).await.unwrap().0.unwrap();
}

/// Unread tunnels may between them be sent more than the whole connection window: 15 MiB here,
/// 6 MiB for one stream.
#[tokio::test]
async fn tunnels_nobody_reads_leave_the_connection_window_to_other_streams() {
    let (client, mut peer, first) = tunnel(&[]).await;
    let mut unread = vec![first];
    for stream in [3, 5] {
        let opening = opening(&client);
        peer.expect_headers(stream).await;
        peer.write(&[headers(stream, block(&[OK]), false)]).await;
        unread.push(within(opening).await.unwrap().unwrap());
    }
    for stream in (0..3 * 384).map(|sent| 1 + 2 * (sent % 3)) {
        peer.write(&[data(stream, vec![0; 16_384], false)]).await;
    }
    let answer = send(&client, get("/"));
    peer.expect_headers(7).await;
    peer.write(&[headers(7, block(&[OK]), false), data(7, "alive", true)])
        .await;
    let mut answer = within(answer).await.unwrap().unwrap();
    assert_eq!(answer.body.read_all().await.unwrap(), "alive");
    peer.write(&[data(1, "x", false)]).await;
    let code = ErrorCode::FLOW_CONTROL_ERROR;
    assert_eq!(peer.next().await, reset(1, code), "one window is the bound");
    drop(unread);
}

#[tokio::test]
async fn dropping_a_tunnel_resets_only_its_stream() {
    let (client, mut peer, tunnel) = tunnel(&[]).await;
    let answer = send(&client, get("/"));
    peer.expect_headers(3).await;
    drop(tunnel);
    assert_eq!(peer.next().await, reset(1, ErrorCode::CANCEL));
    peer.write(&[headers(3, block(&[OK]), true)]).await;
    assert_eq!(within(answer).await.unwrap().unwrap().status, 200);
}

#[tokio::test]
async fn what_arrived_before_a_reset_is_read_before_it_fails_both_ways() {
    let (_client, mut peer, mut tunnel) = tunnel(&[]).await;
    let code = ErrorCode::INTERNAL_ERROR;
    peer.write(&[data(1, "last words", false), reset(1, code)])
        .await;
    assert_eq!(read(&mut tunnel).await.unwrap(), "last words");
    let failed = read(&mut tunnel).await.unwrap_err();
    assert!(matches!(failed, Error::Reset(reset) if reset == code));
    assert!(write(&mut tunnel, b"more", false).await.is_err());
}

#[tokio::test]
async fn a_reset_after_the_peer_ended_its_side_fails_a_write_rather_than_hang_it() {
    let (_client, mut peer, mut tunnel) = tunnel(&[]).await;
    peer.write(&[data(1, "", true), reset(1, ErrorCode::NO_ERROR)])
        .await;
    assert_eq!(read(&mut tunnel).await.unwrap(), "");
    tokio::task::yield_now().await;
    assert!(write(&mut tunnel, b"more", false).await.is_err());
}

#[tokio::test]
async fn a_go_away_past_it_and_a_lost_connection_both_fail_a_tunnel() {
    let (_client, mut peer, mut refused) = tunnel(&[]).await;
    peer.write(&[Frame::GoAway(GoAway {
        last_stream_id: None,
        code: ErrorCode::NO_ERROR,
        debug: Bytes::new(),
    })])
    .await;
    assert!(read(&mut refused).await.is_err());
    let (_other, gone, mut lost) = tunnel(&[]).await;
    drop(gone.hang_up());
    assert!(read(&mut lost).await.is_err());
}

#[tokio::test]
async fn extended_connect_once_allowed_cannot_be_taken_back() {
    let (client, mut peer) = start(&chrome_like(), &[ALLOWED]).await;
    assert!(client.allows_tunnels());
    let denied = Setting::new(SettingId::ENABLE_CONNECT_PROTOCOL, 0).unwrap();
    peer.write(&[Frame::Settings([denied].into_iter().collect())])
        .await;
    let Frame::GoAway(go_away) = peer.next().await else {
        panic!("expected GOAWAY")
    };
    assert_eq!(go_away.code, ErrorCode::PROTOCOL_ERROR);
}

#[tokio::test]
async fn http_1_1_required_ends_tunnels_on_the_connection() {
    let (client, mut peer) = start(&chrome_like(), &[ALLOWED]).await;
    let opening = opening(&client);
    peer.expect_headers(1).await;
    peer.write(&[reset(1, ErrorCode::HTTP_1_1_REQUIRED)]).await;
    assert!(within(opening).await.unwrap().is_err());
    assert!(!client.allows_tunnels());
}

#[tokio::test]
async fn a_connection_with_only_a_quiet_tunnel_open_holds_no_buffers() {
    let (_client, mut peer, mut tunnel) = tunnel(&[]).await;
    peer.write(&[data(1, "hello", false)]).await;
    assert_eq!(read(&mut tunnel).await.unwrap(), "hello");
    within(peer.held.emptied()).await;
    assert_eq!(peer.held.streams.load(Ordering::Relaxed), 1);
}
