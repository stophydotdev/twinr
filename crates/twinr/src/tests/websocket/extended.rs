use std::time::Duration;

use bytes::Bytes;
use h2::{Reason, RecvStream, SendStream};
use tokio::time::timeout;
use twinr_capture::websocket::frames;

use super::failure;
use super::peer::frame;
use crate::tests::connections::{all_closed, bounded};
use crate::tests::server::{Connect, Proxy, Quirk, Reply, Server};
use crate::tests::socks::socks_to;
use crate::{Error, Message, Session, SessionBuilder, WebSocket, WebSocketError};

const NORMAL: &[u8] = &[0x03, 0xe8];

/// A server that allows extended `CONNECT`, behind an HTTP proxy, as most sessions reach one.
struct Rig {
    server: Server,
    proxy: Proxy,
    session: Session,
}

/// The server's end of one WebSocket.
struct Peer {
    send: SendStream<Bytes>,
    receive: RecvStream,
}

async fn tunnels() -> Server {
    Server::start_with(Quirk::Tunnels, |seen| match seen.path.as_str() {
        "/live" => Reply::status(404),
        _ => Reply::ok("page"),
    })
    .await
}

impl Rig {
    /// `edit`ed session whose page is loaded, so its HTTP/2 connection is open.
    async fn with(edit: impl FnOnce(SessionBuilder) -> SessionBuilder) -> Self {
        let server = tunnels().await;
        let proxy = Proxy::start(server.port, None).await;
        let session = edit(server.chrome().proxy(proxy.url())).build().unwrap();
        let rig = Self {
            server,
            proxy,
            session,
        };
        rig.page().await;
        rig
    }

    async fn start() -> Self {
        Self::with(|builder| builder).await
    }

    async fn page(&self) {
        let page = bounded(self.session.get(&self.server.url("/")).send());
        assert_eq!(page.await.unwrap().text(), "page");
    }

    fn connecting(&self) -> impl Future<Output = Result<WebSocket, Error>> + use<> {
        let page = self.server.url("/");
        self.session.websocket("/live", &page).connect()
    }

    async fn open(&self) -> (WebSocket, Peer) {
        let (socket, peer) = bounded(async {
            tokio::join!(self.connecting(), async {
                accept(self.server.connect().await)
            })
        })
        .await;
        (socket.unwrap(), peer)
    }

    fn connections(&self) -> usize {
        self.proxy.connects().len()
    }
}

fn accept((request, mut respond): Connect) -> Peer {
    let send = respond.send_response(http::Response::new(()), false);
    Peer {
        send: send.unwrap(),
        receive: request.into_body(),
    }
}

impl Peer {
    fn send(&mut self, bytes: Vec<u8>, last: bool) {
        self.send.send_data(bytes.into(), last).unwrap();
    }

    /// Everything the client sent until it ended its side, unmasked.
    async fn received(&mut self) -> Vec<(u8, Vec<u8>)> {
        let mut bytes = Vec::new();
        while let Some(chunk) = bounded(self.receive.data()).await {
            let chunk = chunk.unwrap();
            let flow = self.receive.flow_control();
            flow.release_capacity(chunk.len()).unwrap();
            bytes.extend_from_slice(&chunk);
        }
        let frames = frames(&bytes).unwrap().into_iter();
        frames.map(|frame| (frame.first, frame.payload)).collect()
    }

    async fn reset(&mut self) -> Reason {
        let reset = std::future::poll_fn(|cx| self.send.poll_reset(cx));
        bounded(reset).await.unwrap()
    }
}

#[tokio::test]
async fn a_close_that_ends_the_servers_side_is_still_answered() {
    let rig = Rig::start().await;
    let (mut socket, mut peer) = rig.open().await;
    peer.send(frame(0x88, NORMAL), true);
    assert_eq!(bounded(socket.receive()).await.unwrap(), None);
    assert_eq!(peer.received().await, [(0x88, NORMAL.to_vec())]);
}

#[tokio::test]
async fn a_socket_shares_its_pages_connection_through_the_proxy_and_closes_its_stream_alone() {
    let rig = Rig::start().await;
    let (mut socket, mut peer) = rig.open().await;
    peer.send([frame(0x89, b"ping"), frame(0x81, b"hi")].concat(), false);
    assert_eq!(socket.receive().await.unwrap(), Some("hi".into()));
    socket.send("hello").await.unwrap();
    peer.send(frame(0x88, NORMAL), true);
    let closed = bounded(socket.close(1000, "")).await.unwrap();
    assert_eq!(closed.code, 1000);
    let sent = peer.received().await;
    let expected = [(0x8a, &b"ping"[..]), (0x81, b"hello"), (0x88, NORMAL)];
    assert_eq!(
        sent,
        expected.map(|(first, payload)| (first, payload.to_vec()))
    );
    rig.page().await;
    assert_eq!(rig.connections(), 1);
}

#[tokio::test]
async fn a_socket_shares_its_pages_connection_through_a_socks_proxy() {
    let server = tunnels().await;
    let (port, asked) = socks_to(server.port, None).await;
    let proxy = format!("socks5h://127.0.0.1:{port}");
    let session = server.chrome().proxy(proxy).build().unwrap();
    let page = server.url("/");
    session.get(&page).send().await.unwrap();
    let opening = session.websocket("/live", &page).connect();
    let (socket, _peer) =
        bounded(async { tokio::join!(opening, async { accept(server.connect().await) }) }).await;
    socket.unwrap();
    assert_eq!(asked.lock().unwrap().len(), 1);
}

/// The `/live` of an HTTP/1.1 connection answers 404.
#[tokio::test]
async fn http1_is_dialed_without_an_open_connection_that_allows_it() {
    let refused = |result| matches!(failure(result), WebSocketError::Refused(404));
    let server = tunnels().await;
    let session = server.chrome().build().unwrap();
    let live = session.websocket("/live", &server.url("/")).connect();
    assert!(refused(bounded(live).await));
    assert_eq!(server.seen()[0].header("upgrade"), "websocket");

    let rig = Rig::start().await;
    let elsewhere = rig
        .session
        .websocket("wss://1.1.1.1/live", "https://1.1.1.1/");
    assert!(refused(bounded(elsewhere.connect()).await));
    assert_eq!(rig.connections(), 2, "another origin's is not used");

    let (answered, ()) = bounded(async {
        tokio::join!(rig.connecting(), async {
            let (_request, mut respond) = rig.server.connect().await;
            respond.send_reset(Reason::HTTP_1_1_REQUIRED);
        })
    })
    .await;
    assert!(refused(answered));
    assert!(
        refused(bounded(rig.connecting()).await),
        "and is remembered"
    );
    assert_eq!(rig.connections(), 4);
}

#[tokio::test]
async fn a_refused_stream_goes_out_again_twice_and_an_answer_never_does() {
    let rig = Rig::start().await;
    let (opened, ()) = bounded(async {
        tokio::join!(rig.connecting(), async {
            for _ in 0..3 {
                let (_request, mut respond) = rig.server.connect().await;
                respond.send_reset(Reason::REFUSED_STREAM);
            }
        })
    })
    .await;
    let refused = matches!(opened, Err(Error::H2(twinr_h2::Error::Refused)));
    assert!(refused, "{opened:?}");
    let (answered, ()) = bounded(async {
        tokio::join!(rig.connecting(), async {
            let (_request, mut respond) = rig.server.connect().await;
            let mut denied = http::Response::new(());
            *denied.status_mut() = http::StatusCode::FORBIDDEN;
            respond.send_response(denied, true).unwrap();
        })
    })
    .await;
    assert!(matches!(failure(answered), WebSocketError::Refused(403)));
    assert_eq!(rig.connections(), 1);
}

/// The server's window holds 64 KiB of a stream until the test reads it.
#[tokio::test]
async fn a_send_cancelled_midway_goes_out_whole_with_the_next_call_and_stalls_no_request() {
    let rig = Rig::start().await;
    let (mut socket, mut peer) = rig.open().await;
    let large = vec![7; 300_000];
    let sending = socket.send(large.clone());
    let cancelled = timeout(Duration::from_millis(200), sending).await;
    assert!(cancelled.is_err());
    let queued_nothing = timeout(Duration::from_millis(50), socket.send("never")).await;
    assert!(queued_nothing.is_err());
    rig.page().await;
    let (sent, closed) = tokio::join!(
        async {
            let sent = peer.received().await;
            peer.send(frame(0x88, NORMAL), true);
            sent
        },
        async {
            socket.send("next").await.unwrap();
            socket.close(1000, "").await
        }
    );
    closed.unwrap();
    let firsts: Vec<u8> = sent.iter().map(|(first, _)| *first).collect();
    assert_eq!(firsts, [0x02, 0x00, 0x80, 0x81, 0x88]);
    let whole: Vec<u8> = sent[..3]
        .iter()
        .flat_map(|(_, part)| part.clone())
        .collect();
    assert_eq!((&whole, &sent[3].1[..]), (&large, &b"next"[..]));
}

#[tokio::test]
async fn dropping_a_socket_resets_its_stream_and_keeps_the_connection() {
    let rig = Rig::start().await;
    let (socket, mut peer) = rig.open().await;
    drop(socket);
    assert_eq!(peer.reset().await, Reason::CANCEL);
    rig.page().await;
    assert_eq!(rig.connections(), 1);
}

#[tokio::test]
async fn a_stream_that_ends_or_resets_without_a_close_frame_is_lost() {
    let rig = Rig::start().await;
    let ends: [fn(&mut Peer); 2] = [
        |peer| peer.send(Vec::new(), true),
        |peer| peer.send.send_reset(Reason::INTERNAL_ERROR),
    ];
    for end in ends {
        let (mut socket, mut peer) = rig.open().await;
        end(&mut peer);
        let lost = failure(bounded(socket.receive()).await);
        assert!(matches!(lost, WebSocketError::Lost(_)), "{lost:?}");
        let ended = failure(socket.receive().await);
        assert!(matches!(ended, WebSocketError::Closed), "{ended:?}");
    }
}

#[tokio::test]
async fn a_message_past_the_limit_is_told_1009_on_the_streams_last_frame() {
    let rig = Rig::with(|builder| builder.max_body_size(1_000)).await;
    let (mut socket, mut peer) = rig.open().await;
    peer.send(frame(0x82, &[0; 1_001]), false);
    let failed = failure(bounded(socket.receive()).await);
    assert!(matches!(failed, WebSocketError::TooLarge { limit: 1_000 }));
    let told = peer.received().await;
    assert_eq!(told, [(0x88, 1009_u16.to_be_bytes().to_vec())]);
}

#[tokio::test]
async fn a_server_that_never_answers_a_close_is_given_up_on_and_its_stream_reset() {
    let rig = Rig::start().await;
    let (socket, mut peer) = rig.open().await;
    tokio::time::pause();
    let started = tokio::time::Instant::now();
    let failed = failure(socket.close(1000, "").await);
    assert!(matches!(failed, WebSocketError::CloseTimeout), "{failed:?}");
    assert_eq!(started.elapsed().as_secs(), 10);
    tokio::time::resume();
    assert_eq!(peer.reset().await, Reason::CANCEL);
}

#[tokio::test]
async fn an_open_socket_keeps_its_connection_pooled_and_a_closed_one_lets_it_expire() {
    let idle = Duration::from_millis(300);
    let rig = Rig::with(|builder| builder.idle_timeout(idle).max_connections(1)).await;
    let (mut socket, mut peer) = rig.open().await;
    tokio::time::sleep(idle * 3).await;
    let other = rig.server.url("/").replace("localhost", "h1.test");
    rig.session.get(&other).send().await.unwrap();
    rig.page().await;
    assert_eq!(rig.connections(), 2, "neither age nor the limit closed it");
    peer.send(frame(0x81, b"still here"), false);
    let still_here = Message::from("still here");
    assert_eq!(socket.receive().await.unwrap(), Some(still_here));
    drop(socket);
    assert!(all_closed(&rig.server).await);
}
