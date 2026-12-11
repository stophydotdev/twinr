use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::server::{Quirk, Reply, Server, Then};
use super::{chromium_session, gzip};
use crate::Error;

const MIB: usize = 1024 * 1024;

pub(super) async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("ran past every deadline")
}

pub(super) async fn all_closed(server: &Server) -> bool {
    for _ in 0..200 {
        if server.open() == 0 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

async fn texts(server: &Server, requests: usize) -> Vec<String> {
    let session = server.session();
    let mut texts = Vec::new();
    for _ in 0..requests {
        let page = session.get(&server.url("/")).send().await.unwrap();
        texts.push(page.text().into_owned());
    }
    texts
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifty_concurrent_gets_share_one_connection() {
    let server = Server::start(|seen| Reply::ok(seen.path.clone())).await;
    let session = server.session();
    let gets: Vec<_> = (0..50)
        .map(|index| tokio::spawn(session.get(&server.url(&format!("/{index}"))).send()))
        .collect();
    for (index, get) in gets.into_iter().enumerate() {
        assert_eq!(get.await.unwrap().unwrap().text(), format!("/{index}"));
    }
    assert_eq!(server.connections(), 1);
}

#[tokio::test]
async fn refused_streams_and_dead_or_closed_connections_are_retried_or_replaced() {
    let answered = AtomicUsize::new(0);
    let refusing = Server::start(move |_| match answered.fetch_add(1, SeqCst) {
        0 => Reply::ok("").then(Then::Refuse),
        _ => Reply::ok("second try"),
    })
    .await;
    let page = refusing
        .session()
        .get(&refusing.url("/"))
        .send()
        .await
        .unwrap();
    assert_eq!(page.text(), "second try");
    assert_eq!((refusing.connections(), refusing.seen().len()), (1, 2));

    for (quirk, requests) in [(Quirk::AbortSecond, 2), (Quirk::GoAway, 3)] {
        let server = Server::start_with(quirk, |_| Reply::ok("ok")).await;
        assert_eq!(texts(&server, requests).await, vec!["ok"; requests]);
        assert_eq!(server.connections(), requests);
    }
}

#[tokio::test]
async fn the_least_recently_used_and_idle_connections_close() {
    let first = Server::start(|_| Reply::ok("first")).await;
    let second = Server::start(|_| Reply::ok("second")).await;
    let limited = chromium_session(first.roots.clone())
        .max_connections(1)
        .build()
        .unwrap();
    for server in [&first, &second, &first] {
        limited.get(&server.url("/")).send().await.unwrap();
    }
    assert_eq!((first.connections(), second.connections()), (2, 1));
    assert!(
        all_closed(&second).await,
        "the evicted connection stayed open"
    );

    let idle = Duration::from_millis(100);
    let idling = chromium_session(first.roots.clone())
        .idle_timeout(idle)
        .build()
        .unwrap();
    idling.get(&second.url("/")).send().await.unwrap();
    assert!(all_closed(&second).await, "the idle connection stayed open");
    idling.get(&second.url("/")).send().await.unwrap();
    assert_eq!(second.connections(), 3);
}

#[tokio::test]
async fn a_stalled_dial_or_body_fails_at_its_deadline_and_a_waiter_dials_again() {
    let silent = Server::start_with(Quirk::SilentFirst, |_| Reply::ok("never")).await;
    let dial = Duration::from_millis(200);
    let impatient = chromium_session(silent.roots.clone())
        .connect_timeout(dial)
        .retries(0)
        .build()
        .unwrap();
    let started = Instant::now();
    let dialed = bounded(impatient.get(&silent.url("/")).send()).await;
    let origin = format!("localhost:{}", silent.port);
    let timed_out = matches!(&dialed, Err(Error::ConnectTimeout { origin: at }) if *at == origin);
    assert!(timed_out, "{dialed:?}");
    assert!(started.elapsed() < Duration::from_secs(2));

    let stalled = Server::start_with(Quirk::SilentFirst, |_| Reply::ok("second")).await;
    let waiting = chromium_session(stalled.roots.clone())
        .connect_timeout(Duration::from_secs(60))
        .timeout(Duration::from_millis(300))
        .build()
        .unwrap();
    let first = tokio::spawn(waiting.get(&stalled.url("/")).send());
    tokio::time::sleep(Duration::from_millis(150)).await;
    let second = tokio::spawn(waiting.get(&stalled.url("/")).send());
    let first = bounded(first).await.unwrap();
    assert!(matches!(first, Err(Error::Timeout)), "{first:?}");
    assert_eq!(bounded(second).await.unwrap().unwrap().text(), "second");
    assert_eq!(stalled.connections(), 2);

    let stalling = Server::start(|_| Reply::ok("never").then(Then::Stall)).await;
    let body = bounded(waiting.get(&stalling.url("/")).send()).await;
    assert!(matches!(body, Err(Error::Timeout)), "{body:?}");
}

#[tokio::test]
async fn bodies_stop_at_the_limit_as_they_arrive_and_as_they_decode() {
    let server = Server::start(|seen| match seen.path.as_str() {
        "/raw" => Reply::ok(vec![b'a'; 2 * MIB]),
        "/bomb" => Reply::ok(gzip(&vec![0; 8 * MIB])).with("content-encoding", "gzip"),
        _ => Reply::ok(gzip(&vec![b'z'; MIB / 2])).with("content-encoding", "gzip"),
    })
    .await;
    let session = chromium_session(server.roots.clone())
        .max_body_size(MIB)
        .build()
        .unwrap();
    for path in ["/raw", "/bomb"] {
        let refused = session.get(&server.url(path)).send().await;
        assert!(
            matches!(refused, Err(Error::BodyTooLarge { limit: MIB })),
            "{path}: {refused:?}"
        );
    }
    let fits = session.get(&server.url("/fits")).send().await.unwrap();
    assert_eq!(
        (fits.body.len(), fits.header("content-encoding")),
        (MIB / 2, Some("gzip"))
    );
}

#[tokio::test]
async fn a_server_that_picks_http1_is_a_typed_error() {
    let server = Server::start_with(Quirk::Http1, |_| Reply::ok("never")).await;
    let mut persona = crate::tests::chromium();
    persona.headers.http1.clear();
    persona.headers.http1_insecure.clear();
    let session = crate::Session::builder()
        .persona(persona)
        .roots(server.roots.clone())
        .private_addresses(crate::PrivateAddresses::Allow);
    let refused = session.build().unwrap().get(&server.url("/")).send().await;
    let expected = format!("localhost:{}", server.port);
    assert!(
        matches!(&refused, Err(Error::Http1 { origin, .. }) if *origin == expected),
        "{refused:?}"
    );
}

async fn proxy(credentials: &'static str) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&heads);
    tokio::spawn(async move {
        loop {
            let (client, _) = listener.accept().await.unwrap();
            tokio::spawn(tunnel(client, credentials, Arc::clone(&seen)));
        }
    });
    (port, heads)
}

async fn tunnel(mut client: TcpStream, credentials: &str, heads: Arc<Mutex<Vec<String>>>) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(client.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap();
    heads.lock().unwrap().push(head.clone());
    if !head.contains(&format!("Proxy-Authorization: Basic {credentials}\r\n")) {
        let refusal = b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n";
        client.write_all(refusal).await.unwrap();
        return;
    }
    let mut upstream = TcpStream::connect(head.split(' ').nth(1).unwrap())
        .await
        .unwrap();
    client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .unwrap();
    tokio::io::copy_bidirectional(&mut client, &mut upstream)
        .await
        .ok();
}

#[tokio::test]
async fn connections_tunnel_through_an_authenticating_proxy() {
    let server = Server::start(|_| Reply::ok("through")).await;
    let (port, heads) = proxy("dXNlcjpwQHNz").await;
    let through = |password: &str| {
        let proxy = format!("http://user:{password}@127.0.0.1:{port}");
        let session = chromium_session(server.roots.clone())
            .proxy(proxy)
            .build()
            .unwrap();
        session.get(&server.url("/")).send()
    };
    assert_eq!(through("p%40ss").await.unwrap().text(), "through");
    let authority = format!("localhost:{}", server.port);
    let agent = super::chromium()
        .navigation_header("user-agent")
        .unwrap()
        .to_owned();
    assert_eq!(
        heads.lock().unwrap().first().unwrap(),
        &format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n\
             User-Agent: {agent}\r\nProxy-Authorization: Basic dXNlcjpwQHNz\r\n\r\n"
        )
    );
    let refused = through("nope").await;
    assert!(
        matches!(&refused, Err(Error::ProxyRefused(407))),
        "{refused:?}"
    );
}

async fn silent_listener(accepted: Arc<AtomicUsize>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            accepted.fetch_add(1, SeqCst);
            held.push(socket);
        }
    });
    port
}

#[tokio::test]
async fn a_session_dials_at_most_max_connections_origins_at_once() {
    let accepted = Arc::new(AtomicUsize::new(0));
    let session = chromium_session(crate::Roots::System)
        .max_connections(2)
        .connect_timeout(Duration::from_millis(300))
        .retries(0)
        .build()
        .unwrap();
    let mut requests = Vec::new();
    for _ in 0..4 {
        let port = silent_listener(Arc::clone(&accepted)).await;
        let request = session.get(&format!("https://127.0.0.1:{port}/")).send();
        requests.push(tokio::spawn(request));
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(accepted.load(SeqCst), 2);
    for request in requests {
        let dialed = bounded(request).await.unwrap();
        assert!(
            matches!(dialed, Err(Error::ConnectTimeout { .. })),
            "{dialed:?}"
        );
    }
    assert_eq!(accepted.load(SeqCst), 4);
}
