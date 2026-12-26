use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::addresses::{PUBLIC_LITERAL, refused};
use super::chromium;
use super::server::{Reply, Server};
use crate::{Error, PrivateAddresses, Session, SessionBuilder};

/// What a SOCKS5 client asked for: the destination as it named it, and its login.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Asked {
    destination: String,
    login: Option<(String, String)>,
}

/// A SOCKS5 server that wants `login` when given one and tunnels every destination to
/// `127.0.0.1:port`, recording what each client asked for.
pub(crate) async fn socks_to(
    port: u16,
    login: Option<(&str, &str)>,
) -> (u16, Arc<Mutex<Vec<Asked>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&asked);
    let login = login.map(|(user, password)| (user.to_owned(), password.to_owned()));
    tokio::spawn(async move {
        loop {
            let (client, _) = listener.accept().await.unwrap();
            let serve = socks(client, port, login.clone(), Arc::clone(&seen));
            tokio::spawn(serve);
        }
    });
    (proxy_port, asked)
}

/// The destinations `asked` for, in order.
pub(crate) fn destinations(asked: &Mutex<Vec<Asked>>) -> Vec<String> {
    let asked = asked.lock().unwrap();
    asked
        .iter()
        .map(|asked| asked.destination.clone())
        .collect()
}

async fn socks(
    mut client: TcpStream,
    port: u16,
    wanted: Option<(String, String)>,
    seen: Arc<Mutex<Vec<Asked>>>,
) {
    let [_, methods] = read(&mut client).await;
    let mut offered = vec![0; usize::from(methods)];
    client.read_exact(&mut offered).await.unwrap();
    let method = if wanted.is_some() { 2 } else { 0 };
    if !offered.contains(&method) {
        client.write_all(&[5, 0xff]).await.unwrap();
        return;
    }
    client.write_all(&[5, method]).await.unwrap();
    let login = if wanted.is_some() {
        let [_, user_length] = read(&mut client).await;
        let user = text(&mut client, user_length).await;
        let [password_length] = read(&mut client).await;
        Some((user, text(&mut client, password_length).await))
    } else {
        None
    };
    if wanted.is_some() {
        let status = u8::from(login != wanted);
        client.write_all(&[1, status]).await.unwrap();
    }
    let [_, _, _, kind] = read(&mut client).await;
    let host = match kind {
        1 => std::net::Ipv4Addr::from(read::<4>(&mut client).await).to_string(),
        4 => std::net::Ipv6Addr::from(read::<16>(&mut client).await).to_string(),
        _ => {
            let [length] = read(&mut client).await;
            text(&mut client, length).await
        }
    };
    let asked_port = u16::from_be_bytes(read(&mut client).await);
    let destination = format!("{host}:{asked_port}");
    seen.lock().unwrap().push(Asked { destination, login });
    let mut upstream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client
        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    tokio::io::copy_bidirectional(&mut client, &mut upstream)
        .await
        .ok();
}

async fn read<const N: usize>(stream: &mut TcpStream) -> [u8; N] {
    let mut bytes = [0; N];
    stream.read_exact(&mut bytes).await.unwrap();
    bytes
}

async fn text(stream: &mut TcpStream, length: u8) -> String {
    let mut bytes = vec![0; usize::from(length)];
    stream.read_exact(&mut bytes).await.unwrap();
    String::from_utf8(bytes).unwrap()
}

fn through(server: &Server, proxy: &str, private: PrivateAddresses) -> SessionBuilder {
    Session::builder()
        .persona(chromium())
        .roots(server.roots.clone())
        .proxy(proxy)
        .private_addresses(private)
}

#[tokio::test]
async fn socks5h_with_a_login_fetches_a_page_and_lets_the_proxy_resolve_the_name() {
    let server = Server::start(|_| Reply::ok("through socks")).await;
    let (proxy, asked) = socks_to(server.port, Some(("alice", "p@ss:word"))).await;
    let url = format!("socks5h://alice:p%40ss%3Aword@127.0.0.1:{proxy}");
    let session = through(&server, &url, PrivateAddresses::Allow)
        .build()
        .unwrap();
    for _ in 0..2 {
        let page = session.get(&server.url("/")).send().await.unwrap();
        assert_eq!(page.text(), "through socks");
    }
    let login = Some(("alice".to_owned(), "p@ss:word".to_owned()));
    let destination = format!("localhost:{}", server.port);
    assert_eq!(*asked.lock().unwrap(), [Asked { destination, login }]);

    let wrong = format!("socks5h://alice:nope@127.0.0.1:{proxy}");
    let wrong = through(&server, &wrong, PrivateAddresses::Allow)
        .retries(0)
        .build()
        .unwrap();
    let refused = wrong.get(&server.url("/")).send().await;
    assert!(
        matches!(refused, Err(Error::ProxyRefused(407))),
        "{refused:?}"
    );
}

#[tokio::test]
async fn socks5_resolves_here_and_asks_the_proxy_for_the_address() {
    let server = Server::start(|_| Reply::ok("by address")).await;
    let (proxy, asked) = socks_to(server.port, None).await;
    let session = through(
        &server,
        &format!("socks5://127.0.0.1:{proxy}"),
        PrivateAddresses::Block,
    )
    .build()
    .unwrap();
    let public = format!("https://{PUBLIC_LITERAL}:{}/", server.port);
    let page = session.get(&public).send().await.unwrap();
    assert_eq!(page.text(), "by address");
    let destination = format!("{PUBLIC_LITERAL}:{}", server.port);
    let login = None;
    assert_eq!(*asked.lock().unwrap(), [Asked { destination, login }]);
}

#[tokio::test]
async fn through_socks_private_hosts_are_refused_before_the_proxy_is_asked() {
    let server = Server::start(|_| Reply::status(302).with("location", "https://localhost/")).await;
    let (proxy, asked) = socks_to(server.port, None).await;
    for scheme in ["socks5", "socks5h"] {
        let url = format!("{scheme}://127.0.0.1:{proxy}");
        let session = through(&server, &url, PrivateAddresses::Block)
            .build()
            .unwrap();
        let local = session.get(&server.url("/")).send().await;
        refused(&local, "localhost", None);
        let literal = format!("https://[::ffff:10.0.0.1]:{}/", server.port);
        refused(&session.get(&literal).send().await, "::ffff:10.0.0.1", None);
        let public = format!("https://{PUBLIC_LITERAL}:{}/", server.port);
        let origin = format!("https://{PUBLIC_LITERAL}:{}", server.port);
        let redirected = session.get(&public).send().await;
        refused(&redirected, "localhost", Some(&origin));
    }
    let destination = format!("{PUBLIC_LITERAL}:{}", server.port);
    let login = None;
    let only_public_hops = vec![Asked { destination, login }; 2];
    assert_eq!(*asked.lock().unwrap(), only_public_hops);
}

#[tokio::test]
async fn a_socks_proxy_that_never_answers_fails_at_the_connect_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut sink = Vec::new();
        client.read_to_end(&mut sink).await.ok();
    });
    let server = Server::start(|_| Reply::ok("never")).await;
    let session = through(
        &server,
        &format!("socks5h://127.0.0.1:{proxy}"),
        PrivateAddresses::Allow,
    )
    .connect_timeout(Duration::from_millis(200))
    .retries(0)
    .build()
    .unwrap();
    let stalled = session.get(&server.url("/")).send().await;
    assert!(
        matches!(stalled, Err(Error::ConnectTimeout { .. })),
        "{stalled:?}"
    );
}

#[tokio::test]
async fn socks5h_names_the_checked_address_for_a_host_the_session_does_not_trust() {
    let server = Server::start(|_| Reply::ok("by checked address")).await;
    let (proxy, asked) = socks_to(server.port, None).await;
    let proxy = format!("socks5h://127.0.0.1:{proxy}");
    let public: std::net::IpAddr = PUBLIC_LITERAL.parse().unwrap();
    let session = through(&server, &proxy, PrivateAddresses::Block).resolve("h1.test", [public]);
    let session = session.build().unwrap();
    let page = session
        .get(&format!("https://h1.test:{}/", server.port))
        .send()
        .await;
    assert_eq!(page.unwrap().text(), "by checked address");
    let destination = format!("{PUBLIC_LITERAL}:{}", server.port);
    assert_eq!(
        *asked.lock().unwrap(),
        [Asked {
            destination,
            login: None
        }]
    );
}
