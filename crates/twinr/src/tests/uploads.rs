use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::server::{Quirk, Reply, Seen, Server};
use crate::{Error, Protocol, Session, Url};

const LONG: usize = 300_000;

fn reply(seen: &Seen) -> Reply {
    match seen.path.as_str() {
        "/again" => Reply::status(307).with("location", "/up"),
        "/away" => Reply::status(302).with("location", "/up"),
        "/see" => Reply::status(303).with("location", "/up"),
        "/refused" => Reply::status(503),
        _ => Reply::ok("taken")
            .with("access-control-allow-origin", "https://h1.test")
            .with("access-control-allow-headers", "x-own"),
    }
}

async fn uploads(session: &Session, server: &Server, on: (Protocol, bool)) {
    let len = u64::try_from(LONG).unwrap();
    let request = session.post(&server.url("/up"));
    let request = request.body_reader(tokio::io::repeat(b'x'), Some(len));
    let answer = request.send().await.unwrap();
    assert_eq!(answer.text(), "taken");
    let attempt = &answer.attempts[0];
    let (protocol, reused) = (attempt.protocol, attempt.connection_reused);
    assert_eq!(protocol.zip(reused), Some(on));
    let seen = server.seen().pop().unwrap();
    assert_eq!(seen.body.len(), LONG);
    assert_eq!(seen.header("content-length"), LONG.to_string());
}

#[tokio::test]
async fn a_long_body_is_read_while_it_goes_out_over_either_protocol() {
    for (quirk, protocol) in [(Quirk::None, Protocol::H2), (Quirk::Http1, Protocol::Http1)] {
        let server = Server::start_with(quirk, reply).await;
        let session = server.session();
        uploads(&session, &server, (protocol, false)).await;
        uploads(&session, &server, (protocol, true)).await;
    }
}

#[tokio::test]
async fn a_fetch_sends_a_body_of_unknown_length_after_a_preflight_and_only_over_http2() {
    let server = Server::start(reply).await;
    let tab = server.session().tab();
    tab.set_page(Some(Url::parse("https://h1.test/").unwrap()));
    let fetch = tab.fetch("POST", &server.url("/up"));
    let fetch = fetch.header("content-type", "text/plain");
    fetch.body_reader(&b"some"[..], None).send().await.unwrap();
    let seen = server.seen();
    let methods: Vec<&str> = seen.iter().map(|seen| seen.method.as_str()).collect();
    assert_eq!(methods, ["OPTIONS", "POST"]);
    assert_eq!(seen[1].header("content-length"), "-");
    assert_eq!(seen[1].body, b"some");
    let old = Server::start_with(Quirk::Http1, reply).await;
    let old_tab = old.session().tab();
    old_tab.set_page(Some(old.url("/").parse().unwrap()));
    let over_http1 = old_tab.fetch("POST", &old.url("/up"));
    let refused = over_http1.body_reader(&b"some"[..], None).send().await;
    assert!(matches!(refused, Err(Error::Conflict(_))), "{refused:?}");
    assert_eq!(old.seen().len(), 0);
}

#[tokio::test]
async fn a_body_that_cannot_be_sent_fails_before_anything_goes_out() {
    let server = Server::start(reply).await;
    let session = server.session();
    let url = server.url("/up");
    for request in [
        session.get(&url).body_reader(&b"x"[..], Some(1)),
        session.post(&url).body_reader(&b"x"[..], None),
    ] {
        let refused = request.send().await;
        assert!(matches!(refused, Err(Error::Conflict(_))), "{refused:?}");
    }
    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn a_body_shorter_than_its_length_is_an_error_and_no_request() {
    for quirk in [Quirk::None, Quirk::Http1] {
        let server = Server::start_with(quirk, reply).await;
        let request = server.session().post(&server.url("/up"));
        let short = request.body_reader(&b"abc"[..], Some(4)).send().await;
        assert!(matches!(short, Err(Error::Upload(_))), "{short:?}");
        assert_eq!(server.seen().len(), 0);
    }
}

#[tokio::test]
async fn a_body_read_once_is_never_sent_twice() {
    let server = Server::start(reply).await;
    let session = server.chrome().retries(3).build().unwrap();
    let post = |path: &str| {
        let request = session.post(&server.url(path));
        request.body_reader(&b"once"[..], Some(4)).send()
    };
    let again = post("/again").await;
    assert!(matches!(again, Err(Error::UploadSpent)), "{again:?}");
    for path in ["/away", "/see"] {
        assert_eq!(post(path).await.unwrap().text(), "taken");
        let seen = server.seen().pop().unwrap();
        assert_eq!((seen.method.as_str(), seen.body.len()), ("GET", 0));
    }
    let before = server.seen().len();
    assert_eq!(post("/refused").await.unwrap().status, 503);
    assert_eq!(server.seen().len(), before + 1);
}

#[tokio::test]
async fn an_answer_that_comes_before_the_http1_body_is_out_is_read() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let early = tokio::spawn(async move {
        let (mut io, _) = listener.accept().await.unwrap();
        io.read_u8().await.unwrap();
        let refusal = "HTTP/1.1 413 Payload Too Large\r\ncontent-length: 3\r\n\r\nbig";
        io.write_all(refusal.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
    });
    let server = Server::start(reply).await;
    let session = server.chrome().build().unwrap();
    let request = session.post(&format!("http://127.0.0.1:{port}/"));
    let long = request.body_reader(tokio::io::repeat(b'x'), Some(50_000_000));
    let answer = long.send().await.unwrap();
    assert_eq!((answer.status, answer.text()), (413, "big".into()));
    early.await.unwrap();
}
