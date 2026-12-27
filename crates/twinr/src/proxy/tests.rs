use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::connect::status_code;
use super::{Kind, Proxy};
use crate::Error;
use crate::address::PrivateAddresses;
use crate::pool::Origin;
use crate::resolver::{Names, Resolver};

#[test]
fn proxy_urls_give_an_address_and_basic_credentials() {
    let proxy = Proxy::parse("http://us%40er:p%3Ass@de.proxy.example:8000").unwrap();
    assert_eq!(proxy.address.authority(), "de.proxy.example:8000");
    let Kind::Http { preemptive_basic } = &proxy.kind else {
        panic!("{proxy:?}");
    };
    assert_eq!(preemptive_basic.as_deref(), Some("dXNAZXI6cDpzcw=="));
    assert!(!format!("{proxy:?}").contains("dXN"));
    assert_eq!(
        Proxy::parse("http://[::1]:3128").unwrap().address.host,
        "::1"
    );
    let plain = Proxy::parse("http://proxy.example").unwrap();
    assert_eq!(plain.address.port, 80);
    assert!(matches!(
        plain.kind,
        Kind::Http {
            preemptive_basic: None
        }
    ));
    for text in [
        "socks4://proxy.example:1080",
        "proxy:80",
        "socks5://:password@proxy.example",
    ] {
        let refused = Proxy::parse(text);
        assert!(matches!(refused, Err(Error::InvalidProxy(_))), "{text}");
    }
    let secure = Proxy::parse("https://user:hunter2@proxy.example").unwrap();
    assert!(secure.is_tls());
    assert_eq!(secure.address().authority(), "proxy.example:443");
    let printed = format!("{secure:?}");
    assert!(printed.contains("https") && printed.contains("<redacted>"));
    assert!(!printed.contains("dXNlcjpodW50"), "{printed}");
    let long = "u".repeat(256);
    let refused = Proxy::parse(&format!("socks5://{long}:p@proxy.example"));
    assert!(matches!(refused, Err(Error::InvalidProxy(_))));
}

#[test]
fn socks_urls_choose_who_resolves_names_and_keep_credentials_out_of_debug() {
    let local = Proxy::parse("socks5://q%3Aqq:hunter2@[::1]").unwrap();
    assert_eq!(local.address.authority(), "[::1]:1080");
    let printed = format!("{local:?}");
    assert!(printed.contains("socks5") && printed.contains("<redacted>"));
    assert!(
        !printed.contains("hunter2") && !printed.contains("qq"),
        "{printed}"
    );
    let escaped = Proxy::parse("socks5h://%6cocal%2Dproxy.example").unwrap();
    assert_eq!(escaped.address.host, "local-proxy.example");
    let international = Proxy::parse("socks5://B\u{fc}cher.example:1").unwrap();
    assert_eq!(international.address.host, "xn--bcher-kva.example");
    let remote = Proxy::parse("socks5h://proxy.example:9050").unwrap();
    assert_eq!(remote.address.authority(), "proxy.example:9050");
    assert!(format!("{remote:?}").contains("socks5h"));
    assert!(format!("{remote:?}").contains("credentials: None"));
}

#[test]
fn status_lines_need_three_digits() {
    let code = |line: &str| status_code(format!("{line}\r\n\r\n").as_bytes()).ok();
    assert_eq!(code("HTTP/1.1 200 Connection established"), Some(200));
    assert_eq!(
        code("HTTP/1.0 407 Proxy Authentication Required"),
        Some(407)
    );
    assert_eq!(code("HTTP/1.1 204"), Some(204));
    for broken in [
        "HTTP/1.1 2xx OK",
        "HTTP/1.1 20 OK",
        "HTTP/1.1 2000 OK",
        "HTTP/2 200 OK",
    ] {
        assert_eq!(code(broken), None, "{broken}");
    }
}

/// A proxy that, for each step, reads the bytes it expects and sends its answer, then echoes
/// five bytes of the tunnel when `echo`, or else hangs up.
async fn scripted(steps: Vec<(Vec<u8>, Vec<u8>)>, echo: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        for (expect, answer) in steps {
            let mut got = vec![0; expect.len()];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(got, expect);
            client.write_all(&answer).await.unwrap();
        }
        let mut echoed = [0; 5];
        if echo && client.read_exact(&mut echoed).await.is_ok() {
            client.write_all(&echoed).await.unwrap();
        }
    });
    port
}

fn allowed() -> Names {
    Names {
        resolver: Resolver::new(),
        pins: std::collections::HashMap::new(),
        private: PrivateAddresses::Allow,
        name_to_proxy: false,
    }
}

fn target(host: &str) -> Origin {
    Origin {
        tls: true,
        host: host.to_owned(),
        port: 443,
    }
}

async fn tunnel(scheme: &str, port: u16, host: &str) -> Result<tokio::net::TcpStream, Error> {
    let proxy = Proxy::parse(&format!("{scheme}127.0.0.1:{port}")).unwrap();
    proxy.connect(&target(host), None, &allowed()).await
}

fn by_name(host: &str) -> Vec<u8> {
    let mut request = vec![5, 1, 0, 3, u8::try_from(host.len()).unwrap()];
    request.extend(host.as_bytes());
    request.extend([1, 0xbb]);
    request
}

const GREETING: [u8; 3] = [5, 1, 0];
const BOUND_V4: [u8; 10] = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];

#[tokio::test]
async fn socks5h_sends_the_name_and_credentials_and_reads_any_bound_address() {
    let mut login = vec![1, 5];
    login.extend(b"alice\x07hunter2");
    let mut bound = vec![5, 0, 0, 3, 4];
    bound.extend(b"bind\x00\x50");
    let steps = vec![
        (vec![5, 1, 2], vec![5, 2]),
        (login, vec![1, 0]),
        (by_name("example.com"), bound),
    ];
    let port = scripted(steps, true).await;
    let mut stream = tunnel("socks5h://alice:hunter2@", port, "example.com")
        .await
        .unwrap();
    stream.write_all(b"hello").await.unwrap();
    let mut echoed = [0; 5];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"hello");
}

#[tokio::test]
async fn socks5_resolves_locally_and_sends_an_address() {
    let mut bound_v6 = vec![5, 0, 0, 4];
    bound_v6.extend([0; 18]);
    let steps = vec![
        (GREETING.to_vec(), vec![5, 0]),
        (vec![5, 1, 0, 1, 127, 0, 0, 1, 1, 0xbb], bound_v6),
    ];
    let port = scripted(steps, true).await;
    tunnel("socks5://", port, "127.0.0.1").await.unwrap();
}

#[tokio::test]
async fn an_ip_literal_goes_to_a_remote_resolver_as_an_address() {
    let mut request = vec![5, 1, 0, 4];
    request.extend([0; 15]);
    request.extend([1, 1, 0xbb]);
    let steps = vec![
        (GREETING.to_vec(), vec![5, 0]),
        (request, BOUND_V4.to_vec()),
    ];
    let port = scripted(steps, true).await;
    tunnel("socks5h://", port, "::1").await.unwrap();
}

async fn refusal(steps: Vec<(Vec<u8>, Vec<u8>)>, credentials: &str) -> Error {
    let port = scripted(steps, false).await;
    let scheme = format!("socks5h://{credentials}");
    tunnel(&scheme, port, "a.test").await.unwrap_err()
}

#[tokio::test]
async fn refusals_and_broken_replies_are_typed() {
    let no_method = refusal(vec![(GREETING.to_vec(), vec![5, 0xff])], "").await;
    assert!(
        matches!(no_method, Error::ProxyRefused(407)),
        "{no_method:?}"
    );

    let login = vec![
        (vec![5, 1, 2], vec![5, 2]),
        (vec![1, 1, b'u', 1, b'p'], vec![1, 1]),
    ];
    let bad_login = refusal(login, "u:p@").await;
    assert!(
        matches!(bad_login, Error::ProxyRefused(407)),
        "{bad_login:?}"
    );

    let socks_versioned_login = vec![
        (vec![5, 1, 2], vec![5, 2]),
        (vec![1, 1, b'u', 1, b'p'], vec![5, 1]),
    ];
    let wrong_version = refusal(socks_versioned_login, "u:p@").await;
    assert!(
        matches!(wrong_version, Error::ProxyFailed(_)),
        "{wrong_version:?}"
    );

    let unoffered = refusal(vec![(GREETING.to_vec(), vec![5, 2])], "").await;
    assert!(matches!(unoffered, Error::ProxyFailed(_)), "{unoffered:?}");

    let ask = |reply: Vec<u8>| vec![(GREETING.to_vec(), vec![5, 0]), (by_name("a.test"), reply)];
    let ruleset = refusal(ask(vec![5, 2, 0, 1]), "").await;
    assert!(matches!(ruleset, Error::ProxyRefused(2)), "{ruleset:?}");

    let unknown = refusal(ask(vec![5, 0, 0, 9]), "").await;
    assert!(matches!(unknown, Error::ProxyFailed(_)), "{unknown:?}");

    let cut = refusal(ask(vec![5, 0, 0, 1, 1, 2]), "").await;
    assert!(matches!(cut, Error::ProxyFailed(_)), "{cut:?}");

    let http = refusal(
        vec![(GREETING.to_vec(), b"HTTP/1.1 400 Bad\r\n\r\n".to_vec())],
        "",
    )
    .await;
    assert!(matches!(http, Error::ProxyFailed(_)), "{http:?}");
}

async fn http_answer(answer: &[u8]) -> Result<tokio::net::TcpStream, Error> {
    let connect =
        b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\nProxy-Connection: keep-alive\r\n\r\n";
    let port = scripted(vec![(connect.to_vec(), answer.to_vec())], false).await;
    tunnel("http://", port, "a.test").await
}

#[tokio::test]
async fn an_http_refusal_with_a_body_keeps_its_status_and_a_tunnel_must_start_clean() {
    let blocked =
        http_answer(b"HTTP/1.1 452 status code 452\r\nContent-Length: 7\r\n\r\nblocked").await;
    assert!(
        matches!(blocked, Err(Error::ProxyRefused(452))),
        "{blocked:?}"
    );
    let early = http_answer(b"HTTP/1.1 200 OK\r\n\r\nearly").await;
    assert!(matches!(early, Err(Error::ProxyFailed(_))), "{early:?}");
    assert!(http_answer(b"HTTP/1.1 200 OK\r\n\r\n").await.is_ok());
}

mod ordering;
