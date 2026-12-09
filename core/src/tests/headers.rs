//! What a request may set itself, end to end: identity headers, connection and proxy headers,
//! and `content-length`.

use super::chromium_session;
use super::server::{Reply, Seen, Server};
use crate::Error;

fn echo(names: &'static [&'static str]) -> impl Fn(Seen) -> Reply {
    move |seen| {
        let values: Vec<&str> = names
            .iter()
            .map(|name| seen.header(name).unwrap_or("-"))
            .collect();
        Reply::ok(values.join(" | "))
    }
}

#[tokio::test]
async fn identity_headers_must_agree_with_the_persona() {
    let server = Server::start(echo(&["user-agent", "accept-language", "sec-ch-ua-arch"])).await;
    let session = chromium_session(server.roots.clone())
        .locale("de-DE")
        .build()
        .unwrap();
    let agent = session.persona().navigation_header("user-agent").unwrap();
    let agreeing = session
        .get(&server.url("/"))
        .header("User-Agent", agent.to_owned())
        .header("accept-language", "de-DE,de;q=0.9")
        .header("priority", "u=0, i")
        .header("sec-ch-ua-arch", "\"x86\"")
        .send()
        .await
        .unwrap();
    assert_eq!(
        agreeing.text(),
        format!("{agent} | de-DE,de;q=0.9 | \"x86\"")
    );
    let contradictions = [
        ("user-agent", "curl/8.0"),
        ("sec-ch-ua", "\"Chromium\";v=\"120\""),
        ("sec-ch-ua-platform", "\"Windows\""),
        ("sec-ch-ua-mobile", "?1"),
        ("sec-ch-ua-arch", "\"arm\""),
        ("sec-ch-ua-unheard-of", "?0"),
        ("accept-language", "en-US,en;q=0.9"),
        ("priority", "u=1"),
    ];
    for (name, value) in contradictions {
        let refused = session
            .get(&server.url("/"))
            .header(name, value)
            .send()
            .await;
        assert!(
            matches!(refused, Err(Error::Conflict(_))),
            "{name}: {refused:?}"
        );
    }
}

#[tokio::test]
async fn connection_headers_fail_before_dialing() {
    let server = Server::start(|_| Reply::ok("never")).await;
    let session = chromium_session(server.roots.clone()).build().unwrap();
    for name in [
        "connection",
        "keep-alive",
        "transfer-encoding",
        "upgrade",
        "te",
    ] {
        let refused = session
            .get("https://127.0.0.1:1/")
            .header(name, "close")
            .send()
            .await;
        assert!(
            matches!(refused, Err(Error::InvalidHeader(_))),
            "{name}: {refused:?}"
        );
    }
}

#[tokio::test]
async fn proxy_headers_never_reach_the_origin() {
    let server = Server::start(echo(&["proxy-authorization", "proxy-connection"])).await;
    let session = chromium_session(server.roots.clone()).build().unwrap();
    let page = session
        .get(&server.url("/"))
        .header("Proxy-Authorization", "Basic c2VjcmV0")
        .header("Proxy-Connection", "keep-alive")
        .send()
        .await
        .unwrap();
    assert_eq!(page.text(), "- | -");
}

#[tokio::test]
async fn an_empty_post_sends_content_length_zero() {
    let server = Server::start(echo(&["content-length"])).await;
    let session = chromium_session(server.roots.clone()).build().unwrap();
    let mut lengths = Vec::new();
    for method in ["POST", "PUT", "GET"] {
        let page = session.request(method, &server.url("/")).send().await;
        lengths.push(page.unwrap().text().into_owned());
    }
    assert_eq!(lengths, ["0", "0", "-"]);
}

#[tokio::test]
async fn request_debug_output_hides_credentials() {
    let server = Server::start(|_| Reply::ok("never")).await;
    let session = chromium_session(server.roots).build().unwrap();
    let request = session
        .get("https://user:hunter2@example.com/")
        .header("authorization", "Bearer s3cret")
        .header("proxy-authorization", "Basic c2VjcmV0");
    let shown = format!("{request:?}");
    for secret in ["hunter2", "s3cret", "c2VjcmV0"] {
        assert!(!shown.contains(secret), "{shown}");
    }
    assert!(shown.contains("authorization"), "{shown}");
}

#[tokio::test]
async fn a_post_sends_only_the_form_headers_its_persona_names() {
    let server = Server::start(echo(&["cache-control"])).await;
    let mut persona = super::chromium();
    persona.headers.post.clear();
    let session = crate::Session::builder(persona)
        .accept_tls_gaps(super::CHROMIUM_GAPS)
        .roots(server.roots.clone())
        .build()
        .unwrap();
    let page = session.request("POST", &server.url("/")).send().await;
    assert_eq!(page.unwrap().text(), "-");
}
