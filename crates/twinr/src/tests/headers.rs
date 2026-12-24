use std::time::Duration;

use super::chromium_session;
use super::navigation::route;
use super::server::{Seen, Server};
use crate::{Error, Verdict};

#[tokio::test]
async fn hints_an_origin_asks_for_go_to_that_origin_in_chrome_order() {
    let server = Server::start(route).await;
    let other = Server::start(route).await;
    let session = server.session();
    for path in ["/ask", "/echo", "/forget", "/echo"] {
        session.get(&server.url(path)).send().await.unwrap();
    }
    session.get(&other.url("/echo")).send().await.unwrap();
    let hints = |seen: &Seen| {
        let sent = seen
            .headers
            .iter()
            .filter(|(name, _)| name.starts_with("sec-ch-ua"));
        let sent: Vec<String> = sent
            .map(|(name, value)| format!("{name}: {value}"))
            .collect();
        sent.join("\n")
    };
    let low_entropy = "sec-ch-ua: \"Not:A-Brand\";v=\"8\", \"Chromium\";v=\"156\", \"Google Chrome\";v=\"156\"\n\
                       sec-ch-ua-mobile: ?0\n";
    let asked = format!(
        "{low_entropy}sec-ch-ua-arch: \"x86\"\nsec-ch-ua-platform: \"Linux\"\n\
         sec-ch-ua-bitness: \"64\"\nsec-ch-ua-full-version-list: \
         \"Not:A-Brand\";v=\"8.0.0.0\", \"Chromium\";v=\"156.0.8078.79\", \"Google Chrome\";v=\"156.0.8078.79\""
    );
    let plain = format!("{low_entropy}sec-ch-ua-platform: \"Linux\"");
    let sent: Vec<String> = server.seen().iter().map(hints).collect();
    assert_eq!(sent, [plain.clone(), asked.clone(), asked, plain.clone()]);
    assert_eq!(other.seen().iter().map(hints).collect::<Vec<_>>(), [plain]);
}

#[tokio::test]
async fn a_request_may_repeat_but_never_contradict_what_the_session_sends() {
    let server = Server::start(route).await;
    let german = chromium_session(server.roots.clone())
        .locale("de-DE")
        .build()
        .unwrap();
    let page = german.get(&server.url("/echo")).send().await.unwrap();
    assert_eq!(page.text(), "de-DE,de;q=0.9 -");
    let agent = german
        .persona()
        .navigation_header("user-agent")
        .unwrap()
        .to_owned();
    let agreeing = german.get(&server.url("/echo")).header("User-Agent", agent);
    let agreeing = agreeing
        .header("accept-language", "de-DE,de;q=0.9")
        .header("priority", "u=0, i");
    agreeing
        .header("sec-ch-ua-arch", "\"x86\"")
        .send()
        .await
        .unwrap();
    let arch = server
        .seen()
        .last()
        .map(|seen| seen.header("sec-ch-ua-arch").to_owned());
    assert_eq!(arch.as_deref(), Some("\"x86\""));
    for (name, value) in CONTRADICTING {
        let refused = german
            .get(&server.url("/"))
            .header(name, value)
            .send()
            .await;
        assert!(
            matches!(refused, Err(Error::Conflict(_))),
            "{name}: {refused:?}"
        );
    }
    for name in [
        "host",
        "connection",
        "keep-alive",
        "transfer-encoding",
        "upgrade",
        "te",
    ] {
        let refused = german
            .get("https://127.0.0.1:1/")
            .header(name, "close")
            .send()
            .await;
        assert!(
            matches!(refused, Err(Error::InvalidHeader(_))),
            "{name}: {refused:?}"
        );
    }
    let short = chromium_session(server.roots.clone())
        .max_redirects(3)
        .build()
        .unwrap();
    let looped = short.get(&server.url("/loop")).send().await;
    assert!(
        matches!(looped, Err(Error::TooManyRedirects(3))),
        "{looped:?}"
    );
    let busy = german.get(&server.url("/busy")).send().await.unwrap();
    let wait = Some(Duration::from_secs(5));
    assert_eq!(busy.verdict(), Verdict::Throttled { retry_after: wait });
}

const CONTRADICTING: [(&str, &str); 6] = [
    ("user-agent", "curl/8.0"),
    ("sec-ch-ua", "\"Chromium\";v=\"120\""),
    ("sec-ch-ua-arch", "\"arm\""),
    ("sec-ch-ua-unheard-of", "?0"),
    ("accept-language", "en-US,en;q=0.9"),
    ("priority", "u=1"),
];

#[tokio::test]
async fn an_override_takes_the_personas_slot_once_and_only_for_identity_headers() {
    let server = Server::start(route).await;
    let german = chromium_session(server.roots.clone())
        .locale("de-DE")
        .build()
        .unwrap();
    german.get(&server.url("/ask")).send().await.unwrap();
    german.get(&server.url("/echo")).send().await.unwrap();
    let mut overriding = german.get(&server.url("/echo")).header(
        "user-agent",
        german
            .persona()
            .navigation_header("user-agent")
            .unwrap()
            .to_owned(),
    );
    for (name, value) in CONTRADICTING {
        overriding = overriding.override_header(&name.to_ascii_uppercase(), value);
    }
    overriding.send().await.unwrap();
    let requests = server.seen();
    let [.., persona, overridden] = requests.as_slice() else {
        panic!("{requests:?}")
    };
    for (name, value) in CONTRADICTING {
        let sent = overridden.headers.iter().filter(|(sent, _)| sent == name);
        let sent: Vec<&str> = sent.map(|(_, sent)| sent.as_str()).collect();
        assert_eq!(sent, [value], "{name}");
    }
    let names = |request: &Seen| -> Vec<String> {
        let names = request.headers.iter().map(|(name, _)| name.clone());
        names
            .filter(|name| name != "sec-ch-ua-unheard-of")
            .collect()
    };
    assert_eq!(names(overridden), names(persona));

    for name in ["referer", "accept", "cookie"] {
        let refused = german
            .get("https://127.0.0.1:1/")
            .override_header(name, "x")
            .send()
            .await;
        assert!(
            matches!(refused, Err(Error::InvalidHeader(_))),
            "{name}: {refused:?}"
        );
    }
}
