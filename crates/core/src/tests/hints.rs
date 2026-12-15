mod memory;

use serde::Deserialize;
use twinr_capture::http2::Http2Capture;

use super::profiles::profile;
use super::server::{Reply, Seen, Server};
use crate::{Browser, Persona, PrivateAddresses, Resend, Response, Session};

/// What `twinr-capture --client-hints` asks of every browser in `accept-ch` and `critical-ch`.
const ASKED: &str = "sec-ch-ua-arch, sec-ch-ua-bitness, sec-ch-ua-full-version, sec-ch-ua-full-version-list, sec-ch-ua-model, sec-ch-ua-platform-version, sec-ch-ua-wow64, sec-ch-ua-form-factor, sec-ch-ua-form-factors";

/// Chrome 159 restarting its navigation for `critical-ch`, on the capture server.
const CRITICAL_CH: &str = include_str!("../../../../profiles/chrome/159.critical-ch.json");
/// Chrome 159 navigating again once the capture server's `accept-ch` was kept.
const ACCEPT_CH: &str = include_str!("../../../../profiles/chrome/159.accept-ch.json");

#[derive(Deserialize)]
struct Golden {
    http2: Http2Capture,
}

fn golden(json: &str) -> Vec<(String, String)> {
    let golden: Golden = serde_json::from_str(json).unwrap();
    let request = golden.http2.request().unwrap();
    let fields = request
        .fields
        .iter()
        .filter(|field| !field.name.starts_with(':'));
    let field =
        |name: &str, value: &str| (name.to_owned(), value.replace("HeadlessChrome/", "Chrome/"));
    fields.map(|sent| field(&sent.name, &sent.value)).collect()
}

fn session(server: &Server, persona: Persona) -> Session {
    let roots = server.roots.clone();
    Session::builder()
        .persona(persona)
        .roots(roots)
        .private_addresses(PrivateAddresses::Allow)
        .build()
        .unwrap()
}

async fn get(session: &Session, server: &Server) -> Response {
    session.get(&server.url("/")).send().await.unwrap()
}

fn high_entropy(seen: &Seen) -> Vec<&str> {
    let low = ["sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"];
    let hints = seen.headers.iter().map(|(name, _)| name.as_str());
    hints
        .filter(|name| name.starts_with("sec-ch-ua") && !low.contains(name))
        .collect()
}

#[tokio::test]
async fn a_post_redirected_to_a_get_is_never_restarted() {
    let server = Server::start(|seen| match seen.method.as_str() {
        "POST" => Reply::status(303).with("location", "/done"),
        _ => Reply::ok("hinted")
            .with("accept-ch", ASKED)
            .with("critical-ch", ASKED),
    })
    .await;
    let chrome = session(&server, profile(Browser::Chrome, 159));
    let posted = chrome.request("POST", &server.url("/")).body("order");
    assert_eq!(posted.send().await.unwrap().status, 200);
    let methods: Vec<String> = server.seen().into_iter().map(|seen| seen.method).collect();
    assert_eq!(methods, ["POST", "GET"]);
}

#[tokio::test]
async fn critical_ch_restarts_once_and_accept_ch_is_kept_as_chrome_sends_them() {
    let server = Server::start(|_| {
        Reply::ok("hinted")
            .with("accept-ch", ASKED)
            .with("critical-ch", ASKED)
    })
    .await;
    let chrome = session(&server, profile(Browser::Chrome, 159));
    let page = get(&chrome, &server).await;
    let [first, restarted] = page.attempts.as_slice() else {
        panic!("{:?}", page.attempts);
    };
    let missing = ASKED
        .split(", ")
        .filter(|hint| *hint != "sec-ch-ua-form-factor");
    let missing = Resend::CriticalCh(missing.map(str::to_owned).collect());
    assert_eq!(
        (first.result.as_ref().ok(), first.resent.as_ref()),
        (Some(&200), Some(&missing))
    );
    assert_eq!(
        (restarted.result.as_ref().ok(), restarted.resent.as_ref()),
        (Some(&200), None)
    );
    get(&chrome, &server).await;
    let seen = server.seen();
    assert_eq!(high_entropy(&seen[0]), [""; 0]);
    assert_eq!(seen[1].headers, golden(CRITICAL_CH));
    assert_eq!(seen[2].headers, golden(ACCEPT_CH));
    assert_eq!(seen.len(), 3);
}

#[tokio::test]
async fn a_hint_the_persona_lacks_is_never_sent_nor_restarted_for() {
    let server = Server::start(|_| {
        let asked = Reply::ok("asked").with("accept-ch", "sec-ch-ua-arch, sec-ch-ua-bitness");
        asked.with("critical-ch", "sec-ch-ua-arch")
    })
    .await;
    let mut macos = profile(Browser::Chrome, 159);
    macos
        .headers
        .client_hints
        .retain(|(name, _)| name.as_str() != "sec-ch-ua-arch");
    let chrome = session(&server, macos);
    assert_eq!(get(&chrome, &server).await.attempts.len(), 1);
    get(&chrome, &server).await;
    let seen = server.seen();
    let sent: Vec<Vec<&str>> = seen.iter().map(high_entropy).collect();
    assert_eq!(sent, [vec![], vec!["sec-ch-ua-bitness"]]);
}

#[tokio::test]
async fn an_alps_accept_ch_frame_adds_its_hints_to_every_request_on_the_connection() {
    let asked = "sec-ch-ua-arch, sec-ch-ua-bitness, sec-ch-ua-full-version-list";
    let server = Server::start_alps(asked, |_| Reply::ok("framed")).await;
    let chrome = session(&server, profile(Browser::Chrome, 159));
    assert_eq!(get(&chrome, &server).await.attempts.len(), 1);
    get(&chrome, &server).await;
    let seen = server.seen();
    let chrome_159 = [
        "sec-ch-ua",
        "sec-ch-ua-mobile",
        "sec-ch-ua-platform",
        "upgrade-insecure-requests",
        "user-agent",
        "accept",
        "sec-ch-ua-arch",
        "sec-ch-ua-bitness",
        "sec-ch-ua-full-version-list",
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-user",
        "sec-fetch-dest",
        "accept-encoding",
        "accept-language",
        "priority",
    ];
    for request in &seen {
        let names: Vec<&str> = request
            .headers
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(names, chrome_159);
    }
    assert_eq!((seen.len(), server.connections()), (2, 1));
}

#[tokio::test]
async fn a_browser_without_client_hints_sends_none_and_never_restarts() {
    let server = Server::start(|_| {
        Reply::ok("hinted")
            .with("accept-ch", ASKED)
            .with("critical-ch", ASKED)
    })
    .await;
    let firefox = session(&server, profile(Browser::Firefox, 153));
    let page = get(&firefox, &server).await;
    assert_eq!(page.attempts.len(), 1, "{:?}", page.attempts);
    get(&firefox, &server).await;
    for seen in server.seen() {
        let names = seen.headers.iter().map(|(name, _)| name.as_str());
        assert_eq!(names.filter(|name| name.starts_with("sec-ch-")).count(), 0);
    }
}
