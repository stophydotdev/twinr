//! Client hints an origin asks for with `Accept-CH`, end to end.

use super::chromium_session;
use super::server::{Reply, Seen, Server, recording};

fn route(seen: &Seen) -> Reply {
    match seen.path.as_str() {
        "/ask" => Reply::ok("asked").with(
            "accept-ch",
            "Sec-CH-UA-Full-Version-List, sec-ch-ua-arch, Sec-CH-UA-Bitness, DPR",
        ),
        "/forget" => Reply::ok("forgot").with("accept-ch", ""),
        _ => Reply::ok("ok"),
    }
}

/// Each request's `sec-ch-ua*` headers in the order sent.
fn hints(seen: &Seen) -> String {
    seen.names("sec-ch-ua")
        .iter()
        .map(|name| format!("{name}: {}", seen.header(name).unwrap_or_default()))
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
async fn hints_an_origin_asks_for_go_to_that_origin_in_chrome_order() {
    let (log, handler) = recording(route);
    let server = Server::start(handler).await;
    let (other_log, other_handler) = recording(route);
    let other = Server::start(other_handler).await;
    let session = chromium_session(server.roots.clone()).build().unwrap();
    for path in ["/ask", "/echo", "/forget", "/echo"] {
        session.get(&server.url(path)).send().await.unwrap();
    }
    session.get(&other.url("/echo")).send().await.unwrap();
    let low_entropy = "sec-ch-ua: \"Not:A-Brand\";v=\"8\", \"Chromium\";v=\"156\"\n\
                       sec-ch-ua-mobile: ?0\n";
    let asked = format!(
        "{low_entropy}sec-ch-ua-arch: \"x86\"\nsec-ch-ua-platform: \"Linux\"\n\
         sec-ch-ua-bitness: \"64\"\nsec-ch-ua-full-version-list: \
         \"Not:A-Brand\";v=\"8.0.0.0\", \"Chromium\";v=\"156.0.8078.129\""
    );
    let plain = format!("{low_entropy}sec-ch-ua-platform: \"Linux\"");
    let sent: Vec<String> = log.lock().unwrap().iter().map(hints).collect();
    assert_eq!(sent, [plain.clone(), asked.clone(), asked, plain.clone()]);
    let elsewhere: Vec<String> = other_log.lock().unwrap().iter().map(hints).collect();
    assert_eq!(elsewhere, [plain]);
}
