//! Every hop of a navigation, end to end: methods, bodies, `origin`, `referer`, fetch metadata
//! and `SameSite` cookies.

use super::chromium_session;
use super::server::{Reply, Seen, Server, recording};

/// The headers of one hop that change across a navigation, `-` for one not sent.
fn hop(seen: &Seen) -> String {
    let header = |name| seen.header(name).unwrap_or("-");
    format!(
        "{} {} site={} origin={} referer={} type={} length={} cache={} cookie={} body={}",
        seen.method,
        seen.path,
        header("sec-fetch-site"),
        header("origin"),
        header("referer"),
        header("content-type"),
        header("content-length"),
        header("cache-control"),
        seen.cookies(),
        String::from_utf8_lossy(&seen.body),
    )
}

fn route(seen: &Seen) -> Reply {
    match seen.path.as_str() {
        "/form" => Reply::redirect(302, "/landed").with("set-cookie", "visited=1; Path=/"),
        "/landed" => Reply::redirect(307, "/final?x=1"),
        "/keep" => Reply::redirect(307, "/final"),
        "/strict" => Reply::redirect(302, "/final"),
        "/private" => Reply::redirect(302, "/final").with("referrer-policy", "bogus, no-referrer"),
        "/set" => Reply::ok("set")
            .with("set-cookie", "strict=1; SameSite=Strict; Secure; Path=/")
            .with("set-cookie", "lax=1; SameSite=Lax; Secure; Path=/"),
        _ => Reply::ok("ok"),
    }
}

#[tokio::test]
async fn each_hop_of_a_form_post_is_what_chrome_sends() {
    let (log, handler) = recording(route);
    let server = Server::start(handler).await;
    let session = chromium_session(server.roots.clone()).build().unwrap();
    let origin = format!("https://localhost:{}", server.port);
    let posted = session
        .request("POST", &server.url("/form"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("referer", format!("{origin}/login"))
        .body("a=1")
        .send()
        .await
        .unwrap();
    assert_eq!(posted.url.as_str(), server.url("/final?x=1"));
    let hops: Vec<String> = log.lock().unwrap().iter().map(hop).collect();
    let referer = format!("{origin}/login");
    assert_eq!(
        hops,
        [
            format!(
                "POST /form site=same-origin origin={origin} referer={referer} \
                 type=application/x-www-form-urlencoded length=3 cache=max-age=0 cookie=- body=a=1"
            ),
            format!(
                "GET /landed site=same-origin origin=- referer={referer} type=- length=- \
                 cache=max-age=0 cookie=visited=1 body="
            ),
            format!(
                "GET /final?x=1 site=same-origin origin=- referer={referer} type=- length=- \
                 cache=max-age=0 cookie=visited=1 body="
            ),
        ]
    );
}

#[tokio::test]
async fn a_post_from_another_site_carries_its_origin_and_keeps_its_body_on_307() {
    let (log, handler) = recording(route);
    let server = Server::start(handler).await;
    let session = chromium_session(server.roots.clone()).build().unwrap();
    session
        .request("POST", &server.url("/keep"))
        .header("referer", "https://www.example.com/page")
        .body("abc")
        .send()
        .await
        .unwrap();
    let hops: Vec<String> = log.lock().unwrap().iter().map(hop).collect();
    assert_eq!(
        hops,
        [
            "POST /keep site=cross-site origin=https://www.example.com \
             referer=https://www.example.com/ type=- length=3 cache=max-age=0 cookie=- body=abc",
            "POST /final site=cross-site origin=https://www.example.com \
             referer=https://www.example.com/ type=- length=3 cache=max-age=0 cookie=- body=abc",
        ]
    );
}

#[tokio::test]
async fn every_hop_applies_the_referrer_policy_to_the_callers_referer() {
    let (log, handler) = recording(route);
    let server = Server::start(handler).await;
    let session = chromium_session(server.roots.clone()).build().unwrap();
    let secret = "https://user:pw@other.example/private?secret=1#top".to_owned();
    let same = format!("https://localhost:{}/from?x=1", server.port);
    let fragment = format!("{same}#part");
    for (path, referer) in [
        ("/strict", &secret),
        ("/private", &secret),
        ("/strict", &fragment),
    ] {
        let request = session
            .get(&server.url(path))
            .header("referer", referer.clone());
        request.send().await.unwrap();
    }
    let sent: Vec<String> = log
        .lock()
        .unwrap()
        .iter()
        .map(|seen| format!("{} {}", seen.path, seen.header("referer").unwrap_or("-")))
        .collect();
    assert_eq!(
        sent,
        [
            "/strict https://other.example/".to_owned(),
            "/final https://other.example/".to_owned(),
            "/private https://other.example/".to_owned(),
            "/final -".to_owned(),
            format!("/strict {same}"),
            format!("/final {same}"),
        ]
    );
}

#[tokio::test]
async fn a_cross_origin_307_sends_origin_null() {
    let (log, landing) = recording(|_| Reply::ok("landed"));
    let landed = Server::start(landing).await;
    let to = landed.url("/land");
    let first = Server::start(move |_| Reply::redirect(307, to.clone())).await;
    let session = chromium_session(landed.roots.clone()).build().unwrap();
    session
        .request("POST", &first.url("/hop"))
        .header("origin", format!("https://localhost:{}", first.port))
        .body("x")
        .send()
        .await
        .unwrap();
    let hops: Vec<String> = log.lock().unwrap().iter().map(hop).collect();
    assert_eq!(
        hops,
        [
            "POST /land site=same-site origin=null referer=- type=- length=1 cache=max-age=0 cookie=- body=x"
        ]
    );
}

#[tokio::test]
async fn strict_cookies_stay_home_on_a_cross_site_navigation() {
    let (log, handler) = recording(route);
    let server = Server::start(handler).await;
    let session = chromium_session(server.roots.clone()).build().unwrap();
    session.get(&server.url("/set")).send().await.unwrap();
    let elsewhere = "https://www.example.com/";
    for method in ["GET", "POST"] {
        session
            .request(method, &server.url("/echo"))
            .header("referer", elsewhere)
            .send()
            .await
            .unwrap();
    }
    session.get(&server.url("/echo")).send().await.unwrap();
    let cookies: Vec<String> = log
        .lock()
        .unwrap()
        .iter()
        .skip(1)
        .map(|seen| format!("{} {}", seen.method, seen.cookies()))
        .collect();
    assert_eq!(cookies, ["GET lax=1", "POST -", "GET strict=1; lax=1"]);
}
