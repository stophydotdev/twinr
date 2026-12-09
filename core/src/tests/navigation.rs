//! Redirects, cookies, content decoding and the locale, end to end against an in-process server.

use std::time::Duration;

use super::server::{Reply, Seen, Server};
use super::{PAGE, chromium_session, encoded};
use crate::{Cookie, Error, Verdict};

fn redirect(status: u16, to: &str) -> Reply {
    Reply {
        status,
        headers: vec![("location", to.to_owned())],
        body: Vec::new(),
    }
}

fn cookies(seen: &Seen) -> String {
    let crumbs: Vec<&str> = seen
        .headers
        .iter()
        .filter(|(name, _)| name == "cookie")
        .map(|(_, value)| value.as_str())
        .collect();
    crumbs.join("; ")
}

fn route(seen: &Seen) -> Reply {
    match seen.path.as_str() {
        "/form" => redirect(302, "/landed").with("set-cookie", "visited=1; Path=/"),
        "/landed" => redirect(307, "/final?x=1"),
        "/keep" => redirect(307, "/final"),
        "/loop" => redirect(302, "/loop"),
        "/set" => Reply::ok("set").with("set-cookie", "session=abc; Path=/; Secure; HttpOnly"),
        "/busy" => Reply {
            status: 429,
            headers: vec![("retry-after", "5".to_owned())],
            body: Vec::new(),
        },
        path if path.starts_with("/encoded/") => {
            let coding = path.trim_start_matches("/encoded/");
            Reply::ok(encoded(coding)).with("content-encoding", coding)
        }
        _ => {
            let header = |name| seen.header(name).unwrap_or("-");
            let echo = format!(
                "{} {} cookie={} site={} type={} origin={} language={} encoding={} body={}",
                seen.method,
                seen.path,
                cookies(seen),
                header("sec-fetch-site"),
                header("content-type"),
                header("origin"),
                header("accept-language"),
                header("accept-encoding"),
                String::from_utf8_lossy(&seen.body),
            );
            Reply::ok(echo)
        }
    }
}

#[tokio::test]
async fn redirects_change_method_carry_cookies_and_keep_sec_fetch_site() {
    let server = Server::start(|seen| route(&seen)).await;
    let session = chromium_session(server.roots.clone()).build().unwrap();
    let posted = session
        .request("POST", &server.url("/form"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("origin", format!("https://localhost:{}", server.port))
        .body("a=1")
        .send()
        .await
        .unwrap();
    assert_eq!(posted.url.as_str(), server.url("/final?x=1"));
    assert_eq!(
        posted.text(),
        "GET /final?x=1 cookie=visited=1 site=none type=- origin=- \
         language=en-US,en;q=0.9 encoding=gzip, deflate, br, zstd body="
    );

    let kept = session
        .request("POST", &server.url("/keep"))
        .body("abc")
        .send()
        .await
        .unwrap();
    assert!(kept.text().starts_with("POST /final "), "{}", kept.text());
    assert!(kept.text().ends_with("body=abc"), "{}", kept.text());

    let short = chromium_session(server.roots.clone())
        .max_redirects(3)
        .build()
        .unwrap();
    let looped = short.get(&server.url("/loop")).send().await;
    assert!(
        matches!(looped, Err(Error::TooManyRedirects(3))),
        "{looped:?}"
    );
}

#[tokio::test]
async fn cookies_round_trip_through_export_and_import() {
    let server = Server::start(|seen| route(&seen)).await;
    let session = chromium_session(server.roots.clone()).build().unwrap();
    let clearance: Vec<Cookie> = serde_json::from_str(
        r#"[{"name": "cf_clearance", "value": "xyz", "domain": "localhost", "path": "/",
             "expires": -1, "httpOnly": true, "secure": true, "sameSite": "None"}]"#,
    )
    .unwrap();
    session.import_cookies(clearance).unwrap();
    session.get(&server.url("/set")).send().await.unwrap();
    let echoed = session.get(&server.url("/echo")).send().await.unwrap();
    assert!(
        echoed
            .text()
            .contains(" cookie=cf_clearance=xyz; session=abc "),
        "{}",
        echoed.text()
    );

    let exported = session.export_cookies();
    let set = exported
        .iter()
        .find(|cookie| cookie.name == "session")
        .unwrap();
    assert_eq!((set.domain.as_str(), set.path.as_str()), ("localhost", "/"));
    assert!(set.http_only && set.secure);

    let json = serde_json::to_string(&exported).unwrap();
    let fresh = chromium_session(server.roots.clone()).build().unwrap();
    fresh
        .import_cookies(serde_json::from_str::<Vec<Cookie>>(&json).unwrap())
        .unwrap();
    let again = fresh.get(&server.url("/echo")).send().await.unwrap();
    assert!(
        again.text().contains("cf_clearance=xyz"),
        "{}",
        again.text()
    );
    assert!(again.text().contains("session=abc"), "{}", again.text());

    let manual = session
        .get(&server.url("/echo"))
        .header("cookie", "a=1")
        .send()
        .await;
    assert!(matches!(manual, Err(Error::InvalidHeader(_))), "{manual:?}");
}

#[tokio::test]
async fn every_encoding_chrome_advertises_decodes() {
    let server = Server::start(|seen| route(&seen)).await;
    let session = chromium_session(server.roots.clone()).build().unwrap();
    for coding in ["gzip", "deflate", "br", "zstd"] {
        let page = session
            .get(&server.url(&format!("/encoded/{coding}")))
            .send()
            .await
            .unwrap();
        assert_eq!(page.body, PAGE, "{coding}");
        assert_eq!(page.header("content-encoding"), Some(coding));
    }
}

#[tokio::test]
async fn the_locale_sets_accept_language_and_verdicts_come_back() {
    let server = Server::start(|seen| route(&seen)).await;
    let german = chromium_session(server.roots.clone())
        .locale("de-DE")
        .build()
        .unwrap();
    let page = german.get(&server.url("/echo")).send().await.unwrap();
    assert!(
        page.text().contains(" language=de-DE,de;q=0.9 "),
        "{}",
        page.text()
    );
    let busy = german.get(&server.url("/busy")).send().await.unwrap();
    assert_eq!(
        busy.verdict,
        Verdict::Throttled {
            retry_after: Some(Duration::from_secs(5))
        }
    );
}
