use super::super::server::{Reply, Seen, Server};
use super::bounded;
use crate::{Browser, Cookie, Error, Os, PrivateAddresses, Resend, Session, Verdict};

const CHALLENGE: &str = "<html><head><title>Just a moment...</title></head><body><script>window._cf_chl_opt={}</script></body></html>";

/// Walls any Chrome user agent, as a site that turned one identity away does.
fn walls_chrome(seen: &Seen) -> Reply {
    if !seen.header("user-agent").contains("Chrome/") {
        return Reply::ok("the page");
    }
    let challenge = Reply::ok(CHALLENGE).with("content-type", "text/html");
    challenge.with("cf-mitigated", "challenge")
}

/// Answers a generic page asking for `Sec-CH-UA-Arch` as critical until a request carries it.
fn asks_for_arch(seen: &Seen) -> Reply {
    if seen.header("sec-ch-ua-arch") != "-" {
        return Reply::ok("hinted");
    }
    let generic = Reply::ok("generic").with("accept-ch", "Sec-CH-UA-Arch");
    generic.with("critical-ch", "Sec-CH-UA-Arch")
}

#[tokio::test]
async fn after_a_wall_a_new_firefox_session_reads_the_page_with_firefox_bytes_and_no_client_hints()
{
    let server = Server::start(walls_chrome).await;
    let walled = bounded(server.session().get(&server.url("/item")).send())
        .await
        .unwrap();
    assert!(
        matches!(walled.verdict, Verdict::Walled { .. }),
        "{:?}",
        walled.verdict
    );
    let firefox = Session::builder()
        .browser(Browser::Firefox)
        .os(Os::Linux)
        .roots(server.roots.clone());
    let firefox = firefox
        .private_addresses(PrivateAddresses::Allow)
        .build()
        .unwrap();
    let page = bounded(firefox.get(&server.url("/item")).send())
        .await
        .unwrap();
    assert_eq!(
        (page.text().as_ref(), page.verdict),
        ("the page", Verdict::Ok)
    );
    let sent = server.seen().pop().unwrap();
    assert!(
        sent.header("user-agent").contains("Firefox/"),
        "{}",
        sent.header("user-agent")
    );
    assert!(
        sent.headers
            .iter()
            .all(|(name, _)| !name.starts_with("sec-ch-ua"))
    );
    assert_eq!(
        server.connections(),
        2,
        "the new identity dials its own connection"
    );
}

#[tokio::test]
async fn critical_ch_resends_once_per_session_and_a_fresh_session_asks_again() {
    let server = Server::start(asks_for_arch).await;
    let session = server.session();
    let first = bounded(session.get(&server.url("/")).send()).await.unwrap();
    assert_eq!(first.text(), "hinted");
    assert!(
        matches!(first.attempts[0].resent, Some(Resend::CriticalCh(_))),
        "{:?}",
        first.attempts
    );
    let second = bounded(session.get(&server.url("/")).send()).await.unwrap();
    assert_eq!(
        (second.text().as_ref(), second.attempts.len()),
        ("hinted", 1)
    );
    let fresh = bounded(server.session().get(&server.url("/")).send())
        .await
        .unwrap();
    assert_eq!(
        fresh.attempts.len(),
        2,
        "hint memory lives in the session that learned it"
    );
    assert_eq!(server.seen().len(), 5);
}

#[tokio::test]
async fn each_try_has_its_own_jar_and_cookies_a_browser_earned_go_out_once_imported() {
    let server = Server::start(|seen| match seen.path.as_str() {
        "/login" => Reply::ok("in").with("set-cookie", "sid=42; Path=/; Secure; HttpOnly"),
        _ => Reply::ok(seen.cookies()),
    })
    .await;
    let first = server.session();
    bounded(first.get(&server.url("/login")).send())
        .await
        .unwrap();
    let echoed = bounded(first.get(&server.url("/echo")).send())
        .await
        .unwrap();
    assert_eq!(echoed.text(), "sid=42");
    let fresh = server.session();
    assert_eq!(
        bounded(fresh.get(&server.url("/echo")).send())
            .await
            .unwrap()
            .text(),
        "-"
    );
    let earned: Cookie = serde_json::from_str(
        r#"{"name":"cf_clearance","value":"abc","domain":"localhost","path":"/","expires":4102444800,"httpOnly":true,"secure":true,"sameSite":"None","size":15}"#,
    )
    .unwrap();
    fresh
        .import_cookies(first.export_cookies().into_iter().chain([earned]))
        .unwrap();
    let sent = bounded(fresh.get(&server.url("/echo")).send())
        .await
        .unwrap();
    let text = sent.text().into_owned();
    let mut crumbs: Vec<&str> = text.split("; ").collect();
    crumbs.sort_unstable();
    assert_eq!(crumbs, ["cf_clearance=abc", "sid=42"]);
}

#[tokio::test]
async fn a_post_with_its_own_headers_and_body_goes_out_as_given_and_language_is_the_sessions() {
    let server =
        Server::start(|seen| Reply::ok(format!("{} {}", seen.method, seen.body.len()))).await;
    let session = server.chrome().locale("de-DE").build().unwrap();
    let sent = session
        .request("POST", &server.url("/api"))
        .header("authorization", "Bearer t")
        .header("content-type", "application/json")
        .body(r#"{"q":"x"}"#);
    let page = bounded(sent.send()).await.unwrap();
    assert_eq!(page.text(), "POST 9");
    let seen = server.seen().pop().unwrap();
    assert_eq!(seen.header("authorization"), "Bearer t");
    assert!(
        seen.header("accept-language").starts_with("de-DE"),
        "{}",
        seen.header("accept-language")
    );
    assert_eq!(seen.header("content-type"), "application/json");
    let per_request = session
        .get(&server.url("/"))
        .header("accept-language", "fr-FR");
    let refused = bounded(per_request.send()).await;
    assert!(matches!(refused, Err(Error::Conflict(_))), "{refused:?}");
}

#[tokio::test]
async fn a_user_agent_that_contradicts_the_persona_is_refused_before_dialing() {
    let server = Server::start(|_| Reply::ok("never")).await;
    let session = server.session();
    let custom = session
        .get(&server.url("/"))
        .header("user-agent", "ExampleBot/1.0");
    let refused = bounded(custom.send()).await;
    assert!(matches!(refused, Err(Error::Conflict(_))), "{refused:?}");
    assert_eq!(server.connections(), 0);
}
