use super::server::{Reply, Seen, Server};
use super::subresources::{COOKIES, line};
use crate::{Error, Url};

fn site(seen: &Seen) -> Reply {
    let reply = Reply::ok("ok").with("access-control-allow-origin", "*");
    match seen.path.as_str() {
        "/set" => COOKIES
            .into_iter()
            .fold(reply, |reply, cookie| reply.with("set-cookie", cookie)),
        "/ask" => reply
            .with("accept-ch", "sec-ch-ua-arch")
            .with("critical-ch", "sec-ch-ua-arch"),
        _ => reply,
    }
}

fn page(url: &str) -> Url {
    Url::parse(url).unwrap()
}

#[tokio::test]
async fn a_frame_carries_the_cookies_of_every_page_above_it() {
    let server = Server::start(site).await;
    let session = server.chrome().build().unwrap();
    session.get(&server.url("/set")).send().await.unwrap();
    let tab = session.tab();
    tab.set_page(Some(page(&server.url("/top"))));
    let own = tab.frame().unwrap();
    own.open("/own").await.unwrap();
    own.fetch("GET", "/own-get").send().await.unwrap();
    tab.set_page(Some(page("https://h1.test/")));
    let other = tab.frame().unwrap();
    other.open(&server.url("/other")).await.unwrap();
    other.fetch("GET", "/other-get").send().await.unwrap();
    other.follow("/other-next").await.unwrap();
    let nested = other.frame().unwrap();
    nested.open("/nested").await.unwrap();
    let sent: Vec<String> = server.seen().iter().skip(1).map(line).collect();
    let (all, none) = ("plain=1; strict=1; none=1", "none=1");
    assert_eq!(
        sent,
        [
            format!("GET /own site=same-origin origin=- storage=- cookie={all}"),
            format!("GET /own-get site=same-origin origin=- storage=- cookie={all}"),
            format!("GET /other site=cross-site origin=- storage=active cookie={none}"),
            format!("GET /other-get site=same-origin origin=- storage=- cookie={none}"),
            format!("GET /other-next site=same-origin origin=- storage=active cookie={none}"),
            format!("GET /nested site=same-origin origin=- storage=active cookie={none}"),
        ]
    );
    let seen = server.seen();
    let user = |path: &str| {
        let seen = seen.iter().find(|seen| seen.path == path).unwrap();
        (seen.header("sec-fetch-dest"), seen.header("sec-fetch-user"))
    };
    assert_eq!(user("/other"), ("iframe", "-"), "the page loads it");
    assert_eq!(user("/other-next"), ("iframe", "?1"), "the user clicks");
}

#[tokio::test]
async fn a_frame_keeps_no_client_hints_and_no_cookies_but_none_from_another_site() {
    let server = Server::start(site).await;
    let session = server.chrome().build().unwrap();
    let tab = session.tab();
    tab.set_page(Some(page("https://h1.test/")));
    let frame = tab.frame().unwrap();
    frame.open(&server.url("/ask")).await.unwrap();
    frame.open(&server.url("/set")).await.unwrap();
    let kept: Vec<String> = session
        .export_cookies()
        .into_iter()
        .map(|c| c.name)
        .collect();
    assert_eq!(kept, ["none"]);
    let seen = server.seen();
    let hints = seen.iter().map(|seen| seen.header("sec-ch-ua-arch"));
    assert_eq!(hints.collect::<Vec<_>>(), ["-", "-"], "nor is it restarted");
    assert_eq!(tab.current(), Some(page("https://h1.test/")));
}

#[tokio::test]
async fn a_frame_needs_a_page_that_may_hold_it() {
    let server = Server::start(site).await;
    let tab = server.chrome().build().unwrap().tab();
    assert!(matches!(tab.frame(), Err(Error::NoPage)));
    tab.set_page(Some(page("https://h1.test/")));
    let mixed = tab.frame().unwrap().open("http://example.com/").await;
    assert!(matches!(mixed, Err(Error::Conflict(_))), "{mixed:?}");
    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn a_frame_gets_back_its_partitioned_cookie_only_under_the_same_page() {
    let server = Server::start(|_| {
        let cookie = "id=1; Secure; SameSite=None; Partitioned";
        Reply::ok("ok").with("set-cookie", cookie)
    })
    .await;
    let session = server.chrome().build().unwrap();
    let url = server.url("/");
    for top in ["https://a.test/", "https://a.test/", "https://b.test/"] {
        let tab = session.tab();
        tab.set_page(Some(page(top)));
        tab.frame().unwrap().open(&url).await.unwrap();
    }
    session.get(&url).send().await.unwrap();
    let seen = server.seen();
    let sent: Vec<&str> = seen.iter().map(|seen| seen.header("cookie")).collect();
    assert_eq!(sent, ["-", "id=1", "-", "-"]);
    assert_eq!(session.export_cookies().len(), 3);
}
