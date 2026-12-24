use super::line;
use crate::tests::server::{Reply, Seen, Server, Then};
use crate::{Error, Tab, Url};

fn pages(seen: &Seen) -> Reply {
    match seen.path.as_str() {
        "/moved" => Reply::status(302).with("location", "/slow"),
        "/slow" => Reply::ok("<html>")
            .then(Then::Stall)
            .with("referrer-policy", "origin"),
        _ => Reply::ok("ok"),
    }
}

fn path(tab: &Tab) -> String {
    let url = tab.current().unwrap();
    url[url::Position::BeforePath..].to_owned()
}

fn sent_referer(server: &Server) -> Vec<String> {
    let origin = server.url("");
    let short = |seen: &Seen| seen.header("referer").replace(&origin, "");
    server.seen().iter().map(short).collect()
}

#[tokio::test]
async fn a_streamed_page_is_open_before_its_body_has_ended() {
    let server = Server::start(pages).await;
    let tab = server.session().tab();
    let mut page = tab.open_stream(&server.url("/moved")).await.unwrap();
    assert_eq!((page.status, path(&tab).as_str()), (200, "/slow"));
    assert_eq!(page.chunk().await.unwrap().unwrap(), "<html>");
    tab.fetch("GET", "/data").send().await.unwrap();
    let mut next = tab.follow_stream("next").await.unwrap();
    assert_eq!(next.chunk().await.unwrap().unwrap(), "ok");
    assert_eq!(path(&tab), "/next");
    drop(page);
    assert_eq!(sent_referer(&server), ["-", "-", "/", "/",][..]);
    let followed = line(server.seen().last().unwrap());
    assert!(followed.starts_with("GET /next site=same-origin mode=navigate user=?1"));
}

#[tokio::test]
async fn a_streamed_navigation_that_fails_leaves_the_tab_where_it_was() {
    let server = Server::start(pages).await;
    let tab = server.session().tab();
    tab.open(&server.url("/start")).await.unwrap();
    assert!(tab.follow_stream("http://[").await.is_err());
    assert!(tab.open_stream("https://127.0.0.1:1/").await.is_err());
    assert_eq!(path(&tab), "/start");
}

#[tokio::test]
async fn a_page_that_changes_its_url_keeps_its_referrer_policy() {
    let server = Server::start(pages).await;
    let tab = server.session().tab();
    assert!(matches!(tab.update_url("/x"), Err(Error::NoPage)));
    tab.open(&server.url("/start/")).await.unwrap();
    tab.update_url("item?id=1#top").unwrap();
    assert_eq!(path(&tab), "/start/item?id=1#top");
    tab.fetch("GET", "data").send().await.unwrap();
    tab.open_stream(&server.url("/slow")).await.unwrap();
    tab.update_url("/deep/er").unwrap();
    tab.follow("next").await.unwrap();
    assert_eq!(sent_referer(&server), ["-", "/start/item?id=1", "-", "/"]);
    let seen = server.seen();
    let paths: Vec<&str> = seen.iter().map(|seen| seen.path.as_str()).collect();
    assert_eq!(paths, ["/start/", "/start/data", "/slow", "/deep/next"]);
}

#[test]
fn a_page_that_changes_its_url_keeps_its_cookie_path() {
    let session = crate::tests::chromium_session(crate::Roots::default());
    let tab = session.build().unwrap().tab();
    let page = |url: &str| tab.set_page(Some(Url::parse(url).unwrap()));
    page("https://example.com/start/p");
    tab.set_cookie("deep=1; Path=/deep").unwrap();
    tab.update_url("/deep/er/x").unwrap();
    tab.set_cookie("pushed=1").unwrap();
    assert_eq!(tab.cookie().unwrap(), "pushed=1");
    page("https://example.com/start/z");
    assert_eq!(tab.cookie().unwrap(), "pushed=1");
    page("https://example.com/deep/z");
    assert_eq!(tab.cookie().unwrap(), "deep=1");
}

#[test]
fn a_page_takes_no_url_of_another_origin() {
    let session = crate::tests::chromium_session(crate::Roots::default());
    let tab = session.build().unwrap().tab();
    let page = |url: &str| tab.set_page(Some(Url::parse(url).unwrap()));
    page("https://user@example.com/a");
    for refused in [
        "https://example.org/a",
        "http://user@example.com/a",
        "https://user@example.com:8443/a",
        "https://example.com/a",
        "about:blank",
    ] {
        let updated = tab.update_url(refused);
        assert!(matches!(updated, Err(Error::Conflict(_))), "{refused}");
    }
    assert!(matches!(tab.update_url("//["), Err(Error::InvalidUrl(_))));
    assert_eq!(path(&tab), "/a");
    page("about:blank");
    tab.update_url("#part").unwrap();
    assert!(tab.update_url("about:srcdoc").is_err());
}
