use super::navigation::route;
use super::server::{Reply, Seen, Server};

fn pages(seen: &Seen) -> Reply {
    match seen.path.as_str() {
        "/quiet" => Reply::ok("quiet").with("referrer-policy", "no-referrer"),
        _ => route(seen),
    }
}

fn line(seen: &Seen) -> String {
    let header = |name| seen.header(name);
    format!(
        "{} {} site={} mode={} user={} origin={} referer={}",
        seen.method,
        seen.path,
        header("sec-fetch-site"),
        header("sec-fetch-mode"),
        header("sec-fetch-user"),
        header("origin"),
        header("referer"),
    )
}

#[tokio::test]
async fn a_tab_sends_each_navigation_from_the_page_it_has_open() {
    let server = Server::start(pages).await;
    let tab = server.session().tab();
    assert_eq!(tab.current(), None);
    tab.open(&server.url("/start")).await.unwrap();
    tab.follow("/landed").await.unwrap();
    assert_eq!(tab.current().unwrap().path(), "/final");
    tab.submit("search?page=2", &[("q", "a b")]).await.unwrap();
    tab.follow("/private").await.unwrap();
    tab.follow("/next").await.unwrap();
    tab.follow("/quiet").await.unwrap();
    tab.follow("/after").await.unwrap();
    tab.open(&server.url("/typed")).await.unwrap();
    let origin = server.url("").trim_end_matches('/').to_owned();
    let base = format!("{origin}/");
    let sent: Vec<String> = server.seen().iter().map(line).collect();
    assert_eq!(
        sent,
        [
            "GET /start site=none mode=navigate user=?1 origin=- referer=-".to_owned(),
            format!(
                "GET /landed site=same-origin mode=navigate user=?1 origin=- referer={base}start"
            ),
            format!(
                "GET /final?x=1 site=same-origin mode=navigate user=?1 origin=- referer={base}start"
            ),
            format!(
                "POST /search?page=2 site=same-origin mode=navigate user=?1 origin={origin} referer={base}final?x=1"
            ),
            format!(
                "GET /private site=same-origin mode=navigate user=?1 origin=- referer={base}search?page=2"
            ),
            "GET /final site=same-origin mode=navigate user=?1 origin=- referer=-".to_owned(),
            format!(
                "GET /next site=same-origin mode=navigate user=?1 origin=- referer={base}final"
            ),
            format!(
                "GET /quiet site=same-origin mode=navigate user=?1 origin=- referer={base}next"
            ),
            "GET /after site=same-origin mode=navigate user=?1 origin=- referer=-".to_owned(),
            "GET /typed site=none mode=navigate user=?1 origin=- referer=-".to_owned(),
        ]
    );
    let posted = server.seen().into_iter().find(|seen| seen.method == "POST");
    assert_eq!(posted.unwrap().body, b"q=a+b");
}

#[tokio::test]
async fn a_form_on_a_page_that_hides_its_referrer_hides_its_origin_too() {
    let server = Server::start(pages).await;
    let tab = server.session().tab();
    tab.open(&server.url("/quiet")).await.unwrap();
    tab.submit("/search", &[("q", "a")]).await.unwrap();
    let posted = server.seen().iter().map(line).next_back().unwrap();
    let sent = "POST /search site=same-origin mode=navigate user=?1 origin=null referer=-";
    assert_eq!(posted, sent);
}
