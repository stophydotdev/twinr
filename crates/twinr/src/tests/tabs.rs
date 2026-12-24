mod documents;
mod referrers;

use super::navigation::route;
use super::server::{Reply, Seen, Server};
use crate::Error;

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

#[tokio::test]
async fn a_navigation_restarted_for_critical_ch_keeps_its_pages_referrer_policy() {
    let other = Server::start(|_| Reply::ok("landed")).await;
    let away = other.url("/landed");
    let server = Server::start(move |seen| match seen.path.as_str() {
        "/start" => Reply::ok("start").with("referrer-policy", "same-origin"),
        _ if seen.header("sec-ch-ua-arch") == "-" => Reply::ok("hint me")
            .with("accept-ch", "sec-ch-ua-arch")
            .with("critical-ch", "sec-ch-ua-arch"),
        _ => Reply::status(302).with("location", &away),
    })
    .await;
    let session = server.chrome().build().unwrap();
    let tab = session.tab();
    tab.open(&server.url("/start")).await.unwrap();
    let landed = tab.follow("/hinted").await;
    drop(landed);
    let sent: Vec<String> = server.seen().iter().map(|seen| seen.path.clone()).collect();
    assert_eq!(sent, ["/start", "/hinted", "/hinted"]);
    assert!(
        other
            .seen()
            .iter()
            .all(|seen| seen.header("referer") == "-")
    );
}

#[tokio::test]
async fn what_a_script_writes_goes_out_and_what_it_deletes_does_not() {
    let server = Server::start(|seen| match seen.path.as_str() {
        "/login" => Reply::ok("in")
            .with("set-cookie", "login=1; Path=/; HttpOnly")
            .with("set-cookie", "seen=1; Path=/"),
        _ => Reply::ok("ok"),
    })
    .await;
    let tab = server.session().tab();
    assert!(matches!(tab.cookie(), Err(Error::NoPage)));
    assert!(matches!(tab.set_cookie("a=1"), Err(Error::NoPage)));
    tab.open(&server.url("/login")).await.unwrap();
    assert_eq!(tab.cookie().unwrap(), "seen=1");
    tab.set_cookie("theme=dark; Path=/").unwrap();
    assert_eq!(tab.cookie().unwrap(), "seen=1; theme=dark");
    tab.follow("/written").await.unwrap();
    for name in ["seen", "login"] {
        tab.set_cookie(&format!("{name}=; Path=/; Max-Age=0"))
            .unwrap();
    }
    tab.follow("/deleted").await.unwrap();
    let seen = server.seen();
    let sent: Vec<String> = seen.iter().map(Seen::cookies).collect();
    assert_eq!(
        sent,
        ["-", "login=1; seen=1; theme=dark", "login=1; theme=dark"]
    );
}

#[test]
fn debug_output_shows_no_password_or_query_of_a_url() {
    let session = super::chromium_session(crate::Roots::default())
        .build()
        .unwrap();
    let url = "https://user:hunter2@example.com/?token=hunter2";
    let tab = session.tab();
    tab.set_page(Some(url::Url::parse(url).unwrap()));
    let socket = session.websocket(&url.replace("https", "wss"), url);
    let partitioned = session
        .get("https://example.com/")
        .cache_partition(url, url);
    for shown in [
        format!("{tab:?}"),
        format!("{socket:?}"),
        format!("{partitioned:?}"),
    ] {
        assert!(shown.contains("example.com"), "{shown}");
        assert!(!shown.contains("hunter2"), "{shown}");
    }
}
