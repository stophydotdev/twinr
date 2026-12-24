use serde_json::json;

use super::chromium;
use super::server::{Reply, Seen, Server};
use crate::{Credentials, Error, RequestBuilder, Url};

pub(super) const COOKIES: [&str; 3] = [
    "plain=1; Path=/",
    "strict=1; SameSite=Strict; Path=/",
    "none=1; SameSite=None; Secure; Path=/",
];

fn site(seen: &Seen) -> Reply {
    if let Some(location) = seen.path.strip_prefix("/to?") {
        return Reply::status(307).with("location", location);
    }
    if let Some(location) = seen.path.strip_prefix("/found?") {
        return Reply::status(302).with("location", location);
    }
    let reply = Reply::ok("ok");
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

pub(super) fn line(seen: &Seen) -> String {
    let header = |name| seen.header(name);
    format!(
        "{} {} site={} origin={} storage={} cookie={}",
        seen.method,
        seen.path.split('?').next().unwrap(),
        header("sec-fetch-site"),
        header("origin"),
        header("sec-fetch-storage-access"),
        seen.cookies(),
    )
}

async fn status(request: RequestBuilder) -> u16 {
    request.send().await.unwrap().status
}

fn page(url: &str) -> Url {
    Url::parse(url).unwrap()
}

#[tokio::test]
async fn cookies_follow_the_credentials_and_the_site_of_the_page() {
    let server = Server::start(site).await;
    let session = server.chrome().build().unwrap();
    let tab = session.tab();
    let url = server.url("/set");
    let names = || {
        let cookies = session.export_cookies().into_iter();
        cookies
            .map(|cookie| cookie.name)
            .collect::<Vec<_>>()
            .join(" ")
    };
    tab.set_page(Some(page("https://h1.test/")));
    status(tab.fetch("GET", &url).ignore_cors()).await;
    assert_eq!(names(), "", "another origin's cookies need include");
    let include = tab.fetch("GET", &url).credentials(Credentials::Include);
    status(include.ignore_cors()).await;
    assert_eq!(names(), "none", "only SameSite=None is set cross-site");
    tab.set_page(Some(page(&server.url("/"))));
    status(tab.fetch("GET", &url).credentials(Credentials::Omit)).await;
    assert_eq!(names(), "none");
    status(tab.fetch("GET", &url)).await;
    assert_eq!(names(), "none plain strict");
    status(tab.fetch("GET", "/own")).await;
    status(tab.fetch("GET", "/omit").credentials(Credentials::Omit)).await;
    tab.set_page(Some(page("https://h1.test/")));
    status(tab.script(&server.url("/script"))).await;
    let sent: Vec<String> = server.seen().iter().skip(4).map(line).collect();
    assert_eq!(
        sent,
        [
            "GET /own site=same-origin origin=- storage=- cookie=none=1; plain=1; strict=1",
            "GET /omit site=same-origin origin=- storage=- cookie=-",
            "GET /script site=cross-site origin=- storage=active cookie=none=1",
        ]
    );
}

#[tokio::test]
async fn a_redirected_fetch_names_its_origin_as_the_fetch_standard_does() {
    let (own, other) = (Server::start(site).await, Server::start(site).await);
    let roots = [&own.roots, &other.roots].map(|roots| format!("{roots:?}"));
    assert_eq!(roots[0], roots[1], "one certificate serves both");
    let tab = own.chrome().build().unwrap().tab();
    tab.set_page(Some(page(&own.url("/"))));
    status(tab.fetch("GET", "/set")).await;
    let back = other.url(&format!("/to?{}", own.url("/back")));
    status(tab.fetch("GET", &format!("/to?{back}")).ignore_cors()).await;
    let origin = own.url("").trim_end_matches('/').to_owned();
    let cookies = "plain=1; strict=1; none=1";
    let seen = [own.seen(), other.seen()].concat();
    let sent = seen.iter().map(line).skip(1);
    assert_eq!(
        sent.collect::<Vec<_>>(),
        [
            format!("GET /to site=same-origin origin=- storage=- cookie={cookies}"),
            "GET /back site=same-site origin=null storage=- cookie=-".to_owned(),
            format!("GET /to site=same-site origin={origin} storage=- cookie=-"),
        ]
    );
}

#[tokio::test]
async fn a_method_in_lowercase_is_sent_and_redirected_as_the_browser_writes_it() {
    let (own, other) = (Server::start(site).await, Server::start(site).await);
    let session = own.chrome().build().unwrap();
    let tab = session.tab();
    tab.set_page(Some(page(&own.url("/"))));
    let login = format!("/found?{}", other.url("/landing"));
    let post = tab.fetch("post", &login).json(&json!({"password": "p"}));
    status(post.ignore_cors()).await;
    status(session.request("post", &own.url(&login)).body("p=p")).await;
    status(tab.fetch("patch", "/patch")).await;
    let sent = own.seen();
    let methods: Vec<&str> = sent.iter().map(|seen| seen.method.as_str()).collect();
    assert_eq!(
        methods,
        ["POST", "POST", "patch"],
        "patch goes out as written"
    );
    let landed = other.seen();
    assert_eq!(landed.len(), 2);
    for seen in landed {
        assert_eq!((seen.method.as_str(), &seen.body[..]), ("GET", &b""[..]));
        assert_eq!(seen.header("content-type"), "-");
    }
}

#[tokio::test]
async fn an_answer_to_a_fetch_neither_asks_for_client_hints_nor_restarts_it() {
    let server = Server::start(site).await;
    let tab = server.chrome().build().unwrap().tab();
    tab.set_page(Some(page(&server.url("/"))));
    status(tab.fetch("GET", "/ask")).await;
    status(tab.fetch("GET", "/after")).await;
    let hints: Vec<String> = server
        .seen()
        .iter()
        .map(|seen| seen.header("sec-ch-ua-arch").to_owned())
        .collect();
    assert_eq!(hints, ["-", "-"]);
}

#[tokio::test]
async fn a_header_the_page_sets_goes_among_its_own_before_the_browsers() {
    let server = Server::start(site).await;
    let tab = server.chrome().build().unwrap().tab();
    tab.set_page(Some(page(&server.url("/"))));
    let request = tab.fetch("POST", "/api").json(&json!({"a": [1, null]}));
    status(request.header("X-Token", "t").header("priority", "u=1, i")).await;
    let seen = server.seen().remove(0);
    assert_eq!(seen.body, br#"{"a":[1,null]}"#);
    assert_eq!(seen.header("content-type"), "application/json");
    let names: Vec<&str> = seen.headers.iter().map(|(name, _)| name.as_str()).collect();
    let token = names.iter().position(|name| *name == "x-token").unwrap();
    assert_eq!(
        names[token - 1..=token + 1],
        ["accept", "x-token", "origin"]
    );
}

#[tokio::test]
async fn what_no_page_sends_fails_before_a_connection() {
    let server = Server::start(site).await;
    let session = server.chrome().build().unwrap();
    let tab = session.tab();
    let failed = async |request: RequestBuilder| request.send().await.unwrap_err();
    assert!(matches!(
        failed(tab.fetch("GET", "/a")).await,
        Error::NoPage
    ));
    assert!(matches!(
        failed(tab.script(&server.url("/"))).await,
        Error::NoPage
    ));
    let url = server.url("/");
    tab.set_page(Some(page(&url)));
    for conflicting in [
        session.request("POST", &url).json(&1),
        tab.script("/a.js").json(&1),
        session.get(&url).credentials(Credentials::Include),
        tab.fetch("GET", "/a").json(&1),
        tab.fetch("GET", "/a").header("priority", "u=0, i"),
    ] {
        let error = failed(conflicting).await;
        assert!(matches!(error, Error::Conflict(_)), "{error:?}");
    }
    for refused in [
        tab.fetch("GET", "/a").header("Origin", "https://a.test"),
        tab.fetch("GET", "/a").header("sec-fetch-mode", "no-cors"),
        tab.script("/a.js").header("x-a", "1"),
    ] {
        let error = failed(refused).await;
        assert!(matches!(error, Error::InvalidHeader(_)), "{error:?}");
    }
    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn a_persona_captured_without_page_requests_names_itself_in_the_error() {
    let server = Server::start(site).await;
    let mut uncaptured = chromium();
    uncaptured.subresources = None;
    let session = super::chromium_session(server.roots.clone()).persona(uncaptured);
    let tab = session.build().unwrap().tab();
    tab.set_page(Some(page(&server.url("/"))));
    let error = tab.fetch("GET", "/a").send().await.unwrap_err();
    assert!(
        matches!(&error, Error::NoSubresources { persona } if persona == "chrome-156-linux"),
        "{error:?}"
    );
    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn an_https_page_requests_nothing_over_plain_http() {
    let server = Server::start(site).await;
    let tab = server.chrome().build().unwrap().tab();
    tab.set_page(Some(page(&server.url("/"))));
    for request in [
        tab.fetch("POST", "http://example.com/").body("secret"),
        tab.script("http://example.com/app.js"),
        tab.fetch("GET", "/to?http://example.com/"),
    ] {
        let mixed = request.send().await;
        assert!(matches!(mixed, Err(Error::Conflict(_))), "{mixed:?}");
    }
    assert_eq!(server.seen().len(), 1);
}

#[tokio::test]
async fn a_misused_navigation_fails_whatever_body_it_is_given_after() {
    let server = Server::start(site).await;
    let session = server.chrome().build().unwrap();
    let post = session.post(&server.url("/"));
    let misused = post.credentials(Credentials::Omit).form(&[("a", "b")]);
    let failed = misused.send().await;
    assert!(matches!(failed, Err(Error::Conflict(_))), "{failed:?}");
    assert_eq!(server.seen().len(), 0);
}
