use super::server::{Proxy, Reply, Seen, Server};
use crate::{CorsError, Credentials, Error, Load, RequestBuilder, Response, Tab, Url};

const PAGE: &str = "https://h1.test/page";
const PAGE_ORIGIN: &str = "https://h1.test";

/// Answers by the path: `/open` lets any page read it, `/named` the page at `h1.test` with its
/// cookies, `/closed` none, `/refused` a request but not its preflight, and `/to?URL` redirects.
fn site(seen: &Seen) -> Reply {
    let origin = "access-control-allow-origin";
    let named = |reply: Reply| {
        let reply = reply.with(origin, PAGE_ORIGIN);
        reply.with("access-control-allow-credentials", "true")
    };
    let path = seen.path.split('?').next().unwrap();
    let preflight = seen.method == "OPTIONS";
    let reply = match seen.path.split_once("/to?") {
        _ if preflight => Reply::status(204)
            .with("access-control-allow-methods", "PUT")
            .with("access-control-allow-headers", "content-type, x-token")
            .with("access-control-max-age", "60"),
        Some((_, location)) => Reply::status(307).with("location", location),
        None => Reply::ok("body")
            .with("set-cookie", "seen=1; SameSite=None; Secure")
            .with("cache-control", "no-store")
            .with("x-secret", "1")
            .with("x-shown", "1")
            .with("access-control-expose-headers", "X-Shown"),
    };
    match path {
        "/closed" => reply,
        "/refused" if preflight => Reply::status(403).with(origin, "*"),
        "/null" => reply.with(origin, "null"),
        "/named" => named(reply),
        _ => reply.with(origin, "*"),
    }
}

fn at(server: &Server) -> Tab {
    let tab = server.chrome().build().unwrap().tab();
    tab.set_page(Some(Url::parse(PAGE).unwrap()));
    tab
}

async fn answer(request: RequestBuilder) -> Response {
    request.send().await.unwrap()
}

async fn refusal(request: RequestBuilder) -> (Option<u16>, CorsError) {
    match request.send().await {
        Err(Error::Cors { status, reason, .. }) => (status, reason),
        other => panic!("{other:?}"),
    }
}

fn sent(server: &Server) -> Vec<String> {
    let seen = server.seen().into_iter();
    seen.map(|seen| format!("{} {}", seen.method, seen.path))
        .collect()
}

fn names(response: &Response) -> Vec<String> {
    let names = response.headers.iter().map(|field| &field.name);
    names
        .map(|name| String::from_utf8_lossy(name).into_owned())
        .collect()
}

#[tokio::test]
async fn an_unsafe_request_asks_once_while_the_leave_holds() {
    let server = Server::start(site).await;
    let tab = at(&server);
    let url = server.url("/open");
    for _ in 0..2 {
        let put = tab.fetch("PUT", &url).header("x-token", "t").json(&1);
        let response = answer(put).await;
        assert_eq!((response.status, &response.body[..]), (200, &b"body"[..]));
    }
    answer(tab.fetch("POST", &url).body("plain")).await;
    let expected = ["OPTIONS /open", "PUT /open", "PUT /open", "POST /open"];
    assert_eq!(sent(&server), expected);
    let preflight = &server.seen()[0];
    assert_eq!(preflight.header("access-control-request-method"), "PUT");
    let headers = preflight.header("access-control-request-headers");
    assert_eq!(headers, "content-type,x-token");
    assert_eq!(preflight.header("origin"), PAGE_ORIGIN);
    assert_eq!(
        (preflight.header("x-token"), preflight.header("cookie")),
        ("-", "-")
    );
    let method = refusal(tab.fetch("PATCH", &url)).await;
    assert_eq!(method, (Some(204), CorsError::Method("PATCH".to_owned())));
    let refused = refusal(tab.fetch("GET", &url).header("x-other", "1")).await;
    assert_eq!(
        refused,
        (Some(204), CorsError::Header("x-other".to_owned()))
    );
    assert!(!sent(&server).contains(&"PATCH /open".to_owned()));
}

#[tokio::test]
async fn a_repeated_header_is_judged_and_sent_as_one() {
    let server = Server::start(site).await;
    let tab = at(&server);
    let twice = |name: &'static str| {
        let request = tab.fetch("GET", &server.url("/open"));
        request
            .header(name, "bytes=0-9")
            .header(name, "bytes=20-29")
    };
    let ranges = refusal(twice("range")).await;
    assert_eq!(ranges, (Some(204), CorsError::Header("range".to_owned())));
    answer(twice("x-token")).await;
    let seen = server.seen();
    let token = seen.last().unwrap().header("x-token");
    assert_eq!(token, "bytes=0-9, bytes=20-29");
}

#[tokio::test]
async fn an_answer_the_page_may_not_read_fails_but_keeps_its_cookies() {
    let server = Server::start(site).await;
    let session = server.chrome().build().unwrap();
    let tab = session.tab();
    tab.set_page(Some(Url::parse(PAGE).unwrap()));
    let include = |path: &str| {
        let fetch = tab.fetch("GET", &server.url(path));
        fetch.credentials(Credentials::Include)
    };
    let closed = refusal(include("/closed")).await;
    assert_eq!(closed, (Some(200), CorsError::NoAllowOrigin));
    assert_eq!(session.export_cookies().len(), 1);
    let open = refusal(include("/open")).await;
    assert_eq!(open, (Some(200), CorsError::WildcardWithCredentials));
    assert_eq!(answer(include("/named")).await.status, 200);
    let refused = refusal(tab.fetch("PUT", &server.url("/refused"))).await;
    assert_eq!(refused, (Some(403), CorsError::PreflightStatus(403)));
    assert!(!sent(&server).contains(&"PUT /refused".to_owned()));
}

#[tokio::test]
async fn a_page_sees_only_the_headers_it_may_read() {
    let server = Server::start(site).await;
    let tab = at(&server);
    let url = server.url("/open");
    let read = answer(tab.fetch("GET", &url)).await;
    let read = names(&read);
    for (name, shown) in [
        ("cache-control", true),
        ("x-shown", true),
        ("x-secret", false),
        ("set-cookie", false),
        ("access-control-allow-origin", false),
    ] {
        assert_eq!(read.iter().any(|sent| sent == name), shown, "{name}");
    }
    let whole = answer(tab.fetch("GET", &server.url("/closed")).ignore_cors()).await;
    assert!(names(&whole).contains(&"set-cookie".to_owned()));
    let put = tab.fetch("PUT", &server.url("/refused")).ignore_cors();
    assert_eq!(&answer(put).await.body[..], b"body");
    tab.set_page(Some(Url::parse(&server.url("/")).unwrap()));
    let own = names(&answer(tab.fetch("GET", "/closed")).await);
    assert!(own.contains(&"x-secret".to_owned()), "{own:?}");
    assert!(!own.contains(&"set-cookie".to_owned()), "{own:?}");
}

#[tokio::test]
async fn a_no_cors_answer_is_opaque_and_its_request_simple() {
    let server = Server::start(site).await;
    let tab = at(&server);
    let url = server.url("/to?/closed");
    let opaque = answer(tab.fetch("POST", &url).body("a").no_cors()).await;
    assert!(opaque.is_opaque());
    assert_eq!((opaque.headers.len(), opaque.body.len()), (0, 0));
    assert_eq!(opaque.url.as_str(), url);
    assert_eq!(sent(&server), ["POST /to?/closed", "POST /closed"]);
    assert_eq!(server.seen()[0].header("sec-fetch-mode"), "no-cors");
    tab.set_page(Some(Url::parse(&server.url("/")).unwrap()));
    assert!(
        !answer(tab.fetch("GET", "/closed").no_cors())
            .await
            .is_opaque()
    );
    let asked = server.seen().len();
    let put = tab.fetch("PUT", &url).no_cors().send().await;
    assert!(matches!(put, Err(Error::Conflict(_))), "{put:?}");
    let json = tab.fetch("POST", &url).no_cors().json(&1).send().await;
    assert!(matches!(json, Err(Error::InvalidHeader(_))), "{json:?}");
    let navigation = server.session().get(&url);
    let navigation = navigation.ignore_cors().send().await;
    assert!(
        matches!(navigation, Err(Error::Conflict(_))),
        "{navigation:?}"
    );
    assert_eq!(server.seen().len(), asked);
}

#[tokio::test]
async fn each_redirect_is_checked_asked_for_and_taints_the_origin() {
    let (first, second) = (Server::start(site).await, Server::start(site).await);
    let tab = at(&first);
    let to = |path: &str| first.url(&format!("/to?{}", second.url(path)));
    let refused = refusal(tab.fetch("GET", &to("/named"))).await;
    let mismatch = CorsError::AllowOrigin(PAGE_ORIGIN.to_owned());
    assert_eq!(refused, (Some(200), mismatch));
    assert_eq!(answer(tab.fetch("GET", &to("/null"))).await.status, 200);
    for _ in 0..2 {
        answer(tab.fetch("PUT", &to("/null"))).await;
    }
    let origins = second.seen().into_iter();
    let origins = origins.map(|seen| format!("{} {}", seen.method, seen.header("origin")));
    let expected = [
        "GET null",
        "GET null",
        "OPTIONS null",
        "PUT null",
        "OPTIONS null",
        "PUT null",
    ];
    assert_eq!(
        origins.collect::<Vec<_>>(),
        expected,
        "tainted leave is not kept"
    );
    let named = second.url("/open").replace("://", "://user@");
    let named = first.url(&format!("/to?{named}"));
    let credentials = refusal(tab.fetch("GET", &named)).await;
    assert_eq!(credentials, (None, CorsError::RedirectCredentials));
}

#[tokio::test]
async fn what_a_page_loads_follows_its_own_mode() {
    let server = Server::start(site).await;
    let tab = at(&server);
    let url = server.url("/closed");
    for kind in [Load::Script, Load::Style, Load::Image, Load::Beacon] {
        let whole = answer(tab.load(kind, &url)).await;
        assert_eq!(&whole.body[..], b"body", "{kind:?}");
    }
    for kind in [Load::Module, Load::Font, Load::Events] {
        let refused = refusal(tab.load(kind, &url)).await;
        assert_eq!(refused, (Some(200), CorsError::NoAllowOrigin), "{kind:?}");
    }
    let asked = server.seen().len();
    let refused = refusal(tab.load(Load::Worker, &url)).await;
    assert_eq!(refused, (None, CorsError::OtherOrigin));
    let json = tab
        .load(Load::Beacon, &url)
        .header("content-type", "application/json");
    let json = json.body("{}").send().await;
    assert!(matches!(json, Err(Error::InvalidHeader(_))), "{json:?}");
    assert_eq!(server.seen().len(), asked);
}

#[tokio::test]
async fn a_preflight_shares_one_more_tunnel_through_the_same_proxy() {
    let server = Server::start(site).await;
    let proxy = Proxy::start(server.port, Some("dXNlcjpwYXNz")).await;
    let url = proxy.url().replace("://", "://user:pass@");
    let session = server.chrome().proxy(&url).build().unwrap();
    let tab = session.tab();
    tab.set_page(Some(Url::parse(PAGE).unwrap()));
    let target = server.url("/named");
    for _ in 0..2 {
        answer(tab.fetch("PUT", &target)).await;
        answer(tab.fetch("GET", &target)).await;
    }
    assert_eq!(sent(&server)[..2], ["OPTIONS /named", "PUT /named"]);
    assert_eq!(proxy.connects().len(), 1, "none of these carries cookies");
    let include = || tab.fetch("PUT", &target).credentials(Credentials::Include);
    answer(include()).await;
    answer(include()).await;
    assert_eq!(
        sent(&server)[5..],
        ["OPTIONS /named", "PUT /named", "PUT /named"]
    );
    answer(session.get(&target)).await;
    assert_eq!(
        proxy.connects().len(),
        2,
        "a navigation shares the one with cookies"
    );
    assert_eq!(server.connections(), 2, "nothing went around the proxy");
    let credentials = "Proxy-Authorization: Basic dXNlcjpwYXNz";
    assert!(proxy.heads().iter().all(|head| head.contains(credentials)));
}

#[tokio::test]
async fn a_proxy_chosen_for_one_request_carries_its_preflight_too() {
    let server = Server::start(site).await;
    let proxy = Proxy::start(server.port, None).await;
    let tab = at(&server);
    let put = tab.fetch("PUT", &server.url("/open"));
    answer(put.proxy(proxy.url())).await;
    assert_eq!(sent(&server), ["OPTIONS /open", "PUT /open"]);
    assert_eq!((proxy.connects().len(), server.connections()), (1, 1));
}
