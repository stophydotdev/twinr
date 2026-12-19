use super::chromium;
use super::server::{Reply, Seen, Server};
use crate::{Cookie, Error, PrivateAddresses, Session};

pub(super) fn route(seen: &Seen) -> Reply {
    let redirect = |status, location: &str| Reply::status(status).with("location", location);
    match seen.path.as_str() {
        "/form" => redirect(302, "/landed").with("set-cookie", "visited=1; Path=/"),
        "/landed" => redirect(307, "/final?x=1"),
        "/keep" => redirect(307, "/final"),
        "/strict" => redirect(302, "/final"),
        "/loop" => redirect(302, "/loop"),
        "/private" => redirect(302, "/final").with("referrer-policy", "bogus, no-referrer"),
        "/login" => Reply::ok("in").with("set-cookie", "session=abc; Path=/; Secure; HttpOnly"),
        "/set" => Reply::ok("set")
            .with("set-cookie", "strict=1; SameSite=Strict; Secure; Path=/")
            .with("set-cookie", "lax=1; SameSite=Lax; Secure; Path=/"),
        "/ask" => Reply::ok("asked").with(
            "accept-ch",
            "Sec-CH-UA-Full-Version-List, sec-ch-ua-arch, Sec-CH-UA-Bitness, DPR",
        ),
        "/forget" => Reply::ok("forgot").with("accept-ch", ""),
        "/busy" => Reply::status(429).with("retry-after", "5"),
        _ => Reply::ok(format!(
            "{} {}",
            seen.header("accept-language"),
            seen.cookies()
        )),
    }
}

fn transcript(server: &Server) -> String {
    let line = |seen: &Seen| {
        let header = |name| seen.header(name);
        let body = String::from_utf8_lossy(&seen.body);
        format!(
            "{} {} site={} origin={} referer={} type={} length={} cache={} cookie={} body={body}\n",
            seen.method,
            seen.path,
            header("sec-fetch-site"),
            header("origin"),
            header("referer"),
            header("content-type"),
            header("content-length"),
            header("cache-control"),
            seen.cookies(),
        )
    };
    let lines: String = server.seen().iter().map(line).collect();
    lines.replace(&server.port.to_string(), "PORT")
}

const HOPS: &str = "\
POST /form site=same-origin origin=https://localhost:PORT referer=https://localhost:PORT/login type=application/x-www-form-urlencoded length=3 cache=max-age=0 cookie=- body=a=1
GET /landed site=same-origin origin=- referer=https://localhost:PORT/login type=- length=- cache=max-age=0 cookie=visited=1 body=
GET /final?x=1 site=same-origin origin=- referer=https://localhost:PORT/login type=- length=- cache=max-age=0 cookie=visited=1 body=
POST /keep site=cross-site origin=https://www.example.com referer=https://www.example.com/ type=- length=3 cache=max-age=0 cookie=- body=abc
POST /final site=cross-site origin=https://www.example.com referer=https://www.example.com/ type=- length=3 cache=max-age=0 cookie=- body=abc
POST /land site=same-site origin=null referer=- type=- length=1 cache=max-age=0 cookie=- body=x
GET /landed site=none origin=- referer=- type=- length=- cache=- cookie=- body=
GET /final?x=1 site=none origin=- referer=- type=- length=- cache=- cookie=- body=
GET /strict site=cross-site origin=- referer=https://other.example/ type=- length=- cache=- cookie=- body=
GET /final site=cross-site origin=- referer=https://other.example/ type=- length=- cache=- cookie=- body=
GET /private site=cross-site origin=- referer=https://other.example/ type=- length=- cache=- cookie=- body=
GET /final site=cross-site origin=- referer=- type=- length=- cache=- cookie=- body=
GET /strict site=same-origin origin=- referer=https://localhost:PORT/from?x=1 type=- length=- cache=- cookie=- body=
GET /final site=same-origin origin=- referer=https://localhost:PORT/from?x=1 type=- length=- cache=- cookie=- body=
GET /set site=none origin=- referer=- type=- length=- cache=- cookie=- body=
GET /echo site=cross-site origin=- referer=https://www.example.com/ type=- length=- cache=- cookie=lax=1 body=
POST /echo site=cross-site origin=https://www.example.com referer=https://www.example.com/ type=- length=0 cache=max-age=0 cookie=- body=
GET /echo site=none origin=- referer=- type=- length=- cache=- cookie=strict=1; lax=1 body=
GET / site=none origin=- referer=- type=- length=- cache=- cookie=- body=
POST / site=none origin=- referer=- type=- length=0 cache=max-age=0 cookie=- body=
PUT / site=none origin=- referer=- type=- length=0 cache=- cookie=- body=
POST / site=none origin=- referer=- type=- length=0 cache=- cookie=- body=
";

#[tokio::test]
async fn every_hop_of_a_navigation_is_what_chrome_sends() {
    let server = Server::start(route).await;
    let url = |path| server.url(path);
    let from = |session: &Session, method, path, referer: &str| {
        let request = session.request(method, &url(path));
        request.header("referer", referer.to_owned())
    };
    let login = format!("https://localhost:{}/login", server.port);
    let form = from(&server.session(), "POST", "/form", &login).body("a=1");
    let posted = form
        .header("Content-Type", "application/x-www-form-urlencoded")
        .send()
        .await;
    assert_eq!(posted.unwrap().url.as_str(), url("/final?x=1"));
    let elsewhere = from(
        &server.session(),
        "POST",
        "/keep",
        "https://www.example.com/page",
    );
    elsewhere.body("abc").send().await.unwrap();
    let to = url("/land");
    let first = Server::start(move |_| Reply::status(307).with("location", to.clone())).await;
    let hop = server
        .session()
        .request("POST", &first.url("/hop"))
        .body("x");
    let origin = format!("https://localhost:{}", first.port);
    hop.header("origin", origin).send().await.unwrap();

    let typed = server.session();
    typed.get(&url("/landed")).send().await.unwrap();
    let secret = "https://user:pw@other.example/private?secret=1#top";
    let same = format!("https://localhost:{}/from?x=1#part", server.port);
    for (path, referer) in [
        ("/strict", secret),
        ("/private", secret),
        ("/strict", &same),
    ] {
        from(&typed, "GET", path, referer).send().await.unwrap();
    }

    let cookies = server.session();
    cookies.get(&url("/set")).send().await.unwrap();
    for method in ["GET", "POST"] {
        from(&cookies, method, "/echo", "https://www.example.com/")
            .send()
            .await
            .unwrap();
    }
    cookies.get(&url("/echo")).send().await.unwrap();

    let plain = server.session();
    let proxied = plain
        .get(&url("/"))
        .header("Proxy-Authorization", "Basic c2VjcmV0");
    proxied
        .header("Proxy-Connection", "keep-alive")
        .send()
        .await
        .unwrap();
    for method in ["POST", "PUT"] {
        plain.request(method, &url("/")).send().await.unwrap();
    }
    let mut persona = chromium();
    persona.headers.post.clear();
    let formless = Session::builder()
        .persona(persona)
        .roots(server.roots.clone())
        .private_addresses(PrivateAddresses::Allow)
        .build()
        .unwrap();
    formless.request("POST", &url("/")).send().await.unwrap();

    assert_eq!(transcript(&server), HOPS);
    let mut sent = server.seen().into_iter().flat_map(|seen| seen.headers);
    assert!(!sent.any(|(name, _)| name.starts_with("proxy-")));
}

#[tokio::test]
async fn cookies_round_trip_through_export_and_import() {
    let server = Server::start(route).await;
    let clearance: Vec<Cookie> = serde_json::from_str(
        r#"[{"name": "cf_clearance", "value": "xyz", "domain": "localhost", "path": "/",
             "expires": -1, "httpOnly": true, "secure": true, "sameSite": "None"}]"#,
    )
    .unwrap();
    let browser = server.session();
    browser.import_cookies(clearance).unwrap();
    browser.get(&server.url("/login")).send().await.unwrap();
    let exported = browser.export_cookies();
    let login = exported
        .iter()
        .find(|cookie| cookie.name == "session")
        .unwrap();
    assert_eq!(
        (login.domain.as_str(), login.http_only, login.secure),
        ("localhost", true, true)
    );
    let json = serde_json::to_string(&exported).unwrap();
    let again = server.session();
    again
        .import_cookies(serde_json::from_str::<Vec<Cookie>>(&json).unwrap())
        .unwrap();
    let echoed = again.get(&server.url("/echo")).send().await.unwrap();
    assert_eq!(
        echoed.text(),
        "en-US,en;q=0.9 cf_clearance=xyz; session=abc"
    );
    let manual = again
        .get(&server.url("/echo"))
        .header("cookie", "a=1")
        .send()
        .await;
    assert!(matches!(manual, Err(Error::InvalidHeader(_))), "{manual:?}");
}

#[tokio::test]
async fn a_request_that_follows_no_redirects_answers_with_the_redirect() {
    let server = Server::start(route).await;
    let session = server.session();
    let form = session.get(&server.url("/form")).follow_redirects(false);
    let page = form.send().await.unwrap();
    assert_eq!(
        (page.status, page.header("location")),
        (302, Some("/landed"))
    );
    let paths: Vec<String> = server.seen().into_iter().map(|seen| seen.path).collect();
    assert_eq!(paths, ["/form"]);
    let echoed = session.get(&server.url("/echo")).send().await.unwrap();
    assert_eq!(echoed.text(), "en-US,en;q=0.9 visited=1");
}
