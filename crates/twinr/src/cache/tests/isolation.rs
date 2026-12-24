use super::{get, served};
use crate::tests::server::{Proxy, Reply, Seen, Server};
use crate::{Cached, Credentials, Response, Session};

const MODIFIED: &str = "Fri, 14 Jun 2024 12:00:00 GMT";

fn reply(seen: &Seen) -> Reply {
    let fresh = |body: &str| Reply::ok(body).with("cache-control", "max-age=60");
    let checked = |body: &str| fresh(body).with("last-modified", MODIFIED);
    match seen.path.as_str() {
        "/tagged" if seen.header("if-none-match") == "\"v1\"" => Reply::status(304),
        "/tagged" => checked("tagged").with("etag", "\"v1\""),
        "/dated" => checked("dated"),
        "/own" => fresh(seen.header("authorization")),
        "/varied" => fresh(seen.header("x-kind")).with("vary", "Accept-Encoding, X-Kind"),
        "/any" => checked("any").with("vary", "*"),
        "/cookie" => fresh("cookie").with("set-cookie", "seen=1; Secure"),
        _ => fresh("page"),
    }
}

fn session(server: &Server) -> Session {
    server.chrome().cache(1 << 20).build().unwrap()
}

/// The validators each request for `path` sent.
fn validators(server: &Server, path: &str) -> Vec<(String, String)> {
    let seen = server.seen().into_iter().filter(|seen| seen.path == path);
    seen.map(|request| {
        let sent = |name| request.header(name).to_owned();
        (sent("if-none-match"), sent("if-modified-since"))
    })
    .collect()
}

fn pair(etag: &str, modified: &str) -> (String, String) {
    (etag.to_owned(), modified.to_owned())
}

#[tokio::test]
async fn another_proxy_gets_a_cached_response_only_once_the_server_confirms_its_etag() {
    let server = Server::start(reply).await;
    let (one, two) = (
        Proxy::start(server.port, None).await.url(),
        Proxy::start(server.port, None).await.url(),
    );
    let user = one.replace("http://", "http://exit-2:secret@");
    let session = session(&server);
    let through = async |path: &str, proxy: &str| -> Response {
        let request = session.get(&server.url(path)).proxy(proxy);
        request.send().await.unwrap()
    };
    let mut cached = Vec::new();
    for proxy in [&one, &one, &two, &two, &user, &one] {
        cached.push(through("/tagged", proxy).await.cached);
        through("/dated", proxy).await;
    }
    let (fresh, checked) = (Some(Cached::Fresh), Some(Cached::Revalidated));
    assert_eq!(cached, [None, fresh, checked, fresh, checked, checked]);
    let etag = pair("\"v1\"", "-");
    let first = pair("-", "-");
    let sent = [first.clone(), etag.clone(), etag.clone(), etag.clone()];
    assert_eq!(validators(&server, "/tagged"), sent);
    assert_eq!(validators(&server, "/dated"), vec![first; 4]);
    assert_eq!(get(&session, &server.url("/tagged")).await.cached, checked);
}

#[tokio::test]
async fn authorization_and_what_vary_names_select_a_response() {
    let server = Server::start(reply).await;
    let session = session(&server);
    let with = async |path: &str, name: &str, value: &'static str| {
        let request = session.get(&server.url(path)).header(name, value);
        let page = request.send().await.unwrap();
        (page.text().into_owned(), page.cached)
    };
    let fresh = Some(Cached::Fresh);
    for (path, name) in [("/own", "authorization"), ("/varied", "x-kind")] {
        assert_eq!(with(path, name, "a").await, ("a".to_owned(), None));
        assert_eq!(with(path, name, "a").await, ("a".to_owned(), fresh));
        assert_eq!(with(path, name, "b").await, ("b".to_owned(), None));
        let bare = get(&session, &server.url(path)).await;
        assert_eq!(served(&bare), (&b"-"[..], None), "{path}");
    }
    for _ in 0..2 {
        assert_eq!(get(&session, &server.url("/any")).await.cached, None);
    }
}

#[tokio::test]
async fn every_value_of_a_repeated_header_selects_a_response() {
    let server = Server::start(reply).await;
    let session = session(&server);
    let mut cached = Vec::new();
    for last in ["red", "red", "blue"] {
        let request = session.get(&server.url("/varied"));
        let request = request.header("x-kind", "common").header("x-kind", last);
        cached.push(request.send().await.unwrap().cached);
    }
    assert_eq!(cached, [None, Some(Cached::Fresh), None]);
}

#[tokio::test]
async fn forks_and_other_sessions_share_nothing_and_a_hit_sets_no_cookie() {
    let server = Server::start(reply).await;
    let session = session(&server);
    let url = server.url("/cookie");
    let first = get(&session, &url).await;
    assert!(first.header("set-cookie").is_some());
    session.import_cookies([]).unwrap();
    let again = get(&session.clone(), &url).await;
    assert_eq!(again.cached, Some(Cached::Fresh));
    assert_eq!(again.header("set-cookie"), None);
    let fork = session.fork();
    assert_eq!(get(&fork, &url).await.cached, None);
    assert_eq!(get(&fork, &url).await.cached, Some(Cached::Fresh));
    assert_eq!(fork.export_cookies().len(), 1);
    assert_eq!(get(&self::session(&server), &url).await.cached, None);
}

#[tokio::test]
async fn an_unsafe_method_drops_what_is_cached_for_its_url() {
    let server = Server::start(|seen| match (seen.method.as_str(), seen.path.as_str()) {
        ("GET", _) => Reply::ok("page").with("cache-control", "max-age=60"),
        (_, "/refused") => Reply::status(403),
        _ => Reply::status(204),
    })
    .await;
    let session = session(&server);
    let paths = [("/page", None), ("/refused", Some(Cached::Fresh))];
    let methods = ["POST", "PUT", "DELETE", "PATCH"].into_iter();
    for (method, (path, kept)) in methods.flat_map(|method| paths.map(|path| (method, path))) {
        let url = server.url(path);
        get(&session, &url).await;
        session.request(method, &url).send().await.unwrap();
        assert_eq!(get(&session, &url).await.cached, kept, "{method} {path}");
    }
}

#[tokio::test]
async fn sites_navigations_and_credentials_each_have_their_own_entries() {
    let server = Server::start(reply).await;
    let session = session(&server);
    let url = server.url("/page");
    let (none, fresh) = (None, Some(Cached::Fresh));
    let tab = session.tab();
    tab.set_page(Some(server.url("/open").parse().unwrap()));
    let other = session.tab();
    other.set_page(Some("https://other.example/".parse().unwrap()));
    let loaded = |request: crate::RequestBuilder| async { request.send().await.unwrap().cached };
    let site = "https://example.com/x";
    let framed = |top: &str, frame: &str| tab.script(&url).cache_partition(top, frame);
    let from = |page: &str| session.get(&url).header("referer", page.to_owned());
    for expected in [none, fresh] {
        assert_eq!(loaded(session.get(&url)).await, expected);
        assert_eq!(loaded(from("https://other.example/")).await, expected);
        assert_eq!(loaded(other.script(&url)).await, expected);
        assert_eq!(loaded(framed(site, site)).await, expected);
        assert_eq!(loaded(framed(site, "https://b.example/")).await, expected);
        let omitted = tab.fetch("GET", &url).credentials(Credentials::Omit);
        assert_eq!(loaded(omitted).await, expected);
        assert_eq!(loaded(framed("data:,x", site)).await, none);
    }
    assert_eq!(loaded(tab.script(&url)).await, fresh);
    assert_eq!(
        loaded(framed("https://www.example.com/", site)).await,
        fresh
    );
    let invalid = session.get(&url).cache_partition("no url", site).send();
    assert!(matches!(invalid.await, Err(crate::Error::InvalidUrl(_))));
}
