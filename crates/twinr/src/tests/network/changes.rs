use twinr_h2::Field;

use super::hosts::{HOSTS, session};
use crate::tests::server::{Quirk, Reply, Seen, Server};
use crate::{Changes, Credentials, Decision, Error, Load, Session, Tab, Url};

pub(super) fn reply(seen: &Seen) -> Reply {
    let shared = |reply: Reply| reply.with("access-control-allow-origin", "*");
    match seen.path.as_str() {
        "/landing" => shared(Reply::status(302)).with("location", "/landed"),
        "/closed" => Reply::ok("closed"),
        _ => shared(Reply::ok("open")),
    }
}

/// `session`, changing the request for `/asked` alone.
pub(super) fn changing(session: &Session, changes: Changes) -> Session {
    session.intercept(move |request| {
        let asked = request.url.path() == "/asked";
        let changes = asked.then(|| changes.clone());
        std::future::ready(changes.map_or(Decision::Continue, Decision::Change))
    })
}

pub(super) fn at(server: &Server, host: &str, path: &str) -> Url {
    Url::parse(&format!("https://{host}:{}{path}", server.port)).unwrap()
}

/// A tab of `session` on a page of the first host.
pub(super) fn tab(server: &Server, session: &Session) -> Tab {
    let tab = session.tab();
    tab.set_page(Some(at(server, HOSTS[0], "/page")));
    tab
}

pub(super) fn field(name: &'static str, value: &'static str) -> Field {
    Field::new(name, value)
}

pub(super) fn sent(server: &Server) -> Vec<String> {
    let line = |seen: Seen| format!("{} {}", seen.method, seen.path);
    server.seen().into_iter().map(line).collect()
}

#[tokio::test]
async fn cors_judges_the_request_as_the_page_made_it() {
    let server = Server::start(reply).await;
    let whole = session(&server, true);
    let own = Changes::new().headers([field("x-own", "1"), field("content-type", "text/json")]);
    let changed = own.method("PUT").body("new");
    let away = at(&server, HOSTS[1], "/asked");
    let page = tab(&server, &changing(&whole, changed.clone()));
    page.fetch("GET", away.as_str()).send().await.unwrap();
    assert_eq!(sent(&server), ["PUT /asked"]);
    let asked = page.fetch("DELETE", away.as_str()).send().await;
    assert!(matches!(asked, Err(Error::Cors { .. })), "{asked:?}");
    assert_eq!(sent(&server), ["PUT /asked", "OPTIONS /asked"]);
    let preflight = &server.seen()[1];
    assert_eq!(preflight.header("access-control-request-method"), "DELETE");
    assert_eq!(preflight.header("access-control-request-headers"), "-");
    let home = Changes::new().url(at(&server, HOSTS[0], "/closed"));
    let homed = tab(&server, &changing(&whole, home));
    let unread = homed.fetch("GET", away.as_str()).send().await;
    assert!(matches!(unread, Err(Error::Cors { .. })), "{unread:?}");
    let out = Changes::new().url(at(&server, HOSTS[1], "/closed"));
    let sent_out = tab(&server, &changing(&whole, out));
    let read = sent_out.fetch("GET", "/asked#part").send().await.unwrap();
    assert_eq!(read.text(), "closed");
    assert_eq!(read.url, at(&server, HOSTS[0], "/asked#part"));
    assert_eq!(read.attempts[0].url.host_str(), Some(HOSTS[1]));
}

/// Headers of every sort, those of the browser's identity and those no page may set among them.
const NAMED: [(&str, &str); 12] = [
    ("accept", "a/b"),
    ("accept-charset", "utf-8"),
    ("authorization", "token"),
    ("cookie", "own=1"),
    ("content-type", "c/d"),
    ("origin", "https://own.test"),
    ("priority", "u=7"),
    ("referer", "https://own.test/page"),
    ("sec-ch-ua", "own"),
    ("sec-ch-ua-arch", "own"),
    ("user-agent", "own"),
    ("x-own", "1"),
];
const LOADS: [Load; 12] = [
    Load::Script,
    Load::Module,
    Load::Style,
    Load::Image,
    Load::Font,
    Load::Worker,
    Load::Events,
    Load::Beacon,
    Load::Video,
    Load::Track,
    Load::Manifest,
    Load::Prefetch,
];

fn assert_named(seen: &Seen) {
    for (name, value) in NAMED {
        let same = seen.headers.iter().filter(|(sent, _)| sent == name);
        let values: Vec<&str> = same.map(|(_, sent)| sent.as_str()).collect();
        assert_eq!(values, [value], "{name} {:?}", seen.headers);
    }
    let own = ["sec-fetch-dest", "sec-fetch-site"].map(|name| seen.header(name) == "own");
    assert_eq!(own, [false; 2]);
}

async fn any_header_goes(quirk: Quirk) {
    let server = Server::start_with(quirk, reply).await;
    let theirs = [("sec-fetch-dest", "own"), ("sec-fetch-site", "own")];
    let headers = NAMED.into_iter().chain(theirs);
    let headers = headers.map(|(name, value)| field(name, value));
    let session = changing(&session(&server, true), Changes::new().headers(headers));
    let page = tab(&server, &session);
    let url = at(&server, HOSTS[0], "/asked");
    let url = url.as_str();
    for kind in LOADS {
        page.load(kind, url).send().await.unwrap();
    }
    let fetches = [
        page.fetch("GET", url),
        page.fetch("GET", url).no_cors(),
        page.fetch("GET", url).credentials(Credentials::Omit),
        session.post(url).body("a=1"),
    ];
    for fetch in fetches {
        fetch.send().await.unwrap();
    }
    page.frame().unwrap().open(url).await.unwrap();
    page.follow(url).await.unwrap();
    let seen = server.seen();
    assert_eq!(seen.len(), LOADS.len() + 6);
    seen.iter().for_each(assert_named);
}

#[tokio::test]
async fn any_header_goes_with_any_kind_of_request() {
    any_header_goes(Quirk::None).await;
    any_header_goes(Quirk::Http1).await;
}

#[tokio::test]
async fn what_the_session_sets_or_http_cannot_carry_is_refused_before_anything_is_sent() {
    let server = Server::start(reply).await;
    let whole = session(&server, true);
    let refused = [
        ("Host", "own"),
        ("content-length", "1"),
        ("connection", "close"),
        ("transfer-encoding", "chunked"),
        ("proxy-authorization", "own"),
        ("set-cookie", "own=1"),
        ("x-own", "1\r\nx-two: 2"),
        ("x-own", "1\0"),
        ("x own", "1"),
        (":path", "/own"),
        ("", "1"),
    ];
    let refused = refused.map(|(name, value)| Changes::new().headers([field(name, value)]));
    let methods = ["A B", "", "CONNECT"].map(|method| Changes::new().method(method));
    for changes in refused.into_iter().chain(methods) {
        assert!(matches!(changes.check(), Err(Error::InvalidHeader(_))));
        let page = tab(&server, &changing(&whole, changes.clone()));
        let failed = page.fetch("GET", "/asked").send().await;
        assert!(
            matches!(failed, Err(Error::InvalidHeader(_))),
            "{changes:?}"
        );
    }
    for url in ["file:///etc/hosts", "data:,x", "ftp://a.example.com/"] {
        let changes = Changes::new().url(Url::parse(url).unwrap());
        let page = tab(&server, &changing(&whole, changes));
        let failed = page.follow("/asked").await;
        assert!(matches!(failed, Err(Error::UnsupportedScheme(_))), "{url}");
    }
    let plain = Url::parse("http://b.example.org/").unwrap();
    let page = tab(&server, &changing(&whole, Changes::new().url(plain)));
    let mixed = page.load(Load::Image, "/asked").send().await;
    assert!(matches!(mixed, Err(Error::Conflict(_))), "{mixed:?}");
    let framed = page.frame().unwrap().open("/asked").await;
    assert!(matches!(framed, Err(Error::Conflict(_))), "{framed:?}");
    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn headers_the_browser_adds_are_left_out_when_asked_but_for_its_own() {
    let server = Server::start(reply).await;
    let names = [
        "Accept",
        "origin",
        "sec-ch-ua",
        "user-agent",
        "sec-fetch-mode",
        "cookie",
    ];
    let without = |changes: Changes, name| changes.without(name);
    let changes = names.into_iter().fold(Changes::new(), without);
    let page = tab(&server, &changing(&session(&server, true), changes));
    let url = at(&server, HOSTS[1], "/asked");
    let fetch = page.fetch("GET", url.as_str());
    fetch
        .credentials(Credentials::Include)
        .ignore_cors()
        .send()
        .await
        .unwrap();
    let seen = server.seen().remove(0);
    for gone in ["accept", "origin", "sec-ch-ua"] {
        assert_eq!(seen.header(gone), "-", "{gone}");
    }
    assert_eq!(seen.header("sec-fetch-mode"), "cors");
    assert_eq!(seen.cookies(), "bN=1");
    assert!(seen.header("user-agent").contains("Chrome/159"));
}
