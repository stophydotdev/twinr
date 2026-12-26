use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use twinr_h2::Field;

use super::changes::{at, changing, field, reply, sent};
use super::chromium::sent as headers;
use super::hosts::{HOSTS, session};
use crate::tests::server::{Quirk, Reply, Seen, Server, Then};
use crate::{Changes, Decision, Session, Url};

#[tokio::test]
async fn a_navigation_started_again_is_asked_about_as_the_page_made_it() {
    let server = Server::start(|_| {
        Reply::ok("real")
            .with("accept-ch", "sec-ch-ua-arch")
            .with("critical-ch", "sec-ch-ua-arch")
    })
    .await;
    let asked = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&asked);
    let other = at(&server, HOSTS[0], "/other");
    let session = session(&server, true).intercept(move |request| {
        kept.lock().unwrap().push(request.url.path().to_owned());
        let changes = Changes::new().url(other.clone());
        std::future::ready(Decision::Change(changes))
    });
    let url = at(&server, HOSTS[0], "/asked");
    let page = session.get(url.as_str()).send().await.unwrap();
    assert_eq!((page.text().as_ref(), &page.url), ("real", &url));
    assert_eq!(*asked.lock().unwrap(), ["/asked", "/asked"]);
    assert_eq!(sent(&server), ["GET /other", "GET /other"]);
    assert_eq!(server.seen()[1].header("sec-ch-ua-arch"), "\"x86\"");
}

#[tokio::test]
async fn a_try_sent_again_stays_changed_and_a_new_body_replaces_a_reader() {
    let tries = AtomicUsize::new(0);
    let server = Server::start_with(Quirk::Http1, move |_| {
        let first = tries.fetch_add(1, SeqCst) == 0;
        Reply::ok("").then(
            *[Then::Answer, Then::Refuse]
                .get(usize::from(first))
                .unwrap(),
        )
    })
    .await;
    let changes = Changes::new().url(at(&server, HOSTS[1], "/other"));
    let here = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let hosts = HOSTS.into_iter();
    let builder = server.chrome().retries(1);
    let builder = hosts.fold(builder, |builder, host| builder.resolve(host, here));
    let base = builder.build().unwrap();
    let page = changing(&base, changes.headers([field("x-own", "1")]));
    let url = at(&server, HOSTS[0], "/asked");
    page.get(url.as_str()).send().await.unwrap();
    assert_eq!(server.seen().len(), 2);
    for seen in server.seen() {
        assert_eq!((seen.path.as_str(), seen.header("x-own")), ("/other", "1"));
    }
    let body = changing(&base, Changes::new().body("new"));
    let read = body.post(url.as_str()).body_reader(&b"older"[..], Some(5));
    read.send().await.unwrap();
    let get = changing(&base, Changes::new().method("get"));
    get.post(url.as_str()).body("kept").send().await.unwrap();
    let seen = server.seen();
    let last: Vec<(&str, &[u8])> = seen
        .iter()
        .rev()
        .take(2)
        .map(|seen| (seen.method.as_str(), &seen.body[..]))
        .collect();
    assert_eq!(last, [("GET", &b"kept"[..]), ("POST", b"new")]);
}

#[tokio::test]
async fn the_cache_keeps_an_answer_for_where_it_came_from() {
    let fresh = |seen: &Seen| Reply::ok(seen.path.clone()).with("cache-control", "max-age=60");
    let server = Server::start(fresh).await;
    let cached = server.chrome().cache(1 << 20).build().unwrap();
    let url = |path| Url::parse(&server.url(path)).unwrap();
    let changed = changing(&cached, Changes::new().url(url("/other")));
    let get = async |session: &Session, path| {
        let answer = session.get(url(path).as_str()).send().await.unwrap();
        (answer.text().into_owned(), answer.cached.is_some())
    };
    assert_eq!(get(&changed, "/asked").await, ("/other".to_owned(), false));
    assert_eq!(get(&changed, "/asked").await, ("/other".to_owned(), true));
    assert_eq!(get(&cached, "/other").await, ("/other".to_owned(), true));
    assert_eq!(get(&cached, "/asked").await, ("/asked".to_owned(), false));
    let bare = changing(&cached, Changes::new().url(url("/other")).without("accept"));
    assert_eq!(get(&bare, "/asked").await, ("/other".to_owned(), false));
    let bodied = changing(&cached, Changes::new().body("query"));
    assert_eq!(get(&bodied, "/asked").await, ("/asked".to_owned(), false));
}

/// The names of what goes out for a page on `scheme` once `changes` are made, with the codings.
async fn names(server: &Server, scheme: &str, changes: Changes) -> String {
    let heard = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&heard);
    let going = changing(&session(server, scheme == "https"), changes);
    let going = going.on_event(move |event| {
        let headers = headers(event).unwrap_or_default();
        kept.lock().unwrap().extend_from_slice(headers);
    });
    let url = format!("{scheme}://{}/asked", HOSTS[0]);
    going.get(&url).send().await.unwrap();
    let name = |field: &Field| {
        let codes = field.name.eq_ignore_ascii_case(b"accept-encoding");
        let shown = format!("{field:?}");
        let name = shown.split(": ").next().unwrap().to_owned();
        if codes { shown } else { name }
    };
    let heard = heard.lock().unwrap();
    heard.iter().map(name).collect::<Vec<_>>().join(" ")
}

#[tokio::test]
async fn headers_follow_the_page_and_the_address_between_https_and_http() {
    let secure = Server::start(reply).await;
    let plain = Server::start_with(Quirk::Plain, reply).await;
    let there = |server: &Server, scheme| {
        let url = format!("{scheme}://{}:{}/other", HOSTS[1], server.port);
        Changes::new().url(Url::parse(&url).unwrap())
    };
    assert_eq!(
        names(&plain, "https", there(&plain, "http")).await,
        "Host Connection sec-ch-ua sec-ch-ua-mobile sec-ch-ua-platform Upgrade-Insecure-Requests \
         User-Agent Accept Accept-Encoding: gzip, deflate Accept-Language"
    );
    assert_eq!(
        names(&secure, "http", there(&secure, "https")).await,
        "upgrade-insecure-requests user-agent accept sec-fetch-site sec-fetch-mode sec-fetch-user \
         sec-fetch-dest accept-encoding: gzip, deflate, br, zstd accept-language priority"
    );
}
