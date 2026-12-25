//! What a changed URL may reach and what it is not told: private addresses, a host that is not who
//! it says, and the first origin's cookies and credentials.

use std::net::{IpAddr, Ipv4Addr};

use twinr_h2::Field;

use super::changes::{at, changing, tab};
use super::hosts::{HOSTS, session};
use crate::tests::server::{Reply, Seen, Server};
use crate::{
    Browser, Changes, Credentials, Decision, Error, Os, PrivateAddresses, Response, Session,
    SessionBuilder, Url,
};

const LOCAL: [IpAddr; 1] = [IpAddr::V4(Ipv4Addr::LOCALHOST)];

fn reply(seen: &Seen) -> Reply {
    let moved = |to: &str| Reply::status(307).with("location", to);
    let port = seen.header("x-port");
    let reply = match seen.path.as_str() {
        "/private" => moved(&format!("https://localhost:{port}/secret")),
        "/near" => moved("/landed"),
        "/far" => moved(&format!("https://{}:{port}/landed", HOSTS[2])),
        "/sets" => Reply::ok("")
            .with("set-cookie", "none=1; SameSite=None; Secure")
            .with("set-cookie", "lax=1; SameSite=Lax"),
        _ => Reply::ok("open"),
    };
    reply
        .with("access-control-allow-origin", "*")
        .with("access-control-allow-headers", "x-port, x-key")
}

/// A session that reaches the three hosts and no other private address.
fn guarded(server: &Server) -> SessionBuilder {
    let builder = server.chrome().sensitive_header("X-Key");
    let builder = builder.private_addresses(PrivateAddresses::AllowPinned);
    let hosts = HOSTS.into_iter();
    hosts.fold(builder, |builder, host| builder.resolve(host, LOCAL))
}

fn port(server: &Server) -> Field {
    Field::new("x-port", server.port.to_string())
}

/// The private host an answer was refused for, and the origin that redirected there.
fn kept_from(answer: Result<Response, Error>) -> (String, Option<String>) {
    match answer {
        Err(Error::PrivateAddress { host, via }) => (host, via),
        other => panic!("{other:?}"),
    }
}

/// The credentials a request brought.
fn told(seen: &Seen) -> [String; 3] {
    let header = |name| seen.header(name).to_owned();
    [header("authorization"), header("x-key"), seen.cookies()]
}

#[tokio::test]
async fn a_changed_url_and_its_redirects_are_held_to_public_addresses() {
    let server = Server::start(reply).await;
    let guarded = guarded(&server).build().unwrap();
    let blocked = server.chrome().private_addresses(PrivateAddresses::Block);
    let blocked = blocked.build().unwrap();
    let local = |host: &str| at(&server, host, "/secret");
    let page = at(&server, HOSTS[0], "/asked");
    let refused = async |session: &Session, changes: Changes, expected: (&str, Option<String>)| {
        let session = changing(session, changes);
        let navigated = session.get(page.as_str()).send().await;
        let fetched = tab(&server, &session).fetch("GET", "/asked").send().await;
        let expected = (expected.0.to_owned(), expected.1);
        assert_eq!(
            [navigated, fetched].map(kept_from),
            [expected.clone(), expected]
        );
    };
    for host in ["localhost", "127.0.0.1", "[::1]", "169.254.169.254"] {
        let changes = Changes::new().url(local(host));
        let name = host.trim_matches(['[', ']']);
        refused(&guarded, changes.clone(), (name, None)).await;
        refused(&blocked, changes, (name, None)).await;
    }
    assert_eq!(server.connections(), 0);
    let away = at(&server, HOSTS[1], "/private");
    let via = away.origin().ascii_serialization();
    let changes = Changes::new().url(away).headers([port(&server)]);
    refused(&guarded, changes, ("localhost", Some(via))).await;
    let paths: Vec<String> = server.seen().into_iter().map(|seen| seen.path).collect();
    assert_eq!(paths, ["/private", "/private"]);
    let direct = Session::builder()
        .browser(Browser::Chrome)
        .os(Os::Linux)
        .direct_policy(|host| host == HOSTS[0], |_| true);
    let direct = changing(
        &direct.build().unwrap(),
        Changes::new().url(local(HOSTS[1])),
    );
    let kept = direct.get(page.as_str()).send().await;
    assert!(matches!(kept, Err(Error::PrivateAddress { host, .. }) if host == HOSTS[1]));
}

#[tokio::test]
async fn a_changed_url_is_held_to_its_own_certificate() {
    let server = Server::start(reply).await;
    let session = guarded(&server)
        .resolve("other.test", LOCAL)
        .build()
        .unwrap();
    let changes = Changes::new().url(at(&server, "other.test", "/"));
    let page = tab(&server, &changing(&session, changes));
    let failed = page.fetch("GET", "/asked").send().await;
    assert!(matches!(failed, Err(Error::Tls(_))), "{failed:?}");
    assert_eq!(server.seen().len(), 0);
}

#[tokio::test]
async fn another_origin_gets_none_of_the_first_ones_cookies_or_credentials() {
    let server = Server::start(reply).await;
    let whole = session(&server, true);
    let whole = Session {
        inner: guarded(&server).build().unwrap().inner,
        ..whole
    };
    let away = Changes::new().url(at(&server, HOSTS[1], "/near"));
    let echo = |cookie: &'static str| {
        let echoed = [
            ("Authorization", "page"),
            ("x-key", "page"),
            ("Cookie", cookie),
        ];
        away.clone()
            .headers(echoed.map(|(name, value)| Field::new(name, value)))
    };
    let nothing = ["-", "-", "bN=1"];
    let cases = [
        (away.clone(), nothing),
        (echo("aN=1; aS=1"), nothing),
        (echo("aN=1; own=1;aL=1"), ["-", "-", "own=1"]),
        (
            away.clone().headers(
                [("authorization", "own"), ("cookie", "own=1")]
                    .map(|(name, value)| Field::new(name, value)),
            ),
            ["own", "-", "own=1"],
        ),
    ];
    for (changes, expected) in cases {
        let before = server.seen().len();
        let page = tab(&server, &changing(&whole, changes));
        let fetch = page
            .fetch("GET", "/asked")
            .credentials(Credentials::Include);
        let fetch = fetch
            .header("authorization", "page")
            .header("x-key", "page");
        fetch.ignore_cors().send().await.unwrap();
        let seen = server.seen().split_off(before);
        let gets: Vec<&Seen> = seen.iter().filter(|seen| seen.method == "GET").collect();
        assert_eq!(told(gets[0]), expected);
        let landed = told(gets[1]);
        assert_eq!(landed[..2], ["-", "-"]);
        assert!(
            !landed[2].contains("own") && !landed[2].contains('a'),
            "{landed:?}"
        );
    }
}

#[tokio::test]
async fn credentials_set_for_one_request_stay_off_its_redirects() {
    let server = Server::start(reply).await;
    let whole = session(&server, true);
    let own = [
        Field::new("authorization", "own"),
        Field::new("cookie", "own=1"),
    ];
    for path in ["/near", "/far"] {
        let changes = Changes::new().url(at(&server, HOSTS[0], path));
        let changes = changes.headers(own.clone().into_iter().chain([port(&server)]));
        let session = changing(&whole, changes);
        let url = at(&server, HOSTS[0], "/asked");
        session.get(url.as_str()).send().await.unwrap();
        let page = tab(&server, &session);
        page.fetch("GET", "/asked").send().await.unwrap();
        let brings = |seen: &Seen| (told(seen)[0] == "own", seen.cookies() == "own=1");
        let gets = |seen: &Seen| (brings(seen), seen.path != "/landed");
        let seen = server.seen();
        let mut each = seen.iter().map(gets);
        assert!(each.all(|((token, cookie), first)| [token, cookie] == [first; 2]));
    }
}

#[tokio::test]
async fn headers_repeated_after_a_redirect_leave_the_first_origins_out() {
    let server = Server::start(reply).await;
    let repeated = [
        ("authorization", "page"),
        ("cookie", "aN=1; own=1"),
        ("x-port", ""),
    ];
    let port = port(&server);
    let session = session(&server, true).intercept(move |_| {
        let headers = repeated.map(|(name, value)| Field::new(name, value));
        let changes = Changes::new().headers(headers.into_iter().chain([port.clone()]));
        std::future::ready(Decision::Change(changes))
    });
    let page = tab(&server, &session);
    let fetch = page.fetch("GET", "/far").header("authorization", "page");
    fetch.send().await.unwrap();
    let seen = server.seen();
    assert_eq!(told(&seen[0]), ["page", "-", "aN=1; own=1"]);
    let landed = seen.iter().find(|seen| seen.path == "/landed").unwrap();
    assert_eq!(told(landed), ["-", "-", "own=1"]);
}

#[tokio::test]
async fn cookies_are_kept_for_where_they_came_from_and_a_third_partys_only_if_marked() {
    let server = Server::start(reply).await;
    let session = guarded(&server).build().unwrap();
    let changes = Changes::new().url(at(&server, HOSTS[1], "/sets"));
    let session = changing(&session, changes);
    let url: Url = at(&server, HOSTS[0], "/asked");
    session.get(url.as_str()).send().await.unwrap();
    let kept = session.export_cookies();
    let kept: Vec<(&str, &str)> = kept
        .iter()
        .map(|cookie| (cookie.name.as_str(), cookie.domain.as_str()))
        .collect();
    assert_eq!(kept, [("none", HOSTS[1])]);
}
