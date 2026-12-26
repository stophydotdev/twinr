//! Each kind of request a page makes, changed as `DevTools`' `Fetch.continueRequest` changes it, set
//! against what Chromium sent for the same change. `xtask/changes.mjs` records that.

use std::sync::{Arc, Mutex};

use twinr_h2::Field;

use super::hosts::{HOSTS, letter, session};
use crate::tests::server::{Quirk, Reply, Seen, Server};
use crate::{Changes, Decision, Load, NetworkEvent, NetworkRequest, Tab, Url};

/// Headers whose values say who the browser is, or which coding it takes, which the golden tests
/// hold to their captures.
const NAMED: [&str; 9] = [
    "accept-encoding",
    "accept-language",
    "connection",
    "host",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "upgrade-insecure-requests",
    "user-agent",
];

fn answer(seen: &Seen) -> Reply {
    let status = match seen.path.as_str() {
        "/moved" => 302,
        "/resent" => 307,
        _ => 200,
    };
    let origin = match seen.header("origin") {
        "-" => "*",
        origin => origin,
    };
    Reply::status(status)
        .with("location", "/landed")
        .with("access-control-allow-origin", origin)
        .with("access-control-allow-methods", "POST, PUT")
}

/// The headers that went out, when `event` says so.
pub(super) fn sent(event: &NetworkEvent) -> Option<&[Field]> {
    if let NetworkEvent::Sent { headers, .. } = event {
        Some(headers)
    } else {
        None
    }
}

fn answered_by(event: &NetworkEvent) -> Option<&str> {
    if let NetworkEvent::Answered { attempt, .. } = event {
        attempt.url.host_str()
    } else {
        None
    }
}

/// `text` with each host by its letter, as the recordings write one.
fn short(text: &str, port: u16) -> String {
    HOSTS.iter().fold(text.to_owned(), |text, host| {
        let short = letter(host);
        let text = text.replace(&format!("https://{host}:{port}"), short);
        text.replace(&format!("http://{host}:{port}"), short)
    })
}

fn change(name: &str, request: &NetworkRequest) -> Decision {
    if request.url.path() != "/asked" {
        return Decision::Continue;
    }
    let to = |host: &str, path: &str| {
        let mut url = request.url.clone();
        url.set_host(Some(host)).unwrap();
        url.set_path(path);
        url
    };
    let asked = request.url.host_str().unwrap();
    let away = if asked == HOSTS[0] {
        HOSTS[1]
    } else {
        HOSTS[2]
    };
    let own = [
        Field::new("X-Own", "1"),
        Field::new("authorization", "token"),
    ];
    let headers = request.headers.iter().cloned().chain(own);
    let changes = Changes::new();
    Decision::Change(match name {
        "none" => changes,
        "path" => changes.url(to(asked, "/other")),
        "url" => changes.url(to(away, "/other")),
        "home" => changes.url(to(HOSTS[0], "/other")),
        "post" => changes.method("POST").body("new"),
        "headers" => changes.headers(headers),
        "all" => {
            let changes = changes.url(to(away, "/other")).method("PUT");
            changes.body("new").headers(headers)
        }
        "moved" => changes.url(to(away, "/moved")).headers(headers),
        "resent" => {
            let changes = changes.url(to(away, "/resent")).method("POST");
            changes.body("new")
        }
        _ => panic!("{name}"),
    })
}

/// Has the page load `url` as a `kind`, and gives the URL it is shown.
async fn load(tab: &Tab, kind: &str, url: &str) -> Url {
    let load = |of| tab.load(of, url).send();
    let answer = match kind {
        "document" => {
            let answer = tab.follow(url).await;
            assert_eq!(
                tab.current(),
                answer.as_ref().ok().map(|page| page.url.clone())
            );
            answer
        }
        "frame" => tab.frame().unwrap().open(url).await,
        "script" => load(Load::AsyncScript).await,
        "style" => load(Load::Style).await,
        "image" => load(Load::Image).await,
        "font" => load(Load::Font).await,
        "fetch" => tab.fetch("GET", url).send().await,
        _ => panic!("{kind}"),
    };
    answer
        .unwrap_or_else(|error| panic!("{kind} {url}: {error}"))
        .url
}

/// A request as the recordings write one.
fn line(seen: &Seen, (sent, host): (&[Field], &str), port: u16) -> String {
    let field = |field: &Field| {
        let name = String::from_utf8(field.name.to_vec()).unwrap();
        let value = String::from_utf8(field.value.to_vec()).unwrap();
        let lower = name.to_ascii_lowercase();
        match lower.as_str() {
            named if NAMED.contains(&named) => name,
            "accept" => format!("{name}={}", value.split(',').next().unwrap()),
            "cookie" => format!("{name}={}", value.replace(' ', "")),
            _ => format!("{name}={}", short(&value, port)),
        }
    };
    let fields: Vec<String> = sent.iter().map(field).collect();
    let body = String::from_utf8(seen.body.clone()).unwrap();
    let body = if body.is_empty() {
        body
    } else {
        format!(" {body}")
    };
    let (method, path) = (&seen.method, &seen.path);
    let host = letter(host);
    format!("  {method} {host}{path}{body} | {}", fields.join(" "))
}

/// The page order twinr keeps, where Chromium sends the headers as `DevTools` listed them: the
/// words of `line` sorted.
fn unordered(line: &str) -> Vec<&str> {
    let mut words: Vec<&str> = line.split(' ').collect();
    words.sort_unstable();
    words
}

/// `line` without the priority of an image, which Chromium raises once layout has it in view.
fn without_priority(line: &str) -> &str {
    line.split_once(" priority=").map_or(line, |(line, _)| line)
}

/// One case of a recording: what was changed on the way to which host, the URL the page was shown,
/// when that was recorded, and each request that arrived.
struct Case<'a> {
    title: &'a str,
    from: &'a str,
    change: &'a str,
    shown: Option<&'a str>,
    arrived: Vec<&'a str>,
}

fn cases<'a>(kind: &str, recording: &'a str) -> Vec<Case<'a>> {
    let mut cases: Vec<Case<'a>> = Vec::new();
    for line in recording.lines().skip(1) {
        let Some(title) = line.strip_prefix(kind) else {
            cases.last_mut().unwrap().arrived.push(line);
            continue;
        };
        let title = title.trim_start();
        let (title, shown) = title
            .split_once(" = ")
            .map_or((title, None), |(title, shown)| (title, Some(shown)));
        let (from, change) = title.split_once(' ').unwrap();
        cases.push(Case {
            title,
            from,
            change,
            shown,
            arrived: Vec::new(),
        });
    }
    cases
}

/// Has a page load what `case` did, and gives each request that arrived as the recordings write it.
async fn replay(kind: &str, case: &Case<'_>, server: &Server, scheme: &str) -> Vec<String> {
    let events = Arc::new(Mutex::new(Vec::new()));
    let heard = Arc::clone(&events);
    let name = case.change.to_owned();
    let session = session(server, scheme == "https")
        .intercept(move |request| std::future::ready(change(&name, &request)))
        .on_event(move |event| heard.lock().unwrap().push(event.clone()));
    let tab = session.tab();
    let port = server.port;
    let page = format!("{scheme}://{}:{port}/page", HOSTS[0]);
    tab.set_page(Some(Url::parse(&page).unwrap()));
    let mut hosts = HOSTS.into_iter();
    let host = hosts.find(|host| host.starts_with(case.from)).unwrap();
    let before = server.seen().len();
    let answered = load(&tab, kind, &format!("{scheme}://{host}:{port}/asked")).await;
    if let Some(shown) = case.shown {
        assert_eq!(
            short(answered.as_str(), port),
            shown,
            "{kind} {}",
            case.title
        );
    }
    let events = events.lock().unwrap();
    let sent = events.iter().filter_map(sent);
    let on = sent.zip(events.iter().filter_map(answered_by));
    let arrived = server.seen().split_off(before);
    let arrived = arrived.iter().zip(on);
    arrived.map(|(seen, by)| line(seen, by, port)).collect()
}

/// Whether Chromium has the headers of `expected` elsewhere than twinr keeps them: those a caller
/// set, which it sends as listed, and the `origin` a fetch names once a redirect leaves its page's,
/// changed or not.
fn moves(kind: &str, case: &Case<'_>, expected: &str) -> bool {
    let left = kind == "fetch" && case.from == "a" && expected.contains("/landed");
    left || matches!(case.change, "headers" | "all" | "moved")
}

fn assert_same(kind: &str, case: &Case<'_>, went: &str, expected: &str) {
    let ordered = !moves(kind, case, expected);
    let of = |line| {
        if kind == "image" {
            without_priority(line)
        } else {
            line
        }
    };
    let (went, expected) = (of(went), of(expected));
    let at = format!("{kind} {}\n{went}\n{expected}", case.title);
    assert_eq!(unordered(went), unordered(expected), "{at}");
    assert!(!ordered || went == expected, "{at}");
}

/// `line` without what the `headers` change adds.
fn as_asked(line: &str) -> String {
    let own = |word: &&str| word.eq_ignore_ascii_case("x-own=1") || *word == "authorization=token";
    let kept: Vec<&str> = line.split(' ').filter(|word| !own(word)).collect();
    kept.join(" ")
}

async fn compare(kind: &str, recording: &str, quirk: Quirk) {
    let server = Server::start_with(quirk, answer).await;
    let scheme = if quirk == Quirk::Plain {
        "http"
    } else {
        "https"
    };
    let cases = cases(kind, recording);
    assert_eq!(cases.len(), 17);
    let mut plain = String::new();
    for case in &cases {
        let went = replay(kind, case, &server, scheme).await;
        assert_eq!(
            went.len(),
            case.arrived.len(),
            "{kind} {}: {went:#?}",
            case.title
        );
        let pairs = went.iter().zip(&case.arrived);
        pairs.for_each(|(each, expected)| assert_same(kind, case, each, expected));
        match case.change {
            "none" => plain.clone_from(&went[0]),
            "headers" => assert_eq!(as_asked(&went[0]), plain, "{kind} {}", case.title),
            _ => {}
        }
    }
}

macro_rules! compared {
    ($protocol:literal, $quirk:expr, $($kind:literal),*) => {
        $(compare(
            $kind,
            include_str!(concat!("../../../fixtures/changes/", $kind, ".", $protocol, ".txt")),
            $quirk,
        )
        .await;)*
    };
}

macro_rules! each_kind {
    ($protocol:literal, $quirk:expr) => {
        compared!(
            $protocol, $quirk, "document", "frame", "script", "style", "image", "font", "fetch"
        )
    };
}

#[tokio::test]
async fn each_change_sends_what_chromium_sends_over_http2() {
    each_kind!("h2", Quirk::None);
}

#[tokio::test]
async fn each_change_sends_what_chromium_sends_over_http1() {
    each_kind!("http1", Quirk::Http1);
}

#[tokio::test]
async fn each_change_sends_what_chromium_sends_over_plain_http() {
    each_kind!("http", Quirk::Plain);
}
