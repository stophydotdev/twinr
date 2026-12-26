use std::sync::{Arc, Mutex};
use std::time::Duration;

use twinr_h2::Field;

use super::server::{Reply, Seen, Server, Then};
use crate::{
    Cached, Changes, Decision, Error, NetworkEvent, NetworkRequest, RequestKind, Session, Url,
};

fn reply(seen: &Seen) -> Reply {
    match seen.path.as_str() {
        "/moved" => Reply::status(302)
            .with("location", "/page")
            .with("set-cookie", "seen=1"),
        "/stalls" => Reply::ok("half").then(Then::Stall),
        "/kept" => Reply::ok("kept").with("cache-control", "max-age=60"),
        _ => Reply::ok("page")
            .with("access-control-allow-origin", "https://h1.test")
            .with("access-control-allow-headers", "x-own"),
    }
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<NetworkEvent>>>);

impl Log {
    fn on(&self, session: &Session) -> Session {
        let kept = Arc::clone(&self.0);
        session.on_event(move |event| kept.lock().unwrap().push(event.clone()))
    }

    /// Each event in a word or two, its id counted from the first one's.
    fn lines(&self) -> Vec<String> {
        let events = std::mem::take(&mut *self.0.lock().unwrap());
        let first = events.first().map_or(0, id);
        events.iter().map(|event| line(event, first)).collect()
    }
}

fn id(event: &NetworkEvent) -> u64 {
    match event {
        NetworkEvent::Started(request) => request.id,
        NetworkEvent::Sent { id, .. }
        | NetworkEvent::Answered { id, .. }
        | NetworkEvent::Received { id, .. }
        | NetworkEvent::Finished { id }
        | NetworkEvent::Failed { id, .. } => *id,
    }
}

fn line(event: &NetworkEvent, first: u64) -> String {
    let what = match event {
        NetworkEvent::Started(NetworkRequest {
            method, url, kind, ..
        }) => format!("{kind:?} {method} {}", url.path()),
        NetworkEvent::Sent { headers, .. } => {
            let cookie = headers.iter().any(|field| field.name == "cookie");
            format!("sent cookie={cookie}")
        }
        NetworkEvent::Answered {
            attempt, cached, ..
        } => format!("{:?} {cached:?}", attempt.result.as_ref().unwrap()),
        NetworkEvent::Received { bytes, .. } => format!("{bytes} bytes"),
        NetworkEvent::Finished { .. } => "finished".to_owned(),
        NetworkEvent::Failed { error, .. } => format!("failed {error:?}"),
    };
    format!("{} {what}", id(event) - first)
}

#[tokio::test]
async fn a_request_tells_its_redirects_and_ends_once() {
    let server = Server::start(reply).await;
    let log = Log::default();
    let session = log.on(&server.session());
    session.get(&server.url("/moved")).send().await.unwrap();
    let expected = [
        "0 Page GET /moved",
        "0 sent cookie=false",
        "0 302 None",
        "0 Page GET /page",
        "0 sent cookie=true",
        "0 200 None",
        "0 finished",
    ];
    assert_eq!(log.lines(), expected);
    let mut stream = session.get(&server.url("/page")).stream().await.unwrap();
    while stream.chunk().await.unwrap().is_some() {}
    drop(stream);
    let lines = log.lines();
    assert_eq!(lines[3..], ["0 4 bytes", "0 finished"]);
    session
        .fork()
        .get(&server.url("/page"))
        .send()
        .await
        .unwrap();
    assert_eq!(log.lines().len(), 0);
}

#[tokio::test]
async fn a_request_that_fails_is_dropped_or_runs_out_of_time_ends_once_too() {
    let server = Server::start(reply).await;
    let log = Log::default();
    let session = log.on(&server.session());
    let stalled = session.get(&server.url("/stalls"));
    let timed_out = stalled.timeout(Duration::from_millis(300)).send().await;
    assert!(matches!(timed_out, Err(Error::Timeout)));
    let timeout = format!("0 failed {:?}", Some(Error::Timeout.to_string()));
    assert_eq!(log.lines().split_off(3), [timeout]);
    let mut stream = session.get(&server.url("/stalls")).stream().await.unwrap();
    stream.chunk().await.unwrap();
    drop(stream);
    assert_eq!(log.lines().split_off(3), ["0 4 bytes", "0 failed None"]);
    let pending = session.get(&server.url("/stalls")).send();
    let cut = tokio::time::timeout(Duration::from_millis(300), pending).await;
    assert!(cut.is_err());
    assert_eq!(log.lines().split_off(3), ["0 failed None"]);
    session.get("not a url").send().await.unwrap_err();
    assert_eq!(log.lines().len(), 0);
}

#[tokio::test]
async fn a_preflight_is_a_request_of_its_own_and_a_cached_answer_was_never_sent() {
    let server = Server::start(reply).await;
    let log = Log::default();
    let session = log.on(&server.chrome().cache(1 << 20).build().unwrap());
    let tab = session.tab();
    tab.set_page(Some(Url::parse("https://h1.test/").unwrap()));
    let fetch = tab.fetch("GET", &server.url("/page")).header("x-own", "1");
    fetch.send().await.unwrap();
    let expected = [
        "0 Fetch GET /page",
        "1 Preflight OPTIONS /page",
        "1 sent cookie=false",
        "1 200 None",
        "1 finished",
        "0 sent cookie=false",
        "0 200 None",
        "0 finished",
    ];
    assert_eq!(log.lines(), expected);
    let url = server.url("/kept");
    session.get(&url).send().await.unwrap();
    log.lines();
    session.get(&url).send().await.unwrap();
    let cached = format!("0 200 {:?}", Some(Cached::Fresh));
    assert_eq!(log.lines(), ["0 Page GET /kept", &cached, "0 finished"]);
}

#[tokio::test]
async fn a_new_connection_times_its_steps_in_order_and_a_reused_one_has_none() {
    let server = Server::start(reply).await;
    let session = server.session();
    let url = server.url("/page");
    let first = session.get(&url).send().await.unwrap().attempts.remove(0);
    let timing = first.timing;
    let (dns, connect) = (timing.dns.unwrap(), timing.connect.unwrap());
    let (tls, sent) = (timing.tls.unwrap(), timing.sent.unwrap());
    let headed = first.time_to_headers.unwrap();
    let steps = [
        dns.start,
        dns.end,
        connect.start,
        connect.end,
        tls.start,
        tls.end,
        sent,
        headed,
        first.elapsed,
    ];
    assert!(steps.is_sorted(), "{steps:?}");
    assert!(tls.end > tls.start);
    let again = session.get(&url).send().await.unwrap().attempts.remove(0);
    let reused = again.timing;
    assert_eq!((reused.dns, reused.connect, reused.tls), (None, None, None));
    assert!(reused.sent.is_some());
}

#[tokio::test]
async fn an_answer_a_page_may_not_read_was_still_answered() {
    let server = Server::start(|_| Reply::ok("secret")).await;
    let log = Log::default();
    let tab = log.on(&server.session()).tab();
    tab.set_page(Some(Url::parse("https://h1.test/").unwrap()));
    let refused = tab.fetch("GET", &server.url("/x")).send().await;
    let failed = format!("0 failed {:?}", Some(refused.unwrap_err().to_string()));
    assert_eq!(log.lines().split_off(2), ["0 200 None", &failed]);
}

#[tokio::test]
async fn a_preflight_that_is_refused_an_address_says_why() {
    let server = Server::start(reply).await;
    let log = Log::default();
    let strict = Session::builder()
        .persona(super::chromium())
        .roots(server.roots.clone())
        .build()
        .unwrap();
    let tab = log.on(&strict).tab();
    tab.set_page(Some(Url::parse("https://example.com/").unwrap()));
    let refused = tab.fetch("PUT", &server.url("/x")).send().await;
    let reason = Some(refused.unwrap_err().to_string());
    let failed = [1, 0].map(|id| format!("{id} failed {reason:?}"));
    assert_eq!(log.lines().split_off(2), failed);
}

#[tokio::test]
async fn an_event_stream_that_breaks_a_limit_failed() {
    let endless = |_: &Seen| Reply::ok(vec![b'x'; 5000]).then(Then::Stall);
    let server = Server::start(endless).await;
    let log = Log::default();
    let session = log.on(&server.chrome().max_body_size(1000).build().unwrap());
    let stream = session.get(&server.url("/")).stream().await.unwrap();
    let mut events = stream.events();
    let error = events.next().await.unwrap_err();
    assert_eq!(events.next().await.unwrap(), None);
    let failed = format!("0 failed {:?}", Some(error.to_string()));
    assert_eq!(log.lines().last(), Some(&failed));
}

#[test]
fn debug_output_shows_no_path_query_or_header_value() {
    let request = NetworkRequest {
        id: 1,
        method: "GET".to_owned(),
        url: Url::parse("https://u:hunter2@example.com/hunter2?t=hunter2").unwrap(),
        headers: vec![Field::new("authorization", "hunter2")],
        body: "hunter2".into(),
        kind: RequestKind::Page,
        page: Url::parse("https://example.com/hunter2").ok(),
    };
    let sent = NetworkEvent::Sent {
        id: 1,
        headers: request.headers.clone(),
    };
    let failed = NetworkEvent::Failed {
        id: 1,
        error: Some("hunter2".to_owned()),
    };
    let made_up = intercepts::answer(200, &[("set-cookie", "hunter2")]);
    let changed = Changes::new().url(request.url.clone()).body("hunter2");
    let changed = Decision::Change(changed.headers(request.headers.clone()));
    let started = NetworkEvent::Started(request);
    let shown = format!("{started:?} {sent:?} {failed:?} {made_up:?} {changed:?}");
    assert!(!shown.contains("hunter2"), "{shown}");
}

mod changes;
mod chromium;
mod hosts;
mod intercepts;
mod kept_apart;
mod resent;
