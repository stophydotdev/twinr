use std::time::Duration;

use bytes::Bytes;
use tokio::time::timeout;

use super::{Parser, ServerEvent};
use crate::tests::server::{Quirk, Reply, Server, Then};
use crate::{BodyBudget, Error};

fn event(event: &str, data: &str, id: &str) -> ServerEvent {
    ServerEvent {
        event: event.to_owned(),
        data: data.to_owned(),
        id: id.to_owned(),
    }
}

/// What a parser makes of `text` cut every `step` bytes.
fn parsed(text: &[u8], step: usize) -> (Vec<ServerEvent>, Parser) {
    let (mut parser, mut events) = (Parser::new(1 << 20), Vec::new());
    for chunk in text.chunks(step) {
        let mut unread = Bytes::copy_from_slice(chunk);
        while let Some(event) = parser.next(&mut unread).unwrap() {
            events.push(event);
        }
        assert!(unread.is_empty());
    }
    (events, parser)
}

#[test]
fn a_stream_cut_anywhere_reads_as_the_html_standard_says() {
    let text = "\u{feff}: a comment\n\
        data: YHOO\ndata: +2\ndata: 10\n\n\
        event: add\r\ndata:  two spaces\r\nid: 7\r\n\r\n\
        data\rdata\r\r\
        data:test\n\ndata: t\u{e9}st \u{1f600}\n\n\
        event: lost\n\n\
        id: no\0nul\nretry: 1500\nretry: 15x\nunknown: x\ndata: kept id\n\n\
        id\n\ndata: cleared\n\n\
        \u{feff}data: not a field\n\n\
        data: cut short\n";
    let expected = [
        event("message", "YHOO\n+2\n10", ""),
        event("add", " two spaces", "7"),
        event("message", "\n", "7"),
        event("message", "test", "7"),
        event("message", "t\u{e9}st \u{1f600}", "7"),
        event("message", "kept id", "7"),
        event("message", "cleared", ""),
    ];
    for step in 1..=text.len() {
        let (events, parser) = parsed(text.as_bytes(), step);
        assert_eq!(events, expected, "in steps of {step}");
        assert_eq!(parser.retry, Some(Duration::from_millis(1500)));
        assert_eq!(parser.last_id, "");
    }
}

#[test]
fn a_line_or_an_event_past_the_limit_is_refused() {
    let refused = |text: &str| {
        let mut parser = Parser::new(16);
        let mut unread = Bytes::copy_from_slice(text.as_bytes());
        parser.next(&mut unread)
    };
    let short = refused("data: 0123456789\n\n").unwrap();
    assert_eq!(short, Some(event("message", "0123456789", "")));
    for long in [
        "data: 0123456789a",
        ": comments count too",
        &"data: 01234\n".repeat(3),
    ] {
        let long = refused(long);
        assert!(
            matches!(long, Err(Error::BodyTooLarge { limit: 16 })),
            "{long:?}"
        );
    }
}

#[tokio::test]
async fn events_come_as_they_arrive_and_the_response_stays_readable() {
    let text = "id: 1\nretry: 10\ndata: hello\n\ndata: more\n\n: open";
    for quirk in [Quirk::None, Quirk::Http1] {
        let reply = move |_: &_| Reply::ok(text).with("content-type", "text/event-stream");
        let server = Server::start_with(quirk, move |seen| reply(seen).then(Then::Stall)).await;
        let session = server.chrome().build().unwrap();
        let request = session.get(&server.url("/"));
        let request = request.body_idle_timeout(Duration::from_millis(100));
        let mut events = request.stream().await.unwrap().events();
        assert_eq!(
            events.response().header("content-type"),
            Some("text/event-stream")
        );
        let first = events.next().await.unwrap();
        assert_eq!(first, Some(event("message", "hello", "1")));
        assert_eq!(events.retry(), Some(Duration::from_millis(10)));
        assert_eq!(events.last_event_id(), "1");
        let second = events.next().await.unwrap();
        assert_eq!(second, Some(event("message", "more", "1")));
        let quiet = events.next().await;
        assert!(matches!(quiet, Err(Error::BodyIdleTimeout(_))), "{quiet:?}");
        assert_eq!(events.next().await.unwrap(), None);
    }
}

#[tokio::test]
async fn an_event_read_to_its_end_holds_none_of_the_budget() {
    let server = Server::start(|_| Reply::ok("data: hello\n\n").then(Then::Stall)).await;
    let budget = BodyBudget::new(1 << 20);
    let session = server.chrome().body_budget(&budget).build().unwrap();
    let request = session.get(&server.url("/"));
    let mut events = request.stream().await.unwrap().events();
    assert_eq!(
        events.next().await.unwrap(),
        Some(event("message", "hello", ""))
    );
    let next = timeout(Duration::from_millis(20), events.next()).await;
    assert!(next.is_err(), "{next:?}");
    assert_eq!(budget.available(), budget.limit());
}
