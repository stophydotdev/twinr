use std::pin::pin;
use std::time::Duration;

use tokio::time::Instant;

use super::super::addresses::PUBLIC_LITERAL;
use super::super::server::{Proxy, Reply, Server, Then};
use super::raw::{Raw, trickle};
use super::{bounded, public_only};
use crate::Error;

const SLACK: Duration = Duration::from_millis(60);

async fn stalling() -> Server {
    Server::start(|seen| match seen.path.as_str() {
        "/stall" => Reply::ok("").then(Then::StallHead),
        _ => Reply::ok("isp page"),
    })
    .await
}

async fn resets(server: &Server) -> Vec<h2::Reason> {
    for _ in 0..200 {
        if !server.resets().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    server.resets()
}

#[tokio::test]
async fn a_hedge_started_after_n_seconds_wins_and_the_losing_stream_is_cancelled_alone() {
    let isp = stalling().await;
    let residential = Server::start(|_| Reply::ok("residential page")).await;
    let isp_session = isp.session();
    let hedge_after = Duration::from_millis(200);
    let started = Instant::now();
    let won = {
        let mut first = pin!(isp_session.get(&isp.url("/stall")).send());
        tokio::select! {
            answered = &mut first => answered,
            () = tokio::time::sleep(hedge_after) => {
                let second = residential.session();
                let mut hedge = pin!(second.get(&residential.url("/")).send());
                tokio::select! {
                    answered = &mut first => answered,
                    answered = &mut hedge => answered,
                }
            }
        }
    };
    let took = started.elapsed();
    assert_eq!(won.unwrap().text(), "residential page");
    assert!(
        took >= hedge_after && took < hedge_after + SLACK * 3,
        "{took:?}"
    );
    assert_eq!(resets(&isp).await, [h2::Reason::CANCEL]);
    let again = bounded(isp_session.get(&isp.url("/")).send())
        .await
        .unwrap();
    assert_eq!((again.text().as_ref(), isp.connections()), ("isp page", 1));
}

#[tokio::test]
async fn a_first_byte_cap_through_an_exit_hands_the_stall_to_the_next_exit() {
    let isp = stalling().await;
    let stalled_exit = Proxy::start(isp.port, None).await;
    let open = Server::start(|_| Reply::ok("next exit")).await;
    let open_exit = Proxy::start(open.port, None).await;
    let cap = Duration::from_millis(300);
    let started = Instant::now();
    let first = public_only(&isp).proxy(stalled_exit.url()).build().unwrap();
    let url = format!("https://{PUBLIC_LITERAL}:{}/stall", isp.port);
    let capped = bounded(first.get(&url).header_timeout(cap).send()).await;
    assert!(matches!(capped, Err(Error::HeaderTimeout)), "{capped:?}");
    let took = started.elapsed();
    assert!(took >= cap && took < cap + SLACK, "{took:?}");
    assert_eq!(resets(&isp).await, [h2::Reason::CANCEL]);
    let next = public_only(&open).proxy(open_exit.url()).build().unwrap();
    let open_url = format!("https://{PUBLIC_LITERAL}:{}/", open.port);
    let page = bounded(next.get(&open_url).header_timeout(cap).send())
        .await
        .unwrap();
    assert_eq!(page.text(), "next exit");
    assert_eq!(isp.seen().len(), 1, "a header timeout is never retried");
}

#[tokio::test]
async fn a_header_timeout_stops_counting_once_the_head_arrives_and_the_body_streams() {
    let slow = Raw::serve(|client, _| trickle(client, 10, 10_000, Duration::from_millis(60))).await;
    let session = crate::tests::chromium_session(crate::Roots::System)
        .build()
        .unwrap();
    let page = bounded(
        session
            .get(&slow.url("/"))
            .header_timeout(Duration::from_millis(200))
            .timeout(Duration::from_secs(5))
            .send(),
    )
    .await
    .unwrap();
    assert_eq!(page.body.len(), 100_000);
}

#[tokio::test]
async fn the_total_deadline_covers_a_body_that_trickles_past_it() {
    let slow = Raw::serve(|client, _| trickle(client, 20, 1_000, Duration::from_millis(50))).await;
    let session = crate::tests::chromium_session(crate::Roots::System)
        .build()
        .unwrap();
    let deadline = Duration::from_millis(300);
    let started = Instant::now();
    let cut = bounded(session.get(&slow.url("/")).timeout(deadline).send()).await;
    let took = started.elapsed();
    assert!(matches!(cut, Err(Error::Timeout)), "{cut:?}");
    assert!(took >= deadline && took < deadline + SLACK, "{took:?}");
    assert_eq!(
        slow.hits(),
        1,
        "a request past its deadline is not tried again"
    );
}
