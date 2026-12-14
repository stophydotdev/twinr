use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinSet;
use tokio::time::Instant;

use super::super::server::{Reply, Server, Then};
use super::bounded;
use super::raw::{Raw, verbatim};
use crate::{BodyBudget, Error, Session};

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;

#[tokio::test]
async fn a_length_over_the_cap_fails_at_the_head_without_waiting_for_the_body() {
    let liar = Raw::serve(|client, _| {
        let head = "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: 50000000\r\n\r\n";
        verbatim(client, head.to_owned(), vec![b'a'; 100])
    })
    .await;
    let h2_liar = Server::start(|_| {
        let stalled = Reply::ok(vec![b'a'; 100]).then(Then::Stall);
        stalled.with("content-length", "50000000")
    })
    .await;
    let session = h2_liar.session();
    for url in [liar.url("/"), h2_liar.url("/")] {
        let started = Instant::now();
        let capped = session
            .get(&url)
            .max_body_size(MIB)
            .timeout(Duration::from_secs(5));
        let capped = bounded(capped.send()).await;
        assert!(
            matches!(capped, Err(Error::BodyTooLarge { limit }) if limit == MIB),
            "{url}: {capped:?}"
        );
        let took = started.elapsed();
        assert!(took < Duration::from_millis(500), "{url}: {took:?}");
    }
    assert_eq!(h2_liar.connections(), 1);
}

async fn pages(bytes: usize) -> Server {
    Server::start(move |_| Reply::ok(vec![b'p'; bytes]).with("content-type", "text/html")).await
}

/// Sends `count` requests at once over `sessions` sessions sharing `budget`, each capped at `cap`,
/// and counts the answers and the budget refusals.
async fn flood(
    server: &Server,
    budget: &BodyBudget,
    cap: usize,
    (sessions, count): (usize, usize),
) -> (usize, usize) {
    let built: Vec<Session> = (0..sessions)
        .map(|_| {
            server
                .chrome()
                .body_budget(budget)
                .max_body_size(cap)
                .build()
                .unwrap()
        })
        .collect();
    let url = Arc::new(server.url("/"));
    let mut sent = JoinSet::new();
    for at in 0..count {
        let (session, url) = (built[at % sessions].clone(), Arc::clone(&url));
        sent.spawn(async move { session.get(&url).send().await.map(|page| page.body.len()) });
    }
    let (mut answered, mut refused) = (0, 0);
    while let Some(done) = sent.join_next().await {
        match done.unwrap() {
            Ok(_) => answered += 1,
            Err(Error::BodyBudgetExceeded { .. }) => refused += 1,
            Err(other) => panic!("{other:?}"),
        }
    }
    (answered, refused)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_shared_budget_admits_while_a_whole_cap_is_free_and_gets_every_byte_back() {
    let server = pages(8 * KIB).await;
    let budget = BodyBudget::new(64 * MIB);
    let (answered, refused) = bounded(flood(&server, &budget, 2 * MIB, (64, 2048))).await;
    assert_eq!(answered + refused, 2048);
    assert!(
        answered >= 32,
        "at least limit / cap attempts fit at once: {answered}"
    );
    assert_eq!(
        budget.available(),
        budget.limit(),
        "every reservation came back"
    );
    let kept = server.chrome().body_budget(&budget).build().unwrap();
    let page = bounded(kept.get(&server.url("/")).send()).await.unwrap();
    assert_eq!(
        budget.available(),
        64 * MIB - 8 * KIB,
        "a retained body holds its length"
    );
    drop(page);
    assert_eq!(budget.available(), 64 * MIB);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "missing: BodyBudget reserves each attempt's whole cap up front, so 2,048 small pages under a 20 MiB cap need 40 GiB of budget; a fleet needs reservation by bytes as they arrive"]
async fn thousands_of_small_pages_in_flight_fit_a_budget_far_below_their_caps() {
    let server = pages(8 * KIB).await;
    let budget = BodyBudget::new(256 * MIB);
    let (answered, refused) = bounded(flood(&server, &budget, 20 * MIB, (64, 2048))).await;
    assert_eq!((answered, refused), (2048, 0));
}
