use std::time::Duration;

use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use super::connections::{all_closed, bounded};
use super::server::{Reply, Server};
use crate::{Error, Response, Session};

const SEED: u64 = 0x6361_6e63_656c;

fn tagged(path: &str) -> Vec<u8> {
    format!("[{path}]").repeat(8_000).into_bytes()
}

/// splitmix64, so every run drops the same requests at the same planned points.
struct Seeded(u64);

impl Seeded {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (mixed ^ (mixed >> 31)) % bound
    }
}

async fn own_bytes(session: &Session, server: &Server, path: String) {
    let page = bounded(session.get(&server.url(&path)).send())
        .await
        .unwrap();
    assert_eq!(page.body, tagged(&path), "{path} read another response");
}

async fn page_at(session: Session, url: String, path: String) -> (Result<Response, Error>, String) {
    (session.get(&url).send().await, path)
}

/// Drops a request to `url` after `patience` by timeout, `select!` or task abort, as `how`
/// picks. Returns whether the drop cut the request short.
async fn dropped(session: &Session, url: &str, patience: Duration, how: u64) -> bool {
    match how {
        0 => timeout(patience, session.get(url).send()).await.is_err(),
        1 => tokio::select! {
            _ = session.get(url).send() => false,
            () = sleep(patience) => true,
        },
        _ => {
            let task = tokio::spawn(session.get(url).send());
            sleep(patience).await;
            task.abort();
            task.await.is_err()
        }
    }
}

#[tokio::test]
async fn requests_dropped_at_random_points_leak_no_connection_and_no_bytes() {
    let server = Server::start(|seen| Reply::ok(tagged(&seen.path))).await;
    let session = server.session();
    own_bytes(&session, &server, "/warm".to_owned()).await;
    let (mut seeded, mut cut) = (Seeded(SEED), 0);
    for round in 0..200 {
        let url = server.url(&format!("/dropped-{round}"));
        let patience = Duration::from_micros(seeded.below(2_000));
        cut += usize::from(dropped(&session, &url, patience, seeded.below(3)).await);
        own_bytes(&session, &server, format!("/kept-{round}")).await;
    }
    let mut batch = JoinSet::new();
    for index in 0..150 {
        let (session, path) = (session.clone(), format!("/batch-{index}"));
        let url = server.url(&path);
        batch.spawn(page_at(session, url, path));
    }
    while let Some(joined) = bounded(batch.join_next()).await {
        let (page, path) = joined.unwrap();
        assert_eq!(
            page.unwrap().body,
            tagged(&path),
            "{path} read another response"
        );
    }
    assert!(cut > 0, "every request finished before its drop point");
    assert_eq!(server.connections(), 1);
    drop(session);
    assert!(
        all_closed(&server).await,
        "a connection outlived its session"
    );
}
