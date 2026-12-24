use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::{Progress, Retries, hop};
use crate::tests::gzip;
use crate::tests::server::{Quirk, Reply, Server, Then};
use crate::{Error, Protocol};

#[tokio::test]
async fn redirect_and_refusal_leave_the_encoded_length_unset() {
    let refuse = AtomicBool::new(true);
    let raw = [b'a'; 1024];
    let encoded = gzip(&raw);
    let length = encoded.len();
    let server = Server::start(move |seen| match seen.path.as_str() {
        "/" => Reply::status(302).with("location", "/finish"),
        _ if refuse.swap(false, Ordering::SeqCst) => Reply::ok("").then(Then::Refuse),
        _ => Reply::ok(encoded.clone()).with("content-encoding", "gzip"),
    })
    .await;
    let page = server.session().get(&server.url("/")).send().await.unwrap();
    assert_eq!(page.body.as_ref(), raw.as_slice());
    assert_ne!(length, raw.len());
    assert_eq!(server.connections(), 1);
    assert_eq!(page.attempts.len(), 3);
    let redirect = &page.attempts[0];
    let refused = &page.attempts[1];
    let final_try = &page.attempts[2];
    for attempt in &page.attempts {
        assert_eq!(attempt.protocol, Some(Protocol::H2));
    }
    assert_eq!(redirect.connection_reused, Some(false));
    assert!(redirect.time_to_headers.is_some());
    assert_eq!(redirect.encoded_body_len, None);
    assert!(refused.result.is_err());
    assert_eq!(refused.connection_reused, Some(true));
    assert_eq!(refused.time_to_headers, None);
    assert_eq!(refused.encoded_body_len, None);
    assert_eq!(final_try.connection_reused, Some(true));
    assert!(
        final_try
            .time_to_headers
            .is_some_and(|time| time <= final_try.elapsed)
    );
    assert_eq!(final_try.encoded_body_len, Some(length));
}

#[tokio::test]
async fn http1_records_fresh_then_pooled_and_counts_empty_bodies() {
    let server = Server::start_with(Quirk::Http1, |seen| match seen.path.as_str() {
        "/chunked" => Reply::ok("abc").with("transfer-encoding", "chunked"),
        _ => Reply::ok(""),
    })
    .await;
    let session = server.chrome().build().unwrap();
    for (path, reused, length) in [("/", false, 0), ("/chunked", true, 3)] {
        let page = session.get(&server.url(path)).send().await.unwrap();
        let attempt = &page.attempts[0];
        assert_eq!(attempt.protocol, Some(Protocol::Http1));
        assert_eq!(attempt.connection_reused, Some(reused));
        assert!(attempt.time_to_headers.is_some());
        assert_eq!(attempt.encoded_body_len, Some(length));
    }
    assert_eq!(server.connections(), 1);
}

#[tokio::test(start_paused = true)]
async fn failed_dials_have_no_connection_and_header_time_excludes_body_work() {
    let mut retries = Retries::new(1, None);
    let get = hop("GET");
    let error = Error::Io(io::ErrorKind::ConnectionRefused.into());
    retries
        .after_error(&get, &Progress::start(), error)
        .await
        .unwrap();
    let failed = &retries.attempts[0];
    assert_eq!(failed.protocol, None);
    assert_eq!(failed.connection_reused, None);
    assert_eq!(failed.time_to_headers, None);
    assert_eq!(failed.encoded_body_len, None);

    let mut progress = Progress::start();
    tokio::time::advance(Duration::from_secs(2)).await;
    progress.headed(None);
    tokio::time::advance(Duration::from_secs(3)).await;
    retries.answered(&get.url, &progress, 200);
    let answered = &retries.attempts[1];
    assert_eq!(answered.time_to_headers, Some(Duration::from_secs(2)));
    assert_eq!(answered.elapsed, Duration::from_secs(5));
}
