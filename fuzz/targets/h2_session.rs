//! Runs a whole HTTP/2 client connection against a server that answers with arbitrary bytes
//! after an empty SETTINGS frame, then closes. Two requests go out; every request, body and the
//! connection itself must finish. The clock is paused, so a hang trips the timeout at once
//! instead of stalling the fuzzer.

#![no_main]

use std::sync::LazyLock;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncWriteExt, duplex, sink, split};
use tokio::runtime::{Builder, Runtime};
use tokio::time::timeout;
use twinr::h2::{Client, H2Spec, Request, connect};

const PATIENCE: Duration = Duration::from_secs(3600);
const EMPTY_SETTINGS: [u8; 9] = [0, 0, 0, 4, 0, 0, 0, 0, 0];

static SPEC: LazyLock<Option<H2Spec>> = LazyLock::new(|| {
    serde_json::from_str(include_str!(
        "../../crates/twinr/testdata/h2/chrome_like.json"
    ))
    .ok()
});

fuzz_target!(|data: &[u8]| {
    let (Some(spec), Some(runtime)) = (SPEC.as_ref(), runtime()) else {
        return;
    };
    runtime.block_on(session(spec, data));
});

fn runtime() -> Option<Runtime> {
    let mut builder = Builder::new_current_thread();
    builder.enable_time().start_paused(true).build().ok()
}

async fn session(spec: &H2Spec, data: &[u8]) {
    let (near, far) = duplex(1 << 16);
    let (client, driver) = connect(near, spec);
    let driver = tokio::spawn(driver);
    let (mut from_client, mut to_client) = split(far);
    let server = async {
        to_client.write_all(&EMPTY_SETTINGS).await.ok();
        to_client.write_all(data).await.ok();
        to_client.shutdown().await.ok();
    };
    let mut discard = sink();
    let drain = tokio::io::copy(&mut from_client, &mut discard);
    let all = async {
        tokio::join!(
            server,
            drain,
            exchange(&client, "/"),
            exchange(&client, "/b")
        )
    };
    assert!(timeout(PATIENCE, all).await.is_ok(), "a request hung");
    drop(client);
    let finished = timeout(PATIENCE, driver).await;
    assert!(
        finished.is_ok_and(|joined| joined.is_ok()),
        "the connection hung"
    );
}

async fn exchange(client: &Client, path: &'static str) {
    let request = Request::new("GET", "https", "example.com", path);
    if let Ok(mut response) = client.send(request).await {
        response.body.read_all().await.ok();
    }
}
