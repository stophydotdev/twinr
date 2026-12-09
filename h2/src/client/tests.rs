mod interop;
mod lifecycle;
mod messages;
mod peer;
mod wire;

use std::time::Duration;

use serde_json::Value;

use crate::{H2Spec, Request};

/// The Chrome-like persona spec after `edit`.
fn spec(edit: impl FnOnce(&mut Value)) -> H2Spec {
    let mut json = serde_json::from_str(include_str!("../../testdata/chrome_like.json")).unwrap();
    edit(&mut json);
    serde_json::from_value(json).unwrap()
}

fn chrome_like() -> H2Spec {
    spec(|_| ())
}

fn get(path: &str) -> Request {
    Request::new("GET", "https", "example.com", path.to_owned())
}

async fn within<F: Future>(future: F) -> F::Output {
    let patience = Duration::from_secs(10);
    tokio::time::timeout(patience, future)
        .await
        .expect("still waiting")
}
