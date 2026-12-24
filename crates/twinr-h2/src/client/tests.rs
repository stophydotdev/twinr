mod buffered;
mod chaos;
mod hostile;
mod idle;
mod interop;
mod lifecycle;
mod messages;
mod peer;
mod tunnel;
mod upload;
mod wire;

use std::time::Duration;

use serde_json::Value;

use crate::{H2Spec, Request};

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

#[test]
fn field_names_hold_only_lowercase_token_bytes() {
    let tokens = b"abcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-.^_`|~";
    for byte in 0..=u8::MAX {
        assert_eq!(super::is_token(byte), tokens.contains(&byte), "{byte:#04x}");
    }
}
