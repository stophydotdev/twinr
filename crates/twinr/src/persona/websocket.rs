use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};
use twinr_h2::frame::Weight;

use super::{HeaderTemplates, fits_http1};

/// How a browser opens a WebSocket on an HTTP/2 connection it already has, by the extended
/// `CONNECT` of RFC 8441. Its headers are those of [`HeaderTemplates::websocket`] in lowercase,
/// without the ones only HTTP/1.1 sends. Chrome opens a tunnel through an HTTP/2 proxy with the
/// same weight and DATA frames, so it takes them too.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSocketH2 {
    /// The weight of its stream.
    pub weight: Weight,
    /// The most bytes one of its DATA frames holds.
    pub max_data: NonZeroU32,
}

pub(super) fn check(headers: &HeaderTemplates) -> Result<(), String> {
    let slots = &headers.websocket;
    if slots.is_empty() {
        let without = headers.websocket_h2.is_none();
        let unopened = "websocket_h2 has no websocket template to follow";
        return without.then_some(()).ok_or_else(|| unopened.to_owned());
    }
    let unfit = |(name, value): &&(String, Option<String>)| {
        let named = slots
            .iter()
            .filter(|(slot, _)| slot.eq_ignore_ascii_case(name));
        named.count() > 1 || !fits_http1(&(name.as_str(), value.as_deref()))
    };
    if let Some((name, _)) = slots.iter().find(unfit) {
        return Err(format!("the websocket template cannot send {name}"));
    }
    let open = |name: &str| {
        let mut named = slots.iter();
        named.any(|(slot, value)| slot.eq_ignore_ascii_case(name) && value.is_none())
    };
    let required = ["host", "origin", "cookie", "sec-websocket-key"];
    let missing = required.into_iter().find(|name| !open(name));
    missing.map_or(Ok(()), |name| {
        Err(format!("the websocket template has no {name} slot"))
    })
}
