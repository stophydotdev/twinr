use serde::{Deserialize, Serialize};
use twinr_h2::FieldName;
use twinr_h2::frame::Weight;

use super::{CREDENTIALS, HeaderTemplates};
use crate::http1::is_token;

/// How a browser sends the requests an open page makes: its `fetch()` calls and script loads.
///
/// A header's value comes from the request, or the kind's `defaults`, or else the navigation
/// template of the same protocol, which holds the browser's identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subresources {
    /// `fetch()` and `XMLHttpRequest`.
    pub fetch: SubresourceKind,
    /// A classic `<script src>` that blocks the parser.
    pub script: SubresourceKind,
    /// A classic script that does not block it: `async`, `defer` or inserted by another script.
    pub async_script: SubresourceKind,
    /// What a request to another site adds when it may carry cookies.
    pub cross_site: Vec<(FieldName, String)>,
    /// The header orders over HTTP/2.
    pub h2: HeaderOrders,
    /// The header orders over HTTP/1.1 by TLS, named and cased as the browser sends them.
    pub http1: HeaderOrders,
    /// The same over plain `http` to an origin that is not potentially trustworthy.
    pub http1_insecure: HeaderOrders,
}

/// What sets one kind of page request apart from a navigation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubresourceKind {
    /// The weight of its HTTP/2 stream.
    pub weight: Weight,
    /// The values it sends where a navigation sends another; `null` for a header it leaves out.
    pub defaults: Vec<(FieldName, Option<String>)>,
}

/// The orders one protocol's header names go in, each a list such as `accept, referer, cookie`
/// of every header a page request may send. Chrome keeps a request's headers in a hash table, so
/// setting `accept` or adding client hints moves the others.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderOrders {
    /// The order of a request that sends the browser's `accept`.
    pub order: String,
    /// The order when the page set `accept` itself.
    pub accept: String,
    /// `order` with the client hints an origin asked for by `accept-ch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hinted: Option<String>,
    /// `accept` with the client hints an origin asked for by `accept-ch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hinted_accept: Option<String>,
}

pub(crate) fn names(order: &str) -> impl Iterator<Item = &str> {
    order.split(", ")
}

impl Subresources {
    pub(super) fn check(&self, headers: &HeaderTemplates) -> Result<(), String> {
        let kinds = [&self.fetch, &self.script, &self.async_script];
        let defaults = kinds.into_iter().flat_map(|kind| &kind.defaults);
        let mut valued = defaults.filter(|(_, value)| value.is_some());
        if let Some((name, _)) = valued.find(|(name, _)| CREDENTIALS.contains(&name.as_str())) {
            return Err(format!("a page request sends {} by default", name.as_str()));
        }
        let hints = headers.client_hints.iter().map(|(name, _)| name.as_str());
        let hints: Vec<&str> = hints.collect();
        let http1 = ["host", "origin"];
        self.h2.check("h2", &["origin"], &hints)?;
        self.http1.check("http1", &http1, &hints)?;
        self.http1_insecure.check("http1_insecure", &http1, &[])
    }
}

impl HeaderOrders {
    fn check(&self, kind: &str, needed: &[&str], hints: &[&str]) -> Result<(), String> {
        let hinted = [needed, hints].concat();
        let orders = [
            (Some(&self.order), needed),
            (Some(&self.accept), needed),
            (self.hinted.as_ref(), &hinted),
            (self.hinted_accept.as_ref(), &hinted),
        ];
        let listed = orders
            .into_iter()
            .filter_map(|(order, names)| Some((order?, names)));
        let mut wrong = listed.filter_map(|(order, names)| mistake(order, names));
        let wrong = wrong.next();
        wrong.map_or(Ok(()), |wrong| {
            Err(format!("the {kind} page order {wrong}"))
        })
    }
}

/// What keeps `order` from sending a request: a name HTTP cannot carry, one listed twice, or no
/// place for one of `needed`.
fn mistake(order: &str, needed: &[&str]) -> Option<String> {
    let lowered = order.to_ascii_lowercase();
    let mut sorted: Vec<&str> = names(&lowered).collect();
    sorted.sort_unstable();
    if let Some(bad) = sorted.iter().find(|name| !is_token(name.as_bytes())) {
        return Some(format!("cannot name {bad:?}"));
    }
    if let Some([name, _]) = sorted.array_windows().find(|[name, next]| name == next) {
        return Some(format!("lists {name} twice"));
    }
    let missing = needed.iter().find(|name| !sorted.contains(name));
    missing.map(|missing| format!("has no place for {missing}"))
}
