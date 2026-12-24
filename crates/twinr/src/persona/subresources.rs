use serde::{Deserialize, Serialize};
use twinr_h2::FieldName;
use twinr_h2::frame::Weight;

use super::{CREDENTIALS, HeaderTemplates};
use crate::http1::is_token;

/// How a browser sends the requests an open page makes: its `fetch()` calls, what it loads, and the
/// frames in it.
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
    /// A module script, whether a `<script type=module>`, an `import` or a `modulepreload`.
    pub module: SubresourceKind,
    /// A stylesheet that blocks rendering.
    pub style: SubresourceKind,
    /// An image, before layout shows whether it is in view.
    pub image: SubresourceKind,
    /// A font a stylesheet names.
    pub font: SubresourceKind,
    /// The script of a dedicated classic worker.
    pub worker: SubresourceKind,
    /// An `EventSource`.
    pub events: SubresourceKind,
    /// `navigator.sendBeacon()`.
    pub beacon: SubresourceKind,
    /// An `<audio>`.
    pub audio: SubresourceKind,
    /// A `<video>`.
    pub video: SubresourceKind,
    /// A `<track>`.
    pub track: SubresourceKind,
    /// A web app manifest.
    pub manifest: SubresourceKind,
    /// A `<link rel=prefetch>`.
    pub prefetch: SubresourceKind,
    /// The script of a classic `SharedWorker`.
    pub shared_worker: SubresourceKind,
    /// What a request that may carry another site's cookies adds.
    pub cross_site: Vec<(FieldName, String)>,
    /// What the navigation of a frame sends where a whole page's sends another value.
    pub frame: Vec<(FieldName, String)>,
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
    /// The names it cases otherwise over HTTP/1.1 than the order does.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http1_names: Vec<String>,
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
    /// The order of the module scripts and fonts, which always name their `origin`.
    pub origin: String,
    /// The order of an `EventSource`.
    pub events: String,
    /// The order of a worker's script, which carries no client hints.
    pub worker: String,
    /// The order of the `OPTIONS` that asks another origin for leave, by CORS.
    pub preflight: String,
    /// The order of a form a frame submits, whose `content-type` and `origin` go elsewhere than a
    /// whole page's.
    pub frame_post: String,
    /// `order` with the client hints an origin asked for by `accept-ch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hinted: Option<String>,
    /// `accept` with the client hints an origin asked for by `accept-ch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hinted_accept: Option<String>,
    /// `origin` with the client hints an origin asked for by `accept-ch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hinted_origin: Option<String>,
    /// `events` with the client hints an origin asked for by `accept-ch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hinted_events: Option<String>,
}

pub(crate) fn names(order: &str) -> impl Iterator<Item = &str> {
    order.split(", ")
}

impl Subresources {
    pub(super) fn check(&self, headers: &HeaderTemplates) -> Result<(), String> {
        let kinds = [
            &self.fetch,
            &self.script,
            &self.async_script,
            &self.module,
            &self.style,
            &self.image,
            &self.font,
            &self.worker,
            &self.events,
            &self.beacon,
            &self.audio,
            &self.video,
            &self.track,
            &self.manifest,
            &self.prefetch,
            &self.shared_worker,
        ];
        let defaults = kinds.into_iter().flat_map(|kind| &kind.defaults);
        let mut valued = defaults.filter(|(_, value)| value.is_some());
        if let Some((name, _)) = valued.find(|(name, _)| CREDENTIALS.contains(&name.as_str())) {
            return Err(format!("a page request sends {} by default", name.as_str()));
        }
        let hints = headers.client_hints.iter().map(|(name, _)| name.as_str());
        let hints: Vec<&str> = hints.collect();
        self.h2.check("h2", &[], &hints)?;
        self.http1.check("http1", &["host"], &hints)?;
        self.http1_insecure.check("http1_insecure", &["host"], &[])
    }
}

impl HeaderOrders {
    fn check(&self, kind: &str, needed: &[&str], hints: &[&str]) -> Result<(), String> {
        let named = [needed, &["origin"]].concat();
        let asks = [&named[..], &["access-control-request-method"]].concat();
        let hinted = [&named[..], hints].concat();
        let orders = [
            (Some(&self.order), &named[..]),
            (Some(&self.accept), &named),
            (Some(&self.origin), &named),
            (Some(&self.events), &named),
            (Some(&self.worker), needed),
            (Some(&self.preflight), &asks),
            (Some(&self.frame_post), &named),
            (self.hinted.as_ref(), &hinted),
            (self.hinted_accept.as_ref(), &hinted),
            (self.hinted_origin.as_ref(), &hinted),
            (self.hinted_events.as_ref(), &hinted),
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
