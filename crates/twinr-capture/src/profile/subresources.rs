use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{Base, profile};
use crate::capture::fold;
use crate::tls::Hex;
use crate::{Capture, Error};
use page::Page;

type Slots = Vec<(String, Option<String>)>;

/// The requests that show each header order. The first of each names the headers that place the
/// rest; those to another origin come last.
const PLAIN: [&str; 23] = [
    "/post-custom",
    "/post",
    "/get",
    "/script",
    "/async-script",
    "/style",
    "/beacon",
    "/audio",
    "/video",
    "/track",
    "/manifest",
    "/prefetch",
    "/cross-post",
    "/cross-get",
    "/cross-script",
    "/cross-style",
    "/cross-image",
    "/cross-beacon",
    "/cross-opaque",
    "/cross-audio",
    "/cross-video",
    "/cross-manifest",
    "/cross-prefetch",
];
const ACCEPT: [&str; 2] = ["/accept-post", "/accept-get"];
const ORIGIN: [&str; 4] = ["/module", "/font", "/cross-module", "/cross-font"];
const EVENTS: [&str; 2] = ["/events", "/cross-events"];
const WORKER: [&str; 2] = ["/worker", "/shared-worker"];
const FRAME_POSTS: [&str; 2] = ["/frame-post", "/cross-frame-post"];
const PREFLIGHTS: [&str; 3] = [
    "OPTIONS /cross-custom",
    "OPTIONS /cross-put",
    "OPTIONS /cross-post",
];
/// The image whose priority is Chrome's first for one: it goes out at once, on a connection of its
/// own. The page's own waits for one, and layout may raise its priority before it is sent.
const IMAGE: &str = "/cross-image";
/// The requests each golden file of a mode holds, few enough to keep it small.
const GOLDENS: [(&str, &[&str]); 5] = [
    (
        "subresources",
        &[
            "/accept-get",
            "/accept-post",
            "/async-script",
            "/cross-get",
            "/cross-post",
            "/cross-script",
            "/get",
            "/post",
            "/post-custom",
            "/script",
        ],
    ),
    (
        "loads",
        &[
            "/cross-events",
            "/cross-font",
            "/cross-image",
            "/cross-module",
            "/cross-style",
            "/events",
            "/font",
            "/module",
            "/style",
            "/worker",
        ],
    ),
    (
        "media",
        &[
            "/audio",
            "/cross-audio",
            "/cross-manifest",
            "/cross-prefetch",
            "/cross-video",
            "/manifest",
            "/prefetch",
            "/shared-worker",
            "/track",
            "/video",
        ],
    ),
    (
        "cors",
        &[
            "OPTIONS /cross-custom",
            "OPTIONS /cross-post",
            "OPTIONS /cross-put",
            "/beacon",
            "/cross-beacon",
            "/cross-frame-own",
            "/cross-opaque",
            "/cross-put",
            "/nested-get",
        ],
    ),
    (
        "frames",
        &[
            "/cross-frame",
            "/cross-frame-get",
            "/cross-frame-next",
            "/cross-frame-post",
            "/cross-frame-top",
            "/frame",
            "/frame-get",
            "/frame-next",
            "/frame-post",
            "/nested-frame",
        ],
    ),
];
/// Headers a request sends for itself or its page rather than by its kind.
const VARYING: [&str; 8] = [
    "authorization",
    "content-length",
    "content-type",
    "cookie",
    "origin",
    "referer",
    "sec-fetch-site",
    "x-requested-with",
];

/// The golden bytes of one page's subresources, by path, a preflight's after `OPTIONS `: each the
/// first request of its own connection, so its HPACK depends on nothing before it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubresourceCapture {
    /// The browser build that sent them, as its `--version` prints it.
    pub browser: String,
    /// Every byte of each connection from the HTTP/2 preface through the request's header block.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub http2: BTreeMap<String, Hex>,
    /// Each HTTP/1.1 request's head.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub http1: BTreeMap<String, String>,
}

/// How a browser sends the requests of an open page, read from the captures a
/// [`CaptureServer`](crate::server::CaptureServer) that serves subresources took.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subresources {
    /// The page data as JSON, which names no build: releases that send alike share one.
    pub json: String,
    /// The golden captures, by [`golden_names`](Self::golden_names).
    pub goldens: BTreeMap<String, SubresourceCapture>,
}

#[derive(Serialize)]
struct Data {
    fetch: Kind,
    script: Kind,
    async_script: Kind,
    module: Kind,
    style: Kind,
    image: Kind,
    font: Kind,
    worker: Kind,
    events: Kind,
    beacon: Kind,
    audio: Kind,
    video: Kind,
    track: Kind,
    manifest: Kind,
    prefetch: Kind,
    shared_worker: Kind,
    cross_site: Vec<(String, String)>,
    frame: Vec<(String, String)>,
    h2: Orders,
    http1: Orders,
    http1_insecure: Orders,
}

#[derive(Serialize)]
struct Kind {
    weight: u16,
    defaults: Slots,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    http1_names: Vec<String>,
}

#[derive(Default, Serialize)]
struct Orders {
    order: String,
    accept: String,
    origin: String,
    events: String,
    worker: String,
    preflight: String,
    frame_post: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    hinted: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    hinted_accept: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    hinted_origin: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    hinted_events: String,
}

impl Subresources {
    /// The modes a browser is captured in: over HTTP/2 and over HTTP/1.1 by TLS, each also with
    /// every client hint asked for, and over plain `http`.
    pub const MODES: [&str; 5] = ["h2", "h2-hinted", "http1", "http1-hinted", "http1-insecure"];

    /// What each golden capture is named: a mode and which of its requests it holds, such as
    /// `h2.frames`.
    pub fn golden_names() -> impl Iterator<Item = (&'static str, String)> {
        Self::MODES.into_iter().flat_map(|mode| {
            GOLDENS
                .iter()
                .map(move |(group, _)| (mode, format!("{mode}.{group}")))
        })
    }

    /// What `captures`, by mode, show of a page whose browser has the profile JSON `base`.
    ///
    /// # Errors
    ///
    /// [`Error::Json`] if `base` is not a profile, [`Error::Profile`] when a mode or one of its
    /// requests is missing, or two requests of a mode send the same headers in different orders.
    pub fn new(base: &str, captures: &BTreeMap<String, Vec<Capture>>) -> Result<Self, Error> {
        let navigation = serde_json::from_str::<Base>(base)?.headers.navigation;
        let page = |name: &str| {
            let captures = captures.get(name);
            captures
                .map(|captures| Page::new(captures))
                .ok_or_else(|| profile(&format!("no {name} captures")))
        };
        let [h2, h2_hinted, http1, http1_hinted, insecure] = Self::MODES.map(page);
        let (h2, http1) = (h2?, http1?);
        let http1_orders = Orders::new(&http1, Some(&http1_hinted?))?;
        let kind = |path| {
            let kind = h2.kind(path, &navigation)?;
            let http1_names = http1.recased(path, &http1_orders.order)?;
            Ok::<_, Error>(Kind {
                http1_names,
                ..kind
            })
        };
        let data = Data {
            fetch: kind("/get")?,
            script: kind("/script")?,
            async_script: kind("/async-script")?,
            module: kind("/module")?,
            style: kind("/style")?,
            image: kind(IMAGE)?,
            font: kind("/font")?,
            worker: kind("/worker")?,
            events: kind("/events")?,
            beacon: kind("/beacon")?,
            audio: kind("/audio")?,
            video: kind("/video")?,
            track: kind("/track")?,
            manifest: kind("/manifest")?,
            prefetch: kind("/prefetch")?,
            shared_worker: kind("/shared-worker")?,
            cross_site: h2.cross_site()?,
            frame: h2.frame(&navigation)?,
            h2: Orders::new(&h2, Some(&h2_hinted?))?,
            http1: http1_orders,
            http1_insecure: Orders::new(&insecure?, None)?,
        };
        let mut goldens = BTreeMap::new();
        let groups = captures
            .iter()
            .flat_map(|sent| GOLDENS.map(|group| (sent, group)));
        for ((mode, sent), (group, paths)) in groups {
            let golden = Page::new(sent).golden(mode, paths)?;
            goldens.insert(format!("{mode}.{group}"), golden);
        }
        Ok(Self {
            json: fold(&serde_json::to_string_pretty(&data)?),
            goldens,
        })
    }
}

impl Orders {
    fn new(page: &Page<'_>, hinted: Option<&Page<'_>>) -> Result<Self, Error> {
        let order = page.order(&PLAIN, &[])?;
        let joined = |paths: &[&str], rest| Ok::<_, Error>(page.order(paths, rest)?.join(", "));
        let mut orders = Self {
            accept: joined(&ACCEPT, &order)?,
            origin: joined(&ORIGIN, &[])?,
            events: joined(&EVENTS, &[])?,
            worker: joined(&WORKER, &[])?,
            preflight: joined(&PREFLIGHTS, &[])?,
            frame_post: joined(&FRAME_POSTS, &[])?,
            ..Self::default()
        };
        if let Some(hinted) = hinted {
            orders.hinted = hinted.own_order(&PLAIN, &order.join(", "))?;
            orders.hinted_accept = hinted.own_order(&ACCEPT, &order.join(", "))?;
            orders.hinted_origin = hinted.own_order(&ORIGIN, &orders.origin)?;
            orders.hinted_events = hinted.own_order(&EVENTS, &orders.events)?;
        }
        orders.order = order.join(", ");
        Ok(orders)
    }
}

/// Whether the request to `path` leaves the page's origin, so that no `accept-ch` adds hints to it.
fn is_cross(path: &str) -> bool {
    path.contains("/cross-") || path == "/nested-get"
}

mod page;

#[cfg(test)]
mod tests;
