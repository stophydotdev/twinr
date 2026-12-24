use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::http1::place;
use super::{Base, profile};
use crate::capture::fold;
use crate::http2::Http2Capture;
use crate::tls::Hex;
use crate::{Capture, Error};

type Slots = Vec<(String, Option<String>)>;

const KEY: &str = ",\n  \"subresources\": ";
/// What every mode's page fetches from its own origin, in the order whose names place the rest.
const PLAIN: [&str; 5] = ["/post-custom", "/post", "/get", "/script", "/async-script"];
const ACCEPT: [&str; 2] = ["/accept-post", "/accept-get"];
/// Requests to another origin, which no origin's `accept-ch` adds hints to.
const CROSS: [&str; 3] = ["/cross-post", "/cross-get", "/cross-script"];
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

/// The golden bytes of one page's subresources, by path: each the first request of its own
/// connection, so its HPACK depends on nothing before it.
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
    /// The profile JSON with its `subresources`; the rest is the text it was given.
    pub json: String,
    /// The golden capture of each mode, by the mode's name.
    pub goldens: BTreeMap<String, SubresourceCapture>,
}

#[derive(Serialize)]
struct Data {
    fetch: Kind,
    script: Kind,
    async_script: Kind,
    cross_site: Vec<(String, String)>,
    h2: Orders,
    http1: Orders,
    http1_insecure: Orders,
}

#[derive(Serialize)]
struct Kind {
    weight: u16,
    defaults: Slots,
}

#[derive(Default, Serialize)]
struct Orders {
    order: String,
    accept: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    hinted: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    hinted_accept: String,
}

/// One mode's requests by path.
struct Page<'a>(BTreeMap<&'a str, &'a Capture>);

impl Subresources {
    /// The modes a browser is captured in: over HTTP/2 and over HTTP/1.1 by TLS, each also with
    /// every client hint asked for, and over plain `http`.
    pub const MODES: [&str; 5] = ["h2", "h2-hinted", "http1", "http1-hinted", "http1-insecure"];

    /// Adds to `base`, profile JSON, the `subresources` that `captures` show, by mode.
    ///
    /// # Errors
    ///
    /// [`Error::Json`] if `base` is not a profile, [`Error::Profile`] when a mode or one of its
    /// requests is missing, or two requests of a mode send the same headers in different orders.
    pub fn new(base: &str, captures: &BTreeMap<String, Vec<Capture>>) -> Result<Self, Error> {
        let whole = base.trim_end();
        let end = whole.find(KEY).unwrap_or(whole.len().saturating_sub(1));
        let text = whole.get(..end).unwrap_or_default().trim_end();
        let navigation = serde_json::from_str::<Base>(base)?.headers.navigation;
        let page = |name: &str| {
            let captures = captures.get(name);
            captures
                .map(|captures| Page::new(captures))
                .ok_or_else(|| profile(&format!("no {name} captures")))
        };
        let [h2, h2_hinted, http1, http1_hinted, insecure] = Self::MODES.map(page);
        let (h2, http1) = (h2?, http1?);
        let kind = |path| h2.kind(path, &navigation);
        let data = Data {
            fetch: kind("/get")?,
            script: kind("/script")?,
            async_script: kind("/async-script")?,
            cross_site: h2.cross_site()?,
            h2: Orders::new(&h2, Some(&h2_hinted?))?,
            http1: Orders::new(&http1, Some(&http1_hinted?))?,
            http1_insecure: Orders::new(&insecure?, None)?,
        };
        let data = fold(&serde_json::to_string_pretty(&data)?);
        let data = data.trim_end().replace('\n', "\n  ");
        let goldens = captures
            .iter()
            .map(|(mode, captures)| Ok((mode.clone(), Page::new(captures).golden(mode)?)));
        Ok(Self {
            json: format!("{text}{KEY}{data}\n}}\n"),
            goldens: goldens.collect::<Result<_, Error>>()?,
        })
    }
}

impl Orders {
    fn new(page: &Page<'_>, hinted: Option<&Page<'_>>) -> Result<Self, Error> {
        let mut every = PLAIN.to_vec();
        every.extend(CROSS);
        let order = page.order(&every, &[])?;
        let accept = page.order(&ACCEPT, &order)?;
        let mut orders = Self {
            order: order.join(", "),
            accept: accept.join(", "),
            ..Self::default()
        };
        if let Some(hinted) = hinted {
            orders.hinted = hinted.order(&PLAIN, &order)?.join(", ");
            orders.hinted_accept = hinted.order(&ACCEPT, &order)?.join(", ");
        }
        Ok(orders)
    }
}

impl<'a> Page<'a> {
    fn new(captures: &'a [Capture]) -> Self {
        let whole = captures.iter().filter(|capture| capture.error.is_none());
        let sent = whole.filter(|capture| !is_preflight(capture));
        let named = sent.filter_map(|capture| Some((capture.header(":path")?, capture)));
        Self(named.collect())
    }

    fn capture(&self, path: &str) -> Result<&'a Capture, Error> {
        let capture = self.0.get(path).copied();
        capture.ok_or_else(|| profile(&format!("the page's {path} was not captured")))
    }

    fn fields(&self, path: &str) -> Result<Vec<(&'a str, &'a str)>, Error> {
        let capture = self.capture(path)?;
        if let Some(request) = capture.http1.as_ref().and_then(|sent| sent.first()) {
            return Ok(request.fields().collect());
        }
        let request = capture.http2.as_ref().and_then(Http2Capture::request);
        let request = request.ok_or_else(|| profile(&format!("{path} is not a request")))?;
        let fields = request.fields.iter();
        let fields = fields.filter(|field| !field.name.starts_with(':'));
        Ok(fields
            .map(|field| (field.name.as_str(), field.value.as_str()))
            .collect())
    }

    /// One order that every one of `paths` sends its headers in, with a place for each name only
    /// `rest` has.
    fn order(&self, paths: &[&str], rest: &[String]) -> Result<Vec<String>, Error> {
        let mut order: Slots = Vec::new();
        let sent = paths.iter().map(|path| Ok((*path, self.fields(path)?)));
        let sent = sent.collect::<Result<Vec<_>, Error>>()?;
        for (_, fields) in &sent {
            let names: Vec<&str> = fields.iter().map(|(name, _)| *name).collect();
            place(&mut order, &names, |_| true);
        }
        let at = |name: &str| order.iter().position(|(placed, _)| placed == name);
        let unlike = sent
            .iter()
            .find(|(_, fields)| !fields.iter().map(|(name, _)| at(name)).is_sorted());
        if let Some((path, _)) = unlike {
            let reason = format!("{path} orders its headers unlike {paths:?}");
            return Err(profile(&reason));
        }
        let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
        place(&mut order, &rest, |_| true);
        Ok(order.into_iter().map(|(name, _)| name).collect())
    }

    /// The weight of the request to `path`, and each header it values otherwise than `navigation`
    /// does, or leaves out where `navigation` has a default.
    fn kind(&self, path: &str, navigation: &Slots) -> Result<Kind, Error> {
        let sent = self.fields(path)?;
        let value = |name: &str| sent.iter().find(|(field, _)| *field == name);
        let names = self.fields("/get")?;
        let own = names.iter().filter(|(name, _)| {
            !(VARYING.contains(name) || *name == "user-agent" || name.starts_with("sec-ch-ua"))
        });
        let defaults = own.filter_map(|(name, _)| {
            let value = value(name).map(|(_, value)| (*value).to_owned());
            let slot = ((*name).to_owned(), value);
            (!navigation.contains(&slot)).then_some(slot)
        });
        let http2 = self.capture(path)?.http2.as_ref();
        let priority = http2.and_then(|http2| http2.request()?.priority);
        let priority = priority.ok_or_else(|| profile(&format!("{path} has no priority")))?;
        Ok(Kind {
            weight: priority.weight,
            defaults: defaults.collect(),
        })
    }

    /// The headers a request to another site adds when it may carry cookies.
    fn cross_site(&self) -> Result<Vec<(String, String)>, Error> {
        let same = self.fields("/get")?;
        let added = self.fields("/cross-get")?.into_iter().filter(|(name, _)| {
            !VARYING.contains(name) && !same.iter().any(|(field, _)| field == name)
        });
        Ok(added
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect())
    }

    /// The golden bytes of `mode`; a hinted mode's requests to another origin carry no hint and
    /// so repeat what the unhinted mode holds.
    fn golden(&self, mode: &str) -> Result<SubresourceCapture, Error> {
        let mut golden = SubresourceCapture::default();
        let cross = CROSS.into_iter().filter(|_| !mode.ends_with("-hinted"));
        for path in PLAIN.into_iter().chain(ACCEPT).chain(cross) {
            let capture = self.capture(path)?;
            golden.browser = capture.browser.clone().unwrap_or_default();
            let http2 = capture.http2.iter();
            let http2 = http2.map(|http2| (path.to_owned(), http2.raw.clone()));
            golden.http2.extend(http2);
            let http1 = capture.http1.iter().filter_map(|sent| sent.first());
            let http1 = http1.map(|request| (path.to_owned(), request.head.clone()));
            golden.http1.extend(http1);
        }
        Ok(golden)
    }
}

fn is_preflight(capture: &Capture) -> bool {
    let method = "access-control-request-method";
    capture.header(method).is_some()
}

#[cfg(test)]
mod tests;
