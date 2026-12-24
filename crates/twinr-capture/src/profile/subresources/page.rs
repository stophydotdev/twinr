use std::collections::BTreeMap;

use super::{Kind, Slots, SubresourceCapture, VARYING, is_cross};
use crate::http2::Http2Capture;
use crate::profile::http1::place;
use crate::profile::profile;
use crate::{Capture, Error};

/// The path `capture` asked for, a preflight's after `OPTIONS `.
fn name(capture: &Capture) -> Option<String> {
    let path = capture.header(":path")?;
    let preflight = capture.header("access-control-request-method").is_some();
    Some(if preflight {
        format!("OPTIONS {path}")
    } else {
        path.to_owned()
    })
}

/// One mode's requests by path, a preflight's after `OPTIONS `.
pub(super) struct Page<'a>(BTreeMap<String, &'a Capture>);

impl<'a> Page<'a> {
    pub(super) fn new(captures: &'a [Capture]) -> Self {
        let whole = captures.iter().filter(|capture| capture.error.is_none());
        let named = whole.filter_map(|capture| Some((name(capture)?, capture)));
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
    pub(super) fn order(&self, paths: &[&str], rest: &[String]) -> Result<Vec<String>, Error> {
        let mut order: Slots = Vec::new();
        let sent = paths.iter().map(|path| Ok((*path, self.fields(path)?)));
        let sent = sent.collect::<Result<Vec<_>, Error>>()?;
        for (_, fields) in &sent {
            let names: Vec<&str> = fields.iter().map(|(name, _)| *name).collect();
            place(&mut order, &names, |_| true);
        }
        let at = |name: &str| {
            let mut placed = order.iter();
            placed.position(|(placed, _)| placed.eq_ignore_ascii_case(name))
        };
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

    /// The names the request to `path` cases otherwise than `order` does.
    pub(super) fn recased(&self, path: &str, order: &str) -> Result<Vec<String>, Error> {
        let sent = self.fields(path)?.into_iter().map(|(name, _)| name);
        let recased = sent.filter(|name| {
            let mut placed = order.split(", ");
            placed.any(|placed| placed != *name && placed.eq_ignore_ascii_case(name))
        });
        Ok(recased.map(str::to_owned).collect())
    }

    /// The weight of the request to `path`, and each header it values otherwise than `navigation`
    /// does, or leaves out where `navigation` has a default.
    pub(super) fn kind(&self, path: &str, navigation: &Slots) -> Result<Kind, Error> {
        let sent = self.fields(path)?;
        let mut names: Vec<&str> = self.fields("/get")?.iter().map(|(name, _)| *name).collect();
        let cross_site = self.cross_site()?;
        let more = sent.iter().map(|(name, _)| *name);
        let more = more.filter(|name| !cross_site.iter().any(|(added, _)| added == name));
        let more: Vec<&str> = more.filter(|name| !names.contains(name)).collect();
        names.extend(more);
        let own = names.into_iter().filter(|name| {
            let typed = path == "/beacon" && *name == "content-type";
            typed || !(VARYING.contains(name) || is_identity(name))
        });
        let defaults = own.filter_map(|name| {
            let value = sent.iter().find(|(field, _)| *field == name);
            let slot = (name.to_owned(), value.map(|(_, value)| (*value).to_owned()));
            (!navigation.contains(&slot)).then_some(slot)
        });
        let http2 = self.capture(path)?.http2.as_ref();
        let priority = http2.and_then(|http2| http2.request()?.priority);
        let priority = priority.ok_or_else(|| profile(&format!("{path} has no priority")))?;
        Ok(Kind {
            weight: priority.weight,
            defaults: defaults.collect(),
            http1_names: Vec::new(),
        })
    }

    /// The headers a request to another site adds when it may carry cookies.
    pub(super) fn cross_site(&self) -> Result<Vec<(String, String)>, Error> {
        let same = self.fields("/get")?;
        let added = self.fields("/cross-get")?.into_iter().filter(|(name, _)| {
            !VARYING.contains(name) && !same.iter().any(|(field, _)| field == name)
        });
        Ok(added
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect())
    }

    /// What the navigation of a frame sends where `navigation`, a whole page's, sends another
    /// value.
    pub(super) fn frame(&self, navigation: &Slots) -> Result<Vec<(String, String)>, Error> {
        let sent = self.fields("/frame")?.into_iter();
        let own = sent.filter(|(name, _)| !(VARYING.contains(name) || is_identity(name)));
        let own = own.map(|(name, value)| (name.to_owned(), value.to_owned()));
        let differs = |(name, value): &(String, String)| {
            !navigation.contains(&(name.clone(), Some(value.clone())))
        };
        Ok(own.filter(differs).collect())
    }

    /// The golden bytes of `paths` in `mode`; a hinted mode's requests to another origin carry no
    /// hint and so repeat what the unhinted mode holds.
    /// The order of the requests to those of `paths` on the page's own origin, then of `rest`.
    pub(super) fn own_order(&self, paths: &[&str], rest: &str) -> Result<String, Error> {
        let own = paths.iter().filter(|path| !is_cross(path)).copied();
        let own: Vec<&str> = own.collect();
        let rest: Vec<String> = rest.split(", ").map(str::to_owned).collect();
        Ok(self.order(&own, &rest)?.join(", "))
    }

    pub(super) fn golden(&self, mode: &str, paths: &[&str]) -> Result<SubresourceCapture, Error> {
        let mut golden = SubresourceCapture::default();
        let hinted = mode.ends_with("-hinted");
        for path in paths.iter().filter(|path| !(hinted && is_cross(path))) {
            let capture = self.capture(path)?;
            golden.browser = capture.browser.clone().unwrap_or_default();
            let http2 = capture.http2.iter();
            let http2 = http2.map(|http2| ((*path).to_owned(), http2.raw.clone()));
            golden.http2.extend(http2);
            let http1 = capture.http1.iter().filter_map(|sent| sent.first());
            let http1 = http1.map(|request| ((*path).to_owned(), request.head.clone()));
            golden.http1.extend(http1);
        }
        Ok(golden)
    }
}

fn is_identity(name: &str) -> bool {
    name == "user-agent" || name.starts_with("sec-ch-ua")
}
