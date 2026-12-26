use std::time::SystemTime;

use bytes::Bytes;
use twinr_h2::Field;
use url::Url;

use super::{Following, Hop};
use crate::cookies::Context;
use crate::error::Error;
use crate::network::Changes;
use crate::redirect::is_sensitive;
use crate::session::Reshaped;

/// Headers the session alone sets on every request, whatever a caller names.
const FETCH_METADATA: [&str; 5] = [
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-fetch-user",
    "sec-fetch-storage-access",
];

/// What goes out in place of the hop the page asked for.
#[derive(Debug)]
pub(super) struct Changed {
    pub(super) hop: Hop,
    /// The page's own headers, which a redirect goes on with.
    onward: Vec<Field>,
    pub(super) reshaped: Reshaped,
}

impl Changed {
    /// Whether the cache can tell what it sends: it takes a header left out for the browser's own.
    pub(super) fn cacheable(&self) -> bool {
        self.reshaped.without.is_empty()
    }

    /// The hop a redirect leaves from.
    fn left(&self) -> Hop {
        Hop {
            headers: self.onward.clone(),
            ..self.hop.clone()
        }
    }
}

/// The hop that goes out for the one the page `asked` for.
pub(super) fn going<'a>(changed: Option<&'a Changed>, asked: &'a Hop) -> &'a Hop {
    changed.map_or(asked, |changed| &changed.hop)
}

impl Following<'_> {
    /// The hop an answer with `status` and `headers` redirects to.
    pub(super) fn next(&self, status: u16, headers: &[Field]) -> Result<Option<Hop>, Error> {
        let left = self.changed.as_deref().map(Changed::left);
        let left = left.as_ref().unwrap_or(&self.hop);
        crate::redirect::next(left, status, headers, &self.sending.redirects)
    }

    /// Has the hop go out as `changes` say, though it stays what the page asked for.
    pub(super) fn change(&mut self, changes: Changes) -> Result<(), Error> {
        changes.check()?;
        let asked = &self.hop;
        let mut url = changes.url.as_ref().unwrap_or(&asked.url).clone();
        url.set_fragment(asked.url.fragment());
        self.navigation.check_target(&url)?;
        let leaves = url.origin() != asked.url.origin();
        let mut onward = asked.headers.clone();
        if leaves {
            let sensitive = self.sending.redirects.sensitive;
            onward.retain(|field| !is_sensitive(field, sensitive));
        }
        let given = changes.headers.as_deref();
        let given = given.map(|given| self.foreign(latest(given), &url));
        let (refers, given) = given.map_or((None, None), |mut given| {
            let refers = given.extract_if(.., |field| is(field, "referer")).next();
            (refers, Some(given))
        });
        let referer = self
            .navigation
            .change((&asked.url, &url), refers.as_ref(), &onward);
        onward.retain(|field| field.name != "referer");
        onward.extend(referer.clone());
        let named = given.iter().flatten().map(|field| field.name.clone());
        let reshaped = Reshaped {
            method: asked.method.clone(),
            url: asked.url.clone(),
            named: named.collect(),
            without: changes.without.clone(),
        };
        let headers = given.map_or_else(
            || onward.clone(),
            |given| given.into_iter().map(lowered).chain(referer).collect(),
        );
        let headers = self.without_own_accept(headers);
        let method = changes.method_over(&asked.method);
        let (body, upload) = match changes.body {
            Some(body) => (body, None),
            None => (asked.body.clone(), asked.upload.clone()),
        };
        let hop = Hop {
            method,
            url,
            headers,
            body,
            upload,
        };
        self.changed = Some(Box::new(Changed {
            hop,
            onward,
            reshaped,
        }));
        Ok(())
    }

    /// `given` without what belongs to an origin the page asked, when it goes to `url` on another: a
    /// credential the page set, or a cookie the jar holds for that origin and not for `url`. The
    /// first origin counts after a redirect too.
    fn foreign(&self, given: Vec<Field>, url: &Url) -> Vec<Field> {
        let origin = url.origin();
        let asked = self.first.iter().chain([&self.hop]);
        let left = asked.filter(|asked| asked.url.origin() != origin);
        left.fold(given, |given, left| {
            let kept = given.into_iter();
            kept.filter_map(|field| self.but_for(field, left, url))
                .collect()
        })
    }

    /// `field`, which goes to `url`, without what belongs to the origin of `left`.
    fn but_for(&self, mut field: Field, left: &Hop, url: &Url) -> Option<Field> {
        let plain = lowered(field.clone());
        let sensitive = self.sending.redirects.sensitive;
        if is_sensitive(&plain, sensitive) && left.headers.contains(&plain) {
            return None;
        }
        if plain.name != "cookie" {
            return Some(field);
        }
        let (theirs, there) = (self.held(&left.url), self.held(url));
        let mut crumbs = crumbs(&field.value);
        crumbs.retain(|crumb| !theirs.contains(crumb) || there.contains(crumb));
        field.value = crumbs.join(&b"; "[..]).into();
        (!crumbs.is_empty()).then_some(field)
    }

    /// The cookies the jar holds for `url`, whoever asks.
    fn held(&self, url: &Url) -> Vec<Bytes> {
        let context = (Context::SameSite, self.navigation.within());
        let held = self.sending.jar.header(url, context, SystemTime::now());
        crumbs(held.unwrap_or_default().as_bytes())
    }

    /// `headers` without an `accept` that the browser sends anyway, which would move the others as
    /// one that the page set does.
    fn without_own_accept(&self, mut headers: Vec<Field>) -> Vec<Field> {
        let persona = &self.inner.persona;
        let page = self.sending.subresource;
        let page = page.and_then(|sent| sent.sent_by(persona));
        let mut own = page.iter().flat_map(|sent| &sent.kind.defaults);
        let own = own.find(|(name, _)| name.as_str() == "accept");
        let own = own.and_then(|(_, value)| value.as_deref());
        let page_set = self.hop.headers.iter().any(|field| field.name == "accept");
        if !page_set {
            let same = |field: &Field| Some(&field.value[..]) == own.map(str::as_bytes);
            headers.retain(|field| !(field.name == "accept" && same(field)));
        }
        headers
    }
}

/// The last of each name in `given`, where the first stood, without the fetch metadata.
fn latest(given: &[Field]) -> Vec<Field> {
    let mut kept: Vec<Field> = Vec::with_capacity(given.len());
    for field in given {
        if FETCH_METADATA.iter().any(|name| is(field, name)) {
            continue;
        }
        let mut before = kept.iter_mut();
        match before.find(|set| set.name.eq_ignore_ascii_case(&field.name)) {
            Some(set) => set.value = field.value.clone(),
            None => kept.push(field.clone()),
        }
    }
    kept
}

fn crumbs(cookie: &[u8]) -> Vec<Bytes> {
    let crumbs = cookie.split(|byte| *byte == b';').map(<[u8]>::trim_ascii);
    let crumbs = crumbs.filter(|crumb| !crumb.is_empty());
    crumbs.map(Bytes::copy_from_slice).collect()
}

fn lowered(field: Field) -> Field {
    Field::new(field.name.to_ascii_lowercase(), field.value)
}

fn is(field: &Field, name: &str) -> bool {
    field.name.eq_ignore_ascii_case(name.as_bytes())
}
