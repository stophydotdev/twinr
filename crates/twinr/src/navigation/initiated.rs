use std::time::SystemTime;

use bytes::Bytes;
use tokio::time::Instant;
use twinr_h2::Field;
use url::{Origin, Url};

use super::{Hop, Sending};
use crate::cookies::{Context, Jar};
use crate::error::Error;
use crate::redirect::ReferrerPolicy;
use crate::response::Answer;
use crate::retry::idempotent;
use crate::session::{Exchanged, Inner};
use crate::site::Relation;
use crate::subresource::Subresource;

/// Who started a request and what its redirects have changed so far.
pub(super) struct Navigation<'a> {
    initiator: Option<Origin>,
    relation: Relation,
    policy: ReferrerPolicy,
    pub(super) restarted: Vec<Origin>,
    /// The request as an open page's own, when it is one and no navigation.
    subresource: Option<&'a Subresource>,
    /// The origin of the hop last sent, and whether a redirect between two origins, neither the
    /// page's, has made the request's own `null`.
    last: Option<Origin>,
    tainted: bool,
}

impl<'a> Navigation<'a> {
    pub(super) fn start(
        inner: &Inner,
        hop: &mut Hop,
        sending: &Sending<'a>,
    ) -> Result<Self, Error> {
        let (policy, subresource) = (sending.referrer_policy, sending.subresource);
        if let Some(page) = subresource.and_then(|sent| sent.page.as_ref()) {
            let referer = Field::new("referer", page.as_str().to_owned());
            hop.headers.push(referer);
            let started = Self::by(Some(page.origin()), policy, subresource);
            started.refer(hop);
            return Ok(started);
        }
        let initiator = initiator(&hop.headers)?;
        let unsafe_method = !matches!(hop.method.as_str(), "GET" | "HEAD");
        let origin = initiator.as_ref().filter(|_| unsafe_method);
        let origin = origin.map(|page| Field::new("origin", page.ascii_serialization()));
        let post = &inner.persona.headers.post;
        let form = post.iter().filter(|_| hop.method == "POST");
        let form = form.map(|(name, value)| Field::new(name.as_str().to_owned(), value.clone()));
        for field in origin.into_iter().chain(form) {
            add(&mut hop.headers, field);
        }
        let navigation = Self::by(initiator, policy, None);
        navigation.refer(hop);
        Ok(navigation)
    }

    fn by(
        initiator: Option<Origin>,
        policy: Option<ReferrerPolicy>,
        subresource: Option<&'a Subresource>,
    ) -> Self {
        Self {
            initiator,
            relation: Relation::SameOrigin,
            policy: policy.unwrap_or_default(),
            restarted: Vec::new(),
            subresource,
            last: None,
            tainted: false,
        }
    }

    /// The client hints the answer to `hop` makes Chrome restart the navigation for,
    /// as Chromium's `CriticalClientHintsThrottle` restarts it from its first request at most
    /// once per origin; never for a method that is not safe to repeat. A restart resets what the
    /// navigation's redirects changed, but not how many it followed. A page's own request never
    /// restarts.
    pub(super) fn restarts(
        &mut self,
        inner: &Inner,
        hop: &Hop,
        exchanged: &Exchanged,
    ) -> Option<Vec<String>> {
        if self.subresource.is_some() || !idempotent(&hop.method) {
            return None;
        }
        let unsent = |hint: &str| {
            let valued = inner.persona.client_hint(hint.as_bytes()).is_some();
            valued && !exchanged.hints.iter().any(|name| name == hint.as_bytes())
        };
        let headers = &exchanged.response.headers;
        let missing = inner.hints.missing_critical(&hop.url, headers, unsent);
        if missing.is_empty() {
            return None;
        }
        let origin = hop.url.origin();
        if self.restarted.contains(&origin) {
            return None;
        }
        self.restarted.push(origin);
        (self.relation, self.policy) = (Relation::SameOrigin, ReferrerPolicy::default());
        Some(missing)
    }

    /// Takes up `redirect`'s referrer policy and drains its body, so its connection can carry
    /// the next hop.
    pub(super) async fn redirected(&mut self, redirect: Answer, deadline: Option<Instant>) {
        self.policy = ReferrerPolicy::from_headers(&redirect.headers).unwrap_or(self.policy);
        redirect.drain(deadline).await;
    }

    /// Keeps what the answer from `url` sets: its cookies, unless the page's request goes without
    /// them, and the client hints it asks for, which only a navigation may, as Chrome has it.
    pub(super) fn remember(&self, inner: &Inner, jar: &Jar, (url, headers): (&Url, &[Field])) {
        let now = SystemTime::now();
        let Some(sent) = self.subresource else {
            jar.remember(url, headers, now);
            inner.hints.remember(url, headers);
            return;
        };
        if !sent.credentialed(self.relation) {
            return;
        }
        let page = self.initiator.as_ref();
        if page.map(|page| Relation::between(page, url)) == Some(Relation::CrossSite) {
            jar.remember_cross_site(url, headers, now);
        } else {
            jar.remember(url, headers, now);
        }
    }

    pub(super) fn fields(&mut self, inner: &Inner, jar: &Jar, hop: &Hop) -> Vec<Field> {
        if let (Some(sent), Some(page)) = (self.subresource, self.initiator.clone()) {
            return self.page_fields((sent, &page), (inner, jar), hop);
        }
        let mut fields = hop.headers.clone();
        let here = self
            .initiator
            .as_ref()
            .map(|page| Relation::between(page, &hop.url));
        if let Some(here) = here {
            self.relation = self.relation.widen(here);
            add(
                &mut fields,
                Field::new("sec-fetch-site", self.relation.header()),
            );
        }
        let safe = matches!(hop.method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE");
        let context = match here {
            Some(Relation::CrossSite) => Context::CrossSiteNavigation { safe },
            _ => Context::SameSite,
        };
        if let Some(cookie) = jar.header(&hop.url, context, SystemTime::now()) {
            fields.push(Field::new("cookie", cookie));
        }
        for hint in inner.hints.fields(&hop.url, &inner.persona) {
            add(&mut fields, hint);
        }
        fields
    }

    /// The fields of a page's own request. Client hints go only to the page's origin, whose
    /// `accept-ch` Chrome's default permissions policy keeps to itself.
    fn page_fields(
        &mut self,
        (sent, page): (&Subresource, &Origin),
        (inner, jar): (&Inner, &Jar),
        hop: &Hop,
    ) -> Vec<Field> {
        let target = hop.url.origin();
        let last = self.last.replace(target.clone());
        self.tainted |= last.is_some_and(|last| last != target && last != *page);
        let here = Relation::between(page, &hop.url);
        self.relation = self.relation.widen(here);
        let mut fields = hop.headers.clone();
        let site = Field::new("sec-fetch-site", self.relation.header());
        fields.push(site);
        let named = (hop.method.as_str(), self.tainted);
        let origin = sent.origin(page, self.relation, named);
        fields.extend(origin.map(|origin| Field::new("origin", origin)));
        if sent.credentialed(self.relation) {
            let context = match here {
                Relation::CrossSite => Context::CrossSitePage,
                Relation::SameOrigin | Relation::SameSite => Context::SameSite,
            };
            let cookie = jar.header(&hop.url, context, SystemTime::now());
            fields.extend(cookie.map(|cookie| Field::new("cookie", cookie)));
            let captured = inner.persona.subresources.iter();
            let captured = captured.filter(|_| here == Relation::CrossSite);
            let added = captured.flat_map(|captured| &captured.cross_site);
            fields.extend(
                added.map(|(name, value)| Field::new(name.as_str().to_owned(), value.clone())),
            );
        }
        let hints = inner.hints.fields(&hop.url, &inner.persona);
        let hints = hints.into_iter().filter(|_| here == Relation::SameOrigin);
        hints.for_each(|hint| add(&mut fields, hint));
        fields
    }

    /// Recomputes `referer` for `hop` from the one the request set or the last hop sent, under the
    /// current policy, as Chromium's `URLRequest` carries its referrer from hop to hop.
    pub(super) fn refer(&self, hop: &mut Hop) {
        let is_referer = |field: &Field| field.name == "referer";
        let Some(sent) = hop.headers.iter().find(|field| is_referer(field)) else {
            return;
        };
        let next = std::str::from_utf8(&sent.value)
            .ok()
            .and_then(|sent| Url::parse(sent).ok())
            .and_then(|referrer| self.policy.referer(&referrer, &hop.url));
        match next {
            Some(next) => hop
                .headers
                .iter_mut()
                .filter(|field| is_referer(field))
                .for_each(|field| field.value = Bytes::from(next.clone())),
            None => hop.headers.retain(|field| !is_referer(field)),
        }
    }
}

fn initiator(headers: &[Field]) -> Result<Option<Origin>, Error> {
    let named = ["origin", "referer"]
        .into_iter()
        .find_map(|name| headers.iter().find(|field| field.name == name));
    let Some(field) = named else {
        return Ok(None);
    };
    if field.name == "origin" && field.value == "null" {
        return Ok(Some(Origin::new_opaque()));
    }
    let text = String::from_utf8_lossy(&field.value);
    let page = Url::parse(&text).map_err(|error| {
        let name = String::from_utf8_lossy(&field.name);
        Error::InvalidHeader(format!("{name:?}: {text:?} is not a URL: {error}"))
    })?;
    Ok(Some(page.origin()))
}

fn add(fields: &mut Vec<Field>, field: Field) {
    if !fields.iter().any(|set| set.name == field.name) {
        fields.push(field);
    }
}
