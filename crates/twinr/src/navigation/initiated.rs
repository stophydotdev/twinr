use std::time::SystemTime;

use bytes::Bytes;
use tokio::time::Instant;
use twinr_h2::Field;
use url::{Origin, Url};

use super::page::{PageRequest, third_party};
use super::{Framed, Hop, Sending};
use crate::cookies::{Context, Jar};
use crate::error::Error;
use crate::redirect::ReferrerPolicy;
use crate::response::Answer;
use crate::retry::idempotent;
use crate::session::{Exchanged, Inner};
use crate::site::{Ancestors, Relation};
use crate::subresource::serialized;

/// Who started a request and what its redirects have changed so far.
pub(super) struct Navigation<'a> {
    initiator: Option<Origin>,
    relation: Relation,
    policy: ReferrerPolicy,
    /// The policy it started with, which a restart goes back to.
    initial: ReferrerPolicy,
    pub(super) restarted: Vec<Origin>,
    /// The request as an open page's own, when it is one and no navigation.
    pub(super) page: Option<PageRequest<'a>>,
    /// The frame that navigates, when it is not a whole page.
    frame: Option<&'a Frame>,
}

/// A frame of an open page, about to navigate.
#[derive(Clone, Debug)]
pub(crate) struct Frame {
    /// The pages it is in.
    pub(crate) within: Ancestors,
    /// Whether the page above loads it, rather than the user clicking inside it.
    pub(crate) loaded: bool,
}

impl<'a> Navigation<'a> {
    pub(super) fn start(
        inner: &Inner,
        hop: &mut Hop,
        sending: &Sending<'a>,
    ) -> Result<Self, Error> {
        let (policy, subresource) = (sending.referrer_policy, sending.subresource);
        let page = subresource.and_then(|sent| Some((sent, sent.page.as_ref()?)));
        if let Some((sent, document)) = page {
            let referer = Field::new("referer", document.url.as_str().to_owned());
            hop.headers = combined(std::mem::take(&mut hop.headers));
            hop.headers.push(referer);
            let mut started = Self::by(None, policy, None);
            started.page = Some(PageRequest::new(sent, document, hop.url.clone()));
            started.refer(hop);
            return Ok(started);
        }
        let initiator = initiator(&hop.headers)?;
        let unsafe_method = !matches!(hop.method.as_str(), "GET" | "HEAD");
        let navigation = Self::by(initiator, policy, sending.frame);
        let has_referer = |sent: &Hop| sent.headers.iter().any(|field| field.name == "referer");
        let referred = has_referer(hop);
        navigation.refer(hop);
        let hidden = referred && !has_referer(hop);
        let origin = navigation.initiator.as_ref().filter(|_| unsafe_method);
        let origin = origin.map(|by| Field::new("origin", serialized(by, hidden)));
        let post = &inner.persona.headers.post;
        let form = post.iter().filter(|_| hop.method == "POST");
        let form = form.map(|(name, value)| Field::new(name.as_str().to_owned(), value.clone()));
        for field in origin.into_iter().chain(form) {
            add(&mut hop.headers, field);
        }
        Ok(navigation)
    }

    fn by(
        initiator: Option<Origin>,
        policy: Option<ReferrerPolicy>,
        frame: Option<&'a Frame>,
    ) -> Self {
        let initial = policy.unwrap_or_default();
        Self {
            initiator,
            relation: Relation::SameOrigin,
            policy: initial,
            initial,
            restarted: Vec::new(),
            page: None,
            frame,
        }
    }

    /// Takes `url` as what the request goes to next, `redirected` there or not.
    pub(super) fn arrive(&mut self, url: &Url, redirected: bool) -> Result<(), Error> {
        if let Some(page) = &mut self.page {
            return page.arrive(url, redirected);
        }
        self.frame
            .map_or(Ok(()), |frame| frame.within.check_target(url))
    }

    /// Refuses an answer that CORS keeps from the page that asked.
    pub(super) fn check(&self, answer: (&Url, u16, &[Field])) -> Result<(), Error> {
        let page = self.page.as_ref();
        page.map_or(Ok(()), |page| page.check(answer))
    }

    /// The client hints the answer to `hop` makes Chrome restart the navigation for,
    /// as Chromium's `CriticalClientHintsThrottle` restarts it from its first request at most
    /// once per origin; never for a method that is not safe to repeat. A restart resets what the
    /// navigation's redirects changed, but not how many it followed. A page's own request never
    /// restarts, nor does a frame, whose `accept-ch` Chrome does not keep.
    pub(super) fn restarts(
        &mut self,
        inner: &Inner,
        hop: &Hop,
        exchanged: &Exchanged,
    ) -> Option<Vec<String>> {
        if self.page.is_some() || self.frame.is_some() || !idempotent(&hop.method) {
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
        (self.relation, self.policy) = (Relation::SameOrigin, self.initial);
        Some(missing)
    }

    /// Takes up `redirect`'s referrer policy and drains its body, so its connection can carry
    /// the next hop.
    pub(super) async fn redirected(&mut self, redirect: Answer, deadline: Option<Instant>) {
        self.policy = ReferrerPolicy::from_headers(&redirect.headers).unwrap_or(self.policy);
        if let Some(page) = &mut self.page {
            page.redirected();
        }
        redirect.drain(deadline).await;
    }

    /// Keeps what the answer from `url` sets: its cookies, unless a page's request goes without
    /// them, and the client hints it asks for, which only a whole page's navigation may, as
    /// Chromium's `ParseAndPersistAcceptCHForNavigation` has it.
    pub(super) fn remember(&self, inner: &Inner, jar: &Jar, (url, headers): (&Url, &[Field])) {
        if let Some(page) = &self.page {
            return page.remember(jar, (url, headers));
        }
        let within = self.frame.map(|frame| &frame.within);
        let cross_site = within.is_some() && self.is_cross_site(url);
        jar.remember((url, headers), (within, cross_site), SystemTime::now());
        if within.is_none() {
            inner.hints.remember(url, headers);
        }
    }

    pub(super) fn fields(&mut self, inner: &Inner, jar: &Jar, hop: &Hop) -> Vec<Field> {
        if let Some(page) = &self.page {
            return page.fields(inner, jar, hop);
        }
        let mut fields = hop.headers.clone();
        if let Some(page) = &self.initiator {
            self.relation = self.relation.widen(Relation::between(page, &hop.url));
            add(
                &mut fields,
                Field::new("sec-fetch-site", self.relation.header()),
            );
        }
        let safe = matches!(hop.method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE");
        let context = match self.frame {
            _ if !self.is_cross_site(&hop.url) => Context::SameSite,
            Some(_) => Context::CrossSitePage,
            None => Context::CrossSiteNavigation { safe },
        };
        let within = self.frame.map(|frame| &frame.within);
        if let Some(cookie) = jar.header(&hop.url, (context, within), SystemTime::now()) {
            fields.push(Field::new("cookie", cookie));
        }
        let hinted = self
            .frame
            .is_none_or(|frame| frame.within.top_relation(&hop.url) == Relation::SameOrigin);
        let hints = hinted.then(|| inner.hints.fields(&hop.url, &inner.persona));
        for hint in hints.into_iter().flatten() {
            add(&mut fields, hint);
        }
        let captured = inner.persona.subresources.iter();
        let framed = captured.filter(|_| self.frame.is_some());
        for (name, value) in framed.flat_map(|of| &of.frame) {
            let field = Field::new(name.as_str().to_owned(), value.clone());
            add(&mut fields, field);
        }
        fields
    }

    /// What sets the navigation of a frame to `url` apart once its headers are in order.
    pub(super) fn framed(&self, inner: &Inner, url: &Url) -> Option<Framed> {
        let frame = self.frame?;
        let third = frame.within.relation(url) == Relation::CrossSite;
        Some(Framed {
            loaded: frame.loaded,
            added: third_party(inner).filter(|_| third).collect(),
        })
    }

    /// Whether `url` gets a third party's cookies: it is another site than the page that sends the
    /// navigation there, or than one the frame is in.
    fn is_cross_site(&self, url: &Url) -> bool {
        let from = self.initiator.iter();
        let from = from.map(|page| Relation::between(page, url));
        let above = self.frame.iter().map(|frame| frame.within.relation(url));
        from.chain(above)
            .any(|relation| relation == Relation::CrossSite)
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

/// One field for each name, as a page's `Headers` joins the values of a repeated one.
fn combined(fields: Vec<Field>) -> Vec<Field> {
    let mut whole: Vec<Field> = Vec::new();
    for field in fields {
        let same = |set: &&mut Field| set.name.eq_ignore_ascii_case(&field.name);
        let Some(first) = whole.iter_mut().find(same) else {
            whole.push(field);
            continue;
        };
        first.value = [&first.value[..], &field.value].join(&b", "[..]).into();
    }
    whole
}

pub(super) fn add(fields: &mut Vec<Field>, field: Field) {
    if !fields.iter().any(|set| set.name == field.name) {
        fields.push(field);
    }
}
