use std::time::SystemTime;

use bytes::Bytes;
use tokio::time::Instant;
use twinr_h2::Field;
use url::{Origin, Url};

use crate::cookies::Context;
use crate::error::Error;
use crate::limiter::{Limiter, Slot};
use crate::redirect::{self, ReferrerPolicy};
use crate::response::Response;
use crate::retry::{Resend, Retries, idempotent};
use crate::session::{Exchanged, Inner};
use crate::site::Relation;

#[derive(Clone, Debug)]
pub(crate) struct Hop {
    pub(crate) method: String,
    pub(crate) url: Url,
    pub(crate) headers: Vec<Field>,
    pub(crate) body: Bytes,
}

struct Navigation {
    initiator: Option<Origin>,
    relation: Relation,
    policy: ReferrerPolicy,
    restarted: Vec<Origin>,
}

/// The fields a hop sends, and whether its client hints go out late because `critical-ch`
/// restarted the navigation.
pub(crate) struct Outgoing {
    pub(crate) fields: Vec<Field>,
    pub(crate) hints_late: bool,
}

/// How one request is sent: the limiter that holds it, and whether it follows redirects or
/// answers with the redirect.
pub(crate) struct Sending<'a> {
    pub(crate) limiter: Option<&'a (Limiter, String)>,
    pub(crate) follows_redirects: bool,
}

pub(crate) async fn follow(
    inner: &Inner,
    mut hop: Hop,
    sending: Sending<'_>,
    deadline: Option<Instant>,
) -> Result<Response, Error> {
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
    let mut navigation = Navigation {
        initiator,
        relation: Relation::SameOrigin,
        policy: ReferrerPolicy::default(),
        restarted: Vec::new(),
    };
    navigation.refer(&mut hop);
    let first = hop.clone();
    let mut followed = 0;
    let mut via = None;
    let mut retries = Retries::new(inner.limits.retries, deadline);
    loop {
        let started = Instant::now();
        let mut slot = Slot::take(sending.limiter, &hop.url, deadline).await?;
        let outgoing = navigation.outgoing(inner, &hop);
        let exchange = inner.exchange(&hop, outgoing, &mut slot.sent);
        let exchanged = match Box::pin(exchange).await {
            Ok(exchanged) => exchanged,
            Err(Error::PrivateAddress { host, .. }) => {
                return Err(Error::PrivateAddress { host, via });
            }
            Err(error) => {
                drop(slot);
                retries.after_error(&hop, started, error).await?;
                continue;
            }
        };
        let (url, status) = (&hop.url, exchanged.response.status);
        let headers = &exchanged.response.headers;
        slot.answered(status, headers);
        inner.jar.remember(url, headers, SystemTime::now());
        inner.hints.remember(url, headers);
        let next = redirect::next(&hop, status, headers)?.filter(|_| sending.follows_redirects);
        let replayable = next.is_none() && idempotent(&first.method);
        let critical = replayable.then(|| navigation.restarts(inner, &hop, &exchanged));
        if let Some(critical) = critical.flatten() {
            retries.answered(url, started, status);
            retries.resent(Resend::CriticalCh(critical));
            (hop, via) = (first.clone(), None);
            continue;
        }
        let response = exchanged.response;
        let Some(next) = next else {
            let page = Response::read(hop.url.clone(), response, inner.limits.max_body).await?;
            slot.finished(page.verdict);
            drop(slot);
            match retries.after_page(&hop, started, page).await {
                Some(page) => return Ok(page),
                None => continue,
            }
        };
        retries.answered(&hop.url, started, response.status);
        if followed == inner.limits.max_redirects {
            return Err(Error::TooManyRedirects(followed));
        }
        followed += 1;
        let policy = ReferrerPolicy::from_headers(&response.headers);
        navigation.policy = policy.unwrap_or(navigation.policy);
        via = Some(hop.url.origin().ascii_serialization());
        hop = next;
        navigation.refer(&mut hop);
    }
}

impl Navigation {
    /// The client hints the answer to `hop` makes Chrome restart the navigation for,
    /// as Chromium's `CriticalClientHintsThrottle` restarts it from its first request at most
    /// once per origin; never for a method that is not safe to repeat. A restart resets what the
    /// navigation's redirects changed, but not how many it followed.
    fn restarts(&mut self, inner: &Inner, hop: &Hop, exchanged: &Exchanged) -> Option<Vec<String>> {
        if !idempotent(&hop.method) {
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

    fn outgoing(&mut self, inner: &Inner, hop: &Hop) -> Outgoing {
        Outgoing {
            fields: self.fields(inner, hop),
            hints_late: !self.restarted.is_empty(),
        }
    }

    fn fields(&mut self, inner: &Inner, hop: &Hop) -> Vec<Field> {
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
        let context = Context {
            same_site: here != Some(Relation::CrossSite),
            safe: matches!(hop.method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE"),
        };
        if let Some(cookie) = inner.jar.header(&hop.url, context, SystemTime::now()) {
            fields.push(Field::new("cookie", cookie));
        }
        for hint in inner.hints.fields(&hop.url, &inner.persona) {
            add(&mut fields, hint);
        }
        fields
    }

    /// Recomputes `referer` for `hop` from the one the request set or the last hop sent, under the
    /// current policy, as Chromium's `URLRequest` carries its referrer from hop to hop.
    fn refer(&self, hop: &mut Hop) {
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
