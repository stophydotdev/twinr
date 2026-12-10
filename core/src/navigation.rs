use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::SystemTime;

use bytes::Bytes;
use tokio::time::Instant;
use twinr_h2::Field;
use url::{Origin, Url};

use crate::cookies::Context;
use crate::error::Error;
use crate::limiter::Slot;
use crate::persona::Persona;
use crate::redirect::{self, ReferrerPolicy};
use crate::response::Response;
use crate::retry::Retries;
use crate::session::Inner;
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
}

/// A response's `accept-ch` replaces what its origin asked for before, an empty one clears it, and
/// a response without one leaves it, as Chromium's `ParseAndPersistAcceptCHForNavigation` persists
/// hints from every response of a navigation, redirects included.
#[derive(Debug, Default)]
pub(crate) struct AcceptCh(Mutex<HashMap<String, Vec<String>>>);

pub(crate) async fn follow(
    inner: &Inner,
    mut hop: Hop,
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
    };
    navigation.refer(&mut hop);
    let mut followed = 0;
    let mut via = None;
    let mut retries = Retries::new(inner.limits.retries, deadline);
    loop {
        let started = Instant::now();
        let mut slot = Slot::take(inner.limiter.as_ref(), &hop.url, deadline).await?;
        let fields = navigation.fields(inner, &hop);
        let response = match Box::pin(inner.exchange(&hop, fields, &mut slot.sent)).await {
            Ok(response) => response,
            Err(Error::PrivateAddress { host, .. }) => {
                return Err(Error::PrivateAddress { host, via });
            }
            Err(error) => {
                drop(slot);
                retries.after_error(&hop, started, error).await?;
                continue;
            }
        };
        slot.answered(response.status);
        let (url, headers) = (&hop.url, &response.headers);
        inner.jar.remember(url, headers, SystemTime::now());
        inner.hints.remember(url, headers);
        let Some(next) = redirect::next(&hop, response.status, &response.headers)? else {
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

impl AcceptCh {
    pub(crate) fn remember(&self, url: &Url, headers: &[Field]) {
        let values = headers.iter().filter(|field| field.name == "accept-ch");
        let mut values = values.peekable();
        if values.peek().is_none() {
            return;
        }
        let hints = values
            .filter_map(|field| std::str::from_utf8(&field.value).ok())
            .flat_map(|value| value.split(','))
            .map(|hint| hint.trim().to_ascii_lowercase())
            .filter(|hint| !hint.is_empty())
            .collect();
        let mut asked = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        asked.insert(url.origin().ascii_serialization(), hints);
    }

    fn fields(&self, url: &Url, persona: &Persona) -> Vec<Field> {
        let asked = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if asked.is_empty() {
            return Vec::new();
        }
        let Some(hints) = asked.get(&url.origin().ascii_serialization()) else {
            return Vec::new();
        };
        hints
            .iter()
            .filter_map(|hint| {
                let value = persona.client_hint(hint.as_bytes())?;
                Some(Field::new(hint.clone(), value.to_owned()))
            })
            .collect()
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
