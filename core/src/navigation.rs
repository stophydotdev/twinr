//! A navigation: its first request and every redirect after it, each with the headers Chrome
//! derives from where the navigation came from.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::SystemTime;

use bytes::Bytes;
use twinr_h2::Field;
use url::{Origin, Url};

use crate::cookies::Context;
use crate::error::Error;
use crate::persona::Persona;
use crate::redirect::{self, ReferrerPolicy};
use crate::response::Response;
use crate::session::Inner;
use crate::site::Relation;

/// One request of a navigation: the first, or one a redirect made.
#[derive(Clone, Debug)]
pub(crate) struct Hop {
    pub(crate) method: String,
    pub(crate) url: Url,
    /// The request's own headers, with what the navigation added and its redirects changed.
    pub(crate) headers: Vec<Field>,
    pub(crate) body: Bytes,
}

/// Where a navigation came from, and what that makes of each hop.
///
/// A request that names no page with `origin` or `referer` is one the user typed: `sec-fetch-site:
/// none` on every hop, and every cookie may go. One that names a page is a link or form on it:
/// `sec-fetch-site` is the furthest any hop so far is from that page, `SameSite` cookies go by how
/// each hop relates to it, and every hop sends the `referer` its referrer policy allows.
struct Navigation {
    initiator: Option<Origin>,
    relation: Relation,
    policy: ReferrerPolicy,
}

/// The client hints each origin asked for with `Accept-CH`.
///
/// A response's `accept-ch` replaces what its origin asked for before, an empty one clears it, and
/// a response without one leaves it, as Chromium's `ParseAndPersistAcceptCHForNavigation` persists
/// hints from every response of a navigation, redirects included. Only hints the persona has
/// values for go out: `Critical-CH`, Permissions Policy and hints such as `DPR` are not modelled.
#[derive(Debug, Default)]
pub(crate) struct AcceptCh(Mutex<HashMap<String, Vec<String>>>);

/// Sends `first` and every redirect after it, keeping each response's cookies and client hints,
/// and returns the final response with its body read and decoded.
///
/// When `first` names its page, a method other than `GET` or `HEAD` sends that page's `origin`,
/// as Chrome sends a form submission, and a `POST` sends the persona's form headers.
///
/// # Errors
///
/// [`Error::InvalidHeader`] when `origin` or `referer` is not a URL, and any error of a hop.
pub(crate) async fn follow(inner: &Inner, mut hop: Hop) -> Result<Response, Error> {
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
    loop {
        let fields = navigation.fields(inner, &hop);
        let response = Box::pin(inner.exchange(&hop, fields)).await?;
        let (url, headers) = (&hop.url, &response.headers);
        inner.jar.remember(url, headers, SystemTime::now());
        inner.hints.remember(url, headers);
        let Some(next) = redirect::next(&hop, response.status, &response.headers)? else {
            return Response::read(hop.url, response, inner.limits.max_body).await;
        };
        if followed == inner.limits.max_redirects {
            return Err(Error::TooManyRedirects(followed));
        }
        followed += 1;
        let policy = ReferrerPolicy::from_headers(&response.headers);
        navigation.policy = policy.unwrap_or(navigation.policy);
        hop = next;
        navigation.refer(&mut hop);
    }
}

impl Navigation {
    /// The headers `hop` sends besides the template's: its own, then `sec-fetch-site`, `cookie`
    /// and the client hints its origin asked for. A header the request set itself wins.
    fn fields(&mut self, inner: &Inner, hop: &Hop) -> Vec<Field> {
        let mut fields = hop.headers.clone();
        let here = self
            .initiator
            .as_ref()
            .map(|page| Relation::between(page, &hop.url));
        if let Some(here) = here {
            self.relation = self.relation.max(here);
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
    /// Keeps the hints `headers`, a response from `url`, ask for.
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

    /// Each hint `url`'s origin asked for that `persona` has a value for.
    fn fields(&self, url: &Url, persona: &Persona) -> Vec<Field> {
        let asked = self.0.lock().unwrap_or_else(PoisonError::into_inner);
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

/// The page a request names with `origin`, else `referer`; `null` is an opaque origin.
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

/// Adds `field` unless the request set its name itself.
fn add(fields: &mut Vec<Field>, field: Field) {
    if !fields.iter().any(|set| set.name == field.name) {
        fields.push(field);
    }
}
