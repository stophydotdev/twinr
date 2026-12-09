//! A navigation: its first request and every redirect after it, each with the headers Chrome
//! derives from where the navigation came from.

use bytes::Bytes;
use twinr_h2::Field;
use url::{Origin, Url};

use crate::cookies::Context;
use crate::error::Error;
use crate::persona::Persona;
use crate::redirect::{self, Redirect};
use crate::referrer::ReferrerPolicy;
use crate::response::Response;
use crate::session::Inner;
use crate::site::Relation;

/// One request of a navigation: the first, or one a redirect made.
pub(crate) struct Hop {
    pub(crate) method: String,
    pub(crate) url: Url,
    /// The request's own headers, with what the navigation added and its redirects changed.
    pub(crate) headers: Vec<Field>,
    pub(crate) body: Bytes,
}

/// Where a navigation came from, and what that makes of each hop.
///
/// A request that names no page with `origin` or `referer` is one the user started, typed or
/// bookmarked: `sec-fetch-site: none` on every hop, and every cookie may go. One that names a page
/// is a link or form on it: `sec-fetch-site` is the furthest any hop so far is from that page,
/// `SameSite` cookies go by how each hop relates to it, and every hop sends the `referer` its
/// referrer policy allows for that page's URL: Chrome's `strict-origin-when-cross-origin`, unless
/// a redirect response sets another, and never a fragment or credentials.
pub(crate) struct Navigation {
    initiator: Option<Origin>,
    relation: Relation,
    policy: ReferrerPolicy,
}

impl Navigation {
    /// The navigation `first`, a request's first hop, starts, with what it adds to that hop.
    ///
    /// When the request names its page, a method other than `GET` or `HEAD` sends that page's
    /// `origin`, as Chrome sends a form submission; a `POST` also sends the persona's form
    /// headers.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidHeader`] when `origin` or `referer` is not a URL.
    pub(crate) fn start(persona: &Persona, mut first: Hop) -> Result<(Self, Hop), Error> {
        let initiator = initiator(&first.headers)?;
        let unsafe_method = !matches!(first.method.as_str(), "GET" | "HEAD");
        if let Some(page) = initiator.as_ref().filter(|_| unsafe_method) {
            add(&mut first.headers, "origin", page.ascii_serialization());
        }
        let form = persona
            .headers
            .post
            .iter()
            .filter(|_| first.method == "POST");
        for (name, value) in form {
            add(&mut first.headers, name.as_str(), value.clone());
        }
        let navigation = Self {
            initiator,
            relation: Relation::SameOrigin,
            policy: ReferrerPolicy::default(),
        };
        navigation.refer(&mut first.headers, &first.url);
        Ok((navigation, first))
    }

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
                "sec-fetch-site",
                self.relation.header().to_owned(),
            );
        }
        let context = Context {
            same_site: here != Some(Relation::CrossSite),
            safe: matches!(hop.method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE"),
        };
        if let Some(cookie) = inner.jar.header(&hop.url, context) {
            fields.push(Field::new("cookie", cookie));
        }
        let hints: Vec<Field> = inner
            .hints
            .fields(&hop.url, &inner.settings.persona)
            .into_iter()
            .filter(|hint| !fields.iter().any(|field| field.name == hint.name))
            .collect();
        fields.extend(hints);
        fields
    }

    fn redirected(&self, hop: Hop, redirect: Redirect) -> Hop {
        let mut headers = hop.headers;
        redirect.carry(&mut headers, &hop.url);
        self.refer(&mut headers, &redirect.url);
        let body = if redirect.drops_body {
            Bytes::new()
        } else {
            hop.body
        };
        Hop {
            method: redirect.method,
            url: redirect.url,
            headers,
            body,
        }
    }

    /// Recomputes `referer` for `target` from the request's, or the one the last hop sent, under
    /// the current policy, as Chromium's `URLRequest` carries its referrer from hop to hop.
    fn refer(&self, headers: &mut Vec<Field>, target: &Url) {
        let is_referer = |field: &Field| field.name == "referer";
        let Some(sent) = headers.iter().find(|field| is_referer(field)) else {
            return;
        };
        let next = std::str::from_utf8(&sent.value)
            .ok()
            .and_then(|sent| Url::parse(sent).ok())
            .and_then(|referrer| self.policy.referer(&referrer, target));
        match next {
            Some(next) => headers
                .iter_mut()
                .filter(|field| is_referer(field))
                .for_each(|field| field.value = Bytes::from(next.clone())),
            None => headers.retain(|field| !is_referer(field)),
        }
    }
}

/// Sends `hop` and every redirect after it, keeping each response's cookies and client hints, and
/// returns the final response with its body read and decoded.
pub(crate) async fn follow(
    mut navigation: Navigation,
    inner: &Inner,
    mut hop: Hop,
) -> Result<Response, Error> {
    let settings = &inner.settings;
    let mut followed = 0;
    loop {
        let fields = navigation.fields(inner, &hop);
        let response = Box::pin(inner.exchange(&hop, fields)).await?;
        inner.jar.remember(&hop.url, &response.headers);
        inner.hints.remember(&hop.url, &response.headers);
        let next = redirect::next(response.status, &response.headers, &hop.url, &hop.method)?;
        let Some(redirect) = next else {
            return Response::read(hop.url, response, settings.limits.max_body).await;
        };
        if followed == settings.max_redirects {
            return Err(Error::TooManyRedirects(followed));
        }
        followed += 1;
        navigation.policy =
            ReferrerPolicy::from_headers(&response.headers).unwrap_or(navigation.policy);
        hop = navigation.redirected(hop, redirect);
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
        Error::InvalidHeader(format!(
            "{:?}: {text:?} is not a URL: {error}",
            String::from_utf8_lossy(&field.name)
        ))
    })?;
    Ok(Some(page.origin()))
}

/// Adds `name: value` unless the request set `name` itself.
fn add(fields: &mut Vec<Field>, name: &str, value: String) {
    if !fields.iter().any(|field| field.name == name) {
        fields.push(Field::new(name.to_owned(), value));
    }
}
