use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::h2::Field;
use bytes::Bytes;
use tokio::time::Instant;
use url::{Origin, Url};

use crate::budget::Charged;
use crate::cookies::{Context, Jar};
use crate::error::Error;
use crate::limiter::{Limiter, Slot};
use crate::proxy::Proxy;
use crate::redirect::{self, Redirects, ReferrerPolicy};
use crate::request::OnHead;
use crate::response::Response;
use crate::retry::{Progress, Resend, Retries, idempotent};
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
    /// The first request, once a redirect was followed.
    first: Option<Box<Hop>>,
    /// The origin whose redirect led to the hop being sent.
    via: Option<String>,
}

/// The fields a hop sends, whether its client hints go out late because `critical-ch`
/// restarted the navigation, and the proxy it goes through.
pub(crate) struct Outgoing<'a> {
    pub(crate) fields: Vec<Field>,
    pub(crate) hints_late: bool,
    pub(crate) max_body: usize,
    pub(crate) proxy: Option<&'a Arc<Proxy>>,
    pub(crate) charged: Option<&'a Charged>,
    pub(crate) progress: &'a mut Progress,
}

/// How one request is sent: the jar its cookies come from and go to, the proxy it goes through,
/// the limiter that holds it, which redirects it follows rather than answers with, how long
/// each try waits for its response head, how large its body may be, and who hears each head.
pub(crate) struct Sending<'a> {
    pub(crate) jar: &'a Jar,
    pub(crate) proxy: Option<&'a Arc<Proxy>>,
    pub(crate) limiter: Option<&'a (Limiter, String)>,
    pub(crate) redirects: Redirects<'a>,
    pub(crate) referrer_policy: Option<ReferrerPolicy>,
    pub(crate) header_timeout: Option<Duration>,
    pub(crate) max_body: usize,
    pub(crate) body_idle: Duration,
    pub(crate) on_head: Option<&'a OnHead>,
}

/// The final response to `hop`, which is left at the last hop sent. The future borrows what it
/// can and boxes only what a first try on an open connection never waits for, so such a try
/// allocates none.
pub(crate) async fn follow(
    inner: &Inner,
    hop: &mut Hop,
    sending: &Sending<'_>,
    deadline: Option<Instant>,
) -> Result<Response, Error> {
    let mut retries = Retries::new(inner.limits.retries, deadline);
    let mut navigation = Navigation::start(inner, hop, sending.referrer_policy)?;
    let mut followed = 0;
    loop {
        let mut progress = Progress::start();
        let mut slot = Slot::take(sending.limiter, &hop.url, deadline).await?;
        let charged = inner.reserve_body().map(Charged::new);
        let outgoing = Outgoing {
            fields: navigation.fields(inner, sending.jar, hop),
            hints_late: !navigation.restarted.is_empty(),
            max_body: sending.max_body,
            proxy: sending.proxy,
            charged: charged.as_ref(),
            progress: &mut progress,
        };
        let exchange = || inner.exchange(hop, outgoing, &mut slot.sent);
        let exchanged = match headed(sending.header_timeout, exchange).await {
            Ok(exchanged) => exchanged,
            Err(Error::PrivateAddress { host, .. }) => {
                return Err(Error::PrivateAddress {
                    host,
                    via: navigation.via,
                });
            }
            Err(error) => {
                drop(charged);
                drop(slot);
                Box::pin(retries.after_error(hop, &progress, error)).await?;
                continue;
            }
        };
        progress.headed();
        let (url, status) = (&hop.url, exchanged.response.status);
        let headers = &exchanged.response.headers;
        if sending.limiter.is_some() {
            slot.answered(status, headers);
        }
        sending.jar.remember(url, headers, SystemTime::now());
        inner.hints.remember(url, headers);
        if sending
            .on_head
            .is_some_and(|heard| heard(status, headers).is_break())
        {
            return Err(Error::Cancelled { status });
        }
        let next = redirect::next(hop, status, headers, &sending.redirects)?;
        let ended = next.is_none();
        let critical = ended.then(|| navigation.restarts(inner, hop, &exchanged));
        if let Some(critical) = critical.flatten() {
            retries.answered(url, &progress, status);
            retries.resent(Resend::CriticalCh(critical));
            navigation.restart(hop);
            continue;
        }
        let Some(next) = next else {
            let limits = (sending.max_body, sending.body_idle);
            let reading = Response::read(hop.url.clone(), exchanged.response, limits, charged);
            let (page, encoded_len) = reading.await?;
            progress.encoded_body_len = Some(encoded_len);
            slot.finished(page.verdict);
            drop(slot);
            match retries.settled(hop, &progress, page) {
                Ok(page) => return Ok(page),
                Err(wait) => Box::pin(retries.again(wait)).await,
            }
            continue;
        };
        retries.answered(&hop.url, &progress, status);
        if followed == inner.limits.max_redirects {
            return Err(Error::TooManyRedirects(followed));
        }
        followed += 1;
        navigation.redirected(hop, next, &exchanged.response.headers);
        Box::pin(exchanged.response.drain(deadline)).await;
    }
}

/// What `exchange` starts, failed with [`Error::HeaderTimeout`] once `limit` passes without a
/// response head. Dropping it resets an HTTP/2 stream with `CANCEL` and closes an HTTP/1.1
/// connection.
async fn headed<F: Future<Output = Result<Exchanged, Error>>>(
    limit: Option<Duration>,
    exchange: impl FnOnce() -> F,
) -> Result<Exchanged, Error> {
    let Some(limit) = limit else {
        return exchange().await;
    };
    tokio::time::timeout(limit, Box::pin(exchange()))
        .await
        .map_err(|_| Error::HeaderTimeout)?
}

impl Navigation {
    fn start(inner: &Inner, hop: &mut Hop, policy: Option<ReferrerPolicy>) -> Result<Self, Error> {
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
        let navigation = Self {
            initiator,
            relation: Relation::SameOrigin,
            policy: policy.unwrap_or_default(),
            restarted: Vec::new(),
            first: None,
            via: None,
        };
        navigation.refer(hop);
        Ok(navigation)
    }

    /// The client hints the answer to `hop` makes Chrome restart the navigation for,
    /// as Chromium's `CriticalClientHintsThrottle` restarts it from its first request at most
    /// once per origin; never for a method that is not safe to repeat. A restart resets what the
    /// navigation's redirects changed, but not how many it followed.
    fn restarts(&mut self, inner: &Inner, hop: &Hop, exchanged: &Exchanged) -> Option<Vec<String>> {
        let first = self.first.as_deref().unwrap_or(hop);
        if !(idempotent(&hop.method) && idempotent(&first.method)) {
            return None;
        }
        let unsent = |hint: &str| {
            let valued = inner.persona.client_hint(hint.as_bytes()).is_some();
            valued && !exchanged.head.sent_hint(hint)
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
        Some(missing)
    }

    /// Puts the navigation back at its first request.
    fn restart(&mut self, hop: &mut Hop) {
        (self.relation, self.policy) = (Relation::SameOrigin, ReferrerPolicy::default());
        self.via = None;
        if let Some(first) = self.first.take() {
            *hop = *first;
        }
    }

    /// Moves `hop` on to `next`, under the referrer policy the redirect's `headers` set.
    fn redirected(&mut self, hop: &mut Hop, next: Hop, headers: &[Field]) {
        self.policy = ReferrerPolicy::from_headers(headers).unwrap_or(self.policy);
        self.via = Some(hop.url.origin().ascii_serialization());
        let sent = std::mem::replace(hop, next);
        self.first.get_or_insert_with(|| Box::new(sent));
        self.refer(hop);
    }

    fn fields(&mut self, inner: &Inner, jar: &Jar, hop: &Hop) -> Vec<Field> {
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
        if let Some(cookie) = jar.header(&hop.url, context, SystemTime::now()) {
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
