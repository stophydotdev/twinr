use std::fmt;
use std::sync::Arc;

use bytes::Bytes;
use tokio::time::Instant;
use twinr_h2::{Field, Request};
use twinr_tls::TlsConnector;
use url::{Position, Url};

use crate::budget::{BodyBudget, Charged, Reservation};
use crate::builder::{Limits, SessionBuilder, Templates};
use crate::cache::Cache;
use crate::cookies::{Cookie, Jar};
use crate::cors::Leaves;
use crate::error::Error;
use crate::hints::{AcceptCh, is_client_hint, send_late};
use crate::http1;
use crate::limiter::Limiter;
use crate::locale::Locale;
use crate::navigation::{Hop, Outgoing};
use crate::network::{Hooks, Track};
use crate::persona::Persona;
use crate::pool::{Lease, Origin, Pool, Route};
use crate::proxy::Proxy;
use crate::request::RequestBuilder;
use crate::resolver::Names;
use crate::response::{Answer, Body};
use crate::site::is_trustworthy;
use crate::subresource::framed;
use line::Line;

/// A browser identity that sends requests: one persona for life, one HTTP/2 connection per origin
/// or up to six HTTP/1.1 ones, one cookie jar. Clones share everything, a [`fork`](Self::fork)
/// everything but the jar; a retry with another identity is a new session.
///
/// Requests need a tokio runtime with IO and time enabled; each HTTP/2 connection runs as its own
/// task, an HTTP/1.1 one is driven by the request on it, and one more task closes idle
/// connections while the session holds any.
#[derive(Clone)]
pub struct Session {
    pub(crate) inner: Arc<Inner>,
    pub(crate) jar: Arc<Jar>,
    pub(crate) cache: Option<Arc<Cache>>,
    pub(crate) hooks: Hooks,
}

pub(crate) type Template = Vec<(Bytes, Option<Bytes>)>;

pub(crate) struct Inner {
    pub(crate) persona: Arc<Persona>,
    pub(crate) locale: Locale,
    pub(crate) templates: Arc<Templates>,
    pub(crate) connector: Arc<TlsConnector>,
    pub(crate) proxy: Option<Arc<Proxy>>,
    pub(crate) names: Names,
    pub(crate) direct_policy: Option<crate::address::DirectPolicy>,
    pub(crate) limits: Limits,
    pub(crate) body_budget: Option<BodyBudget>,
    pub(crate) limiter: Option<(Limiter, String)>,
    pub(crate) pool: Pool,
    pub(crate) tickets: TicketCache,
    pub(crate) proxies: Proxies,
    pub(crate) hints: AcceptCh,
    pub(crate) leaves: Leaves,
    pub(crate) redirects: crate::RedirectPolicy,
    pub(crate) sensitive_headers: Vec<String>,
}

impl Session {
    /// Starts a session. Choose its browser with [`SessionBuilder::browser`] and
    /// [`SessionBuilder::os`], or give it a [`SessionBuilder::persona`] of your own.
    #[must_use]
    pub fn builder() -> SessionBuilder {
        SessionBuilder::new()
    }

    /// The persona this session holds.
    #[must_use]
    pub fn persona(&self) -> &Persona {
        &self.inner.persona
    }

    /// The browser language the session presents: the persona's, or the one the builder set.
    #[must_use]
    pub fn locale(&self) -> &Locale {
        &self.inner.locale
    }

    /// A session with its own empty cookie jar, and its own empty
    /// [`cache`](SessionBuilder::cache) when this one has a cache, that shares everything else
    /// with this one: the persona, connections, TLS tickets, proxy, resolver, limits, body budget,
    /// limiter, client hint memory and the leave CORS preflights were given.
    /// Cookies either one keeps, by `set-cookie` or [`import_cookies`](Self::import_cookies), are
    /// never sent by the other, so independent callers can share warm connections without sharing
    /// cookies.
    #[must_use]
    pub fn fork(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            jar: Arc::default(),
            cache: self.cache.as_deref().map(Cache::fork),
            hooks: Hooks::default(),
        }
    }

    /// A `GET` navigation to `url`.
    pub fn get(&self, url: &str) -> RequestBuilder {
        self.request("GET", url)
    }

    /// A `POST` navigation to `url`.
    pub fn post(&self, url: &str) -> RequestBuilder {
        self.request("POST", url)
    }

    /// A navigation to `url` with `method`. `delete`, `get`, `head`, `options`, `post` and `put` are
    /// sent in uppercase, as browsers send them.
    pub fn request(&self, method: &str, url: &str) -> RequestBuilder {
        RequestBuilder::new(self.clone(), method, url)
    }

    /// Adds cookies to the jar, such as the clearance a real browser earned past a challenge.
    /// Expired cookies are skipped.
    ///
    /// # Errors
    ///
    /// [`Error::Cookie`] if a cookie breaks the rules a `set-cookie` must pass, such as a domain
    /// that is not a host name; nothing is imported then.
    pub fn import_cookies(&self, cookies: impl IntoIterator<Item = Cookie>) -> Result<(), Error> {
        self.jar.import(cookies)
    }

    /// Every unexpired cookie in the jar, session cookies included.
    #[must_use]
    pub fn export_cookies(&self) -> Vec<Cookie> {
        self.jar.export()
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("persona", &self.inner.persona.name)
            .field("locale", &self.inner.locale)
            .field("proxy", &self.inner.proxy)
            .finish_non_exhaustive()
    }
}

/// The `content-length` of a request that has a body or whose method calls for one.
fn content_length(hop: &Hop) -> Option<Field> {
    if let Some(upload) = &hop.upload {
        return upload
            .len
            .map(|len| Field::new("content-length", len.to_string()));
    }
    let sized = !hop.body.is_empty() || matches!(hop.method.as_str(), "POST" | "PUT");
    sized.then(|| Field::new("content-length", hop.body.len().to_string()))
}

impl Inner {
    pub(crate) fn reserve_body(&self) -> Option<Reservation> {
        self.body_budget.as_ref().map(BodyBudget::nothing)
    }

    /// Sends `hop` with the outgoing fields after the template's, and returns the response head
    /// with the names of the client hints sent. A hint the connection's `ACCEPT_CH` frame adds,
    /// or every hint when they go out late, goes where [`send_late`] puts it. `sent` is when the
    /// request went out on an established connection.
    pub(crate) async fn exchange(
        &self,
        hop: &Hop,
        outgoing: Outgoing<'_>,
        sent: &mut Option<Instant>,
    ) -> Result<Exchanged, Error> {
        let Outgoing {
            mut fields,
            hints_late,
            page,
            framed: frame,
            private,
            max_body,
            proxy,
            charged,
            placed,
            progress,
            track,
        } = outgoing;
        let origin = Origin::of(&hop.url)?;
        let route = Route {
            origin,
            proxy: proxy.cloned(),
            private,
        };
        let line = self.line(&route, &hop.url, progress).await?;
        progress.connection = Some(line.connection());
        let late = if page.is_some() || frame.is_some() {
            Vec::new()
        } else {
            self.hints.frame_fields(&hop.url, &self.persona, &fields)
        };
        fields.extend(late.iter().cloned());
        fields.extend(content_length(hop));
        let (authority, path) = pseudo_headers(&hop.url);
        let is_late = |field: &Field| {
            is_client_hint(field) && (hints_late || late.iter().any(|late| late.name == field.name))
        };
        let navigation = self.navigation_template(&hop.method);
        let placed = |headers| placed.among(headers, self.reloads_first());
        let (conn, lease) = match line {
            Line::Http1 { conn, lease, .. } => (conn, lease),
            Line::H2(line) => {
                let mut headers = match page {
                    Some(page) => page.h2(navigation, fields),
                    None => send_late(http1::ordered(navigation, &[], fields), is_late),
                };
                framed(&self.persona, None, (&mut headers, frame));
                let headers = placed(headers);
                track.sent(&headers);
                let hints = hint_names(&headers);
                let (writer, uploading) = hop.upload.as_ref().map(|_| twinr_h2::upload()).unzip();
                let request = Request {
                    headers,
                    upload: uploading,
                    body: hop.body.clone(),
                    weight: page.map(|page| page.kind.weight),
                    ..Request::new(hop.method.clone(), "https", authority, path)
                };
                let charge = charged.map(Charged::h2);
                let answering = line.send(request, (max_body, charge), sent);
                let response = match (&hop.upload, writer) {
                    (Some(upload), Some(writer)) => upload.beside(writer, answering).await?,
                    _ => answering.await?,
                };
                return Ok(Exchanged {
                    response: response.into(),
                    hints,
                });
            }
        };
        fields.push(Field::new("host", authority));
        let template = self.http1_template(&hop.method, &hop.url, &route.origin)?;
        let trustworthy = is_trustworthy(&hop.url);
        let mut headers = match page {
            Some(page) => page.http1(trustworthy, template, fields),
            None => send_late(http1::ordered(template, navigation, fields), is_late),
        };
        framed(&self.persona, Some(trustworthy), (&mut headers, frame));
        let headers = placed(headers);
        over_http1(hop, (&path, &headers), (conn, lease), (track, sent)).await
    }
}

/// Sends `hop` with `headers` on `conn`, which `lease` takes back once the response is read.
async fn over_http1(
    hop: &Hop,
    (path, headers): (&str, &[Field]),
    (conn, lease): (http1::Conn, Lease),
    (track, sent): (&Track, &mut Option<Instant>),
) -> Result<Exchanged, Error> {
    let upload = hop.upload.as_ref();
    if upload.is_some_and(|upload| upload.len.is_none()) {
        let reason = "a body of unknown length goes only over HTTP/2, as Chrome has it";
        return Err(Error::Conflict(reason.to_owned()));
    }
    let request = http1::encode(&hop.method, path, headers, &hop.body)?;
    track.sent(headers);
    *sent = Some(Instant::now());
    let park = Box::new(move |parked| lease.put(parked));
    let (head, body) = if let Some(body) = upload {
        body.over_http1(conn, (&request, park)).await?
    } else {
        let exchanged = conn.exchange(park, &request, hop.method == "HEAD").await;
        exchanged.map_err(Error::H1)?
    };
    let response = Answer {
        status: head.status,
        headers: head.fields(),
        body: Body::H1(body),
    };
    let hints = hint_names(headers);
    Ok(Exchanged { response, hints })
}

/// A response head and the names of the client hints its request sent.
pub(crate) struct Exchanged {
    pub(crate) response: Answer,
    pub(crate) hints: Vec<Bytes>,
}

fn hint_names(headers: &[Field]) -> Vec<Bytes> {
    let hints = headers.iter().filter(|field| is_client_hint(field));
    hints.map(|field| field.name.clone()).collect()
}

/// `:authority` and `:path` as browsers send them: the port only when it is not 443, and the path
/// with its query but never the fragment.
pub(crate) fn pseudo_headers(url: &Url) -> (String, String) {
    let authority = &url[Position::BeforeHost..Position::AfterPort];
    let path = &url[Position::BeforePath..Position::AfterQuery];
    (authority.to_owned(), path.to_owned())
}

mod line;
mod proxies;
mod templates;
mod tickets;
mod websocket;
mod wire;
pub(crate) use proxies::Proxies;
pub(crate) use tickets::TicketCache;
