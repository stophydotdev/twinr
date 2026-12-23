use std::fmt;
use std::sync::Arc;

use crate::h2::{Field, Request};
use crate::tls::TlsConnector;
use bytes::Bytes;
use tokio::time::Instant;
use url::{Position, Url};

use crate::budget::{BodyBudget, Charged, Reservation};
use crate::builder::{Limits, SessionBuilder};
use crate::cookies::{Cookie, Jar};
use crate::error::Error;
use crate::hints::{AcceptCh, is_client_hint, send_late};
use crate::http1;
use crate::limiter::Limiter;
use crate::locale::Locale;
use crate::navigation::{Hop, Outgoing};
use crate::persona::Persona;
use crate::pool::{Origin, Pool, Route};
use crate::proxy::Proxy;
use crate::request::RequestBuilder;
use crate::resolver::Names;
use crate::response::{Answer, Body};
use crate::site::is_trustworthy;
pub(crate) use head::{Head, Heads};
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
}

pub(crate) type Template = Vec<(Bytes, Option<Bytes>)>;

pub(crate) struct Inner {
    pub(crate) persona: Persona,
    pub(crate) locale: Locale,
    pub(crate) template: Template,
    /// The persona's `navigation_post` template, empty when `POST` follows `template`.
    pub(crate) post_template: Template,
    pub(crate) http1: Template,
    pub(crate) http1_insecure: Template,
    /// The persona's `POST` templates over HTTP/1.1, each empty when `POST` follows the other.
    pub(crate) http1_post: Template,
    pub(crate) http1_insecure_post: Template,
    pub(crate) connector: Arc<TlsConnector>,
    pub(crate) proxy: Option<Arc<Proxy>>,
    pub(crate) names: Names,
    pub(crate) direct_policy: Option<crate::address::DirectPolicy>,
    pub(crate) limits: Limits,
    pub(crate) body_budget: Option<BodyBudget>,
    pub(crate) limiter: Option<(Limiter, String)>,
    pub(crate) pool: Pool,
    pub(crate) hints: AcceptCh,
    pub(crate) redirects: crate::RedirectPolicy,
    pub(crate) sensitive_headers: Vec<String>,
    pub(crate) heads: Heads,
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

    /// A session with its own empty cookie jar that shares everything else with this one: the
    /// persona, connections, proxy, resolver, limits, body budget, limiter and client hint memory.
    /// Cookies either one keeps, by `set-cookie` or [`import_cookies`](Self::import_cookies), are
    /// never sent by the other, so independent callers can share warm connections without sharing
    /// cookies.
    #[must_use]
    pub fn fork(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            jar: Arc::default(),
        }
    }

    /// A `GET` navigation to `url`.
    pub fn get(&self, url: &str) -> RequestBuilder {
        self.request("GET", url)
    }

    /// A navigation to `url` with `method`, such as `POST` for a form.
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
            max_body,
            proxy,
            charged,
            progress,
        } = outgoing;
        let origin = Origin::of(&hop.url)?;
        let route = Route {
            origin,
            proxy: proxy.cloned(),
        };
        let line = self.line(&route, &hop.url).await?;
        progress.connection = Some(line.connection());
        let framed = self.hints.frame_fields(&hop.url, &self.persona, &fields);
        let late: Vec<Bytes> = framed.iter().map(|field| field.name.clone()).collect();
        fields.extend(framed);
        if !hop.body.is_empty() || matches!(hop.method.as_str(), "POST" | "PUT") {
            fields.push(Field::new("content-length", hop.body.len().to_string()));
        }
        let (authority, path) = pseudo_headers(&hop.url);
        let is_late =
            |field: &Field| is_client_hint(field) && (hints_late || late.contains(&field.name));
        let steady = !hints_late && late.is_empty();
        let navigation = self.navigation_template(&hop.method);
        let (conn, lease) = match line {
            Line::Http1 { conn, lease, .. } => (conn, lease),
            Line::H2(line) => {
                let order = |given| send_late(http1::ordered(navigation, &[], given), is_late);
                let kind = steady.then(|| hop.method == "POST");
                let head = self.heads.get(kind, fields, order);
                let method = method_bytes(&hop.method);
                let request = Request {
                    body: hop.body.clone(),
                    ..Request::new(method, "https", authority, path)
                };
                let request = (request, Some(head.prepared.clone()));
                let charge = charged.map(Charged::h2);
                let response = line.send(request, (max_body, charge), sent).await?;
                return Ok(Exchanged {
                    response: response.into(),
                    head,
                });
            }
        };
        fields.push(Field::new("host", authority));
        let template = self.http1_template(&hop.method, &hop.url, &route.origin)?;
        let headers = send_late(http1::ordered(template, navigation, fields), is_late);
        let request = http1::encode(&hop.method, &path, &headers, &hop.body)?;
        *sent = Some(Instant::now());
        let park = Box::new(move |parked| lease.put(parked));
        let exchanged = conn.exchange(park, &request, hop.method == "HEAD").await;
        let (answered, body) = exchanged.map_err(Error::H1)?;
        let response = Answer {
            status: answered.status,
            headers: answered.fields(),
            body: Body::H1(body),
        };
        let head = Head::new(headers);
        Ok(Exchanged { response, head })
    }

    /// The HTTP/2 template a navigation by `method` follows: the persona's `POST` one when it has
    /// one, else its navigation template.
    fn navigation_template(&self, method: &str) -> &Template {
        if method == "POST" && !self.post_template.is_empty() {
            &self.post_template
        } else {
            &self.template
        }
    }

    /// The HTTP/1.1 template for a navigation by `method` to `url`: the plain `http` one unless
    /// the origin is potentially trustworthy, and its `POST` one when the persona has one.
    fn http1_template(&self, method: &str, url: &Url, origin: &Origin) -> Result<&Template, Error> {
        let (get, post) = if is_trustworthy(url) {
            (&self.http1, &self.http1_post)
        } else {
            (&self.http1_insecure, &self.http1_insecure_post)
        };
        let template = if method == "POST" && !post.is_empty() {
            post
        } else {
            get
        };
        if template.is_empty() {
            let (origin, persona) = (origin.authority(), self.persona.name.clone());
            return Err(Error::Http1 { origin, persona });
        }
        Ok(template)
    }
}

/// A response head and the head of the request it answers.
pub(crate) struct Exchanged {
    pub(crate) response: Answer,
    pub(crate) head: Arc<Head>,
}

/// `method` for a request, the common ones without a copy.
fn method_bytes(method: &str) -> Bytes {
    let common = ["GET", "POST", "HEAD"].into_iter();
    let common = common.map(str::as_bytes).map(Bytes::from_static);
    let mut named = common.filter(|common| common == method);
    named
        .next()
        .unwrap_or_else(|| Bytes::copy_from_slice(method.as_bytes()))
}

/// `:authority` and `:path` as browsers send them: the port only when it is not 443, and the path
/// with its query but never the fragment.
pub(crate) fn pseudo_headers(url: &Url) -> (String, String) {
    let authority = &url[Position::BeforeHost..Position::AfterPort];
    let path = &url[Position::BeforePath..Position::AfterQuery];
    (authority.to_owned(), path.to_owned())
}

mod head;
mod line;
mod wire;
