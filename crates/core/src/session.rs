use std::fmt;
use std::sync::Arc;

use bytes::Bytes;
use tokio::time::Instant;
use twinr_h2::{Field, Request};
use twinr_tls::TlsConnector;
use url::{Position, Url};

use crate::address::PrivateAddresses;
use crate::builder::{Limits, SessionBuilder};
use crate::cookies::{Cookie, Jar};
use crate::error::Error;
use crate::hints::{AcceptCh, is_client_hint, send_late};
use crate::http1;
use crate::limiter::Limiter;
use crate::locale::Locale;
use crate::navigation::{Hop, Outgoing};
use crate::persona::Persona;
use crate::pool::{Origin, Pool};
use crate::proxy::Proxy;
use crate::request::RequestBuilder;
use crate::response::{Answer, Body};
use crate::site::is_trustworthy;
use line::Line;

/// A browser identity that sends requests: one persona for life, one HTTP/2 connection per origin
/// or up to six HTTP/1.1 ones, one cookie jar. Clones share everything; a retry with another
/// identity is a new session.
///
/// Requests need a tokio runtime with IO and time enabled; each HTTP/2 connection runs as its own
/// task, an HTTP/1.1 one is driven by the request on it, and one more task closes idle
/// connections while the session holds any.
#[derive(Clone)]
pub struct Session {
    pub(crate) inner: Arc<Inner>,
}

pub(crate) type Template = Vec<(Bytes, Option<Bytes>)>;

pub(crate) struct Inner {
    pub(crate) persona: Persona,
    pub(crate) locale: Locale,
    pub(crate) template: Template,
    pub(crate) http1: Template,
    pub(crate) http1_insecure: Template,
    pub(crate) connector: TlsConnector,
    pub(crate) proxy: Option<Proxy>,
    pub(crate) private_addresses: PrivateAddresses,
    pub(crate) limits: Limits,
    pub(crate) limiter: Option<(Limiter, String)>,
    pub(crate) pool: Pool,
    pub(crate) jar: Jar,
    pub(crate) hints: AcceptCh,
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

    /// A `GET` navigation to `url`.
    pub fn get(&self, url: &str) -> RequestBuilder {
        self.request("GET", url)
    }

    /// A navigation to `url` with `method`, such as `POST` for a form.
    pub fn request(&self, method: &str, url: &str) -> RequestBuilder {
        RequestBuilder::new(self.clone(), method, url)
    }

    /// A `POST` to `url`, as a form submits it.
    pub fn post(&self, url: &str) -> RequestBuilder {
        self.request("POST", url)
    }

    /// A `PUT` to `url`.
    pub fn put(&self, url: &str) -> RequestBuilder {
        self.request("PUT", url)
    }

    /// A `PATCH` to `url`.
    pub fn patch(&self, url: &str) -> RequestBuilder {
        self.request("PATCH", url)
    }

    /// A `DELETE` to `url`.
    pub fn delete(&self, url: &str) -> RequestBuilder {
        self.request("DELETE", url)
    }

    /// A `HEAD` to `url`: the response has no body.
    pub fn head(&self, url: &str) -> RequestBuilder {
        self.request("HEAD", url)
    }

    /// An `OPTIONS` to `url`.
    pub fn options(&self, url: &str) -> RequestBuilder {
        self.request("OPTIONS", url)
    }

    /// Adds cookies to the jar, such as the clearance a real browser earned past a challenge.
    /// Expired cookies are skipped.
    ///
    /// # Errors
    ///
    /// [`Error::Cookie`] if a cookie breaks the rules a `set-cookie` must pass, such as a domain
    /// that is not a host name; nothing is imported then.
    pub fn import_cookies(&self, cookies: impl IntoIterator<Item = Cookie>) -> Result<(), Error> {
        self.inner.jar.import(cookies)
    }

    /// Every unexpired cookie in the jar, session cookies included.
    #[must_use]
    pub fn export_cookies(&self) -> Vec<Cookie> {
        self.inner.jar.export()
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
    /// Sends `hop` with the outgoing fields after the template's, and returns the response head
    /// with the names of the client hints sent. A hint the connection's `ACCEPT_CH` frame adds,
    /// or every hint when they go out late, goes where [`send_late`] puts it. `sent` is when the
    /// request went out on an established connection.
    pub(crate) async fn exchange(
        &self,
        hop: &Hop,
        outgoing: Outgoing,
        sent: &mut Option<Instant>,
    ) -> Result<Exchanged, Error> {
        let Outgoing {
            mut fields,
            hints_late,
        } = outgoing;
        let origin = Origin::of(&hop.url)?;
        let line = self.line(&origin, &hop.url).await?;
        let framed = self.hints.frame_fields(&hop.url, &self.persona, &fields);
        let late: Vec<Bytes> = framed.iter().map(|field| field.name.clone()).collect();
        fields.extend(framed);
        if !hop.body.is_empty() || matches!(hop.method.as_str(), "POST" | "PUT") {
            fields.push(Field::new("content-length", hop.body.len().to_string()));
        }
        let (authority, path) = pseudo_headers(&hop.url);
        let is_late =
            |field: &Field| is_client_hint(field) && (hints_late || late.contains(&field.name));
        let (conn, lease) = match line {
            Line::Http1(conn, lease) => (conn, lease),
            Line::H2(line) => {
                let headers = send_late(ordered(&self.template, fields), is_late);
                let hints = hint_names(&headers);
                let request = Request {
                    headers,
                    body: hop.body.clone(),
                    ..Request::new(hop.method.clone(), "https", authority, path)
                };
                let response = line.send(request, self.limits.max_body, sent).await?;
                return Ok(Exchanged {
                    response: response.into(),
                    hints,
                });
            }
        };
        fields.push(Field::new("host", authority));
        let template = self.http1_template(&hop.url, &origin)?;
        let headers = send_late(http1::ordered(template, &self.template, fields), is_late);
        let request = http1::encode(&hop.method, &path, &headers, &hop.body)?;
        *sent = Some(Instant::now());
        let park = Box::new(move |parked| lease.put(parked));
        let exchanged = conn.exchange(park, &request, hop.method == "HEAD").await;
        let (head, body) = exchanged.map_err(Error::H1)?;
        let response = Answer {
            status: head.status,
            headers: head.fields(),
            body: Body::H1(body),
        };
        let hints = hint_names(&headers);
        Ok(Exchanged { response, hints })
    }

    /// The HTTP/1.1 template for `url`: the plain `http` one unless the origin is potentially
    /// trustworthy.
    fn http1_template(&self, url: &Url, origin: &Origin) -> Result<&Template, Error> {
        let template = if is_trustworthy(url) {
            &self.http1
        } else {
            &self.http1_insecure
        };
        if template.is_empty() {
            let (origin, persona) = (origin.authority(), self.persona.name.clone());
            return Err(Error::Http1 { origin, persona });
        }
        Ok(template)
    }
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

fn ordered(template: &[(Bytes, Option<Bytes>)], mut given: Vec<Field>) -> Vec<Field> {
    let mut fields = Vec::with_capacity(template.len() + given.len());
    fields.extend(template.iter().filter_map(|(name, default)| {
        let set = given.iter().find(|field| field.name == name);
        let value = set
            .map(|field| field.value.clone())
            .or_else(|| default.clone())?;
        Some(Field::new(name.clone(), value))
    }));
    given.retain(|field| !template.iter().any(|(name, _)| *name == field.name));
    fields.append(&mut given);
    fields
}

mod line;
mod wire;
