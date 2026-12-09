//! [`Session`]: one persona for life, its connections and its cookies, and each request's trip
//! over the wire.

use std::fmt;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;

use bytes::Bytes;
use tokio::net::TcpStream;
use twinr_h2::{Client, Driver, Field, Request};
use twinr_tls::{Alpn, TlsConnector, TlsStream, negotiated_alpn};
use url::{Position, Url};

use crate::builder::{Limits, SessionBuilder};
use crate::cookies::{Cookie, Jar};
use crate::error::Error;
use crate::locale::Locale;
use crate::navigation::{AcceptCh, Hop};
use crate::persona::Persona;
use crate::pool::{Checkout, Origin, Pool};
use crate::proxy::Proxy;
use crate::request::RequestBuilder;

/// A browser identity that sends requests: one persona for life, one HTTP/2 connection per origin,
/// one cookie jar. Clones share everything; a retry with another identity is a new session.
///
/// Requests need a tokio runtime with IO and time enabled; each connection runs as its own task,
/// and one more task closes idle connections while the session holds any.
#[derive(Clone)]
pub struct Session {
    pub(crate) inner: Arc<Inner>,
}

/// The navigation template as sent: each header's name and default value, in order.
pub(crate) type Template = Vec<(Bytes, Option<Bytes>)>;

/// What one request got on one connection, and whether that connection was reused.
type Sent = (Result<twinr_h2::Response, Error>, bool);

pub(crate) struct Inner {
    pub(crate) persona: Persona,
    pub(crate) locale: Locale,
    pub(crate) template: Template,
    pub(crate) connector: TlsConnector,
    pub(crate) proxy: Option<Proxy>,
    pub(crate) limits: Limits,
    pub(crate) pool: Pool,
    pub(crate) jar: Jar,
    pub(crate) hints: AcceptCh,
}

impl Session {
    /// Starts a session for `persona`.
    #[must_use]
    pub fn builder(persona: Persona) -> SessionBuilder {
        SessionBuilder::new(persona)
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
    /// Sends `hop` with `fields` after the template's, and returns the response head.
    ///
    /// A request the connection refused, which the server never processed, is sent once more
    /// through the pool, as Chromium's `HttpNetworkTransaction` retries
    /// `ERR_HTTP2_SERVER_REFUSED_STREAM`; so is one on a reused connection that closed or failed
    /// before any response arrived, as Chrome resends on a reused connection that turned out dead.
    pub(crate) async fn exchange(
        &self,
        hop: &Hop,
        mut fields: Vec<Field>,
    ) -> Result<twinr_h2::Response, Error> {
        let origin = Origin::of(&hop.url)?;
        if !hop.body.is_empty() || matches!(hop.method.as_str(), "POST" | "PUT") {
            fields.push(Field::new("content-length", hop.body.len().to_string()));
        }
        let (authority, path) = pseudo_headers(&hop.url);
        let request = Request {
            headers: ordered(&self.template, fields),
            body: hop.body.clone(),
            ..Request::new(hop.method.clone(), "https", authority, path)
        };
        let (first, reused) = send(self, &origin, request.clone()).await;
        let retry = match &first {
            Err(Error::H2(twinr_h2::Error::Refused)) => true,
            Err(Error::H2(twinr_h2::Error::Closed | twinr_h2::Error::Io(_))) => reused,
            _ => false,
        };
        if retry {
            return send(self, &origin, request).await.0;
        }
        first
    }

    /// Opens TCP, through the proxy if any, then TLS, then checks that the server chose h2.
    async fn dial(&self, origin: &Origin) -> Result<(Client, Driver<TlsStream<TcpStream>>), Error> {
        let tcp = match &self.proxy {
            Some(proxy) => {
                let agent = self.persona.navigation_header("user-agent");
                proxy.connect(origin, agent).await?
            }
            None => TcpStream::connect((origin.host.as_str(), origin.port)).await?,
        };
        tcp.set_nodelay(true)?;
        let tls = self
            .connector
            .connect(&origin.host, tcp)
            .await
            .map_err(Error::Tls)?;
        if negotiated_alpn(&tls) != Some(Alpn::H2) {
            return Err(Error::Http1 {
                origin: origin.authority(),
            });
        }
        Ok(twinr_h2::connect(tls, &self.persona.h2))
    }
}

/// Sends `request` on the open connection to `origin`, or opens one for it, and tells whether the
/// connection was reused.
///
/// A request that opens a connection is queued before the connection starts, so its HEADERS go
/// out in the first flight right after SETTINGS and `WINDOW_UPDATE`, before the ACK of the
/// server's SETTINGS, as Chrome sends the request that was waiting for the connection.
async fn send(inner: &Inner, origin: &Origin, request: Request) -> Sent {
    let dialing = loop {
        match inner.pool.checkout(origin) {
            Checkout::Reuse(client) => {
                return (client.send(request).await.map_err(Error::H2), true);
            }
            Checkout::Wait(mut done) => done.changed().await.unwrap_or_default(),
            Checkout::Dial(dialing) => break dialing,
        }
    };
    let limit = inner.limits.connect_timeout;
    let (client, driver) = match tokio::time::timeout(limit, Box::pin(inner.dial(origin))).await {
        Ok(Ok(connection)) => connection,
        Ok(Err(error)) => return (Err(error), false),
        Err(_) => {
            let origin = origin.authority();
            return (Err(Error::ConnectTimeout { origin }), false);
        }
    };
    let mut response = pin!(client.send(request));
    let queued = poll_fn(|cx| Poll::Ready(response.as_mut().poll(cx))).await;
    tokio::spawn(driver);
    dialing.open(client.clone());
    let response = match queued {
        Poll::Ready(done) => done,
        Poll::Pending => response.await,
    };
    (response.map_err(Error::H2), false)
}

/// `:authority` and `:path` as browsers send them: the port only when it is not 443, and the path
/// with its query but never the fragment.
pub(crate) fn pseudo_headers(url: &Url) -> (String, String) {
    let authority = &url[Position::BeforeHost..Position::AfterPort];
    let path = &url[Position::BeforePath..Position::AfterQuery];
    (authority.to_owned(), path.to_owned())
}

/// The header fields of one request in browser order: each template header with the value `given`
/// sets for it, else its default, then every `given` header the template does not name, in order.
fn ordered(template: &[(Bytes, Option<Bytes>)], mut given: Vec<Field>) -> Vec<Field> {
    let mut fields: Vec<Field> = template
        .iter()
        .filter_map(|(name, default)| {
            let set = given.iter().find(|field| field.name == name);
            let value = set
                .map(|field| field.value.clone())
                .or_else(|| default.clone())?;
            Some(Field::new(name.clone(), value))
        })
        .collect();
    given.retain(|field| !template.iter().any(|(name, _)| *name == field.name));
    fields.append(&mut given);
    fields
}
