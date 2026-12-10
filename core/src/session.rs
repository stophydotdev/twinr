use std::fmt;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;

use bytes::Bytes;
use tokio::net::TcpStream;
use tokio::time::Instant;
use twinr_h2::{Client, Driver, Field, Request};
use twinr_tls::{Alpn, TlsConnector, TlsStream, ffi, negotiated_alpn};
use url::{Position, Url};

use crate::address::PrivateAddresses;
use crate::builder::{Limits, SessionBuilder};
use crate::cookies::{Cookie, Jar};
use crate::error::Error;
use crate::hints::{AcceptCh, is_client_hint, send_late};
use crate::limiter::Limiter;
use crate::locale::Locale;
use crate::navigation::{Hop, Outgoing};
use crate::persona::Persona;
use crate::pool::{Checkout, Dialing, Origin, Pool};
use crate::proxy::Proxy;
use crate::request::RequestBuilder;
use wire::Wire;

/// A browser identity that sends requests: one persona for life, one HTTP/2 connection per origin,
/// one cookie jar. Clones share everything; a retry with another identity is a new session.
///
/// Requests need a tokio runtime with IO and time enabled; each connection runs as its own task,
/// and one more task closes idle connections while the session holds any.
#[derive(Clone)]
pub struct Session {
    pub(crate) inner: Arc<Inner>,
}

pub(crate) type Template = Vec<(Bytes, Option<Bytes>)>;

pub(crate) struct Inner {
    pub(crate) persona: Persona,
    pub(crate) locale: Locale,
    pub(crate) template: Template,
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
        let headers = ordered(&self.template, fields);
        let headers = send_late(headers, |field| {
            is_client_hint(field) && (hints_late || late.contains(&field.name))
        });
        let hints = headers.iter().filter(|field| is_client_hint(field));
        let hints = hints.map(|field| field.name.clone()).collect();
        let (authority, path) = pseudo_headers(&hop.url);
        let request = Request {
            headers,
            body: hop.body.clone(),
            ..Request::new(hop.method.clone(), "https", authority, path)
        };
        let response = line.send(request, self.limits.max_body, sent).await?;
        Ok(Exchanged { response, hints })
    }

    /// A connection to `origin`: the pool's, or one dialed now whose ALPS settings `url`'s
    /// origin is asked about.
    async fn line(&self, origin: &Origin, url: &Url) -> Result<Line<'_>, Error> {
        let dialing = loop {
            match self.pool.checkout(origin) {
                Checkout::Reuse(client) => return Ok(Line::Open(client)),
                Checkout::Wait(mut done) => done.changed().await.unwrap_or_default(),
                Checkout::Dial(dialing) => break dialing,
            }
        };
        let limit = self.limits.connect_timeout;
        let dialed = tokio::time::timeout(limit, Box::pin(self.dial(origin, url))).await;
        let Ok(dialed) = dialed else {
            let origin = origin.authority();
            return Err(Error::ConnectTimeout { origin });
        };
        let (client, driver) = dialed?;
        Ok(Line::Dialed(client, Box::new(driver), dialing))
    }

    async fn dial(
        &self,
        origin: &Origin,
        url: &Url,
    ) -> Result<(Client, Driver<TlsStream<Wire>>), Error> {
        let tcp = if let Some(proxy) = &self.proxy {
            self.private_addresses.check_tunnel(origin).await?;
            let agent = self.persona.navigation_header("user-agent");
            proxy.connect(origin, agent).await?
        } else {
            let addresses = self.private_addresses.dialable(origin).await?;
            TcpStream::connect(addresses.as_slice()).await?
        };
        tcp.set_nodelay(true)?;
        let tls = self
            .connector
            .connect(&origin.host, Wire::new(tcp))
            .await
            .map_err(Error::Tls)?;
        if negotiated_alpn(&tls) != Some(Alpn::H2) {
            return Err(Error::Http1 {
                origin: origin.authority(),
            });
        }
        let settings = ffi::peer_application_settings(tls.ssl());
        self.hints.connected(url, settings);
        Ok(twinr_h2::connect(tls, &self.persona.h2))
    }
}

/// A response head and the names of the client hints its request sent.
pub(crate) struct Exchanged {
    pub(crate) response: twinr_h2::Response,
    pub(crate) hints: Vec<Bytes>,
}

/// An HTTP/2 connection a request goes out on.
enum Line<'pool> {
    Open(Client),
    Dialed(Client, Box<Driver<TlsStream<Wire>>>, Dialing<'pool>),
}

impl Line<'_> {
    /// A request on a connection just dialed is queued before the connection starts, so its
    /// HEADERS go out in the first flight right after SETTINGS and `WINDOW_UPDATE`, before the
    /// ACK of the server's SETTINGS, as Chrome sends the request that was waiting for the
    /// connection.
    async fn send(
        self,
        request: Request,
        max_body: usize,
        sent: &mut Option<Instant>,
    ) -> Result<twinr_h2::Response, Error> {
        *sent = Some(Instant::now());
        let (client, driver, dialing) = match self {
            Self::Open(client) => {
                let response = client.send_buffered(request, max_body).await;
                return response.map_err(Error::H2);
            }
            Self::Dialed(client, driver, dialing) => (client, driver, dialing),
        };
        let mut response = pin!(client.send_buffered(request, max_body));
        let queued = poll_fn(|cx| Poll::Ready(response.as_mut().poll(cx))).await;
        tokio::spawn(*driver);
        dialing.open(client.clone());
        let response = match queued {
            Poll::Ready(done) => done,
            Poll::Pending => response.await,
        };
        response.map_err(Error::H2)
    }
}

/// `:authority` and `:path` as browsers send them: the port only when it is not 443, and the path
/// with its query but never the fragment.
pub(crate) fn pseudo_headers(url: &Url) -> (String, String) {
    let authority = &url[Position::BeforeHost..Position::AfterPort];
    let path = &url[Position::BeforePath..Position::AfterQuery];
    (authority.to_owned(), path.to_owned())
}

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

mod wire;
