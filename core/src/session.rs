//! [`Session`]: one persona for life, its connections and its cookies.

use std::fmt;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;

use tokio::net::TcpStream;
use tokio::sync::watch;
use twinr_h2::{Client, Driver, Request};
use twinr_tls::{Alpn, TlsConnector, TlsStream, negotiated_alpn};

use crate::builder::SessionBuilder;
use crate::client_hints::AcceptCh;
use crate::cookies::{Cookie, Jar};
use crate::error::Error;
use crate::headers::Slot;
use crate::limits::Limits;
use crate::locale::Locale;
use crate::persona::Persona;
use crate::pool::{Checkout, Origin, Pool};
use crate::proxy::Proxy;
use crate::request::RequestBuilder;

/// A browser identity that sends requests: one persona for life, one HTTP/2 connection per origin,
/// one cookie jar. Clone it freely; clones share everything.
///
/// A retry with another identity is a new session, never a persona switch. Requests need a tokio
/// runtime with IO and time enabled; each connection runs as its own task, and one more task
/// closes idle connections while the session holds any.
#[derive(Clone)]
pub struct Session {
    inner: Arc<Inner>,
}

pub(crate) struct Settings {
    pub(crate) persona: Persona,
    pub(crate) locale: Locale,
    pub(crate) template: Vec<Slot>,
    pub(crate) connector: TlsConnector,
    pub(crate) proxy: Option<Proxy>,
    pub(crate) max_redirects: usize,
    pub(crate) limits: Limits,
}

pub(crate) struct Inner {
    pub(crate) settings: Settings,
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

    pub(crate) fn new(settings: Settings) -> Self {
        let limits = settings.limits;
        Self {
            inner: Arc::new(Inner {
                settings,
                pool: Pool::new(limits.max_connections, limits.idle_timeout),
                jar: Jar::default(),
                hints: AcceptCh::default(),
            }),
        }
    }

    pub(crate) fn inner(&self) -> &Inner {
        &self.inner
    }

    /// The persona this session holds.
    #[must_use]
    pub fn persona(&self) -> &Persona {
        &self.inner.settings.persona
    }

    /// The browser language the session presents: the persona's, or the one the builder set.
    #[must_use]
    pub fn locale(&self) -> &Locale {
        &self.inner.settings.locale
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
    ///
    /// # Errors
    ///
    /// [`Error::Cookie`] if a cookie's domain is not a host name; nothing is imported then.
    /// Expired cookies are skipped.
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
        let settings = &self.inner.settings;
        f.debug_struct("Session")
            .field("persona", &settings.persona.name)
            .field("locale", &settings.locale)
            .field("proxy", &settings.proxy)
            .finish_non_exhaustive()
    }
}

type Connection = (Client, Driver<TlsStream<TcpStream>>);

/// What one request got on one connection, and whether that connection was reused.
pub(crate) struct Sent {
    pub(crate) response: Result<twinr_h2::Response, Error>,
    pub(crate) reused: bool,
}

impl Inner {
    /// Sends `request` on the open connection to `origin`, or opens one for it.
    ///
    /// A request that opens a connection is queued before the connection starts, so its HEADERS
    /// go out in the first flight right after SETTINGS and `WINDOW_UPDATE`, before the ACK of the
    /// server's SETTINGS, as Chrome sends the request that was waiting for the connection.
    pub(crate) async fn send(&self, origin: &Origin, request: Request) -> Sent {
        let dialing = loop {
            match self.pool.checkout(origin) {
                Checkout::Reuse(client) => return reuse(&client, request).await,
                Checkout::Wait(done) => dialed(done).await,
                Checkout::Dial(dialing) => break dialing,
            }
        };
        let limit = self.settings.limits.connect_timeout;
        let dial = tokio::time::timeout(limit, Box::pin(self.dial(origin)))
            .await
            .unwrap_or_else(|_| {
                Err(Error::ConnectTimeout {
                    origin: origin.authority(),
                })
            });
        let (client, driver) = match dial {
            Ok(connection) => connection,
            Err(error) => {
                return Sent {
                    response: Err(error),
                    reused: false,
                };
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
        Sent {
            response: response.map_err(Error::H2),
            reused: false,
        }
    }

    /// Opens TCP, through the proxy if any, then TLS, then checks that the server chose h2.
    async fn dial(&self, origin: &Origin) -> Result<Connection, Error> {
        let settings = &self.settings;
        let tcp = match &settings.proxy {
            Some(proxy) => {
                let agent = settings.persona.navigation_header("user-agent");
                proxy.connect(origin, agent).await?
            }
            None => TcpStream::connect((origin.host.as_str(), origin.port)).await?,
        };
        tcp.set_nodelay(true)?;
        let tls = settings
            .connector
            .connect(&origin.host, tcp)
            .await
            .map_err(Error::Tls)?;
        if negotiated_alpn(&tls) != Some(Alpn::H2) {
            return Err(Error::Http1 {
                origin: origin.authority(),
            });
        }
        Ok(twinr_h2::connect(tls, &settings.persona.h2))
    }
}

async fn reuse(client: &Client, request: Request) -> Sent {
    Sent {
        response: client.send(request).await.map_err(Error::H2),
        reused: true,
    }
}

/// Waits until the request dialing an origin is done, whether it opened a connection or not.
async fn dialed(mut done: watch::Receiver<()>) {
    done.changed().await.ok();
}
