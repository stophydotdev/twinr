use std::fmt;
use std::time::SystemTime;

use boring::rand::rand_bytes;
use bytes::BytesMut;
use data_encoding::BASE64;
use tokio::time::timeout;
use twinr_h2::Field;
use url::Url;

use super::WebSocket;
use super::decoder::Decoder;
use super::deflate::{Deflater, Inflater};
use super::error::WebSocketError;
use super::extended;
use super::handshake::{accept, upgraded};
use super::io::{Io, Transport};
use crate::cookies::Context;
use crate::error::Error;
use crate::http1::{encode, is_token, ordered, template};
use crate::pool::{Origin, Route};
use crate::session::{Inner, Session, pseudo_headers};
use crate::site::{Document, Relation, is_trustworthy, shown};
use crate::tab::Tab;

impl Session {
    /// A WebSocket to `url`, as a script on the page at `page` opens one with
    /// `new WebSocket(url)`. The page's origin goes out as `Origin` and decides which `SameSite`
    /// cookies do; a relative `url` is resolved against `page`. As Chrome does, it
    /// opens on the session's HTTP/2 connection to a `wss` origin when there is one whose server
    /// allows it (RFC 8441), beside other requests. Otherwise it has an HTTP/1.1 connection of its
    /// own, dialed through the session's proxy and private-address check; none is ever dialed to
    /// speak HTTP/2.
    ///
    /// ```no_run
    /// # async fn run(session: twinr::Session) -> Result<(), twinr::Error> {
    /// let live = session.websocket("wss://example.com/live", "https://example.com/");
    /// let mut socket = live.connect().await?;
    /// socket.send("hello").await?;
    /// while let Some(message) = socket.receive().await? {
    ///     println!("{message:?}");
    /// }
    /// println!("{:?}", socket.closed());
    /// # Ok(())
    /// # }
    /// ```
    pub fn websocket(&self, url: &str, page: &str) -> WebSocketBuilder {
        WebSocketBuilder {
            session: self.clone(),
            url: url.to_owned(),
            page: Opener::Url(page.to_owned()),
            protocols: Vec::new(),
        }
    }
}

impl Tab {
    /// A WebSocket to `url`, as a script on the open page opens one, resolved against that page. It
    /// does what [`Session::websocket`] does, and in a [`frame`](Self::frame) it sends and keeps
    /// the cookies of a page inside those above it, so in another site's page only `SameSite=None`
    /// ones. The socket belongs to the page open now, should the tab go on to another.
    ///
    /// Without an open page [`connect`](WebSocketBuilder::connect) fails with [`Error::NoPage`].
    ///
    /// ```no_run
    /// # async fn run(session: twinr::Session) -> Result<(), twinr::Error> {
    /// let tab = session.tab();
    /// tab.open("https://example.com/").await?;
    /// let mut socket = tab.websocket("wss://example.com/live").connect().await?;
    /// socket.send("hello").await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn websocket(&self, url: &str) -> WebSocketBuilder {
        WebSocketBuilder {
            session: self.session().clone(),
            url: url.to_owned(),
            page: Opener::Open(self.opened()),
            protocols: Vec::new(),
        }
    }
}

#[derive(Clone)]
enum Opener {
    Url(String),
    Open(Option<Document>),
}

impl Opener {
    fn document(&self) -> Result<Document, Error> {
        match self {
            Self::Url(url) => {
                let page = Url::parse(url).map_err(|error| invalid(url, &error))?;
                Ok(Document::top(page))
            }
            Self::Open(page) => page.clone().ok_or(Error::NoPage),
        }
    }
}

/// A WebSocket about to open, from [`Session::websocket`] or [`Tab::websocket`].
#[derive(Clone)]
#[must_use = "a WebSocket opens when `connect` is awaited"]
pub struct WebSocketBuilder {
    session: Session,
    url: String,
    page: Opener,
    protocols: Vec<String>,
}

impl fmt::Debug for WebSocketBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let page = self.page.document().ok();
        f.debug_struct("WebSocketBuilder")
            .field("session", &self.session)
            .field("url", &Url::parse(&self.url).ok().map(|url| shown(&url)))
            .field("page", &page.map(|page| shown(&page.url)))
            .field("protocols", &self.protocols)
            .finish()
    }
}

impl WebSocketBuilder {
    /// The subprotocols asked for, the preferred one first. The server must choose one.
    pub fn protocols(mut self, protocols: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.protocols = protocols.into_iter().map(Into::into).collect();
        self
    }

    /// Opens the WebSocket, within the session's `connect_timeout` for the connection and its
    /// `timeout` in all. A handshake an HTTP/2 connection lost or refused unanswered goes out
    /// again as Chrome sends it, over HTTP/1.1 once no such connection is left; no other is
    /// retried. Cookies the answer sets go to the jar.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidUrl`] for a URL that is not `wss`, `ws`, `https` or `http`;
    /// [`Error::Http1`] for a persona with no WebSocket capture; [`Error::PrivateAddress`] and
    /// what else dialing fails with; and [`Error::WebSocket`] when the server refuses, its answer
    /// is invalid, or a page could not have asked.
    pub async fn connect(self) -> Result<WebSocket, Error> {
        let limit = self.session.inner.limits.timeout;
        let opened = timeout(limit, Box::pin(self.open())).await;
        opened.map_err(|_| Error::Timeout)?
    }

    async fn open(self) -> Result<WebSocket, Error> {
        let inner = &self.session.inner;
        let (page, url) = self.urls()?;
        let mut key = [0; 16];
        rand_bytes(&mut key).map_err(std::io::Error::other)?;
        let key = BASE64.encode(&key);
        let fields = self.fields(&page, &url, &key)?;
        let route = Route {
            origin: Origin::of(&url)?,
            proxy: inner.proxy.clone(),
            private: false,
        };
        let (status, answer, transport, unread) =
            if let Some(mut tunnel) = extended::open(inner, &route, &url, &fields).await? {
                let answer = std::mem::take(&mut tunnel.headers);
                let (status, unread) = (tunnel.status, BytesMut::new());
                (status, answer, Transport::H2(Box::new(tunnel)), unread)
            } else {
                let (_, path) = pseudo_headers(&url);
                let request = encode("GET", &path, &fields, b"")?;
                let conn = inner.dial_http1(&route).await?;
                let (head, stream, unread) = conn.upgrade(&request).await.map_err(Error::H1)?;
                (head.status, head.fields(), Transport::Http1(stream), unread)
            };
        let within = &page.within;
        let from = (Some(within), within.relation(&url) == Relation::CrossSite);
        let jar = &self.session.jar;
        jar.remember((&url, &answer), from, SystemTime::now());
        match (status, &transport) {
            (101, Transport::Http1(_)) => upgraded(&answer, &key)?,
            (200, Transport::H2(_)) => {}
            _ => return Err(WebSocketError::Refused(status).into()),
        }
        let offered = fields.iter().any(|field| {
            let name = &field.name;
            name.eq_ignore_ascii_case(b"sec-websocket-extensions")
        });
        let accepted = accept(&answer, offered, &self.protocols)?;
        let max = inner.limits.max_body;
        let inflater = accepted.deflate.map(Inflater::new);
        Ok(WebSocket {
            io: Io::new(transport, unread, max),
            decoder: Decoder::new(max, inflater),
            deflater: accepted.deflate.map(Deflater::new),
            protocol: accepted.protocol,
            ended: false,
            closed: None,
        })
    }

    /// The page and the socket's URL, the latter as the `https` or `http` URL its cookies and
    /// trustworthiness are judged by.
    fn urls(&self) -> Result<(Document, Url), Error> {
        let page = self.page.document()?;
        let url = page.url.join(&self.url);
        let mut url = url.map_err(|error| invalid(&self.url, &error))?;
        let scheme = match url.scheme() {
            "wss" | "https" => "https",
            "ws" | "http" => "http",
            _ => return Err(invalid(&self.url, &"not a WebSocket URL")),
        };
        url.set_scheme(scheme)
            .map_err(|()| invalid(&self.url, &"not a WebSocket URL"))?;
        if page.within.check_target(&url).is_err() {
            return Err(WebSocketError::MixedContent.into());
        }
        let repeated = |protocol: &String| {
            let named = self.protocols.iter().filter(|named| *named == protocol);
            named.count() > 1
        };
        let unfit = |protocol: &&String| !is_token(protocol.as_bytes()) || repeated(protocol);
        if let Some(protocol) = self.protocols.iter().find(unfit) {
            return Err(WebSocketError::InvalidProtocol(protocol.clone()).into());
        }
        Ok((page, url))
    }

    /// The handshake's header fields in the persona's order and casing. What the template leaves
    /// open and the persona sends on every HTTP/1.1 request, such as `User-Agent`, comes from there.
    fn fields(&self, page: &Document, url: &Url, key: &str) -> Result<Vec<Field>, Error> {
        let inner: &Inner = &self.session.inner;
        let slots = template(&inner.persona.headers.websocket);
        if slots.is_empty() {
            return Err(Error::Http1 {
                origin: Origin::of(url)?.authority(),
                persona: inner.persona.name.clone(),
            });
        }
        let (authority, _) = pseudo_headers(url);
        let mut given = vec![
            Field::new("host", authority),
            Field::new("origin", page.url.origin().ascii_serialization()),
            Field::new("sec-websocket-key", key.to_owned()),
        ];
        let within = &page.within;
        let context = match within.relation(url) {
            Relation::CrossSite => Context::CrossSitePage,
            Relation::SameOrigin | Relation::SameSite => Context::SameSite,
        };
        let cookie = self
            .session
            .jar
            .header(url, (context, Some(within)), SystemTime::now());
        given.extend(cookie.map(|cookie| Field::new("cookie", cookie)));
        if !self.protocols.is_empty() {
            let protocols = self.protocols.join(", ");
            given.push(Field::new("sec-websocket-protocol", protocols));
        }
        let every_request = if is_trustworthy(url) {
            &inner.templates.http1
        } else {
            &inner.templates.http1_insecure
        };
        let open = slots.iter().filter(|(_, value)| value.is_none());
        given.extend(open.filter_map(|(name, _)| {
            let mut sent = every_request.iter();
            let (_, value) = sent.find(|(slot, _)| slot.eq_ignore_ascii_case(name))?;
            Some(Field::new(name.clone(), value.clone()?))
        }));
        Ok(ordered(&slots, &[], given))
    }
}

fn invalid(url: &str, why: &dyn fmt::Display) -> Error {
    Error::InvalidUrl(format!("{url:?}: {why}"))
}
