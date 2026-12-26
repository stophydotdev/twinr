use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};

use tokio::net::TcpStream;
use tokio::time::Instant;
use twinr_h2::{Charge, Client, Driver, Request};
use twinr_tls::{Alpn, RecordStream, TlsStream, ffi, negotiated_alpn};
use url::Url;

use super::Inner;
use super::tickets::TicketCache;
use super::wire::{Carrier, Wire};
use crate::error::Error;
use crate::http1::Conn;
use crate::pool::{Checkout, Dialing, Lease, Origin, Route};
use crate::retry::{Progress, Protocol, Step};

/// Chrome's `kTCPKeepAliveSeconds`: an idle connection is probed this often, which keeps a proxy
/// or NAT that forgets quiet flows from dropping it, and finds one that is gone.
const KEEPALIVE: Duration = Duration::from_secs(45);

/// A connection a request goes out on.
pub(super) enum Line<'pool> {
    H2(H2<'pool>),
    Http1 {
        conn: Conn,
        lease: Lease,
        reused: bool,
    },
}

impl Line<'_> {
    fn pooled(conn: Conn, lease: Lease) -> Self {
        Self::Http1 {
            conn,
            lease,
            reused: true,
        }
    }

    pub(super) const fn connection(&self) -> (Protocol, bool) {
        match self {
            Self::H2(line) => (Protocol::H2, matches!(line, H2::Open(_))),
            Self::Http1 { reused, .. } => (Protocol::Http1, *reused),
        }
    }
}

/// An HTTP/2 connection: the pool's, or one just dialed whose driver has not started.
pub(super) enum H2<'pool> {
    Open(Client),
    Dialed(Client, Box<Driver<RecordStream<Wire>>>, Opening<'pool>),
}

/// The pool's place for a connection being dialed: the origin's first, or one more HTTP/1.1 one.
pub(super) enum Opening<'pool> {
    First(Dialing<'pool>),
    Http1(Lease),
}

impl Opening<'_> {
    fn open(self, client: Client) {
        match self {
            Self::First(dialing) => dialing.open(client),
            Self::Http1(lease) => lease.open_h2(client),
        }
    }
}

/// A connection just dialed, by the protocol the server chose.
enum Dialed {
    H2(Client, Box<Driver<RecordStream<Wire>>>),
    H1(Conn),
}

impl Inner {
    /// A connection on `route`: the pool's, or one dialed now whose ALPS settings `url`'s
    /// origin is asked about. An origin that chose HTTP/1.1 gets up to six; a request past them
    /// waits for one to free.
    pub(super) async fn line(
        &self,
        route: &Route,
        url: &Url,
        progress: &mut Progress,
    ) -> Result<Line<'_>, Error> {
        let opening = loop {
            match self.pool.checkout(route) {
                Checkout::Reuse(client) => return Ok(Line::H2(H2::Open(client))),
                Checkout::Http1(conn, lease) => return Ok(Line::pooled(conn, lease)),
                Checkout::Wait(mut done) => done.changed().await.unwrap_or_default(),
                Checkout::Dial(dialing) => break Opening::First(dialing),
                Checkout::DialHttp1(lease) => break Opening::Http1(lease),
            }
        };
        let _slot = self.pool.dial_slot().await;
        let limit = self.limits.connect_timeout;
        let dialed = tokio::time::timeout(limit, Box::pin(self.dial(route, url, progress))).await;
        let Ok(dialed) = dialed else {
            let origin = route.origin.authority();
            return Err(Error::ConnectTimeout { origin });
        };
        Ok(match (dialed?, opening) {
            (Dialed::H2(client, driver), opening) => Line::H2(H2::Dialed(client, driver, opening)),
            (Dialed::H1(conn), opening) => Line::Http1 {
                conn,
                lease: match opening {
                    Opening::First(dialing) => dialing.http1(),
                    Opening::Http1(lease) => lease,
                },
                reused: false,
            },
        })
    }

    /// Dials `route`'s origin, through its proxy if it has one: plain TCP for `http`, which speaks HTTP/1.1, and TLS for `https`, which
    /// speaks what the server chose over ALPN, HTTP/1.1 when it chose none, as Chrome does, and
    /// resumes where the persona's browser would. Every
    /// path is checked against the session's [`PrivateAddresses`](crate::PrivateAddresses) here,
    /// before the protocol is chosen, so none dials an address the policy refuses.
    async fn dial(
        &self,
        route: &Route,
        url: &Url,
        progress: &mut Progress,
    ) -> Result<Dialed, Error> {
        let origin = &route.origin;
        let wire = self.wire(route, progress).await?;
        if !origin.tls {
            return Ok(Dialed::H1(Conn::new(wire)));
        }
        let tls = progress
            .time(Step::Tls, self.handshake(&self.tickets, route, wire))
            .await;
        let tls = tls.map_err(Error::Tls)?;
        let settings = ffi::peer_application_settings(tls.ssl());
        self.hints.connected(url, settings);
        if negotiated_alpn(&tls) != Some(Alpn::H2) {
            return Ok(Dialed::H1(Conn::new(tls)));
        }
        let (client, driver) = twinr_h2::connect(RecordStream::new(tls), &self.persona.h2);
        Ok(Dialed::H2(client, Box::new(driver)))
    }

    pub(super) async fn handshake(
        &self,
        tickets: &TicketCache,
        route: &Route,
        wire: Wire,
    ) -> Result<TlsStream<Wire>, twinr_tls::Error> {
        if self.persona.tls.resumption {
            let tickets = tickets.on(route, &self.connector);
            return tickets.connect(wire).await;
        }
        self.connector.connect(&route.origin.host, wire).await
    }

    async fn addresses(&self, origin: &Origin) -> Result<Vec<SocketAddr>, Error> {
        match self.direct_policy {
            Some(policy) => policy.check(origin, &self.names).await,
            None => self.names.dialable(origin).await,
        }
    }

    /// A TCP connection to `route`'s origin, or a tunnel to it through the route's proxy, once
    /// its address passes the session's private-address check.
    pub(super) async fn wire(&self, route: &Route, progress: &mut Progress) -> Result<Wire, Error> {
        let origin = &route.origin;
        let agent = self.persona.navigation_header("user-agent");
        let tcp = match &route.proxy {
            Some(proxy) if proxy.is_tls() => {
                let tunnel = Box::pin(self.through(proxy, origin, agent));
                return progress.time(Step::Connect, tunnel).await;
            }
            Some(proxy) => {
                let tunnel = proxy.connect(origin, agent, &self.names);
                progress.time(Step::Connect, tunnel).await?
            }
            None => {
                let addresses = progress.time(Step::Dns, self.addresses(origin)).await?;
                let dial = TcpStream::connect(addresses.as_slice());
                progress.time(Step::Connect, dial).await?
            }
        };
        tune(&tcp)?;
        Ok(Wire::new(Carrier::Tcp(tcp)))
    }
}

pub(super) fn tune(tcp: &TcpStream) -> std::io::Result<()> {
    tcp.set_nodelay(true)?;
    let keepalive = TcpKeepalive::new().with_time(KEEPALIVE);
    SockRef::from(tcp).set_tcp_keepalive(&keepalive.with_interval(KEEPALIVE))
}

impl H2<'_> {
    /// Has `ask` make its request. On a connection just dialed that is queued before the connection
    /// starts, so its HEADERS go out in the first flight right after SETTINGS and `WINDOW_UPDATE`,
    /// before the ACK of the server's SETTINGS, as Chrome sends the request that was waiting for
    /// the connection.
    pub(super) async fn start<T, F>(self, ask: impl FnOnce(Client) -> F) -> T
    where
        F: Future<Output = T>,
    {
        let (client, driver, opening) = match self {
            Self::Open(client) => return ask(client).await,
            Self::Dialed(client, driver, opening) => (client, driver, opening),
        };
        let mut asked = pin!(ask(client.clone()));
        let queued = poll_fn(|cx| Poll::Ready(asked.as_mut().poll(cx))).await;
        tokio::spawn(*driver);
        opening.open(client);
        match queued {
            Poll::Ready(done) => done,
            Poll::Pending => asked.await,
        }
    }

    pub(super) async fn send(
        self,
        request: Request,
        (max_body, charge): (Option<usize>, Option<Charge>),
        sent: &mut Option<Instant>,
    ) -> Result<twinr_h2::Response, Error> {
        *sent = Some(Instant::now());
        let begin = |client| async move { begin(&client, request, max_body, charge).await };
        self.start(begin).await.map_err(Error::H2)
    }
}

/// `request` on `client`, its body buffered up to `max_body`, or streamed without one, and charged
/// by `charge` if given.
async fn begin(
    client: &Client,
    request: Request,
    max_body: Option<usize>,
    charge: Option<Charge>,
) -> Result<twinr_h2::Response, twinr_h2::Error> {
    match (max_body, charge) {
        (Some(limit), Some(charge)) => client.send_charged(request, limit, charge).await,
        (Some(limit), None) => client.send_buffered(request, limit).await,
        (None, Some(charge)) => client.stream_charged(request, charge).await,
        (None, None) => client.send(request).await,
    }
}
