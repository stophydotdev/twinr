//! The TLS connections a session has to its `https://` proxies. As in Chrome they are kept apart
//! from those to sites, so a site at a proxy's address shares neither its connection nor its
//! tickets, and one HTTP/2 connection carries the tunnels to every site.

use std::collections::HashSet;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use twinr_h2::{Client, Error as H2Error, Request, Tunnel};
use twinr_tls::{Alpn, RecordStream, negotiated_alpn};

use super::Inner;
use super::line::{H2, Opening, tune};
use super::tickets::TicketCache;
use super::wire::{Carrier, Tunneled, Wire};
use crate::builder::Limits;
use crate::error::Error;
use crate::pool::{Checkout, Dialing, Origin, Pool, Route};
use crate::proxy::{Connect, Proxy};

/// How often a tunnel is asked for while the connection it would share turns out to be gone.
const TRIES: usize = 3;
/// How many proxies are remembered to speak HTTP/1.1 before all are forgotten.
const MAX_HTTP1: usize = 1024;
const BROKEN: &str = "its HTTP/2 connection or stream failed before the tunnel opened";

/// Nothing until the first `https://` proxy is used.
#[derive(Default)]
pub(crate) struct Proxies(OnceLock<Box<Kept>>);

struct Kept {
    pool: Pool,
    tickets: TicketCache,
    /// The proxies that chose HTTP/1.1, which are dialed for each tunnel without waiting to see
    /// what another dial finds.
    http1: Mutex<HashSet<Route>>,
}

/// A connection to a proxy that can carry one more tunnel.
enum Line<'pool> {
    H2(H2<'pool>),
    Http1(RecordStream<Wire>),
}

enum Turn<'pool> {
    Shared(Client),
    First(Dialing<'pool>),
    Alone,
}

impl Proxies {
    fn kept(&self, limits: Limits) -> &Kept {
        self.0.get_or_init(|| {
            Box::new(Kept {
                pool: Pool::new(limits.max_connections, limits.idle_timeout),
                tickets: TicketCache::default(),
                http1: Mutex::default(),
            })
        })
    }
}

impl Kept {
    fn http1(&self) -> MutexGuard<'_, HashSet<Route>> {
        self.http1.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How to reach `route`'s proxy. While one tunnel dials it first the others wait, unless the
    /// proxy is known to speak HTTP/1.1.
    async fn turn(&self, route: &Route) -> Turn<'_> {
        while !self.http1().contains(route) {
            match self.pool.checkout(route) {
                Checkout::Reuse(client) => return Turn::Shared(client),
                Checkout::Dial(dialing) => return Turn::First(dialing),
                Checkout::Wait(mut dialed) => dialed.changed().await.unwrap_or_default(),
                Checkout::Http1(..) | Checkout::DialHttp1(_) => break,
            }
        }
        Turn::Alone
    }

    fn remember_http1(&self, route: &Route) {
        let mut http1 = self.http1();
        if http1.len() >= MAX_HTTP1 {
            http1.clear();
        }
        http1.insert(route.clone());
    }
}

impl Inner {
    /// Opens a tunnel to `target` through `proxy`, spoken to over TLS with its certificate
    /// checked against the session's roots. `target` is checked against the session's
    /// private-address policy meanwhile, and nothing about it is sent before it passes.
    pub(super) async fn through(
        &self,
        proxy: &Arc<Proxy>,
        target: &Origin,
        user_agent: Option<&str>,
    ) -> Result<Wire, Error> {
        let route = Route {
            origin: proxy.address().clone(),
            proxy: Some(Arc::clone(proxy)),
            private: false,
        };
        let connecting = async { Ok::<_, Error>(self.proxy_line(proxy, &route).await) };
        let checking = self.names.check_tunnel(target);
        let (checked, connected) = tokio::try_join!(checking, connecting)?;
        let asks = proxy.asks(target, checked, user_agent);
        let mut opened = self.ask(connected?, &asks).await?;
        let mut tries = 1;
        while opened.is_none() && tries < TRIES {
            let line = self.proxy_line(proxy, &route).await?;
            opened = self.ask(line, &asks).await?;
            tries += 1;
        }
        opened.ok_or(Error::ProxyFailed(BROKEN))
    }

    /// The tunnel `asks` names, or `None` when `line` was gone or took no more, so that nothing
    /// says the proxy would refuse it on another.
    async fn ask(&self, line: Option<Line<'_>>, asks: &Connect<'_>) -> Result<Option<Wire>, Error> {
        let h2 = match line {
            None => return Ok(None),
            Some(Line::Http1(stream)) => {
                let stream = Box::new(asks.http1(stream).await?);
                return Ok(Some(Wire::new(Carrier::Tls(stream))));
            }
            Some(Line::H2(h2)) => h2,
        };
        let tunnel = match self.tunnel(h2, asks.h2()).await {
            Ok(tunnel) => tunnel,
            Err(H2Error::Refused | H2Error::Closed | H2Error::Io(_) | H2Error::GoAway(_)) => {
                return Ok(None);
            }
            Err(_) => return Err(Error::ProxyFailed(BROKEN)),
        };
        if !(200..=299).contains(&tunnel.status) {
            return Err(Error::ProxyRefused(tunnel.status));
        }
        let tunnel = Box::new(Tunneled::new(tunnel));
        Ok(Some(Wire::new(Carrier::Tunnel(tunnel))))
    }

    async fn tunnel(&self, h2: H2<'_>, request: Request) -> Result<Tunnel, H2Error> {
        let sent = self.persona.headers.websocket_h2;
        let max_data = sent.map_or(NonZeroU32::MAX, |sent| sent.max_data);
        let weight = sent.map(|sent| sent.weight);
        let request = Request { weight, ..request };
        h2.start(|client| async move { client.connect_through(request, max_data).await })
            .await
    }

    /// The HTTP/2 connection `route`'s proxy has, or a connection dialed now. `None` when a proxy
    /// that had chosen HTTP/1.1 chose HTTP/2, which the next call then shares.
    async fn proxy_line(&self, proxy: &Proxy, route: &Route) -> Result<Option<Line<'_>>, Error> {
        let kept = self.proxies.kept(self.limits);
        let dialing = match kept.turn(route).await {
            Turn::Shared(client) => return Ok(Some(Line::H2(H2::Open(client)))),
            Turn::First(dialing) => Some(dialing),
            Turn::Alone => None,
        };
        let tcp = proxy.dial(&self.names).await?;
        tune(&tcp)?;
        let wire = Wire::new(Carrier::Tcp(tcp));
        let tls = self.handshake(&kept.tickets, route, wire).await;
        let tls = tls.map_err(Error::ProxyTls)?;
        let is_h2 = negotiated_alpn(&tls) == Some(Alpn::H2);
        let stream = RecordStream::new(tls);
        if !is_h2 {
            kept.remember_http1(route);
            return Ok(Some(Line::Http1(stream)));
        }
        let Some(dialing) = dialing else {
            kept.http1().remove(route);
            return Ok(None);
        };
        let (client, driver) = twinr_h2::connect(stream, &self.persona.h2);
        let opening = Opening::First(dialing);
        Ok(Some(Line::H2(H2::Dialed(
            client,
            Box::new(driver),
            opening,
        ))))
    }
}
