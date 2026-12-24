use tokio::time::timeout;

use super::Inner;
use super::wire::Wire;
use crate::error::Error;
use crate::http1::Conn;
use crate::pool::Route;
use crate::retry::Progress;

impl Inner {
    /// A new connection on `route` that offers HTTP/1.1 alone and never joins the pool, as a
    /// browser dials one for a WebSocket, within the session's connect timeout.
    pub(crate) async fn dial_http1(&self, route: &Route) -> Result<Conn, Error> {
        let _slot = self.pool.dial_slot().await;
        let limit = self.limits.connect_timeout;
        let dialed = timeout(limit, Box::pin(self.dial_alone(route))).await;
        dialed.unwrap_or_else(|_| {
            let origin = route.origin.authority();
            Err(Error::ConnectTimeout { origin })
        })
    }

    async fn dial_alone(&self, route: &Route) -> Result<Conn, Error> {
        let origin = &route.origin;
        let wire = Wire::new(self.tcp(route, &mut Progress::start()).await?);
        if !origin.tls {
            return Ok(Conn::new(wire));
        }
        let tls = self.connector.connect_http1(&origin.host, wire).await;
        Ok(Conn::new(tls.map_err(Error::Tls)?))
    }
}
