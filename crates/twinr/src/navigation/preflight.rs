use std::time::Duration;

use super::{Following, Outgoing};
use crate::budget::Charged;
use crate::cache::{CacheMode, Placed};
use crate::error::Error;
use crate::limiter::Slot;
use crate::retry::Progress;
use crate::session::Exchanged;
use crate::subresource::{Kind, Sent};

impl Following<'_> {
    /// Asks the server's leave for the hop when it needs it and has none yet, as Chrome does ahead
    /// of its cache; `true` once an `OPTIONS` went out, whether it was answered or is to be sent
    /// again. A request that goes past the cache never uses leave given earlier.
    pub(super) async fn ask(&mut self) -> Result<bool, Error> {
        let (inner, sending, hop) = (self.inner, &self.sending, &self.hop);
        let captured = inner.persona.subresources.as_ref();
        let page = self.navigation.page.as_ref().zip(captured);
        let kept = sending.cache_mode == CacheMode::Default;
        let asked = page
            .and_then(|(page, captured)| Some((page.asks(inner, hop, kept)?, (page, captured))));
        let Some((ask, (page, captured))) = asked else {
            return Ok(false);
        };
        let preflight = ask.preflight(hop);
        let mut progress = Progress::start();
        let mut slot = Slot::take(sending.limiter, &hop.url, self.deadline).await?;
        let charged = inner.reserve_body().map(Charged::new);
        let outgoing = Outgoing {
            fields: page.preflight_fields(&preflight),
            hints_late: false,
            page: Some(Sent::new(captured, Kind::Preflight)),
            framed: None,
            private: true,
            max_body: Some(sending.max_body),
            proxy: sending.proxy,
            charged: charged.as_ref(),
            placed: Placed::new(sending.cache_mode, Vec::new()),
            progress: &mut progress,
        };
        let exchange = inner.exchange(&preflight, outgoing, &mut slot.sent);
        let answer = match headed(sending.header_timeout, exchange).await {
            Ok(exchanged) => exchanged.response,
            Err(Error::PrivateAddress { host, .. }) => {
                let via = self.via.take();
                return Err(Error::PrivateAddress { host, via });
            }
            Err(error) => {
                drop(charged);
                drop(slot);
                let retries = &mut self.retries;
                retries.after_error(&preflight, &progress, error).await?;
                return Ok(true);
            }
        };
        progress.headed();
        slot.answered(answer.status, &answer.headers);
        if let Some(page) = &mut self.navigation.page {
            page.allow(inner, &ask, (&hop.url, answer.status, &answer.headers))?;
        }
        self.retries.answered(&hop.url, &progress, answer.status);
        answer.drain(self.deadline).await;
        Ok(true)
    }
}

/// `exchange`, failed with [`Error::HeaderTimeout`] once `limit` passes without a response head.
/// Dropping it resets an HTTP/2 stream with `CANCEL` and closes an HTTP/1.1 connection.
pub(super) async fn headed(
    limit: Option<Duration>,
    exchange: impl Future<Output = Result<Exchanged, Error>>,
) -> Result<Exchanged, Error> {
    let exchange = Box::pin(exchange);
    let Some(limit) = limit else {
        return exchange.await;
    };
    tokio::time::timeout(limit, exchange)
        .await
        .map_err(|_| Error::HeaderTimeout)?
}
