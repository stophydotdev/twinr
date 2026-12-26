use std::time::Duration;

use bytes::Bytes;

use super::{Following, Outgoing};
use crate::budget::Charged;
use crate::cache::{CacheMode, Placed};
use crate::error::Error;
use crate::limiter::Slot;
use crate::network::{RequestKind, Track};
use crate::retry::Progress;
use crate::session::Exchanged;
use crate::subresource::{Kind, Sent};

impl Following<'_> {
    /// Asks the server's leave for the hop when it needs it and has none yet, as Chrome does ahead
    /// of its cache; `true` once an `OPTIONS` went out, whether it was answered or is to be sent
    /// again. A request that goes past the cache never uses leave given earlier.
    pub(super) async fn ask(&mut self) -> Result<bool, Error> {
        let (inner, sending, hop) = (self.inner, &self.sending, &self.hop);
        let (Some(page), Some(captured)) = (
            self.navigation.page.as_ref(),
            inner.persona.subresources.as_ref(),
        ) else {
            return Ok(false);
        };
        let kept = matches!(
            sending.cache_mode,
            CacheMode::Default | CacheMode::ForceCache
        );
        let Some(ask) = page.asks(inner, hop, kept) else {
            return Ok(false);
        };
        let preflight = ask.preflight(hop);
        let track = Track::new(sending.track.hooks.clone());
        if track.hears() {
            let mut request = self.request(&track, RequestKind::Preflight);
            (request.method, request.headers) = (preflight.method.clone(), Vec::new());
            request.body = Bytes::new();
            track.started(&request);
        }
        let mut progress = Progress::start();
        let mut slot = Slot::take(sending.limiter, &hop.url, self.deadline)
            .await
            .inspect_err(|error| track.ended(Err(Some(error))))?;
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
            track: &track,
            reshaped: None,
        };
        let exchange = inner.exchange(&preflight, outgoing, &mut slot.sent);
        let answer = match headed(sending.header_timeout, exchange).await {
            Ok(exchanged) => exchanged.response,
            Err(Error::PrivateAddress { host, .. }) => {
                let via = self.via.take();
                let error = Error::PrivateAddress { host, via };
                track.ended(Err(Some(&error)));
                return Err(error);
            }
            Err(error) => {
                track.ended(Err(Some(&error)));
                drop(charged);
                drop(slot);
                let retries = &mut self.retries;
                retries.after_error(&preflight, &progress, error).await?;
                return Ok(true);
            }
        };
        progress.headed(slot.sent);
        track.answered(
            &preflight.url,
            &progress,
            (answer.status, &answer.headers, None),
        );
        track.ended(Ok(()));
        slot.answered(answer.status, &answer.headers);
        if let Some(asking) = &mut self.navigation.page {
            asking.allow(inner, &ask, (&hop.url, answer.status, &answer.headers))?;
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
