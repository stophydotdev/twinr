use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use super::headers::{checked, overridden};
use super::{OnHead, RequestBuilder};
use crate::cache::{CacheMode, Partition};
use crate::error::Error;
use crate::limiter::Limiter;
use crate::navigation::{Following, Frame, Hop, Sending, page};
use crate::network::Track;
use crate::proxy::Proxy;
use crate::redirect::{RedirectPolicy, Redirects, ReferrerPolicy};
use crate::response::{Response, ResponseStream};
use crate::session::Session;
use crate::subresource::Subresource;

/// A request checked and ready to go out, which may take `timeout`.
struct Ready {
    session: Session,
    subresource: Option<Subresource>,
    frame: Option<Frame>,
    first: Hop,
    proxy: Option<Arc<Proxy>>,
    limiter: Option<(Limiter, String)>,
    redirects: Option<RedirectPolicy>,
    referrer_policy: Option<ReferrerPolicy>,
    timeout: Duration,
    header_timeout: Option<Duration>,
    max_body: Option<usize>,
    body_idle: Option<Duration>,
    on_head: Option<Box<OnHead>>,
    cache_mode: CacheMode,
    partition: Option<Partition>,
    track: Track,
}

impl Ready {
    fn following(&self, deadline: Option<Instant>) -> Result<Following<'_>, Error> {
        let inner = &self.session.inner;
        let sending = Sending {
            subresource: self.subresource.as_ref(),
            frame: self.frame.as_ref(),
            jar: &self.session.jar,
            proxy: self.proxy.as_ref(),
            limiter: self.limiter.as_ref().or(inner.limiter.as_ref()),
            redirects: Redirects {
                policy: self.redirects.unwrap_or(inner.redirects),
                sensitive: &inner.sensitive_headers,
            },
            referrer_policy: self.referrer_policy,
            header_timeout: self.header_timeout,
            max_body: self.max_body.unwrap_or(inner.limits.max_body),
            body_idle: self.body_idle.unwrap_or(inner.limits.body_idle_timeout),
            on_head: self.on_head.as_deref(),
            cache: self.session.cache.as_ref(),
            cache_mode: self.cache_mode,
            partition: self.partition.as_ref(),
            track: &self.track,
        };
        Following::start(inner, self.first.clone(), sending, deadline)
    }
}

impl RequestBuilder {
    /// Sends the request, follows redirects, and reads, decodes and classifies the final body.
    ///
    /// Every response's `set-cookie` and `accept-ch` is kept, redirects included, and the client
    /// hints an origin asks for, by `accept-ch` or by an `ACCEPT_CH` frame in its connection's
    /// ALPS settings, go out with the persona's values; a hint the persona has no value for never
    /// does. A final response whose `critical-ch` names a hint the request lacked restarts a
    /// `GET` navigation from its first request once per origin, as Chrome does; the restart
    /// spends no retry and is listed in [`Response::attempts`]. A `referer` or
    /// `origin` makes it a navigation from that page, a link or a form: `sec-fetch-site` and
    /// `SameSite` cookies follow from it, a form's method other than `GET` sends its `origin`,
    /// and redirects trim the `referer` by referrer policy. Without either, the user started it.
    ///
    /// A try that failed in a way safe to repeat is tried again, as
    /// [`SessionBuilder::retries`](crate::SessionBuilder::retries) describes, and every try is
    /// listed in [`Response::attempts`], as is every CORS preflight. An error is what the last try met.
    ///
    /// # Errors
    ///
    /// [`Error::NoPage`] or [`Error::NoSubresources`] for a page's request without a page or the
    /// persona's capture of one, [`Error::Cors`] for an answer the page may not read, [`Error::InvalidUrl`] or [`Error::UnsupportedScheme`] for a URL twinr cannot fetch,
    /// [`Error::InvalidHeader`] for a header the session sets itself or a connection-specific one
    /// such as `connection`, [`Error::Conflict`] for an identity header that contradicts the
    /// persona, [`Error::InvalidProxy`] for a proxy URL twinr cannot use, [`Error::Conflict`] for a
    /// proxy on a session with a direct policy, all before anything is dialed;
    /// [`Error::TooManyRedirects`], [`Error::Decode`] for a body that does not decode,
    /// [`Error::BodyTooLarge`], [`Error::Timeout`], [`Error::HeaderTimeout`],
    /// [`Error::BodyIdleTimeout`], [`Error::BodyBudgetExceeded`] when the shared budget is full,
    /// [`Error::Overloaded`] when the session's limiter has no slot in time,
    /// [`Error::Cancelled`] when [`on_head`](Self::on_head) stops it, and any connection error.
    pub async fn send(self) -> Result<Response, Error> {
        let ready = self.ready()?;
        let deadline = Instant::now().checked_add(ready.timeout);
        let whole = Box::pin(async { page(ready.following(deadline)?).await });
        let sent = by(deadline, whole).await;
        ready.track.ended(sent.as_ref().map(drop).map_err(Some));
        sent
    }

    /// Sends the request as [`send`](Self::send) does, but returns at the final response's head
    /// and leaves its body to be read in chunks as it arrives: for a large download, or a response
    /// that never ends.
    ///
    /// [`timeout`](Self::timeout) covers the time to that head; the body is held only to
    /// [`body_idle_timeout`](Self::body_idle_timeout), which counts while a chunk is waited for.
    /// The body's size is limited only by a [`max_body_size`](Self::max_body_size) set on this
    /// request, not by the session's. Whatever comes after the head is never retried, and a
    /// gateway's error status is returned like any other. The place in the session's
    /// [`Limiter`](crate::Limiter) is held until the body ends or the stream is dropped.
    ///
    /// ```no_run
    /// # async fn run(session: twinr::Session) -> Result<(), twinr::Error> {
    /// let mut download = session.get("https://example.com/export.csv").stream().await?;
    /// let mut read = 0;
    /// while let Some(chunk) = download.chunk().await? {
    ///     read += chunk.len();
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// What [`send`](Self::send) fails with before a body is read.
    pub async fn stream(self) -> Result<ResponseStream, Error> {
        let ready = self.ready()?;
        let deadline = Instant::now().checked_add(ready.timeout);
        let head = async { ready.following(deadline)?.stream(ready.max_body).await };
        match by(deadline, Box::pin(head)).await {
            Ok(stream) => Ok(stream.tracked(ready.track)),
            Err(error) => {
                ready.track.ended(Err(Some(&error)));
                Err(error)
            }
        }
    }

    fn ready(self) -> Result<Ready, Error> {
        let inner = &self.session.inner;
        let mut overrides = self.overrides;
        if let Some(accept_language) = self.settings.accept_language(inner)? {
            overrides.insert(0, accept_language);
        }
        let laned = self.settings.limiter(inner)?;
        let body = self.body?;
        let page = self.subresource.as_ref();
        if let Some(sent) = page {
            sent.check(&inner.persona, (&self.method, &self.headers, &body))?;
        }
        if let Some(upload) = &self.upload {
            upload.check(&self.method, page)?;
        }
        let kind = page.and_then(|sent| Some(sent.sent_by(&inner.persona)?.kind));
        let first = Hop {
            headers: overridden(checked(self.headers, inner, kind)?, overrides)?,
            method: self.method,
            url: self.url?,
            body,
            upload: self.upload,
        };
        let proxy = match self.proxy {
            Some(chosen) => chosen?,
            None => inner.proxy.clone(),
        };
        if proxy.is_some() && inner.direct_policy.is_some() {
            let reason = "a direct policy requires direct public connections";
            return Err(Error::Conflict(reason.to_owned()));
        }
        Ok(Ready {
            first,
            proxy,
            limiter: self.limiter.or(laned),
            timeout: self.timeout.unwrap_or(inner.limits.timeout),
            track: Track::new(self.session.hooks.clone()),
            session: self.session,
            subresource: self.subresource,
            frame: self.frame,
            redirects: self.redirects,
            referrer_policy: self.referrer_policy,
            header_timeout: self.header_timeout,
            max_body: self.max_body,
            body_idle: self.body_idle_timeout,
            on_head: self.on_head,
            cache_mode: self.cache_mode,
            partition: self.partition.transpose()?,
        })
    }
}

/// `sent`, failed with [`Error::Timeout`] at `deadline`. It is the same instant the limiter gives
/// up at, so a request that never got a slot fails as [`Error::Overloaded`] and not either way.
async fn by<T>(
    deadline: Option<Instant>,
    sent: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    let Some(deadline) = deadline else {
        return sent.await;
    };
    tokio::time::timeout_at(deadline, sent)
        .await
        .map_err(|_| Error::Timeout)?
}
