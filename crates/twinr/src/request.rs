use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;
use twinr_h2::Field;
use url::Url;

use crate::error::Error;
use crate::limiter::Limiter;
use crate::navigation::{Frame, Hop, Sending, follow};
use crate::proxy::Proxy;
use crate::redirect::{RedirectPolicy, Redirects, ReferrerPolicy};
use crate::response::Response;
use crate::session::Session;
use crate::settings::Settings;
use crate::subresource::Subresource;
use headers::{checked, overridden};

/// A request about to be sent: a navigation from [`Session::get`], [`Session::post`] or
/// [`Session::request`], or an open page's own from [`Tab::fetch`](crate::Tab::fetch) or
/// [`Tab::load`](crate::Tab::load). Its `Debug` output names the headers set but never shows
/// their values, nor credentials in the URL.
#[must_use = "a request does nothing until it is sent"]
pub struct RequestBuilder {
    session: Session,
    method: String,
    url: Result<Url, Error>,
    headers: Vec<Field>,
    overrides: Vec<Field>,
    body: Result<Bytes, Error>,
    subresource: Option<Subresource>,
    frame: Option<Frame>,
    limiter: Option<(Limiter, String)>,
    settings: Settings,
    redirects: Option<RedirectPolicy>,
    referrer_policy: Option<ReferrerPolicy>,
    proxy: Option<Result<Option<Arc<Proxy>>, Error>>,
    timeout: Option<Duration>,
    header_timeout: Option<Duration>,
    max_body: Option<usize>,
    body_idle_timeout: Option<Duration>,
    on_head: Option<Box<OnHead>>,
}

/// What [`RequestBuilder::on_head`] calls with each response head's status and headers.
pub(crate) type OnHead = dyn Fn(u16, &[Field]) -> ControlFlow<()> + Send + Sync;

impl RequestBuilder {
    pub(crate) fn new(session: Session, method: &str, url: &str) -> Self {
        Self {
            session,
            method: fetch::normalized(method).to_owned(),
            url: Url::parse(url).map_err(|error| Error::InvalidUrl(format!("{url:?}: {error}"))),
            headers: Vec::new(),
            overrides: Vec::new(),
            body: Ok(Bytes::new()),
            subresource: None,
            frame: None,
            limiter: None,
            settings: Settings::default(),
            redirects: None,
            referrer_policy: None,
            proxy: None,
            timeout: None,
            header_timeout: None,
            max_body: None,
            body_idle_timeout: None,
            on_head: None,
        }
    }

    /// Holds this request to `limiter`'s limit for `lane` instead of the session's.
    #[cfg(feature = "crawl")]
    pub(crate) fn limiter(mut self, bound: (Limiter, String)) -> Self {
        self.limiter = Some(bound);
        self
    }

    /// Asks in `tag`'s language, such as `de-DE`, in place of the session's
    /// [`locale`](crate::SessionBuilder::locale): the `accept-language` the persona sends,
    /// rewritten for it as the session's would be. A tag that is not a language fails
    /// [`send`](Self::send) with [`Error::InvalidLocale`].
    pub fn locale(mut self, tag: impl Into<String>) -> Self {
        self.settings.locale = Some(tag.into());
        self
    }

    /// Holds this request in `lane` of the session's [`limiter`](crate::SessionBuilder::limiter)
    /// in place of the session's lane, such as one lane per proxy exit. On a session without a
    /// limiter, [`send`](Self::send) fails with [`Error::Conflict`].
    pub fn lane(mut self, lane: impl Into<String>) -> Self {
        self.settings.lane = Some(lane.into());
        self
    }

    /// Calls `heard` with the status and headers of each response head as it arrives, before its
    /// body is read: the redirects', a restart's and the final one's. A caller racing a slow
    /// route against another can tell a route that answered from one still waiting.
    ///
    /// Returning [`ControlFlow::Break`] stops the request there, before any of that head's body is
    /// read: an HTTP/2 stream is reset with `CANCEL`, an HTTP/1.1 connection is closed, and the
    /// request fails with [`Error::Cancelled`] without a retry. The head's cookies are kept and
    /// the [`Limiter`] counts it as answered, as a browser that saw the head and aborted would.
    ///
    /// ```no_run
    /// # async fn run(session: twinr::Session) -> Result<(), twinr::Error> {
    /// use std::ops::ControlFlow;
    ///
    /// let page = session
    ///     .get("https://example.com/report")
    ///     .on_head(|_status, headers| {
    ///         let html = headers.iter().any(|field| {
    ///             field.name.eq_ignore_ascii_case(b"content-type")
    ///                 && field.value.starts_with(b"text/html")
    ///         });
    ///         if html { ControlFlow::Continue(()) } else { ControlFlow::Break(()) }
    ///     })
    ///     .send()
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn on_head(
        mut self,
        heard: impl Fn(u16, &[Field]) -> ControlFlow<()> + Send + Sync + 'static,
    ) -> Self {
        self.on_head = Some(Box::new(heard));
        self
    }

    /// Sets a header, its name lowercased. A header the persona's template names goes in its
    /// place, replacing the default; any other goes after the template's, in the order set.
    ///
    /// `user-agent`, `accept-language`, `priority` and `sec-ch-ua*` may only repeat what the
    /// session sends. `proxy-authorization` and `proxy-connection` are dropped: the session's proxy
    /// gets its own.
    pub fn header(mut self, name: &str, value: impl Into<Bytes>) -> Self {
        let name = name.to_ascii_lowercase();
        self.headers.push(Field::new(name, value.into()));
        self
    }

    /// Sets a header the persona's identity owns, `user-agent`, `accept-language`, `priority` or
    /// a `sec-ch-ua*` hint, to `value` where [`header`](Self::header) would refuse it, for a
    /// caller who forwards another client's headers. Like a header from [`header`](Self::header),
    /// it goes out on every hop in the slot the persona's template gives its name, or after the
    /// template's headers, and a client hint set here replaces the persona's value. The TLS and
    /// HTTP/2 fingerprint stay the persona's, so a value another browser sends contradicts them:
    /// a site that compares the two sees the mismatch. Any other name fails [`send`](Self::send)
    /// with [`Error::InvalidHeader`]; use [`header`](Self::header) for it.
    pub fn override_header(mut self, name: &str, value: impl Into<Bytes>) -> Self {
        let name = name.to_ascii_lowercase();
        self.overrides.push(Field::new(name, value.into()));
        self
    }

    /// Sets the body, sent with `content-length`. A `POST` or `PUT` without one sends
    /// `content-length: 0`, as Chromium's `HttpNetworkTransaction` does.
    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = self.body.and(Ok(body.into()));
        self
    }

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
        let kind = page.and_then(|sent| Some(sent.sent_by(&inner.persona)?.kind));
        let first = Hop {
            headers: overridden(checked(self.headers, inner, kind)?, overrides)?,
            method: self.method,
            url: self.url?,
            body,
        };
        let proxy = match self.proxy {
            Some(chosen) => chosen?,
            None => inner.proxy.clone(),
        };
        if proxy.is_some() && inner.direct_policy.is_some() {
            let reason = "a direct policy requires direct public connections";
            return Err(Error::Conflict(reason.to_owned()));
        }
        let timeout = self.timeout.unwrap_or(inner.limits.timeout);
        let deadline = Instant::now().checked_add(timeout);
        let sending = Sending {
            subresource: page,
            frame: self.frame.as_ref(),
            jar: &self.session.jar,
            proxy: proxy.as_ref(),
            limiter: self
                .limiter
                .as_ref()
                .or(laned.as_ref())
                .or(inner.limiter.as_ref()),
            redirects: Redirects {
                policy: self.redirects.unwrap_or(inner.redirects),
                sensitive: &inner.sensitive_headers,
            },
            referrer_policy: self.referrer_policy,
            header_timeout: self.header_timeout,
            max_body: self.max_body.unwrap_or(inner.limits.max_body),
            body_idle: (self.body_idle_timeout).unwrap_or(inner.limits.body_idle_timeout),
            on_head: self.on_head.as_deref(),
        };
        let following = Box::pin(follow(inner, first, sending, deadline));
        tokio::time::timeout(timeout, following)
            .await
            .map_err(|_| Error::Timeout)?
    }
}

mod debug;
mod fetch;
mod form;
mod headers;
mod limits;
mod routes;
