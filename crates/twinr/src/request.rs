use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use twinr_h2::Field;
use url::Url;

use crate::cache::{CacheMode, Partition};
use crate::error::Error;
use crate::limiter::Limiter;
use crate::navigation::Frame;
use crate::proxy::Proxy;
use crate::redirect::{RedirectPolicy, ReferrerPolicy};
use crate::session::Session;
use crate::settings::Settings;
use crate::subresource::Subresource;
use crate::upload::Upload;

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
    pub(crate) upload: Option<Upload>,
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
    cache_mode: CacheMode,
    partition: Option<Result<Partition, Error>>,
}

/// What [`RequestBuilder::on_head`] calls with each response head's status and headers.
pub(crate) type OnHead = dyn Fn(u16, &[Field]) -> ControlFlow<()> + Send + Sync;

impl RequestBuilder {
    pub(crate) fn new(session: Session, method: &str, url: &str) -> Self {
        Self {
            session,
            method: normalized(method).to_owned(),
            url: parsed(url),
            headers: Vec::new(),
            overrides: Vec::new(),
            body: Ok(Bytes::new()),
            upload: None,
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
            cache_mode: CacheMode::Default,
            partition: None,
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
        self.upload = None;
        self
    }
}

fn parsed(url: &str) -> Result<Url, Error> {
    Url::parse(url).map_err(|error| Error::InvalidUrl(format!("{url:?}: {error}")))
}

mod cache;
mod debug;
mod fetch;
mod form;
mod headers;
mod limits;
mod routes;
mod send;
pub(crate) use fetch::normalized;
