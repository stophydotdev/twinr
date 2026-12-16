use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;
use twinr_h2::Field;
use url::Url;

use crate::error::Error;
use crate::limiter::Limiter;
use crate::navigation::{Hop, Sending, follow};
use crate::proxy::Proxy;
use crate::response::Response;
use crate::session::{Inner, Session};

const SET_BY_SESSION: [&str; 3] = ["cookie", "content-length", "host"];

const CONNECTION_SPECIFIC: [&str; 5] = [
    "connection",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
    "te",
];

const FOR_THE_PROXY: [&str; 2] = ["proxy-authorization", "proxy-connection"];

const IDENTITY: [&str; 3] = ["user-agent", "accept-language", "priority"];

/// A navigation about to be sent, from [`Session::get`] or [`Session::request`]. Its `Debug`
/// output names the headers set but never shows their values, nor credentials in the URL.
#[must_use = "a request does nothing until it is sent"]
pub struct RequestBuilder {
    session: Session,
    method: String,
    url: Result<Url, Error>,
    headers: Vec<Field>,
    body: Bytes,
    limiter: Option<(Limiter, String)>,
    follows_redirects: bool,
    proxy: Option<Result<Option<Arc<Proxy>>, Error>>,
    timeout: Option<Duration>,
    header_timeout: Option<Duration>,
    max_body: Option<usize>,
}

impl fmt::Debug for RequestBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let url = self.url.as_ref().map(|url| {
            let mut shown = url.clone();
            shown.set_username("").ok();
            shown.set_password(None).ok();
            shown.to_string()
        });
        let headers = self
            .headers
            .iter()
            .map(|field| String::from_utf8_lossy(&field.name));
        f.debug_struct("RequestBuilder")
            .field("session", &self.session)
            .field("method", &self.method)
            .field("url", &url)
            .field("headers", &headers.collect::<Vec<_>>())
            .field("body_bytes", &self.body.len())
            .field("lane", &self.limiter.as_ref().map(|(_, lane)| lane))
            .field("follows_redirects", &self.follows_redirects)
            .field("proxy", &self.proxy)
            .field("timeout", &self.timeout)
            .field("header_timeout", &self.header_timeout)
            .field("max_body", &self.max_body)
            .finish()
    }
}

impl RequestBuilder {
    pub(crate) fn new(session: Session, method: &str, url: &str) -> Self {
        Self {
            session,
            method: method.to_owned(),
            url: Url::parse(url).map_err(|error| Error::InvalidUrl(format!("{url:?}: {error}"))),
            headers: Vec::new(),
            body: Bytes::new(),
            limiter: None,
            follows_redirects: true,
            proxy: None,
            timeout: None,
            header_timeout: None,
            max_body: None,
        }
    }

    /// Holds this request to `limiter`'s limit for `lane` instead of the session's.
    #[cfg(feature = "crawl")]
    pub(crate) fn limiter(mut self, bound: (Limiter, String)) -> Self {
        self.limiter = Some(bound);
        self
    }

    /// Whether a redirect is followed, as it is by default. With `false`, a `3xx` with a
    /// `location` is the response, its `set-cookie` and `accept-ch` kept, and nothing is sent to
    /// where it leads, so the caller can check the target before following it.
    pub const fn follow_redirects(mut self, follow: bool) -> Self {
        self.follows_redirects = follow;
        self
    }

    /// Sends this request through `url` in place of the session's proxy, in any form
    /// [`SessionBuilder::proxy`](crate::SessionBuilder::proxy) takes and with the same
    /// [`PrivateAddresses`](crate::PrivateAddresses) checks. Its connections are reused only by
    /// requests to the same origin through the same proxy with the same credentials, never by
    /// direct ones or another proxy's. A URL twinr cannot use fails [`send`](Self::send) with
    /// [`Error::InvalidProxy`].
    pub fn proxy(mut self, url: impl AsRef<str>) -> Self {
        self.proxy = Some(Proxy::parse(url.as_ref()).map(|proxy| Some(Arc::new(proxy))));
        self
    }

    /// Sends this request straight to the origin, not through the session's proxy.
    pub fn no_proxy(mut self) -> Self {
        self.proxy = Some(Ok(None));
        self
    }

    /// How long this request may take, in place of the session's
    /// [`timeout`](crate::SessionBuilder::timeout): from [`send`](Self::send) to the decoded
    /// body, every redirect, retry, wait for the session's limiter and backoff included. A slower
    /// request fails with [`Error::Timeout`]. Only this request is cut short: an HTTP/2 stream
    /// still open is reset with `CANCEL`, as Chrome cancels one, and its connection stays pooled;
    /// an HTTP/1.1 connection mid-response is closed.
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// How long each try may wait for its response head, none by default: from leaving the
    /// session's limiter, the dial included, until the status and headers arrive; the body is
    /// not covered. A try that waits longer fails the request with [`Error::HeaderTimeout`],
    /// which is never retried, and is cut short as [`timeout`](Self::timeout) describes. When
    /// the request's `timeout` ends first, it fails with [`Error::Timeout`] instead.
    pub const fn header_timeout(mut self, timeout: Duration) -> Self {
        self.header_timeout = Some(timeout);
        self
    }

    /// The most bytes this request's final body may take, as it arrives and after each content
    /// coding, in place of the session's [`max_body_size`](crate::SessionBuilder::max_body_size).
    /// A larger body fails with [`Error::BodyTooLarge`] carrying this limit, and is cut short as
    /// [`timeout`](Self::timeout) describes.
    pub const fn max_body_size(mut self, bytes: usize) -> Self {
        self.max_body = Some(bytes);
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

    /// Sets the body, sent with `content-length`. A `POST` or `PUT` without one sends
    /// `content-length: 0`, as Chromium's `HttpNetworkTransaction` does.
    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = body.into();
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
    /// listed in [`Response::attempts`]. An error is what the last try met.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidUrl`] or [`Error::UnsupportedScheme`] for a URL twinr cannot fetch,
    /// [`Error::InvalidHeader`] for a header the session sets itself or a connection-specific one
    /// such as `connection`, [`Error::Conflict`] for an identity header that contradicts the
    /// persona, [`Error::InvalidProxy`] for a proxy URL twinr cannot use, [`Error::Conflict`] for a
    /// proxy on a session with a direct policy, all before anything is dialed; [`Error::TooManyRedirects`], [`Error::Decode`] for
    /// a body that does not decode, [`Error::BodyTooLarge`], [`Error::Timeout`],
    /// [`Error::HeaderTimeout`], [`Error::BodyBudgetExceeded`] when the shared budget is full,
    /// [`Error::Overloaded`] when the session's limiter has no slot in time, and any connection
    /// error.
    pub async fn send(self) -> Result<Response, Error> {
        let inner = &self.session.inner;
        let first = Hop {
            headers: checked(self.headers, inner)?,
            method: self.method,
            url: self.url?,
            body: self.body,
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
            jar: &self.session.jar,
            proxy: proxy.as_ref(),
            limiter: self.limiter.as_ref().or(inner.limiter.as_ref()),
            follows_redirects: self.follows_redirects,
            header_timeout: self.header_timeout,
            max_body: self.max_body.unwrap_or(inner.limits.max_body),
        };
        let following = Box::pin(follow(inner, first, sending, deadline));
        tokio::time::timeout(timeout, following)
            .await
            .map_err(|_| Error::Timeout)?
    }
}

fn checked(headers: Vec<Field>, inner: &Inner) -> Result<Vec<Field>, Error> {
    let mut kept = Vec::with_capacity(headers.len());
    for field in headers {
        let name = String::from_utf8_lossy(&field.name);
        let is = |names: &[&str]| names.contains(&name.as_ref());
        if is(&SET_BY_SESSION) {
            return Err(Error::InvalidHeader(format!(
                "the session sets {name:?} itself"
            )));
        }
        if is(&CONNECTION_SPECIFIC) {
            let reason = format!("{name:?} is connection-specific, which HTTP/2 cannot carry");
            return Err(Error::InvalidHeader(reason));
        }
        let sent = || {
            let template = inner.template.iter().find(|(slot, _)| *slot == field.name);
            let default = template.and_then(|(_, value)| value.as_deref());
            default.or_else(|| inner.persona.client_hint(&field.name).map(str::as_bytes))
        };
        let identity = is(&IDENTITY) || name.starts_with("sec-ch-ua");
        if identity && sent() != Some(&field.value[..]) {
            let value = String::from_utf8_lossy(&field.value);
            let persona = &inner.persona.name;
            let reason = format!("{name}: {value:?} is not what persona {persona} sends");
            return Err(Error::Conflict(reason));
        }
        if !is(&FOR_THE_PROXY) {
            kept.push(field);
        }
    }
    Ok(kept)
}
