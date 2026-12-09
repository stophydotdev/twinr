//! [`RequestBuilder`]: a navigation sent with the persona's headers and followed through redirects.

use std::fmt;

use bytes::Bytes;
use twinr_h2::Field;
use url::Url;

use crate::error::Error;
use crate::navigation::{Hop, Navigation, follow};
use crate::response::Response;
use crate::session::Session;

mod rules;

/// A navigation about to be sent. Build it with [`Session::get`] or [`Session::request`]. Its
/// `Debug` output names the headers set but never shows their values, nor credentials in the URL.
#[must_use = "a request does nothing until it is sent"]
pub struct RequestBuilder {
    session: Session,
    method: String,
    url: Result<Url, Error>,
    headers: Vec<Field>,
    body: Bytes,
}

impl fmt::Debug for RequestBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let url = self.url.as_ref().map(|url| {
            let mut shown = url.clone();
            shown.set_username("").ok();
            shown.set_password(None).ok();
            shown.to_string()
        });
        let headers: Vec<_> = self
            .headers
            .iter()
            .map(|field| String::from_utf8_lossy(&field.name))
            .collect();
        f.debug_struct("RequestBuilder")
            .field("session", &self.session)
            .field("method", &self.method)
            .field("url", &url)
            .field("headers", &headers)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

impl RequestBuilder {
    pub(crate) fn new(session: Session, method: &str, url: &str) -> Self {
        let url = Url::parse(url).map_err(|error| Error::InvalidUrl(format!("{url:?}: {error}")));
        Self {
            session,
            method: method.to_owned(),
            url,
            headers: Vec::new(),
            body: Bytes::new(),
        }
    }

    /// Sets a header, its name lowercased. A header the persona's template names goes in its
    /// place, replacing the default; any other goes after the template's, in the order set.
    ///
    /// `user-agent`, `accept-language`, `priority` and `sec-ch-ua*` may only repeat what the
    /// session sends. `proxy-authorization` and `proxy-connection` are dropped: they are for a
    /// proxy, and the session's proxy gets its own.
    pub fn header(mut self, name: &str, value: impl Into<Bytes>) -> Self {
        self.headers
            .push(Field::new(name.to_ascii_lowercase(), value.into()));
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
    /// Every response's `set-cookie` and `accept-ch` is kept, redirects included. A `referer` or
    /// `origin` makes it a navigation from that page, a link or a form: `sec-fetch-site` and
    /// `SameSite` cookies follow from it, a form's method other than `GET` sends its `origin`,
    /// and redirects trim the `referer` by referrer policy. Without either, it is a navigation the
    /// user started.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidUrl`] or [`Error::UnsupportedScheme`] for a URL twinr cannot fetch,
    /// [`Error::InvalidHeader`] for a header the session sets itself or a connection-specific one
    /// such as `connection`, [`Error::Conflict`] for an identity header that contradicts the
    /// persona, all before anything is dialed; [`Error::TooManyRedirects`], [`Error::Decode`] for
    /// a body that does not decode, [`Error::BodyTooLarge`], [`Error::Timeout`], and any
    /// connection error.
    pub async fn send(self) -> Result<Response, Error> {
        let Self {
            session,
            method,
            url,
            headers,
            body,
        } = self;
        let inner = session.inner();
        let headers = rules::checked(headers, &inner.settings)?;
        let first = Hop {
            method,
            url: url?,
            headers,
            body,
        };
        let (navigation, first) = Navigation::start(&inner.settings.persona, first)?;
        let timeout = inner.settings.limits.timeout;
        tokio::time::timeout(timeout, Box::pin(follow(navigation, inner, first)))
            .await
            .map_err(|_| Error::Timeout)?
    }
}
