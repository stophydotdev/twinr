//! [`RequestBuilder`]: a navigation sent with the persona's headers and followed through redirects.

use std::fmt;

use bytes::Bytes;
use twinr_h2::Field;
use url::Url;

use crate::error::Error;
use crate::navigation::{Hop, follow};
use crate::response::Response;
use crate::session::{Inner, Session};

/// Headers the session sets itself: `cookie` from the jar, `content-length` from the body.
const SET_BY_SESSION: [&str; 2] = ["cookie", "content-length"];

/// Headers of one HTTP/1.1 hop, which HTTP/2 cannot carry. Chrome never sends `te` on a
/// navigation, so `te: trailers` is refused too.
const CONNECTION_SPECIFIC: [&str; 5] = [
    "connection",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
    "te",
];

/// Headers meant for a proxy, which must never reach the origin.
const FOR_THE_PROXY: [&str; 2] = ["proxy-authorization", "proxy-connection"];

/// Headers that state the browser's identity, along with `sec-ch-ua*`: a request may repeat what
/// the session sends, never contradict it.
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
        }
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
    /// Every response's `set-cookie` and `accept-ch` is kept, redirects included. A `referer` or
    /// `origin` makes it a navigation from that page, a link or a form: `sec-fetch-site` and
    /// `SameSite` cookies follow from it, a form's method other than `GET` sends its `origin`,
    /// and redirects trim the `referer` by referrer policy. Without either, the user started it.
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
        let inner = &self.session.inner;
        let first = Hop {
            headers: checked(self.headers, inner)?,
            method: self.method,
            url: self.url?,
            body: self.body,
        };
        tokio::time::timeout(inner.limits.timeout, Box::pin(follow(inner, first)))
            .await
            .map_err(|_| Error::Timeout)?
    }
}

/// The request's own headers, with every one meant for a proxy dropped.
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
