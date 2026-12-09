//! [`RequestBuilder`]: a navigation sent with the persona's headers and followed through redirects.

use bytes::Bytes;
use twinr_h2::{Field, Request};
use url::Url;

use crate::error::Error;
use crate::headers;
use crate::pool::Origin;
use crate::redirect::{self, Redirect};
use crate::response::Response;
use crate::session::{Inner, Session};

/// Headers the session sets itself: `cookie` from the jar, `content-length` from the body.
const SET_BY_SESSION: [&str; 2] = ["cookie", "content-length"];

/// A navigation about to be sent. Build it with [`Session::get`] or [`Session::request`].
#[derive(Debug)]
#[must_use = "a request does nothing until it is sent"]
pub struct RequestBuilder {
    session: Session,
    method: String,
    url: Result<Url, Error>,
    headers: Vec<Field>,
    body: Bytes,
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
    pub fn header(mut self, name: &str, value: impl Into<Bytes>) -> Self {
        self.headers
            .push(Field::new(name.to_ascii_lowercase(), value.into()));
        self
    }

    /// Sets the body, sent with `content-length`.
    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = body.into();
        self
    }

    /// Sends the request, follows redirects, and reads, decodes and classifies the final body.
    ///
    /// Every response's `set-cookie` goes into the session's jar, redirects included.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidUrl`] or [`Error::UnsupportedScheme`] for a URL twinr cannot fetch,
    /// [`Error::InvalidHeader`] for a header the session sets itself, [`Error::TooManyRedirects`],
    /// [`Error::Decode`] for a body that does not decode, and any connection error.
    pub async fn send(self) -> Result<Response, Error> {
        let Self {
            session,
            method,
            url,
            headers,
            body,
        } = self;
        if let Some(field) = headers.iter().find(|field| set_by_session(field)) {
            return Err(Error::InvalidHeader(format!(
                "the session sets {:?} itself",
                String::from_utf8_lossy(&field.name)
            )));
        }
        let first = Hop {
            method,
            url: url?,
            headers,
            body,
        };
        Box::pin(follow(session.inner(), first)).await
    }
}

fn set_by_session(field: &Field) -> bool {
    SET_BY_SESSION.iter().any(|name| field.name == *name)
}

/// One request of a navigation: the first, or one a redirect made.
struct Hop {
    method: String,
    url: Url,
    headers: Vec<Field>,
    body: Bytes,
}

/// Sends `hop` and every redirect after it, keeping each response's cookies, and returns the
/// final response with its body read.
async fn follow(inner: &Inner, mut hop: Hop) -> Result<Response, Error> {
    let mut followed = 0;
    loop {
        let mut response = Box::pin(inner.exchange(&hop)).await?;
        inner.jar.remember(&hop.url, &response.headers);
        let next = redirect::next(response.status, &response.headers, &hop.url, &hop.method)?;
        let Some(redirect) = next else {
            let raw = response.body.read_all().await.map_err(Error::H2)?;
            return Response::new(hop.url, response.status, response.headers, raw);
        };
        if followed == inner.settings.max_redirects {
            return Err(Error::TooManyRedirects(followed));
        }
        followed += 1;
        hop = redirected(hop, redirect);
    }
}

fn redirected(hop: Hop, redirect: Redirect) -> Hop {
    let mut headers = hop.headers;
    redirect.carry(&mut headers, &hop.url, &hop.method);
    let body = if redirect.drops_body {
        Bytes::new()
    } else {
        hop.body
    };
    Hop {
        method: redirect.method,
        url: redirect.url,
        headers,
        body,
    }
}

impl Inner {
    /// Sends one hop and returns its response head. A request the connection refused, which the
    /// server never processed, is sent once more on a fresh connection.
    async fn exchange(&self, hop: &Hop) -> Result<twinr_h2::Response, Error> {
        let origin = Origin::of(&hop.url)?;
        let mut fields = hop.headers.clone();
        fields.extend(
            self.jar
                .header(&hop.url)
                .map(|cookie| Field::new("cookie", cookie)),
        );
        if !hop.body.is_empty() {
            fields.push(Field::new("content-length", hop.body.len().to_string()));
        }
        let request = Request {
            method: Bytes::from(hop.method.clone()),
            scheme: Bytes::from_static(b"https"),
            authority: Bytes::from(authority(&hop.url)),
            path: Bytes::from(path(&hop.url)),
            headers: headers::ordered(&self.settings.template, &fields),
            body: hop.body.clone(),
        };
        match self.send(&origin, request.clone()).await {
            Err(Error::H2(twinr_h2::Error::Refused)) => self.send(&origin, request).await,
            sent => sent,
        }
    }
}

/// `:authority`: the host, and the port when it is not 443, as browsers send it.
fn authority(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default();
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    }
}

/// `:path`: the path and query, never the fragment.
fn path(url: &Url) -> String {
    match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use url::Url;

    use super::{authority, path};

    #[test]
    fn pseudo_headers_follow_the_url() {
        let url = Url::parse("https://Example.com:443/a%20b?q=1#frag").unwrap();
        assert_eq!(
            (authority(&url), path(&url)),
            ("example.com".to_owned(), "/a%20b?q=1".to_owned())
        );
        let v6 = Url::parse("https://[::1]:8443").unwrap();
        assert_eq!(
            (authority(&v6), path(&v6)),
            ("[::1]:8443".to_owned(), "/".to_owned())
        );
    }
}
