use std::fmt;

use bytes::Bytes;
use twinr_h2::Field;
use url::Url;

use super::names;
use crate::error::Error;
use crate::http1::is_token;
use crate::request::normalized;
use crate::site::shown;

/// What [`Decision::Change`](super::Decision::Change) sends in place of what the page asked for.
/// What is not set stays as it was, so an empty one changes nothing.
///
/// The request stays what it is: a script stays a script, with its `sec-fetch-*`, `accept`,
/// priority and header order. CORS judges the request as the page made it, any preflight included,
/// and the page is shown the URL it asked for. The private-address check, cookies,
/// `sec-fetch-site` and the ban on `http://` from a page on `https` go by the [`url`](Self::url)
/// set here. A redirect is followed from that URL with the method and body set here, without the
/// headers set here, and is asked about again.
///
/// Every header may be set on every kind of request, but for these:
///
/// - `connection`, `content-length`, `cookie2`, `host`, `keep-alive`, `set-cookie`, `te`,
///   `trailer`, `transfer-encoding`, `upgrade` and `proxy-*` are refused, as Chrome's
///   `Fetch.continueRequest` does: the request fails with [`Error::InvalidHeader`], and so it does
///   for a name or value HTTP cannot carry, such as one with a line break. [`check`](Self::check)
///   tells beforehand.
/// - `sec-fetch-dest`, `sec-fetch-mode`, `sec-fetch-site`, `sec-fetch-user` and
///   `sec-fetch-storage-access` are left out, and the session's own go in their place.
///
/// To another origin than the page asked for go neither its cookies nor its `authorization`, nor a
/// header marked with [`sensitive_header`](crate::SessionBuilder::sensitive_header), even when
/// [`headers`](Self::headers) repeats them, now or after a redirect; other values set here do go.
///
/// ```no_run
/// # fn run(session: &twinr::Session) {
/// use twinr::{Changes, Decision};
///
/// let session = session.intercept(async |request| {
///     let mut url = request.url.clone();
///     url.set_path("/v2/app.js");
///     let headers = request.headers.into_iter();
///     let headers = headers.chain([twinr::Field::new("x-own", "1")]);
///     Decision::Change(Changes::new().url(url).headers(headers))
/// });
/// # }
/// ```
#[non_exhaustive]
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Changes {
    /// The URL to send it to. Its fragment is ignored.
    pub url: Option<Url>,
    /// The method. `delete`, `get`, `head`, `options`, `post` and `put` go out in uppercase.
    pub method: Option<String>,
    /// The headers in place of [`NetworkRequest::headers`](super::NetworkRequest::headers), the
    /// last of a name counting. What the browser and the cookie jar add still goes out unless it is
    /// named here: `user-agent`, `accept`, client hints and `cookie` among them. A `referer` left
    /// out stays the page's, held to its policy; one named here goes out whole, on redirects too.
    pub headers: Option<Vec<Field>>,
    /// Names of headers the browser would add that are left out, such as `origin` or `accept`.
    /// Those that Chrome always sends stay: `accept-encoding`, `accept-language`, `cookie`,
    /// `priority`, `referer`, `sec-fetch-*` and `user-agent`.
    pub without: Vec<String>,
    /// The body. It stays when only the method changes, even for a `GET`.
    pub body: Option<Bytes>,
}

/// The headers a caller cannot set, by Chromium's `IsRequestHeaderSafe`.
const REFUSED: [&str; 10] = [
    "connection",
    "content-length",
    "cookie2",
    "host",
    "keep-alive",
    "set-cookie",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

impl Changes {
    /// No change yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sends it to `url`.
    #[must_use]
    pub fn url(mut self, url: Url) -> Self {
        self.url = Some(url);
        self
    }

    /// Sends it with `method`.
    #[must_use]
    pub fn method(mut self, method: impl Into<String>) -> Self {
        self.method = Some(method.into());
        self
    }

    /// Sends it with `headers`, as [`headers`](Self#structfield.headers) says.
    #[must_use]
    pub fn headers(mut self, headers: impl IntoIterator<Item = Field>) -> Self {
        self.headers = Some(headers.into_iter().collect());
        self
    }

    /// Leaves out the browser's own header `name`, as [`without`](Self#structfield.without) says.
    #[must_use]
    pub fn without(mut self, name: impl Into<String>) -> Self {
        self.without.push(name.into());
        self
    }

    /// Sends it with `body`.
    #[must_use]
    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = Some(body.into());
        self
    }

    /// Whether these can go out, which a request changed by them checks too, before anything is
    /// sent.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedScheme`] for a URL that is not `http` or `https`, and
    /// [`Error::InvalidHeader`] for a method that is not a token or is `CONNECT`, a header a caller
    /// cannot set, and one HTTP cannot carry.
    pub fn check(&self) -> Result<(), Error> {
        if let Some(url) = &self.url
            && !matches!(url.scheme(), "http" | "https")
        {
            return Err(Error::UnsupportedScheme(url.scheme().to_owned()));
        }
        if let Some(method) = &self.method
            && (!is_token(method.as_bytes()) || method.eq_ignore_ascii_case("CONNECT"))
        {
            let reason = format!("a request cannot be sent with method {method:?}");
            return Err(Error::InvalidHeader(reason));
        }
        let mut headers = self.headers.iter().flatten();
        headers.try_for_each(carried)
    }

    /// The method that goes out where the page asked for one with `asked`.
    pub(crate) fn method_over(&self, asked: &str) -> String {
        let method = self.method.as_deref().unwrap_or(asked);
        normalized(method).to_owned()
    }
}

/// Refuses a header that is not a caller's to set, or that would split the request.
fn carried(field: &Field) -> Result<(), Error> {
    let name = String::from_utf8_lossy(&field.name).to_ascii_lowercase();
    if REFUSED.contains(&name.as_str()) || name.starts_with("proxy-") {
        let reason = format!("the session sets {name:?} itself");
        return Err(Error::InvalidHeader(reason));
    }
    let splits = field.value.iter().any(|byte| b"\r\n\0".contains(byte));
    if splits || !is_token(&field.name) {
        let reason = format!("HTTP cannot carry the header {name:?}");
        return Err(Error::InvalidHeader(reason));
    }
    Ok(())
}

impl fmt::Debug for Changes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Changes")
            .field("origin", &self.url.as_ref().map(shown))
            .field("method", &self.method)
            .field("headers", &self.headers.as_deref().map(names))
            .field("without", &self.without)
            .field("body_bytes", &self.body.as_ref().map(Bytes::len))
            .finish()
    }
}
