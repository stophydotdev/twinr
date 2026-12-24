use bytes::Bytes;
use serde::Serialize;
use twinr_h2::Field;
use url::Url;

use super::RequestBuilder;
use crate::error::Error;
use crate::navigation::Frame;
use crate::session::Session;
use crate::subresource::{Credentials, Kind, Subresource};

/// The methods the Fetch standard normalizes to uppercase.
const NORMALIZED: [&str; 6] = ["DELETE", "GET", "HEAD", "OPTIONS", "POST", "PUT"];

/// `method` as a browser sends it.
pub(super) fn normalized(method: &str) -> &str {
    let mut known = NORMALIZED.into_iter();
    let known = known.find(|name| name.eq_ignore_ascii_case(method));
    known.unwrap_or(method)
}

impl RequestBuilder {
    /// The request `sent` makes to `url`, already resolved against its page.
    pub(crate) fn from_page(
        session: Session,
        method: &str,
        url: Result<Url, Error>,
        sent: Subresource,
    ) -> Self {
        Self {
            url,
            subresource: Some(sent),
            ..Self::new(session, method, "")
        }
    }

    /// Sends `value` as a JSON body with `content-type: application/json`, or the `content-type`
    /// already set. Only a [`Tab::fetch`](crate::Tab::fetch) can: no form or link sends JSON, so
    /// [`send`](Self::send) fails with [`Error::Conflict`] on any other request, and with
    /// [`Error::Json`] when `value` does not serialize.
    pub fn json(mut self, value: &(impl Serialize + ?Sized)) -> Self {
        if !self.is_fetch() {
            return self.misused("only a page's fetch sends JSON: use Tab::fetch");
        }
        let json = serde_json::to_vec(value);
        self.body = json.map(Bytes::from).map_err(Error::Json);
        self.upload = None;
        if !self.headers.iter().any(|set| set.name == "content-type") {
            let kind = Field::new("content-type", "application/json");
            self.headers.push(kind);
        }
        self
    }

    /// Which cookies a [`Tab::fetch`](crate::Tab::fetch) sends and keeps, in place of
    /// [`Credentials::SameOrigin`]. On any other request [`send`](Self::send) fails with
    /// [`Error::Conflict`].
    pub fn credentials(mut self, credentials: Credentials) -> Self {
        if let Some(Subresource {
            kind: Kind::Fetch(sent),
            ..
        }) = &mut self.subresource
        {
            *sent = credentials;
            return self;
        }
        self.misused("only a page's fetch chooses its credentials: use Tab::fetch")
    }

    /// Sends a [`Tab::fetch`](crate::Tab::fetch) as `fetch()` does in `no-cors` mode: another
    /// origin is not asked for leave, and its answer is opaque, which
    /// [`Response::is_opaque`](crate::Response::is_opaque) tells. Only `GET`, `HEAD` and `POST` go
    /// out so, with no header but `accept`, `accept-language`, `content-language` and the
    /// `content-type` of a form or plain text; [`send`](Self::send) fails with
    /// [`Error::InvalidHeader`] or [`Error::Conflict`] on any other, and on any other request.
    pub fn no_cors(mut self) -> Self {
        if !self.is_fetch() {
            return self.misused("only a page's fetch has a mode: use Tab::fetch");
        }
        if let Some(sent) = &mut self.subresource {
            sent.no_cors = true;
        }
        self
    }

    /// Gives the caller what the server answered to a page's request, whole, where the page itself
    /// could not read it. The requests stay those Chrome sends, preflights included, but one is
    /// sent even when its preflight refuses it, which no browser does. [`send`](Self::send) fails
    /// with [`Error::Conflict`] on a navigation, whose answer is always whole.
    pub fn ignore_cors(mut self) -> Self {
        if let Some(sent) = &mut self.subresource {
            sent.ignore_cors = true;
            return self;
        }
        self.misused("CORS does not govern a navigation: use Tab::fetch or Tab::load")
    }

    /// Makes it the navigation of `frame`.
    pub(crate) fn framed(mut self, frame: Option<Frame>) -> Self {
        self.frame = frame;
        self
    }

    fn is_fetch(&self) -> bool {
        let sent = self.subresource.as_ref();
        sent.is_some_and(|sent| matches!(sent.kind, Kind::Fetch(_)))
    }

    fn misused(mut self, reason: &str) -> Self {
        self.body = Err(Error::Conflict(reason.to_owned()));
        self
    }
}
