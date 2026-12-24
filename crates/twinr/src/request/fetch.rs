use bytes::Bytes;
use serde::Serialize;
use twinr_h2::Field;
use url::Url;

use super::RequestBuilder;
use crate::error::Error;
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

    fn is_fetch(&self) -> bool {
        let sent = self.subresource.as_ref();
        sent.is_some_and(|sent| matches!(sent.kind, Kind::Fetch(_)))
    }

    fn misused(mut self, reason: &str) -> Self {
        self.body = Err(Error::Conflict(reason.to_owned()));
        self
    }
}
