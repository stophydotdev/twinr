use data_encoding::BASE64;
use serde::Serialize;
use url::form_urlencoded;

use super::RequestBuilder;
use crate::error::Error;

impl RequestBuilder {
    /// Appends `pairs` to the URL's query, percent-encoded as a form encodes them, after any
    /// query the URL already has.
    pub fn query<K, V>(mut self, pairs: impl IntoIterator<Item = (K, V)>) -> Self
    where
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let mut pairs = pairs.into_iter().peekable();
        if let Ok(url) = &mut self.url
            && pairs.peek().is_some()
        {
            url.query_pairs_mut().extend_pairs(pairs);
        }
        self
    }

    /// Sends `pairs` as an `application/x-www-form-urlencoded` body, as an HTML form posts them.
    /// The `content-type` goes out unless a header sets another.
    pub fn form<K, V>(self, pairs: impl IntoIterator<Item = (K, V)>) -> Self
    where
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let encoded = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish();
        self.typed(encoded, "application/x-www-form-urlencoded")
    }

    /// Sends `value` as a JSON body with `content-type: application/json`, unless a header sets
    /// another. A value that does not serialize fails [`send`](Self::send) with
    /// [`Error::InvalidBody`].
    pub fn json<T: Serialize + ?Sized>(mut self, value: &T) -> Self {
        match serde_json::to_vec(value) {
            Ok(json) => self.typed(json, "application/json"),
            Err(error) => {
                self.invalid = Some(Error::InvalidBody(format!("JSON: {error}")));
                self
            }
        }
    }

    /// Sends `authorization: Basic` with `user` and `password`, as a browser answers a
    /// `WWW-Authenticate: Basic` challenge.
    pub fn basic_auth(self, user: &str, password: Option<&str>) -> Self {
        let pair = format!("{user}:{}", password.unwrap_or_default());
        let value = format!("Basic {}", BASE64.encode(pair.as_bytes()));
        self.header("authorization", value)
    }

    /// Sends `authorization: Bearer <token>`.
    pub fn bearer_auth(self, token: &str) -> Self {
        self.header("authorization", format!("Bearer {token}"))
    }

    fn typed(mut self, body: impl Into<bytes::Bytes>, content_type: &'static str) -> Self {
        self = self.body(body);
        self.content_type = Some(content_type);
        self
    }
}

#[cfg(test)]
mod tests;
