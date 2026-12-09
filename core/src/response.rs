//! [`Response`]: the final response of a navigation, decoded and classified.

use std::borrow::Cow;
use std::time::SystemTime;

use bytes::Bytes;
use twinr_h2::Field;
use twinr_verdict::Verdict;
use url::Url;

use crate::decode::decode;
use crate::error::Error;

/// The response a navigation ended on, after every redirect.
#[derive(Clone, Debug)]
pub struct Response {
    /// The URL that answered: the request's, or the last redirect's.
    pub url: Url,
    /// The status code.
    pub status: u16,
    /// Header fields in the order received.
    pub headers: Vec<Field>,
    /// The body with its content codings undone.
    pub body: Bytes,
    /// Whether the response is a wall, a throttle or an empty shell. It reports; what to do next
    /// is the caller's call.
    pub verdict: Verdict,
}

impl Response {
    pub(crate) fn new(
        url: Url,
        status: u16,
        headers: Vec<Field>,
        raw: Bytes,
    ) -> Result<Self, Error> {
        let codings: Vec<&str> = values(&headers, "content-encoding").collect();
        let body = decode(raw, &codings.join(","))?;
        let verdict = classify(status, &headers, &body);
        Ok(Self {
            url,
            status,
            headers,
            body,
            verdict,
        })
    }

    /// The first value of the header `name`, given in lowercase, if it is UTF-8.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .filter(|field| field.name == name)
            .find_map(|field| std::str::from_utf8(&field.value).ok())
    }

    /// The body as text, with invalid UTF-8 replaced.
    #[must_use]
    pub fn text(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.body)
    }
}

fn values<'a>(headers: &'a [Field], name: &'a str) -> impl Iterator<Item = &'a str> {
    headers
        .iter()
        .filter(move |field| field.name == name)
        .filter_map(|field| std::str::from_utf8(&field.value).ok())
}

fn classify(status: u16, headers: &[Field], body: &[u8]) -> Verdict {
    let pairs: Vec<(&str, &str)> = headers
        .iter()
        .filter_map(|field| {
            let name = std::str::from_utf8(&field.name).ok()?;
            Some((name, std::str::from_utf8(&field.value).ok()?))
        })
        .collect();
    let cookies: Vec<&str> = values(headers, "set-cookie")
        .filter_map(|cookie| cookie.split('=').next())
        .map(str::trim)
        .collect();
    let response = twinr_verdict::Response {
        status,
        headers: &pairs,
        cookies: &cookies,
        body,
    };
    twinr_verdict::classify(&response, SystemTime::now())
}
