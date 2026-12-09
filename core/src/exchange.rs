//! One request on the wire: pseudo-headers from the URL, fields in the persona's order, sent on
//! the origin's connection and retried where Chrome retries.

use bytes::Bytes;
use twinr_h2::{Field, Request};
use url::Url;

use crate::error::Error;
use crate::headers;
use crate::navigation::Hop;
use crate::pool::Origin;
use crate::session::Inner;

impl Inner {
    /// Sends one hop with `fields` and returns its response head.
    ///
    /// A request the connection refused, which the server never processed, is sent once more
    /// through the pool, as Chromium's `HttpNetworkTransaction` retries
    /// `ERR_HTTP2_SERVER_REFUSED_STREAM`: on the same connection while it still takes streams,
    /// after `REFUSED_STREAM`, and on a fresh one after GOAWAY. A request on a reused connection
    /// that closed or failed before any response arrived is sent once more on a fresh one, as
    /// Chrome resends on a reused connection that turned out dead.
    pub(crate) async fn exchange(
        &self,
        hop: &Hop,
        mut fields: Vec<Field>,
    ) -> Result<twinr_h2::Response, Error> {
        let origin = Origin::of(&hop.url)?;
        if !hop.body.is_empty() || matches!(hop.method.as_str(), "POST" | "PUT") {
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
        let first = self.send(&origin, request.clone()).await;
        let refused = matches!(first.response, Err(Error::H2(twinr_h2::Error::Refused)));
        let died = matches!(
            first.response,
            Err(Error::H2(twinr_h2::Error::Closed | twinr_h2::Error::Io(_)))
        );
        if refused || (died && first.reused) {
            return self.send(&origin, request).await.response;
        }
        first.response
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
