use std::fmt;

use super::RequestBuilder;
use crate::site::shown;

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
            .chain(&self.overrides)
            .map(|field| String::from_utf8_lossy(&field.name));
        let partition = self.partition.as_ref();
        let partition = partition.map(|given| {
            let given = given.as_ref();
            given.map(|(top, frame)| (shown(top), shown(frame)))
        });
        f.debug_struct("RequestBuilder")
            .field("session", &self.session)
            .field("method", &self.method)
            .field("url", &url)
            .field("headers", &headers.collect::<Vec<_>>())
            .field("body_bytes", &self.body.as_ref().map(bytes::Bytes::len))
            .field("upload", &self.upload)
            .field("kind", &self.subresource.as_ref().map(|sent| sent.kind))
            .field("framed", &self.frame.is_some())
            .field("limiter_lane", &self.limiter.as_ref().map(|(_, lane)| lane))
            .field("settings", &self.settings)
            .field("redirects", &self.redirects)
            .field("referrer_policy", &self.referrer_policy)
            .field("proxy", &self.proxy)
            .field("timeout", &self.timeout)
            .field("header_timeout", &self.header_timeout)
            .field("body_idle_timeout", &self.body_idle_timeout)
            .field("max_body", &self.max_body)
            .field("cache_mode", &self.cache_mode)
            .field("partition", &partition)
            .field("on_head", &self.on_head.is_some())
            .finish()
    }
}
