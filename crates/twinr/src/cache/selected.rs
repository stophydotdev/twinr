use std::sync::Arc;

use bytes::Bytes;
use twinr_h2::Field;

use super::headers::listed;
use super::lookup::Asked;
use crate::proxy::Proxy;

/// What a request had that its response may depend on: the proxy it went through, its
/// `authorization`, and the headers the response's `vary` names. A response kept for one selection
/// answers another only once the server says that its `etag` still stands, as Chromium's
/// `HttpCache::Transaction` does when `vary` does not match.
#[derive(PartialEq, Eq)]
pub(super) struct Selected {
    proxy: Option<Arc<Proxy>>,
    varied: Vec<(String, Option<Bytes>)>,
    /// The response varies by everything.
    any: bool,
}

impl Selected {
    /// What `asked` had of what a response with `headers` depends on.
    pub(super) fn by(asked: &Asked<'_>, headers: &[Field]) -> Self {
        let vary = listed(headers, "vary").map(str::to_ascii_lowercase);
        let names = std::iter::once("authorization".to_owned()).chain(vary);
        let mut names: Vec<String> = names.collect();
        names.sort_unstable();
        names.dedup();
        let any = names.iter().any(|name| name == "*");
        let valued = names.into_iter().map(|name| {
            let value = asked.value(&name);
            (name, value)
        });
        Self {
            proxy: asked.proxy.cloned(),
            varied: valued.collect(),
            any,
        }
    }

    /// The selection of a response that depends on nothing.
    #[cfg(test)]
    pub(super) const fn none() -> Self {
        Self {
            proxy: None,
            varied: Vec::new(),
            any: false,
        }
    }

    /// Whether `asked` would have selected this response.
    pub(super) fn matches(&self, asked: &Asked<'_>) -> bool {
        let mut varied = self.varied.iter();
        !self.any
            && self.proxy.as_ref() == asked.proxy
            && varied.all(|(name, value)| asked.value(name) == *value)
    }

    pub(super) fn bytes(&self) -> usize {
        let bytes = |value: &Option<Bytes>| value.as_ref().map_or(0, Bytes::len);
        let varied = self.varied.iter();
        let varied = varied.map(|varied| size_of_val(varied) + varied.0.len() + bytes(&varied.1));
        varied.sum()
    }
}
