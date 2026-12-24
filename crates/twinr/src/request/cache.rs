use super::{RequestBuilder, parsed};
use crate::cache::CacheMode;

impl RequestBuilder {
    /// How this request uses the session's [`cache`](crate::SessionBuilder::cache), and which
    /// reload headers it sends with or without one.
    pub const fn cache_mode(mut self, mode: CacheMode) -> Self {
        self.cache_mode = mode;
        if let Some(sent) = &mut self.subresource {
            sent.cache_mode = mode;
        }
        self
    }

    /// Keeps the response in the part of the cache that belongs to the page at `top_level` and
    /// the frame at `frame` inside it, Chromium's `NetworkIsolationKey`: only a request from the
    /// same two sites is served it. By default both are the open page of a
    /// [`Tab`](crate::Tab)'s request and the target of a navigation, so only a request from a
    /// cross-site frame needs this. A URL that does not parse fails [`send`](Self::send) with
    /// [`Error::InvalidUrl`](crate::Error::InvalidUrl); one with an opaque origin, such as
    /// `data:`, keeps the request out of the cache.
    pub fn cache_partition(mut self, top_level: &str, frame: &str) -> Self {
        self.partition = Some(parsed(top_level).and_then(|top| Ok((top, parsed(frame)?))));
        self
    }
}
