use std::time::Duration;

use super::RequestBuilder;

impl RequestBuilder {
    /// How long this request may take, in place of the session's
    /// [`timeout`](crate::SessionBuilder::timeout): from [`send`](Self::send) to the decoded
    /// body, every redirect, retry, wait for the session's limiter and backoff included. A slower
    /// request fails with [`Error::Timeout`](crate::Error::Timeout). Only this request is cut short: an HTTP/2 stream
    /// still open is reset with `CANCEL`, as Chrome cancels one, and its connection stays pooled;
    /// an HTTP/1.1 connection mid-response is closed.
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// How long each try may wait for its response head, none by default: from leaving the
    /// session's limiter, the dial included, until the status and headers arrive; the body is
    /// not covered. A try that waits longer fails the request with [`Error::HeaderTimeout`](crate::Error::HeaderTimeout),
    /// which is never retried, and is cut short as [`timeout`](Self::timeout) describes. When
    /// the request's `timeout` ends first, it fails with [`Error::Timeout`](crate::Error::Timeout) instead.
    pub const fn header_timeout(mut self, timeout: Duration) -> Self {
        self.header_timeout = Some(timeout);
        self
    }

    /// How long this request's body may go without a byte arriving, in place of the session's
    /// [`body_idle_timeout`](crate::SessionBuilder::body_idle_timeout). A body that stalls
    /// longer fails with [`Error::BodyIdleTimeout`](crate::Error::BodyIdleTimeout), and is cut
    /// short as [`timeout`](Self::timeout) describes.
    pub const fn body_idle_timeout(mut self, timeout: Duration) -> Self {
        self.body_idle_timeout = Some(timeout);
        self
    }

    /// The most bytes this request's final body may take, as it arrives and after each content
    /// coding, in place of the session's [`max_body_size`](crate::SessionBuilder::max_body_size).
    /// A larger body fails with [`Error::BodyTooLarge`](crate::Error::BodyTooLarge) carrying this limit, and is cut short as
    /// [`timeout`](Self::timeout) describes.
    pub const fn max_body_size(mut self, bytes: usize) -> Self {
        self.max_body = Some(bytes);
        self
    }
}
