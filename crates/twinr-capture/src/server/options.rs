use std::sync::Arc;

use super::CaptureServer;
use crate::answers::Sockets;

impl CaptureServer {
    /// Answers every request with `accept-ch` and `critical-ch` naming each user-agent client
    /// hint, so a browser repeats its navigation, on a new connection, with the hints it has.
    #[must_use]
    pub const fn ask_client_hints(mut self) -> Self {
        self.answers.client_hints = true;
        self
    }

    /// Allows extended `CONNECT` (RFC 8441), so the page `GET /websocket` answers with opens its
    /// sockets on the HTTP/2 connection it came over, which is captured until they have closed.
    /// `GET /large` answers with one that sends a message of several DATA frames.
    #[must_use]
    pub const fn extended_connect(mut self) -> Self {
        self.answers.sockets = Sockets::ExtendedConnect;
        self
    }

    /// Offers ALPN `http/1.1` alone in place of `h2`, so the browser speaks HTTP/1.1 over TLS.
    #[must_use]
    pub fn http1(mut self) -> Self {
        Arc::make_mut(&mut self.config).alpn_protocols = vec![b"http/1.1".to_vec()];
        self
    }

    /// Records `browser`, the exact build as its `--version` prints it, in every capture.
    #[must_use]
    pub fn browser(mut self, browser: String) -> Self {
        self.browser = Some(browser);
        self
    }

    /// Answers `/` with a page that fetches from its own origin and another, then opens one that
    /// loads scripts from both, each request on a connection of its own, so the browser shows
    /// how it sends [`subresources`](crate::profile::Subresources).
    #[must_use]
    pub const fn subresources(mut self) -> Self {
        self.answers.subresources = true;
        self
    }
}
