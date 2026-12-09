//! [`Limits`]: how long a session waits and how much it holds.

use std::time::Duration;

/// Bounds on one session's waiting and memory, set on [`SessionBuilder`](crate::SessionBuilder).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Limits {
    /// The most bytes a body may take, as it arrives and after each content coding.
    pub(crate) max_body: usize,
    /// TCP, the proxy's `CONNECT` and the TLS handshake, together.
    pub(crate) connect_timeout: Duration,
    /// One `send`: every hop, the final body and its decoding.
    pub(crate) timeout: Duration,
    /// Open connections kept for reuse.
    pub(crate) max_connections: usize,
    /// How long a connection may go unused before it is closed.
    pub(crate) idle_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_body: 64 * 1024 * 1024,
            connect_timeout: Duration::from_secs(30),
            timeout: Duration::from_secs(120),
            max_connections: 256,
            idle_timeout: Duration::from_secs(300),
        }
    }
}
