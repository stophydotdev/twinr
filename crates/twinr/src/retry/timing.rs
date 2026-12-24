use std::time::Duration;

use super::Progress;

/// How long each step of a try took, all counted from the start of
/// [`Attempt::elapsed`](super::Attempt::elapsed). A try on a connection that was already open, or
/// that another request was opening, has no `dns`, `connect` or `tls`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timing {
    /// Looking up the host, however short an answer already known made it. `None` through a proxy,
    /// whose own lookup is part of `connect`.
    pub dns: Option<Span>,
    /// Opening the TCP connection, or through a proxy the whole tunnel.
    pub connect: Option<Span>,
    /// The TLS handshake; `None` for `http`.
    pub tls: Option<Span>,
    /// When the request was handed to the connection. The time from here to
    /// [`time_to_headers`](super::Attempt::time_to_headers) is the server's.
    pub sent: Option<Duration>,
}

/// When a step of a [`Timing`] started and ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Span {
    /// When it started.
    pub start: Duration,
    /// When it ended.
    pub end: Duration,
}

#[derive(Clone, Copy)]
pub(crate) enum Step {
    Dns,
    Connect,
    Tls,
}

impl Progress {
    pub(crate) async fn time<T>(&mut self, step: Step, work: impl Future<Output = T>) -> T {
        let start = self.started.elapsed();
        let done = work.await;
        let end = self.started.elapsed();
        let taken = match step {
            Step::Dns => &mut self.timing.dns,
            Step::Connect => &mut self.timing.connect,
            Step::Tls => &mut self.timing.tls,
        };
        *taken = Some(Span { start, end });
        done
    }
}
