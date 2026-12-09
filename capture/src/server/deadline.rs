//! A socket that stops reading at a deadline.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// A socket whose reads all end by one deadline, however slowly the peer sends. A timeout on each
/// read cannot do that: a peer that sends a byte before every timeout never trips it.
pub(super) struct Deadline {
    socket: TcpStream,
    ends: Instant,
}

impl Deadline {
    pub(super) fn new(socket: TcpStream, limit: Duration) -> Self {
        Self {
            socket,
            ends: Instant::now() + limit,
        }
    }

    /// Moves the deadline to `limit` from now.
    pub(super) fn restart(&mut self, limit: Duration) {
        self.ends = Instant::now() + limit;
    }
}

impl Read for Deadline {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let left = self.ends.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.socket.set_read_timeout(Some(left))?;
        self.socket.read(buffer)
    }
}

impl Write for Deadline {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}
