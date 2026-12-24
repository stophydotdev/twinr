use flate2::{Decompress, FlushDecompress, Status};
use zlib_rs::{Deflate, DeflateFlush};

use super::error::WebSocketError;
use super::frame::BROKEN;

/// What ends each message's DEFLATE data and is left out of its frames (RFC 7692 section 7.2.1).
const TAIL: &[u8] = &[0, 0, 0xff, 0xff];
/// An empty message, compressed.
const EMPTY: u8 = 0;
const CHUNK: usize = 16 * 1024;
const FULL_WINDOW: u8 = 15;
/// zlib compresses with no smaller window. It never refers back further than 262 bytes less than its
/// window, so what it makes with this one also fits a window of 8 bits.
const SMALLEST_WINDOW: u8 = 9;
/// zlib's default compression level.
const LEVEL: i32 = 6;

/// The `permessage-deflate` parameters a server accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Agreed {
    /// Whether the server starts each message with an empty window.
    pub(super) server_resets: bool,
    /// Whether the client must.
    pub(super) client_resets: bool,
    /// The base-2 logarithm of the largest window the client may use.
    pub(super) client_bits: u8,
}

impl Default for Agreed {
    fn default() -> Self {
        Self {
            server_resets: false,
            client_resets: false,
            client_bits: FULL_WINDOW,
        }
    }
}

/// Compresses the messages one connection sends. The compressor exists from the first message on.
pub(super) struct Deflater {
    agreed: Agreed,
    stream: Option<Deflate>,
}

impl Deflater {
    pub(super) const fn new(agreed: Agreed) -> Self {
        Self {
            agreed,
            stream: None,
        }
    }

    /// `message` compressed, or `None` if zlib fails.
    pub(super) fn message(&mut self, message: &[u8]) -> Option<Vec<u8>> {
        if message.is_empty() {
            return Some(vec![EMPTY]);
        }
        let bits = self.agreed.client_bits.max(SMALLEST_WINDOW);
        let stream = self
            .stream
            .get_or_insert_with(|| Deflate::new(LEVEL, false, bits));
        let mut out = Vec::new();
        let mut chunk = vec![0; CHUNK.min(message.len() / 2 + 64)];
        let (mut left, mut full) = (message, true);
        while full {
            let (read, written) = (stream.total_in(), stream.total_out());
            stream
                .compress(left, &mut chunk, DeflateFlush::SyncFlush)
                .ok()?;
            let read = usize::try_from(stream.total_in() - read).ok()?;
            let written = usize::try_from(stream.total_out() - written).ok()?;
            left = left.get(read..)?;
            out.extend_from_slice(chunk.get(..written)?);
            full = written == chunk.len();
        }
        if self.agreed.client_resets {
            stream.reset();
        }
        out.ends_with(TAIL)
            .then(|| out.truncate(out.len() - TAIL.len()))?;
        Some(out)
    }
}

/// Decompresses the messages one connection receives.
pub(super) struct Inflater {
    resets: bool,
    stream: Option<Decompress>,
}

impl Inflater {
    pub(super) const fn new(agreed: Agreed) -> Self {
        Self {
            resets: agreed.server_resets,
            stream: None,
        }
    }

    /// `compressed` undone, refused as soon as it grows past `limit` bytes.
    pub(super) fn message(
        &mut self,
        compressed: &[u8],
        limit: usize,
    ) -> Result<Vec<u8>, WebSocketError> {
        let stream = self.stream.get_or_insert_with(|| Decompress::new(false));
        let mut out = Vec::new();
        for input in [compressed, TAIL] {
            inflate(stream, input, limit, &mut out)?;
        }
        if self.resets {
            stream.reset(false);
        }
        Ok(out)
    }
}

/// Inflates all of `input` onto `out`. A block marked final ends the stream but not the message
/// (RFC 7692 section 7.2.3.5), so what follows starts a new one.
fn inflate(
    stream: &mut Decompress,
    mut input: &[u8],
    limit: usize,
    out: &mut Vec<u8>,
) -> Result<(), WebSocketError> {
    loop {
        if out.len() == out.capacity() {
            out.reserve(CHUNK.min(input.len() * 4 + 64));
        }
        let (read, written) = (stream.total_in(), out.len());
        let status = stream.decompress_vec(input, out, FlushDecompress::None);
        let status = status.map_err(|_| BROKEN)?;
        let read = usize::try_from(stream.total_in() - read).map_err(|_| BROKEN)?;
        input = input.get(read..).unwrap_or_default();
        if out.len() > limit {
            return Err(WebSocketError::TooLarge { limit });
        }
        let stuck = read == 0 && out.len() == written;
        if status == Status::StreamEnd {
            stream.reset(false);
        } else if stuck && !input.is_empty() {
            return Err(BROKEN);
        }
        if input.is_empty() && out.len() < out.capacity() {
            return Ok(());
        }
    }
}
