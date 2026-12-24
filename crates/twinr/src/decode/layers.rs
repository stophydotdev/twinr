use std::io::{self, BufRead, BufReader, Chain, Cursor, ErrorKind, Read};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use flate2::Decompress;
use flate2::bufread::{MultiGzDecoder, ZlibDecoder};

use super::Coding;
use super::zstd::Zstd;
use crate::error::Error;

/// How much a layer reads ahead from the one under it.
const BUFFER: usize = 4096;

pub(super) type Layers = Box<dyn Read + Send>;

/// `source` with `codings` undone, the last one first, or `None` without any: each layer reads
/// the one under it, which may decode to at most `limit` bytes. What `source` fails with comes
/// through, so [`ErrorKind::WouldBlock`] pauses the layers and a later read goes on; any other
/// failure is an [`Error`] inside the [`io::Error`]. Once `flush` is set, a pause first hands
/// over whatever a layer still held back. A layer that ends reads the one under it to its end too,
/// as Chrome's `FilterSourceStream` does, so what is wrong there is not missed.
pub(super) fn layers(
    codings: &[Coding],
    source: impl BufRead + Send + 'static,
    (limit, flush): (usize, &Arc<AtomicBool>),
) -> Option<Layers> {
    let mut codings = codings.iter().rev();
    let mut reader = codings.next()?.undo((source, false), flush);
    for coding in codings {
        let under = Limited {
            reader,
            left: limit,
            limit,
        };
        let under = BufReader::with_capacity(BUFFER, under);
        reader = coding.undo((under, true), flush);
    }
    Some(reader)
}

impl Coding {
    const fn name(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Brotli => "br",
            Self::Zstd => "zstd",
        }
    }

    /// A layer over `source`, which is another one when `stacked`.
    fn undo<S: BufRead + Send + 'static>(
        self,
        (source, stacked): (S, bool),
        flush: &Arc<AtomicBool>,
    ) -> Layers {
        let coding = (self.name(), stacked);
        match self {
            Self::Gzip => layer(coding, MultiGzDecoder::new(source), |gzip| {
                Some(gzip.get_mut())
            }),
            Self::Deflate => layer(coding, Deflate::new(source), Deflate::under),
            Self::Brotli => layer(
                coding,
                brotli_decompressor::Decompressor::new(source, BUFFER),
                |brotli| Some(brotli.get_mut()),
            ),
            Self::Zstd => layer(coding, Zstd::new(source, Arc::clone(flush)), |zstd| {
                Some(zstd.under())
            }),
        }
    }
}

/// The layer under a decoder, once it has one.
type Under<R, S> = fn(&mut R) -> Option<&mut S>;

fn layer<R: Read + Send + 'static, S: Read + 'static>(
    (coding, stacked): (&'static str, bool),
    reader: R,
    under: Under<R, S>,
) -> Layers {
    Box::new(Layer {
        coding,
        reader,
        under,
        stacked,
        ended: false,
    })
}

/// A decoder whose failures name its coding. It is not read again once it ended: `brotli` would
/// fail over whatever follows its stream, which Chrome passes over.
struct Layer<R, S> {
    coding: &'static str,
    reader: R,
    under: Under<R, S>,
    stacked: bool,
    ended: bool,
}

impl<R: Read, S: Read> Read for Layer<R, S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.ended {
            return self.drain();
        }
        let read = self.reader.read(buf);
        let read = read.map_err(|error| blamed(self.coding, error))?;
        self.ended = read == 0 && !buf.is_empty();
        if self.ended { self.drain() } else { Ok(read) }
    }
}

impl<R, S: Read> Layer<R, S> {
    fn drain(&mut self) -> io::Result<usize> {
        let under = (self.under)(&mut self.reader).filter(|_| self.stacked);
        under.map_or(Ok(0), |under| io::copy(under, &mut io::sink()).map(|_| 0))
    }
}

/// `error` as `coding`'s own, unless a layer under it failed or it only pauses.
fn blamed(coding: &'static str, error: io::Error) -> io::Error {
    let under = error
        .get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Error>);
    if under || matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) {
        return error;
    }
    let reason = error.to_string();
    io::Error::other(Error::Decode { coding, reason })
}

struct Limited<R> {
    reader: R,
    left: usize,
    limit: usize,
}

impl<R: Read> Read for Limited<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.reader.read(buf)?;
        let limit = self.limit;
        let left = self.left.checked_sub(read);
        self.left = left.ok_or_else(|| io::Error::other(Error::BodyTooLarge { limit }))?;
        Ok(read)
    }
}

/// A `deflate` body: zlib, as the standard says, or the bare deflate some servers send, told
/// apart by its first two bytes. No bare stream starts as zlib does: its low four bits would be
/// a stored block with padding bits set.
struct Deflate<R> {
    source: Option<R>,
    head: Vec<u8>,
    inflating: Option<ZlibDecoder<Chain<Cursor<Vec<u8>>, R>>>,
}

impl<R: BufRead> Deflate<R> {
    const fn new(source: R) -> Self {
        Self {
            source: Some(source),
            head: Vec::new(),
            inflating: None,
        }
    }

    fn under(&mut self) -> Option<&mut R> {
        let inflating = self.inflating.as_mut()?;
        Some(inflating.get_mut().get_mut().1)
    }

    fn sniff(&mut self) -> io::Result<()> {
        let Some(source) = &mut self.source else {
            return Ok(());
        };
        read_head(source, &mut self.head)?;
        let inflate = Decompress::new(is_zlib(&self.head));
        let head = Cursor::new(std::mem::take(&mut self.head));
        let whole = self.source.take().map(|rest| head.chain(rest));
        self.inflating = whole.map(|whole| ZlibDecoder::new_with_decompress(whole, inflate));
        Ok(())
    }
}

/// Moves bytes from `source` to `head` until it holds two or the body ends.
fn read_head(source: &mut impl BufRead, head: &mut Vec<u8>) -> io::Result<()> {
    while head.len() < 2 {
        let Some(&next) = source.fill_buf()?.first() else {
            break;
        };
        head.push(next);
        source.consume(1);
    }
    Ok(())
}

impl<R: BufRead> Read for Deflate<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.sniff()?;
        let inflating = self.inflating.as_mut();
        inflating.map_or(Ok(0), |inflating| inflating.read(buf))
    }
}

/// Whether a stream starts with a zlib header (RFC 1950): deflate, a window up to 32 KiB and a
/// check value that makes the two bytes a multiple of 31.
fn is_zlib(head: &[u8]) -> bool {
    let &[method, flags] = head else {
        return false;
    };
    let checked = u16::from_be_bytes([method, flags]).is_multiple_of(31);
    method & 0x0f == 8 && method >> 4 <= 7 && checked
}
