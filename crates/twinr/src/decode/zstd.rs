use std::fmt::Display;
use std::hash::Hasher;
use std::io::{self, BufRead, ErrorKind, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

use bytes::{Buf, Bytes};
use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};
use twox_hash::XxHash64;

/// The largest window decoded: 8 MiB, the most RFC 9659 lets an HTTP encoder use and,
/// inferred from Chromium's `ZstdSourceStream`, the most Chrome accepts. It bounds the memory one
/// frame header can ask for.
const MAX_WINDOW: u64 = 8 * 1024 * 1024;

/// The most bytes one block holds or decodes to (RFC 8878 section 3.1.1.2.4).
const MAX_BLOCK: usize = 128 * 1024;

const MAGIC: u32 = 0xFD2F_B528;
/// The first of the sixteen magic numbers a skippable frame may start with.
const SKIPPABLE: u32 = 0x184D_2A50;

/// An empty last block, and a checksum for a frame that has one, which the decoder reads but does
/// not compare.
const LAST_BLOCK: &[u8] = &[1, 0, 0, 0, 0, 0, 0];

/// A zstd body: frames back to back, and skippable ones among them. `ruzstd` cannot resume
/// inside a block, so each header and block is gathered whole before it is decoded.
///
/// It also keeps a window of decoded bytes back until the frame ends, for later blocks to copy
/// from, which would hold a live stream's messages back too. So a flush ends the frame early,
/// takes everything, and gives the window back as stored blocks.
pub(super) struct Zstd<R> {
    source: R,
    flush: Arc<AtomicBool>,
    decoder: FrameDecoder,
    part: Vec<u8>,
    next: Next,
    /// The hash of what the frame gave out so far, when it carries a checksum.
    hash: Option<XxHash64>,
    /// The checksum of the frame that ended, until everything it held was given out.
    checksum: Option<u32>,
    /// The bytes the frame still owes of the size it declares, when it declares one.
    owed: Option<u64>,
    window: usize,
    /// Decoded bytes wait in the decoder.
    behind: bool,
    /// How many bytes at the front of the decoder's were handed over by a flush, once one ran.
    flushed: Option<usize>,
    ready: Bytes,
}

#[derive(Clone, Copy)]
enum Next {
    Frame,
    Skip(u32),
    Block,
}

impl<R: BufRead> Zstd<R> {
    pub(super) fn new(source: R, flush: Arc<AtomicBool>) -> Self {
        let mut decoder = FrameDecoder::new();
        decoder.set_max_window_size(MAX_WINDOW);
        Self {
            source,
            flush,
            decoder,
            part: Vec::new(),
            next: Next::Frame,
            hash: None,
            checksum: None,
            owed: None,
            window: 0,
            behind: false,
            flushed: None,
            ready: Bytes::new(),
        }
    }

    pub(super) const fn under(&mut self) -> &mut R {
        &mut self.source
    }

    fn gather(&mut self, len: usize) -> io::Result<()> {
        gather(&mut self.source, &mut self.part, len)
    }

    /// The little-endian number of up to four bytes `part` holds from `at` on.
    fn number(&self, at: usize) -> u32 {
        let bytes = self.part.iter().skip(at).take(4).rev();
        bytes.fold(0, |number, byte| number << 8 | u32::from(*byte))
    }

    /// Decodes the next header or block; `false` once the body ended between frames.
    fn step(&mut self) -> io::Result<bool> {
        self.verify()?;
        match self.next {
            Next::Frame if self.part.is_empty() && self.source.fill_buf()?.is_empty() => {
                return Ok(false);
            }
            Next::Frame => self.frame()?,
            Next::Skip(0) => self.next = Next::Frame,
            Next::Skip(left) => self.skip(left)?,
            Next::Block => self.block()?,
        }
        Ok(true)
    }

    /// Refuses a frame that ended and gave everything out if that does not match its declared size
    /// or its checksum, as `libzstd` does for Chrome.
    fn verify(&mut self) -> io::Result<()> {
        if !matches!(self.next, Next::Frame) {
            return Ok(());
        }
        if self.owed.take().is_some_and(|owed| owed != 0) {
            return Err(io::Error::other(
                "a zstd frame does not hold its declared size",
            ));
        }
        let hash = self
            .hash
            .take()
            .map(|hash| hash.finish() & u64::from(u32::MAX));
        if hash != self.checksum.take().map(u64::from) {
            return Err(io::Error::other("a zstd frame does not match its checksum"));
        }
        Ok(())
    }

    /// Counts `given` as given out.
    fn account(&mut self, given: &[u8]) -> io::Result<()> {
        if let Some(hash) = &mut self.hash {
            hash.write(given);
        }
        if let Some(owed) = &mut self.owed {
            let left = owed.checked_sub(given.len().try_into().unwrap_or(u64::MAX));
            *owed = left.ok_or_else(|| io::Error::other("a zstd frame over its declared size"))?;
        }
        if self.ready.is_empty() && !self.is_collectable() {
            self.verify()?;
        }
        Ok(())
    }

    fn skip(&mut self, left: u32) -> io::Result<()> {
        let arrived = self.source.fill_buf()?.len();
        let taken = u32::try_from(arrived).map_or(left, |arrived| arrived.min(left));
        if taken == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        self.source
            .consume(usize::try_from(taken).unwrap_or(arrived));
        self.next = Next::Skip(left - taken);
        Ok(())
    }

    fn frame(&mut self) -> io::Result<()> {
        self.gather(4)?;
        let magic = self.number(0);
        if magic & !0xf == SKIPPABLE {
            self.gather(8)?;
            self.next = Next::Skip(self.number(4));
            self.part.clear();
            return Ok(());
        }
        if magic != MAGIC {
            return Err(io::Error::other("not a zstd frame"));
        }
        self.gather(5)?;
        let descriptor = self.part.get(4).copied().unwrap_or_default();
        if descriptor & 8 != 0 {
            return Err(io::Error::other("a zstd frame with its reserved bit set"));
        }
        let one_segment = descriptor & 0x20 != 0;
        let dictionary = (1 << (descriptor & 3)) >> 1;
        let size = match descriptor >> 6 {
            0 => usize::from(one_segment),
            size => 1 << size,
        };
        self.gather(5 + usize::from(!one_segment) + dictionary + size)?;
        self.decoder.reset(self.part.as_slice()).map_err(failed)?;
        self.window = if one_segment {
            usize::try_from(self.decoder.content_size()).unwrap_or(usize::MAX)
        } else {
            let window = self.part.get(5).copied().unwrap_or_default();
            let base = 1_usize << (10 + (window >> 3));
            base + base / 8 * usize::from(window & 7)
        };
        self.owed = (size != 0).then(|| self.decoder.content_size());
        self.hash = (descriptor & 4 != 0).then(|| XxHash64::with_seed(0));
        self.part.clear();
        self.flushed = None;
        self.next = Next::Block;
        Ok(())
    }

    fn block(&mut self) -> io::Result<()> {
        self.gather(3)?;
        let header = self.number(0) & 0x00ff_ffff;
        let (last, repeated) = (header & 1 == 1, header >> 1 & 3 == 1);
        let size = usize::try_from(header >> 3).unwrap_or(usize::MAX);
        if size > MAX_BLOCK {
            return Err(io::Error::other("a block over 128 KiB"));
        }
        let held = if repeated { 1 } else { size };
        let checked = last && self.hash.is_some();
        self.gather(3 + held + if checked { 4 } else { 0 })?;
        self.checksum = checked.then(|| self.number(3 + held));
        let one = BlockDecodingStrategy::UptoBlocks(1);
        let decoded = self.decoder.decode_blocks(self.part.as_slice(), one);
        decoded.map_err(failed)?;
        self.part.clear();
        self.behind = !last;
        if last {
            self.next = Next::Frame;
        }
        if last && self.flushed.is_some() {
            self.take_all();
            self.flushed = None;
        }
        Ok(())
    }

    /// Makes everything the decoder holds that no flush handed over ready, and returns it all.
    fn take_all(&mut self) -> Vec<u8> {
        let all = self.decoder.collect().unwrap_or_default();
        let fresh = all.get(self.flushed.unwrap_or_default()..);
        self.ready = Bytes::copy_from_slice(fresh.unwrap_or_default());
        self.behind = false;
        all
    }

    fn hand_over(&mut self) -> io::Result<()> {
        let one = || BlockDecodingStrategy::UptoBlocks(1);
        if self.flushed.is_none() {
            let ended = self.decoder.decode_blocks(LAST_BLOCK, one());
            ended.map_err(failed)?;
        }
        let all = self.take_all();
        let kept = all.get(all.len().saturating_sub(self.window)..);
        let kept = kept.unwrap_or_default();
        for stored in kept.chunks(MAX_BLOCK) {
            let size = u32::try_from(stored.len() << 3).unwrap_or_default();
            let header = size.to_le_bytes();
            let block = Read::chain(header.get(..3).unwrap_or_default(), stored);
            let restored = self.decoder.decode_blocks(block, one());
            restored.map_err(failed)?;
        }
        self.flushed = Some(kept.len());
        Ok(())
    }

    /// Whether the decoder gives bytes out itself: it does until a flush, whose stored blocks
    /// it would give out again.
    fn is_collectable(&self) -> bool {
        self.flushed.is_none() && self.decoder.can_collect() > 0
    }

    /// Decodes on, or flushes when one is due or asked for; `false` once the body ended.
    fn advance(&mut self) -> io::Result<bool> {
        if self.is_due() {
            self.hand_over()?;
            return Ok(true);
        }
        let asked = self.behind && self.flush.load(Relaxed);
        match self.step() {
            Err(paused) if asked && paused.kind() == ErrorKind::WouldBlock => {
                self.hand_over()?;
                Ok(true)
            }
            stepped => stepped,
        }
    }

    /// Whether so much was decoded since the last flush that it is due again: a window of it,
    /// so what giving the window back costs stays in proportion.
    fn is_due(&self) -> bool {
        let handed = self.flushed.unwrap_or(usize::MAX);
        let fresh = self.decoder.can_collect().saturating_sub(handed);
        fresh > self.window.max(MAX_BLOCK)
    }
}

impl<R: BufRead> Read for Zstd<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.ready.is_empty() && !self.is_collectable() && self.advance()? {}
        let taken = if self.ready.is_empty() && self.is_collectable() {
            self.decoder.read(buf)?
        } else {
            let taken = self.ready.len().min(buf.len());
            let front = buf.get_mut(..taken).unwrap_or_default();
            self.ready.copy_to_slice(front);
            taken
        };
        self.account(buf.get(..taken).unwrap_or_default())?;
        Ok(taken)
    }
}

/// Reads `source` on until `part` holds `len` bytes.
fn gather(source: &mut impl BufRead, part: &mut Vec<u8>, len: usize) -> io::Result<()> {
    while part.len() < len {
        let arrived = source.fill_buf()?;
        let taken = arrived.len().min(len - part.len());
        if taken == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        part.extend_from_slice(arrived.get(..taken).unwrap_or_default());
        source.consume(taken);
    }
    Ok(())
}

fn failed(error: impl Display) -> io::Error {
    io::Error::other(error.to_string())
}
