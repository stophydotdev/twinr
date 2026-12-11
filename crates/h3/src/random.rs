/// Where per-connection randomness comes from: GREASE values, shuffles and Chrome's chaos
/// protection. A persona fixes what is random, never the values drawn.
pub trait Random {
    /// A uniformly random 64-bit integer.
    fn u64(&mut self) -> u64;

    /// Fills `bytes` with random bytes.
    fn fill(&mut self, bytes: &mut [u8]);

    /// A uniformly random 32-bit integer, as Chrome draws for HTTP/3 GREASE.
    fn u32(&mut self) -> u32 {
        let mut bytes = [0; 4];
        self.fill(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    /// `self.u64() % bound`, Chrome's way of picking below `bound`, or 0 when `bound` is 0.
    fn below(&mut self, bound: u64) -> u64 {
        self.u64().checked_rem(bound).unwrap_or(0)
    }

    /// Like [`below`](Self::below), for counts and indices.
    fn index(&mut self, bound: usize) -> usize {
        let drawn = self.below(u64::try_from(bound).unwrap_or(u64::MAX));
        usize::try_from(drawn).unwrap_or(0)
    }
}

/// BoringSSL's CSPRNG. `RAND_bytes` never reports failure in BoringSSL: it aborts instead.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemRandom;

impl Random for SystemRandom {
    fn u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.fill(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill(&mut self, bytes: &mut [u8]) {
        boring::rand::rand_bytes(bytes).ok();
    }
}
