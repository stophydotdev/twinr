use napi_derive::napi;

/// The client hints each origin asked for with `accept-ch`, kept for every session given it as
/// the session option `hintMemory`: a new session's first request to an origin a session of the
/// same persona heard from sends them up front, as Chrome does on a later visit, with no
/// `critical-ch` restart. It keeps at most 10,000 asks, which never expire, as Chrome's do not.
#[napi]
#[derive(Default)]
pub struct HintMemory {
    pub(crate) inner: twinr::HintMemory,
}

#[napi]
impl HintMemory {
    /// An empty memory.
    #[napi(constructor)]
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many (persona, origin) asks it holds.
    #[napi(getter)]
    #[must_use]
    pub fn size(&self) -> u32 {
        u32::try_from(self.inner.len()).unwrap_or(u32::MAX)
    }
}
