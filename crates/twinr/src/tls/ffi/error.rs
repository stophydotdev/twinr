use std::fmt;

use twinr_boring_sys as sys;

/// The errors BoringSSL queued on this thread, oldest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorStack(Vec<&'static str>);

impl ErrorStack {
    /// Empties the queue into a value.
    #[expect(
        unsafe_code,
        reason = "both calls take no pointer and touch only this thread's error queue"
    )]
    pub(super) fn take() -> Self {
        let next = || Some(unsafe { sys::ERR_get_error() }).filter(|packed| *packed != 0);
        let reason = |packed| super::constant(unsafe { sys::ERR_reason_error_string(packed) });
        let queued =
            std::iter::from_fn(next).map(|packed| reason(packed).unwrap_or("unknown reason"));
        Self(queued.collect())
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for ErrorStack {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return formatter.write_str("unknown BoringSSL error");
        }
        write!(formatter, "[{}]", self.0.join("] ["))
    }
}

impl std::error::Error for ErrorStack {}
