use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

/// What a connection tells its handles without a message.
#[derive(Debug)]
pub(super) struct Shared {
    open: AtomicBool,
    tunnels: AtomicBool,
    idle_since: Mutex<Option<Instant>>,
}

impl Shared {
    pub(super) fn new() -> Self {
        Self {
            open: AtomicBool::new(true),
            tunnels: AtomicBool::new(false),
            idle_since: Mutex::new(Some(Instant::now())),
        }
    }

    pub(super) fn is_open(&self) -> bool {
        self.open.load(Ordering::Relaxed)
    }

    pub(super) fn close(&self) {
        self.open.store(false, Ordering::Relaxed);
    }

    pub(super) fn tunnels(&self) -> bool {
        self.tunnels.load(Ordering::Relaxed)
    }

    pub(super) fn allow_tunnels(&self, allowed: bool) {
        self.tunnels.store(allowed, Ordering::Relaxed);
    }

    pub(super) fn idle_since(&self) -> Option<Instant> {
        *self
            .idle_since
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn set_idle(&self, idle: bool) {
        let mut since = self
            .idle_since
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *since = idle.then(|| since.unwrap_or_else(Instant::now));
    }
}
