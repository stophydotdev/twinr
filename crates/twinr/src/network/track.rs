use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

use twinr_h2::Field;

use super::{Hooks, NetworkEvent, NetworkRequest};
use crate::error::Error;

static NEXT: AtomicU64 = AtomicU64::new(1);

pub(crate) struct Track {
    pub(crate) hooks: Hooks,
    pub(crate) id: u64,
    open: AtomicBool,
}

impl Track {
    pub(crate) fn new(hooks: Hooks) -> Self {
        Self {
            hooks,
            id: NEXT.fetch_add(1, Relaxed),
            open: AtomicBool::new(false),
        }
    }

    pub(crate) const fn hears(&self) -> bool {
        self.hooks.heard.is_some()
    }

    pub(crate) fn tell(&self, event: impl FnOnce(u64) -> NetworkEvent) {
        if let Some(heard) = &self.hooks.heard {
            heard(&event(self.id));
        }
    }

    pub(crate) fn started(&self, request: &NetworkRequest) {
        self.open.store(true, Relaxed);
        self.tell(|_| NetworkEvent::Started(request.clone()));
    }

    pub(crate) fn sent(&self, headers: &[Field]) {
        self.tell(|id| NetworkEvent::Sent {
            id,
            headers: headers.to_vec(),
        });
    }

    pub(crate) fn ended(&self, result: Result<(), Option<&Error>>) {
        if !self.open.swap(false, Relaxed) {
            return;
        }
        self.tell(|id| match result {
            Ok(()) => NetworkEvent::Finished { id },
            Err(error) => NetworkEvent::Failed {
                id,
                error: error.map(ToString::to_string),
            },
        });
    }
}

impl Drop for Track {
    fn drop(&mut self) {
        self.ended(Err(None));
    }
}
