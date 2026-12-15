use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::Origins;

/// How many (persona, origin) asks a memory keeps. Past it the one that asked first is
/// forgotten.
const MAX_ASKS: usize = 10_000;

/// The client hints each origin asked for with `accept-ch`, shared by the sessions given it with
/// [`SessionBuilder::hint_memory`], as one Chrome profile keeps them across visits. Clones share
/// it.
///
/// A session's first request to an origin a session of the same persona heard from sends the
/// hints that origin asked for, with the persona's values, as Chrome does on a later visit: in
/// their template slots, with no `critical-ch` restart. An origin never heard from gets exactly
/// what it would without a memory. Asks are kept per persona, by its name, since another browser
/// is another profile that never visited.
///
/// What is kept follows Chromium's `PersistClientHints`: a response's `accept-ch` from a
/// potentially trustworthy origin replaces the origin's ask, an empty one clears it, and an ask
/// does not expire, as Chrome stores it as a durable content setting until site data is cleared.
/// The memory keeps at most 10,000 asks of 64 hints each, forgetting the oldest ask past that. An
/// `ACCEPT_CH` frame in a connection's ALPS settings is never kept, as Chrome 159 keeps none.
///
/// [`SessionBuilder::hint_memory`]: crate::SessionBuilder::hint_memory
#[derive(Clone, Debug, Default)]
pub struct HintMemory {
    shared: Arc<Mutex<Origins>>,
}

impl HintMemory {
    /// An empty memory.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many (persona, origin) asks the memory holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether the memory holds no ask.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(super) fn keep(&self, persona: &str, origin: &str, hints: Vec<String>) {
        self.lock().insert(asker(persona, origin), hints, MAX_ASKS);
    }

    pub(super) fn get(&self, persona: &str, origin: &str) -> Vec<String> {
        self.lock().get(&asker(persona, origin)).to_vec()
    }

    fn lock(&self) -> MutexGuard<'_, Origins> {
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The key of `persona`'s ask from `origin`, which holds no newline.
fn asker(persona: &str, origin: &str) -> String {
    format!("{persona}\n{origin}")
}

#[cfg(test)]
mod tests {
    use super::{HintMemory, MAX_ASKS};

    #[test]
    fn asks_are_kept_per_persona_and_the_oldest_goes_past_the_bound() {
        let memory = HintMemory::new();
        let hints = vec!["sec-ch-ua-arch".to_owned()];
        memory.keep("chrome-159-linux", "https://a.example", hints.clone());
        assert_eq!(memory.get("chrome-159-linux", "https://a.example"), hints);
        assert_eq!(
            memory.get("chrome-158-linux", "https://a.example"),
            Vec::<String>::new()
        );
        for n in 0..MAX_ASKS {
            memory.keep(
                "chrome-159-linux",
                &format!("https://{n}.example"),
                hints.clone(),
            );
        }
        assert_eq!(memory.len(), MAX_ASKS);
        assert_eq!(
            memory.get("chrome-159-linux", "https://a.example"),
            Vec::<String>::new()
        );
        memory.keep("chrome-159-linux", "https://0.example", Vec::new());
        assert_eq!(memory.len(), MAX_ASKS - 1);
    }
}
