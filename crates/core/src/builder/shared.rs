use crate::budget::BodyBudget;
use crate::hints::HintMemory;
use crate::limiter::Limiter;

use super::SessionBuilder;

impl SessionBuilder {
    /// Shares `budget` with every session using it. By default there is no shared limit.
    /// Each attempt needs its full body limit free or fails without waiting. A request's
    /// [`crate::RequestBuilder::max_body_size`] overrides [`Self::max_body_size`].
    #[must_use]
    pub fn body_budget(mut self, budget: &BodyBudget) -> Self {
        self.body_budget = Some(budget.clone());
        self
    }

    /// Holds requests to `limiter`'s per-site limit for `lane`.
    #[must_use]
    pub fn limiter(mut self, limiter: &Limiter, lane: impl Into<String>) -> Self {
        self.limiter = Some((limiter.clone(), lane.into()));
        self
    }

    /// Keeps the client hints origins ask for in `memory`, shared with every session given it,
    /// so this session's first request to an origin a session of the same persona heard from
    /// sends them, as [`HintMemory`] describes.
    #[must_use]
    pub fn hint_memory(mut self, memory: &HintMemory) -> Self {
        self.hint_memory = Some(memory.clone());
        self
    }
}
