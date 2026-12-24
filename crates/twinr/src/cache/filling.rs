use bytes::{Bytes, BytesMut};

use super::Storing;
use crate::budget::{BodyBudget, Reservation};

pub(crate) struct Filling {
    storing: Storing,
    body: BytesMut,
    limit: usize,
    charge: Option<(BodyBudget, Reservation)>,
}

impl Filling {
    pub(crate) fn new(storing: Storing, limit: usize, budget: Option<BodyBudget>) -> Self {
        Self {
            limit: limit.min(storing.cache.max),
            storing,
            body: BytesMut::new(),
            charge: budget.map(|budget| {
                let nothing = budget.nothing();
                (budget, nothing)
            }),
        }
    }

    pub(crate) fn with(mut self, chunk: &Bytes) -> Option<Self> {
        let bytes = self.body.len() + chunk.len();
        if bytes > self.limit {
            return None;
        }
        let spare = |(budget, charge): &mut (BodyBudget, Reservation)| {
            charge.grow_to(bytes).is_ok() && budget.available() >= budget.limit() / 2
        };
        if !self.charge.as_mut().is_none_or(spare) {
            return None;
        }
        self.body.extend_from_slice(chunk);
        Some(self)
    }

    pub(crate) fn whole(self) {
        self.storing.whole(&self.body);
    }
}
