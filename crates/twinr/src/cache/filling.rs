use bytes::{Bytes, BytesMut};

use super::Storing;
use crate::budget::Reservation;

pub(crate) struct Filling {
    storing: Storing,
    body: BytesMut,
    limit: usize,
    held: Reservation,
    ended: bool,
}

impl Filling {
    pub(crate) fn new(storing: Storing, limit: usize) -> Self {
        Self {
            limit,
            held: storing.cache.filling.nothing(),
            storing,
            body: BytesMut::new(),
            ended: false,
        }
    }

    pub(crate) fn with(mut self, arrived: Option<&Bytes>) -> Option<Self> {
        let Some(chunk) = arrived else {
            self.ended = true;
            return Some(self);
        };
        let bytes = self.body.len() + chunk.len();
        if bytes > self.limit {
            return None;
        }
        self.held.grow_to(bytes).ok()?;
        self.body.extend_from_slice(chunk);
        Some(self)
    }

    pub(crate) fn keep(self) {
        if self.ended {
            self.storing.whole(&self.body);
        }
    }
}
