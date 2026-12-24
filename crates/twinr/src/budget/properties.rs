//! A model of the body budget: whatever reservations, retained bodies, slices and connection
//! charges come and go, the bytes free and the bytes held add up to the limit, a refused charge
//! changes nothing, and dropping every handle gives every byte back.

use bytes::Bytes;
use proptest::prelude::*;

use super::{BodyBudget, Charged, Reservation};

#[derive(Clone, Copy, Debug)]
enum Op {
    Open,
    Grow(usize, usize),
    Retain(usize, usize),
    Slice(usize),
    DropReservation(usize),
    DropBody(usize),
    Share(usize),
    Charge(usize, usize),
    Take(usize),
    DropRequest(usize),
    DropConnection(usize),
}

fn op() -> impl Strategy<Value = Op> {
    let at = || 0..8_usize;
    let bytes = || 0..900_usize;
    prop_oneof![
        Just(Op::Open),
        (at(), bytes()).prop_map(|(at, bytes)| Op::Grow(at, bytes)),
        (at(), bytes()).prop_map(|(at, bytes)| Op::Retain(at, bytes)),
        at().prop_map(Op::Slice),
        at().prop_map(Op::DropReservation),
        at().prop_map(Op::DropBody),
        at().prop_map(Op::Share),
        (at(), bytes()).prop_map(|(at, bytes)| Op::Charge(at, bytes)),
        at().prop_map(Op::Take),
        at().prop_map(Op::DropRequest),
        at().prop_map(Op::DropConnection),
    ]
}

/// A reservation shared with a connection, and what the model expects it to hold.
struct Shared {
    request: Option<Charged>,
    connection: Option<twinr_h2::Charge>,
    held: usize,
}

#[derive(Default)]
struct Model {
    reservations: Vec<(Reservation, usize)>,
    /// Each retained body's handles, slices included, and the bytes it holds.
    bodies: Vec<(Vec<Bytes>, usize)>,
    shared: Vec<Shared>,
}

impl Model {
    fn held(&self) -> usize {
        let reserved: usize = self.reservations.iter().map(|(_, held)| held).sum();
        let retained: usize = self.bodies.iter().map(|(_, held)| held).sum();
        let shared = self.shared.iter().filter(|shared| shared.request.is_some());
        reserved + retained + shared.map(|shared| shared.held).sum::<usize>()
    }

    fn apply(&mut self, op: Op, budget: &BodyBudget) {
        match op {
            Op::Open => self.reservations.push((budget.nothing(), 0)),
            Op::Grow(at, bytes) => self.grow(at, bytes, budget),
            Op::Retain(at, length) => self.retain(at, length, budget),
            Op::Slice(at) => self.slice(at),
            Op::DropReservation(at) => {
                let at = pick(at, self.reservations.len());
                drop(at.map(|at| self.reservations.swap_remove(at)));
            }
            Op::DropBody(at) => self.drop_body(at),
            Op::Share(at) => self.share(at),
            Op::Charge(at, bytes) => self.charge(at, bytes, budget),
            Op::Take(at) => self.take(at),
            Op::DropRequest(at) => {
                let at = pick(at, self.shared.len());
                drop(at.and_then(|at| self.shared[at].request.take()));
            }
            Op::DropConnection(at) => {
                let at = pick(at, self.shared.len());
                drop(at.and_then(|at| self.shared[at].connection.take()));
            }
        }
    }

    fn grow(&mut self, at: usize, bytes: usize, budget: &BodyBudget) {
        let Some(at) = pick(at, self.reservations.len()) else {
            return;
        };
        let (reservation, held) = &mut self.reservations[at];
        let fits = bytes <= *held + budget.available();
        assert_eq!(reservation.grow_to(bytes).is_ok(), fits);
        if fits {
            *held = bytes;
        }
        assert_eq!(reservation.held(), *held);
    }

    fn retain(&mut self, at: usize, length: usize, budget: &BodyBudget) {
        let Some(at) = pick(at, self.reservations.len()) else {
            return;
        };
        let (reservation, held) = self.reservations.swap_remove(at);
        let fits = length <= held + budget.available();
        let retained = reservation.retain(Bytes::from(vec![7; length]));
        assert_eq!(retained.is_ok(), fits);
        if let Ok(body) = retained {
            self.bodies.push((vec![body], length));
        }
    }

    fn slice(&mut self, at: usize) {
        let Some(at) = pick(at, self.bodies.len()) else {
            return;
        };
        let handles = &mut self.bodies[at].0;
        let slice = handles[0].slice(handles[0].len() / 2..);
        handles.push(slice);
    }

    fn drop_body(&mut self, at: usize) {
        let Some(at) = pick(at, self.bodies.len()) else {
            return;
        };
        let (handles, _) = &mut self.bodies[at];
        drop(handles.pop());
        if handles.is_empty() {
            drop(self.bodies.swap_remove(at));
        }
    }

    fn share(&mut self, at: usize) {
        let Some(at) = pick(at, self.reservations.len()) else {
            return;
        };
        let (reservation, held) = self.reservations.swap_remove(at);
        let request = Charged::new(reservation);
        let connection = Some(request.h2());
        let request = Some(request);
        self.shared.push(Shared {
            request,
            connection,
            held,
        });
    }

    fn charge(&mut self, at: usize, bytes: usize, budget: &BodyBudget) {
        let Some(at) = pick(at, self.shared.len()) else {
            return;
        };
        let shared = &mut self.shared[at];
        let Some(connection) = shared.connection.as_mut() else {
            return;
        };
        let live = shared.request.is_some();
        let fits = !live || bytes <= budget.available();
        assert_eq!((connection.0)(bytes), fits);
        if live && fits {
            shared.held += bytes;
        }
    }

    fn take(&mut self, at: usize) {
        let Some(at) = pick(at, self.shared.len()) else {
            return;
        };
        let shared = &mut self.shared[at];
        let Some(request) = shared.request.take() else {
            return;
        };
        let reservation = request.take().0.unwrap();
        assert_eq!(reservation.held(), shared.held);
        self.reservations.push((reservation, shared.held));
    }
}

/// `at` within a list of `len`, when it has any.
fn pick(at: usize, len: usize) -> Option<usize> {
    (len > 0).then(|| at % len)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn free_and_held_bytes_always_add_up_to_the_limit(
        limit in 0..3_000_usize,
        ops in proptest::collection::vec(op(), 1..80),
    ) {
        let budget = BodyBudget::new(limit);
        let mut model = Model::default();
        for op in ops {
            model.apply(op, &budget);
            prop_assert_eq!(budget.available() + model.held(), limit);
        }
        drop(model);
        prop_assert_eq!(budget.available(), limit);
    }
}
