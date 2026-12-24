//! A model of one gate: whatever requests come and go, at whatever times and with whatever
//! outcomes, no more are in flight than its cap, its limit stays in bounds, and no probe holds
//! the site past [`PROBE_MAX`]: a gate ends an expired probe when it next admits or releases.
//! A paused gate answers before it looks at its probe, which then ends at the first admit
//! after the pause or the next release; nothing is admitted meanwhile.

use std::time::Duration;

use proptest::prelude::*;
use tokio::time::Instant;

use super::{Admit, Gate, Outcome, PROBE_LIMIT, PROBE_MAX, Ticket};

#[derive(Clone, Debug)]
enum Op {
    Admit,
    Release(usize, Outcome),
}

fn outcome() -> impl Strategy<Value = Outcome> {
    let latency = (1..2_000_u64).prop_map(Duration::from_millis);
    let pause = proptest::option::of((0..90_u64).prop_map(Duration::from_secs));
    prop_oneof![
        4 => latency.prop_map(Outcome::Sample),
        1 => pause.prop_map(|pause| Outcome::BackOff { pause }),
        1 => Just(Outcome::Neutral),
    ]
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        Just(Op::Admit),
        (any::<usize>(), outcome()).prop_map(|(at, outcome)| Op::Release(at, outcome)),
    ]
}

/// A step: an operation after a wait of milliseconds to minutes.
fn step() -> impl Strategy<Value = (u64, Op)> {
    let wait = prop_oneof![0..50_u64, 0..2_000_u64, 0..40_000_u64, 0..200_000_u64];
    (wait, op())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn a_gate_keeps_its_cap_and_bounds_and_no_probe_outlives_its_limit(
        start in 1..20_usize,
        max in 1..40_usize,
        steps in proptest::collection::vec(step(), 1..200),
    ) {
        let mut now = Instant::now();
        let mut gate = Gate::new(start.min(max), max, now);
        let mut tickets: Vec<Ticket> = Vec::new();
        for (wait, op) in steps {
            now += Duration::from_millis(wait);
            let mut consulted = !tickets.is_empty();
            match op {
                Op::Admit => {
                    consulted = true;
                    match gate.admit(now) {
                        Admit::Go(ticket) => tickets.push(ticket),
                        Admit::Full(Some(probe_ends)) => prop_assert!(probe_ends > now),
                        Admit::Full(None) => prop_assert!(gate.in_flight >= gate.limit),
                        Admit::Paused(until) => {
                            prop_assert!(until > now);
                            consulted = false;
                        }
                    }
                }
                Op::Release(at, outcome) if !tickets.is_empty() => {
                    let ticket = tickets.swap_remove(at % tickets.len());
                    let before = gate.probe.as_ref().map(|probe| (probe.id, probe.samples));
                    gate.release(ticket, outcome, now);
                    let after = gate.probe.as_ref().map(|probe| (probe.id, probe.samples));
                    if let (Some((id, samples)), Some((still, counted))) = (before, after) {
                        let own = ticket.probe == Some(id);
                        prop_assert!(still == id && (own || counted == samples));
                    }
                }
                Op::Release(..) => {}
            }
            prop_assert_eq!(gate.in_flight, tickets.len());
            prop_assert!((1..=max).contains(&gate.limit), "limit {} of {}", gate.limit, max);
            if let Some(probe) = gate.probe.as_ref().filter(|_| consulted) {
                prop_assert!(now < probe.started + PROBE_MAX, "a probe outlived {:?}", PROBE_MAX);
                let admitted_in_probe = tickets.iter().filter(|ticket| ticket.probe == Some(probe.id));
                prop_assert!(admitted_in_probe.count() <= PROBE_LIMIT.min(gate.limit.max(PROBE_LIMIT)));
            }
        }
    }
}
