use std::sync::LazyLock;

use aho_corasick::Anchored;
use aho_corasick::automaton::{Automaton, StateID};
use aho_corasick::dfa::{Builder, DFA};

use super::page::{Rule, Test};
use super::{gates, table};

/// How many stretches of a body are searched side by side.
const LANES: usize = 4;

/// The word [`Test::BlockPageReference`] searches for before it reads a reference number.
const REFERENCE: &str = "reference";

/// Every wall rule, each with the strings its tests search for, and one automaton that finds
/// all of those strings in a single pass over a page. Each of its match states lists every string
/// that ends there, so stepping it byte by byte finds overlapping strings too.
pub(super) struct Walls {
    automaton: DFA,
    pub(super) rules: Vec<Wall>,
}

/// A wall rule and, for each of its tests, the bit of every string that test searches for.
pub(super) struct Wall {
    pub(super) rule: &'static Rule,
    pub(super) searches: Vec<u128>,
}

/// The strings a page holds: those that end within its first 16 KiB, and those anywhere in the
/// part of it that is read.
#[derive(Clone, Copy, Default)]
pub(super) struct Found {
    pub(super) early: u128,
    pub(super) anywhere: u128,
}

/// Every wall rule, vendor-specific ones first: of two that fire, the first names the wall.
pub(super) static WALLS: LazyLock<Walls> = LazyLock::new(Walls::new);

impl Walls {
    #[expect(
        clippy::expect_used,
        reason = "the strings come from the constant rule tables, which every test builds: at most 128 of them, short and few enough for any automaton"
    )]
    fn new() -> Self {
        let mut strings: Vec<&'static str> = Vec::new();
        let mut bit = |string: &'static str| {
            let at = u32::try_from(index_of(&mut strings, string)).ok();
            1_u128
                << at
                    .filter(|at| *at < u128::BITS)
                    .expect("at most 128 strings to search for")
        };
        let rules = table::VENDOR_WALLS.iter().chain(gates::GATES);
        let rules = rules
            .map(|rule| Wall {
                rule,
                searches: rule
                    .requires
                    .iter()
                    .map(|test| mask(*test, &mut bit))
                    .collect(),
            })
            .collect();
        let automaton = Builder::new()
            .ascii_case_insensitive(true)
            .prefilter(false)
            .build(&strings)
            .expect("the rule tables' strings build an automaton");
        Self { automaton, rules }
    }

    /// The strings `body` holds, searched without regard to ASCII case, each wherever it
    /// starts, overlapping or not.
    ///
    /// Each step of the automaton waits on the one before it, so the body is cut into
    /// [`LANES`] stretches searched side by side. Each lane finds the strings that start in its
    /// stretch, reading on past its end by the longest string less one byte.
    pub(super) fn find(&self, body: &[u8], early_end: usize) -> Found {
        let Ok(start) = self.automaton.start_state(Anchored::No) else {
            return Found::default();
        };
        let stretch = body.len().div_ceil(LANES);
        let reach = stretch + self.automaton.max_pattern_len().saturating_sub(1);
        let stretch_at = |index: usize| {
            let from = (index * stretch).min(body.len());
            let to = (from + reach).min(body.len());
            (from, body.get(from..to).unwrap_or_default())
        };
        let lanes = [0, 1, 2, 3].map(stretch_at);
        let mut search = Search {
            walls: self,
            early_end,
            states: [start; LANES],
            found: Found::default(),
        };
        let starts = lanes.map(|(from, _)| from);
        let [(_, first), (_, second), (_, third), (_, last)] = lanes;
        for (step, (((&a, &b), &c), &d)) in
            first.iter().zip(second).zip(third).zip(last).enumerate()
        {
            search.side_by_side([a, b, c, d], starts.map(|from| from + step));
        }
        for (lane, (from, bytes)) in lanes.into_iter().enumerate() {
            let rest = bytes.get(last.len()..).unwrap_or_default();
            search.alone(lane, from + last.len(), rest);
        }
        search.found
    }

    /// The bits of the strings that end in match state `state`.
    fn ending(&self, state: StateID) -> u128 {
        let automaton = &self.automaton;
        let strings = 0..automaton.match_len(state);
        let strings = strings.map(|index| automaton.match_pattern(state, index).as_u32());
        strings.fold(0, |bits, string| {
            bits | 1_u128.checked_shl(string).unwrap_or(0)
        })
    }
}

/// A search of one body: where each lane's automaton is, and what it found so far.
struct Search<'w> {
    walls: &'w Walls,
    early_end: usize,
    states: [StateID; LANES],
    found: Found,
}

impl Search<'_> {
    /// Moves each lane past its byte, which sits at its offset in the body.
    fn side_by_side(&mut self, bytes: [u8; LANES], offsets: [usize; LANES]) {
        for (lane, (byte, at)) in bytes.into_iter().zip(offsets).enumerate() {
            self.step(lane, byte, at);
        }
    }

    /// Moves lane `lane` alone past `bytes`, the first of them at `from` in the body.
    fn alone(&mut self, lane: usize, from: usize, bytes: &[u8]) {
        for (at, &byte) in (from..).zip(bytes) {
            self.step(lane, byte, at);
        }
    }

    /// Moves lane `lane` past `byte`, at `at` in the body, and keeps the strings that end there.
    #[inline]
    fn step(&mut self, lane: usize, byte: u8, at: usize) {
        let automaton = &self.walls.automaton;
        let Some(state) = self.states.get_mut(lane) else {
            return;
        };
        *state = automaton.next_state(Anchored::No, *state, byte);
        if automaton.is_special(*state) && automaton.is_match(*state) {
            let ending = self.walls.ending(*state);
            self.found.anywhere |= ending;
            self.found.early |= ending * u128::from(at < self.early_end);
        }
    }
}

fn index_of(strings: &mut Vec<&'static str>, string: &'static str) -> usize {
    if let Some(at) = strings.iter().position(|seen| *seen == string) {
        return at;
    }
    strings.push(string);
    strings.len() - 1
}

fn mask(test: Test, bit: &mut impl FnMut(&'static str) -> u128) -> u128 {
    searched(test)
        .iter()
        .fold(0, |mask, string| mask | bit(string))
}

/// The strings `test` searches the body for.
pub(super) fn searched(test: Test) -> &'static [&'static str] {
    match test {
        Test::BlockPageMarker(strings)
        | Test::AnyPageMarker(strings)
        | Test::BlockPagePhrase(strings) => strings,
        Test::BlockPageReference => &[REFERENCE],
        Test::Status(_)
        | Test::HeaderPresent(_)
        | Test::HeaderContains(..)
        | Test::HeaderNamePrefix(_)
        | Test::Cookie(_)
        | Test::BodyAtMost(_)
        | Test::TextAtMost(_)
        | Test::NoForm => &[],
    }
}
