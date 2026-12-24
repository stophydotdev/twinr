use std::sync::{LazyLock, Once, OnceLock};
use std::thread;

use aho_corasick::automaton::{Automaton, StateID};
use aho_corasick::nfa::contiguous::{self, NFA};
use aho_corasick::{Anchored, dfa};

use super::page::{Rule, Test};
use super::{gates, table};

/// How many stretches of a body are searched side by side.
const LANES: usize = 4;

/// The word [`Test::BlockPageReference`] searches for before it reads a reference number.
const REFERENCE: &str = "reference";

/// What a page that only asks for JavaScript says in place of its content, searched in the same
/// pass as the rules' strings.
const NO_SCRIPT_SHELLS: [&str; 1] = ["javascript is not available"];

/// Every wall rule, each with the strings its tests search for, and an automaton that finds
/// all of those strings in a single pass over a page. Each of its match states lists every string
/// that ends there, so stepping it byte by byte finds overlapping strings too.
///
/// The DFA steps fastest but takes about 1.3 ms to build, so it is built on its own thread and
/// the NFA, built in about a third of that, answers until it is ready. Both are built from the
/// same strings with the same options, so they find the same strings.
pub(super) struct Walls {
    strings: Vec<&'static str>,
    /// The bit of each of `strings`, by its index.
    bits: Vec<u128>,
    first: NFA,
    fast: OnceLock<dfa::DFA>,
    /// The strings a page that is neither refused nor a block page can be judged by, and the
    /// bit of each: few enough that their DFA stays in cache.
    any_page: dfa::DFA,
    any_page_bits: Vec<u128>,
    pub(super) rules: Vec<Wall>,
    /// The bits of [`NO_SCRIPT_SHELLS`].
    pub(super) no_script: u128,
}

/// A wall rule and, for each of its tests, the bit of every string that test searches for.
pub(super) struct Wall {
    pub(super) rule: &'static Rule,
    pub(super) searches: Vec<u128>,
}

/// The strings a page holds: those that end within its first 16 KiB, and those anywhere in the
/// part of it that is read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Found {
    pub(super) early: u128,
    pub(super) anywhere: u128,
}

/// Every wall rule, vendor-specific ones first: of two that fire, the first names the wall.
pub(super) static WALLS: LazyLock<Walls> = LazyLock::new(Walls::new);

/// Set once a thread has been started to build the DFA of [`WALLS`].
static BUILDING: Once = Once::new();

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
        let no_script = NO_SCRIPT_SHELLS
            .iter()
            .fold(0, |mask, string| mask | bit(string));
        let mut any_page: Vec<&'static str> = NO_SCRIPT_SHELLS.to_vec();
        let any_page_tests = table::VENDOR_WALLS.iter().chain(gates::GATES);
        let any_page_tests = any_page_tests.flat_map(|rule| rule.requires);
        let any_page_tests = any_page_tests.filter(|test| matches!(test, Test::AnyPageMarker(_)));
        for string in any_page_tests.flat_map(|test| searched(*test)) {
            index_of(&mut any_page, string);
        }
        let any_page_bits = any_page.iter().map(|string| bit(string)).collect();
        let bits = (0..strings.len()).map(|at| 1_u128 << at).collect();
        let any_page = dfa::Builder::new()
            .ascii_case_insensitive(true)
            .prefilter(false)
            .build(&any_page)
            .expect("the rule tables' strings build a DFA");
        let first = contiguous::Builder::new()
            .ascii_case_insensitive(true)
            .prefilter(false)
            .build(&strings)
            .expect("the rule tables' strings build an automaton");
        Self {
            strings,
            bits,
            first,
            fast: OnceLock::new(),
            any_page,
            any_page_bits,
            rules,
            no_script,
        }
    }

    /// Builds the DFA here unless it is built already.
    #[expect(
        clippy::expect_used,
        reason = "the same strings already built the NFA, and the tests build the DFA from them"
    )]
    pub(super) fn build_fast(&self) {
        self.fast.get_or_init(|| {
            dfa::Builder::new()
                .ascii_case_insensitive(true)
                .prefilter(false)
                .build(&self.strings)
                .expect("the rule tables' strings build a DFA")
        });
    }

    /// The strings `body` holds, searched without regard to ASCII case, each wherever it
    /// starts, overlapping or not.
    ///
    /// Each step of the automaton waits on the one before it, so the body is cut into
    /// [`LANES`] stretches searched side by side. Each lane finds the strings that start in its
    /// stretch, reading on past its end by the longest string less one byte.
    pub(super) fn find(&self, body: &[u8], early_end: usize) -> Found {
        if let Some(fast) = self.fast.get() {
            return find_with(fast, &self.bits, body, early_end);
        }
        BUILDING.call_once(|| drop(thread::Builder::new().spawn(|| WALLS.build_fast())));
        find_with(&self.first, &self.bits, body, early_end)
    }

    /// The strings [`Test::AnyPageMarker`] and the no-script phrases search for that `body`
    /// holds, as [`find`](Self::find) finds them: all a page that is neither refused nor a block
    /// page can be judged by.
    pub(super) fn find_on_any_page(&self, body: &[u8], early_end: usize) -> Found {
        find_with(&self.any_page, &self.any_page_bits, body, early_end)
    }
}

/// The strings `body` holds, found by `automaton` as [`Walls::find`] says.
fn find_with(automaton: &impl Automaton, bits: &[u128], body: &[u8], early_end: usize) -> Found {
    let Ok(start) = automaton.start_state(Anchored::No) else {
        return Found::default();
    };
    let stretch = body.len().div_ceil(LANES);
    let reach = stretch + automaton.max_pattern_len().saturating_sub(1);
    let stretch_at = |index: usize| {
        let from = (index * stretch).min(body.len());
        let to = (from + reach).min(body.len());
        (from, body.get(from..to).unwrap_or_default())
    };
    let lanes = [0, 1, 2, 3].map(stretch_at);
    let mut search = Search {
        automaton,
        bits,
        early_end,
        found: Found::default(),
    };
    let [(from_a, a), (from_b, b), (from_c, c), (from_d, d)] = lanes;
    let mut states = [start; LANES];
    for (step, (((&byte_a, &byte_b), &byte_c), &byte_d)) in
        a.iter().zip(b).zip(c).zip(d).enumerate()
    {
        let [state_a, state_b, state_c, state_d] = states;
        states = [
            search.advance(state_a, byte_a, from_a + step),
            search.advance(state_b, byte_b, from_b + step),
            search.advance(state_c, byte_c, from_c + step),
            search.advance(state_d, byte_d, from_d + step),
        ];
    }
    for ((from, bytes), state) in lanes.into_iter().zip(states) {
        let rest = bytes.get(d.len()..).unwrap_or_default();
        search.alone(state, from + d.len(), rest);
    }
    search.found
}

/// The bits of the strings that end in `automaton`'s match state `state`, each pattern's bit
/// at its index in `bits`.
fn ending(automaton: &impl Automaton, bits: &[u128], state: StateID) -> u128 {
    let strings = 0..automaton.match_len(state);
    let strings = strings.map(|index| automaton.match_pattern(state, index).as_usize());
    strings.fold(0, |found, string| {
        found | bits.get(string).copied().unwrap_or(0)
    })
}

/// A search of one body and what it found so far. Each lane's automaton state stays with the
/// caller, in a register, so the lanes' steps do not wait on memory.
struct Search<'a, A> {
    automaton: &'a A,
    bits: &'a [u128],
    early_end: usize,
    found: Found,
}

impl<A: Automaton> Search<'_, A> {
    /// Moves one lane from `state` alone past `bytes`, the first of them at `from` in the body.
    fn alone(&mut self, mut state: StateID, from: usize, bytes: &[u8]) {
        for (at, &byte) in (from..).zip(bytes) {
            state = self.advance(state, byte, at);
        }
    }

    /// The state after `state` reads `byte`, at `at` in the body, keeping the strings that end
    /// there.
    #[inline]
    fn advance(&mut self, state: StateID, byte: u8, at: usize) -> StateID {
        let next = self.automaton.next_state(Anchored::No, state, byte);
        if self.automaton.is_special(next) {
            self.special(next, at);
        }
        next
    }

    #[cold]
    fn special(&mut self, state: StateID, at: usize) {
        if self.automaton.is_match(state) {
            let ending = ending(self.automaton, self.bits, state);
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
        | Test::BlockPageEdgeId
        | Test::HeaderPresent(_)
        | Test::HeaderContains(..)
        | Test::HeaderNamePrefix(_)
        | Test::Cookie(_)
        | Test::BodyAtMost(_)
        | Test::TextAtMost(_)
        | Test::NoForm => &[],
    }
}

#[cfg(test)]
mod tests;
