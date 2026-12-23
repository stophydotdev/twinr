use aho_corasick::packed::{Config, Searcher};

use super::markers::searched;
use super::page::{Rule, Test};

/// As many strings as one searcher takes before its own checks slow it down.
const PER_SEARCHER: usize = 48;

const WINDOW: usize = 4096;

/// A vectorised first look at a page that was not refused, for the strings without which no wall
/// rule can pass there. It is cheap, but only says that one of them is there. Each is looked for
/// by its [`anchor`].
#[derive(Debug)]
pub(super) struct Glance {
    searchers: Vec<Searcher>,
    overlap: usize,
}

impl Glance {
    /// `None` where the processor has no vector search for so many strings.
    pub(super) fn new(rules: impl Iterator<Item = &'static Rule>) -> Option<Self> {
        let anchors: Vec<&str> = rules
            .flat_map(needed)
            .map(|string| anchor(string))
            .collect();
        let searchers = anchors.chunks(PER_SEARCHER).map(|some| {
            let mut builder = Config::new().builder();
            builder.extend(some).build()
        });
        Some(Self {
            searchers: searchers.collect::<Option<_>>()?,
            overlap: anchors.iter().map(|part| part.len()).max()?,
        })
    }

    pub(super) fn sees(&self, body: &[u8]) -> bool {
        let mut folds = [0; WINDOW];
        let mut starts = (0..body.len()).step_by(WINDOW - self.overlap);
        starts.any(|from| {
            let bytes = body.get(from..).unwrap_or_default();
            let bytes = bytes.get(..WINDOW).unwrap_or(bytes);
            let folded = folds.iter_mut().zip(bytes);
            folded.for_each(|(fold, byte)| *fold = byte.to_ascii_lowercase());
            let window = folds.get(..bytes.len()).unwrap_or_default();
            let mut searchers = self.searchers.iter();
            searchers.any(|some| some.find(window).is_some())
        })
    }
}

/// The strings one of which a page that was not refused holds if `rule` passes: those of the
/// first test that searches for any, and only the first word of a phrase. A rule that names
/// statuses names refusals only, so it needs none.
pub(super) fn needed(rule: &'static Rule) -> &'static [&'static str] {
    if rule
        .requires
        .iter()
        .any(|test| matches!(test, Test::Status(_)))
    {
        return &[];
    }
    let mut searching = rule
        .requires
        .iter()
        .filter(|test| !searched(**test).is_empty());
    match searching.next() {
        Some(Test::BlockPagePhrase(words)) => words.get(..1).unwrap_or_default(),
        Some(test) => searched(*test),
        None => &[],
    }
}

/// The part of `string` to look for: from its first `>` or `=`, since the tags and attribute
/// names before them are on every page and would keep the search checking.
fn anchor(string: &'static str) -> &'static str {
    let from = string.find(['>', '=']).unwrap_or(0);
    let tail = string.get(from..).filter(|tail| tail.len() > 4);
    tail.unwrap_or(string)
}
