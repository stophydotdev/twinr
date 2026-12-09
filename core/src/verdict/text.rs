//! Case-insensitive byte searches that never copy the body, and the prefilter in front of them.

use std::ops::RangeInclusive;

const SLOTS: usize = 1 << 14;

/// A field of Akamai's reference number: the separator before it, its bytes and its length.
type Field = (&'static [u8], fn(&u8) -> bool, RangeInclusive<usize>);

/// Akamai's reference number: a version, a hex id, a timestamp and a hex id, dot-separated.
const REFERENCE_FIELDS: [Field; 4] = [
    (b"", u8::is_ascii_digit, 1..=3),
    (b".", u8::is_ascii_hexdigit, 6..=8),
    (b".", u8::is_ascii_digit, 8..=10),
    (b".", u8::is_ascii_hexdigit, 5..=8),
];

/// Which case-folded byte pairs occur in a body. A marker whose pairs do not all occur cannot be in
/// the body; one whose pairs all occur may still be absent, so a hit needs a real search.
pub(super) struct BigramIndex([bool; SLOTS]);

impl BigramIndex {
    pub(super) fn new(body: &[u8]) -> Self {
        let mut seen = [false; SLOTS];
        body.windows(2).for_each(|pair| mark(&mut seen, pair));
        Self(seen)
    }

    pub(super) fn may_contain(&self, marker: &[u8]) -> bool {
        marker
            .windows(2)
            .all(|pair| self.0.get(slot(pair)).copied().unwrap_or(true))
    }
}

fn mark(seen: &mut [bool], pair: &[u8]) {
    if let Some(cell) = seen.get_mut(slot(pair)) {
        *cell = true;
    }
}

fn slot(pair: &[u8]) -> usize {
    let fold = |byte: u8| usize::from((byte | 0x20) & 0x7F);
    match pair {
        [first, second] => (fold(*first) << 7) | fold(*second),
        _ => SLOTS,
    }
}

pub(super) fn find_ci(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let Some((&first, rest)) = needle.split_first() else {
        return Some(0);
    };
    let (lower, upper) = (first.to_ascii_lowercase(), first.to_ascii_uppercase());
    let mut from = 0;
    while let Some(offset) = haystack
        .get(from..)?
        .iter()
        .position(|&byte| byte == lower || byte == upper)
    {
        let at = from + offset;
        let tail = haystack.get(at + 1..at + 1 + rest.len());
        if tail.is_some_and(|tail| tail.eq_ignore_ascii_case(rest)) {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

pub(super) fn starts_with_ci(text: &[u8], prefix: impl AsRef<[u8]>) -> bool {
    let prefix = prefix.as_ref();
    text.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// Whether `words` occur in order, each pair separated by white space or tags and nothing else.
pub(super) fn contains_phrase_ci(haystack: &[u8], words: &[&str]) -> bool {
    let Some((first, rest)) = words.split_first() else {
        return true;
    };
    each_after(haystack, first.as_bytes(), |tail| {
        rest.iter()
            .try_fold(tail, |text, word| {
                let text = skip_gap(text)?;
                starts_with_ci(text, word).then(|| text.get(word.len()..))?
            })
            .is_some()
    })
}

/// Whether `body` shows `Reference #18.2d351ab8.1557333295.a4e16ab`. A bare `Reference #4821` is
/// not Akamai's.
pub(super) fn has_reference_number(body: &[u8]) -> bool {
    each_after(body, b"reference", |text| {
        let Some(rest) = text.trim_ascii_start().strip_prefix(b"#") else {
            return false;
        };
        REFERENCE_FIELDS
            .iter()
            .try_fold(rest, |rest, (separator, accepts, lengths)| {
                let rest = rest.strip_prefix(*separator)?;
                let run = rest.iter().take_while(|byte| accepts(byte)).count();
                lengths.contains(&run).then(|| rest.get(run..))?
            })
            .is_some()
    })
}

/// Whether `found` holds for the text after any occurrence of `needle`.
fn each_after(haystack: &[u8], needle: &[u8], found: impl Fn(&[u8]) -> bool) -> bool {
    let mut from = 0;
    while let Some(offset) = haystack.get(from..).and_then(|tail| find_ci(tail, needle)) {
        let after = from + offset + needle.len();
        if haystack.get(after..).is_some_and(&found) {
            return true;
        }
        from += offset + 1;
    }
    false
}

fn skip_gap(text: &[u8]) -> Option<&[u8]> {
    let mut rest = text;
    while let Some((&byte, tail)) = rest.split_first() {
        if byte.is_ascii_whitespace() {
            rest = tail;
        } else if byte == b'<' {
            let close = tail.iter().position(|&other| other == b'>')?;
            rest = tail.get(close + 1..)?;
        } else {
            break;
        }
    }
    (rest.len() < text.len()).then_some(rest)
}
