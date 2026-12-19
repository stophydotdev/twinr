use std::ops::RangeInclusive;

struct Field {
    after_dot: bool,
    accepts: fn(&u8) -> bool,
    length: RangeInclusive<usize>,
}

/// Akamai's reference number: a version, a hex id, a timestamp and a hex id, dot-separated.
const REFERENCE_FIELDS: [Field; 4] = [
    Field {
        after_dot: false,
        accepts: u8::is_ascii_digit,
        length: 1..=3,
    },
    Field {
        after_dot: true,
        accepts: u8::is_ascii_hexdigit,
        length: 6..=8,
    },
    Field {
        after_dot: true,
        accepts: u8::is_ascii_digit,
        length: 8..=10,
    },
    Field {
        after_dot: true,
        accepts: u8::is_ascii_hexdigit,
        length: 5..=8,
    },
];

pub(crate) fn find_ci(haystack: &[u8], needle: &[u8]) -> Option<usize> {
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
        text.trim_ascii_start()
            .strip_prefix(b"#")
            .is_some_and(|rest| edge_id_at(rest, &[b"."]))
    })
}

/// Whether `body` shows an Akamai edge id such as `18.2d351ab8.1557333295.a4e16ab`, its dots
/// written as `.` or `&#46;`, however the page labels it: `Reference #`, `Reference Error:`,
/// `Incident Number:` or nothing at all.
pub(super) fn has_edge_id(body: &[u8]) -> bool {
    let mut dots = body
        .iter()
        .enumerate()
        .filter(|(_, byte)| matches!(byte, b'.' | b'&'));
    dots.any(|(dot, _)| {
        let digits = body.get(..dot).unwrap_or_default();
        let run = digits
            .iter()
            .rev()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        let before = digits
            .len()
            .checked_sub(run + 1)
            .and_then(|at| digits.get(at));
        let starts = before.is_none_or(|byte| !byte.is_ascii_alphanumeric() && *byte != b'.');
        let from = digits.len() - run;
        (1..=3).contains(&run)
            && starts
            && body
                .get(from..)
                .is_some_and(|text| edge_id_at(text, EDGE_ID_DOTS))
    })
}

const EDGE_ID_DOTS: &[&[u8]] = &[b".", b"&#46;"];

fn edge_id_at(text: &[u8], dots: &[&[u8]]) -> bool {
    REFERENCE_FIELDS
        .iter()
        .try_fold(text, |rest, field| {
            let rest = if field.after_dot {
                dots.iter().find_map(|dot| rest.strip_prefix(*dot))?
            } else {
                rest
            };
            let run = rest.iter().take_while(|byte| (field.accepts)(byte)).count();
            field.length.contains(&run).then(|| rest.get(run..))?
        })
        .is_some()
}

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
