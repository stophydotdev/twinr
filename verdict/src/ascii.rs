//! Case-insensitive byte searches that never copy the haystack.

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

pub(crate) fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    find_ci(haystack, needle).is_some()
}

pub(crate) fn starts_with_ci(text: impl AsRef<[u8]>, prefix: impl AsRef<[u8]>) -> bool {
    let (text, prefix) = (text.as_ref(), prefix.as_ref());
    text.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// Whether `words` occur in order, each pair separated by white space or tags and nothing else.
pub(crate) fn contains_phrase_ci(haystack: &[u8], words: &[&str]) -> bool {
    let Some((first, rest)) = words.split_first() else {
        return true;
    };
    let mut from = 0;
    while let Some(offset) = haystack
        .get(from..)
        .and_then(|tail| find_ci(tail, first.as_bytes()))
    {
        let after = from + offset + first.len();
        if haystack
            .get(after..)
            .is_some_and(|tail| words_follow(tail, rest))
        {
            return true;
        }
        from += offset + 1;
    }
    false
}

fn words_follow(text: &[u8], words: &[&str]) -> bool {
    words
        .iter()
        .try_fold(text, |text, word| {
            let text = skip_gap(text)?;
            starts_with_ci(text, word)
                .then(|| text.get(word.len()..))
                .flatten()
        })
        .is_some()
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

#[cfg(test)]
mod tests {
    use super::{contains_ci, contains_phrase_ci, find_ci, starts_with_ci};

    #[test]
    fn searches_ignore_ascii_case_in_both_directions() {
        assert!(contains_ci(
            b"<TITLE>Just A Moment</TITLE>",
            b"just a moment"
        ));
        assert!(contains_ci(b"cf-chl-bypass", b"CF-CHL"));
        assert!(!contains_ci(b"just a mo", b"just a moment"));
    }

    #[test]
    fn empty_needle_matches_and_short_haystack_does_not_panic() {
        assert_eq!(find_ci(b"", b""), Some(0));
        assert!(contains_ci(b"abc", b""));
        assert!(!contains_ci(b"", b"abc"));
    }

    #[test]
    fn a_match_at_either_end_and_after_false_starts_is_found() {
        assert_eq!(find_ci(b"abc", b"ABC"), Some(0));
        assert_eq!(find_ci(b"xxabc", b"abc"), Some(2));
        assert_eq!(find_ci(b"ababab", b"abab"), Some(0));
        assert_eq!(find_ci(b"aab", b"ab"), Some(1));
        assert_eq!(find_ci(b"abab", b"abc"), None);
        assert_eq!(find_ci(b"xxab", b"abc"), None);
    }

    #[test]
    fn prefix_match_ignores_case_and_length() {
        assert!(starts_with_ci("X-KPSDK-CT", "x-kpsdk-"));
        assert!(!starts_with_ci("x-kp", "x-kpsdk-"));
    }

    #[test]
    fn a_phrase_may_span_tags_and_white_space_but_nothing_else() {
        let phrase = ["incapsula", "incident", "id"];
        assert!(contains_phrase_ci(b"Incapsula incident ID: 1", &phrase));
        assert!(contains_phrase_ci(
            b"x Incapsula <b>incident\n ID</b>",
            &phrase
        ));
        assert!(contains_phrase_ci(
            b"Incapsula Incapsula incident id",
            &phrase
        ));
        assert!(!contains_phrase_ci(b"Incapsula, incident ID", &phrase));
        assert!(!contains_phrase_ci(b"Incapsulaincident ID", &phrase));
        assert!(!contains_phrase_ci(b"Incapsula <incident ID", &phrase));
        assert!(!contains_phrase_ci(b"incident ID", &phrase));
    }
}
