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

pub(crate) fn starts_with_ci(text: &str, prefix: &str) -> bool {
    text.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::{contains_ci, find_ci, starts_with_ci};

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
}
