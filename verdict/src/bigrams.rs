//! A one-pass summary of a body that rejects most absent markers without scanning for them.

const SLOTS: usize = 1 << 14;

/// Which case-folded byte pairs occur in a body. A marker whose pairs do not all occur cannot be in
/// the body. A marker whose pairs all occur may still be absent, so a hit needs a real search.
pub(crate) struct BigramIndex {
    seen: [bool; SLOTS],
}

impl BigramIndex {
    pub(crate) fn new(body: &[u8]) -> Self {
        let mut seen = [false; SLOTS];
        for (&first, &second) in body.iter().zip(body.iter().skip(1)) {
            mark(&mut seen, first, second);
        }
        Self { seen }
    }

    pub(crate) fn may_contain(&self, marker: &[u8]) -> bool {
        marker
            .iter()
            .zip(marker.iter().skip(1))
            .all(|(&first, &second)| self.seen.get(slot(first, second)).copied().unwrap_or(true))
    }
}

fn mark(seen: &mut [bool], first: u8, second: u8) {
    if let Some(cell) = seen.get_mut(slot(first, second)) {
        *cell = true;
    }
}

fn slot(first: u8, second: u8) -> usize {
    (usize::from(fold(first)) << 7) | usize::from(fold(second))
}

fn fold(byte: u8) -> u8 {
    (byte | 0x20) & 0x7F
}

#[cfg(test)]
mod tests {
    use super::BigramIndex;

    #[test]
    fn a_marker_in_the_body_is_never_rejected_whatever_its_case() {
        let index = BigramIndex::new(b"<p>x</p><TITLE>Just a Moment...</title>\xC3\xA9");
        assert!(index.may_contain(b"<title>just a moment"));
        assert!(index.may_contain(b"</p>"));
        assert!(index.may_contain(b"\xC3\xA9"));
    }

    #[test]
    fn a_marker_with_a_pair_the_body_lacks_is_rejected() {
        let index = BigramIndex::new(b"<html><body>hello</body></html>");
        assert!(!index.may_contain(b"captcha-delivery.com"));
    }

    #[test]
    fn markers_too_short_to_have_a_pair_are_never_rejected() {
        let index = BigramIndex::new(b"");
        assert!(index.may_contain(b"x"));
        assert!(index.may_contain(b""));
    }
}
