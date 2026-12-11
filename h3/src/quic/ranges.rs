/// Disjoint, merged ranges of `u64`, inclusive at both ends, kept in ascending order and capped
/// at a number of ranges: past the cap the lowest go, so a peer cannot grow it without bound.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Ranges {
    ranges: Vec<(u64, u64)>,
}

impl Ranges {
    pub(crate) fn insert(&mut self, low: u64, high: u64, cap: usize) {
        let start = self
            .ranges
            .partition_point(|&(_, end)| end.saturating_add(1) < low);
        let stop = self
            .ranges
            .partition_point(|&(begin, _)| begin <= high.saturating_add(1));
        let stop = stop.max(start);
        let touching = self.ranges.get(start..stop).unwrap_or_default();
        let merged =
            (touching.iter()).fold((low, high), |(merged_low, merged_high), &(begin, end)| {
                (merged_low.min(begin), merged_high.max(end))
            });
        self.ranges.splice(start..stop, [merged]);
        if self.ranges.len() > cap {
            self.ranges.drain(..self.ranges.len() - cap);
        }
    }

    pub(crate) fn contains(&self, value: u64) -> bool {
        let at = self.ranges.partition_point(|&(_, end)| end < value);
        self.ranges
            .get(at)
            .is_some_and(|&(start, _)| start <= value)
    }

    /// Removes every value up to and including `value`.
    pub(crate) fn remove_through(&mut self, value: u64) {
        self.ranges.retain(|&(_, end)| end > value);
        if let Some(first) = self.ranges.first_mut() {
            first.0 = first.0.max(value.saturating_add(1));
        }
    }

    pub(crate) fn largest(&self) -> Option<u64> {
        self.ranges.last().map(|&(_, end)| end)
    }

    /// The end of the range starting at `start`, if one does.
    pub(crate) fn run_from(&self, start: u64) -> Option<u64> {
        let at = self.ranges.partition_point(|&(_, end)| end < start);
        let &(low, high) = self.ranges.get(at)?;
        (low <= start).then_some(high)
    }

    /// Removes `low..=high`.
    pub(crate) fn remove_range(&mut self, low: u64, high: u64) {
        let kept = self
            .ranges
            .iter()
            .flat_map(|&(start, end)| cut(start, end, low, high));
        self.ranges = kept.collect();
    }

    /// The start of the first range beginning after `value`.
    pub(crate) fn next_start(&self, value: u64) -> Option<u64> {
        let at = self.ranges.partition_point(|&(start, _)| start <= value);
        self.ranges.get(at).map(|&(start, _)| start)
    }

    /// The ranges, highest first, as an ACK frame lists them.
    pub(crate) fn descending(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.ranges.iter().rev().copied()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }
}

/// `start..=stop` without `low..=high`: none, one or two ranges.
pub(crate) fn cut(start: u64, stop: u64, low: u64, high: u64) -> Vec<(u64, u64)> {
    if high < start || low > stop {
        return vec![(start, stop)];
    }
    let before = (low > start).then(|| (start, low - 1));
    let after = (high < stop).then(|| (high + 1, stop));
    before.into_iter().chain(after).collect()
}

#[cfg(test)]
mod tests {
    use super::Ranges;

    #[test]
    fn ranges_merge_and_drop_the_lowest_past_the_cap() {
        let mut ranges = Ranges::default();
        for (low, high) in [(5, 6), (1, 2), (3, 4), (10, 12), (8, 8)] {
            ranges.insert(low, high, 8);
        }
        let all: Vec<_> = ranges.descending().collect();
        assert_eq!(all, [(10, 12), (8, 8), (1, 6)]);
        assert!(ranges.contains(4) && !ranges.contains(7));
        assert_eq!(ranges.run_from(3), Some(6));
        ranges.insert(20, 20, 2);
        assert_eq!(
            ranges.descending().collect::<Vec<_>>(),
            [(20, 20), (10, 12)]
        );
        ranges.remove_range(11, 11);
        assert_eq!(
            ranges.descending().collect::<Vec<_>>(),
            [(20, 20), (12, 12), (10, 10)]
        );
        ranges.remove_through(11);
        assert_eq!(
            ranges.descending().collect::<Vec<_>>(),
            [(20, 20), (12, 12)]
        );
    }
}
