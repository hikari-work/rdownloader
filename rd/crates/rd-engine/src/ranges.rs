//! Coalesced half-open byte-range set for `.part` resume tracking
//! (docs/rust-gpui/06-download-engine.md §6.2, 05-persistence-and-migration.md §4.4).

use serde_json::Value;

/// Half-open byte intervals `[start, end)`, sorted and merged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RangeSet {
    ranges: Vec<(u64, u64)>,
}

impl RangeSet {
    /// Empty range set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a set from arbitrary ranges, merging overlaps and dropping empty ones.
    #[must_use]
    pub fn from_ranges(ranges: impl IntoIterator<Item = (u64, u64)>) -> Self {
        let mut set = Self::new();
        for (start, end) in ranges {
            set.add_range(start, end);
        }
        set
    }

    /// Marks `[begin, begin + len)`; overflow is clamped to `u64::MAX`.
    pub fn mark(&mut self, begin: u64, len: u64) {
        let Some(end) = begin.checked_add(len) else {
            self.add_range(begin, u64::MAX);
            return;
        };
        self.add_range(begin, end);
    }

    /// Marks half-open `[begin, end)`.
    pub fn add_range(&mut self, begin: u64, end: u64) {
        if end <= begin {
            return;
        }
        let idx = self.ranges.partition_point(|(_, e)| *e < begin);
        let mut merged = (begin, end);
        let mut remove_end = idx;
        while remove_end < self.ranges.len() {
            let (s, e) = self.ranges[remove_end];
            if s > merged.1 {
                break;
            }
            merged.0 = merged.0.min(s);
            merged.1 = merged.1.max(e);
            remove_end += 1;
        }
        self.ranges.splice(idx..remove_end, [merged]);
    }

    /// True when `pos` is inside a marked range.
    #[must_use]
    pub fn contains(&self, pos: u64) -> bool {
        let idx = self.ranges.partition_point(|(_, e)| *e <= pos);
        idx < self.ranges.len() && self.ranges[idx].0 <= pos
    }

    /// Marked ranges as stored (`[[start, end], ...]`).
    #[must_use]
    pub fn skippable_ranges(&self) -> Vec<(u64, u64)> {
        self.ranges.clone()
    }

    /// Borrowed marked ranges.
    #[must_use]
    pub fn ranges(&self) -> &[(u64, u64)] {
        &self.ranges
    }

    /// Total marked bytes.
    #[must_use]
    pub fn total_marked(&self) -> u64 {
        self.ranges.iter().map(|(s, e)| e - s).sum()
    }

    /// True when nothing is marked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Clears every marked range.
    pub fn reset(&mut self) {
        self.ranges.clear();
    }

    /// Unmarked half-open gaps within `[0, total)`.
    #[must_use]
    pub fn missing_ranges(&self, total: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut cursor = 0u64;
        for &(start, end) in &self.ranges {
            if start >= total {
                break;
            }
            if start > cursor {
                out.push((cursor, start.min(total)));
            }
            cursor = cursor.max(end);
            if cursor >= total {
                break;
            }
        }
        if cursor < total {
            out.push((cursor, total));
        }
        out
    }

    /// JSON view as `[[start, end], ...]`.
    #[must_use]
    pub fn to_json(&self) -> Value {
        Value::Array(
            self.ranges
                .iter()
                .map(|(s, e)| Value::Array(vec![Value::from(*s), Value::from(*e)]))
                .collect(),
        )
    }

    /// Parses `[[start, end], ...]`; invalid entries are skipped.
    ///
    /// # Errors
    ///
    /// Returns [`RangeError`] when the value is not an array of `[start, end]` pairs.
    pub fn from_json(value: &Value) -> Result<Self, RangeError> {
        let arr = value.as_array().ok_or(RangeError::NotArray)?;
        let mut set = Self::new();
        for item in arr {
            let pair = item.as_array().ok_or(RangeError::NotPair)?;
            if pair.len() != 2 {
                return Err(RangeError::NotPair);
            }
            let start = pair[0].as_u64().ok_or(RangeError::NotPair)?;
            let end = pair[1].as_u64().ok_or(RangeError::NotPair)?;
            set.add_range(start, end);
        }
        Ok(set)
    }

    /// Validates ranges against the known total and actual `.part` length.
    ///
    /// Drops ranges past `total_len` (when known) or past `part_len`, clips
    /// ranges that start before and end after `part_len`, then merges. Returns
    /// the number of original ranges dropped or clipped (docs 05 §4.4, 06 §6.2).
    pub fn validate_against(&mut self, total_len: Option<u64>, part_len: u64) -> usize {
        let limit = match total_len {
            Some(total) => part_len.min(total),
            None => part_len,
        };
        let mut dropped = 0usize;
        let mut kept: Vec<(u64, u64)> = Vec::with_capacity(self.ranges.len());
        for &(start, end) in &self.ranges {
            if start >= limit {
                dropped += 1;
                continue;
            }
            let clipped_end = end.min(limit);
            if clipped_end != end {
                dropped += 1;
            }
            if clipped_end > start {
                kept.push((start, clipped_end));
            }
        }
        self.ranges.clear();
        for (s, e) in kept {
            self.add_range(s, e);
        }
        dropped
    }
}

/// Range JSON parse failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RangeError {
    /// Top-level value is not an array.
    #[error("ranges must be a json array")]
    NotArray,
    /// Entry is not a `[start, end]` pair of unsigned integers.
    #[error("range entry must be a [start, end] pair")]
    NotPair,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mark_merges_overlaps_and_adjacent() {
        let mut set = RangeSet::new();
        set.mark(10, 5);
        set.mark(0, 4);
        assert_eq!(set.ranges(), &[(0, 4), (10, 15)]);
        set.mark(3, 8); // [3, 11) bridges the gap
        assert_eq!(set.ranges(), &[(0, 15)]);
        assert_eq!(set.total_marked(), 15);
        assert!(set.contains(0) && set.contains(14));
        assert!(!set.contains(15));
        set.mark(20, 0);
        assert!(!set.contains(20));
        set.add_range(15, 25);
        assert_eq!(set.ranges(), &[(0, 25)]);
    }

    #[test]
    fn missing_and_skippable_ranges_partition_total() {
        let mut set = RangeSet::new();
        set.add_range(0, 10);
        set.add_range(20, 30);
        assert_eq!(set.missing_ranges(40), vec![(10, 20), (30, 40)]);
        assert_eq!(set.skippable_ranges(), vec![(0, 10), (20, 30)]);
        let total: u64 = set.total_marked()
            + set
                .missing_ranges(40)
                .iter()
                .map(|(s, e)| e - s)
                .sum::<u64>();
        assert_eq!(total, 40);
        set.reset();
        assert!(set.is_empty());
        assert_eq!(set.missing_ranges(5), vec![(0, 5)]);
    }

    #[test]
    fn json_round_trip_and_invalid_input() {
        let mut set = RangeSet::new();
        set.mark(0, 4);
        set.mark(8, 2);
        let json = set.to_json();
        assert_eq!(json, serde_json::json!([[0, 4], [8, 10]]));
        let back = RangeSet::from_json(&json).unwrap();
        assert_eq!(back, set);
        assert_eq!(
            RangeSet::from_json(&serde_json::json!({})),
            Err(RangeError::NotArray)
        );
        assert_eq!(
            RangeSet::from_json(&serde_json::json!([[1]])),
            Err(RangeError::NotPair)
        );
        assert_eq!(
            RangeSet::from_json(&serde_json::json!([[1, "x"]])),
            Err(RangeError::NotPair)
        );
    }

    #[test]
    fn validate_drops_and_clips_against_part_and_total() {
        let mut set = RangeSet::from_ranges([(0, 100), (200, 300), (400, 500)]);
        // part shorter than first range end and total unknown
        assert_eq!(set.validate_against(None, 50), 3);
        assert_eq!(set.ranges(), &[(0, 50)]);
        // out-of-total range dropped even when part is long
        let mut set = RangeSet::from_ranges([(0, 100), (900, 1000)]);
        assert_eq!(set.validate_against(Some(200), 1000), 1);
        assert_eq!(set.ranges(), &[(0, 100)]);
        // part shorter than total clips valid range
        let mut set = RangeSet::from_ranges([(0, 100)]);
        assert_eq!(set.validate_against(Some(1000), 40), 1);
        assert_eq!(set.ranges(), &[(0, 40)]);
        let mut set = RangeSet::from_ranges([(500, 600)]);
        assert_eq!(set.validate_against(Some(1000), 10), 1);
        assert!(set.is_empty());
    }

    #[test]
    fn randomized_sequence_matches_naive_bitmap() {
        let mut seed = 0x1234_5678u64;
        let mut next = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            seed >> 33
        };
        let mut set = RangeSet::new();
        let mut bits = [false; 256];
        for _ in 0..200 {
            let start = next() % 128;
            let len = next() % 20;
            set.mark(start, len);
            for i in start..(start + len).min(256) {
                bits[i as usize] = true;
            }
            let expected: Vec<(u64, u64)> = {
                let mut out = Vec::new();
                let mut i = 0u64;
                while i < 256 {
                    if bits[i as usize] {
                        let s = i;
                        while i < 256 && bits[i as usize] {
                            i += 1;
                        }
                        out.push((s, i));
                    } else {
                        i += 1;
                    }
                }
                out
            };
            assert_eq!(set.ranges(), expected.as_slice());
            assert_eq!(
                set.total_marked(),
                bits.iter().filter(|b| **b).count() as u64
            );
            let missing = set.missing_ranges(256);
            let covered: u64 = set.total_marked() + missing.iter().map(|(s, e)| e - s).sum::<u64>();
            assert_eq!(covered, 256);
        }
    }
}
