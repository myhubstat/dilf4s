//! A compressed binary radix set. Arena links keep traversal and destruction stack-safe.

use alloc::vec::Vec;

/// Keys are prefix-free; byte access is constant time. Typed keys include their length before their payload.
pub(crate) trait Key {
    fn len(&self) -> usize;
    fn byte(&self, index: usize) -> u8;
    /// Where the key's bytes continue as one stored slice, and that slice: exactly [`Key::byte`] from that index to
    /// [`Key::len`], so a comparison reads it at once. By default there is none: every byte is read one at a time.
    fn run(&self) -> (usize, &[u8]) {
        (self.len(), &[])
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Work {
    pub bytes: usize,
    pub branches: usize,
}

impl Work {
    fn plus(self, other: Self) -> Self {
        Self { bytes: self.bytes.saturating_add(other.bytes), branches: self.branches.saturating_add(other.branches) }
    }
}

// A byte position and an offset avoid overflowing a machine-sized bit index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Bit {
    byte: usize,
    offset: u32,
}

impl Bit {
    fn right(self, key: &impl Key) -> bool {
        key.byte(self.byte) & (128u8 >> self.offset) != 0
    }
}

enum Node<'a, K> {
    Leaf(&'a K),
    Branch { bit: Bit, left: usize, right: usize, representative: &'a K },
}

impl<'a, K> Node<'a, K> {
    fn representative(&self) -> &'a K {
        match self {
            Self::Leaf(key) | Self::Branch { representative: key, .. } => key,
        }
    }
}

/// The deduplicating index lost a node it had linked: the evaluator's own fault, never an input's
/// ([`crate::MalformedReason::IndexFault`]'s cause).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidIndex;

impl core::fmt::Display for InvalidIndex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the deduplicating index has no node it linked")
    }
}

impl core::error::Error for InvalidIndex {}

pub(crate) struct Index<'a, K> {
    nodes: Vec<Node<'a, K>>,
    root: Option<usize>,
}

/// The first bit at which `a` and `b` differ within their common length, and the bytes read to find it (both keys' up
/// to and including the first differing one): bytes before either key's [`Key::run`] one at a time, the runs side by
/// side.
fn differing(a: &impl Key, b: &impl Key) -> (Option<Bit>, Work) {
    let end = a.len().min(b.len());
    let ((from_a, run_a), (from_b, run_b)) = (a.run(), b.run());
    let start = from_a.max(from_b).min(end);
    let one_at_a_time = |mut range: core::ops::Range<usize>| range.find(|&i| a.byte(i) != b.byte(i));
    let first = one_at_a_time(0..start).or_else(|| {
        let rest = end.saturating_sub(start);
        let x = run_a.get(start.saturating_sub(from_a)..).and_then(|x| x.get(..rest));
        let y = run_b.get(start.saturating_sub(from_b)..).and_then(|y| y.get(..rest));
        match x.zip(y) {
            Some((x, y)) if x == y => None,
            Some((x, y)) => x.iter().zip(y).position(|(p, q)| p != q).map(|k| start.saturating_add(k)),
            // a run shorter than its key says: read as bytes
            None => one_at_a_time(start..end),
        }
    });
    match first {
        Some(i) => {
            let xor = a.byte(i) ^ b.byte(i);
            (
                Some(Bit { byte: i, offset: xor.leading_zeros() }),
                Work { bytes: i.saturating_add(1).saturating_mul(2), branches: 0 },
            )
        }
        None => (None, Work { bytes: end.saturating_mul(2), branches: 0 }),
    }
}

impl<'a, K: Key> Index<'a, K> {
    pub fn new() -> Self {
        Self { nodes: Vec::new(), root: None }
    }

    fn node(&self, index: usize) -> Result<&Node<'a, K>, InvalidIndex> {
        self.nodes.get(index).ok_or(InvalidIndex)
    }

    fn candidate(&self, key: &K, mut index: usize) -> Result<(&'a K, Work), InvalidIndex> {
        let mut work = Work::default();
        loop {
            match self.node(index)? {
                Node::Leaf(candidate) => return Ok((candidate, work)),
                Node::Branch { bit, left, right, representative } => {
                    work.branches = work.branches.saturating_add(1);
                    if bit.byte >= key.len() {
                        return Ok((representative, work));
                    }
                    work.bytes = work.bytes.saturating_add(1);
                    index = if bit.right(key) { *right } else { *left };
                }
            }
        }
    }

    pub fn contains(&self, key: &K) -> Result<(bool, Work), InvalidIndex> {
        let Some(root) = self.root else { return Ok((false, Work::default())) };
        let (candidate, walked) = self.candidate(key, root)?;
        let (difference, compared) = differing(key, candidate);
        Ok((difference.is_none(), walked.plus(compared)))
    }

    pub fn add(&mut self, key: &'a K) -> Result<(bool, Work), InvalidIndex> {
        let Some(root) = self.root else {
            self.root = Some(self.nodes.len());
            self.nodes.push(Node::Leaf(key));
            return Ok((true, Work::default()));
        };
        let (candidate, walked) = self.candidate(key, root)?;
        let (difference, compared) = differing(key, candidate);
        let mut work = walked.plus(compared);
        let Some(bit) = difference else { return Ok((false, work)) };
        let mut index = root;
        let mut parent = None;
        while let Node::Branch { bit: at, left, right, .. } = self.node(index)? {
            if *at >= bit {
                break;
            }
            let goes_right = at.right(key);
            work = work.plus(Work { bytes: 1, branches: 1 });
            parent = Some((index, goes_right));
            index = if goes_right { *right } else { *left };
        }
        let representative = self.node(index)?.representative();
        let leaf = self.nodes.len();
        self.nodes.push(Node::Leaf(key));
        let split = self.nodes.len();
        let branch = if bit.right(key) {
            Node::Branch { bit, left: index, right: leaf, representative }
        } else {
            Node::Branch { bit, left: leaf, right: index, representative: key }
        };
        self.nodes.push(branch);
        match parent {
            None => self.root = Some(split),
            Some((p, goes_right)) => match self.nodes.get_mut(p).ok_or(InvalidIndex)? {
                Node::Branch { left, right, .. } => {
                    if goes_right {
                        *right = split;
                    } else {
                        *left = split;
                    }
                }
                Node::Leaf(_) => return Err(InvalidIndex),
            },
        }
        Ok((true, work.plus(Work { bytes: 1, branches: 0 })))
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::panic_in_result_fn,
        reason = "test assertions report failures; Result propagates unexpected index errors"
    )]
    use super::{Index, InvalidIndex, Key, Work, differing};
    use alloc::{vec, vec::Vec};

    /// A typed key, its payload a run from byte 9 on, as the evaluator's keys are.
    struct Bytes(Vec<u8>);
    impl Key for Bytes {
        fn len(&self) -> usize {
            self.0.len()
        }
        fn byte(&self, index: usize) -> u8 {
            self.0.get(index).copied().unwrap_or(0)
        }
        fn run(&self) -> (usize, &[u8]) {
            (9, self.0.get(9..).unwrap_or_default())
        }
    }
    fn key(kind: u8, bytes: &[u8]) -> Bytes {
        let mut encoded = u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_be_bytes().to_vec();
        encoded.push(kind);
        encoded.extend_from_slice(bytes);
        Bytes(encoded)
    }

    /// The same bytes, read one at a time.
    struct Unrun<'a>(&'a Bytes);
    impl Key for Unrun<'_> {
        fn len(&self) -> usize {
            self.0.len()
        }
        fn byte(&self, index: usize) -> u8 {
            self.0.byte(index)
        }
    }

    /// A run starting elsewhere, or stored short of its key: the same first difference and the same bytes read.
    struct Shifted<'a>(&'a Bytes, usize, usize);
    impl Key for Shifted<'_> {
        fn len(&self) -> usize {
            self.0.len()
        }
        fn byte(&self, index: usize) -> u8 {
            self.0.byte(index)
        }
        fn run(&self) -> (usize, &[u8]) {
            (self.1, self.0.0.get(self.1..self.2).unwrap_or_default())
        }
    }

    #[test]
    fn runs_are_compared_as_bytes_are() {
        let payloads: [&[u8]; 9] = [&[], &[0], &[1], &[0, 0], &[0, 1], &[1, 0], &[7; 40], &[7; 41], &[0x80; 3]];
        let mut keys: Vec<Bytes> = payloads.iter().flat_map(|p| [key(4, p), key(5, p)]).collect();
        let mut late = vec![7; 40];
        late.push(8);
        keys.push(key(4, &late));
        let mut compared = 0;
        for a in &keys {
            for b in &keys {
                let bytes = differing(&Unrun(a), &Unrun(b));
                assert_eq!(differing(a, b), bytes, "runs from byte 9");
                for (from, to) in [(0, a.len()), (3, a.len()), (12, a.len()), (9, 10), (a.len(), a.len())] {
                    assert_eq!(differing(&Shifted(a, from, to), b), bytes, "a run of bytes {from} to {to}");
                    assert_eq!(differing(b, &Shifted(a, from, to)), bytes, "the other way round");
                }
                compared += 1;
            }
        }
        assert_eq!(compared, 19 * 19);
    }

    #[test]
    fn exact_empty_kind_and_zero_counts() -> Result<(), InvalidIndex> {
        let a = key(0, &[]);
        let b = key(1, &[]);
        let zero = key(0, &[0]);
        let mut index = Index::new();
        assert_eq!(index.add(&a)?, (true, Work::default()));
        assert_eq!(index.add(&a)?, (false, Work { bytes: 18, branches: 0 }));
        assert_eq!(index.add(&b)?, (true, Work { bytes: 19, branches: 0 }));
        assert_eq!(index.contains(&b)?, (true, Work { bytes: 19, branches: 1 }));
        assert!(!index.contains(&zero)?.0);
        assert!(index.add(&zero)?.0);
        assert!(index.contains(&zero)?.0);
        Ok(())
    }

    #[test]
    fn short_probe_stops_before_long_suffix() -> Result<(), InvalidIndex> {
        let keys: Vec<_> = (0u8..=255)
            .map(|n| {
                let mut bytes = vec![0; 4096];
                bytes.push(n);
                key(4, &bytes)
            })
            .collect();
        let short = key(4, &[]);
        let mut index = Index::new();
        for key in &keys {
            assert!(index.add(key)?.0);
        }
        let (found, work) = index.contains(&short)?;
        assert!(!found);
        assert_eq!(work, Work { bytes: 14, branches: 1 });
        assert_eq!(index.add(&short)?, (true, Work { bytes: 15, branches: 1 }));
        assert!(index.contains(&short)?.0);
        for key in &keys {
            assert!(index.contains(key)?.0);
        }
        Ok(())
    }

    #[test]
    fn exact_membership_and_duplicates_with_linear_work() -> Result<(), InvalidIndex> {
        let keys: Vec<_> = (0u16..1024).map(|n| key(4, &n.to_be_bytes())).collect();
        for reverse in [false, true] {
            let mut ordered: Vec<_> = keys.iter().collect();
            if reverse {
                ordered.reverse();
            }
            let mut index = Index::new();
            for key in ordered {
                let (added, work) = index.add(key)?;
                assert!(added);
                assert!(work.bytes <= key.len().saturating_mul(18).saturating_add(1));
                assert!(work.branches <= key.len().saturating_mul(16).saturating_add(1));
            }
            for key in &keys {
                let (found, work) = index.contains(key)?;
                assert!(found);
                assert!(work.bytes <= key.len().saturating_mul(10));
                assert!(work.branches <= key.len().saturating_mul(8).saturating_add(1));
                assert!(!index.add(key)?.0);
            }
            assert!(!index.contains(&key(4, &1024u16.to_be_bytes()))?.0);
        }
        Ok(())
    }
}
