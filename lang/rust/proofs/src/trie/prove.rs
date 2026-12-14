//! The prover (docs/specs/trie.md section 4; Scala's `Trie.prove`): a trie built from its entries, and the partial trie
//! that answers keys, prefixes and ranges. A proof expands every node a query's walk reaches, and only those: a key's
//! path, the whole subtree under a prefix, and every subtree that meets a range, as the verifier's own walks reach
//! them. Every other node is a stub, so a single-key proof has every sibling of its path as a stub, and the proof of
//! several queries is the union of their walks, each node once.
//!
//! Every walk uses an explicit stack, and nothing recurses on the trie's depth.

use alloc::vec;
use alloc::vec::Vec;

use dilf4s_core::generated::trie::{TrieBranch, TrieChildren, TrieLeaf, TrieRecord, TrieSegment, TrieStub};
use dilf4s_core::hash::{Digest, Hasher};

use super::build::{Made, fold, paths, sorted};
use super::proof::{advance, meets, record_weight};
use super::{KeyMode, TrieError, TrieHashing, TrieProof};
use crate::bits::{Bits, intersects};

/// A node of a built trie, with its hash.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Node<H: Hasher> {
    hash: Digest<H>,
    shape: Shape<H>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Shape<H: Hasher> {
    Leaf { segment: Bits, value: Digest<H> },
    Branch { segment: Bits, value: Option<Digest<H>>, left: Option<usize>, right: Option<usize> },
}

/// A trie built from its entries in one pass (Scala's `Trie.fromEntries`): its root, and proofs of its keys, prefixes
/// and ranges ([`Trie::prove`]). Its nodes are kept children first, the root last.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trie<H: Hasher> {
    mode: KeyMode,
    nodes: Vec<Node<H>>,
    empty: Digest<H>,
}

impl<H: Hasher> Trie<H> {
    /// The trie holding `entries` (later duplicates win), each key checked against `mode` in order (`InvalidKey`) before
    /// any is copied, as [`super::root_from_entries`] checks them.
    pub fn from_entries<'a>(
        hashing: &TrieHashing<H>,
        mode: KeyMode,
        entries: impl IntoIterator<Item = (&'a [u8], Digest<H>)>,
    ) -> Result<Self, TrieError>
    where
        H: 'a,
    {
        let entries = sorted(mode, entries)?;
        let es = paths(mode, &entries)?;
        let mut nodes: Vec<Node<H>> = Vec::with_capacity(es.len().saturating_mul(2));
        fold(&es, |made| {
            let node = match made {
                Made::Leaf(segment, value) => {
                    Node { hash: hashing.leaf(&segment, value), shape: Shape::Leaf { segment, value: value.clone() } }
                }
                Made::Branch(segment, value, left, right) => {
                    let hash_of = |c: Option<usize>| c.and_then(|c| nodes.get(c)).map(|n| &n.hash);
                    let hash = hashing.branch(&segment, value.as_ref(), hash_of(left), hash_of(right));
                    Node { hash, shape: Shape::Branch { segment, value, left, right } }
                }
            };
            nodes.push(node);
            nodes.len().saturating_sub(1)
        })?;
        Ok(Self { mode, nodes, empty: hashing.empty() })
    }

    /// The key mode.
    pub const fn mode(&self) -> KeyMode {
        self.mode
    }

    /// The root: the empty trie's hash when it holds nothing.
    pub fn root(&self) -> Digest<H> {
        self.nodes.last().map_or_else(|| self.empty.clone(), |n| n.hash.clone())
    }

    /// Whether the trie holds nothing.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// The partial trie answering `keys`, `prefixes` and `ranges` (`[from, until)`, no `until` unbounded), as Scala's
    /// `Trie.prove` takes them. Each key is checked against the mode first, in order, by its length alone (`InvalidKey`);
    /// prefixes and bounds are bit strings, never checked. A proof heavier than [`crate::MAX_PROOF_WEIGHT`], which every
    /// verifier would refuse, is never made: `TooLarge`. The proof of the empty trie is empty, whatever the queries, and
    /// is made without reading one. Each query's path is made when its walk runs and dropped after it, so a proof holds
    /// one query's path at a time.
    pub fn prove(
        &self,
        keys: &[&[u8]],
        prefixes: &[&[u8]],
        ranges: &[(&[u8], Option<&[u8]>)],
    ) -> Result<TrieProof<H>, TrieError> {
        keys.iter().try_for_each(|k| self.mode.check_key(k))?;
        if self.is_empty() {
            return TrieProof::from_records(&[]);
        }
        let mut open = vec![false; self.nodes.len()];
        for key in keys {
            self.open_key(&mut open, &Bits::from_bytes(key));
        }
        for prefix in prefixes {
            self.open_prefix(&mut open, &Bits::from_bytes(prefix));
        }
        for (from, until) in ranges {
            let until = until.map(Bits::from_bytes);
            self.open_range(&mut open, &Bits::from_bytes(from), until.as_ref());
        }
        let records = self
            .records(&open, crate::MAX_PROOF_WEIGHT)
            .ok_or(TrieError::TooLarge { limit: crate::MAX_PROOF_WEIGHT })?;
        TrieProof::from_records(&records)
    }

    fn root_index(&self) -> Option<usize> {
        self.nodes.len().checked_sub(1)
    }

    fn shape(&self, i: usize) -> Option<&Shape<H>> {
        self.nodes.get(i).map(|n| &n.shape)
    }

    /// Opens the nodes on `path`'s walk (trie.md section 4, "Answering a lookup"): from the top, each node it reaches,
    /// until a leaf, a segment the key leaves, the key's end, or a missing child.
    fn open_key(&self, open: &mut [bool], path: &Bits) {
        let mut at = self.root_index();
        let mut pos = 0u64;
        while let Some(i) = at {
            set(open, i);
            let Some(Shape::Branch { segment, left, right, .. }) = self.shape(i) else { return };
            if !path.range_eq(pos, segment, 0, segment.len()) {
                return;
            }
            pos = pos.saturating_add(segment.len());
            let Some(bit) = path.get(pos) else { return };
            at = if bit { *right } else { *left };
            pos = pos.saturating_add(1);
        }
    }

    /// Opens the walk to the node whose subtree holds exactly the keys starting with `prefix`, and that whole subtree
    /// ("Prefix query"); a walk that leaves the prefix first opens the nodes up to where it does.
    fn open_prefix(&self, open: &mut [bool], prefix: &Bits) {
        let mut at = self.root_index();
        let mut pos = 0u64;
        while let Some(i) = at {
            set(open, i);
            let Some(Shape::Branch { segment, left, right, .. }) = self.shape(i) else { return };
            let remaining = prefix.len().saturating_sub(pos);
            if segment.range_eq(0, prefix, pos, remaining) {
                self.open_subtree(open, i);
                return;
            }
            if !prefix.range_eq(pos, segment, 0, segment.len()) {
                return;
            }
            pos = pos.saturating_add(segment.len());
            let Some(bit) = prefix.get(pos) else { return };
            at = if bit { *right } else { *left };
            pos = pos.saturating_add(1);
        }
    }

    /// Opens the subtree of node `top`.
    fn open_subtree(&self, open: &mut [bool], top: usize) {
        let mut todo = vec![top];
        while let Some(i) = todo.pop() {
            set(open, i);
            if let Some(Shape::Branch { left, right, .. }) = self.shape(i) {
                todo.extend(left.iter().chain(right.iter()));
            }
        }
    }

    /// Opens every node whose subtree meets `[from, until)` ("Range query"), as the verifier's range walk reaches them:
    /// nothing if the whole trie does not meet it. Each frame carries the length of its path's common prefix with each
    /// bound, extended only over the bits a node adds, so the walk is linear in the trie's size.
    fn open_range(&self, open: &mut [bool], from: &Bits, until: Option<&Bits>) {
        let Some(root) = self.root_index().filter(|_| intersects(&Bits::new(), from, until)) else { return };
        let common = |path: &Bits, known: u64, upto: u64, bound: &Bits| advance(path, known, upto, bound);
        let mut path = Bits::new();
        // (node, the path length above it, the bit that leads to it, the common prefixes at that length)
        let mut todo: Vec<(usize, u64, Option<bool>, u64, u64)> = vec![(root, 0, None, 0, 0)];
        while let Some((i, len, bit, cf, cu)) = todo.pop() {
            set(open, i);
            let Some(Shape::Branch { segment, left, right, .. }) = self.shape(i) else { continue };
            path.truncate(len);
            if let Some(b) = bit {
                path.push(b);
            }
            let (cf, cu) = (common(&path, cf, len, from), until.map_or(0, |u| common(&path, cu, len, u)));
            let above = path.len();
            path.extend(segment);
            let here = path.len();
            let (cf, cu) = (common(&path, cf, above, from), until.map_or(0, |u| common(&path, cu, above, u)));
            for (child, b) in [(right, true), (left, false)] {
                let Some(c) = child else { continue };
                path.push(b);
                let (f, u) = (common(&path, cf, here, from), until.map(|x| (x, common(&path, cu, here, x))));
                let meets = meets(&path, f, from, u);
                path.truncate(here);
                if meets {
                    todo.push((*c, here, Some(b), cf, cu));
                }
            }
        }
    }

    /// The pre-order records of the partial trie: an open node as itself, any other as a stub of its hash. `None` once
    /// their weight in the proof's value passes `limit`: each record is weighed as it is made, so a proof too heavy to
    /// make is never held.
    fn records(&self, open: &[bool], limit: u64) -> Option<Vec<TrieRecord>> {
        let mut records = Vec::new();
        // the records' array weighs 1
        let mut spent = 1u64;
        let mut todo: Vec<usize> = self.root_index().into_iter().collect();
        while let Some(i) = todo.pop() {
            let Some(node) = self.nodes.get(i) else { continue };
            let record = match &node.shape {
                _ if !open.get(i).copied().unwrap_or(false) => {
                    TrieRecord::TrieStub(TrieStub { h: node.hash.as_bytes().to_vec() })
                }
                Shape::Leaf { segment, value } => {
                    TrieRecord::TrieLeaf(TrieLeaf { s: wire(segment), v: value.as_bytes().to_vec() })
                }
                Shape::Branch { segment, value, left, right } => {
                    let c = match (left, right) {
                        (Some(_), Some(_)) => TrieChildren::Both,
                        (Some(_), None) => TrieChildren::Left,
                        (None, _) => TrieChildren::Right,
                    };
                    // the left child's records come first
                    todo.extend(right.iter().chain(left.iter()));
                    let v = value.as_ref().map(|d| d.as_bytes().to_vec());
                    TrieRecord::TrieBranch(TrieBranch { s: wire(segment), v, c })
                }
            };
            spent = spent.saturating_add(record_weight(&record));
            if spent > limit {
                return None;
            }
            records.push(record);
        }
        Some(records)
    }
}

fn set(open: &mut [bool], i: usize) {
    if let Some(o) = open.get_mut(i) {
        *o = true;
    }
}

fn wire(bits: &Bits) -> TrieSegment {
    TrieSegment { n: bits.len(), b: bits.padded_bytes().to_vec() }
}
