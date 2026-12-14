//! A trie from its entries (Scala's `Trie.fromEntries`), built with an explicit work stack: its root, or its nodes for
//! the prover ([`super::prove`]).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use dilf4s_core::hash::{Digest, Hasher};

use super::{KeyMode, TrieError, TrieHashing, TrieNodeReason};
use crate::bits::Bits;

enum Work<H: Hasher> {
    /// Build the subtree of `entries[lo..hi]`, whose keys share their first `offset` bits.
    Build { lo: usize, hi: usize, offset: u64 },
    /// Make a branch from the results its children left on the stack (right on top).
    Combine { segment: Bits, value: Option<Digest<H>>, left: bool, right: bool },
}

/// The keys of `entries` as paths under `mode`, in key order, each checked against the mode in order.
pub(crate) fn paths<H: Hasher>(
    mode: KeyMode,
    entries: &BTreeMap<Vec<u8>, Digest<H>>,
) -> Result<Vec<(Bits, &Digest<H>)>, TrieError> {
    entries.iter().map(|(k, v)| mode.path(k).map(|p| (p, v))).collect()
}

/// A node of the trie being built, its children already made into `T`s.
pub(crate) enum Made<'e, H: Hasher, T> {
    /// A leaf: the rest of its key, and its value hash.
    Leaf(Bits, &'e Digest<H>),
    /// A branch: its segment, the value of the key ending at it, and its children.
    Branch(Bits, Option<Digest<H>>, Option<T>, Option<T>),
}

/// The trie of `es` (distinct paths in key order), folded bottom up by `make`: every node is made after its children,
/// and the root last. `None` for no entries.
pub(crate) fn fold<'e, H: Hasher, T>(
    es: &[(Bits, &'e Digest<H>)],
    mut make: impl FnMut(Made<'e, H, T>) -> T,
) -> Result<Option<T>, TrieError> {
    if es.is_empty() {
        return Ok(None);
    }
    let mut work = alloc::vec![Work::Build { lo: 0, hi: es.len(), offset: 0 }];
    let mut results: Vec<T> = Vec::new();
    let missing = || TrieError::InvalidNode { reason: TrieNodeReason::BuilderState };
    while let Some(w) = work.pop() {
        match w {
            Work::Build { lo, hi, offset } => {
                let group = es.get(lo..hi).ok_or_else(missing)?;
                let (Some((first, first_value)), Some((last, _))) = (group.first(), group.last()) else {
                    return Err(missing());
                };
                if group.len() == 1 {
                    results.push(make(Made::Leaf(first.slice(offset, first.len()), *first_value)));
                    continue;
                }
                let common = first.common_prefix_from(offset, last, offset);
                let pos = offset.saturating_add(common);
                let segment = first.slice(offset, pos);
                // the key ending here sorts first; the rest split by the next bit, zeros first
                let (value, start) =
                    if first.len() == pos { (Some((*first_value).clone()), lo.saturating_add(1)) } else { (None, lo) };
                let rest = es.get(start..hi).ok_or_else(missing)?;
                let split = start.saturating_add(rest.partition_point(|(k, _)| k.get(pos) != Some(true)));
                let (left, right) = (split > start, hi > split);
                work.push(Work::Combine { segment, value, left, right });
                let next = pos.saturating_add(1);
                if right {
                    work.push(Work::Build { lo: split, hi, offset: next });
                }
                if left {
                    work.push(Work::Build { lo: start, hi: split, offset: next });
                }
            }
            Work::Combine { segment, value, left, right } => {
                let r = if right { Some(results.pop().ok_or_else(missing)?) } else { None };
                let l = if left { Some(results.pop().ok_or_else(missing)?) } else { None };
                results.push(make(Made::Branch(segment, value, l, r)));
            }
        }
    }
    results.pop().map(Some).ok_or_else(missing)
}

/// The root of the trie holding `entries` (later duplicates win), each key checked against `mode` in order before any is
/// copied.
pub fn root_from_entries<'a, H: Hasher + 'a>(
    hashing: &TrieHashing<H>,
    mode: KeyMode,
    entries: impl IntoIterator<Item = (&'a [u8], Digest<H>)>,
) -> Result<Digest<H>, TrieError> {
    root_from_sorted(hashing, mode, &sorted(mode, entries)?)
}

/// `entries` by key (later duplicates win), each key checked against `mode` in order by its length, before any is
/// copied or compared.
pub(crate) fn sorted<'a, H: Hasher + 'a>(
    mode: KeyMode,
    entries: impl IntoIterator<Item = (&'a [u8], Digest<H>)>,
) -> Result<BTreeMap<Vec<u8>, Digest<H>>, TrieError> {
    let checked =
        entries.into_iter().map(|(k, v)| mode.check_key(k).map(|()| (k, v))).collect::<Result<Vec<_>, _>>()?;
    let mut sorted: BTreeMap<Vec<u8>, Digest<H>> = BTreeMap::new();
    for (k, v) in checked {
        sorted.insert(k.to_vec(), v);
    }
    Ok(sorted)
}

/// The root of the trie holding `entries`. For byte keys, `Vec<u8>` order is the trie's key order (a prefix before
/// its extensions).
pub fn root_from_sorted<H: Hasher>(
    hashing: &TrieHashing<H>,
    mode: KeyMode,
    entries: &BTreeMap<Vec<u8>, Digest<H>>,
) -> Result<Digest<H>, TrieError> {
    let es = paths(mode, entries)?;
    let root = fold(&es, |made| match made {
        Made::Leaf(segment, value) => hashing.leaf(&segment, value),
        Made::Branch(segment, value, l, r) => hashing.branch(&segment, value.as_ref(), l.as_ref(), r.as_ref()),
    })?;
    Ok(root.unwrap_or_else(|| hashing.empty()))
}
