# dilf4s authenticated dictionary: binary Patricia Merkle trie (v1)

Status: normative (v1), reviewed 2026-10-29. Replaces the 16-ary Merkle-Patricia trie and the separate sparse Merkle tree for the generic
fixed-length and variable-length key cases. (The Poseidon sparse Merkle tree used by zk opcodes is specified separately.)
Refusals (their kinds, normative fields and the work allowed before them) follow `conformance.md`.

## 1. Keys and modes

A key is a byte string supplied by the caller. The trie never hashes keys; callers who want uniformly distributed keys
(for example to bound depth against adversarial inputs) hash them before inserting.

| Mode | Keys | Notes |
|---|---|---|
| `fixed(n)` | exactly `n` bytes, `1 <= n <= 1024` | no key is a prefix of another, so branch nodes never carry a value |
| `variable(max)` | `0..max` bytes, `max <= 65535` | a key may be a prefix of another; it is stored in the value slot of the branch at its end |

A key's **path** is its bits, most significant bit first: byte 0 bit 7, byte 0 bit 6, …, giving `8 * len` bits.

## 2. Nodes

Runs of bits shared by every key below a node are compressed into that node's **segment**; there are no separate
extension nodes.

```
Leaf(segment, valueHash)
Branch(segment, valueHash?, left?, right?)     -- left follows bit 0, right follows bit 1
```

**Branch invariant:** a branch has **two** children, or **one** child **and** a value. In `fixed` mode every branch
has two children and no value. With maximal segments this makes the shape a function of the key set alone: nodes
exist exactly where keys diverge or where a key ends and others continue, so the root does not depend on insertion
order.

The bits of a node's subtree are as follows:
- **Leaf:** the path bits remaining below its parent, after the parent's branch bit. A leaf's key ends exactly at the end of its segment.
- **Branch:** its segment, then the branch bit that chooses the child. Its value slot, which only exists in variable mode, holds the key that ends exactly after the segment. A missing child means no key continues with that bit.

The empty trie has no nodes.

**Segments** are encoded as `{ "n": bitLength, "b": bytes }`. The bits sit in `b` MSB-first, padded with zero bits to a whole byte, and any padding bit that isn't zero is invalid.

## 3. Hashing

With hash function `H` and tagged hashing (`docs/specs/canonical-encoding.md` §4):

| Item | Hash |
|---|---|
| value | `valueHash(b) = taggedHash_H("dilf4s/trie/value/v1", b)` over the value's bytes `b`: `commit(v)` (below) for a value `v` (`Trie.putCanonical`), or the bytes themselves for a trie of opaque byte values (`Trie.putValue`, as the conformance vectors do) |
| leaf | `taggedHash_H("dilf4s/trie/leaf/v1", encode({ "s": segment, "v": valueHash }))` |
| branch | `taggedHash_H("dilf4s/trie/branch/v1", encode({ "s": segment, "v"?: valueHash, "l"?: leftHash, "r"?: rightHash }))` (absent fields are omitted) |
| empty trie root | `taggedHash_H("dilf4s/trie/empty/v1", "")` |

The root of a non-empty trie is the hash of its top node. Values are stored outside the nodes; a node commits only to the value's hash.

## 4. Proofs: partial tries

A proof is a **partial trie**, a tree of:

```
Stub(hash)                                     -- an unexplored subtree, given only by its hash
Leaf(segment, valueHash)
Branch(segment, valueHash?, left, right)       -- children are partial nodes
Empty                                          -- only as the whole proof of an empty trie
```

**Decoding** (§5) checks everything a reader can see without the mode, and refuses a violation as malformed
(`Encoding`): the record shapes, segment lengths and zero padding, the branch invariant (§2: a branch record's
children and value), the pre-order structure, and no trailing records. `Empty` exists only as the whole proof, the
empty array, so it cannot appear below the top. A proof heavier than `MaxProofWeight` (2^24) is `Encoding`, refused
before it is decoded (`conformance.md` §5). Claimed values (a value, a listing's values) heavier than `MaxProofWeight`
together are `TooLarge`, refused before any is hashed and before the proof is decoded. No producer emits a proof
heavier than `MaxProofWeight`: proving or encoding one is `TooLarge`.

**Verification against `root`** takes the mode. After the arguments' own checks (the root's width among them,
`conformance.md` §5), a proof meets three checks in this order, and the first it fails is the refusal:
1. Decoding, as above: `Encoding`.
2. Check what the mode decides, and refuse a violation as `InvalidProof`: a fixed-mode leaf ends exactly at the key length; a variable-mode leaf or branch value ends on a byte boundary within it; fixed mode has no branch values; and no path is longer than the key length. Nodes are checked in pre-order, each by where its segment ends (saturated at 2^63 - 1): a leaf by that end (`LeafEnd`); a branch by its children first (`BranchChildren`), then its value (`BranchValue`), then whether it leaves a bit for a child (`BranchDepth`). The reason (`trie-proof-reason`, `proofs-errors.cddl`) names the end and the mode.
3. Compare the partial trie's hash with `root`: a stub contributes its hash, and other nodes hash per §3. A different hash is `RootMismatch`, a well-formed proof of another trie. So a decoded proof that breaks the mode is `InvalidProof` against any root of the right width (in the JLVM, an error rather than `false`).

Once the caller's arguments and the proof's weight have passed, step 2 is checked over the whole partial trie before
step 1 hashes any node: a proof that breaks the mode anywhere is `InvalidProof`, whatever root it is checked against,
and is refused before any node is hashed (`conformance.md` §5, "its structure before its root").

A partial trie built in memory rather than decoded has not met the decoder, so verification also checks the branch
invariant, as `InvalidProof`. For a decoded proof that check cannot fail. The `malformed` vectors record the kind for
each rule.

**Answering a lookup** for key `k` after verification: walk `k`'s path from the top node.
- **Mismatch.** If `k`'s bits differ from a node's segment, or `k` ends inside the segment: **absent**.
- **Leaf.** If the segment is fully consumed at a leaf: **present** with the leaf's value hash when `k` also ends there, otherwise **absent**.
- **Branch.** If the segment is fully consumed at a branch:
  - if `k` ends there, it's **present** with the slot's value hash, or **absent** if the slot is empty;
  - otherwise take the next bit and continue into that child, or answer **absent** if the branch has no child for that bit.
- **Stub.** Reaching a stub means the proof **does not cover** `k`. That's a distinct result, never "absent".
- **Empty.** An `Empty` proof means every key is absent.

**Prefix query** for prefix `p`: walk to the node whose subtree holds exactly the keys starting with `p`. If any stub lies inside that subtree, the proof doesn't cover `p`. Otherwise every key/value-hash pair under `p` is listed, and the list is **complete**, because the expanded subtree hashes to the committed value.

**Range query** for `[from, until)`, with `until` absent meaning unbounded. Keys are compared in bitwise lexicographic
order, a proper prefix before its extensions. Walk every subtree not wholly outside the bounds, each bound read alone:
the subtree of keys starting with `s` is skipped only when it lies wholly below `from` (`from` does not start with
`s`, and `s` sorts before `from`) or wholly above `until` (`until <= s`). Then:
- a stub there means the proof doesn't cover the range;
- otherwise every key/value-hash pair with `from <= key < until` is listed, in key order.

The test reads each bound alone, so it walks subtrees that no key of the range can reach when the range is empty:
for `from >= until`, every subtree whose path is a prefix of `from` and a proper prefix of `until` (the top node,
unless `until` is empty). A stub there makes the empty range not covered, as for any range; with none, the answer is
the complete, empty listing.

The list is **complete**, including when it is empty, because every subtree that could hold such a key is expanded.
`from` and `until` are bit strings and need not be keys.

**Listing checks** (`trie_prefix_verify`, `trie_range_verify`; `jlvm.md` §6) decide whether a claimed listing is
exactly the proven one. Their work is **linear in the proof's weight plus the lengths of the prefix or bounds and of the
claimed keys**, however long the keys and however many share a long prefix. Every operand is charged by weight, so
the gas pays for the work. Rebuilding each node's path and comparing it with the bounds from bit 0 is quadratic in the
proof's depth, as is building the listing before comparing it. On a chain of keys `00^k`, each a prefix of the next,
both cost Θ(N²) bits for N records. Conforming implementations instead:
- **Carry the comparison with each bound down the walk.** A path is a prefix of a bound, or has sorted below or above
  it for good, so each node compares only the bits it adds: its segment, then the bit to a child.
- **Locate a prefix in place.** Compare each segment on the way with the prefix at its offset, never copying either.
- **Read every bit in O(1).** An operand held as a rope of appends, whose indexing costs its depth, is flattened once
  first. A bound or prefix past the longest path any mode allows (524,280 bits) is read no further than that, since
  every path compares with it as with its first 524,281 bits.
- **Compare the claim as the walk reaches each key.** Its next entry's key length comes first, so the key bits compared
  never exceed the claim's. After the first difference the walk still goes on, since a stub anywhere in the query
  leaves it not covered, whatever the claim.

The answer is the same as building the listing and comparing it. A listing that is returned rather than checked costs
its own size as well.

A single-key proof is the partial trie expanded along that key's path, with every sibling as a stub. Batch, prefix, range and mixed proofs are the union of their paths, so shared nodes appear once.

## 5. Proof encoding

A proof is a canonical **array** of node records in pre-order: each branch record is followed by the records of its
present children, left before right. Keeping the encoding flat means proof depth is never bounded by the canonical
model's nesting limit, so deep variable-mode tries stay provable.

The normative shape is `shared/schemas/trie.cddl`. It is reproduced here verbatim and checked by a test; generated wire types live in `xyz.kd5ujc.models.trie`:

```cddl
; dilf4s binary Patricia trie proofs, v1 (docs/specs/trie.md sections 2 and 5). Normative for shape.
; A proof is a flat array of node records in pre-order. Invariants the shape cannot express (zero padding bits,
; len(b) == ceil(n / 8), pre-order structure, masks consistent with present children, no trailing records) are
; checked by the domain decoder, not by these types.

trie-proof = [* trie-record]

trie-record = trie-stub / trie-leaf / trie-branch

trie-stub = { "h": bytes }

trie-leaf = {
  "s": trie-segment,
  "v": bytes,
}

trie-branch = {
  "s": trie-segment,
  ? "v": bytes,
  "c": trie-children,
}

trie-children = &(left: 1, right: 2, both: 3)

trie-segment = {
  "n": 0..9223372036854775807,
  "b": bytes,
}

; A node commitment (hashed under the leaf or branch tag, section 3) and a stored node record (section 6). A leaf
; has exactly "s" and "v"; a branch has "s" and either two of "l"/"r", or one of them and "v". The shape cannot tell
; the two apart, and need not: the hash tag (or, in storage, the presence of children) does.
trie-node = {
  "s": trie-segment,
  ? "v": bytes,
  ? "l": bytes,
  ? "r": bytes,
}
```

Decoders rebuild the tree with an explicit stack and reject trailing records, missing children, a mask inconsistent
with the branch invariant, and any record that matches none of the three shapes.

**Value commitment.** A value `v` becomes leaf or value bytes as `commit(v)`:
- `0x00 ‖ b` for a byte string `b`;
- `0x01 ‖ cbor(v)` for any other value (`canonical-encoding.md` §2).

The tag keeps the mapping injective. Untagged, the bytes `0x6161` and the text `"a"` (whose CBOR is `0x6161`) would
commit identically, and a proof of one would verify a claim of the other.

Values travel separately. To check a value `x` against a proven `valueHash`, compute `valueHash` of its bytes and
compare.

**Privacy note.** A value hash does not hide a low-entropy value (a boolean, a small amount, an enum state): it can be
recovered by hashing candidates. Proofs also reveal the key bits along the queried paths, including a neighbouring
key's prefix in an absence proof. A salted value mode (hash over a per-entry random salt plus the value, salt held by
the client) is a possible extension; it is not part of v1.

## 6. Storage (informative)

Nodes are stored by digest and shared across versions, each as a 4-byte big-endian reference count followed by the canonical CBOR of its `trie-node` record (re-hashed and checked when loaded). Each retained version records its root. A node's reference count is the number of live parents plus the number of retained versions whose root it is. A commit writes its new nodes and increments the counts of the existing nodes they reference, all in one atomic batch. Pruning a version decrements its root's count, and any node whose count reaches zero is deleted and its children decremented, iteratively, in the same batch.

A node's digest is content a peer may choose (a snapshot's nodes), so implementations key every in-memory collection of nodes, counts or staged changes by the digest's unsigned bytewise order, never by a hash of it: a 32-bit hash code of the bytes can be ground to collide, and a hashed map of colliding keys costs linear time per operation. Each operation then makes O(log n) comparisons whatever the digests.
