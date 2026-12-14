# dilf4s Merkle tree (v1)

Status: normative. Conformance vectors: `shared/vectors/merkle_v3.json`.
Refusals (their kinds, normative fields and the work allowed before them) follow `conformance.md`.

## 1. Construction

The tree is the RFC 9162 §2.1 (Certificate Transparency v2) left-balanced binary Merkle tree over an ordered list of `n` leaves `D[0..n)`:

```
MTH({})        = emptyHash
MTH({d0})      = leafHash(d0)
MTH(D[n]), n>1 = nodeHash(MTH(D[0:k]), MTH(D[k:n]))   where k is the largest power of two < n
```

Equivalently, build level by level: pair adjacent nodes, and **promote an unpaired last node unchanged** to the next level. Nodes are never duplicated. A tree is therefore never equal to the same tree with its last leaf repeated, unlike Bitcoin-style trees (CVE-2012-2459), and unlike metakit's tree, where `[a,b,c]` and `[a,b,c,c]` share a root.

## 2. Hashing

Domain separation uses tagged hashing (`docs/specs/canonical-encoding.md` §4) with hash function `H`:

| Function | Definition |
|---|---|
| `leafHash(d)` | `taggedHash_H("dilf4s/merkle/leaf/v1", d)` |
| `nodeHash(l, r)` | `taggedHash_H("dilf4s/merkle/node/v1", l ‖ r)` |
| `emptyHash` | `taggedHash_H("dilf4s/merkle/empty/v1", "")` |

**Value commitment.** A value `v` becomes leaf or value bytes as `commit(v)`:
- `0x00 ‖ b` for a byte string `b`;
- `0x01 ‖ cbor(v)` for any other value (`canonical-encoding.md` §2).

The tag keeps the mapping injective. Untagged, the bytes `0x6161` and the text `"a"` (whose CBOR is `0x6161`) would
commit identically, and a proof of one would verify a claim of the other.

A commitment is bounded as an encoding is (`canonical-encoding.md` §2, `conformance.md` §4): within a caller's limit
(`valueCommitmentWithin`), the tag byte and then the raw bytes or the encoding count against it, so `n` bytes commit
within `n + 1`, and any other value within one more than its encoding's length; past the limit, or past the encoding
ceiling without one, it is `TooLarge` with the limit as applied, before a byte is written or hashed.
`merkle_v3.json`'s `commitmentLimits` pin both framings one byte under, at and one over, a limit past the ceiling and a
value past it.

A value leaf's `d` is `commit(value)` (`MerkleTree.leaf`). Trees whose leaves are opaque bytes use those bytes as `d`
(`MerkleHashing.leaf`), as the conformance vectors do.

An `rfc6962` profile exists only for interoperability tests: `leafHash(d) = H(0x00 ‖ d)`, `nodeHash(l, r) = H(0x01 ‖ l ‖ r)`, `emptyHash = H("")`.

## 3. Proofs

- **Inclusion proof** for leaf `m` in a tree of size `n`: the RFC 9162 §2.1.3.1 audit path. Verification follows §2.1.3.2 exactly. As in RFC 9162, the verifier must take the tree size **and** root from the same trusted tree head: the algorithm binds the leaf to `(size, root)` together, not to the size alone. A root from a smaller tree can satisfy a proof that claims a larger size.
- **Consistency proof** between sizes `0 < m <= n`: the RFC 9162 §2.1.4.1 path. Verification follows §2.1.4.2 exactly. When `m == n` the proof is empty and the roots must be equal. Size 0 is consistent with every tree, given an empty proof and `emptyHash` as the old root.

**Malformed proofs** are typed errors, not `false`. A shape the schema (§4) refuses, or a path entry that is not a
digest of the hash's length, is `Encoding`. An inclusion proof with `index ≥ size` is `IndexOutOfRange`. A consistency
proof with `old > new` is `InvalidSizes`: it names two sizes, not an index, and the verifier reports sizes out of order
the same way. A proof heavier than `MaxProofWeight` (2^24) is `Encoding`, refused before it is decoded
(`conformance.md` §5). A claimed leaf heavier than `MaxProofWeight` is `TooLarge`, refused before it is hashed and
before the proof is decoded. The `malformed` vectors record each kind.

## 4. Proof encoding

Proofs are canonical values (`docs/specs/canonical-encoding.md`). The normative schema is `shared/schemas/merkle.cddl`. It is reproduced here verbatim and checked by a test; generated types and codecs for it live in `xyz.kd5ujc.models.merkle`:

```cddl
; dilf4s Merkle tree proofs, v1 (docs/specs/merkle.md section 4). Normative.
; Proofs are canonical values (docs/specs/canonical-encoding.md); digests are opaque byte strings.
;# import limits as limits

merkle-inclusion = {
  "index": tree-index,
  "size": tree-index,
  "path": [* bytes],
}

merkle-consistency = {
  "old": tree-index,
  "new": tree-index,
  "path": [* bytes],
}

tree-index = 0 .. limits.merkle-max-tree-index

; The persistent Merkle log's state record (section 5): tree size and a generation counter that every commit
; increments. Commits compare-and-write this record, so concurrent writers cannot both succeed.
merkle-log-state = {
  "size": tree-index,
  "generation": tree-index,
}
```

## 5. Storage (informative)

The persistent Merkle log stores only perfect subtree hashes, keyed by `(level, index)` as fixed-width
order-preserving integers. It also stores one `merkle-log-state` record (§4 schema) holding the tree size and a
generation counter. Every commit compare-and-writes the state record, so of two concurrent writers at most one succeeds.
