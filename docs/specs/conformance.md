# dilf4s conformance: refusals (v1)

Status: normative. Conformance vectors: `shared/vectors/refusals_v3.json` (schema
`shared/schemas/refusal-vectors.cddl`) and, for previews (§8), `shared/vectors/diagnostics_v1.json` (schema
`shared/schemas/diagnostic-vectors.cddl`). Every other spec's refusals follow this one.

The Scala implementation is the reference; the Rust and TypeScript SDKs, and every later one, must give the same
outcome for the same call. An outcome is a result (a value, `true`, `false`), or a **refusal**. This spec says what of
a refusal is compared across implementations, and how much work may come before one.

## 1. Kinds

- Every refusal has a **kind**: the name of its case in the reference's error type (`VersionedTrieError.TooLarge` is
  `TooLarge`). A refusal that wraps another names both, outer first: `Trie.Encoding` is a versioned-trie refusal
  carrying a trie `Encoding`. A vector records the inner one whole, under the outer one's `error`
  (`{"versionedTrie": {"kind": "Trie", "error": {"kind": "Encoding", "reason": {"kind": "TrailingRecords"}}}}`), never
  as text.
  The store family's kinds are those of its schema (`shared/schemas/store-errors.cddl`), every reference case among
  them: a backend setting refused at open is `InvalidConfig`, its own kind.
- Implementations must use the same kinds. A language may spell them its own way (Rust enum variants, TS `kind`
  strings), but each must map one-to-one onto the reference's names.
- A spec that defines a refusal names its kind. A malformed input is a refusal; a well-formed input that proves
  something else is a result (`false`), never a refusal. Where a verifier has both a checking form (which reports why)
  and a boolean form, the spec says which kinds the boolean form answers `false` (§7).

## 2. Free text and typed reasons

Messages are **not normative**. They are never compared across languages, and vectors never record them; no error
family holds free text, at any depth: the generator refuses a `text` field in any family, its arrays or a family it
holds (§6). An implementation may word its messages as it likes, but it must not render unbounded caller input or
decimal digits of caller numbers into them (bit lengths are fine): caller text appears only as a preview (§8).

A **typed reason** is normative wherever a vector records it. A vector row records a refusal as the whole error, its
family's canonical encoding (§6): the kind and every field, nested families included. Every implementation must give
that value exactly, so every field of a family a vector holds is normative. A normative reason describes the input's
fault in the spec's terms: which check failed, in the order the spec checks them (cheapest first, §5), which part of
the input, and the sizes or bounds involved; never a library's internal path. Where an implementation cannot tell two
faults apart, the schema gives one coarser tag by design: its comment in the schema begins `Coarse:` and names the
faults it merges and why they cannot be told apart, and the finer cause stays an implementation's own retained cause,
which no vector records. A family whose rows still record its kind alone is pinned by the kind and §3's normative
fields until its rows record the whole error.

Reasons are normative in vectors and conformance, never in consensus commitments. The SP1 statement (`zk-jlvm.md` §2)
commits a refusal's kind, `op` and `cause` only, so refining a reason is a conformance or vector version change, never
a change to what a proof commits: version 2 of the vectors is the one that records reasons whole
(`docs/guides/vectors-v2.md`), and no statement changed with it. Only a vector schema (`*-vectors.cddl`) may hold an
error family, and the generator refuses any other schema that reaches one through another's rules, so no statement or
proof format can hold a reason.

## 3. Normative fields

A kind's normative fields are part of the outcome: every implementation must report them exactly, and vectors pin
them. Where a family's rows record the whole error (§2), every field of it is normative, and the table says what some
of them hold; where its rows record the kind alone, the table names its only normative fields, and every other field
is informative. The normative fields are:

| Family | Kind | Normative fields |
|---|---|---|
| any byte budget | `TooLarge` | `limit`: the limit that was passed: a spec constant, or the caller's own limit as applied (a limit past the ceiling is the ceiling, §4) |
| versioned trie | `TooLarge` | `limit`: `MaxValueBytes` (2^20) or `MaxChunkBytes` (2^22) in bytes, or `MaxProofWeight` (2^24) in weight, for a delta or proof the store would produce (§5) |
| versioned trie | `TooDeep` | `depth` (the value's depth) and `limit`: `MaxValueDepth` (253) |
| versioned trie | `RootMismatch` | `component`: `root`, `state`, `history` or `parent` (a closed choice, `vt-root-component`); `expected`: the trusted or claimed root (`trusted-root`: its hex, or its width alone when it is not a digest), and `computed`: the recomputed root's hex, each absent where there is none |
| versioned trie | `VersionNotIncreasing` | `head` and `next`: the head's and the refused version's keys, each its full lowercase hex (`version-key-hex`, `versioned-trie.md` §2) |
| versioned trie | `UnknownVersion` | `version`: the version's key, its full lowercase hex |
| Merkle tree, trie | `TooLarge` | `limit`: `MaxProofWeight` (2^24), for claims (§5) or a trie proof a producer would emit |
| Poseidon tree | `Position` | `depth`: the number of siblings (or the tree's depth); `negative` and `positionBits`: the position's sign and bit length, never the position (§8) |
| Poseidon tree | `DepthMismatch` | `expected`: the verifier's depth; `actual`: the proof's number of siblings |
| canonical value | `RationalTooWide` | `limit`: `MaxRationalBits` (33219), for a rational part wider than it, from any producer (`canonical-encoding.md` §1); the part's width is not reported |
| canonical value | `IntegerTooWide` | `limit`: `MaxIntegerBits` (33219), for an integer wider than it, from any producer (`canonical-encoding.md` §1); the integer's width is not reported |
| canonical encoding | `DuplicateKey` | `key`: the repeated key's preview, its `head` and `length` (§8) |
| state key | `InvalidSegment`, `SegmentTooLong` | `segment`: the first refused segment's position, from 0 (`versioned-trie.md` §2); `key`: the key's preview (§8), as in `TooManySegments` |
| JLVM | `Type`, `Arity`, `Arithmetic`, `Domain`, `Crypto` | `op`: the operation's wire name, or `var` (`jlvm.md` §3), and the kind's typed reason; the rows record each error whole |
| JLVM | `Crypto` | `cause`, present exactly when the reason is `Refused`: the cryptographic family's whole refusal (`jlvm.md` §3). An SP1 statement commits only its family and kind (§2) |
| JLVM | `OutOfGas` | `available`: the limit, which the gas used equals. The gas required may be summed only as far as the limit, so it is no field of the schema |
| hash | `InvalidHex` | `offset`: the position of the first character that is not an ASCII hex digit, or the text's length when its digits are odd in number (`canonical-encoding.md` §4); every character before it is ASCII, so it is the same in UTF-8 bytes, UTF-16 units and code points |
| hash | `InvalidExpansion` | `refusal`: `emptyDst` or `outputLength`, checked in that order (`canonical-encoding.md` §4) |
| signatures and their keys | every `CryptoError` kind | the whole error (`subject` and `reason`, `crypto-errors.cddl`): `signing_v3.json` records it (§2) |
| key derivation | every `KeyError` kind | the whole error (its typed reason; `InvalidPath`'s `refusal`, `segment` and `digits`): `signing_v3.json` records it (§2) |
| VRF, KES, sigma, zk, Groth16 | every `VrfError`, `KesError`, `SigmaError`, `ZkError` and `Groth16Error` kind | the whole error: `vrf_v3.json`, `kes_v2.json`, `sigma_refusals_v3.json` and `zk_v3.json` record it (§2) |
| every other kind of a family whose rows record the kind alone | | none: the kind alone |

A field is normative only when every implementation can produce it exactly at no more cost than the refusal itself:
a spec constant, a cached property of the input, or an enumerated name. A measured size never is (§4), but for a
preview's length (§8), measured over text the refusal has already read whole.

A position in JSON text is normative only after ASCII text, because the SDKs measure text in different units.
`JsonSyntax`'s and `InvalidNumber`'s `offset` count UTF-16 code units in Scala (and the Java binding) and TypeScript,
and UTF-8 bytes in Rust (and the Python binding) and Go. They agree while every character before the position is
ASCII. Past a character outside the BMP (two UTF-16 units, four UTF-8 bytes) they differ: for a string holding U+10FFFF
followed by `1.0`, the trailing content is at 4 in the first group and 6 in the second. The vectors pin the whole
refusal of each JSON row (§2), so every refused position in them follows ASCII text alone: the reference's generator
refuses to write a row whose offset follows any other character.

## 4. Bounded work before a refusal

A refusal costs no more than the spec says, whatever the input:

- The Java binding checks a call's arguments for null first, each in O(1) in parameter order (`TypeMismatch` naming
  the argument). Where the reference checks sizes or fixed-width inputs alone, the binding runs those checks next,
  before it reads an element of a caller's collection: the leaf count against the index (`IndexOutOfRange`) or old
  size (`InvalidSizes`) in `Merkle.inclusionProof` and `consistencyProof`; the roots' and leaf hash's widths, then the
  proof's index within its size or old size within its new size, in `Merkle.verifyInclusion` and `verifyConsistency`; the input count in `Poseidon.hash` (`InputCount`); the depth and
  sibling count in `Poseidon.verifyInclusion` and `verifyAbsence` (`Depth`, `DepthMismatch`) the depth in `treeRoot`,
  and the depth then the position (`Position`) in `treeProof`; the version-key width and root in `VersionedTrie.verifyVersions`; the root's width in `Trie.verifyPrefix` and `verifyRange`; the word count in
  `Bip39.wordList` (`InvalidWordList`). Only then does it check each element for null, and call the reference.
  `Trie.root` and `Trie.prove` read each list once, in parameter order (`entries`, then `prove`'s `keys`, `prefixes`
  and `ranges`), and each entry's key and value hash, or each range's bounds, once: an element the caller gives as
  null, or holding a null, is `TypeMismatch` naming the element's type, the list's position and the element's index,
  and nothing past it is read. Then, on the arrays as read and before any is copied or hashed: each value hash's
  width (`Encoding`, naming `ValueHash` of its index), then each entry's key against the mode (`InvalidKey`), then
  `prove`'s `keys` against it (`InvalidKey`), each in order; prefixes and bounds are bit strings, never refused. Only
  then are the arrays copied, the trie built and the proof made, one over `MaxProofWeight` being `TooLarge` (§5). The
  arrays stay the caller's until the call returns: one the caller's own code changes while the lists are read is
  checked and copied as it stands once they are.
  `Poseidon.treeRoot` checks its entries list for null, then the depth (`Depth`), then each entry, its position and
  its leaf for null (`TypeMismatch`, `positionedLeaf`), then every leaf as a field element (`Encoding`, `Element`
  naming the entry, retaining Poseidon's `NonCanonical`), then every position against `2^depth` (`Position`), each in
  order and before any entry is inserted or hashed.
  `Trie.verify` checks the key and its claim's weight, then the proof's weight, before copying the key.
  `verifyPrefix` and `verifyRange` read the claims once, in order: each entry, its value, then its key, each claim
  checked as it is read, on a view of its key (its value, then its key against the mode), and its key copied only if
  it passes, with none of the caller's code run between, so each key is the one its entry returned. The first entry,
  value or key that is null is `TypeMismatch` at its index, and nothing past it is read; else the first claim refused
  is the answer, the claims after it read for their nulls alone, neither checked nor copied. Then the claims' weight
  together and the proof's weight. Both copy the root once its width passes, and the prefix or bounds to the mode's
  longest key plus one byte (no later byte decides a comparison), before any of the caller's code runs to read a
  claim.
  Every other entry point that takes a caller's list or map (a word list, a key path, Poseidon's inputs, BN254's
  pairs, claimed versions, `Value.array`, `Value.map`, the JLVM's bindings) reads it once as well, through one
  iterator of it alone, each element as it is taken, a null one `TypeMismatch` at its index (a map's as the map,
  `map`), and checks what it read after. One with a count check above asks the list's size once, before the read,
  for that check alone; the reference then checks the count of what it read.
- The Python binding's `trie_verify`, `trie_prefix_verify` and `trie_range_verify` check every argument's type, then
  the root's width and, by measured lengths, the key and its claim's weight, or each claim in order (its value, then
  its key's length) and the claims' weight together, then the proof's weight, before copying a `bytearray` or
  `memoryview`. Each buffer is read once per call, and the prefix or bounds only to list a verified proof.
- The Python binding's producers check the same way, every argument's type first. `merkle_inclusion_proof` and
  `merkle_consistency_proof` count the leaf hashes (a list or tuple) without reading one and take the index or old
  size as an `int` from 0 to 2^64 - 1 (else `TypeMismatch`, `uint64`); then the index against the count
  (`IndexOutOfRange`) or the old size against it (`InvalidSizes`), naming the caller's value exactly; then every leaf
  hash's type, then the first of another width by its measured length (`Encoding`, naming `LeafHashes` of its
  index), before any is copied or anything hashed. `trie_root` and `trie_prove` check each list's elements' types,
  list by list (an entry a pair of bytes, `keyValueHash`; a key or prefix bytes; a range a pair, `mapEntry`, of bytes
  and bytes or `None`), then, by measured lengths, each value hash's width, each entry's key and `trie_prove`'s keys,
  in the Java binding's order and with its refusals; only then is each buffer copied, once, and the trie built and
  proved. `poseidon_tree_root` checks the depth's range (`Depth`), then every entry's type (a pair of `int`s,
  `positionedLeaf`), then every leaf, then each position by its sign and bit length (one outside the tree is refused
  before it is converted to an integer of unbounded width), in the Java binding's order and with its refusals, before
  anything is hashed. Each list's elements are checked as each is taken, none past the first refused. The proof
  constructors `InclusionProof.of` and `ConsistencyProof.of` measure their path the same way (each element's type,
  then the first width), then check the index against the size or the sizes' order, before they copy it.
- A proved call's `statement` and `checkStatement` (`zk-jlvm.md` §3) check every argument's type first, each in O(1)
  and in parameter order (the Java binding: each for null), measuring the public values without copying them; then the
  gas limit's range (`NoStatement`, `GasLimit`, its sign and bit length measured only then); then the bindings'
  entries' types, every entry's in O(1) and none past the first refused (the Java binding: each for null, the map
  read once, each entry's name and value taken a single time; the Python binding: a `str` name and a `Value`, checked
  as the dict's iterator gives it), then their names in order, up to the first given twice (`DuplicateBinding`, in
  Scala, Java and Python), compared and never hashed, before a binding value is converted or the program, the data or
  the public values are copied. TypeScript reads each field of the call once and checks it as it reads it, so no field
  past one not of its type is read. The public values are then decoded, and only then is a digest computed: every
  binding name checked, then every binding value's commitment against the ceiling, before any binding is hashed.
- The TypeScript sigma prover (`sigma.prove`, `proveValue`, `proveWithSeed`, `proveValueWithSeed`) checks its
  arguments' types in argument order, each in O(1), before it copies anything: the proposition, the secrets as an
  array, the message as bytes, then the seed as bytes or the source of randomness as a function. A canonical form
  (`proveValue`, `proveValueWithSeed`) over the weight bound is known from its cached weight in O(1) too, and is
  refused after every type (`InvalidProposition` holding the decoder's `Weight`). Only when one of these refuses does
  it read the secrets' items, by type alone, each once and keeping nothing, so a secret that is not bytes is still
  refused first, and a source a secret's getter revoked is refused before the weight. A call of the right types then
  copies the secrets, checks the source again, and decodes the form. A fixed-seed call plans (§7, step 1) next and
  copies the message and the seed only once the secrets satisfy the proposition. A drawing call copies the message,
  calls the source, and then plans, as Rust's `prove` draws before it plans. So a call refused before the message is
  copied (for a type, the form's decoding or weight, or, in a fixed-seed call, secrets that do not satisfy the
  proposition) copies neither the message nor the seed; a drawing call whose secrets do not satisfy the proposition is
  refused after its message is copied and its seed drawn.
- The VRF provers (`vrf.md`) refuse in this order: their arguments' types, each in O(1) (TypeScript: the suite's
  signing key, then `alpha` as bytes; Java: each argument for null; Python: `alpha` as bytes), then, where a binding
  takes the signing key's bytes (Java), that key's width and draft-03's stored public key as its decoding refuses
  them (`Malformed`, `KeyMismatch`); then hashing to the curve (`HashToCurveFailed`, the reference's `pointDecode`
  included); then the nonce, reduced from `prefix ‖ H` and refused if zero (`ZeroNonce`) before `Gamma`, `k·B` or
  `k·H` is computed. The nonce comes last because it is a hash of `H`.

- **`let`.** Compiling a `let` checks its arguments' shape, `[bindings, body]`, in O(1) before it reads any binding
  (`jlvm.md` §4.2), so arguments other than those are refused as `BindingsShape` without reading the bindings.
- **Byte budgets.** A value over a byte limit (an encoding, a commitment, a JSON rendering, a versioned value or
  snapshot chunk) is refused with kind `TooLarge` and its `limit`: never a measured size or a lower bound on one. A
  value whose weight (`jlvm.md` §2) is over the limit is refused in O(1), since its encoding is never shorter than its
  weight. Otherwise its length is measured, never by building it, and measuring stops at the limit: O(min(weight,
  limit)). An implementation may keep counters internally, but they are not part of the refusal.
- **Snapshot budgets.** A snapshot chunk that would take a reader's item or byte total over the caller's budget
  (`versioned-trie.md` §7) is refused with kind `TooLarge` and the budget's limit, after the chunk's item count and
  before anything in it is kept. Its native refusal also names the resource and the total the chunk would reach,
  which are exact; they do not cross the wire.
- **Depth.** A value deeper than a limit is refused from its cached depth, in O(1).
- **No recursion past a checked limit.** No walk of caller data recurses on the host's stack deeper than a limit it
  has already checked, so no input, however deep, exhausts a stack or throws. A parser of CBOR or JSON counts depth as
  each container opens and refuses at the limit before it descends (`canonical-encoding.md` §2 and §3). A value and a
  JLVM program (256 levels, `jlvm.md` §1) and a proposition (64, `sigma.md` §3) have their depth bounded when they are
  built or read, so a later walk keeps an explicit stack or recurses at most that bound. A proposition's decoder, and
  the check the verifier and the prover run first on a proposition a caller may have built around its smart
  constructors, walk it with a worklist (`sigma.md` §3). A trie proof, whose depth only its keys' length bounds, is
  rebuilt, hashed and walked with explicit stacks or heap continuations, never the host's stack (`trie.md` §5). A
  model or a proposition a caller builds may be as deep as it likes. A model's encoder checks its level before each
  descent and refuses past the value's bound (256) before it encodes a child: a typed array is refused for the codec's
  misuse, then for its depth, then for its length, then for its elements; a proposition holds its depth, leaves and
  proof length, computed as it was built, and compares and renders with a worklist; a parallel trie build constructs
  each level's work as it runs. Rust's generated recursive models clone, compare and drop with stacks of their own,
  and format 16 levels (as a value's `Debug`), recursing no deeper; Scala's compare and hash with stacks of their own
  and render 16 levels the same way, and Scala's generated decoders read what a model holds on a stack of their own,
  as its encoders encode it; Go's generated records of a recursive model's cycle format themselves, under any verb,
  16 levels deep and within 64 KiB (as a value's `String`), as `fmt`'s own walk would recurse once per level, reading
  text, bytes and keys only as far as the 64 KiB show.
- **Ceilings.** Every SDK has the same two ceilings (`limits.cddl`), and refuses past them as `TooLarge`, never with
  an exception, a digest or an allocation failure:
  - **Encodings: 2^31 - 9 bytes** (`MaxEncodedBytes`), the largest array the JVM builds (`Int.MaxValue - 8`). Every
    form without a caller's limit is its form within one at the ceiling: the encoding, the content hash, a value
    commitment (built, or streamed into a Merkle leaf's or a trie value's hash) and a proved statement's digests
    (`zk-jlvm.md`). A streamed form refuses exactly what a buffer refuses, checked before the hash absorbs a byte (from
    the weight when it is over, else measured). Each caller passes the refusal on in its family's kind (a store's
    `Encoding`; a trie's, a Merkle tree's or a versioned trie's `TooLarge`; the JLVM's `Limit`, or `Crypto` for a
    claim), never with a throw.
  - **JSON: 2^29 - 24 bytes** (`MaxRenderBytes`) in UTF-8: V8's longest string is 2^29 - 24 UTF-16 units, and a
    rendering has no more units than UTF-8 bytes. A rendering without a caller's limit is one within it.

  **The limit rule.** A caller's byte limit is applied as `min(max(limit, 0), ceiling)`, and `TooLarge.limit` is the
  limit as applied: a limit past the ceiling is the ceiling, so the same call refuses with the same limit in every SDK.
  `canonical_encoding_v4.json`'s `limits` pin each form at a limit past the ceiling (2^40) and on a value past it
  (built with shared parts), and the budgets below it (`canonical-encoding.md` §2, §3, §4); `merkle_v3.json`'s
  `commitmentLimits` pin a value commitment's (`merkle.md` §2).
- **Verifier inputs** are bounded by weight before they are decoded (§5).
- **Deduplication.** `unique`'s array and each of `intersect`'s hold at most 2^22 elements (`jlvm.md` §2). One more is
  `Limit`, read from the array's length after the operation's size charge and kind checks and before any element is
  keyed, so the refusal costs the size charge and nothing more. `jlvm_v5.json` pins the bound with host-built arrays of
  zeros: 2^22 + 1 is `Limit` in `unique` and in either array of `intersect`; a first array of 2^22 is accepted
  (`intersect` keys its first array only up to its first element missing from the second); and `intersect`'s null
  operands answer before the bound. Keying a whole array at the bound takes seconds and gigabytes on some backends,
  once for every driver that runs the file, so no row does: each implementation's metering tests accept `unique` of
  2^22 elements and `intersect` with a second array of 2^22, and pin the kind checks before the bound and the exact
  refusal.
- **Listing checks.** `trie_prefix_verify` and `trie_range_verify` do work linear in the proof's weight plus the
  lengths of the prefix or bounds and of the claimed keys (`trie.md` §4). They never rebuild each key from the top, never
  compare it with a bound from bit 0, and never build the listing to compare it. So their answer and their refusal
  cost no more than the weight their operands are charged by.
- **Rationals.** Decoding a CBOR rational (`canonical-encoding.md` §2) runs at most one gcd, and only of a numerator and
  denominator each at most `MaxRationalBits` (33219) wide: a wider part is refused as `RationalTooWide` as soon as it
  is read, before the other part is read and before any gcd. A gcd is superlinear in its operands; with the bound, the
  work of decoding is linear in the input (at most one gcd of bounded operands per 8 KiB of rational).
- **Integers.** A CBOR bignum (`canonical-encoding.md` §2) wider than `MaxIntegerBits` (33219) is refused as
  `IntegerTooWide` from its length and first byte, before its integer is built; a rational's part, as
  `RationalTooWide`, the same way. So no decoder builds an integer, or a rational part, wider than 33219 bits, and
  nothing that reads a value later (rendering, arithmetic, typed decoding) works on a wider one. A JSON number is
  checked once it is read: its digit and scale bounds already bound that work.

## 5. Verifier input weight

**`MaxProofWeight` = 2^24** (16,777,216): four times the largest snapshot chunk, so range proofs over large listings
fit, while the worst case stays bounded.

A value with shared parts is small in memory and can weigh up to 2^63 − 1, and decoding walks it as written out
(copying each byte string every time it occurs). So every verifier entry point that takes a caller's canonical value
as its proof input refuses one whose weight is over `MaxProofWeight`, from the cached weight, in O(1), **before**
decoding it. The refusal is the family's malformed-input kind, never `false`:

| Input | Refusal |
|---|---|
| `merkle-inclusion`, `merkle-consistency` proofs (`merkle.md` §4) | `Encoding` |
| `trie-proof` (`trie.md` §5), and so trie lookups, prefix and range queries | `Encoding` |
| `poseidon-merkle-proof` (`zk.md` §4) | `Encoding` |
| versioned-trie proofs and deltas (`versioned-trie.md` §5), and heads decoded from values | `Malformed` |

What a verifier refuses, a producer never makes: the versioned-trie store refuses a commit whose delta would weigh over
`MaxProofWeight`, before anything is written, and never encodes a proof over it (`TooLarge` with that limit). Without
that, an accepted commit could serve a delta no replica decodes.

Snapshot chunks arrive as bytes, bounded by `MaxChunkBytes`, and a value is never heavier than its encoding is long,
so they need no weight check. The JLVM's proof operations surface the refusal as `Crypto` (`jlvm.md` §6).

**Claims are capped too: one rule for every caller value a verifier takes.** The claims a proof is checked against (a
Merkle leaf, a trie value, the values of a claimed listing) are hashed by their commitment, which costs O(their
weight). Together they must weigh at most `MaxProofWeight`: heavier is `TooLarge` with that `limit` (`Crypto` in the
JLVM), refused from their cached weights before any is hashed and before the proof is decoded. A listing's values are
summed, so many entries sharing one heavy value are refused as a whole. In the boolean forms the arguments are checked
in the order "Decoding order" below gives (a Merkle tree head, a trie mode and root, a key's validity, an entry's
shape), then the claims, then the proof, each step only once the last has passed, so a refused claim costs no
decoding. A Merkle
leaf given as raw bytes (RFC 6962) weighs one more than its length. The versioned trie's `holds` already answers
`false` in O(1) for a claim no commit accepts (over 1 MiB), which is stricter.

**Decoding order.** Cheap checks come first. A verifier or decoder refuses a call with several faults for the first in
a fixed order, the same in every implementation, in three stages:

1. **The caller's arguments**, each by its own shape, in argument order, before any untrusted input is decoded or
   hashed. An SDK's checks of its host language's types at its boundary (an argument that is not of the API's type,
   `TypeMismatch` in TypeScript) come before this stage and are not a family's refusal. These are the O(1) checks: a digest's width (a trusted root, an old or new root, a tree head's root, a leaf
   or value hash), a key's length against its mode, a size, index, depth, count or range, a mode or profile. A digest
   argument of the wrong width is the family's malformed kind (`Encoding`; the versioned trie's `Malformed`) for that
   argument, naming it (the root, the old root, the new root, the head's root, the leaf hash) with the digest's width
   and the argument's, never a `RootMismatch` and never after the proof is read; the JLVM's proof operations refuse it as a `Crypto` error caused by the hash
   family's `InvalidLength`, naming the argument's role. Claimed values (a leaf, a value, a listing's entries) are then
   checked in their own order (an entry's null value, then its key), and last their weight together against
   `MaxProofWeight` (`TooLarge`, before any is hashed). So `trie_verify` checks the root, the key, then the claim;
   `trie_prefix_verify` and `trie_range_verify` the root, the prefix or bounds (a JLVM argument that is not bytes; an
   SDK's prefix and bounds are bytes, and nothing refuses them), then the entries; `merkle_verify`
   the head, then the leaf; `pmt_verify` the depth, the path's length and the index against the depth (`Position`)
   before any sibling is read as a field element (`jlvm.md` §6); a versioned-trie query the trusted root, then every
   version it names (the version asked, a range's ends, each claimed version) by its version key (`InvalidVersion`),
   before the proof is bound to the root (`versioned_trie_v3.json`'s `versionErrors` pin a version one byte short
   against a root the proof does not bind to). A signature verification over raw encodings measures the key's, the
   message's (BIP-340's 32 bytes) and the signature's widths in argument order before it decodes the key's point,
   then the signature's rules (`signing.md` §1; `signing_v3.json`'s `verification` rows with two faults). A VRF
   verification over raw encodings measures the proof's width before the key's, the reverse of argument order and of
   the JLVM's `ecvrf_verify`, then decodes the key (`vrf.md` §3; `vrf_v3.json`'s `short-key-and-proof` rows, one per
   suite). ecrecover
   measures the digest, then the signature, then reads `v` (`signing_v3.json`'s `ecrecover` rows with two faults), and
   EIP-2333's child derivation from a parent given as bytes checks the parent's width, then the index, then the
   parent's scalar (`signing.md` §1.6). BN254's operations check every argument's width (addition's two
   points, multiplication's point then scalar, each pair's G1 then G2 point) before any point is decoded, and Groth16
   makes the proof's own checks (its width, an identity among `A`, `B` and `C`, `A`'s coordinates) before the inputs'
   number, each input's width and its field membership (`zk.md` §1 and §2 Order). A Groth16 key a caller builds from
   its points is checked before any proof or input is read, in `zk.md` §2's key order (the paragraph after the
   proof's order): each point's width, in field order (`α`, `β`, `γ`, `δ`, then each `IC` point); then that `IC` is
   not empty; then each point in the same order, decoded whole and then refused if it is the identity
   (`zk_v3.json`'s `groth16` rows). Rust's `VerifyingKey::from_slices` measures every width before it copies a point.
   The JLVM's `sigma_verify` checks
   that its proof, then its message, is bytes before it decodes the proposition (`sigma.md` §3), so a proposition that
   does not decode is refused only once both are (`jlvm.md` §3; `jlvm_v5.json`'s `dilf4s refusal order` rows pin each
   pair). `cat` of text and `join` check every piece's kind and, for a number, its width before they render any piece,
   so a rational with no terminating decimal is refused only once every piece is (`jlvm.md` §3; the same rows). In
   general a JLVM operation checks every argument's kind and bounds before any comparison or conversion: a
   three-argument `<` or `<=` checks both pairs before it compares either, and `int_to_bytes` checks its width's kind
   and range, and then the fit from the integer's bit length, before it converts the integer.
2. **The untrusted input's shape.** The record (a proof, head, delta or chunk) is checked whole, as its schema in
   `shared/schemas` states it: any shape fault, the weight cap on a proof included, is the family's malformed kind,
   `Encoding` or `Malformed`, before any field's meaning is read. A Poseidon proof's siblings not below `r` are such a
   fault (`field-element` in `poseidon.cddl`).
3. **Its meaning**, field by field, in this order: a Merkle proof's path digests before its index and sizes; a trie
   proof's records in order, its structure before its root (`InvalidProof` before `RootMismatch`); a Merkle path's
   length before its root; a decoded Poseidon proof's position below `2^depth`, its depth the number of its siblings
   (`Position`; the record's own field, unlike `pmt_verify`'s index, an argument checked in stage 1); the versioned
   trie's records in the order `versioned-trie.md` §5 gives. A proof's root comparison (`RootMismatch`) comes after its
   own structure: a well-formed proof of another root. The versioned trie binds its head to the trusted root first, as
   `versioned-trie.md` §6 rule 1 orders it: it compares the root its head derives with the trusted root
   (`RootMismatch`, component `root`), then verifies the proof's embedded `fixed(1)` top trie against that root (a
   refusal there is `Trie`, caused by the trie's kind), then the top trie's slots `0x00`, `0x01` and `0x02`
   (`NotCovered`, or `Malformed` for a slot that does not hold the head's value). Only then does it read the history
   and state tries' structure, in the order `versioned-trie.md` §5 gives.

A JLVM evaluation follows the same order, with gas (`jlvm.md` §7, "The order of an evaluation"): the caller's
arguments (the gas limit's range, then the host bindings' names), with no gas used; then the program's and the data's
byte charges, from their lengths alone, so no byte of an input is read without gas to pay for it; then the program read,
the data read and the compilation, each refusal with the gas the charges before it took.

Within canonical CBOR, a bignum's faults come in the order `canonical-encoding.md` §2
gives (the wrapped item's head, that it is a byte string, present in full, in canonical form, then its width), and a rational's faults in the order it
gives: its pair, its numerator then the numerator's width, its denominator then the denominator's width, the
denominator's range, and lowest terms last (so a part too wide is `RationalTooWide` even when the denominator is below 2
or the rational is not in lowest terms; `canonical_encoding_v4.json`'s `cborRejections` pin each pair). The refusal
vectors pin each pair of faults that would otherwise answer differently: an argument against the input (a root of the
wrong width against a proof that does not decode, is malformed, or is over the cap, and against a claim over the cap),
argument against argument, shape against meaning, and meaning against meaning.

**Codec order.** Canonical CBOR and canonical JSON are refused in the orders `canonical-encoding.md` §2 and §3 state:
one pass in reading order, the first fault met is the refusal, a container that would pass the depth limit is refused at
its head or bracket (an empty one too), and the one deferred check is a JSON member name's unpaired surrogate, at its
object's close. A typed encoder refuses a text-keyed map of more entries than its budget and allowance left hold, at 2
an entry, by that count as it opens, before any key is measured, ordered or read past that count; then it takes the
map's values in the canonical order of their encoded keys, and the first refusal in that order is the refusal
(`canonical-encoding.md` §2). A state key is refused in the order `versioned-trie.md` §2 gives.
`canonical_encoding_v4.json` and `versioned_trie_v3.json` pin each kind and each pair of faults an order could otherwise
answer differently. A nested refusal in `refusals_v3.json` (`Key.SegmentTooLong`, `Trie.Encoding`) holds the inner error
whole, under its `error`, exactly as that family's own rows record it.

What a verifier refuses, no producer emits. A trie proof heavier than `MaxProofWeight` is `TooLarge` where it would be
emitted: `Trie.prove` and `TrieProofs.encode` in Scala, `Trie::prove` and `TrieProof::to_value` in Rust and
`TrieProof.encode` in TypeScript. The versioned trie's store does the same for its proofs and deltas (above).

## 6. Vectors

`shared/vectors/refusals_v3.json` holds calls and their outcomes: `"accepted"`, or the whole refusal under its family's
key (`{"merkle": merkle-error}`). Every refusal kind a spec defines must have a row. The gated families, and where their rows are:

| Family | Error type | Rows |
|---|---|---|
| Merkle tree, trie, Poseidon tree, versioned trie | `MerkleError`, `TrieError`, `PoseidonMerkleError`, `VersionedTrieError` (`proofs-errors.cddl`) | `refusals_v3.json`; the `malformed` sections of `merkle_v3.json` and `trie_v4.json`; the `outcome` of `versioned_trie_v3.json`'s `versionKeys` (`InvalidVersion`, decoding a key past the cap), its `versionErrors` (`VersionNotIncreasing` and `UnknownVersion`, with their keys' hex, and `InvalidVersion`) and its `snapshot` `budgets` (`TooLarge` of a snapshot total, with the refused chunk's index and the total it would reach); each refusal whole |
| signatures and their keys | `CryptoError` | `signing_v3.json`: `keyDecoding` (each key decoding's whole error), `verification` (the part refused, `verifyingKey`, `message` (a BIP-340 message of the wrong width) or `signature`, and its whole error); `ecrecover` (each recovery's and each public key's whole error, its `ecrecover-error` nested as `Recovery`); and `eip2333` (a seed's or a child index's whole error) |
| key derivation | `KeyError`, `PathRefusal` | `signing_v3.json`: `keyRefusals` (BIP-39 entropy and phrases, word lists, SLIP-10, BIP32 and public derivation, each whole error) and `paths` (the whole `InvalidPath`: its refusal, and the segment and its digits where the refusal names them) |
| VRF | `VrfError` | `vrf_v3.json`: `rejections` (verification) and `keyDecoding` (signing keys), each refusal whole (§2) |
| KES | `KesError` | `kes_v2.json`: `refusals` (parameters, generation, loading, evolution, verification), each refusal whole |
| sigma | `SigmaError` | `sigma_refusals_v3.json`: `cases`, and the reference's outcome on every case of `sigma_v1.json` and `sigma_dilf4s_v2.json` (whose own verdicts are Ergo's), each refusal whole |
| zk | `ZkError`, `Groth16Error` | `zk_v3.json`, each refusal whole |
| canonical codecs | `CanonicalError`, `EncodeError`, `RenderError` | `canonical_encoding_v4.json`: `json` and `cborRejections` (the whole `canonical-error`), `renderRejections` (the whole `render-error`), and `limits` (the byte budgets of encoding and rendering: the whole `encode-error` or `render-error`, `TooLarge` with its `limit`, or what JSON refuses first); `TypeMismatch`, a typed encoder's refusal, by the `schema` outcome of `versioned_trie_v3.json`'s `stateKeys` (the whole error, its `PatternMismatch` reason) and by `typedMaps` (a typed text-keyed map's refusal by its count as it opens, or its first refusal in the encoded keys' order: the whole `canonical-error`, its `IntegerRange` reason, or the whole `encode-error`) |
| state keys | `StateKeyError` | `versioned_trie_v3.json`: `stateKeys`, `stateKeyBytes` and `namespaces`; the `error` of `refusals_v3.json`'s `Key` rows; each refusal whole |
| JLVM | `JlvmError` (`jlvm-errors.cddl`) | `jlvm_v5.json`: each failing case's `outcome` and each refused `decodings` row, the error whole under `error`; the cases whose program text does not parse, by `jlvm_parse_refusals_v3.tsv` (the parse refusal is the case's outcome, after the inputs' byte charges) |
| hashing | `HashError` | `canonical_encoding_v4.json`: `domainTags`, `algorithms` (names), `digestHex` (digest lengths and hex, `InvalidHex` with its normative `offset`) and `expansions` (`expand_message_xmd`, `InvalidExpansion` with its normative `refusal`) |
| Bloom filter | `BloomError` (`bloom-errors.cddl`) | `bloom_v1.json`: `params` (the bits before the hashes), `combinations` (`Mismatch`, the left filter first) and `decodings` (shape, fields, bits, hashes, then length), each refusal whole |

Each kind of these families has a row, except the kinds below, which no input reaches through an SDK's verifier.

| Family | Kind | Why it has no row |
|---|---|---|
| versioned trie | `Empty`, `VersionConflict`, `CommitRewrite`, `NotRetained`, `Store` | the store's own refusals: committing and serving, not verifying |
| trie | `MissingNode`, `InvalidNode` | a store read that finds no node, or an invalid one |
| Poseidon tree | `OccupiedPosition` | building a tree, not decoding or verifying a proof |
| Poseidon tree | `Depth`, `DepthMismatch` | building a tree, or verifying at the verifier's depth (`zk.md` §4), not decoding a proof: `jlvm_v5.json`'s `pmt_verify` rows pin both, each whole as a `Crypto` refusal's `PoseidonMerkle` cause |
| signatures | `BackendFailure` | a library's own failure on input it should accept (the reference's JVM providers, Rust's HKDF and ECDSA signing); no input is known to reach it |
| VRF | `HashToCurveFailed` | no input is known that reaches it (TAI: all 256 counters fail, probability about 2^-256) |
| VRF | `ZeroNonce` | a prover's refusal, not a verifier's, and no input is known that reaches it (the nonce `k` zero, probability about 2^-252; `vrf.md`) |

Within the families whose rows record the whole error, some reasons have no row by design: zk's `Backend` and
`BackendFailure` (the reference's gnark engine only; the vectors are the pure engines'), the KES inconsistency
`Truncated` (the Rust SDK's decoder reports it rather than assume the key's layout; no input reaches it, the key's width
being checked first), the VRF hash-to-curve reason `pointDecode` (the reference's prover only), the sigma group-decode
reason `NonCanonicalEncoding` (checked after `NotOnCurve`, which no input passes without re-encoding to itself:
`sigma.md` §1), every `sigma-prover-error` (no vector records a refusal to prove: the proofs the reference, the Rust SDK
and the TypeScript SDK make are pinned byte for byte instead), and the JLVM reasons no program's text or canonical form
reaches (`jlvm.md` §3: the evaluator's own faults, a literal's rendering past the rendering bound, programs built
through an API, a malformed text result and a negative gas limit).

**The gate, in every language.** The reference's `RefusalCoverageSuite` (the verifier families) and
`CryptoRefusalCoverageSuite` (the others) list each error type's cases through the compiler (`Mirror.SumOf`; the path
refusals, a choice of texts, through their generated `values`) and fail if a kind has neither a row nor an entry here.
Every family of these tables has generated kinds in every language (below), so the SDK's kinds are the schema's, and
`RefusalCoverageSuite` checks each verifier family's generated `values` are its cases, reads the rows through their
generated models and checks every row of `refusals_v3.json` is of its check's family. The Rust tests check that every kind of the generated kind enum (`ALL`) has a row, but the exempt ones, which have none;
the TypeScript tests list each error's kinds in a `Record` keyed by its `kind` union, so a kind added to the schema does
not compile until it is listed, and check its row. The SP1 guest harness runs every verification call of these files in
the guest and checks each refusal by its exact kind: signatures, VRF verification, KES verification and parameters,
sigma (its refusal calls, and every case of the Ergo-checked files) and zk. The guest builds the signing SDK without
its `sign` feature, so key derivation (`KeyError`), VRF signing-key decoding (`KeyMismatch`) and KES generation,
loading and evolution (`Exhausted`, `InconsistentKey`) are checked natively only.

**Generated error types.** `shared/schemas/crypto-errors.cddl` defines each crypto family once: `x-error` is a choice
of maps, each led by a distinct `"kind"` text literal (the reference's case name) and holding that kind's fields, and
`x-error-kind` lists the same kinds in order (`crypto-error`, `key-error`, `vrf-error`, `kes-error`, `sigma-error`,
`zk-error`, `groth16-error`, and the path refusals `path-refusal`). The generator checks the two agree and emits the
kinds as a closed type in every language, and the family as the error type of each language but Scala, whose families
are native:

- Scala: the kind enums are generated (`xyz.kd5ujc.models.crypto_errors.KesErrorKind`); each family is a native ADT
  in its package (`xyz.kd5ujc.crypto.kes.KesError`) whose `kind` is the generated one. Its cases hold structured
  reasons in place of the schema's text fields: closed enums for what was refused, sizes, positions and bounds, the
  BN254 refusal a Groth16 check met, and a foreign failure (gnark's, a point decoder's) as its cause. Every family
  holds no text (`crypto-error`, `key-error`, ecrecover's `ecrecover-error` and `ecrecover-key-fault`, `vrf-error`,
  `kes-error`, `sigma-error`, `sigma-prover-error`, `zk-error`, `groth16-error`), so each has its generated wire view
  (`xyz.kd5ujc.models.crypto_errors.KesError`), onto which the native type projects through its `given
  WireProjection`; the vectors are written from that view. The Java binding gives their reasons as typed records;
- Rust: an enum with a variant per kind, `kind()` returning the kind enum, `Display` and `core::error::Error`
  (`dilf4s_core::generated::crypto_errors`, re-exported by `dilf4s-signing` and `dilf4s-proofs`);
- TypeScript: a union of readonly object types on `kind` (`models.cryptoErrors`, re-exported by the signing package).

Every SDK names a family as the reference does (`CryptoError`, not `SigningError`), and a kind added to the schema is a
new case in every language. **Fields** are informative (§2, §3) unless §3 names them or a vector records the whole
error (§2): a field holds an integer (below), a boolean, a kind, a pattern, another family, a **preview**, or an
array of these with a finite maximum (`[0*16 path-segment]`: Scala `Vector`, Rust `Vec`, Go a slice, TypeScript a
readonly array); the generator refuses free text, bytes, maps, records and unbounded arrays in an error.

**The integer rule.** An error's size, count, offset, index, depth, bit length or limit is
`uint .le hash.max-safe-integer`, 0 to 2^53 - 1 (`hash-errors.cddl`, which every error schema may import): every
implementation's sizes stay far below it, whether bounded by a spec cap or by what an implementation holds, so
TypeScript holds it as a `number` (Scala `Long`, Rust `u64`, Go `uint64`). A field a caller's own 64-bit value can
reach unclamped keeps its 64-bit range and is a TypeScript `bigint`: a **protocol value** (a store version or
sequence, a KES period or height, a sigma threshold, a Merkle position or a perfect node's index); a width a public
builder takes as a 64-bit argument; a length or offset in bytes the reference measures on a host's
`ByteVector`, which may be a lazy view as long as `Long.MaxValue` that it never holds (`ByteLength`'s `actual`); and
the length of an array a caller encodes (`schema-reason`'s `ArrayLength`), whose elements may take no memory. A byte
limit and a size bound are not 64-bit: the ceilings (§4) bound them, so `TooLarge.limit` is
`uint .le limits.canonical-max-encoded-bytes` (an encoding's) or `.le limits.canonical-max-render-bytes` (a
rendering's), and a length reason's `lower` and `upper` are `uint .le limits.canonical-max-encoded-bytes`: Scala
`Int`, Rust `u32`, Go `uint32`, Java `int`, TypeScript `number`.
Codec tests pin a value past 2^53 for these families. A generated encoder or decoder given a value outside a field's
range refuses it with its typed error (`IntegerRange`), never wrapping or saturating it; a TypeScript `number` that
is not a safe integer names no one whole number, so its encoder refuses it as `ValueType` (`wholeNumber`) first.
**The size-bound rule.** A schema's size bounds (a byte string's, a text's or an array's `lo` and `hi`, `hi` absent
when unbounded) must satisfy `0 <= lo <= hi <= 2^31 - 9`, the encoding ceiling: no size past it is held. Any other,
`lo > hi` and a negative bound included, is the codec's own misuse (`SchemaReason.Misuse(schemaSizeBounds)` encoding,
`DecodeReason.Misuse(schemaSizeBounds)` decoding), refused when the codec is built, before any value is read, in every
SDK alike. A codec built from a misused one (an array of it, a map of its values, one mapped from it, a reference to
it, known once the reference resolves) is misused as it is, so an empty array or map never hides the misuse, and every entry point refuses it before it reads its input (the
bytes, the text or a weight budget). An array occurrence in a schema (`[lo*hi x]`) is a size bound too: the generator
refuses any other, never narrowing it first.

A field naming the rule `preview` (`{ "head": text, "length": uint .le 9007199254740991 }`, the preview's normative fields, §8) holds the
SDK's own `Preview` (Scala `xyz.kd5ujc.core.canonical.Preview`, Rust `dilf4s_core::Preview`, Go `core.Preview`,
TypeScript `Preview`): caller text in an error is typed as a preview, never as text. The rule itself is not generated,
and no wire type holds a preview but through an error.

**Codecs.** Every family has the generated canonical codec every model has, in CBOR and canonical JSON: a map of its
`"kind"` (the kind's text) and that kind's fields under their keys, an absent optional field left out, a nested family
as its own map, a preview as `{"head", "length"}`. A decoder checks, cheapest first and in every SDK alike: a map
(`ExpectedType`); `"kind"` present (`MissingKey`); a text (`ExpectedType`, under `kind`); one of the family's kinds
(`UnknownTextAlternative`, under `kind`); no key outside `"kind"` and that kind's fields (`UnknownKeys`); then the
fields in schema order. Any choice given a value of a kind it has no alternative of refuses it as `ExpectedType` with
the kinds it has (`map` when it has record alternatives, `text` when it has text ones): a choice of texts given `true`
is `ExpectedType{[text], bool}` in every SDK. A choice of no alternatives is the codec's own misuse
(`Misuse{schemaNames}`), and a family or an enumeration of no cases `Misuse{schemaCases}`, each refused before the
value is read, in every SDK whose API can be given one (Scala's enumerations are generated, so never empty). Scala's emitter writes a native family's body too, as its **wire view** (the view of
`xyz.kd5ujc.crypto.kes.KesError` is `xyz.kd5ujc.models.crypto_errors.KesError`), and each native type projects onto its
view through a `given xyz.kd5ujc.core.canonical.WireProjection[Native, View]`, one exhaustive match, so a native case
added without its projection does not compile. The proof and store families (`MerkleError`, `TrieError`,
`PoseidonMerkleError`, `VersionedTrieError`, `StoreError`) project onto their views too, with no import, so the proof
families' rows hold each refusal whole; no vector pins the store's family (a versioned trie's `Store` refusal is
exempt, above). Only a vector schema holds
a family in a wire type (§2), as a record field, an array element or a map value, never as a choice alternative (a
choice is told apart by its keys: `{ "merkle": errors.merkle-error }`). No family holds free text (§2). A family a vector records whole (§3's table: `crypto-error`, `key-error`,
`vrf-error`, `kes-error`, `sigma-error`, `zk-error`, `groth16-error`) has every field normative, its nested families'
included (subjects and reasons; positions, sizes and bounds); a family no vector records (`sigma-prover-error`, the
provers' own) has none but its kind. The one caller text a crypto family names, a BIP-39 phrase separator
parsing does not split on, is `InvalidWordList`'s `separator`, a preview.

**The hash family.** `shared/schemas/hash-errors.cddl` defines `hash-error` the same way, in every language the hash
API's one error type (Scala `xyz.kd5ujc.core.hash.HashError`, Rust `dilf4s_core::hash::HashError`, TypeScript
`HashError`; a TypeScript function refusing only some kinds returns `HashErrorOf<K>`, its members of those kinds):

| Kind | Fields | Raised by |
|---|---|---|
| `InvalidLength` | `algorithm` (a `hash-algorithm`, the closed choice of the seven names), `expected` (the output size), `actual` | a digest from bytes or hex of another length |
| `InvalidHex` | `offset` (normative, §3) | hex decoding, and a digest from hex |
| `InvalidDomainTag` | `tag`, a preview | a domain tag outside the grammar |
| `InvalidExpansion` | `refusal` (normative, §3), `algorithm` (a `hash-algorithm`), `limit` (the most bytes it expands to) | `expand_message_xmd` |
| `UnknownAlgorithm` | `name`, a preview | a hash function by name |

In TypeScript, an argument of the wrong type (from JavaScript, or a cast) is none of these kinds: it is core's
`TypeMismatch` (canonical-encoding.md §1), which the TypeScript hash API's result types admit beside this family, and
which no vector pins (Scala's and Rust's types rule such an argument out). A string naming no algorithm is still
`UnknownAlgorithm`; an algorithm that is not a string is a `TypeMismatch`.

For a digest's hex longer than its width, `actual` is half the text's length after the prefix, rounded up, in the
language's own string units (UTF-16 in Scala and TypeScript, UTF-8 in Rust): the text is refused before it is read
whole, so its length is not measured in other units; the outcome and the kind are the same everywhere.

**Kinds in the schemas.** Every kind field of these files names its family's kind choice from `crypto-errors.cddl`,
beside its results (`kes-outcome = "accepted" / "rejected" / errors.kes-error-kind`): a choice that names a choice of
texts takes its texts, and is typed by it (Scala and TypeScript a union including the kind type, Rust a variant holding
the kind enum). So each SDK's model of a vector is the error's own kind type, and a vector naming a kind the schema does
not list does not load. A section that only one check fills may name any kind of the family; the gate asks for each
kind's row in whichever section reaches it.

**The hash gate.** The hash rows of `canonical_encoding_v4.json` record `"accepted"` or a kind of
`hash-error-kind` (`hash-outcome`), with `offset` exactly for `InvalidHex` and `refusal` exactly for
`InvalidExpansion`. The reference's `HashRefusalCoverageSuite` lists `HashError`'s cases through the compiler and the
expansion refusals through their generated `values`, and fails if one has no row; the Rust (`core/tests/conformance.rs`)
and TypeScript (`core/test/conformance.test.ts`) tests check every row's kind and normative field, and that every kind
of `HashErrorKind` (Rust `ALL`, TypeScript a `Record` on the kind) and every expansion refusal has a row. Every kind is
reachable from shared input in every language: each SDK has the four operations that produce them (a digest from hex,
which decodes the hex, a domain tag, a hash function by name, and `expand_message_xmd`). The Rust and TypeScript SDKs
also expose hex decoding itself (`hex::decode`, `fromHex`), refusing with the same `InvalidHex`; the reference keeps its
hex reader private to the digest.

**The codec families.** `shared/schemas/codec-errors.cddl` defines `canonical-error` (`CanonicalError`),
`state-key-error` (`StateKeyError`), the refusals of the codec's budgeted and building calls, `encode-error`
(`EncodeError`: `TooLarge` with its `limit`, or `TypeMismatch` where an argument can be of the wrong type),
`render-error` (`RenderError`: `Canonical` with its cause, or `TooLarge`), `number-error` (`NumberError`: a zero
denominator is `DivisionByZero`; a part past the data model's bounds `RationalTooWide` or `IntegerTooWide` with the
bound) and `build-error` (`BuildError`, a `built-value` recipe's: `Canonical`, or `TooManyCopies` with the copies asked
for and the SDK's bound, refused before any copy is made), and `decode-refusal`, the wire form of a model's decoding
refusal (each SDK's `ModelError`: `Canonical`, or `Decode` with the reason, the path's first 16 steps and its depth).
Each has the same kinds and fields in every language, generated (Rust `dilf4s_core::CanonicalError`, TypeScript
`CanonicalError`, Go `core.CanonicalError`, and so on); where a language's static types rule a kind out it may keep a
narrower native type with a projection onto the family (Rust's and Go's `TooLarge`, the reference's `Cbor.TooLarge`).
`TypeMismatch`'s `reason` is a `schema-reason`: an encoder's refusal of a value outside its schema, spelled as
`decode-reason` spells the same fault (`IntegerRange`, the integer by its sign and bit length, with its ends exact from
-2^128 to 2^128 - 1 and one past that by its sign and bit length, §8, `ByteLength`, `TextLength`, `ArrayLength`,
`PatternMismatch` naming the profile's pattern, a literal, a choice's text or an enumeration's case, `NoAlternative`,
`InvalidPreview`, a scale bound, a circe decoder's refusal
projected to bounded typed details, `JsonDecoderRefusal`, §8), the encoder's side of a misused codec (`Misuse`), or a
host case: an argument (`ArgumentType`, by its position in the call, from 0, and an array argument's element), a
method's receiver (`ReceiverType`) or a part of a typed value (`ValueType`) not of the `host-type` the SDK takes there.
Host types are each SDK's own, and only an SDK whose host types do not rule a wrong one out can be given one
(TypeScript, Python, a Go zero value or nil, a Java null), so no vector records a host case. The Java binding's only
host fault is a null, which it refuses as `ArgumentType` too: the parameter's host type (by its Java type) and its
position in the method's parameter list, and for a null list element the element's host type and index. Scala's
`CanonicalError`, `SchemaReason`, `DecodeReason` and `DecodeFailure` are native ADTs that project onto the generated
views (`CanonicalWire`, one exhaustive `WireProjection` each), and its vector generator writes rows through them. A
canonical refusal's reasons are closed types too: `JsonSyntax`'s `reason` (`json-syntax-reason`),
`NonCanonical`'s (`non-canonical-reason`), `NotJsonRepresentable`'s `what` (`not-json`), and two families nested in it,
`InvalidNumber`'s `bound` (`number-bound`: the `Digits` counted, or the `Scale` saturated at the 32-bit range, each with
its `limit`) and `Unsupported`'s `item` (`unsupported-item`: a float or simple value by its additional information, a
simple value, an indefinite length, reserved additional information, a tag by its number, a non-text key). Of a number
past both digit bounds, `Digits` counts the significand's. `InvalidNumber`'s `length` and `offset` are absent only
where the reference's circe bridge converts a number circe holds without its text. A rendering past a byte limit is no
`not-json` reason: every SDK refuses it as `render-error`'s `TooLarge` with the limit (§4), never a `CanonicalError`,
the reference's `render` past `MaxRenderBytes` included. The state keys' `schema` records the whole `TypeMismatch`
(`vt-schema-outcome`). Every vector row of these families holds the whole error, so every field of it is normative
(§2): the reference's `CodecRefusalCoverageSuite`, `SharedVectorsSuite` and `CanonicalWireSuite`, the Rust
(`core/tests/conformance.rs`), Go (`core/conformance_test.go`), TypeScript (`core/test/conformance.test.ts`), Java
(`CanonicalVectorsTest`) and Python (`tests/test_core_vectors.py`) tests decode each row's error and compare it whole
to the SDK's own refusal, with each section's exact row count, and check that every kind has a row. The 34 state-key
`schema` rows run a generated model's encoder, which the reference, Rust, Go and TypeScript expose: the Java binding,
which exposes none, runs the reference's encoder through its own error adapter (`StateKeySchemaSuite`); the Python
binding, which binds no generated model, excludes the 34 rows explicitly, asserting each row's whole outcome, and
exempts `TypeMismatch` from its kind coverage, as no other row it runs reaches it. The `stateKeys`, `stateKeyBytes` and `namespaces`
outcomes hold each `StateKeyError` whole (`state-key-error`): the reference's `RefusalCoverageSuite` gates its kinds with
the verifier families, and the Rust (`proofs/tests/versioned.rs`) and TypeScript (`proofs/test/versioned.test.ts`)
tests compare each outcome whole and check every kind has a row.

**The proof families.** `shared/schemas/proofs-errors.cddl` defines `merkle-error` (`MerkleError`), `trie-error`
(`TrieError`), `versioned-trie-error` (`VersionedTrieError`), `poseidon-error` (`PoseidonError`) and
`poseidon-merkle-error` (`PoseidonMerkleError`) as `crypto-errors.cddl` defines the crypto families, so each is
represented in every language with the same normative kinds and fields (Scala under `xyz.kd5ujc.accumulators.merkle`, `.trie`,
`.versioned` and `.poseidon`, and `xyz.kd5ujc.core.hash` for `PoseidonError`; Rust `dilf4s_proofs::merkle`, `::trie`,
`::versioned` and `::poseidon`; TypeScript the proofs package's `merkle`, `trie`, `versioned` and `poseidon`, all from
`models.proofsErrors`). A versioned trie's `Key`, `Trie` and `Store` hold the state key's, the trie's and the store's
refusal (`store-errors.cddl`'s `store-error`, the reference store's `StoreError`, which no SDK raises); Rust converts
each into its kind with `From`. A versioned-trie refusal names a version by its key's full lowercase hex
(`version-key-hex`, at most 2048 characters) and a recomputed root by a closed `component` (`vt-root-component`).
Every reason these families give is typed in the schema, and every SDK gives the same one for the same input: a
Merkle proof's broken rule (`merkle-proof-reason`), a malformed proof, digest or head (`merkle-encoding-reason`: the
decoder's refusal as `decode-refusal`, a digest of the wrong width by its subject and the hash family's
`InvalidLength`, a tree head's JLVM form that is not `{root, size}` (Rust's `TreeHead::from_value`), or a head's size by
its sign and bit length); a trie key's or mode's limit (`trie-key-reason`), a mode
rule a partial trie breaks (`trie-proof-reason`: per node in pre-order, a leaf's end, then for a branch its children,
its value, then its depth, each end saturated at 2^63 - 1, `trie.md` §4), a malformed proof (`trie-encoding-reason`:
a record's digest by its pre-order index and field, a segment's length before its padding) and the query a proof does
not cover (`trie-query`); a Poseidon element by its subject; a version key's refusal (`version-refusal`, a version by
its sign and bit length, never its digits), the query a versioned-trie proof does not cover (`vt-proof-query`), how a
proof, delta or snapshot is malformed (`vt-malformed-reason`, with each snapshot rule, `vt-snapshot-refusal`) and what
a `TooLarge` or `TooDeep` measured (`vt-limit-subject`); and the store's contexts, reasons, operations and corruptions.
A root a refusal names is its hex (`hash-errors.cddl` `digest-hex`, at most 128 characters), and a versioned trie's
claimed root of another width is named by its width alone (`trusted-root`). Scala's native `VersionedTrieError`,
`StoreError`, `MerkleError`, `TrieError` and `PoseidonMerkleError` retain typed reasons and causes while using the
generated kind enums: roots and node hashes are bytes, an `Encoding` refusal keeps its decoder, canonical, hash or
field-element cause, an open keeps its path and a backend failure its `Throwable`; each reason projects onto its
generated view through a `WireProjection`. A family whose `Encoding`, `Malformed` or `Corrupt` holds `decode-refusal`
is text-free as well (the decoder's path is typed `path-segment`s, and a canonical cause's `TypeMismatch` holds a
`schema-reason`), and Scala writes its whole view, onto which the native family projects; its vector rows record the
whole error. An absent root is absent on the wire, `None` in Scala and
an empty `Optional` in the Java binding, whose roots are hex. Diagnostic messages are presentation output and do not select failures or
control flow.
Merkle indexes and sizes are `merkle-position` (`int`), so a caller's index is held exactly in every SDK. The kinds no
SDK verifier reaches are the exemptions above; besides them, the Rust and TypeScript SDKs have no store or tree
builder, so `Empty`, `VersionConflict`, `CommitRewrite`, `NotRetained`, `Store`, `MissingNode`, `InvalidNode` and
`OccupiedPosition` never arise there (TypeScript's `zeroHashes` does raise `Depth`). The vector schemas hold the
generated families whole: `merkle_v3.json`'s and `trie_v4.json`'s `malformed` rows a `merkle-error` and a
`trie-error`, `refusals_v3.json`'s outcomes one under its family's key (`{"versionedTrie": versioned-trie-error}`,
`{"merkle": merkle-error}`, `{"trie": trie-error}` or `{"poseidonMerkle": poseidon-merkle-error}`, a `Trie` or `Key`
refusal holding the inner error whole), and `versioned_trie_v3.json`'s state-key outcomes a `state-key-error`. A
JLVM `Crypto` error from a proof operation carries these families as its `cause` too (`jlvm.md` §3). The Rust (`proofs/tests/refusals.rs`) and TypeScript
(`proofs/test/refusals.test.ts`) tests compare every case's outcome whole, and check every kind of each family (Rust
`ALL`, TypeScript a `Record` keyed by the kind union) has a row exactly when it is not exempt, and every row is of its
check's family. `versioned_trie_v3.json`'s `versionErrors` pin the keys `VersionNotIncreasing` and `UnknownVersion` name,
at the default width (8), at 32 and at 1024 bytes; the reference's `VersionedTrieVectorsSuite`, Rust's
`proofs/tests/versioned.rs` and TypeScript's `proofs/test/versioned.test.ts` run each case and compare the refusal and
its keys, each `2w` hex characters.

**The Bloom family.** `shared/schemas/bloom-errors.cddl` defines `bloom-error` (`BloomError`): filter parameters out of
range (`InvalidBits`, `InvalidHashes`, each with the value given and its bounds), filters of different parameters
combined (`Mismatch`, by each side's bits and hash count), and an encoding whose bytes are not `m / 8` (`ByteLength`),
whose fields are not of their types (`InvalidFields`) or that is not the map `bloom.cddl` gives (`InvalidShape`).
Scala, Rust, TypeScript and Go each have a filter (`bloom.md`) and refuse with the generated view (Scala's native
`BloomError` projects onto it). `shared/vectors/bloom_v1.json` records every refusal whole: parameters (the bits before
the hashes), combinations (`Mismatch`, the left filter first) and decodings (shape, fields, bits, hashes, then length),
and each of the four implementations checks every row.

**The JLVM's gate.** `shared/schemas/jlvm-errors.cddl` defines `jlvm-error` (`JlvmError`): eight kinds, each but
`OutOfGas` with its typed reason (`jlvm.md` §3), and its `op`, `jlvm-site`: an operation of the closed list `jlvm-op` of
`jlvm.cddl`, or `var`. Each operation is a rule of its own text (`op-not = "!"`), so every language types the `op`
(Scala an enum, Rust an enum with `wire()` and `from_wire`, TypeScript a union of the names) though most names (`+`,
`==`) are not identifiers, and a vector naming another `op` does not load. The reasons hold no text: a name or path the
caller wrote is a preview (§8), a caller's gas limit its bit length, a kind a `value-kind`, and a canonical, decode,
render or trie-key refusal its own family's error. A `Crypto` error's `cause` is present exactly when its reason is
`Refused`, and holds the family's refusal whole (`jlvm-crypto-cause`). Scala's native `JlvmError` and `CryptoCause`
project onto their views (`WireProjection`); Rust's `JlvmError::view()`, TypeScript's `toWire`, the Java binding's
records and the Python binding's refusals give the same value. The rows of `jlvm_v5.json` record each error whole:
the reference, Rust, TypeScript, the Java binding and the Python binding compare every case's outcome, each refused
`decodings` row and each parse refusal whole. Every harness reads a case's binding texts first, in code-point order of
their names, none after the first refusal, which is the outcome, with no gas; a row with two bindings that do not parse
pins it. It then gives the program and the data to the evaluation as the row does, as text or as canonical CBOR
(`programCbor`, `dataCbor`), and the evaluation charges and reads them in `jlvm.md` §7's order (`jlvm-vectors.cddl`). The rows are the reference's with the pure BN254 engine, as
`zk_v3.json`'s are, but for 8 of its 17 `groth16` rows: the reference runs the other 9, and those 8, whose key holds a
point of the wrong width or the identity, which its typed points cannot hold, take their refusals from the key order
of `zk.md` §2 (the reference's `ZkVectorsSuite` pins both sets by name; `docs/guides/parity.md` gives the split).
The reference's production engine, gnark, gives every JLVM row but one, a pairing's off-curve G1 point,
which it refuses as zk `Backend` (status 4, 192 input bytes); the reference's suite and the Java binding's, which runs
gnark, name that row and check gnark's refusal whole. The reference's `JlvmErrorCoverageSuite` checks every kind of
the generated `JlvmErrorKind`, both kinds of site and every recorded cause family have a row, that a cause appears on
`Refused` rows only, and that the reasons, roles, constructs, path refusals, call names and argument counts no row
pins are exactly the fourteen reasons `jlvm.md` §3 lists, each generated kind enum read whole. The SP1 guest runs,
besides its sample, the first case of each kind, of the `var` site and of each recorded cause, and compares what a
statement commits: kind, `op` and the cause's family and kind (`zk-jlvm.md` §2). The `aliases` rows pin the surface's aliases: the reference, Rust, TypeScript, the Java binding and
the Python binding parse each row's program and its own-name form to one program and check its canonical form and
identity.

**Limits.** Every limit the specs state (`MaxValueBytes`, `MaxChunkBytes`, `MaxProofWeight`, the depth, digit, rational,
key, chunk, sigma, KES and JLVM limits) is defined once, in `shared/schemas/limits.cddl`, and generated into each SDK
(`xyz.kd5ujc.models.limits`, `dilf4s_core::generated::limits`, `models.limits`); every implementation reads it from
there. A limit the specs derive from others is stated there as its spec states it, and the reference's `LimitsSuite`
checks the derivation.

**Inputs.** A heavy input is a **built value** (`built-value`): a leaf (canonical CBOR) and steps, each a template
(every text `"$"` in it replaced by the value so far, `times` times over) or `copies` (an array of that many of it).
Every occurrence is the one value, so a file of a few kilobytes describes values of any weight; canonical CBOR has no
sharing, so it cannot. A loader builds them with sharing and never encodes, renders or copies one whole.

**Checks.** Each case names a check, the entry point and the order its steps run in; the first refusal is the
outcome, and `"accepted"` means every step succeeded. An accepted case of a Boolean check (`merkle-verify`,
`merkle-consistency-verify`, `trie-verify`, `trie-prefix-verify`, `trie-range-verify`) also records the call's
verdict, `holds`, which a harness compares with its answer; no other case has one.

| Check | Arguments | Steps |
|---|---|---|
| `vt-value` | `stateKey`, `input` | `checkValue` (versioned-trie.md §4) |
| `vt-chunk` | `zeros` or `chunk` | decode a snapshot chunk: `zeros` zero bytes, or the bytes `chunk` |
| `vt-delta` | `input` | decode a delta |
| `vt-proof` | `input` | decode a proof |
| `vt-state` | `root`, `input`, `stateKey` | the root's length (`Malformed`), decode the proof, verify the current state against `root`, look up the key |
| `vt-historical` | `root`, `input`, `at`, `stateKey` | the root's length (`Malformed`), decode the proof, verify the state at version `at`, look up the key |
| `vt-replica` | `inputs` | from an empty replica, decode and apply each delta in order |
| `merkle-inclusion` | `root`, `leafHash`, `input` | the root's length, the leaf hash's length, decode the proof, check it (SHA-256, tagged profile) |
| `merkle-consistency` | `oldRoot`, `root`, `input` | the old root's length, the root's length, decode the proof, check it |
| `trie-lookup` | `mode`, `root`, `key`, `input` | the root's length, decode the proof, check it against `root` under `mode`, the key's path, look the key up |
| `poseidon-proof` | `input` | decode the proof |
| `merkle-verify` | `root`, `size`, `claim`, `input` | `merkle_verify`: the head (the root's length, then its size in the tree-index range 0 to 2^63 - 1, outside it `Encoding` `HeadSize` by its sign and bit length), the leaf claim's weight, decode the proof, the proof's size against the head's (another is `false`), check it (tagged profile) |
| `trie-verify` | `mode`, `root`, `key`, `claim` (absent: absence), `input` | `trie_verify`: the root's length, the key's path, the claim's weight, decode the proof, check it against `root`, look the key up |
| `vt-commit` | `batch` | commit the batch at version 1 to an empty store: what each value's depth and weight alone refuse, the weight of the delta it would serve (no parent; the head's version key and both roots at their widths) against `MaxProofWeight`, then each value's `checkValue`. An SDK without a store checks the same, building that delta |
| `trie-prefix-verify` | `mode`, `root`, `prefix`, `entries`, `input` | `trie_prefix_verify`: the root's length, each entry (its null value, then its key), the values' weight together, decode the proof, check it, list the prefix |
| `merkle-consistency-verify` | `oldRoot`, `oldSize`, `root`, `size`, `input` | `merkle_consistency_verify`: the old head whole (its root's length, then its size's range, as `merkle-verify` checks a head, naming `oldHead`), then the new head (`root` and `size`, naming `newHead`), decode the proof, the proof's sizes against the heads' (others are `false`), check it (tagged profile) |
| `trie-range-verify` | `mode`, `root`, `from`, `until` (absent: unbounded), `entries`, `input` | `trie_range_verify`: the root's length, each entry (its null value, then its key), the values' weight together, decode the proof, check it, list the keys in `[from, until)` (`trie.md`) |

Versioned-trie checks use the default version key (8 bytes) and SHA-256.

## 7. Boolean forms

The checking forms report every kind; the boolean forms (and the JLVM operations, `jlvm.md` §6) answer `false` for a
well-formed proof of something else:

- Merkle: `InvalidProof` and `RootMismatch` are `false`, and so is a proof whose size differs from the trusted head's.
- Trie: `RootMismatch` is `false`. `NotCovered` stays a refusal: it proves neither presence nor absence.
- Versioned trie: `holds` is `false` for a claim no commit accepts (too large or too deep), without hashing it.

Every other kind is a refusal in both forms.

## 8. Bounded diagnostics

An error built from caller input holds that input as **sizes** (lengths, counts, bit lengths, offsets) or as a
**preview**, never the input itself. What an error holds, and what its message, `toString`, `Display` or `Debug`
renders, is then bounded by constants, however long the input was.

**A caller's number.** A field that reports a bit length names an integer the caller chose by its sign and the bit
length of its magnitude, `|v|`'s, never by its digits: 0 has 0 bits, 1 and -1 have 1, `2^k` and `-2^k` have `k + 1`, and
`2^k - 1` and `-(2^k - 1)` have `k`. Where a negative value can be refused, a `negative` field holds the sign beside the
bit length; a field naming a number that is never negative where it is refused holds the bit length alone. A caller's
integer that its argument's fixed width bounds is held exactly instead, as the table below states (Merkle
`IndexOutOfRange` and `InvalidSizes`). This is not Java's `BigInteger.bitLength` (-1 has 0 bits, `-2^k` has `k`), which
the data model keeps for its width limits and weights (`canonical-encoding.md` §1). A range's end is a schema constant,
not the caller's, held exactly from -2^128 to 2^128 - 1 and one past that by the same rule (`integer-bound`'s `Wide`).
The fields that follow it are `decode-reason`'s and `schema-reason`'s `IntegerRange` (`negative`, `bits`) and
`IntegerLiteral` (`negative`, `actualBits`), and `decode-reason`'s `UnknownEnumInteger` (`negative`, `actualBits`);
Merkle `HeadSize` (`negative`, `bits`); Poseidon `NonCanonical` (`negative`, `bits`) and Poseidon Merkle `Position`
(`negative`, `positionBits`), `Depth` (`negative`, `depthBits`) and `OccupiedPosition` (`positionBits`, a position in
range); versioned-trie `ValueRange` (`negative`, `bits`) and `EncodedRange` (`bits`, an unsigned version); and JLVM
`NonTerminatingDecimal` (`negative`, `numeratorBits`, and `denominatorBits`, a positive denominator) and `GasRange`
(`bits`; a negative limit is `NegativeGas`). Each schema field refers here. Vector rows pin the rule at -1, 0, 1, `2^k`
and `-2^k` for each of these fields wherever an input can produce the value; `docs/guides/vectors-v2.md` and
`docs/guides/vectors-v3.md` list the rows, and the fields no vector input reaches, which each SDK's own tests pin.

**The preview.** The preview of a text has two normative fields:

- `head`: its first **32 code points**, cut on a code-point boundary, each unpaired surrogate replaced by U+FFFD;
- `length`: the whole text's length in **UTF-8 bytes**, an unpaired surrogate counting 3 (as its replacement does).

It is truncated when the head is shorter than the text (`utf8(head) < length`). In JSON text read as UTF-8 only `\u`
escapes produce unpaired surrogates; they reach a preview through a repeated member name (below), since a repeat is
found before the name is checked. A parser that takes UTF-16 text (Scala's `CanonicalJson.parse` takes a `String`) can
also be given a raw one, which a repeated member name previews in the same way, and a text a program supplies, such as a
circe decoder's own reason, can hold one too. The rendering is informative; every SDK writes the head quoted, with
JSON's escapes for `"`, `\` and the control characters U+0000 to U+001F and U+007F, then `…` when truncated, then the
length: `"abc" (UTF-8 length 3)`. A path segment renders as the escaped head and `…`, unquoted, without its length;
Scala renders an enumeration's name and a circe decoder's expected type name the same way.

The preview type admits one other construction, its codec's checked decoder (§6), which builds exactly the previews
`Preview.of` can produce: Scala's `Preview` is a sealed abstract case class built only by `Preview.of` and
`Preview.decoded`, Rust's has private fields, `Preview::of` and `Preview::decoded`, Go's unexported fields, `PreviewOf`
and `DecodePreview`, TypeScript's a private constructor, `Preview.of` and the core's `preview` codec. The decoder
refuses, as `decode-reason`'s `InvalidPreview`, in this order: a head of more than 32 code points (`headTooLong`,
counted only that far, before the head is measured or copied); a length below the head's UTF-8 length
(`lengthBelowHead`); a head of fewer than 32 code points whose length says the text was longer (`headNotFull`). A
preview's length is at most 2^53 - 1, as the rule `preview` states (`IntegerRange` beyond). In Go, whose strings may
hold ill-formed UTF-8, each ill-formed byte counts 3 in the length, as its replacement U+FFFD does, so every preview an
SDK builds from text is one the decoder accepts; TypeScript's `Preview.notText` (the preview of an argument that is no
string) has none, and its encoder refuses it as every preview encoder refuses what its decoder would. Its head is a fresh copy, never a view of the caller's text (an engine may keep a slice's whole parent alive).

**Where caller text appears.**

| Error | Field | Holds |
|---|---|---|
| canonical `DuplicateKey` | `key` | the repeated key, previewed |
| canonical `InvalidNumber` | `length`, `offset`, and its `bound`'s `digits` or `scale` (saturated at the 32-bit range) | the number's size and place, never its digits |
| canonical `UnpairedSurrogate` | none | the kind alone |
| `DecodeFailure` | `path` | each step a `path-segment`: a map key (possibly the caller's), previewed, or an array index as a number, so a key `"[3]"` and the index 3 differ; a decode refusal's wire form keeps the first 16 steps and the path's depth (`decode-refusal`) |
| `DecodeFailure` | `reason` | unknown keys as their count and the first in canonical order (shorter UTF-8 first, then by code point), previewed; a map no alternative fits as its key count; a text that is not the literal, pattern or alternative expected, previewed |
| Scala canonical `TypeMismatch` from circe (`JsonDecoderRefusal`) | `reason`, `path` | the decoder's expected type name and custom reason, previewed; the refused value by its JSON kind alone; the path's first 16 segments (member names previewed, indices as numbers) and its depth |
| hash `InvalidDomainTag`, `UnknownAlgorithm` | `tag`, `name` | previewed: the generated field is the SDK's `Preview` (§6) |
| hash `InvalidHex`, `InvalidLength` | `offset`, `actual` | a position and a size, never the text |
| key `InvalidWordList` | `separator` | a separator of one Unicode scalar value that parsing does not split on, previewed. Other text (none, several code points, a lone surrogate) is refused in O(1) with no preview: TypeScript reads its stored length and at most its first two UTF-16 units (a pair or not), Python its stored code-point count and then its one code point |
| versioned trie `StateKeyError` | `key`, `namespace` | the key or namespace, previewed; none for `Empty`, for `TooLong` (refused by its length before it is read) or for `NotUtf8` |
| JLVM `Malformed` | `name`, `path` (and a path refusal's `path`) | operation names, var paths and binding names, previewed |
| JLVM warning `AmbiguousPath` | `path` | the path, previewed: long paths sharing a preview are one warning |
| JLVM `Arithmetic` (`cat`, `join`) | `negative`, `numeratorBits`, `denominatorBits` | a rational with no decimal form by its sign and its numerator's and denominator's bit lengths |
| JLVM `Limit` `GasRange` | `bits` | a caller's gas limit over the maximum, by its bit length |
| Poseidon `NonCanonical`, `Position`, `OccupiedPosition`, `Depth` | `negative`, `bits`, `positionBits`, `depthBits` (Rust: `position_bits`, `depth_bits`) | the value's, position's or asked depth's sign and bit length (an occupied position, in range, by its bit length alone), never the number |
| versioned-trie messages (`NotCovered`, `TooLarge`, `TooDeep`, `Malformed`) | `what`, `reason` | a state key or namespace previewed, in its path-segment form |
| Merkle `IndexOutOfRange`, `InvalidSizes` | `index`, `size`, `oldSize`, `newSize` (`merkle-position`: Scala `BigInt`, Rust `i128`, TypeScript `bigint`) | the caller's value exactly, bounded by its 64-bit argument type (the reference's `Long`, Rust's and Python's `u64`): TypeScript refuses a bigint outside the signed 64-bit range at its argument (`TypeMismatch`, `int64`), never saturating it |
| versioned trie `VersionNotIncreasing`, `UnknownVersion`, `CommitRewrite`, `NotRetained`, `VersionConflict` | `head`, `next`, `version`, `expected`, `actual` | a version key's full lowercase hex: at most 2048 characters, the width being the verifier's configuration (below) |
| trie and versioned-trie `RootMismatch` (wire and text-based SDKs) | `expected` | the trusted root's hex, at the digest's width: a root of any other width is refused first, as the family's malformed kind (trie `Encoding`, versioned-trie `Malformed`; §5, "Decoding order") |
| Scala Merkle and trie `RootMismatch`, trie `MissingNode` (Scala's versioned-trie `RootMismatch` holds optional bytes, absent as `None`) | `expected`, `computed`, `hash` | bytes, not text: detached digest-width copies (a root a caller passes is checked at its width before it is held), rendered as hex by Scala's diagnostics and the Java adapter. Java's `Trie.check` takes the root as bytes of any width: one of another width is `Encoding`, naming the root, before the proof is decoded |
| storage `NotFound` (Scala) | `keyBytes`, `prefix` | the key's length, and the hex of at most its first 16 bytes, previewed |
| key `InvalidPath` (`signing.md` §3) | `segment`, `digits` | a segment by its position and, past the digit bound, its number of digits; never its text |

**Foreign decoder refusals.** Scala's native canonical errors retain no foreign value. Where a foreign library's
refusal would otherwise be kept as a typed cause, circe's `DecodingFailure` is the one exception, projected rather than
retained: its wrong-type reason holds the whole rejected JSON value, and its custom reason and cursor history hold the
decoder's and the caller's text, all unbounded. Scala's `CanonicalCirce.decode` projects it into a closed typed
`SchemaReason.JsonDecoderRefusal`: the reason
(`WrongType`, with the decoder's expected type name previewed and the value's JSON kind; `MissingField`; or `Custom`,
the decoder's text previewed) and the path, read from the failure's public cursor history as circe reads a history, as
at most 16 segments and the path's depth. The path is `None` when the history names none from the root, as for a move
left of an array's start. A failure circe built from a cursor also keeps that cursor's position, privately, and exposes
it only as rendered text, which is not parsed: its rendering can name a position where the history names none, or a
different one (circe's position drops an array level when a field is sought in an array's element). Nothing of
circe's is reachable from the error.

**Refused before converting.** An input over a length limit is refused by its length before it is split, decoded as
text or hex-encoded: a state key over 256 characters before it is split into segments, a state key in a record's wire form outside 1 to
256 UTF-8 bytes before its pattern reads it (`versioned-trie.md` §2), trie-key bytes over 256 before
they are read as UTF-8 or ASCII, a storage namespace over 255 characters before it is encoded, a digest's hex with more
digits than its width (after an optional `0x`) before it is decoded, reading at most one digit past the width (a
character that is not a hex digit within that reach is `InvalidHex` at its offset, so the outcome does not depend on how
a language measures the rest of the text), a word list of other than 2048 words before any word is normalised, and an
integer wider than a field element before its bytes are taken. Such a refusal holds the length alone, never a preview,
since measuring a preview's length reads the whole text. A state-key refusal names a segment by its position, never its
text. A word-list separator that is not one Unicode scalar value is refused in O(1) too, but by a rule of its own, not
its length: TypeScript reads its stored length and at most two UTF-16 units, Python its stored code-point count and
then its one code point, so a lone surrogate of the right length is refused alike. Its refusal (`Separator`) holds
neither a length nor a preview (§8).

**Fixed-width keys.** Version keys and top-trie slots have the width the verifier trusts (at most 1024 bytes,
`versioned-trie.md` §3), checked before they are read, so a message may name one in hex: its size is the verifier's
configuration, not the caller's choice. A versioned-trie refusal naming a version holds its key's full lowercase hex
(`version-key-hex`), never truncated and never the bytes: every SDK checks a key it encodes against the width (a
version key of the caller's own included: Scala's `VersionKey.keyOf`, Rust's `VersionedTrie::vkey`, TypeScript's
checked wrapper of a caller's key) before a refusal names it.

**Exemptions.** Three things are outside the guarantee, each for a stated reason.

- *Free text and raw-string fields.* Messages are not normative (§2). `DecodeFailure.reason` is typed in every SDK
  (`codec-errors.cddl`'s `decode-reason`; Scala's `DecodeReason`), and so is `TypeMismatch.reason` (`schema-reason`;
  Java's `SchemaReason`, its null argument the schema's `ArgumentType`); their messages are rendered from them. The
  other free-text fields, and raw-string fields such as
  a `RootMismatch`'s `expected` (the trusted root's hex; Scala's Merkle and trie families hold roots as bytes, in the
  table above), stay strings in the SDKs that use text: the type guarantee covers the fields in the table above, and a message quotes caller text only by
  rendering one of them, which every SDK's diagnostics tests check on 1 MiB inputs through the public decoding APIs. A
  codec's expected literal is a schema constant, quoted as it is (Scala previews an expected text literal and writes an
  expected integer literal, an `Int`, as its digits); a refused integer is named by its sign and bit length (above).
  Scala holds an integer range's ends exactly from -2^128 to 2^128 - 1 and one past that by its sign and bit length
  (`IntegerBound`), names a pattern by its profile case and previews an enumeration's name. Every family's error type
  is generated from its schema (§6), whose fields are integers, booleans, kinds, patterns, previews, other families
  and bounded arrays of these, never free text, bytes or maps: caller text is a `preview` field.
- *Bit lengths in TypeScript.* A refused integer is named by its sign and bit length, never its digits. JavaScript
  has no constant-time bit length of a `bigint`, so the TypeScript SDK measures one in a single linear pass over the
  integer (a transient hexadecimal rendering) that the caller already supplied and holds; nothing of it is retained,
  and the cost is linear, never superlinear. Every SDK reports the same exact bit length: a TypeScript-only saturated
  value would make the three disagree.
- *Operator configuration and library text.* A storage backend's path and the messages its native library raises
  (RocksDB's) come from the operator and the library, not from a caller, and are kept as they are, so an operator
  can diagnose them.

**The preview table.** Each row is a JSON member name (as its escaped text) repeated in an object, `{"K":1,"K":2}`:
every implementation refuses it as `DuplicateKey` with this preview. The head is given as escaped text too.

| Name | Head | Length | Truncated |
|---|---|---|---|
| (empty) | (empty) | 0 | no |
| `abc` | `abc` | 3 | no |
| `a` × 32 | `a` × 32 | 32 | no |
| `a` × 33 | `a` × 32 | 33 | yes |
| `a` × 31, `\ud83d\ude00` | the same | 35 | no |
| `a` × 32, `\ud83d\ude00` | `a` × 32 | 36 | yes |
| `a` × 31, `\ud83d\ude00b` | `a` × 31, `\ud83d\ude00` | 36 | yes |
| `\u00e9` × 40 | `\u00e9` × 32 | 80 | yes |
| `\ud800x` | `\ufffdx` | 4 | no |
| `\udc00\ud800` | `\ufffd\ufffd` | 6 | no |
| `a` × 31, `\ud800zz` | `a` × 31, `\ufffd` | 36 | yes |

The reference checks it in `DiagnosticsSuite`, the Rust SDK in `core/tests/diagnostics.rs` and the TypeScript SDK in
`core/test/diagnostics.test.ts`, row for row, from `shared/vectors/diagnostics_v1.json` (schema
`shared/schemas/diagnostic-vectors.cddl`): each case is the JSON text to parse and the preview it is refused with.
