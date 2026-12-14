# Shared vectors, version 2

Version 2 of the shared vectors (`shared/vectors`) comes with the typed wire reasons: every refusal a vector records is
now its family's whole typed error, with no free text. This note says what changed from version 1 (the files on `main`
before this change), file by file. The repository has no changelog, so this note is the record.

## What a version is

A vector file's version is the shape and meaning of its rows. A file whose rows changed takes the next version's name
(`jlvm_v1.json` becomes `jlvm_v2.json`), and its schema's `"version"` literal (`shared/schemas/*-vectors.cddl`) is the
same number. A file whose bytes did not change keeps its name and version. A harness reads one version: version 1
rows do not hold version 2's typed reasons, and version 2 rows refuse version 1's readers through their schemas.

Version 2 changes three things:
- **Typed wire reasons.** A refusal is recorded whole, as its family's canonical encoding: the kind and every field,
  nested families included (`conformance.md` §2, §6). No family holds free text. Reasons are normative in vectors and
  conformance, and never in consensus commitments. A proved JLVM call's statement commits a refusal's kind, `op` and
  `cause` only (`zk-jlvm.md` §2), so no statement changed because of a reason.
- **Gas.** `unique` and `intersect` deduplicate at most 2^22 elements per array (`jlvm.md` §2), and schedule v1's
  rates for them rise from 540 to 711 (`unique`) and from 450 to 462 (`intersect`) per element (`jlvm.md` §7). Of the
  version 1 rows that call either, the 70 in which one reads an element were repriced, and the 7 in which neither does
  (no arguments, an empty array, or a program refused before either runs) use the gas they did. The input and result
  rates of schedule v2 (`IoCharges`) price no version 2 row: they took effect with the version 3 rows
  (`vectors-v3.md`).
- **The bit-length rule.** A field that reports a bit length names the caller's integer by its sign and the bit length
  of its magnitude: 0 has 0 bits, 1 and -1 have 1, and `2^k` and `-2^k` have `k + 1` (`conformance.md` §8). Before,
  some fields used Java's `bitLength`, where -1 has 0 bits and `-2^k` has `k`, and had no sign. Rows now pin the rule
  in every SDK (below).

## The files

Counts are rows, version 1 → version 2.

| File | Version 2 | What changed |
|---|---|---|
| `canonical_encoding_v2.json` | renamed | Each `canonical-error`, `encode-error` and `render-error` is recorded whole, with new typed fields (among them `key`, `head`, `reason`, `bound`, `scale`, `digits`, `exponents`, `cause`, `what`, `item`, `info`, `encodeError` and `renderError`). `cborRejections` 62 → 80: every indefinite length, wherever it stands, and each fault of a tag's wrapped head. |
| `jlvm_v2.json` | renamed | `cases` 3435 → 3490 and `decodings` 6 → 18. Every refusal is the whole typed `jlvm-error`: a reason in place of text, a `Crypto` refusal's whole `cause`, and no `truncated` flag on a preview. The rows in which `unique` or `intersect` reads an element are repriced, and 6 rows pin the 2^22 bound. Two rows pin `let`'s refusals (`jlvm.md` §4.2): of a binding it cannot bind and a later one that is no pair, the earlier, `BindingName` (TypeScript checked every shape before any name); and of a `let` with no body and a binding it cannot bind, `BindingsShape`. `"version"` is now the vector version (2), and a new `"language"` field (1) holds the JLVM language version the cases run under. A new typed `"sweep"` field marks the 2,350 rows of the operation sweep: each of the 94 operations on no arguments, and on 1 to 3 copies of one sample of each of 8 kinds. |
| `jlvm_parse_refusals_v2.tsv` | renamed | 67 → 74 rows, one for each new case whose program does not parse. |
| `kes_v2.json` | renamed | `refusals` 66 → 70. Each `kes-error` is recorded whole, its reasons typed. |
| `merkle_v2.json` | renamed | `malformed` 12 → 13. Each `merkle-error` is recorded whole, its integers by sign and bit length (`negative`, `bits`). |
| `refusals_v2.json` | renamed | Each proof family's refusal is recorded whole: Merkle, trie, Poseidon Merkle and versioned trie, with `negative`, `bits` and `positionBits` where they report a caller's integer. `cases` 80 → 81: a Poseidon proof's position 1 at depth 0. |
| `sigma_refusals_v2.json` | renamed | `cases` 20 → 21. Each `sigma-error` is recorded whole. |
| `signing_v2.json` | renamed | `keyDecoding` 103 → 105 and `verification` 676 → 708. Each `crypto-error` and `key-error` is recorded whole. |
| `trie_v2.json` | renamed | `malformed` 15 → 18. Each `trie-error` is recorded whole, with `actualBits`, `enumName` and `negative` for an unknown child encoding. |
| `versioned_trie_v2.json` | renamed | `versionErrors` 6 → 8. Each `versioned-trie-error` and `state-key-error` is recorded whole. |
| `vrf_v2.json` | renamed | Each `vrf-error` is recorded whole. Same row counts. |
| `zk_v2.json` | renamed | `add` 20 → 21, `mul` 23 → 24 and `pairing` 21 → 22: the width-first check order (`zk.md` §1). Each `zk-error` and `groth16-error` is recorded whole. |
| `zk_jlvm_v2.json` | renamed | The same 8 calls and the same statement shapes. `contract multisig_wallet: 2 of 3 owners sign` uses 72,426 gas, not 72,084 (`unique` repriced), so its statement, public values and pinned proof change. The guest's key and ELF digest change with every guest build. |
| `diagnostics_v1.json`, `poseidon_v1.json`, `sigma_v1.json`, `sigma_dilf4s_v1.json` | unchanged | The bytes match version 1. |

Since version 2, the sigma prover draws its randomness under a framed key (`sigma.md` §7), so the proofs it made were
made again in place, with the same row counts and outcomes: every `proof` of `sigma_dilf4s_v1.json` (120 rows; Ergo's
verifier accepts the 20 valid ones, and its verdict on every row is unchanged) and of `sigma_refusals_v2.json`'s
`cases` (20 of 21 rows; `empty-proof` holds none). Their names move with the next version sweep: version 3
(`vectors-v3.md`).

## The bit-length rows

Each field that reports a bit length has rows for -1, 0, 1, `2^k` and `-2^k`, wherever some input can produce that
value. Some rows already existed in version 1 or came with the typed reasons. These rows are new in version 2:

| Field | New rows |
|---|---|
| `decode-reason`'s `IntegerLiteral` (`negative`, `actualBits`) | `jlvm_v2.json` `decodings`: a program map whose version is 0 (0 bits), -1 (1 bit, negative) or -2^64 (65 bits, negative) |
| `decode-reason`'s `UnknownEnumInteger` (`negative`, `actualBits`) | `trie_v2.json` `malformed`: a branch whose children encoding is -1 (1 bit, negative), 4 (3 bits) or -4 (3 bits, negative) |
| `decode-reason`'s `IntegerRange` (`negative`, `bits`) | `merkle_v2.json` `malformed`: an inclusion proof whose index is -2^64 (65 bits, negative) |
| Poseidon Merkle `Depth` (`negative`, `depthBits`) | `jlvm_v2.json`: `pmt_verify` at a depth of -2^100 (101 bits, negative) |
| Poseidon `NonCanonical` (`negative`, `bits`) | `jlvm_v2.json`: `pmt_verify` with a sibling of 2^254 (255 bits) |
| Poseidon Merkle `Position` (`negative`, `positionBits`) | `jlvm_v2.json`: `pmt_verify` at index -4 (3 bits, negative); `refusals_v2.json`: position 1 of a proof with no siblings (depth 0, 1 bit) |
| JLVM `NonTerminatingDecimal` (`negative`, `numeratorBits`) | `jlvm_v2.json`: `cat` of 4/3 (a numerator of 2^2, 3 bits) |

Some values have no row because no input can produce them:
- `IntegerLiteral` 1 and `UnknownEnumInteger` 1 and 2 are accepted values: the literal and the members.
- Poseidon Merkle `Position` 0 is within `[0, 2^depth)` at every depth. More than 256 siblings, the other way a
  position is refused, is refused before the position is read: by the wire decoder (`poseidon.cddl`), and in
  `pmt_verify` by its depth, which must be 1 to 256 and equal the number of siblings.
- Poseidon Merkle `Depth` 1 is a valid depth (1 to 256).
- `decode-reason`'s `IntegerRange` 0 and 1 are inside every range a vector schema bounds.
- Poseidon `NonCanonical` never reports a negative value, because the JLVM's field elements are unsigned 32-byte
  values.
- `GasRange` and versioned-trie `EncodedRange` report unsigned values only, so their existing rows (a gas limit past
  2^53, a version past 2^63) cover them.

Some fields have no row at all:
- `schema-reason`'s `IntegerRange`: an encoder refuses it for an integer field outside its schema's range. The only
  rows that run a typed encoder, `versioned_trie_v2.json`'s `stateKeys`, encode a key's text, so they reach
  `PatternMismatch` and never an integer field.
- Merkle `HeadSize`: `merkle-verify`'s `size` is unsigned, and the reference reads it as a `Long`, so no vector input
  reaches it.
- Versioned-trie `ValueRange`: each SDK's own tests pin it, as its schema says.
- Poseidon Merkle `OccupiedPosition`: only the reference's tree builder produces it.
- `integer-bound`'s `Wide`: it is a schema constant, not the caller's integer.

Each SDK's unit tests also pin the rule on the producers that no vector reaches.
