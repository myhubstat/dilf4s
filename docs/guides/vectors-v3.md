# Shared vectors, version 3

Version 3 of the shared vectors (`shared/vectors`) renames every vector file whose bytes now differ from version 2.
Version 2 is each file as #236 (b380b84e) put it on `main` (for `sigma_dilf4s_v1.json`, which #236 left alone, its
version 1). A file differs if it was changed in place on `main` afterward (#245, #264) or on guest/v2:
- On guest/v2 only: `jlvm`, `jlvm_parse_refusals`, `merkle`, `refusals`, `signing`, `trie`, `versioned_trie` and
  `zk_jlvm`. Most gained rows, from the parity-rows work; `jlvm`, `jlvm_parse_refusals` and `zk_jlvm` changed again
  when gas schedule 2 took effect (below).
- On both: `canonical_encoding`. #264 added rows to it in place on `main`, and guest/v2 added more.
- On `main` only: `sigma_dilf4s` and `sigma_refusals`, whose proofs #245 made again in place.

This note says what changed from version 2, file by file. The repository has no changelog, so this note is the
record. `vectors-v2.md` records version 2, and the rows #264 added under its name.

## What a version is

The rule is the one in `vectors-v2.md`. A file whose rows changed takes the next version's name, and its schema's
`"version"` literal is the same number. A file whose bytes did not change keeps its name and version. Each file counts
its own versions. Eleven files are renamed: ten go from 2 to 3, and `sigma_dilf4s_v1.json` goes from 1 to 2.
`sigma_v1.json`, Ergo's proofs, stays at 1, so the two sigma proof files no longer share a schema.
`sigma-dilf4s-vectors.cddl` (`"version": 2`) holds `sigma_dilf4s_v2.json`. Its cases are `sigma-vectors.cddl`'s,
imported, so the two schemas differ in their version alone. The profile has no CDDL groups, so the four top-level
fields are written in both.

Rows were removed from one file: schedule 2 replaced 8 rows of `jlvm_v3.json` (below). Existing rows changed in six
files:
- `jlvm_v3.json`: under schedule 2, the gas of every case but 8 (those refused with no gas used, and one that uses
  the whole default limit), the limits of 15 and the outcomes of 12 (below). The data of 12 contract rows holds a new
  `proof`, with the same outcomes: `ContractVectorCases` drew each Sigma proof with fresh randomness, and now makes it
  under a fixed seed named for it, so `jlvm_contract_cases.json` regenerates identically. `GeneratedInputsSuite`
  checks that each of `JlvmVectorGen`'s three input files is exactly its generator's output.
- `refusals_v3.json`: an accepted Boolean check records its verdict (4 rows).
- `versioned_trie_v3.json`: a state key's size is bounded before its pattern (3 rows).
- `sigma_dilf4s_v2.json` (all 120 rows) and `sigma_refusals_v3.json` (20 rows): proofs made again under the framed
  prover key.
- `zk_jlvm_v3.json`: every statement, under schedule 2, and the proved call's proof, made again under the guest's new
  key. Its `elfSha256` and `programVKey` change with every guest build.

## The files

Counts are rows, version 2 → version 3.

| File | Version 3 | What changed |
|---|---|---|
| `canonical_encoding_v3.json` | renamed | `cborRejections` 62 → 80: every indefinite length, wherever it stands, and each fault of a tag's wrapped head (#264, in place on `main`, under the version 2 name). `limits` 19 → 28: the content hash within a limit (`"contentHash"`, a new `canonical-limit-encoding`). A limit past the codec ceiling (2^31 − 9 encoded bytes, 2^29 − 24 rendered; `conformance.md` §4) is applied as the ceiling. A value past it is built from shared parts (`steps`), so it fits in the file (#241). A new section, `typedMaps` (0 → 14), comes from #274. 11 rows pin the order in which a typed encoder takes a text-keyed map's values: the encoded keys' order (GAP-60). 3 rows pin a map refused by its count as it opens (GAP-70). |
| `jlvm_v3.json` | renamed | `cases` 3490 → 3498: `trie_verify` and `trie_range_verify` over `fixed-2-twins`, a trie whose keys share a prefix, proved by position (#251, GAP-43). `decodings` 18 → 37. 4 rows render a program exactly at the surface depth bound (#251, GAP-44). 15 rows refuse a canonical program with a literal that has no surface form (`Render`, `HexTextSurface`) and pin which check comes first (#259). Then gas schedule 2 (`"schedule": 2`, "Gas schedule 2" below): `cases` 3498 → 3563, 73 rows added and 8 replaced. A case may give its program or data as canonical CBOR (`programCbor`, `dataCbor`; 22 rows). |
| `merkle_v3.json` | renamed | A new section, `commitmentLimits` (0 → 8): the value commitment within a limit and past the ceiling (#241). |
| `refusals_v3.json` | renamed | `cases` 81 → 123. #239 added 33 rows (GAP-5): `merkle-verify` at 4 head sizes, three outside the tree-index range (below); `merkle-consistency-verify` (12) and `trie-range-verify` (17), with their refusal order. #275 added 9 rows: a state key in a delta or snapshot chunk is refused by its size (1 to 256 bytes) before its pattern. An accepted Boolean check now records its verdict as `holds` (#239), so 4 version 2 rows gained `"holds": false`. `size` is an `int` now, and `oldSize`, `from` and `until` are new fields. |
| `signing_v3.json` | renamed | Two new sections (#237): `ecrecover` (38 `recoveries` and 34 `publicKeys`) and `eip2333` (4 `cases`, 2 `masterRefusals` and 3 `childRefusals`). No version 2 row changed. |
| `trie_v3.json` | renamed | `fixtures` 7 → 8: `fixed-2-twins` (#251). |
| `versioned_trie_v3.json` | renamed | `snapshot` gains `budgets` (0 → 11), a snapshot read within item and byte budgets (#239, GAP-25). `stateKeys` 33 → 34 (#275): the schema bounds a state key to 1 to 256 bytes before its pattern. Three keys' `schema` outcome is now `TextLength`: the empty key (was `PatternMismatch`), a 257-byte key the pattern accepts (was accepted), and 129 `é`, 258 bytes (was `PatternMismatch`). A new 257-byte key of one-letter segments, whose last is `A`, breaks the pattern only at its end and is refused by its size. Each key's own `outcome` is unchanged. |
| `jlvm_parse_refusals_v3.tsv` | renamed | 74 → 77 rows: 4 new cases whose program text the parser refuses (3 `dilf4s input charges` rows and `9e9999`, refused after its exponent's charge), and 1 case removed, replaced by a `Limit` row (below). |
| `zk_jlvm_v3.json` | renamed | The same 8 calls. Under schedule 2 every statement's `schedule` is 2 and its `gasUsed` holds the inputs' charges, for the program and the data as the canonical CBOR the guest reads (`zk-jlvm.md` §1), so every statement and its public values changed. `contract erc721: mint with too little gas` runs at its offset limit, 455573 (was 500), and `contract threshold_treasury: 2 of 3 sign` holds its `jlvm_v3.json` row's new proof, so its `input` digest changed too. Every guest-path change since version 2, and this sweep, rebuilt the guest. This sweep changed generated vector models in `dilf4s-core` (`lang/rust/core/src/generated`), which the guest compiles, and that alone moves its ELF; schedule 2 changed the evaluator the guest runs again. So `elfSha256` and `programVKey` are new, and the multisig call's proof was made again under the new key. |
| `sigma_dilf4s_v2.json` | renamed from `sigma_dilf4s_v1.json` | Changed on `main` by #245, not on guest/v2. Every `proof` was made again under the framed prover key (`sigma.md` §7), with the same 120 rows and outcomes. Ergo's verifier accepts the 20 valid ones, and its verdict on every row is unchanged. Its schema is now its own (above). |
| `sigma_refusals_v3.json` | renamed | Changed on `main` by #245: the 20 `cases` that hold a proof were made again under the framed key, with the same 21 rows and outcomes. |
| `kes_v2.json`, `vrf_v2.json`, `zk_v2.json`, `diagnostics_v1.json`, `poseidon_v1.json`, `sigma_v1.json` | unchanged | The bytes match #236's. |
| `bloom_v1.json` | new | Added by #239 (GAP-6), at version 1. |

## The bit-length rows

The rule is `vectors-v2.md`'s. These rows are new in version 3:

| Field | New rows |
|---|---|
| Merkle `HeadSize` (`negative`, `bits`) | `refusals_v3.json`: `merkle-verify` at a head size of -1 (1 bit, negative), 2^63 (64 bits) or -2^63 (64 bits, negative); `merkle-consistency-verify` at an old size of 2^63 or -2^63, or at a new size of -2^64 (65 bits, negative) or -1 |
| `schema-reason`'s `IntegerRange` (`negative`, `bits`) | `canonical_encoding_v3.json` `typedMaps`: a value of 1 (1 bit) or 5 (3 bits) where the map's range is 0..0 |

Two of version 2's fields with no row now have rows:
- **Merkle `HeadSize`.** A head's size is an `int` in the refusal rows, so a size outside the tree-index range reaches
  it.
- **`schema-reason`'s `IntegerRange`.** The `typedMaps` rows run a typed encoder over integers. A negative value has
  no row, because a typed map row's values are `uint`. 0 has no row either: it is the range itself.

The typed encoder's state-key rows (`versioned_trie_v3.json` `stateKeys`) now reach `TextLength` beside
`PatternMismatch`.

## Gas schedule 2

`jlvm_v3.json` and `zk_jlvm_v3.json` run under schedule 2 (`jlvm.md` §7): an evaluation pays for the program's and the
data's bytes as given, each literal's exponent in text, each non-integer rational in canonical CBOR, and the result's
encoding. So every row's gas moved but the 8 that use none of it: the 4 refused for their gas limit (`Limit`), the 3
refused for a binding (each binding's text is read first, with no gas, `jlvm-vectors.cddl`) and `dilf4s proof weight:
merkle_verify, 508400 padded digests, at the default limit: out of gas`, which uses the whole limit either way.

Rows whose meaning the input charges would have changed keep it:
- **Limits offset by the inputs' charges.** The 9 `metakit gas oog` rows, `contract erc721: mint with too little gas`
  and `contract uniswap_v2`'s two rows at and one below its cost run out where they did: each limit is the row's old
  one plus its inputs' charges (the generators compute them). The 10 of them that run out of gas record the new limit
  as `available`. `contract erc721: mint with too little gas` now gives its program and data as canonical CBOR, as
  `zk_jlvm_v3.json`'s call of that name is read, so its limit and gas are the same in both files.
- **Data that does not read.** The 2 `#2` rows of `metakit ParityWave2Suite: string coercion` (at `|scale|` 10000 and
  10001), whose data is not JSON, are `Malformed` `Data` (was `Canonical`), after their inputs' byte charges.
- **Limits the work needs.** `dilf4s JSON exponent budget: a program past it is refused` runs at 2^27, so it reaches
  the budget before it runs out of gas paying for the exponents. `set` and `unset` of the 1000-entry map with a
  300-unit common prefix run at 2^27: their data and result charges are past the default limit.
- **Replaced.** 10 rows replace 8. The 6 `dilf4s gas boundary` rows named by fixed limits are 8 rows a generator
  measures, each at its cost and one short. `dilf4s spread: out of gas while its elements are sized, at 210` is
  `dilf4s spread: out of gas while its elements are sized, 210 gas into its run`, at that limit plus its inputs'
  charges. `dilf4s gas limit: a program that is not JSON is Malformed, even at 2^53` is `dilf4s gas limit: 2^53 is
  Limit before the program is read: an encoding cut short`: the limit is checked before any input is read.

The other 63 added rows are new:
- **`dilf4s gas boundary`** (6): three runs that end in their own refusal, each at its cost and one short. A run that
  succeeds pays its result's charge last, so the 8 measured rows above end at the result's charge, the 4 one short
  out of gas there. These pay none, so their last charge is the machine's and lands exactly on the limit: the inner
  `+`'s size charge of a nested `+`, a var lookup of an unbound host name, and the size charge of a spread in the
  fifth of five `map` callbacks, taken within the gas left after its element charge.
- **`dilf4s input charges`** (49): text charged per UTF-8 byte (compact and padded, 2-, 3- and 4-byte characters),
  programs and data given as canonical CBOR, each rational's units by its parts' widths (a negative bignum part's by
  its payload's), exponents by their magnitude (capped at 10,001 units for a value within the scale bound), each
  charge's place among its reader's refusals, a refusal past the limit as `OutOfGas` before any byte is read, and the
  order of an evaluation (`jlvm.md` §7).
- **`dilf4s refusal order`** (8): the examples of `jlvm.md` §3, "Which refusal comes first", each its own row.

## The walk rates

Schedule 2's per-weight rates for walking trees rose (`jlvm.md` §7, "Walks"): `==`, `!=`, `===` and `!==` 1 → 12,
`in` 1 → 18, `unique` and `intersect` 2 → 24, and `merkle_verify` 8 → 13. In `jlvm_v3.json` the gas of the 294 rows
that evaluate one of the first seven moved, and of 35 of the 37 that evaluate `merkle_verify` (an arity refusal and a
row out of gas at the default limit keep theirs). Only their gas changed, except in `contract uniswap_v2`'s two rows at
and one below its cost, which follow it as their generator measures it: their limits are 654034 and 654033 (were 653473
and 653472), and the row one short records the new limit as `available`. In `zk_jlvm_v3.json` the statements of the 4
calls that evaluate one of them moved with their `gasUsed` (none evaluates `merkle_verify`), and the proved call was
proved again under the guest's new key.