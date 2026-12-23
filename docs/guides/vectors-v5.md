# Shared vectors, version 5

Version 5 of the shared vectors (`shared/vectors`) renames every vector file whose rows the audit fixes of 2026-12-18
change: #298 (`sigma_verify`, `cat` and `join` check every argument's shape before their work), #299 (empty trie ranges)
and #304 (rows for rules no row pinned). One of #304's rows corrected an implementation: TypeScript checked a Groth16
key given as its points for an empty IC before every point's width, and now checks the widths first, as the other SDKs
do (`zk.md` §2; the row `an empty IC and alpha 63 bytes: alpha's width first`, below). #297 (the VRF provers refuse a
zero nonce) and #300 (work done before a refusal) change no row. The previous version of each file is the file on `main`
at 7a39a29a (#316).

Status: complete. The six changed files carry their new names and content, and the guest was proved again for
`zk_jlvm_v5.json` (program key `0x0016619f…8f7a`, from the third proof below).

This note says what changes from the previous version, file by file. The repository has no changelog, so this note is
the record. `vectors-v4.md` records version 4.

## What a version is

The rule is the one in `vectors-v2.md`. A file whose rows changed takes the next version's name, and its schema's
`"version"` literal is the same number. A file whose bytes did not change keeps its name and version. Each file counts
its own versions, so the six renamed files take different numbers: `jlvm` and `zk_jlvm` go from 4 to 5,
`canonical_encoding` and `trie` from 3 to 4, and `vrf` and `zk` from 2 to 3. No row is removed from `jlvm_v5.json`'s
`cases`, and no existing row's gas or gas limit changes. `zk_jlvm_v5.json` replaces one call, `metakit gas vector
203`, with a `sigma_verify` call (#298), and adds #304's two (below).

## The files

| File | Version 5 | What changes |
|---|---|---|
| `canonical_encoding_v3.json` → `canonical_encoding_v4.json` | renamed | `cborRejections` 80 → 87 (#304): 7 rows added, below. Its other 11 sections are unchanged. |
| `jlvm_v4.json` → `jlvm_v5.json` | renamed | `cases` 3563 → 3577: 14 rows added (10 by #298, 4 by #304), none removed, and the outcomes of 40 changed (#298), each with its gas unchanged (below). No other row changed. `aliases` (4) and `decodings` (37) are unchanged, and the rows still run under schedule 3. |
| `jlvm_parse_refusals_v3.tsv` | unchanged | The parser refuses none of the 14 new rows, so its 77 rows stay as they were. |
| `trie_v3.json` → `trie_v4.json` | renamed | #299: the `variable-3-range` fixture's `rangeListings` 5 → 8, three empty ranges (below). The file's range listings 18 → 21, of them `notCovered` 4 → 7. No proof's bytes change, and the other sections are unchanged. |
| `vrf_v2.json` → `vrf_v3.json` | renamed | `rejections` 33 → 36 (#304): one `short-key-and-proof` row per suite (11 → 12 each), below. `suites` and `keyDecoding` are unchanged. |
| `zk_v2.json` → `zk_v3.json` | renamed | #304: `sp1Groth16` 18 → 31 (13 rows added), and a new section, `groth16` (17 rows), plain Groth16 verification under a key given as its points (`zk-vectors.cddl` `zk-groth16`). `add`, `mul` and `pairing` are unchanged. |
| `zk_jlvm_v4.json` → `zk_jlvm_v5.json` | renamed, proved again | `calls` 8 → 10 (#304), and `metakit gas vector 203` replaced by a `sigma_verify` call (#298), below. The other 7 statements are unchanged. `programVKey`, `elfSha256` and the proof are the new guest's (below). |
| `bloom_v1.json`, `diagnostics_v1.json`, `kes_v2.json`, `merkle_v3.json`, `poseidon_v1.json`, `refusals_v3.json`, `sigma_dilf4s_v2.json`, `sigma_refusals_v3.json`, `sigma_v1.json`, `signing_v3.json`, `versioned_trie_v3.json` | unchanged | No row changed. |

Three schemas change beside the version literals: `zk-vectors.cddl` adds the `groth16` section, its public inputs
typed as 32-byte words (`zk-word`, 64 hex digits); `zk-jlvm-vectors.cddl` types `programVKey` as SP1's 32 bytes
(`zk-jlvm-program-vkey`, 64 hex digits) and a call's `proofBytes` as SP1's 356-byte proof (`zk-jlvm-sp1-proof`, 712
hex digits), the widths the file already held; and `crypto-errors.cddl`'s `vrf-error` gains `ZeroNonce` (#297),
appended last so every other kind keeps its index. No vector row holds `ZeroNonce`: it is a prover's refusal, and no
input is known that reaches it (`vrf.md` §3, `conformance.md` §6).

## `jlvm_v5.json`: 40 changed outcomes

`sigma_verify` checks its proof's kind, then its message's, before it decodes its proposition (#298; `jlvm.md` §3,
"Which refusal comes first"; `conformance.md` §5). Each of these 40 rows gives a proof that is not a byte string
beside a proposition that does not decode. In version 4 each was a `Crypto` refusal (reason `Refused`) whose `Sigma`
cause was the proposition's fault; in version 5 each is a `Type` refusal, `Expected` with expected `["bytes"]`, the
proof's kind as `actual`, and role `Argument`. Gas is unchanged on every one.

| Version 4 cause (`Sigma`) | Rows | Version 5 `actual` |
|---|---|---|
| `InvalidPoint`, `Width` 64 (expected 33), role `pk` | 28: `metakit gas vector` 203, 205, 206, 207 and 208; `metakit zk_opcode vector` 347, 349 to 362, 365 to 369, 371 and 373; `metakit gas oog: sigma_verify dlog at 90004` | `map` |
| `InvalidPoint`, `Width` 64 (expected 33), role `g` | 2: `metakit gas vector 204`, `metakit zk_opcode vector 348` | `map` |
| `InvalidProposition`, `UnknownType` | 2: `metakit zk_opcode vector 364`, `dilf4s sigma_verify: 3 × object` | `map` |
| `InvalidProposition`, `Fields` (`dlog`, 3) | 2: `metakit zk_opcode vector` 370 and 372 | `map` |
| `InvalidProposition`, `ExpectedObject` | 6: `dilf4s sigma_verify: 3 ×` `null`, `boolean`, `integer`, `rational`, `string` and `array` | `null`, `bool`, `int`, `rational`, `text` and `array` |

Each reason these rows pinned is pinned again by a row whose proof and message are byte strings: the four
`dilf4s sigma_verify: …, its proof and message bytes` rows below, and, for `ExpectedObject`, `dilf4s sigma_verify: 3 ×
bytes`, unchanged.

`metakit gas vector 203` was one of `zk_jlvm_v4.json`'s calls. `zk_jlvm_v5.json` holds `dilf4s sigma_verify: a 64-byte
key (metakit's encoding) is InvalidPoint, its proof and message bytes` in its place, which commits the same `Crypto`
cause (`lang/rust/zk/host/src/vector.rs` `CALLS`).

## `jlvm_v5.json`: 14 added rows

| Row | Outcome | Gas | Issue |
|---|---|---|---|
| `dilf4s refusal order: sigma_verify of a proposition that does not decode and a proof that is not bytes is Type: the proof's kind first` | `Type` `Expected` `bytes`, actual `int` | 27616 | #298 |
| `dilf4s refusal order: sigma_verify of a proposition that does not decode and a message that is not bytes is Type: the message's kind first` | `Type` `Expected` `bytes`, actual `int` | 28065 | #298 |
| `dilf4s refusal order: cat of a rational with no terminating decimal, then a map, is Type: every piece's kind before any is rendered` | `Type` `TextRendering`, actual `map` | 6566 | #298 |
| `dilf4s refusal order: cat of a rational with no terminating decimal, then a too-wide integer, is Limit: every piece's width before any is rendered` | `Limit` `NumberBits`, max 4096 | 619165 | #298 |
| `dilf4s refusal order: join of a rational with no terminating decimal, then a map, is Type: every piece's kind before any is rendered` | `Type` `TextRendering`, actual `map` | 8330 | #298 |
| `dilf4s refusal order: join of a rational with no terminating decimal, then a too-wide integer, is Limit: every piece's width before any is rendered` | `Limit` `NumberBits`, max 4096 | 620925 | #298 |
| `dilf4s sigma_verify: a 64-byte key (metakit's encoding) is InvalidPoint, its proof and message bytes` | `Crypto`, `Sigma` `InvalidPoint` `Width` 64 (expected 33), role `pk` | 141186 | #298 |
| `dilf4s sigma_verify: a dhtuple's 64-byte g (metakit's encoding) is InvalidPoint, its proof and message bytes` | `Crypto`, `Sigma` `InvalidPoint` `Width` 64 (expected 33), role `g` | 319751 | #298 |
| `dilf4s sigma_verify: an unknown connective (metakit's xor) is InvalidProposition, its proof and message bytes` | `Crypto`, `Sigma` `InvalidProposition` `UnknownType` | 183543 | #298 |
| `dilf4s sigma_verify: a dlog with a third field (metakit's) is InvalidProposition, its proof and message bytes` | `Crypto`, `Sigma` `InvalidProposition` `Fields` (`dlog`, 3) | 148343 | #298 |
| `dilf4s result ceiling: a host value past the encoding ceiling, returned through a read, is OutOfGas at 2^40` | `OutOfGas`, the whole limit | 2^40 | #304 |
| `dilf4s result ceiling: a host value past the encoding ceiling, returned through a read, is OutOfGas at the largest limit, 2^53 - 1` | `OutOfGas`, the whole limit | 2^53 - 1 | #304 |
| `dilf4s bn254_mul: G times r, a scalar not below r, is the identity` | the identity (64 zero bytes) | 33770 | #304 |
| `dilf4s bn254_mul: G times 2^256 - 1, a scalar not below r, is a point` | a point | 33770 | #304 |

Under the previous order, the four `cat` and `join` rows would be `Arithmetic` `NonTerminatingDecimal`, with the same
gas: the rational's rendering was refused before the next piece's kind or width was read.

## `canonical_encoding_v4.json`: 7 added `cborRejections`

Each is `NonCanonical` (#304; `canonical-encoding.md` §2):

| CBOR | Offset | Reason |
|---|---|---|
| `d81e82616101` (a text numerator) | 3 | `rationalNotInteger` |
| `d81e8201f5` (a simple value as denominator) | 4 | `rationalNotInteger` |
| `d81e82d81e82010302` (a tag-30 part) | 3 | `rationalNotInteger` |
| `c240` (an empty bignum) | 0 | `bignumLeadingZero` |
| `d81e820120` (a negative denominator) | 0 | `rationalDenominator` |
| `d81e820002` (0/2) | 0 | `rationalNotReduced` |
| `d81e82180102` (a numerator not in its shortest form) | 3 | `nonShortestArgument` |

## `trie_v4.json`: 3 added range listings

#299: an empty range (`from` at or past `until`) whose proof holds a stub on a path that prefixes `from` and properly
prefixes `until` is not covered, in every verifier (`trie.md` §4). The `variable-3-range` fixture lists three, each
`notCovered`: [`62`, `62`), [`63`, `62`) and [`ff00`, `ff`).

## `vrf_v3.json`: 3 added rejections

#304: raw verification measures the proof's width, then the key's (`vrf.md` §3, "Order"; `conformance.md` §5). Each
suite has a `short-key-and-proof` row, a 31-byte key and a 79-byte proof, refused as `Malformed` for the proof
(actual 79, expected 80).

## `zk_v3.json`: 13 `sp1Groth16` and 17 `groth16` rows

#304 adds rows for the refusals, and the pairs of faults, of `zk.md` §2 that the two tables below name. The
`sp1Groth16` rows added:

| Row | Refusal |
|---|---|
| `B the identity` | `InvalidProof` `Identity` `b` |
| `C the identity` | `InvalidProof` `Identity` `c` |
| `a nonce not in Fr` | `InvalidProof` `InputNotInField` 4 |
| `B.x.imag equal to p` | `Malformed` `Curve` `NonCanonical` `g2XImag` |
| `C.x equal to p` | `Malformed` `Curve` `NonCanonical` `g1X` |
| `B the identity and A.x equal to p` | `InvalidProof` `Identity` `b` |
| `A.x equal to p and a program key not in Fr` | `Malformed` `NonCanonical` `aX` |
| `a program key not in Fr and B.x.imag equal to p` | `InvalidProof` `InputNotInField` 0 |
| `a 31-byte program key and a proof one byte short` | `Malformed` `Width` `programVKey` 31 (expected 32) |
| `a proof one byte short with a wrong selector` | `Malformed` `Width` `proofBytes` 355 (expected 356) |
| `a wrong selector and a non-zero exit code` | `Rejected` `selector` |
| `a non-zero exit code and a wrong VK root` | `Rejected` `exitCode` |
| `a wrong VK root and A the identity` | `Rejected` `vkRoot` |

The `groth16` section runs plain Groth16 verification under SP1's key, given as its points: one row verifies SP1's
proof with its five inputs, and each other row refuses one fault, or the first of a pair. A key's points are checked
by width first, in field order (alpha, beta, gamma, delta, then each IC point), then for an empty IC, then each
point's decoding and identity (`zk.md` §2):

| Row | Outcome |
|---|---|
| `SP1's key, the premium proof and its five inputs: verifies` | verified |
| `four inputs` | `Malformed` `InputCount` 4 (expected 5) |
| `six inputs` | `Malformed` `InputCount` 6 (expected 5) |
| `four inputs and A.x equal to p: A's coordinates first` | `Malformed` `NonCanonical` `aX` |
| `four inputs, the first not in Fr: the count first` | `Malformed` `InputCount` 4 (expected 5) |
| `four inputs and B.x.imag equal to p: the count first` | `Malformed` `InputCount` 4 (expected 5) |
| `input 2 not in Fr` | `InvalidProof` `InputNotInField` 2 |
| `inputs 1 and 3 not in Fr: the first by its position` | `InvalidProof` `InputNotInField` 1 |
| `an empty IC` | `Malformed` `EmptyIc` |
| `alpha the identity` | `Malformed` `KeyIdentity` `alpha` |
| `delta the identity` | `Malformed` `KeyIdentity` `delta` |
| `IC_3 the identity` | `Malformed` `KeyIdentity` `ic` 3 |
| `an empty IC and alpha the identity: the IC first` | `Malformed` `EmptyIc` |
| `beta and IC_0 the identity: beta first` | `Malformed` `KeyIdentity` `beta` |
| `an empty IC and alpha 63 bytes: alpha's width first` | `Malformed` `Width` `alpha` 63 (expected 64) |
| `IC_2 65 bytes and alpha the identity: every width first` | `Malformed` `Width` `ic` 2, 65 (expected 64) |
| `delta 127 bytes and IC_1 63 bytes: delta first` | `Malformed` `Width` `delta` 127 (expected 128) |

## `zk_jlvm_v5.json`: 2 added calls, and the guest

#304 adds two calls, each a statement with no proof (`zk-jlvm.md` §1, §2):
- `dilf4s gas limit: 2^53 is Limit, with no gas used`: a gas limit of 2^53, past the largest, is `Limit` with
  `gasUsed` 0.
- `dilf4s input charges: a program that does not compile uses its input charges`: at the default limit, `Malformed`,
  with `gasUsed` 15857, the program's and the data's input charges.

The guest links code that #297, #298, #300 and #304 change, so its ELF and key move: core's regenerated
`crypto_errors.rs` (#297), the `sigma_verify`, `cat` and `join` order (#298), the Rust `cat` length check and
`built::build` (#300), and the guest's plain Groth16 case (#304). The guest was proved again on cavendish's CPU for
`contract multisig_wallet: 2 of 3 owners sign` (6,506,971 cycles). That call's statement is unchanged and its proof is
new, under:
- `programVKey` `0x00151b34bcc8325bedcaf30b638049a998f0c907fa0a4653de741717b9152c88`;
- `elfSha256` `869dbdc465f060307abb7fbc465aef012922052557e4342e26da59aa6929d818`.

The Rust path walk and scope stack that followed (computed paths walked over typed segments, `$name` bindings read
by number) move the ELF and key again, and change no row. The same call was proved again (6,491,886 cycles), under:
- `programVKey` `0x001792a09e1572a4c5aec4e0d8c89c5e61464cedbbc94f7919643d0e7918594b`;
- `elfSha256` `3b9c0ae40d9b7a1a6b224cb135a5bb535c298191908abd30c505362c41031c0a`.

The guest's serde 1.0.230 (`lang/rust/Cargo.lock`; 1.0.229 is yanked) moves the ELF and key again, and changes no row.
The same call was proved again (6,491,886 cycles), under:
- `programVKey` `0x0016619fa806fddb5c230a6aece965d89b998ee8e5bc39548c658ffe06d18f7a`;
- `elfSha256` `3b045c40dfd88ef14480c0444531ef713b97570f8f29545eab22f52733959711`.
