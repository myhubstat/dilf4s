# Shared vectors, version 4

Version 4 of the shared vectors (`shared/vectors`) renames every vector file whose rows gas schedule 3 changes
(`jlvm.md` §7). Version 3 is each file as #289 (c5f314ed) put it on `main`.

Status: complete. Both changed files carry their version 4 names and schedule 3 content: `jlvm_v4.json` is
regenerated under schedule 3, and the guest was proved again under it for `zk_jlvm_v4.json` (program key
`0x00987b01…bde6`).

This note says what changes from version 3, file by file. The repository has no changelog, so this note is the record.
`vectors-v3.md` records version 3.

## What a version is

The rule is the one in `vectors-v2.md`. A file whose rows changed takes the next version's name, and its schema's
`"version"` literal is the same number. A file whose bytes did not change keeps its name and version. Each file counts
its own versions, and versions are independent of schedules: version 4 of `jlvm` runs under schedule 3, as version 3
ran under schedule 2.

## The files

| File | Version 4 | What changes |
|---|---|---|
| `jlvm_v3.json` → `jlvm_v4.json` | renamed | `"schedule": 3`. The gas of each row whose evaluation charges a walk (`==`, `!=`, `===`, `!==`, `in`, `unique`, `intersect`) or `merkle_verify`'s claim on a value with payload (`jlvm.md` §2), and of each row that succeeds with a result whose encoding is longer than its node count (the result charge is `resultNode` per node and `resultByte` per byte). No row is added: the existing rows already give each switched operation a value with payload (below). `cases`: 3563, as in version 3, none added or removed; 552 rows changed, each only in gas, and every one lower. |
| `jlvm_parse_refusals_v3.tsv` | unchanged | It holds each case the parser refuses, by name and kind, with no gas. No row changed, so it keeps its name. |
| `zk_jlvm_v3.json` → `zk_jlvm_v4.json` | renamed and re-proved | The same 8 calls. Every statement's `schedule` is 3 and its `gasUsed` is the schedule 3 gas: four are lower (`multisig_wallet: 2 of 3 owners sign` 398,035 → 390,106, `multisig_wallet: an unrecoverable signature` 350,040 → 349,556, `threshold_treasury: 2 of 3 sign` 331,988 → 327,278, `vesting: release at 1333` 168,517 → 166,063), and four are unchanged (`erc721: mint with too little gas` runs out of gas at its limit; the other three fail with an error whose charges schedule 3 does not change). The guest evaluates under the latest schedule, so its ELF moves: `elfSha256` and `programVKey` are new, and the proved call's proof is made again under the new key. |
| every other file | unchanged | Schedule 3 changes no other file's rows. |

## Gas schedule 3

Schedule 3 replaces schedule 2 (`jlvm.md` §7, "Changing a rate", rule 5). It changes these charges, and no other:

| Charge | Schedule 2 | Schedule 3 |
|---|---|---|
| `==`, `!=`, `===`, `!==` | 12 per unit of weight | 11 per node and 1 per unit of weight |
| `in` | 18 per unit of weight, plus 1 per element | 17 per node and 1 per unit of weight, plus 1 per element |
| `unique`, `intersect` | their per-element rates, plus 24 per unit of weight | their per-element rates, plus 20 per node and 4 per unit of weight |
| `merkle_verify` | 13 per unit of weight | its claim at 5 per node and 8 per unit of weight; its other arguments at 13 per unit of weight |
| The result | `resultByte` 27 per byte | `resultNode` 25 per node and `resultByte` 2 per byte |

In each, the two rates sum to schedule 2's, so a value without payload, whose node count is its weight, pays as it did,
and no charge rises. Of `jlvm_v4.json`'s 3563 rows, 552 changed, and in each `gasUsed` fell. No row's outcome kind
changed: no row out of gas at a fixed limit now completes. Three pairs of boundary rows set their `gasLimit` from the
cost they pin, so their limits fall with it and each pair's out-of-gas row reports the new `available`: `contract
uniswap_v2: swap with exactly the gas it uses` (654034 to 651236), `dilf4s gas boundary: var lookup: at its cost`
(2808 to 2783) and `dilf4s gas boundary: a 100-character text, its result charged last: at its cost` (24176 to 21651),
each with its `one short` row one below. These 6 `gasLimit` values are the only limits that move. At its old limit each `one short`
row would now complete; with the limit following the cost it stays out of gas, so no row's outcome changes from out of
gas to a value.

Of the 552 rows, 400 change by the result charge alone, 106 by an operation's charge alone and 46 by both. Each switched
operation already has rows whose gas moves by its charge alone, since their values have payload, so a wrong node count
in any implementation changes their `gasUsed`. One for each, its only switched operation, schedule 2 gas to schedule 3:

| Operation | Row | Gas |
|---|---|---|
| `==` | `metakit AllOperatorsComparisonSuite: ==: loose equality` | 3241 to 3230 |
| `!=` | `metakit JsonLogicSpec: != can test not-equal with type coercion for un-like types` | 3241 to 3230 |
| `===` | `metakit AllOperatorsComparisonSuite: ===: string equality` | 3877 to 3855 |
| `!==` | `metakit AllOperatorsComparisonSuite: !==: string inequality` | 3877 to 3855 |
| `in` | ``metakit JsonLogicSpec: `in` can test if a value is in an array`` | 11134 to 10726 |
| `unique` | `dilf4s unique: 1 × string` | 6656 to 6616 |
| `intersect` | `dilf4s intersect: 1 × string` | 7021 to 6981 |
| `merkle_verify` | `dilf4s merkle_verify: 2 × string` | 11615 to 11605 |
