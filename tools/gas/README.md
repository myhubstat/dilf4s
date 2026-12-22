# Gas measurements

`calibrate.sh` measures the standard corpus on Scala and Rust, a group of cases at a time as the hosted campaign does:
it exports the cases, `shape.py --partition` writes each suite's cases file and one for `rest` (the cases no suite
names), each exactly the file a hosted job of that group times (so no case `EXCLUDED` declares unmeasurable is timed),
and every group runs in its own processes from its own file, so a JVM process holds one group's live set (the
largest measured was about 1.6 GiB of the 4 GiB heap's 2.67 GiB old generation, `jlvm.md` section 7). Its output
directory must not exist, and one run claims it, so no other run's files are priced. A filter (`|`-separated
substrings, as the Rust harness reads them) keeps only the cases whose names contain one, in each group's file, so both
harnesses time the same cases; a group with none is not run, and a filter no case meets is refused before the Rust
build. `<out>/<group>` holds the group's cases file, raw rounds, GC logs and `ratios.py` table
(`summary.tsv`), and `<out>/groups` lists the groups. One JVM process given every case (`GasRatios check` or `measure`
without a cases file, or with the whole export) prepares them all at once, about 4.0 GiB live: at 4 GiB it collects
continuously, so give it a capacity heap (8 GiB), or check one group's cases file as `job.sh` does. `dedup.sh` measures
one large host-input shape per process so other maximum-size shapes do not occupy its heap. Run from any directory on a
quiet Linux machine with Java 21, sbt, Cargo, Python and `taskset`. `CPU` selects one permitted CPU (default 0 for
`calibrate.sh`, the last CPU for `job.sh`).

```sh
tools/gas/dedup.sh .gas/short-max short 1864135 permuted 101 3
```

Arguments are output directory, value kind, count, order, rounds and processes per backend. Kinds are `int`,
`short` (eight-digit text), and `prefix` (1024 shared characters plus eight digits). Orders are `ascending`,
`descending`, `permuted` (multiplication by 104729 modulo count; count must be coprime to it), and
`repeated` (the first 32 values repeated in order; `a2` supplies their exact first occurrences).
Largest individual arrays within the canonical weight cap have 16777215 integers, 1864135 short texts or 16241
prefix texts, but `unique` and `intersect` refuse an array of more than 2^22 = 4194304 elements (`jlvm.md` section 2),
so `plan.py` refuses an `int` count past that, and `dedup.sh` given one measures the refusal, which the checks fail.
Host data exposes the same array as `a0` and `a1`; each input array fits the value cap independently.
These are deliberately above the default evaluation gas budget: measurement uses the harness's maximum gas limit.

A calibration job times one shape, written as a token (`shape.py`): `dedup:<kind>:<count>:<order>:<op>` is one such
input, and `suite:<name>` a fixed list of named cases of the export, timed one after another in each process: the
shapes behind schedule v2's campaign prices and its input and result rates (docs/specs/jlvm.md §7). `io-decode`, `io-parse`, `io-rational`,
`io-exponent`, `io-value` and `io-result` time a node's work on an evaluation's inputs and result (`IoCases`); `extrema`, `frames`
and `map-bound` the `min`/`max` accumulator, the frame search of a plain path inside callbacks and `map`'s running
weight; `ed25519` strict and ZIP-215 verification; `equality`, `membership` and `dedup-nested` `==`/`!=`/`===`, `in`,
`unique` and `intersect` on nested values (`EqualityCases`: shared DAGs a program builds, unshared values decoded from
the data, near-copies differing only in their last leaf, and the ownership patterns Rust's equality memo meets), each
after two flat calibration rows that settle the process, and `walk-order` equal trees laid out in a walk's order or out
of it. Rust's walk-order jobs are its evidence; the JVM's are indicative only: its trees must be built fresh in every
evaluation (the copying collector re-lays whatever survives in its own order), so its baselines allocate what its
programs do, and their young collections reject a share of rounds that more rounds do not lower (locally all 16 of 16
at the reference heap, 10 or 11 of 16 at 12 GiB): `ratios.py` flags the rows unconverged at any heap a runner has. A
collection inside a program batch also re-lays the trees it copies, so the JVM's shuffled ratio may read low.
`held-repeated` times two of the equality suite's held rows alone, whose one comparison was too little to time against
building their arguments (the baseline builds them too): the brooms over a 65,535-byte text, compared 64 times, and the
spine a list holds, 4096 times. `layout` applies walk-order's construction at depths 14 to 16 and to `in` (a needle
against near-copies, its walk again for every copy), `unique` and `intersect` (which encode every element), each laid
out in order and shuffled. Each operation is evaluated as often as puts its net in order at 7 to 10 times its
baseline's building of the trees on Rust locally (`==` 512 times at depths 14 and 15, 384 at 16; `in` 512, 256 and
192 times against 1, 4 and 16 copies; `unique` and `intersect` 192), keeping the last value, so the `in` rows print
`false`. Its JVM jobs are indicative only, as walk-order's are (locally, at 64 evaluations each, in 4 rounds at the
reference heap, every round of 6 of its 16 rows was rejected, nearly all for collections, and at 12 GiB of 1).
`layout-result` encodes a binary tree of depth 17 built that way, in order and shuffled, as a result, beside the nested
arrays `resultByte` was priced on. Neither backend gives converged evidence for it under the current protocol. On
Rust, the reference's baseline after a nested row's batches rises above its clean level, so 5 to 28 of 48 processes
accept no round of a nested row, more than half of them for the two chains rows `resultByte` was priced on (hosted run
49000598006: 13 of 16 jobs refused, each row priced in 20 to 43 of 48 processes). The JVM prices every process but
flags every row unconverged (most because their baselines disagree or their clean level is above them, the in-order
tree for its spread between processes), and its copying collector re-lays the tree,
which survives from its one evaluation to its encodings, so it never encodes a shuffled layout. In that run, the
highest reading of any process stayed under the charge on both backends: on Rust 0.83 of it for the level-built
chains and 0.61 for the shuffled tree, on the JVM 0.96 for the chains and 0.20 for the tree.
`layout-proofs` times `merkle_verify`, `trie_verify`, `trie_prefix_verify` and `trie_range_verify` committing a
binary tree of depth 16 built a level at a time, shuffled and in order, under proofs of it that verify (`true`), 192
times each after the two flat rows: each streams the claim's encoding into its hash, the walk the result encoding
takes, which `proofs`' byte-string claims never time. Its JVM jobs are indicative, as `layout`'s are.
`proofs` times every `merkle_verify`, `merkle_consistency_verify`, `trie_verify`, `trie_prefix_verify` and
`trie_range_verify` case of the export but `layout-proofs`' eight and `payload`'s two, in its order, after the two flat
rows: Merkle inclusion and consistency in trees of 16 and 65,536 leaves, a present key and a 16-entry prefix and range
under keys of 32 to 65,535 bytes, the whole trie and its middle half under 32-byte keys at 64, 512 and 2048 entries, and
chains of branches along one key. `gathered`, `payload` and `keyed-maps` separate a walk's cost per node from its cost
per payload unit (a text's, byte string's or key's bytes, a number's limbs past its first), each after the two flat
rows. `gathered` times `==`, `in` (a needle against one equal copy), `unique` and `intersect` on arrays of 32,768 small
integers, 64-bit integers or 8-character texts, one node each, that a program gathers from a source array the data holds
by paths, in order or shuffled, as `layout`'s trees are built (`==` and `in` 2048 times, `unique` and `intersect` 256):
both layouts gather the same scalars in the same order, and only where they lie differs. Rust caches a small integer's
value in the array, so on Rust the shuffled small-integer `==` and `in` rows are contiguous controls (`unique` copies
each integer, which updates its shared payload's count where the source put it); it reads a 64-bit integer or a text
through a pointer. Then map trees `{a, b}` of depth 14 built a level at a time, in order and shuffled (`==` 512 times,
`in` against 4 near-copies 256); its JVM jobs are indicative, as `layout`'s are. `payload` times the same operations on
values read from the data twice: a text and a byte string of 65,535 bytes, one node each, and arrays of 64 integers of
33,219 bits and of 64 rationals of about 23,200-bit parts (`==` and `in` 1024 times, `unique` and `intersect` 512, on
the numbers' arrays also element by element), then `merkle_verify` and `trie_verify` committing that text (192 times).
`keyed-maps` times the equality and dedup suites' flat maps of 16,384 short keys, then the four operations on maps of
8192 keys of 1 to 3 characters, each holding `[[1, 1], [1, 1]]` (`==` and `in` 256 times, `unique` and `intersect` 128).
`paths`, `lookups`, `map-expressions`, `rounding`, `products`, `trim` and `bindings` time `UncountedCases`: shapes whose
work grows along a dimension their charge does not count (issues #291 to #295), each after the export's rows it is
charged beside. `paths` reads one static or computed 241-segment path down a chain of 240 nested arrays or one-key maps
1024 times (computed by integer indexes, text indexes or text keys), a computed path whose first key is absent (241 and
10,000 segments: the conversion alone), 1024 computed paths into 8 or 1024 chains (cold), and static paths whose every
segment searches a map of 1024 or 16,384 keys. `lookups` makes 65,536 `get`, `has` and computed `var` lookups of keys
drawn at random from maps of 2^16 and 2^20 keys (and declares 65,536 `get`s of one key in the larger, which no job
times). `rounding` rounds `±n/5^k` for a 4096-bit `n` four ways, over `5^441`, `5^882` and `5^1763` (1024-, 2048- and
4094-bit denominators: quotients of about 3072, 2048 and 2 bits against one numerator, so a formula in the quotient's
width can be told from one in the denominator's); `products` multiplies 1024- to 4095-bit Jacobsthal and Fibonacci
integers by the reciprocal of the one below (the binary gcd's and Euclid's worst cases), and a 4095-bit integer by
`1/5^1763`; `trim` removes runs of spaces, tabs, U+00A0 and U+3000; `map-expressions` evaluates map expressions of 2 to
1024 short keys and of keys sharing a 250- to 131,000-character prefix, written shuffled or reversed and, as controls
(both backends sort the fields when they parse a program), in order; `bindings` reads `$x0` 16 times against once in a
`map` body over 1024 elements under one `let` and under 125, the deepest nesting the depth bound admits. The `paths`
suite's control `node: a 32-segment path, against 2` reads 31 levels down its data's `deep` (before 2026-12-17 it read a
key the data does not hold, so both its reads ended at the first segment).
`shape.py --verify` checks that every suite's names are in an export, each once, that every line after the anchor and
the reference is a case, that `proofs`, `layout-proofs` or `payload` names every case of those operations the export
holds (`pmt_verify`, the Poseidon Merkle tree's, is not one of them), and that `REST` lists exactly the export's 290
cases no suite names, each with its group, work and outcome: an export case in neither is refused (`UnlistedCase`), so
a new export row is placed in a suite or in `REST` before any campaign runs. Each suite or `rest` case names the
outcome its check must print (`shape.py --outcomes`): `ok`, or `false` for a comparison whose answer is false by
design, as a needle's against its near-copies; `job.sh` and `campaign.py --confirm` refuse any other.

Some suite cases cannot be priced by the protocol at all, and `shape.py`'s `EXCLUDED` declares each, by suite, with a
typed reason (`Unmeasurable`). Each is excluded on both backends, so both harnesses time the same cases. They are the
four `rounding` rows of `a 2000-bit rational` (`dominant-baseline`: the baseline divides the same rational, so its work
is 8 to 78 times the case's net and no round is accepted), `let: one binding` of `bindings` and, on Rust, the 65,536
`get`s of one key in 2^20 keys of `lookups` (both `nonpositive-net`: the case costs no more than its baseline, so no
round is accepted, and a tie would be a nonpositive cost). The JVM can price that `get`, but it answers no question the
varying keys do not, so it is excluded there too. A job never times an excluded case: its cases file holds the suite's
other cases, in order, so `ratios.py` never reads one and no round is dropped to price it. `campaign.py --confirm`
lists each excluded case as excused with its reason, refuses a process file that holds one (`Unconfirmed.CASES`), and
under `required` still fails on any other case without an accepted round (`indicative` lists it as excused); the
summary lists them in its `excluded` table and never
prices one. `calibrate.sh` times the same files.

A case's seventh field names the work it times (`GasCases.Work`): an evaluation (`evaluate`), or a node's work on an
input or a result: a program's text parsed and compiled (`parse-program`) or its canonical form decoded and compiled
(`decode-program`), each as an evaluation given that input reads it (`Compiled.read`, `Compiled::read`: its length
measured, then read with its exponents or rationals counted, checked and compiled; at the operation charges alone, so
nothing is priced, and never building its canonical form), a program held as a value (`value-program`: its JSON
parsed before anything is timed, then evaluated against `null` as an evaluation given a program as a value is, its
canonical form built, measured and walked, then compiled; the cases hold it in the branch an `if` does not take,
against `1` there, and a held program that compiles is run once before anything is timed, as its baseline is: the two
must complete, with the same gas, since the case is charged its input alone), a value's encoding (`decode-data`) or its JSON surface text (`parse-data`) read as an evaluation
given it as data reads it (the data of the program `{"var":""}`, at the operation charges alone: its length measured,
then decoded or parsed, metered, and the one read of the whole data, charged alike to the baseline's), or a program's
value (evaluated once, before anything is timed) measured as the result charge measures it and encoded
(`encode-result`). The program and baseline fields hold that input, in hex for an encoding. An evaluation is charged
its gas; any other work is charged its adjustment, schedule v2's charge for the
difference between program and baseline at
the one rate the case's group names, so a case's measured gas over its charge is that rate's multiple. Every case's work
is run once before anything is timed, and refused with its typed cause if it does not complete. An evaluation whose
baseline fails is refused too, with the baseline's error, by `check` and before `measure` times anything: its gas and
time would be a partial evaluation's, netting out less than the program's work. Each run returns a number read from
what it built (an evaluation's gas plus a digest of its value or its error's kind, a held program's or data's
evaluation's gas plus its value's digest, an encoding's length and last byte, a compiled program's digest), and
consumes the artifact whole (the JVM reads
its identity hash, which needs the object itself; Rust passes it through `black_box`). On the JVM a value's or program's
digest reads one path down it that the run's number chooses in mixed radix (an array's element at the number modulo
its size, then the quotient's, down to a text's character, a byte or a number's bit), and a process numbers its runs
across its batches, so nothing compiled can know which nodes a run reads: every array element, its content and its
order can reach the total. A map contributes only its size and weight, and an object expression only its field
count, never their entries: reading an entry descends a tree, which a baseline returning a large map (the million-key
`get`'s) would pay and its program would not. Each node on a path is read in bounded time (a constant, or O(log32
size) for an array's or byte string's element), so a run's read is bounded by its path's depth (at most 256 levels)
times that bound, whatever the value's size: a program's result and its baseline's may differ in it by at most that
much, not by their sizes. A batch folds its runs in order
(`sum * 31 + value`, wrapping) and the JVM folds its batches the same way, so the runs' order reaches the total and a
swap that a sum would cancel changes it (unless the weighted difference wraps to zero in 64 bits); Rust adds its
batches' sums. Both harnesses print the total (`# sink`) when they are done, so no run's work, nor its result, is
dead. `harness-cases.tsv` holds case
lines with their exact outcomes and charges, which both harnesses' tests read (`GasRatiosReferenceSuite`,
`cargo test -p dilf4s-jlvm --example gas_ratios`).

Parsing and constructing input are outside the timed section. The baseline is one `a0` lookup; intersection also
includes its second lookup. For `repeated` unique, the baseline looks up `a2` instead. Checks assert that `unique`
returns the exact first occurrences and `intersect` returns true. Java uses a fixed 4 GiB heap, pre-touch and Serial GC
(`HEAP` overrides the size, which every output then names). Some maximum shapes exceed that heap: record such a failure
as a capacity limit, never a timing result.

## Raw rounds

Both harnesses print protocol `gross 4`. Before the first case, after sizing the anchor and the reference, each process
warms up and records only how (its `W` row: `settled` or `capped`, its steps, its nanoseconds and the median probe its
last windows reached). Each step is a probe and an anchor occurrence, its program once and its baseline twice, timed as
a round times them, and the steps are judged in windows of 1024 by their median probe. The warm-up settles after at
least 16 windows (16,384 probes), once the median of its last 4 windows' levels is within 1% of the median of the 4
before. The cap is checked as each window ends, from the first: a warm-up that has not settled in a window ending by
120 s is recorded as `capped`, so it overruns the cap by less than one window (about 1 s). `ratios.py` reads a `W` row
only as the harnesses print it: counts that are positive decimal integers without a sign or a leading zero, below 2^63
(the JVM's `Long`), past which the Rust harness refuses to print one (`MalformedRow` otherwise), and a positive level
with one decimal, at most 2^53 (`InvalidTiming` otherwise, as for a zero level; above 2^53 a binary64 does not hold
every whole nanosecond, the two formatters print levels differently, and neither harness prints one). It refuses as one
no harness can print (`ImpossibleWarmUp`) a row whose steps are not whole windows, whose level's decimal is not 0 (no
whole nanosecond), that settles before the floor or after the cap, that is capped before its time or after a window that
had already reached it, or that took less time than its probes at or above its level, with the fewest other windows of
positive level that the stability checks it failed before need (`warm_up_positive`). That time is a lower bound, exact
over which windows had a positive level but not over the levels themselves, so a row above it can still be one no
harness prints (one whose positive windows all share a level that would have settled it earlier, say). A capped process
is flagged, not
refused: every one of its cases fails the `warm-up` condition, so none converges, but its rounds stay priced and
readable. On the local JVM rounding run of
`gross 3`, which had no warm-up, the probe stepped from 258 to 229 and then to 222 µs over the first four cases (about
5,500 probes, 15-20 s, when HotSpot compiled it at the speed it keeps), so every round of the first three cases was
rejected by its probe against the process's later speed; the floor runs three times as many probes before the first
case. After sizing a case, and before its first round, each times 15 clean
rows: a probe, then a batch of the anchor's, the case's and the reference's baselines, alone and in turn, at each
unit's baseline batch size, then the JVM's collections over the whole row (Rust 0). Then each occurrence of the anchor, the case and the reference in a round times its program once and then its
baseline twice, and prints all three gross batches (nanoseconds per evaluation), each with the work deferred past it
and the JVM's collections inside it, and then the collections over the whole round. Earlier runs printed `gross 3`,
without the warm-up, `gross 2`, without the clean batches either, or `gross 1`, without the round's count either:
`ratios.py` and `campaign.py` read them only under `--gross-3`, `--gross-2` or `--gross-1`, and flag their rows.

The system allocator defers work: glibc keeps freed small blocks in fastbins and consolidates them only when a later
request needs it, so a case that frees millions of small keys left that work to whichever batch next asked for a large
block (a baseline or the anchor), and nets came out negative. The Rust harness therefore settles after every batch,
one 4 KiB allocation that forces the consolidation, and times it on its own; `ratios.py` charges it to the batch that
left the work. The settle cannot stop every allocator effect (glibc can also return memory to the system and take it
back later), so agreement is checked as well. The JVM leaves deferred work to its collector, which runs in whichever
batch triggers it, possibly after the batch that left the garbage; it prints the collections per batch and per round.

Two baselines that disagree by more than 5% of their unit's cost show that a batch carried work not its own, and so
do two that agree but whose lower one exceeds the unit's clean baseline by as much (both carried the same work), and
so does a collection anywhere but in the case's own program batches, including between batches: the round is
rejected and counted, never used to set a price, and a case with such rounds in more than 5% of any process's rounds
is flagged `baseline` or `collections` and unconverged. A unit's clean baseline is the median of its clean batches
that ran no collection, each with its own settle, recorded before any round it judges. No round can move it, so work
that both baselines carry in most rounds flags the case instead of moving its price (`gross 2` learned the level from
the rounds themselves, which such work moves). The clean batches follow the case's own sizing, so they run compiled
code, and the median ignores a few slow ones. Each clean row is placed in a probe cluster by the same classifier as
the rounds, and a cluster is judged only against its own clean batches, never a level carried from another speed. The
level is capped at the lowest of the unit's occurrences' usual lower baselines over the case's rounds in that
cluster, so the clean phase never makes the check laxer than any occurrence's own level. A cluster with fewer than 8
matched collection-free clean batches of a unit (when a row's whole count exceeds its batches', a collection ran
outside them, and none of its batches counts) is flagged `clean=unverified`, and a clean baseline above the rounds' usual level by more than the
tolerance (clean batches that carried work of their own) `clean=above`; either leaves the case unconverged. A round
rejected by its probes is judged against the nearest cluster's level, so it cannot join a minority mode with baselines
that carry work of their own. Both harnesses run 1024 untimed probes before each case's clean rows, so the probe has
reached the speed it keeps in the rounds after the case's sizing (HotSpot first compiles it after about 300 calls; the
process's warm-up covers the later step). Longer batches alone do not fix deferred work, they only dilute it.

## Analysis

Keep raw TSV rounds, check logs, GC logs and `summary.tsv`. `ratios.py` reports rejected rounds by reason
(migration, probe, baseline, collection), confidence intervals, process spread, settle share and insufficient process
counts. It refuses a file whose cases or rounds differ from those its header declares. A case is converged when no
process fails a condition of `ratios.py`'s `conditions`: every process has an accepted round, and its interval and
its cross-check are within ±5%; its baselines disagree in at most 5% of all its rounds, and a collection runs outside
the case's program batches in at most 5%, each share counted whatever else rejected those rounds; its clean levels are
verified and above its rounds' level by at most 5% of the unit's cost; and its warm-up settled. Otherwise it is flagged
`unconverged`, with the flag of each failed condition that has one (`no-accepted`, `baseline`, `collections`, `clean`,
`warm-up`). An interval or cross-check beyond ±5% has no flag of its own: a row flagged `unconverged` and nothing
else failed one, and its interval and cross-check columns show which. A one-process exploratory result is not a
completed calibration. Nonpositive or nonfinite timings, and a nonpositive
cost in an accepted round, fail analysis explicitly: preserve the failed run and investigate its baseline and
measurement conditions before collecting a replacement. Do not drop those rounds to produce a price. Compare sorted,
reversed and permuted inputs, and separately assess duplicate-heavy inputs before setting prices.

## Campaigns on GitHub-hosted runners

`.github/workflows/gas-calibration.yml` runs a campaign when a branch named `calibration/<name>` is pushed, and never
otherwise. `plan.py` expands that branch's `campaign.json` into independent jobs: `measure` groups (backends × kinds ×
counts × orders × operations, `jobs` runner VMs each, `processes` processes of `rounds` rounds, JVM `heap` GiB),
`suites` groups (backends × suites, with the same fields), `rest` groups (each backend's job times `REST`, the 290
export cases no suite names, with the same fields) and `capacity` groups (one JVM check per operation and heap). A
`rest` process at 201 rounds took about 15 minutes on the JVM and 10 on Rust locally, so 2 processes a job leave each
well inside its timeout (`(330 - 40) × 60 / processes` seconds). A plan may set `max-parallel`, a positive count of at
most 256, which the measuring jobs' strategy applies, so a campaign leaves runner slots to other work; without it every
job may start at once. `plan.py` refuses a field the plan or a group of its kind does not take (`UnknownField`), so a
misspelt optional field is never read as absent.
A measuring group's `pricing` is `required` (the default: confirmation needs a price for every case in every planned
process) or `indicative`, for runs outside the reference configuration such as the JVM's layout cases at 12 GiB: there
a case with no accepted round in a process is listed in `confirm.tsv` as excused, and the job still confirms; a missing
or refused process file never is. One job builds the bundle (`bundle.sh`: classpath, Rust harness, exported cases,
commit), so every job times the same binaries; each measuring job runs `job.sh` and uploads its directory (a measuring
job fails when its check, every process, its analysis or `campaign.py --confirm` fails; a capacity job's failed check
is its result); the summary job runs `campaign.py` over all of them and the plan, so a job without an artifact is
listed as missing rather than left out. Each job's uploaded directory also holds `runner` (its runner's name),
`run.tsv` (its run's id and attempt and the commit pushed) and `plan.json` (the `campaign.json` it ran under), written
whether or not `job.sh` succeeded. `campaign.py` prices a process only when its job vouches for it: a planned
process that exited 0 after an exact check, with the job's backend, rounds, case and checked charges, the full JVM
configuration for its heap, and protocol `gross 4` (`--gross-3`, `--gross-2` and `--gross-1` admit files of the
earlier protocols, flagged). A job's cases are always today's plan's for its shape: an earlier run of a shape whose
cases have changed since (such as `rounding`, `bindings` and `lookups` before their exclusions) is not confirmed
(`Unconfirmed.CASES`), and is read by the revision that planned it. Every table and line `campaign.py` writes renders each value by its value (an enum's,
a typed error's fields), with tabs, line breaks and backslashes escaped and a double quote quoted.

Hosted runners are shared virtual machines of varying CPU models, not a quiet machine. Their results hold only as
ratios to the anchor measured in the same process, interleaved round by round, over many independent jobs.
`job.sh` records each job's CPU model and the time stolen from its pinned CPU, and `campaign.py` reports every case
(each of a suite's under its own name) per CPU model and for all together: the highest process with its interval, the median process with a bootstrap
interval over processes, spread within and between jobs, rejections and flags. Delete a `calibration/*` branch once
its artifacts are downloaded.

## Deciding a rate

A rate is decided from `campaign.py --decisions`, never from the summary, which rounds `highest/charged` to two decimals
and flags convergence per cohort of processes: `docs/specs/jlvm.md` §7's rules 1 and 3 are per process, per case and
strict. Download each hosted run's job artifacts into a directory of its own, as the summary job does (`gh run download
<run id> --pattern 'gas-[0-9]*' --dir <run directory>`), and give every hosted run of the code the rate's cases time
(rule 3's runs):

    python3 tools/gas/campaign.py --decisions <out> <run directory> ...

Each run is the directory its download fills, holding its jobs' directories: a job's own directory (`gas-<id>`), or a
directory that holds none, is refused, before any job is read. Write `<out>` outside every run given: one inside a run
is refused, since that run's next reading would take it for a job, and so is one inside a job directory a run holds,
by any link to it, since its tables would be written among that job's records.

**Where a run ran.** A hosted job's directory holds `run.tsv` (its run's id, its own attempt and the commit pushed) and
`plan.json` (the `campaign.json` it ran under). A run directory none of whose jobs holds a `run.tsv` is local, and one
only some of whose jobs hold one is refused. In a hosted run, each `run.tsv` must be its header and one row (the run's
id and the attempt positive integers, the commit 40 lowercase hexadecimal digits), every job must record one run id and
one commit (attempts may differ: a re-run job's is its own), and every `plan.json` must be the same bytes, a plan
`plan.py` accepts; and two run directories that record one run id are refused, as one run counted twice. Each is checked
before any job.json is read. Each row says where its job ran: `hosting`, and for a hosted job its `run`, `attempt` and
`commit`. A local run's rows are written to be read, and decide nothing: they trigger no raise, count as no run for T2
and bound no raise.

`<out>/decisions.tsv` holds one row per case of each process its job vouches for, each value unrounded. Its `identity`
is the case's: the SHA-256 of its program's, baseline's and data's digests and its adjustment, from the cases file the
job uploaded, so rows of one name and two identities are two cases, and `identities.tsv` lists every name that has more
than one among the jobs with rows, with each run and job that holds each (a job with no confirmed process has no row to
read by identity, and its gaps say why). Read rows by identity, never by name alone. A case with no accepted round in a
process has a row with its reason (`unpriced`) and no reading: it neither triggers a raise nor bounds one. Each
`condition` column says whether that process passes that condition of convergence (`ratios.Condition`), and `converged`
whether it passes all.

`<out>/gaps.tsv` reconciles each run with its plan. A hosted run's plan is its `plan.json`: each job's job.json must be
its planned entry, and its bundle (environment.txt's first line) built from its run's commit, or the job is not read
past it, and each planned job that no job.json records is a gap (`no-job`: the job uploaded no artifact, or its
directory's job.json cannot be read, which is that directory's gap too). A local run's plan is what its jobs' records
carry. In either: a job whose records cannot be read or whose id another directory records too, a planned process
without a complete file or whose file is refused, a process file its job does not plan, a job whose cases file holds no
digests, and a case of a `required` job a confirmed process does not price, each with its typed reason and cause. The
command exits 1 while any gap is open. Investigate each; one may be excused only by naming it (`--excuse job <run
directory> <job> <missing>`, `--excuse process <run directory> <job> <process> <missing>` or `--excuse case <run
directory> <job> <process> <case>`; an `unread-job` gap's job is its directory, any other's its id), and an excuse that
names no gap is refused. A local job's cases file holds the cases' texts: digest it first (`shape.py --digest`), as the
workflow does.

Then, case by case (one identity), over the hosted rows (`hosting` hosted) of every run given, each backend's rows of
the case decide on their own whether it rises (rule 1):

- **T1.** Some hosted row of the case whose `converged` is `converged` has `gas/charge` above 1.05 (strictly: 1.05
  itself stays).
- **T2.** On some backend, no hosted row of the case has converged, in any run, and that backend's hosted rows above
  1.05 come from two independent runs: two `run` values. Unconverged rows of a case on a backend that has converged
  rows of it trigger nothing.

Once T1 or T2 holds on either backend, rule 3 sets the raise, over both: the highest `gas` of the case's hosted rows on
either backend in every run of the code it prices (each row's `commit` is its run's), at any heap, converged or not,
rounded up. A backend's unconverged readings that triggered nothing still bound the raise. Which coefficient of the
charge rises is a fitting choice made against the rate's other cases and their highest readings, and a new unit or a
split is rule 5's lowering, never a raise. Rule 1's exception stands: the result's chains of nested arrays raise neither
`resultNode` nor `resultByte`. A case `shape.py` excludes (`excluded.tsv`: those of each shape the run's jobs measure,
and in a hosted run those of every planned measuring job's, read or not) is never timed, so it has no row and decides
nothing.
