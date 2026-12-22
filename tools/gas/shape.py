#!/usr/bin/env python3
"""A calibration job's cases file: the anchor and the reference (the first two cases of `GasRatios export`), then its
shape's cases.

A shape is written as a token. `dedup:<kind>:<count>:<order>:<op>` is one unique/intersect host-input case, whose data
is a compact recipe both harnesses generate (`DedupInputs`): the baseline is one `a0` lookup, and `repeated` unique
looks up `a2` (its exact first occurrences) instead. `suite:<name>` is a fixed list of named cases of the export
(`SUITES`), each by its exact name, timed one after another in each process, in that order: every name must occur in
the export exactly once. `rest` is the export's cases no suite names (`REST`, each by its exact name: the export holds
exactly these besides the suites' cases and the units). Each case names the outcome its job's check must print for it
(`--outcomes`, one line per line of the cases file): `ok`, or `false` for a case whose answer is false by design (a
comparison with a near-copy, a pairing check of points that do not pair).

Some cases of a suite cannot be priced by the protocol on either backend, whatever their rounds: `EXCLUDED` declares
each, once, with why (`Unmeasurable`). A job never times one: its cases file holds its suite's other cases, in order,
and `rest` holds none of them either, so `calibrate.sh` times none. `campaign.py --confirm` lists each with its reason.

`--partition` writes the whole export a group at a time, for `calibrate.sh`: each suite's cases file, then `rest`'s,
each the file that group's hosted job times (`lines`), in `<out dir>/<group>/cases.tsv`, and prints the groups, one a
line. With a filter, `|`-separated substrings (the Rust harness's), each group's file holds only the cases whose names
contain one, and a group with none is left out; a filter no timed case's name meets is refused (`NoMatchingCases`).

`--digest` rewrites a job's cases file as a hosted job uploads it (`digested`): each case's program, baseline and data
become their SHA-256, its name, group, adjustment and work kept, so the campaign's summary holds no job's texts.

usage: shape.py <all cases> <out cases> <shape> | shape.py --outcomes <shape> | shape.py --verify <all cases> |
  shape.py --partition <all cases> <out dir> [substrings] | shape.py --digest <cases> | shape.py --selftest
"""
import enum
import hashlib
import json
import os
import sys
from dataclasses import dataclass


class Kind(enum.Enum):
    INT = 'int'
    SHORT = 'short'
    PREFIX = 'prefix'


class Order(enum.Enum):
    ASCENDING = 'ascending'
    DESCENDING = 'descending'
    PERMUTED = 'permuted'
    REPEATED = 'repeated'


class Operation(enum.Enum):
    UNIQUE = 'unique'
    INTERSECT = 'intersect'


class Suite(enum.Enum):
    """A named list of cases of the export: the shapes behind schedule v2's campaign prices and input and result rates
    (docs/specs/jlvm.md §7)."""
    IO_DECODE = 'io-decode'
    IO_PARSE = 'io-parse'
    IO_RATIONAL = 'io-rational'
    IO_EXPONENT = 'io-exponent'
    IO_VALUE = 'io-value'
    IO_RESULT = 'io-result'
    EXTREMA = 'extrema'
    FRAMES = 'frames'
    MAP_BOUND = 'map-bound'
    ED25519 = 'ed25519'
    EQUALITY = 'equality'
    MEMBERSHIP = 'membership'
    DEDUP_NESTED = 'dedup-nested'
    WALK_ORDER = 'walk-order'
    HELD_REPEATED = 'held-repeated'
    LAYOUT = 'layout'
    LAYOUT_RESULT = 'layout-result'
    LAYOUT_PROOFS = 'layout-proofs'
    PROOFS = 'proofs'
    GATHERED = 'gathered'
    PAYLOAD = 'payload'
    KEYED_MAPS = 'keyed-maps'
    PATHS = 'paths'
    LOOKUPS = 'lookups'
    MAP_EXPRESSIONS = 'map-expressions'
    ROUNDING = 'rounding'
    PRODUCTS = 'products'
    TRIM = 'trim'
    BINDINGS = 'bindings'


class Proof(enum.Enum):
    """A Merkle or trie verification operation, as a case's group names it: the proofs and layout-proofs suites hold
    every case of each that the export holds (`verify`). `pmt_verify`, the Poseidon Merkle tree's, is not one of them."""
    MERKLE = 'merkle_verify'
    MERKLE_CONSISTENCY = 'merkle_consistency_verify'
    TRIE = 'trie_verify'
    TRIE_PREFIX = 'trie_prefix_verify'
    TRIE_RANGE = 'trie_range_verify'


class Work(enum.Enum):
    """What a case times, its cases-file seventh field (`GasCases.Work`)."""
    EVALUATE = 'evaluate'
    PARSE_PROGRAM = 'parse-program'
    DECODE_PROGRAM = 'decode-program'
    VALUE_PROGRAM = 'value-program'
    DECODE_DATA = 'decode-data'
    PARSE_DATA = 'parse-data'
    ENCODE_RESULT = 'encode-result'


class Outcome(enum.Enum):
    """What a case's evaluation gives, as both harnesses' `check` prints it (`GasRatios.Shown`): any value but false, or
    false. A comparison that finds its difference only in the last leaf walks every element in full and answers false;
    an error never times the work a case names, so no case expects one."""
    OK = 'ok'
    FALSE = 'false'


@dataclass(frozen=True)
class Case:
    """A case's identity in a cases file: its exact name, its group (an operation, or the rate it is charged at) and its
    work."""
    name: str
    group: str
    work: Work


@dataclass(frozen=True)
class Expected:
    """A case a cases file holds, and the outcome its job's check must print for it (a line does not show it)."""
    case: Case
    outcome: Outcome


# the export's first two cases, the units every case is timed against (GasCases.AnchorName, GasCases.ReferenceName)
ANCHOR = Case('anchor: secp256k1_verify, 18-byte message', 'anchor', Work.EVALUATE)
REFERENCE = Case('reference: sha256, 1024 bytes', 'reference', Work.EVALUATE)
# every cases file's first two lines, each expected to print ok
UNITS = (Expected(ANCHOR, Outcome.OK), Expected(REFERENCE, Outcome.OK))

# the ordinary values `IoCases` decodes, parses and encodes
ORDINARY = ('a map of 46,656 3-character keys', 'a map of 1024 keys sharing a 1024-character prefix', '262,144 empty arrays',
            '262,144 empty maps', '262,144 empty texts', '262,144 nulls', '262,144 small integers', '65,536 64-bit integers',
            '512 4096-bit integers', '1024 chains of 250 nested arrays', '1 MiB of text', '1 MiB of bytes')
PROGRAMS = ('100,000 integer literals', '40,000 var reads', '20,000 additions', 'a map expression of 32,768 3-character keys',
            '2000 chains of 100 negations')
FRAME_SHAPES = ((8, 1, 1), (8, 4096, 1), (1024, 1, 1), (1024, 1, 4), (65536, 1, 1), (65536, 1, 4), (1048576, 1, 1),
                (1024, 4096, 2))
# the ground challenge GasCases finds for its fixed Ed25519 key, of 2^14 messages
GROUND = 'a ground challenge (99 Euclidean steps)'


def ok(cases):
    """Cases each expected to print ok."""
    return tuple(Expected(c, Outcome.OK) for c in cases)


def named(group, work, names):
    return ok(Case(n, group, work) for n in names)


def evaluated(*cases):
    """Evaluation cases, each `(group, description)` (ok) or `(group, description, outcome)`: named
    `<group>: <description>`."""
    return tuple(Expected(Case(f'{c[0]}: {c[1]}', c[0], Work.EVALUATE), *(c[2:] or (Outcome.OK,))) for c in cases)


# a needle against k near-copies (each equal to it but its last leaf): every element walked in full, and no match
SWEEP = (1, 2, 4, 8, 16)


def copies(k, adjective=''):
    return f'1 {adjective}copy' if k == 1 else f'{k} {adjective}copies'


class Layout(enum.Enum):
    """How a program building a tree a level at a time takes each parent's children from the level below
    (`EqualityCases.Layout`), as a case's name gives it."""
    SHUFFLED = 'in a shuffled order'
    IN_ORDER = 'in order'


def built(depth, layout, what='binary trees'):
    return f'{what} of depth {depth} built a level at a time, children taken {layout.value}'


# the layout suite's evaluations of each operation (`EqualityCases.layouts`): `==` by depth, `in` by its near-copies
LAYOUT_COMPARISONS = ((14, 512), (15, 512), (16, 384))
LAYOUT_MEMBERSHIPS = ((1, 512), (4, 256), (16, 192))
LAYOUT_DEDUPLICATIONS = 192

# the proof cases' shapes (`GasCases.merkle`, `tries`, `listings`, `trieChains`): Merkle trees' leaf counts, the widths
# of 16 keys that share all but their last two bytes, the entries of tries under 32-byte keys, and chains of `n`
# branches every `step` bytes along one key
MERKLE_LEAVES = (16, 65536)
TRIE_WIDTHS = (32, 1024, 16384, 65535)
# the layout-proofs suite's claims (`EqualityCases.commitments`): what each operation commits, and its evaluations
LAYOUT_COMMITMENTS = ((Proof.MERKLE, 'leaf 2 of 16,'), (Proof.TRIE, 'present, 32-byte keys, its value'),
                      (Proof.TRIE_PREFIX, '1 entry, 32-byte keys, its value'),
                      (Proof.TRIE_RANGE, '1 entry, 32-byte keys, its value'))
LAYOUT_COMMITTED = 192
TRIE_LISTINGS = (64, 512, 2048)
TRIE_CHAINS = ((64, 16), (2048, 16), (256, 255))

# the gathered suite's arrays (`EqualityCases.scattered`): their scalars, and the evaluations of the walks (`==`, `in`)
# and of the deduplications (`unique`, `intersect`)
GATHERED_SCALARS = ('small integers', '64-bit integers', '8-character texts')
GATHERED_WALKS = 2048
GATHERED_DEDUPLICATIONS = 256


def gathered(scalars, layout, what='arrays'):
    return f'{what} of 32,768 {scalars} gathered {layout.value}'


# the payload suite's values (`EqualityCases.payloads`), each read from the data twice, and the evaluations of `==` and
# `in`, then of `unique` and `intersect`; its commitments of a long text (`EqualityCases.payloadCommitments`)
PAYLOADS = ('texts of 65,535 bytes', 'byte strings of 65,535 bytes')
NUMBER_ARRAYS = ('arrays of 64 integers of 33,219 bits', 'arrays of 64 rationals of 23,201 bits over 5^9990')
PAYLOAD_WALKS = 1024
PAYLOAD_DEDUPLICATIONS = 512
PAYLOAD_COMMITMENTS = ((Proof.MERKLE, 'leaf 2 of 16,'), (Proof.TRIE, 'present, 32-byte keys, its value'))
PAYLOAD_COMMITTED = 192
# the keyed-maps suite's maps (`EqualityCases.keyedMaps`), and the evaluations of `==` and `in`, then of the others
KEYED_MAP = 'maps of 8192 keys of 1-3 characters, each [[1, 1], [1, 1]]'
KEYED_WALKS = 256
KEYED_DEDUPLICATIONS = 128


def elementwise(what, deduplications):
    """`unique` and `intersect` on arrays of numbers read from the data, each number its own key."""
    return (('unique', f'data x, {what.replace("arrays", "an array", 1)}, unshared, {deduplications} times'),
            ('intersect', f'data x in y, {what}, unshared, {deduplications} times'))


# the level-built map trees of the gathered suite (`EqualityCases.mapLayouts`)
MAP_TREES = 'map trees {a, b}'


def over_data(what, walks, deduplications):
    """`==`, `in`, `unique` and `intersect` on two equal values read from the data, as `EqualityCases` names them."""
    return (('==', f'data {what}, unshared, {walks} times'), ('in', f'data x in [y], {what}, unshared, {walks} times'),
            ('unique', f'data [x, y], {what}, unshared, {deduplications} times'),
            ('intersect', f'data [x] in [y], {what}, unshared, {deduplications} times'))


# `UncountedCases`' rows (issues #291 to #295): shapes whose work grows along a dimension their charge does not count.
# Paths walk chains of PATH_DEPTH levels; a hot path is read PATH_READS times in a `map` body
PATH_DEPTH = 240
PATH_READS = 1024
# static paths whose every segment after the first searches a map: (levels, keys of each map)
SEARCHED_PATHS = ((64, 1024), (16, 16384))
# the maps that 65,536 lookups of varying keys search, the largest also looked up by one key
LOOKUP_MAPS = (65536, 1048576)
# a map expression's keys (count, shared prefix, order) and evaluations
MAP_EXPRESSIONS = ((2, 1, 'in reverse order', 4096), (64, 1, 'in a shuffled order', 4096),
                   (1024, 1, 'in a shuffled order', 256), (1024, 1, 'in order', 256),
                   (64, 250, 'in a shuffled order', 1024), (16, 2500, 'in a shuffled order', 1024),
                   (60, 4096, 'in a shuffled order', 256), (60, 4096, 'in order', 256),
                   (7, 32768, 'in reverse order', 256), (2, 131000, 'in reverse order', 256))
ROUNDINGS = ('floor', 'ceil', 'round', 'round_half_up')
# the denominators a 4096-bit numerator is rounded over: powers of 5, by exponent and width in bits
FIVES = ((441, 1024), (882, 2048), (1763, 4094))
# consecutive integers whose gcd takes a gcd's most steps: the binary gcd's (Jacobsthal) and Euclid's (Fibonacci)
CONSECUTIVE = ('Jacobsthal', 'Fibonacci')
CONSECUTIVE_BITS = (1024, 2048, 4095)
WHITE_SPACE = ('64,000 spaces', '64,000 tabs', '32,000 no-break spaces (U+00A0)', '21,333 ideographic spaces (U+3000)',
               '32,000 spaces, x, 32,000 spaces')
# the deepest nesting of `let`s around a `map` body that the depth bound admits (`UncountedCases.DeepestLets`)
DEEPEST_LETS = 125


def map_expression(keys, prefix, order, runs):
    shape = f'{keys} keys of 7 characters' if prefix == 1 else f'{keys} keys sharing a {prefix}-character prefix'
    return f'map expression: {shape}, {order}, {runs} times'


def nested_lets(k):
    return (f'var: 16 reads of the outermost binding of {k} nested let{"" if k == 1 else "s"}, against 1, in a map body, '
            f'{PATH_READS} times')


SUITES = {
    Suite.IO_DECODE: named('dataByte', Work.DECODE_DATA, (f'decode data: {v}' for v in ORDINARY))
    + named('programByte', Work.DECODE_PROGRAM, (f'decode program: {p}' for p in PROGRAMS)),
    Suite.IO_PARSE: named('dataByte', Work.PARSE_DATA, (f'parse data: {v}' for v in ORDINARY))
    + named('programByte', Work.PARSE_PROGRAM, (f'parse program: {p}' for p in PROGRAMS)),
    # each width's Fibonacci pair (Euclid's worst case) beside its Jacobsthal pair (a worst case of the binary gcd's,
    # which the JVM and Rust run on parts this close in length); the charge counts each part's bytes in whole limbs of
    # 8, rounded up, so the Jacobsthal parts of 520, 512 and 112 down to 24 bytes are the widest at their charge, and
    # the 33-byte and 33,219-bit (4153-byte) parts the narrowest; parts held in their heads are charged the gcd limbs
    # alone: (2^64 - 3)/(2^63 + 3), and its negation, take the JVM's binary gcd 63 iterations
    Suite.IO_RATIONAL: named('inputRationalLimbs2', Work.DECODE_DATA, (f'decode rationals: {r}' for r in (
        'one Fibonacci rational of 33,219-bit parts', 'one Jacobsthal rational of 33,219-bit parts',
        'one hashed rational of 33,219-bit parts', '64 Jacobsthal rationals of 4160-bit parts',
        '64 Fibonacci rationals of 4096-bit parts', '64 Jacobsthal rationals of 4096-bit parts',
        '768 Jacobsthal rationals of 896-bit parts', '896 Jacobsthal rationals of 832-bit parts',
        '1024 Jacobsthal rationals of 768-bit parts', '1152 Jacobsthal rationals of 704-bit parts',
        '1280 Jacobsthal rationals of 640-bit parts', '1536 Jacobsthal rationals of 576-bit parts',
        '1792 Jacobsthal rationals of 512-bit parts', '2048 Jacobsthal rationals of 448-bit parts',
        '2560 Jacobsthal rationals of 384-bit parts', '3072 Jacobsthal rationals of 320-bit parts',
        '3072 Jacobsthal rationals of 258-bit parts', '4096 Fibonacci rationals of 256-bit parts',
        '4096 Jacobsthal rationals of 256-bit parts', '5120 Jacobsthal rationals of 192-bit parts',
        '4096 rationals of 64-bit parts', '4096 rationals (2^64 - 3)/(2^63 + 3)',
        '4096 rationals -(2^64 - 3)/(2^63 + 3)', '65,536 rationals 1/3'))),
    Suite.IO_EXPONENT: named('literalExponent', Work.PARSE_PROGRAM, (f'parse program: 64 literals {x}' for x in (
        '7e-9999', '7e-999', '7e-99', '7e-9', '8e9999')))
    + named('literalExponent', Work.PARSE_DATA, ('parse data: 64 literals 7e-9999',)),
    # programs held as values, each evaluated as a node evaluates a program it is given as a value (its canonical form
    # built, measured and walked, then compiled), in the branch an `if` does not take; last, literals 0.5 against
    # integers of encodings as long, charged their rationals alone
    Suite.IO_VALUE: named('programByte', Work.VALUE_PROGRAM, (f'value program: {p}' for p in PROGRAMS))
    + named('inputRationalLimbs2', Work.VALUE_PROGRAM, ('value program: 32,768 literals 0.5',)),
    Suite.IO_RESULT: named('resultByte', Work.ENCODE_RESULT, tuple(f'encode result: 60 rationals doubled {d} times' for d in (10, 15, 17))
                           + ('encode result: an integer doubled 18 times',) + tuple(f'encode result: {v}' for v in ORDINARY)
                           + ('encode result: 1024 chains of 250 nested arrays, built a level at a time',)),
    Suite.EXTREMA: ok(Case(f'{op}: {what}', op, Work.EVALUATE) for op, what in (
        ('max', 'a 4096-bit rational accumulator over 999 ones'), ('min', 'a 4096-bit rational accumulator over 999 ones'),
        ('max', 'a 4096-bit integer accumulator over 999 ones'),
        ('max', 'a 4096-bit rational accumulator over 999 smaller 4096-bit rationals'),
        ('max', 'a spread of 10,000 ones'), ('min', 'a spread of 10,000 ones'),
        ('max', 'a spread of 1000 1000-bit rationals'), ('min', 'a spread of 1000 1000-bit rationals'))),
    Suite.FRAMES: named('var', Work.EVALUATE, (
        f'var: 16 reads of an absent key in {d} map frames of {n} keys, {p}-character prefix, 256 times'
        for n, p, d in FRAME_SHAPES)),
    Suite.MAP_BOUND: named('map', Work.EVALUATE, ('map: 1000 bodies returning a 16,001-weight array',
                                                  'map: 1000 bodies returning an integer', 'map: 4000 elements, a literal body')),
    Suite.ED25519: ok(Case(f'{op}: {what}', op, Work.EVALUATE) for op in ('ed25519_verify_strict', 'ed25519_verify')
                      for what in ('18-byte message', '64000-byte message', GROUND)),
    # A suite's first two cases settle the process (a JVM's probe is slower over them while it compiles): the
    # calibration's flat rows, timed elsewhere too.
    # Structural equality on nested values (EqualityCases): R7's DAGs and the shapes that do the most work per gas,
    # values decoded from the data (unshared), and the ownership patterns Rust's memo is sensitive to
    Suite.EQUALITY: evaluated(
        ('==', 'equal 8000-int arrays'), ('===', 'equal 8000-int arrays'),
        *(('==', f'[acc, acc] x{d} from [1], built twice') for d in (12, 20, 21)),
        ('!=', '[acc, acc] x20 from [1], built twice', Outcome.FALSE), ('===', '[acc, acc] x20 from [1], built twice'),
        ('==', '[acc, acc] x20 against one differing in the last leaf', Outcome.FALSE),
        ('==', '[acc x16] x5 from [1], built twice'), ('==', '[acc, acc] x20 from [[]], built twice'),
        ('==', '[acc, acc] x20 from a literal one-text array, built twice'), ('==', '{a: acc, b: acc} x19 from [1], built twice'),
        ('==', 'data binary trees of depth 17, unshared'), ('==', 'data maps of 16,384 short keys, unshared'),
        ('==', 'data map trees of depth 15, unshared'),
        ('==', 'data [a0] and [a1], binary trees of depth 17 the data still holds'),
        ('==', 'data map trees of depth 15, each given a new key while the data holds it'),
        ('==', '64 brooms of 255 arrays over a 65,535-byte text, built twice, compared 64 times'),
        ('==', '64 brooms of 240 arrays over one tree of depth 15 per side, built twice'),
        ('==', '16 brooms of 240 arrays over their own trees of depth 15 from the data, built twice'),
        ('==', 'a spine of 250 arrays a list also holds, node by node, compared 4096 times')),
    # array membership: R7's `x in [y]`, and a needle against 1 to 16 near-copies from a program (shared parts) and from
    # the data (unshared), whose charge is (k + 1)/k a node pair
    Suite.MEMBERSHIP: evaluated(
        ('in', 'array membership, 8000', Outcome.FALSE), ('in', 'substring, size 64000', Outcome.FALSE),
        *(('in', f'[acc, acc] x{d} in [it, built again]') for d in (12, 20, 21)),
        ('in', '[acc, acc] x19 against 8 copies differing in the last leaf', Outcome.FALSE),
        *(('in', f'[acc, acc] x18 against {copies(k)} differing in the last leaf', Outcome.FALSE) for k in SWEEP),
        *(('in', f'data tree of depth 14 against {copies(k, "unshared ")} differing in the last leaf', Outcome.FALSE)
          for k in SWEEP)),
    # unique and intersect key each element by its canonical encoding: nested values built by a program (shared parts)
    # and decoded from the data
    Suite.DEDUP_NESTED: evaluated(
        ('unique', 'size 8000'), ('intersect', 'size 4000, twice'),
        ('unique', '[x, y], [acc, acc] x18, built twice'), ('intersect', '[x] in [y], [acc, acc] x18, built twice'),
        ('unique', 'data [x, y], binary trees of depth 16, unshared'),
        ('intersect', 'data [x] in [y], binary trees of depth 16, unshared'),
        ('unique', '[x, y], {a: acc, b: acc} x17, built twice'), ('unique', 'data [x, y], map trees of depth 14, unshared'),
        ('unique', '[x, y], [acc x16] x5, built twice'), ('unique', '[x, y], [acc, acc] x18 from [[]], built twice'),
        ('unique', '[x, y], [acc, acc] x17 from a one-text array, built twice'),
        ('unique', 'x16 and 8 copies differing in the last leaf'),
        ('intersect', '[x16] in 8 copies differing in the last leaf', Outcome.FALSE),
        ('unique', 'data tree d13 and 8 unshared copies differing in the last leaf'),
        ('unique', 'data [x, y], maps of 16,384 keys of 1-3 characters, unshared'),
        ('unique', 'data [x, y], map trees {aa, b} of depth 14, unshared'),
        ('unique', '[x, y], {aa: acc, b: acc} x17, built twice'), ('unique', 'data [x, y], 256 4096-bit integers each')),
    # equal unshared trees laid out three ways: decoded from the data (a walk's own order), and built by a program a
    # level at a time with each parent's children taken in order or in a shuffled order (no spatial locality). Rust's
    # jobs are the evidence; the JVM's are indicative only. Its trees must be built fresh in every evaluation (its
    # copying collector re-lays whatever survives, data included, in its own order), so each baseline allocates what its
    # program does, and the young collections land in the baselines in a share of rounds that more rounds do not lower:
    # locally all 16 of 16 at the reference heap, and 10 or 11 of 16 at 12 GiB, so ratios.py flags the rows unconverged
    # at any heap a runner has. A collection inside a program batch also copies the trees it finds in its own order, so
    # the JVM's shuffled ratio may read low
    Suite.WALK_ORDER: evaluated(
        ('==', 'equal 8000-int arrays'), ('===', 'equal 8000-int arrays'), ('==', 'data binary trees of depth 17, unshared'),
        *(('==', f'{built(17, how)}, compared 64 times') for how in (Layout.IN_ORDER, Layout.SHUFFLED))),
    # the two held rows whose one comparison is too little to time against building their arguments, which the
    # baseline builds too: each now compares them many times
    Suite.HELD_REPEATED: evaluated(
        ('==', 'equal 8000-int arrays'), ('===', 'equal 8000-int arrays'),
        ('==', '64 brooms of 255 arrays over a 65,535-byte text, built twice, compared 64 times'),
        ('==', 'a spine of 250 arrays a list also holds, node by node, compared 4096 times')),
    # the walk-order layouts at depths 14 to 16 and under `in` (the needle's walk again for every near-copy), `unique`
    # and `intersect` (an encoding of every element), each laid out in order and shuffled, its operation evaluated over
    # trees the baseline builds too, as many times as puts its net in order at 7 to 10 times that baseline on Rust
    # locally, its value the last evaluation's (so the `in` rows print false). Rust's jobs are the evidence; the JVM's
    # are indicative only, as walk-order's are: every evaluation builds its trees, and their young collections land in
    # the baselines
    Suite.LAYOUT: evaluated(
        ('==', 'equal 8000-int arrays'), ('===', 'equal 8000-int arrays'),
        *(('==', f'{built(d, how)}, compared {n} times') for d, n in LAYOUT_COMPARISONS for how in Layout),
        *(('in', f'{built(14, how, "binary tree")}, against {copies(k)} differing in the last leaf, {n} times',
           Outcome.FALSE) for k, n in LAYOUT_MEMBERSHIPS for how in Layout),
        *(('unique', f'[x, y], {built(16, how)}, {LAYOUT_DEDUPLICATIONS} times') for how in Layout),
        *(('intersect', f'[x] in [y], {built(16, how)}, {LAYOUT_DEDUPLICATIONS} times') for how in Layout)),
    # one value encoded as a node returns it, laid out three ways: a binary tree of depth 17 a program builds a level at
    # a time, its children in order or shuffled, beside the nested arrays resultByte was priced on (1024 chains of 250,
    # decoded and built a level at a time), after two flat rows that settle the process. Neither backend converges on
    # it under the current protocol: on Rust the reference's baseline after its nested rows rises above its clean
    # level, so many processes accept no round of them (5 to 28 of 48 a row in hosted run 49000598006); the JVM prices
    # them but flags them unconverged, and its copying collector re-lays the tree, which survives from its one
    # evaluation to its encodings, in its own order
    Suite.LAYOUT_RESULT: named('resultByte', Work.ENCODE_RESULT, tuple(f'encode result: {v}' for v in (
        '262,144 small integers', '262,144 nulls', '1024 chains of 250 nested arrays',
        '1024 chains of 250 nested arrays, built a level at a time',
        *(built(17, how, 'a binary tree') for how in Layout)))),
    # the Merkle and trie verifications committing a level-built tree of depth 16, each laid out shuffled and in order,
    # under proofs that verify, after the two flat rows that settle the process: each streams the claim's encoding into
    # its hash, the walk the result encoding takes. Indicative on the JVM, as the layout suite is
    Suite.LAYOUT_PROOFS: evaluated(
        ('==', 'equal 8000-int arrays'), ('===', 'equal 8000-int arrays'),
        *((op.value, f'{what} {built(16, how, "a binary tree")}, {LAYOUT_COMMITTED} times')
          for how in Layout for op, what in LAYOUT_COMMITMENTS)),
    # every case of the proof-verification operations, in the export's order, after the two flat rows that settle the
    # process: Merkle inclusion and consistency, a present key and the 16 entries under a prefix and in a range by key
    # width, the whole trie by the empty prefix and its middle half by a range, and chains of branches along one key
    Suite.PROOFS: evaluated(
        ('==', 'equal 8000-int arrays'), ('===', 'equal 8000-int arrays'),
        *(c for n in MERKLE_LEAVES for c in ((Proof.MERKLE.value, f'leaf 2 of {n}'),
                                             (Proof.MERKLE_CONSISTENCY.value, f'{n // 2 + 1} to {n}'))),
        *(c for w in TRIE_WIDTHS for c in ((Proof.TRIE.value, f'present, {w}-byte keys'),
                                           (Proof.TRIE_PREFIX.value, f'16 entries, {w}-byte keys'),
                                           (Proof.TRIE_RANGE.value, f'16 entries, {w}-byte keys'))),
        *(c for n in TRIE_LISTINGS for c in (
            (Proof.TRIE_PREFIX.value, f'all {n} entries, 32-byte keys'),
            (Proof.TRIE_RANGE.value, f'the middle {n // 2} of {n} entries, 32-byte keys'))),
        *((Proof.TRIE.value, f'present, a chain of {n} branches every {step} bytes') for n, step in TRIE_CHAINS)),
    # nodes against payload units. Arrays of 32,768 scalars (one node each) a program gathers from a source array the
    # data holds, by paths in order or shuffled, as the layout suite's trees are built: does a scattered scalar leaf
    # cost as a container node does? Both layouts gather the same scalars in the same order; only where they lie
    # differs. Rust caches a small integer's value in the array, so its shuffled small-integer `==` and `in` rows are
    # contiguous controls; it reads a 64-bit integer or a text through a pointer. Each operation is evaluated over
    # arrays the baseline gathers too. Then map trees built a level at a time, in order and shuffled, as the layout
    # suite's arrays are. Indicative on the JVM, as the layout suite is: every evaluation gathers or builds its values
    Suite.GATHERED: evaluated(
        ('==', 'equal 8000-int arrays'), ('===', 'equal 8000-int arrays'),
        *(c for s in GATHERED_SCALARS for how in Layout for c in (
            ('==', f'x and y, {gathered(s, how)}, {GATHERED_WALKS} times'),
            ('in', f'x in [y], {gathered(s, how)}, {GATHERED_WALKS} times'),
            ('unique', f'x, {gathered(s, how, "an array")}, {GATHERED_DEDUPLICATIONS} times'),
            ('intersect', f'x in y, {gathered(s, how)}, {GATHERED_DEDUPLICATIONS} times'))),
        *(c for how in Layout for c in (
            ('==', f'{built(14, how, MAP_TREES)}, compared 512 times'),
            ('in', f'{built(14, how, "map tree {a, b}")}, against 4 copies differing in the last leaf, 256 times',
             Outcome.FALSE)))),
    # values whose weight is nearly all payload, read from the data twice: a text and a byte string of 65,535 bytes,
    # one node each, arrays of 64 integers of 33,219 bits and of 64 wide rationals (deduplicated whole and element by
    # element), then the Merkle and trie verifications committing that text
    Suite.PAYLOAD: evaluated(
        ('==', 'equal 8000-int arrays'), ('===', 'equal 8000-int arrays'),
        *(c for what in PAYLOADS for c in over_data(what, PAYLOAD_WALKS, PAYLOAD_DEDUPLICATIONS)),
        *(c for what in NUMBER_ARRAYS for c in over_data(what, PAYLOAD_WALKS, PAYLOAD_DEDUPLICATIONS)
          + elementwise(what, PAYLOAD_DEDUPLICATIONS)),
        *((op.value, f'{what} a text of 65,535 bytes from the data, {PAYLOAD_COMMITTED} times')
          for op, what in PAYLOAD_COMMITMENTS)),
    # maps of many short keys, whose bytes Weight counts as payload and the map walk compares: the equality and dedup
    # suites' flat maps of 16,384 keys, then maps of 8192 keys each holding a nested value
    Suite.KEYED_MAPS: evaluated(
        ('==', 'equal 8000-int arrays'), ('===', 'equal 8000-int arrays'),
        ('==', 'data maps of 16,384 short keys, unshared'),
        ('unique', 'data [x, y], maps of 16,384 keys of 1-3 characters, unshared'),
        *over_data(KEYED_MAP, KEYED_WALKS, KEYED_DEDUPLICATIONS)),
    # data paths, after the read and path-segment rows they are charged at: one static or computed path down a chain of
    # nested arrays or one-key maps, read hot; a computed path whose first key is absent (its conversion alone); paths
    # into many chains, read cold; static paths whose every segment searches a large map, which `get` would pay for
    Suite.PATHS: ok(Case(n, g, Work.EVALUATE) for n, g in (
        ('node: 1000 var reads in an array, against 10', 'varAccess'),
        ('node: a 32-segment path, against 2', 'perPathSegment'),
        *((n, 'perPathSegment') for n in (
            f'var: a static {PATH_DEPTH + 1}-segment path down a chain of {PATH_DEPTH} nested arrays, {PATH_READS} times',
            f'var: a static {PATH_DEPTH + 1}-segment path down a chain of {PATH_DEPTH} nested one-key maps, {PATH_READS} times',
            *(f'var: a computed {PATH_DEPTH + 1}-segment path of {what} down a chain of {PATH_DEPTH} nested {chain}, '
              f'{PATH_READS} times' for what, chain in (('integer indexes', 'arrays'), ('text indexes', 'arrays'),
                                                        ('text keys', 'one-key maps'))),
            f'var: a computed {PATH_DEPTH + 1}-segment path whose first key is absent, {PATH_READS} times',
            'var: a computed 10,000-segment path whose first key is absent, 64 times',
            *(f'var: {PATH_READS} computed {PATH_DEPTH + 2}-segment paths into {chains} chains of {PATH_DEPTH} nested {what}'
              for chains, what in ((8, 'arrays'), (PATH_READS, 'arrays'), (PATH_READS, 'one-key maps'))),
            *(f'var: a static {levels + 1}-segment path down {levels} nested maps of {keys} keys, by the last key of each, '
              f'{PATH_READS} times' for levels, keys in SEARCHED_PATHS))))),
    # 65,536 lookups of varying keys by `get`, `has` and `var` of the computed path [m, key], and of one key repeated
    Suite.LOOKUPS: ok(Case(f'{op}: 65,536 {what} in {n} keys, 1-character prefix', op, Work.EVALUATE)
                      for n in LOOKUP_MAPS for op, what in (
                          ('get', 'lookups of varying keys'), ('has', 'lookups of varying keys'),
                          ('var', 'computed paths [m, key] of varying keys'),
                          *((('get', 'lookups of one key'),) if n == LOOKUP_MAPS[-1] else ()))),
    # map expressions, after the literal and element rows: short keys, many keys and keys sharing a long prefix (both
    # backends sort a map expression's fields when they parse it: the rows in order are controls)
    Suite.MAP_EXPRESSIONS: ok((Case('node: 1000 literals in an array, against 10', 'literal', Work.EVALUATE),
                               Case('node: if with 100 untaken branches, against 1', 'element', Work.EVALUATE),
                               *(Case(map_expression(*e), 'element', Work.EVALUATE) for e in MAP_EXPRESSIONS))),
    # rounding a 4096-bit numerator over a 1024-, 2048- or 4094-bit denominator, of either sign, after the balanced
    # 2000-bit rows (whose baseline divides: `EXCLUDED`)
    Suite.ROUNDING: evaluated(*((o, 'a 2000-bit rational') for o in ROUNDINGS),
                              *((o, f'{sign}4096-bit numerator over 5^{k} ({bits} bits)')
                                for o in ROUNDINGS for k, bits in FIVES for sign in '+-')),
    # `*` of a wide integer and a reciprocal, after the 2000-bit products
    Suite.PRODUCTS: evaluated(('*', '2000-bit integers'), ('*', '2000-bit rationals'),
                              *(('*', f'a {bits}-bit {kind} integer by 1 over the {kind} below it')
                                for kind in CONSECUTIVE for bits in CONSECUTIVE_BITS),
                              ('*', 'a 4095-bit integer by 1/5^1763')),
    # `trim` of long white-space runs, after a text it removes nothing from
    Suite.TRIM: evaluated(('trim', 'size 64000'), *(('trim', w) for w in WHITE_SPACE)),
    # a binding read at every run of a callback body, under one `let` and under the deepest nesting of them
    Suite.BINDINGS: ok((Case('node: 1000 var reads in an array, against 10', 'varAccess', Work.EVALUATE),
                        Case('let: one binding', 'let', Work.EVALUATE),
                        *(Case(nested_lets(k), 'varAccess', Work.EVALUATE) for k in (1, DEEPEST_LETS)))),
}


# the suites that hold the Merkle and trie verifications' cases: `proofs` every one priced on byte-string claims,
# `layout-proofs` those committing level-built trees, `payload` those committing a long text; between them every such
# case of the export (`verify`)
PROOF_SUITES = (Suite.PROOFS, Suite.LAYOUT_PROOFS, Suite.PAYLOAD)


class Unmeasurable(enum.Enum):
    """Why the protocol cannot price a case of a suite, whatever its rounds: the protocol's tests, not the case's work,
    decide each round (`ratios.py`). Each excluded case is excluded on both backends, so both harnesses time the same
    cases, even where only one cannot price it (the one-key `get`, on Rust)."""
    # its baseline's work is many times its own (a baseline that divides two 2000-bit parts around a rounding of a few
    # microseconds: 8 to 78 times the net), so a round's baselines never agree within 5% of the net, and no round is
    # accepted; one accepted by chance prices noise
    DOMINANT_BASELINE = 'dominant-baseline'
    # its baseline costs at least what its program does, so its net is at or below zero: no round is accepted, and one
    # whose baselines happened to tie would refuse the whole process (`NonpositiveCost`)
    NONPOSITIVE_NET = 'nonpositive-net'


# the cases of a suite no job times, on either backend, by suite, each with why: the four balanced 2000-bit roundings
# (whose baseline divides the same rational), the single `let` (whose baseline reads more than its program) and the
# 65,536 lookups of one key (whose baseline, building `[m, key]`, costs Rust more than the hot lookup; it answers no
# question the varying keys do not). Exactly these (`selftest`)
EXCLUDED = {
    Suite.ROUNDING: {f'{o}: a 2000-bit rational': Unmeasurable.DOMINANT_BASELINE for o in ROUNDINGS},
    Suite.BINDINGS: {'let: one binding': Unmeasurable.NONPOSITIVE_NET},
    Suite.LOOKUPS: {f'get: 65,536 lookups of one key in {LOOKUP_MAPS[-1]} keys, 1-character prefix':
                    Unmeasurable.NONPOSITIVE_NET},
}

# the export's cases no suite names (`rest`), in its order (`GasCases`), each `(group, description)` or `(group,
# description, outcome)`: `verify` holds an export to exactly these and the suites' cases. Those whose value is false
# print false: a negation of a truthy value, a comparison or search that does not hold, a pairing check whose product is
# not one and a Poseidon Merkle proof of arbitrary siblings
OK, FALSE = Outcome.OK, Outcome.FALSE
INTEGER_WIDTHS = (64, 4000)
RATIONAL_WIDTHS = (256, 1000, 2000)
# each operation's outcome on a value of size 1 and 8000 (`!` of a truthy value is false)
UNARY = (('!', FALSE), ('!!', OK), ('typeof', OK), ('exists', OK))
# each integer operation's outcome on two different integers of each width
INTEGER_OPS = (('+', OK), ('-', OK), ('/', OK), ('%', OK), ('min', OK), ('max', OK), ('<', FALSE), ('<=', FALSE),
               ('>', OK), ('>=', OK), ('==', FALSE), ('!=', OK), ('===', FALSE), ('!==', OK))
# each rational operation, the widths it has rows at and its outcome on them (`*` has no 2000-bit row of its own: it
# is `products`')
RATIONAL_OPS = (('+', RATIONAL_WIDTHS, OK), ('-', RATIONAL_WIDTHS, OK), ('*', (256, 1000), OK), ('/', RATIONAL_WIDTHS, OK),
                ('%', RATIONAL_WIDTHS, OK), ('<', RATIONAL_WIDTHS, FALSE), ('min', RATIONAL_WIDTHS, OK),
                ('max', RATIONAL_WIDTHS, OK))
# `GasCases.maps`: a map of 2^20 keys updated and read by its last key (`has` of it is no row), then maps of `keys` keys
# sharing a `prefix`-character prefix, each by its first, last and absent keys; `GasCases.lookups`: reads of a key of
# such maps
LARGEST_MAP_UPDATES = (('get', 'last'), ('set', 'absent'), ('set', 'last'), ('unset', 'last'))
UPDATES = (('get', 'first'), ('get', 'last'), ('has', 'last'), ('set', 'absent'), ('set', 'last'), ('unset', 'last'))
MAP_SHAPES = ((8, 1), (8000, 1), (8, 4096), (128, 4096), (1024, 4096), (8, 65536), (64, 65536))
READ_SHAPES = ((8, 1), (8000, 1), (1048576, 1), (8, 4096), (1024, 4096), (64, 65536))
HASHES = ('sha256', 'sha3_256', 'keccak256', 'blake2b256')


def data_reads(keys, prefix):
    """`GasCases.lookups`' rows over a map of `keys` keys sharing a `prefix`-character prefix: a static path and
    `missing`, and below 8001 keys also a computed path and `missing_some`."""
    where = f'{keys} keys, {prefix}-character prefix'
    static, missing = ('var', f'a static key, {where}'), ('missing', f'one key, {where}')
    if keys > 8000:
        return static, missing
    return static, ('var', f'a computed key, {where}'), missing, ('missing_some', f'one key, {where}')


REST = (Expected(Case('node: map over 1000 elements, against 10', 'callbackRun', Work.EVALUATE), OK),) + evaluated(
    *((o, f'size {n}', outcome) for o, outcome in UNARY for n in (1, 8000)),
    ('if', 'three conditions'), ('and', 'four values'), ('or', 'four values'), ('default', 'two values'),
    *((o, f'{n}-bit integers', outcome) for o, outcome in INTEGER_OPS for n in INTEGER_WIDTHS),
    ('*', '64-bit integers'),
    *((o, f'{n}-bit rationals', outcome) for o, widths, outcome in RATIONAL_OPS for n in widths),
    ('abs', 'a 256-bit rational'), ('abs', 'a 2000-bit rational'), *((o, 'a 256-bit rational') for o in (
        'round', 'round_half_up', 'floor', 'ceil')),
    *(('pow', p) for p in ('a 64-bit integer to the 2nd', 'a 64-bit integer to the 60th', 'a 64-bit integer to the -60th',
                           '3 to the 999th', 'a 4-bit integer to the 999th', '1.5 to the 999th',
                           'a 4-bit rational to the -999th')),
    ('==', 'equal 64,000-character texts'), ('===', 'equal 64,000-character texts'),
    ('<', 'equal 64,000-character texts', FALSE),
    *(('+', f'a spread of {w}') for w in ('10,000 ones', '10,000 64-bit integers', '1000 1000-bit rationals',
                                          '5000 ones, 5000 halves')),
    ('*', 'a spread of 10,000 ones'),
    *((o, f'a spread of {w}') for o in ('min', 'max') for w in ('10,000 64-bit integers', '5000 ones, 5000 halves')),
    *((o, 'a spread of 10,000 empty arrays') for o in ('cat', 'merge', 'exists', 'typeof')),
    *((o, f'size {n}') for o in ('length', 'lower', 'upper') for n in (16, 64000)), ('trim', 'size 16'),
    *((o, f'size {n}') for o in ('substr', 'startsWith', 'endsWith', 'split') for n in (16, 64000)),
    ('in', 'substring, size 16', FALSE), ('in', "substring, a ^32000 b in a^64000 (KMP's worst)", FALSE),
    ('in', 'bytes, a 32,000-byte needle in 64,000', FALSE), ('in', 'array membership, 4', FALSE),
    ('cat', 'one array of 4 texts'), ('cat', 'one array of 4000 texts'), ('cat', '2 texts of 32,000'), ('join', '4 texts'),
    ('join', '8000 texts'), ('cat', 'one array of 4 64-bit integers'), ('cat', 'one array of 200 4000-bit integers'),
    ('cat', 'a spread of 4 texts'), ('cat', 'a spread of 4000 texts'),
    *((o, f'20 {w}') for w in ('64-bit integers', '4000-bit integers', '× 1/2^4000', '× 1/5^1700') for o in ('cat', 'join')),
    ('unique', 'size 4'), *((o, f'size {n}') for o in ('reverse', 'count', 'keys', 'values', 'entries') for n in (4, 8000)),
    ('merge', 'size 4, twice'), ('merge', 'size 4000, twice'), ('intersect', 'size 4, twice'),
    ('merge', 'maps of 4, twice'), ('merge', 'maps of 8000, twice'), ('slice', 'size 4'), ('slice', 'size 8000'),
    ('flatten', '2 of 4'), ('flatten', '2000 of 4'),
    *((o, f'{n} texts with a {p}-character prefix') for o in ('unique', 'intersect') for n, p in (
        (4096, 1), (4096, 1024), (8, 1024))),
    ('merge', '4096 keys with a 1024-character prefix'), ('map', '4 elements, a literal body'),
    *((o, f'{n} elements, a literal body') for o in ('filter', 'all', 'some', 'none', 'find', 'reduce') for n in (4, 4000)),
    *((o, f'1048576 keys, 1-character prefix, the {which}') for o, which in LARGEST_MAP_UPDATES),
    *((o, f'{keys} keys, {prefix}-character prefix, the {which}') for keys, prefix in MAP_SHAPES for o, which in UPDATES),
    *(r for keys, prefix in READ_SHAPES for r in data_reads(keys, prefix)),
    ('hex', 'size 32'), ('hex', 'size 64000'), ('unhex', 'hex text of 32 bytes'), ('unhex', 'hex text of 32000 bytes'),
    ('hex_to_int', 'hex text of 8 bytes'), ('hex_to_int', 'hex text of 512 bytes'), ('bytes_to_int', 'size 8'),
    ('bytes_to_int', 'size 512'), ('int_to_bytes', '64 bits to 8 bytes'), ('int_to_bytes', '4000 bits to 512 bytes'),
    *((h, f'size {n}') for h in HASHES for n in (32, 64000)),
    *((o, f'{n}-byte message') for n in (18, 64000) for o in ('secp256k1_verify', 'bls_verify')),
    ('bip340_verify', '32-byte message'), ('ecrecover', 'recovers a key'),
    *(('bls_aggregate_verify', f'{k} keys, {n}-byte message') for k, n in ((1, 18), (8, 18), (64, 18), (8, 64000))),
    *(('ecvrf_verify', f'valid, {w}') for w in ('counter 0', '64,000-byte alpha', '12 counters fail first',
                                                '64,000-byte alpha, 10 counters fail first')),
    *(('sigma_verify', w) for w in ('dlog', 'dhtuple', 'and of 8 dlogs', '4 of 8 dlogs')),
    ('schnorr_verify', '18-byte message'), ('schnorr_verify', '64,000-byte message'), ('groth16_verify', 'SP1 proof'),
    ('bn254_add', 'two points'), ('bn254_mul', 'a point and a scalar'), ('bn254_mul', 'G1 times a 250-bit scalar'),
    *(('bn254_pairing', f'{n} pairs', FALSE) for n in (1, 2, 8, 64)), *(('poseidon', f'{n} inputs') for n in (1, 2, 4)),
    *(('pmt_verify', f'{n} siblings', FALSE) for n in (8, 64, 256)))


class ShapeError(Exception):
    """A shape the cases file refuses."""


@dataclass
class Malformed(ShapeError):
    """A token that is neither `dedup:<kind>:<count>:<order>:<op>` nor `suite:<name>`, or names no such value."""
    token: str


@dataclass
class CountRange(ShapeError):
    count: int


@dataclass
class NonBijective(ShapeError):
    """`permuted` multiplies by 104729 modulo the count, a bijection only when the count is coprime to it."""
    count: int


@dataclass
class MissingCase(ShapeError):
    """A suite's or `REST`'s case, or a unit, the export does not hold."""
    name: str


@dataclass
class UnlistedCase(ShapeError):
    """A case the export holds that no suite names and `REST` does not list."""
    name: str


@dataclass
class MismatchedCase(ShapeError):
    """A case the export holds under its name with another group or work, or a unit out of its place."""
    name: str


@dataclass
class RepeatedCase(ShapeError):
    """A name the export, or a suite, holds more than once."""
    name: str


@dataclass
class UncoveredCase(ShapeError):
    """A case of a Merkle or trie verification operation (`proof`) the export holds and no suite of `PROOF_SUITES`
    names."""
    proof: Proof
    name: str


@dataclass
class MalformedLine(ShapeError):
    """An export line after the anchor and the reference that is not a case: not seven fields, or naming no work."""
    name: str


@dataclass
class NoMatchingCases(ShapeError):
    """A filter (`partition`) that no timed case's name meets, so no group would be run."""
    substrings: 'Substrings'


class Rest(enum.Enum):
    """The group of the export's cases no suite names (`REST`; `partition`); its name is no suite's."""
    REST = 'rest'


@dataclass(frozen=True)
class Dedup:
    """One unique/intersect host-input case."""
    kind: Kind
    count: int
    order: Order
    op: Operation

    def render(self):
        return f'{self.kind.value}-{self.count}-{self.order.value}-{self.op.value}'

    def token(self):
        return f'dedup:{self.kind.value}:{self.count}:{self.order.value}:{self.op.value}'

    def cases(self):
        """The names of the cases this shape times, in order: `shape.py` writes the one recipe case."""
        return [e.case.name for e in self.expected()]

    def expected(self):
        """The cases this shape times, in order, each with its group, work and outcome: unique gives its first
        occurrences, intersect true."""
        return [Expected(Case(f'dedup/{self.render()}', self.op.value, Work.EVALUATE), Outcome.OK)]

    def excluded(self):
        """The cases of this shape its jobs do not time, each with why: none."""
        return []


@dataclass(frozen=True)
class Named:
    """A suite of named cases of the export."""
    suite: Suite

    def render(self):
        return f'suite-{self.suite.value}'

    def token(self):
        return f'suite:{self.suite.value}'

    def cases(self):
        return [e.case.name for e in self.expected()]

    def expected(self):
        """The suite's cases its jobs time, in its order: every one but those `EXCLUDED`."""
        out = EXCLUDED.get(self.suite, {})
        return [e for e in SUITES[self.suite] if e.case.name not in out]

    def excluded(self):
        """The suite's cases its jobs do not time, in its order, each with why (`EXCLUDED`)."""
        out = EXCLUDED.get(self.suite, {})
        return [(e, out[e.case.name]) for e in SUITES[self.suite] if e.case.name in out]


@dataclass(frozen=True)
class Remainder:
    """The export's cases no suite names (`REST`), timed as one group: `calibrate.sh`'s `rest`, as a hosted job."""

    def render(self):
        return Rest.REST.value

    def token(self):
        return Rest.REST.value

    def cases(self):
        return [e.case.name for e in self.expected()]

    def expected(self):
        """Every case of `REST`, in its order."""
        return list(REST)

    def excluded(self):
        """The cases of `REST` its jobs do not time, each with why: none (no excluded case is one of `REST`'s)."""
        return []


def checked(n):
    if not 0 < n < 2**24:
        raise CountRange(n)
    if n % 104729 == 0:
        raise NonBijective(n)
    return n


def parse(token):
    """A shape token, typed: every field parsed into its closed type, a count within its range."""
    fields = token.split(':') if isinstance(token, str) else []
    try:
        if len(fields) == 5 and fields[0] == 'dedup' and fields[2].isascii() and fields[2].isdigit() and \
                fields[2] == str(int(fields[2])):
            return Dedup(Kind(fields[1]), checked(int(fields[2])), Order(fields[3]), Operation(fields[4]))
        if len(fields) == 2 and fields[0] == 'suite':
            return Named(Suite(fields[1]))
        if fields == [Rest.REST.value]:
            return Remainder()
    except ValueError as error:
        raise Malformed(str(token)[:64]) from error
    raise Malformed(str(token)[:64])


def row(shape):
    """A dedup shape's case line (the cases file's seven fields)."""
    reads = [{'var': 'a0'}] if shape.op == Operation.UNIQUE else [{'var': 'a0'}, {'var': 'a1'}]
    baseline = {'var': 'a2' if shape.order == Order.REPEATED and shape.op == Operation.UNIQUE else 'a0'}
    compact = dict(separators=(',', ':'))
    return '\t'.join([shape.cases()[0], shape.op.value, '0', json.dumps({shape.op.value: reads}, **compact),
                      json.dumps(baseline, **compact), f'dedup:{shape.kind.value}:{shape.count}:{shape.order.value}',
                      'evaluate'])


def identity(line):
    """A case line's identity: its name, group and work (the first, second and seventh of its seven fields), or None for
    a line that is not seven fields or names no work."""
    f = line.split('\t')
    try:
        return Case(f[0], f[1], Work(f[6])) if len(f) == 7 else None
    except ValueError:
        return None


def index(lines):
    """The export's lines by case name, each name once."""
    out = {}
    for line in lines:
        name = line.split('\t', 1)[0]
        if name in out:
            raise RepeatedCase(name[:64])
        out[name] = line
    return out


def lines(all_cases, shape):
    """The cases file's lines: the anchor, the reference, then the cases the shape's jobs time (`expected`: a suite's
    but those `EXCLUDED`), each the export's exactly as the shape names it (its name, group and work)."""
    if isinstance(shape, Dedup):
        checked_units(all_cases)
        index(all_cases[2:])  # the export's lines checked as any shape's are
        return all_cases[:2] + [row(shape)]
    return resolved(all_cases, [e.case for e in shape.expected()])


def resolved(all_cases, cases):
    """The anchor, the reference, then each of `cases` as the export holds it, exactly as named (its name, group and
    work), in order."""
    units, by_name = checked_units(all_cases), index(all_cases[2:])
    for case in cases:
        if [c.name for c in cases].count(case.name) > 1:
            raise RepeatedCase(case.name[:64])
        if case.name not in by_name:
            raise MissingCase(case.name[:64])
        if identity(by_name[case.name]) != case:
            raise MismatchedCase(case.name[:64])
    return units + [by_name[c.name] for c in cases]


def checked_units(all_cases):
    """The export's first two lines, if they are the anchor and the reference exactly (`MismatchedCase` otherwise)."""
    for unit, line in zip((ANCHOR, REFERENCE), all_cases[:2] + [''] * 2):
        if identity(line) != unit:
            raise MismatchedCase(unit.name)
    return all_cases[:2]


def split_lines(text):
    """A cases file's lines, split on the newline its writer ends each with (`GasRatios`), and on nothing else: a case's
    JSON may hold any other line separator, a carriage return included."""
    return text.removesuffix('\n').split('\n')


def read_lines(path):
    """[split_lines] of a cases file, read as the UTF-8 its writer writes, with no newline translation."""
    with open(path, encoding='utf-8', newline='') as f:
        return split_lines(f.read())


def outcomes(shape):
    """The outcome the check must print for each line of the shape's cases file: the anchor's, the reference's, then
    each case's."""
    return [e.outcome for e in UNITS + tuple(shape.expected())]


# a cases line's program, baseline and data: the fields `digested` replaces, which the bundle's export holds
DIGESTED = (3, 4, 5)


def digested(cases):
    """A cases file's lines with each line's program, baseline and data (`DIGESTED`) replaced by `sha256:` and the
    SHA-256 of its UTF-8, its name, group, adjustment and work kept: the file a hosted job uploads. The summary reads
    only those (`campaign.case_line`), and a `rest` job's data alone is 228 MB, so 128 jobs' would not fit its runner. A
    line that is not a case (`identity`: seven fields, the last a work) is refused (`MalformedLine`), its work's
    conversion error kept as its cause, before any line is hashed."""
    # every line checked before any is hashed: a refused file costs no digest
    for line in cases:
        f = line.split('\t')
        if len(f) != 7:
            raise MalformedLine(f[0][:64])
        try:
            Work(f[6])
        except ValueError as error:
            raise MalformedLine(f[0][:64]) from error
    return ['\t'.join('sha256:' + hashlib.sha256(x.encode('utf-8')).hexdigest() if i in DIGESTED else x
                      for i, x in enumerate(line.split('\t'))) for line in cases]


def verify(all_cases):
    """The export, cheap checks first: its anchor and reference; every line after them a case (`MalformedLine`); every
    suite's cases, excluded ones included, and `REST`'s resolved in it; every case it holds of a Merkle or trie
    verification operation named by a suite that holds them (`PROOF_SUITES`; `UncoveredCase`); and every other case it
    holds listed in `REST` (`UnlistedCase`), so its cases are exactly the suites' and `REST`'s."""
    checked_units(all_cases)
    cases = []
    for line in all_cases[2:]:
        case = identity(line)
        if case is None:
            raise MalformedLine(line.split('\t', 1)[0][:64])
        cases.append(case)
    for suite in Suite:
        resolved(all_cases, [e.case for e in SUITES[suite]])
    resolved(all_cases, [e.case for e in REST])
    proofs, held = {p.value: p for p in Proof}, {e.case.name for s in PROOF_SUITES for e in SUITES[s]}
    for case in cases:
        proof = proofs.get(case.group)
        if proof is not None and case.name not in held:
            raise UncoveredCase(proof, case.name[:64])
    listed = {e.case.name for s in Suite for e in SUITES[s]} | {e.case.name for e in REST}
    for case in cases:
        if case.name not in listed:
            raise UnlistedCase(case.name[:64])


@dataclass(frozen=True)
class Substrings:
    """A filter: the cases whose names contain one of these, as the Rust harness reads `|`-separated text (the empty
    text, or an empty part, takes every case)."""
    parts: tuple

    @staticmethod
    def parse(text):
        return Substrings(tuple(text.split('|')))

    def takes(self, name):
        return any(part in name for part in self.parts)


EVERY = Substrings(('',))


def partition(all_cases, substrings=EVERY):
    """The whole export a group at a time (a `Suite` or `Rest.REST`), each a cases file's lines, exactly the file that
    group's hosted job times ([lines]): each suite's, its cases but those `EXCLUDED`, then `rest`, `REST`'s, so a local
    calibration times exactly what a campaign does and no excluded case. A case that two suites name is in both. Each
    group keeps only the cases `substrings` takes, and a group with none is left out; when none is left, the filter is
    refused (`NoMatchingCases`)."""
    verify(all_cases)
    groups = [(s, lines(all_cases, Named(s))) for s in Suite] + [(Rest.REST, lines(all_cases, Remainder()))]
    taken = [(g, ls[:2] + [line for line in ls[2:] if substrings.takes(line.split('\t', 1)[0])]) for g, ls in groups]
    kept = [(g, ls) for g, ls in taken if len(ls) > 2]
    if not kept:
        raise NoMatchingCases(substrings)
    return kept


def selftest():
    """Exact parses, rows and refusals."""
    assert split_lines('a\tb\n\u2028c\rd\x85e\n') == ['a\tb', '\u2028c\rd\x85e'], split_lines('a\n\u2028c\rd\x85e\n')
    assert split_lines('a\nb') == ['a', 'b'] and split_lines('a\n\n') == ['a', '']
    assert parse('dedup:int:65536:permuted:unique') == Dedup(Kind.INT, 65536, Order.PERMUTED, Operation.UNIQUE)
    assert parse('suite:io-decode') == Named(Suite.IO_DECODE)
    for shape in (Dedup(Kind.SHORT, 5, Order.REPEATED, Operation.UNIQUE), Named(Suite.ED25519)):
        assert parse(shape.token()) == shape, shape
    assert Dedup(Kind.SHORT, 5, Order.REPEATED, Operation.UNIQUE).render() == 'short-5-repeated-unique'
    assert Named(Suite.FRAMES).render() == 'suite-frames'
    assert parse('rest') == Remainder() and (Remainder().token(), Remainder().render()) == ('rest', 'rest')
    assert Rest.REST.value not in {s.value for s in Suite}
    refusals = [('dedup:int:65536:permuted', Malformed('dedup:int:65536:permuted')),
                ('dedup:int:0x10:permuted:unique', Malformed('dedup:int:0x10:permuted:unique')),
                ('dedup:int:065536:permuted:unique', Malformed('dedup:int:065536:permuted:unique')),
                ('dedup:int:16777216:permuted:unique', CountRange(16777216)),
                ('dedup:int:104729:permuted:unique', NonBijective(104729)),
                ('dedup:float:5:permuted:unique', Malformed('dedup:float:5:permuted:unique'), ValueError),
                ('suite:io', Malformed('suite:io'), ValueError), ('suite:io-decode:x', Malformed('suite:io-decode:x')),
                ('suite:rest', Malformed('suite:rest'), ValueError),
                ('rest:1', Malformed('rest:1')), ('REST', Malformed('REST')),
                ('', Malformed('')), (None, Malformed('None'))]
    # each refusal with its retained cause: the enum parse it came from, or none
    for token, expected, *cause in refusals:
        try:
            parse(token)
        except ShapeError as error:
            assert error == expected, f'{error!r} != {expected!r}'
            assert (type(error.__cause__) is cause[0]) if cause else error.__cause__ is None, \
                f'{expected!r}: cause {error.__cause__!r}'
        else:
            raise AssertionError(f'expected {expected!r}')
    assert row(parse('dedup:int:5:repeated:unique')) == (
        'dedup/int-5-repeated-unique\tunique\t0\t{"unique":[{"var":"a0"}]}\t{"var":"a2"}\tdedup:int:5:repeated\tevaluate')
    assert row(parse('dedup:short:7:ascending:intersect')).split('\t')[3:5] == [
        '{"intersect":[{"var":"a0"},{"var":"a1"}]}', '{"var":"a0"}']
    def line(c):
        return f'{c.name}\t{c.group}\t0\tp\tb\tnull\t{c.work.value}'
    # each case once, though a suite may share one with another (the depth-17 data trees: equality, walk-order), and
    # REST's, the cases no suite names, one after the first suite case and the others after the second
    distinct = list({e.case.name: e.case for s in Suite for e in SUITES[s]}.values())
    unnamed = [line(e.case) for e in REST]
    export = [line(ANCHOR), line(REFERENCE), line(distinct[0])] + unnamed[:1] + [line(distinct[1])] + unnamed[1:] + \
        [line(c) for c in distinct[2:]]
    verify(export)
    # the whole export a group at a time: every suite but its excluded cases, then REST's, each after the units, each
    # exactly the file a hosted job of that shape times
    groups = partition(export)
    assert [g for g, _ in groups] == list(Suite) + [Rest.REST], [g for g, _ in groups]
    assert groups[-1] == (Rest.REST, export[:2] + unnamed) == (Rest.REST, lines(export, Remainder()))
    assert groups[:-1] == [(s, lines(export, Named(s))) for s in Suite]
    excluded = {line(e.case) for s in Suite for e, _ in Named(s).excluded()}
    assert len(excluded) == 6 and {x for _, ls in groups for x in ls[2:]} == set(export[2:]) - excluded
    assert all(ls[:2] == export[:2] for _, ls in groups)
    assert dict(groups)[Suite.ROUNDING] == export[:2] + [line(e.case) for e in SUITES[Suite.ROUNDING][4:]]
    # a filter keeps the cases whose names contain one of its parts, metacharacters literal, in each group holding one
    pairs, sixty_four = 'map expression: 2 keys', 'pmt_verify: 64 siblings'
    filtered = partition(export, Substrings.parse(f'{sixty_four}|{pairs}'))
    kept = export[:2] + [line(e.case) for e in SUITES[Suite.MAP_EXPRESSIONS] if pairs in e.case.name]
    rested = export[:2] + [u for u in unnamed if sixty_four in u]
    assert filtered == [(Suite.MAP_EXPRESSIONS, kept), (Rest.REST, rested)], filtered
    assert len(kept) == 4 and len(rested) == 3 and len(SUITES[Suite.MAP_EXPRESSIONS]) > 2
    assert partition(export, Substrings.parse('')) == groups and partition(export, Substrings.parse('x|')) == groups
    # a filter only excluded cases meet times nothing: no group holds them
    for text, parts in (('no such case', ('no such case',)), (f'^{sixty_four}$|x y', (f'^{sixty_four}$', 'x y')),
                        ('let: one binding', ('let: one binding',)),
                        ('round_half_up: a 2000|floor: a 2000', ('round_half_up: a 2000', 'floor: a 2000')),
                        ('lookups of one key', ('lookups of one key',))):
        try:
            partition(export, Substrings.parse(text))
        except ShapeError as error:
            assert error == NoMatchingCases(Substrings(parts)), repr(error)
        else:
            raise AssertionError(f'{text}: expected NoMatchingCases')
    assert Substrings.parse('a|b|') == Substrings(('a', 'b', ''))
    assert lines(export, Named(Suite.MAP_BOUND)) == export[:2] + [line(e.case) for e in SUITES[Suite.MAP_BOUND]]
    assert lines(export, parse('dedup:int:5:permuted:unique')) == export[:2] + [row(parse('dedup:int:5:permuted:unique'))]
    # a case expecting false resolves to its line as any other: the line holds no outcome, the check prints it
    assert lines(export, Named(Suite.MEMBERSHIP)) == export[:2] + [line(e.case) for e in SUITES[Suite.MEMBERSHIP]]
    # rest: every case of REST, in its order, each with its outcome
    assert lines(export, Remainder()) == export[:2] + unnamed
    assert outcomes(Remainder()) == [Outcome.OK] * 2 + [e.outcome for e in REST]
    # REST: exactly 290 cases, each once and none a suite's (so none excluded), all evaluations, these 25 printing false
    assert len(REST) == 290 and len({e.case.name for e in REST}) == 290, len(REST)
    assert not {e.case.name for e in REST} & {e.case.name for s in Suite for e in SUITES[s]}
    assert all(e.case.work == Work.EVALUATE for e in REST)
    assert [e.case.name for e in REST if e.outcome == Outcome.FALSE] == [
        '!: size 1', '!: size 8000', '<: 64-bit integers', '<: 4000-bit integers', '<=: 64-bit integers',
        '<=: 4000-bit integers', '==: 64-bit integers', '==: 4000-bit integers', '===: 64-bit integers',
        '===: 4000-bit integers', '<: 256-bit rationals', '<: 1000-bit rationals', '<: 2000-bit rationals',
        '<: equal 64,000-character texts', 'in: substring, size 16', "in: substring, a ^32000 b in a^64000 (KMP's worst)",
        'in: bytes, a 32,000-byte needle in 64,000', 'in: array membership, 4', 'bn254_pairing: 1 pairs',
        'bn254_pairing: 2 pairs', 'bn254_pairing: 8 pairs', 'bn254_pairing: 64 pairs', 'pmt_verify: 8 siblings',
        'pmt_verify: 64 siblings', 'pmt_verify: 256 siblings']
    assert (REST[0].case, REST[-1].case) == (Case('node: map over 1000 elements, against 10', 'callbackRun', Work.EVALUATE),
                                             Case('pmt_verify: 256 siblings', 'pmt_verify', Work.EVALUATE))
    # the map rows: every update and read of GasCases' maps but the largest map's first key, `has` and computed reads
    assert [e.case.name for e in REST if e.case.name.startswith(('get: 1048576', 'has: 1048576', 'set: 1048576',
                                                                     'unset: 1048576'))] == [
        'get: 1048576 keys, 1-character prefix, the last', 'set: 1048576 keys, 1-character prefix, the absent',
        'set: 1048576 keys, 1-character prefix, the last', 'unset: 1048576 keys, 1-character prefix, the last']
    assert [e.case.name for e in REST if '1048576 keys' in e.case.name and e.case.group in ('var', 'missing',
                                                                                            'missing_some')] == [
        'var: a static key, 1048576 keys, 1-character prefix', 'missing: one key, 1048576 keys, 1-character prefix']
    # the exclusions: exactly these six, by suite, each a case of its suite, none of REST's
    one_key = 'get: 65,536 lookups of one key in 1048576 keys, 1-character prefix'
    assert {s.value: {n: r.value for n, r in out.items()} for s, out in EXCLUDED.items()} == {
        'rounding': {f'{o}: a 2000-bit rational': 'dominant-baseline' for o in ('floor', 'ceil', 'round', 'round_half_up')},
        'bindings': {'let: one binding': 'nonpositive-net'},
        'lookups': {one_key: 'nonpositive-net'}}
    assert sum(len(out) for out in EXCLUDED.values()) == 6
    assert all(n in {e.case.name for e in SUITES[s]} for s, out in EXCLUDED.items() for n in out)
    assert [u.value for u in Unmeasurable] == ['dominant-baseline', 'nonpositive-net']
    # a job times its suite but the exclusions, in the suite's order, and accounts for each of them
    rounded = [f'{o}: {sign}4096-bit numerator over 5^{k} ({bits} bits)'
               for o in ('floor', 'ceil', 'round', 'round_half_up') for k, bits in ((441, 1024), (882, 2048), (1763, 4094))
               for sign in '+-']
    assert Named(Suite.ROUNDING).cases() == rounded and len(rounded) == 24, Named(Suite.ROUNDING).cases()
    assert [(e.case.name, why) for e, why in Named(Suite.ROUNDING).excluded()] == [
        (f'{o}: a 2000-bit rational', Unmeasurable.DOMINANT_BASELINE) for o in ('floor', 'ceil', 'round', 'round_half_up')]
    assert outcomes(Named(Suite.ROUNDING)) == [Outcome.OK] * 26
    assert lines(export, Named(Suite.ROUNDING)) == export[:2] + [line(e.case) for e in SUITES[Suite.ROUNDING][4:]]
    assert Named(Suite.BINDINGS).cases() == [
        'node: 1000 var reads in an array, against 10', nested_lets(1), nested_lets(DEEPEST_LETS)]
    assert [(e.case.name, why) for e, why in Named(Suite.BINDINGS).excluded()] == [
        ('let: one binding', Unmeasurable.NONPOSITIVE_NET)]
    assert Named(Suite.LOOKUPS).cases() == [
        f'{op}: 65,536 {what} in {n} keys, 1-character prefix' for n in (65536, 1048576) for op, what in (
            ('get', 'lookups of varying keys'), ('has', 'lookups of varying keys'),
            ('var', 'computed paths [m, key] of varying keys'))], Named(Suite.LOOKUPS).cases()
    assert [(e.case.name, why) for e, why in Named(Suite.LOOKUPS).excluded()] == [(one_key, Unmeasurable.NONPOSITIVE_NET)]
    assert lines(export, Named(Suite.LOOKUPS)) == export[:2] + [line(e.case) for e in SUITES[Suite.LOOKUPS][:-1]]
    assert Named(Suite.PATHS).cases() == [e.case.name for e in SUITES[Suite.PATHS]] and Named(Suite.PATHS).excluded() == []
    assert Remainder().excluded() == [] and parse('dedup:int:5:permuted:unique').excluded() == []
    # every suite's cases: its timed ones and its excluded ones, exactly once each, and only these three suites exclude
    for s in Suite:
        shape = Named(s)
        assert sorted(shape.cases() + [e.case.name for e, _ in shape.excluded()]) == \
            sorted(e.case.name for e in SUITES[s]), s
    assert [s for s in Suite if Named(s).excluded()] == [Suite.LOOKUPS, Suite.ROUNDING, Suite.BINDINGS]
    assert [s for s in Suite for e in SUITES[s] if e.case.name == 'in: array membership, 8000'] == [Suite.MEMBERSHIP]
    assert [s for s in Suite for e in SUITES[s] if e.case.name == '==: data binary trees of depth 17, unshared'] == [
        Suite.EQUALITY, Suite.WALK_ORDER]
    # the held rows timed again alone, and the nested results resultByte was priced on, beside the level-built trees
    held = [e.case.name for e in SUITES[Suite.HELD_REPEATED]][2:]
    assert held == ['==: 64 brooms of 255 arrays over a 65,535-byte text, built twice, compared 64 times',
                    '==: a spine of 250 arrays a list also holds, node by node, compared 4096 times'], held
    assert [[s for s in Suite for e in SUITES[s] if e.case.name == n] for n in held] == [
        [Suite.EQUALITY, Suite.HELD_REPEATED]] * 2
    results = [e.case.name for e in SUITES[Suite.LAYOUT_RESULT]]
    assert results == [f'encode result: {v}' for v in (
        '262,144 small integers', '262,144 nulls', '1024 chains of 250 nested arrays',
        '1024 chains of 250 nested arrays, built a level at a time',
        'a binary tree of depth 17 built a level at a time, children taken in a shuffled order',
        'a binary tree of depth 17 built a level at a time, children taken in order')], results
    assert [[s for s in Suite for e in SUITES[s] if e.case.name == n] for n in results] == [
        [Suite.IO_RESULT, Suite.LAYOUT_RESULT]] * 4 + [[Suite.LAYOUT_RESULT]] * 2
    assert [e.case.group for e in SUITES[Suite.LAYOUT]] == ['==', '==='] + ['=='] * 6 + ['in'] * 6 + ['unique'] * 2 + \
        ['intersect'] * 2
    # each level-built row, shuffled, beside its counterpart, the same but for the order its children are taken in
    twins = [[f'==: {built(d, how)}, compared {n} times' for how in Layout]
             for d, n in ((14, 512), (15, 512), (16, 384))] + \
        [[f'in: {built(14, how, "binary tree")}, against {copies(k)} differing in the last leaf, {n} times'
          for how in Layout] for k, n in ((1, 512), (4, 256), (16, 192))] + \
        [[f'{op}: {args}, {built(16, how)}, 192 times' for how in Layout]
         for op, args in (('unique', '[x, y]'), ('intersect', '[x] in [y]'))]
    assert [Layout.SHUFFLED, Layout.IN_ORDER] == list(Layout)
    assert [e.case.name for e in SUITES[Suite.LAYOUT]][2:] == [n for twin in twins for n in twin], twins
    # every case of the proof-verification operations, by its exact name, in the export's order, after the two flat
    # rows other suites share
    proofs = [e.case.name for e in SUITES[Suite.PROOFS]]
    assert proofs == [
        '==: equal 8000-int arrays', '===: equal 8000-int arrays',
        'merkle_verify: leaf 2 of 16', 'merkle_consistency_verify: 9 to 16',
        'merkle_verify: leaf 2 of 65536', 'merkle_consistency_verify: 32769 to 65536',
        'trie_verify: present, 32-byte keys', 'trie_prefix_verify: 16 entries, 32-byte keys',
        'trie_range_verify: 16 entries, 32-byte keys',
        'trie_verify: present, 1024-byte keys', 'trie_prefix_verify: 16 entries, 1024-byte keys',
        'trie_range_verify: 16 entries, 1024-byte keys',
        'trie_verify: present, 16384-byte keys', 'trie_prefix_verify: 16 entries, 16384-byte keys',
        'trie_range_verify: 16 entries, 16384-byte keys',
        'trie_verify: present, 65535-byte keys', 'trie_prefix_verify: 16 entries, 65535-byte keys',
        'trie_range_verify: 16 entries, 65535-byte keys',
        'trie_prefix_verify: all 64 entries, 32-byte keys',
        'trie_range_verify: the middle 32 of 64 entries, 32-byte keys',
        'trie_prefix_verify: all 512 entries, 32-byte keys',
        'trie_range_verify: the middle 256 of 512 entries, 32-byte keys',
        'trie_prefix_verify: all 2048 entries, 32-byte keys',
        'trie_range_verify: the middle 1024 of 2048 entries, 32-byte keys',
        'trie_verify: present, a chain of 64 branches every 16 bytes',
        'trie_verify: present, a chain of 2048 branches every 16 bytes',
        'trie_verify: present, a chain of 256 branches every 255 bytes'], proofs
    assert [[s for s in Suite for e in SUITES[s] if e.case.name == n] for n in proofs] == [
        [Suite.EQUALITY, Suite.WALK_ORDER, Suite.HELD_REPEATED, Suite.LAYOUT, Suite.LAYOUT_PROOFS, Suite.PROOFS,
         Suite.GATHERED, Suite.PAYLOAD, Suite.KEYED_MAPS]] * 2 + [[Suite.PROOFS]] * 25
    # the level-built commitments, each operation shuffled then in order, by exact name, after the flat rows
    committed = [e.case.name for e in SUITES[Suite.LAYOUT_PROOFS]][2:]
    assert committed == [f'{op}: {what} a binary tree of depth 16 built a level at a time, children taken {how}, 192 times'
                         for how in ('in a shuffled order', 'in order')
                         for op, what in (('merkle_verify', 'leaf 2 of 16,'),
                                          ('trie_verify', 'present, 32-byte keys, its value'),
                                          ('trie_prefix_verify', '1 entry, 32-byte keys, its value'),
                                          ('trie_range_verify', '1 entry, 32-byte keys, its value'))], committed
    assert [[s for s in Suite for e in SUITES[s] if e.case.name == n] for n in committed] == [[Suite.LAYOUT_PROOFS]] * 8
    assert [e.case.group for e in SUITES[Suite.LAYOUT_PROOFS]] == ['==', '==='] + [
        p.value for p in (Proof.MERKLE, Proof.TRIE, Proof.TRIE_PREFIX, Proof.TRIE_RANGE)] * 2
    assert outcomes(Named(Suite.LAYOUT_PROOFS)) == [Outcome.OK] * 12
    assert {p: [e.case.group for e in SUITES[Suite.PROOFS]].count(p.value) for p in Proof} == {
        Proof.MERKLE: 2, Proof.MERKLE_CONSISTENCY: 2, Proof.TRIE: 7, Proof.TRIE_PREFIX: 7, Proof.TRIE_RANGE: 7}
    assert outcomes(Named(Suite.PROOFS)) == [Outcome.OK] * 29
    # nodes against payload units, by exact name after the flat rows: each gathered array's four operations, shuffled
    # then in order, small integers, 64-bit integers, then texts; each payload's four operations, then its two commitments; the shared flat maps,
    # then the keyed maps' four operations
    gathered_rows = [e.case.name for e in SUITES[Suite.GATHERED]][2:]
    assert gathered_rows == [n for s in ('small integers', '64-bit integers', '8-character texts')
                             for how in ('in a shuffled order', 'in order')
                             for n in (f'==: x and y, arrays of 32,768 {s} gathered {how}, 2048 times',
                                       f'in: x in [y], arrays of 32,768 {s} gathered {how}, 2048 times',
                                       f'unique: x, an array of 32,768 {s} gathered {how}, 256 times',
                                       f'intersect: x in y, arrays of 32,768 {s} gathered {how}, 256 times')] + [
        n for how in ('in a shuffled order', 'in order')
        for n in (f'==: map trees {{a, b}} of depth 14 built a level at a time, children taken {how}, compared 512 times',
                  f'in: map tree {{a, b}} of depth 14 built a level at a time, children taken {how}, against 4 copies '
                  'differing in the last leaf, 256 times')], gathered_rows
    payload_rows = [e.case.name for e in SUITES[Suite.PAYLOAD]][2:]
    def four(what):
        return (f'==: data {what}, unshared, 1024 times', f'in: data x in [y], {what}, unshared, 1024 times',
                f'unique: data [x, y], {what}, unshared, 512 times', f'intersect: data [x] in [y], {what}, unshared, 512 times')
    assert payload_rows == [*four('texts of 65,535 bytes'), *four('byte strings of 65,535 bytes')] + [
        n for what, one in (('arrays of 64 integers of 33,219 bits', 'an array of 64 integers of 33,219 bits'),
                            ('arrays of 64 rationals of 23,201 bits over 5^9990',
                             'an array of 64 rationals of 23,201 bits over 5^9990'))
        for n in (*four(what), f'unique: data x, {one}, unshared, 512 times', f'intersect: data x in y, {what}, unshared, 512 times')
    ] + [
        'merkle_verify: leaf 2 of 16, a text of 65,535 bytes from the data, 192 times',
        'trie_verify: present, 32-byte keys, its value a text of 65,535 bytes from the data, 192 times'], payload_rows
    keyed_rows = [e.case.name for e in SUITES[Suite.KEYED_MAPS]][2:]
    maps = 'maps of 8192 keys of 1-3 characters, each [[1, 1], [1, 1]]'
    assert keyed_rows == ['==: data maps of 16,384 short keys, unshared',
                          'unique: data [x, y], maps of 16,384 keys of 1-3 characters, unshared',
                          f'==: data {maps}, unshared, 256 times', f'in: data x in [y], {maps}, unshared, 256 times',
                          f'unique: data [x, y], {maps}, unshared, 128 times',
                          f'intersect: data [x] in [y], {maps}, unshared, 128 times'], keyed_rows
    assert [[s for s in Suite for e in SUITES[s] if e.case.name == n] for n in gathered_rows + payload_rows + keyed_rows] == \
        [[Suite.GATHERED]] * 28 + [[Suite.PAYLOAD]] * 22 + [[Suite.EQUALITY, Suite.KEYED_MAPS],
                                                             [Suite.DEDUP_NESTED, Suite.KEYED_MAPS]] + [[Suite.KEYED_MAPS]] * 4
    assert [e.case.group for e in SUITES[Suite.GATHERED]] == ['==', '==='] + ['==', 'in', 'unique', 'intersect'] * 6 + \
        ['==', 'in'] * 2
    assert [e.case.group for e in SUITES[Suite.PAYLOAD]] == ['==', '==='] + ['==', 'in', 'unique', 'intersect'] * 2 + \
        ['==', 'in', 'unique', 'intersect', 'unique', 'intersect'] * 2 + [Proof.MERKLE.value, Proof.TRIE.value]
    assert [e.case.group for e in SUITES[Suite.KEYED_MAPS]] == ['==', '===', '==', 'unique', '==', 'in', 'unique', 'intersect']
    # the units and every case print ok, but the level-built map trees' `in` against near-copies, false
    assert [o.value for s in (Suite.GATHERED, Suite.PAYLOAD, Suite.KEYED_MAPS) for o in outcomes(Named(s))] == \
        ['ok'] * 29 + ['false', 'ok', 'false'] + ['ok'] * 26 + ['ok'] * 10
    # UncountedCases' suites: each exactly its rows, in order, after the export's rows they are charged beside
    uncounted = {
        Suite.PATHS: [
            ('node: 1000 var reads in an array, against 10', 'varAccess'),
            ('node: a 32-segment path, against 2', 'perPathSegment'),
            *((n, 'perPathSegment') for n in (
                'var: a static 241-segment path down a chain of 240 nested arrays, 1024 times',
                'var: a static 241-segment path down a chain of 240 nested one-key maps, 1024 times',
                'var: a computed 241-segment path of integer indexes down a chain of 240 nested arrays, 1024 times',
                'var: a computed 241-segment path of text indexes down a chain of 240 nested arrays, 1024 times',
                'var: a computed 241-segment path of text keys down a chain of 240 nested one-key maps, 1024 times',
                'var: a computed 241-segment path whose first key is absent, 1024 times',
                'var: a computed 10,000-segment path whose first key is absent, 64 times',
                'var: 1024 computed 242-segment paths into 8 chains of 240 nested arrays',
                'var: 1024 computed 242-segment paths into 1024 chains of 240 nested arrays',
                'var: 1024 computed 242-segment paths into 1024 chains of 240 nested one-key maps',
                'var: a static 65-segment path down 64 nested maps of 1024 keys, by the last key of each, 1024 times',
                'var: a static 17-segment path down 16 nested maps of 16384 keys, by the last key of each, 1024 times'))],
        Suite.LOOKUPS: [
            ('get: 65,536 lookups of varying keys in 65536 keys, 1-character prefix', 'get'),
            ('has: 65,536 lookups of varying keys in 65536 keys, 1-character prefix', 'has'),
            ('var: 65,536 computed paths [m, key] of varying keys in 65536 keys, 1-character prefix', 'var'),
            ('get: 65,536 lookups of varying keys in 1048576 keys, 1-character prefix', 'get'),
            ('has: 65,536 lookups of varying keys in 1048576 keys, 1-character prefix', 'has'),
            ('var: 65,536 computed paths [m, key] of varying keys in 1048576 keys, 1-character prefix', 'var'),
            ('get: 65,536 lookups of one key in 1048576 keys, 1-character prefix', 'get')],
        Suite.MAP_EXPRESSIONS: [
            ('node: 1000 literals in an array, against 10', 'literal'),
            ('node: if with 100 untaken branches, against 1', 'element'),
            *((f'map expression: {n}', 'element') for n in (
                '2 keys of 7 characters, in reverse order, 4096 times',
                '64 keys of 7 characters, in a shuffled order, 4096 times',
                '1024 keys of 7 characters, in a shuffled order, 256 times',
                '1024 keys of 7 characters, in order, 256 times',
                '64 keys sharing a 250-character prefix, in a shuffled order, 1024 times',
                '16 keys sharing a 2500-character prefix, in a shuffled order, 1024 times',
                '60 keys sharing a 4096-character prefix, in a shuffled order, 256 times',
                '60 keys sharing a 4096-character prefix, in order, 256 times',
                '7 keys sharing a 32768-character prefix, in reverse order, 256 times',
                '2 keys sharing a 131000-character prefix, in reverse order, 256 times'))],
        Suite.ROUNDING: [
            *((f'{o}: a 2000-bit rational', o) for o in ('floor', 'ceil', 'round', 'round_half_up')),
            *((f'{o}: {sign}4096-bit numerator over {over}', o) for o in ('floor', 'ceil', 'round', 'round_half_up')
              for over in ('5^441 (1024 bits)', '5^882 (2048 bits)', '5^1763 (4094 bits)') for sign in '+-')],
        Suite.PRODUCTS: [
            ('*: 2000-bit integers', '*'), ('*: 2000-bit rationals', '*'),
            ('*: a 1024-bit Jacobsthal integer by 1 over the Jacobsthal below it', '*'),
            ('*: a 2048-bit Jacobsthal integer by 1 over the Jacobsthal below it', '*'),
            ('*: a 4095-bit Jacobsthal integer by 1 over the Jacobsthal below it', '*'),
            ('*: a 1024-bit Fibonacci integer by 1 over the Fibonacci below it', '*'),
            ('*: a 2048-bit Fibonacci integer by 1 over the Fibonacci below it', '*'),
            ('*: a 4095-bit Fibonacci integer by 1 over the Fibonacci below it', '*'),
            ('*: a 4095-bit integer by 1/5^1763', '*')],
        Suite.TRIM: [
            ('trim: size 64000', 'trim'), ('trim: 64,000 spaces', 'trim'), ('trim: 64,000 tabs', 'trim'),
            ('trim: 32,000 no-break spaces (U+00A0)', 'trim'), ('trim: 21,333 ideographic spaces (U+3000)', 'trim'),
            ('trim: 32,000 spaces, x, 32,000 spaces', 'trim')],
        Suite.BINDINGS: [
            ('node: 1000 var reads in an array, against 10', 'varAccess'), ('let: one binding', 'let'),
            ('var: 16 reads of the outermost binding of 1 nested let, against 1, in a map body, 1024 times', 'varAccess'),
            ('var: 16 reads of the outermost binding of 125 nested lets, against 1, in a map body, 1024 times',
             'varAccess')],
    }
    for suite, cases in uncounted.items():
        assert [(e.case.name, e.case.group, e.case.work) for e in SUITES[suite]] == \
            [(n, g, Work.EVALUATE) for n, g in cases], suite
    last = distinct[-1]
    assert last == Case(nested_lets(DEEPEST_LETS), 'varAccess', Work.EVALUATE), last
    # a case of a Merkle or trie verification operation the suite does not name, whatever its place, refuses the
    # export; a case of another operation does not, though its group holds or extends a proof operation's name
    stray = Case('trie_range_verify: the middle 4096 of 8192 entries, 32-byte keys, from the data', 'trie_range_verify',
                 Work.EVALUATE)
    # (it is refused only as a case REST does not list)
    for other in (Case('sha256: 8 bytes', 'sha256', Work.EVALUATE), Case('entries: a selftest map', 'entries', Work.EVALUATE),
                  Case('pmt_verify: a selftest path', 'pmt_verify', Work.EVALUATE),
                  Case('merkle_verify_batch: a selftest batch', 'merkle_verify_batch', Work.EVALUATE)):
        for at in (2, len(export)):
            try:
                verify(export[:at] + [line(other)] + export[at:])
            except ShapeError as error:
                assert error == UnlistedCase(other.name), repr(error)
            else:
                raise AssertionError(f'{other.name}: expected UnlistedCase')
    # a refusal previews a name in its first 64 characters
    named = last.name[:64]
    refused = [(export[:-1], MissingCase(named)), (export + export[-1:], RepeatedCase(named)),
               (export[:-1] + [line(Case(last.name, '!=', last.work))], MismatchedCase(named)),
               (export[:-1] + [line(Case(last.name, last.group, Work.DECODE_DATA))], MismatchedCase(named)),
               # a malformed line is refused as such before any suite resolves, whether a suite names it or not
               (export[:-1] + [line(last).rsplit('\t', 1)[0]], MalformedLine(named)),
               (export[1:], MismatchedCase(ANCHOR.name)), ([export[1], export[0]] + export[2:], MismatchedCase(ANCHOR.name)),
               (export[:1], MismatchedCase(REFERENCE.name)),
               (export + [line(stray)], UncoveredCase(Proof.TRIE_RANGE, stray.name[:64])),
               (export[:2] + [line(stray)] + export[2:], UncoveredCase(Proof.TRIE_RANGE, stray.name[:64])),
               (export + [line(Case('merkle_verify: leaf 2 of 4', 'merkle_verify', Work.EVALUATE))],
                UncoveredCase(Proof.MERKLE, 'merkle_verify: leaf 2 of 4')),
               # a line that is not a case is refused, so a malformed proof case cannot pass unseen
               (export + [line(stray).rsplit('\t', 1)[0]], MalformedLine(stray.name[:64])),
               (export + [line(stray).rsplit('\t', 1)[0] + '\ttiming'], MalformedLine(stray.name[:64])),
               (export + [line(stray) + '\tevaluate'], MalformedLine(stray.name[:64])),
               (export + [line(stray), line(Case('sha256: a selftest line', 'sha256', Work.EVALUATE)).rsplit('\t', 1)[0]],
                MalformedLine('sha256: a selftest line')),
               # the units are checked before any line's shape
               ([export[1], export[0]] + export[2:] + [line(stray).rsplit('\t', 1)[0]], MismatchedCase(ANCHOR.name)),
               # REST's cases, each exactly as listed, and no other case no suite names
               ([x for x in export if x != unnamed[3]], MissingCase(REST[3].case.name)),
               ([x if x != unnamed[3] else line(Case(REST[3].case.name, '+', Work.EVALUATE)) for x in export],
                MismatchedCase(REST[3].case.name)),
               (export + unnamed[3:4], RepeatedCase(REST[3].case.name)),
               (export + [line(Case('+: an unlisted sum', '+', Work.EVALUATE))], UnlistedCase('+: an unlisted sum')),
               # an excluded case is still the export's: an export without it is refused, as without any suite case
               ([x for x in export if not x.startswith('let: one binding')], MissingCase('let: one binding')),
               # a stray proof case is uncovered before it is unlisted
               (export + [line(Case('+: an unlisted sum', '+', Work.EVALUATE)), line(stray)],
                UncoveredCase(Proof.TRIE_RANGE, stray.name[:64]))]
    for broken, expected in refused:
        for checks in (verify, partition):
            try:
                checks(broken)
            except ShapeError as error:
                assert error == expected, f'{checks.__name__}: {error!r} != {expected!r}'
            else:
                raise AssertionError(f'{checks.__name__}: expected {expected!r}')
    # resolving one suite alone, a case it names that is not seven fields is a mismatch
    try:
        lines(export[:-1] + [line(last).rsplit('\t', 1)[0]], Named(Suite.BINDINGS))
    except ShapeError as error:
        assert error == MismatchedCase(named), repr(error)
    else:
        raise AssertionError('expected MismatchedCase')
    assert [len(SUITES[s]) for s in Suite] == [17, 17, 24, 6, 6, 17, 8, 8, 3, 6, 21, 16, 18, 5, 4, 18, 6, 10, 27, 30, 24,
                                               8, 14, 7, 12, 28, 9, 6, 4], [
        len(SUITES[s]) for s in Suite]
    assert all(len({e.case.name for e in SUITES[s]}) == len(SUITES[s]) for s in Suite)
    # the cases whose answer is false by design, each an evaluation (other work prints ok once it completes)
    falses = {s: [e.case.name for e in SUITES[s] if e.outcome == Outcome.FALSE] for s in Suite}
    assert falses == {s: [] for s in Suite} | {
        Suite.EQUALITY: ['!=: [acc, acc] x20 from [1], built twice', '==: [acc, acc] x20 against one differing in the last leaf'],
        Suite.MEMBERSHIP: ['in: array membership, 8000', 'in: substring, size 64000',
                           'in: [acc, acc] x19 against 8 copies differing in the last leaf']
        + [f'in: [acc, acc] x18 against {copies(k)} differing in the last leaf' for k in SWEEP]
        + [f'in: data tree of depth 14 against {copies(k, "unshared ")} differing in the last leaf' for k in SWEEP],
        Suite.DEDUP_NESTED: ['intersect: [x16] in 8 copies differing in the last leaf'],
        Suite.LAYOUT: [f'in: binary tree of depth 14 built a level at a time, children taken {how}, against {c} '
                       f'differing in the last leaf, {n} times'
                       for c, n in (('1 copy', 512), ('4 copies', 256), ('16 copies', 192))
                       for how in ('in a shuffled order', 'in order')],
        Suite.GATHERED: [f'in: map tree {{a, b}} of depth 14 built a level at a time, children taken {how}, against 4 '
                         'copies differing in the last leaf, 256 times' for how in ('in a shuffled order', 'in order')]}, falses
    assert all(e.case.work == Work.EVALUATE for s in Suite for e in SUITES[s] if e.outcome == Outcome.FALSE)
    assert [copies(k) for k in SWEEP] == ['1 copy', '2 copies', '4 copies', '8 copies', '16 copies']
    assert [o.value for o in outcomes(Named(Suite.DEDUP_NESTED))] == ['ok'] * 14 + ['false'] + ['ok'] * 5
    assert outcomes(parse('dedup:int:5:permuted:intersect')) == [Outcome.OK] * 3
    assert identity(line(last)) == last and identity(line(last).rsplit('\t', 1)[0]) is None
    assert identity(line(last).rsplit('\t', 1)[0] + '\tencode') is None
    assert [e.case.work for e in SUITES[Suite.IO_EXPONENT]] == [Work.PARSE_PROGRAM] * 5 + [Work.PARSE_DATA]
    assert [(e.case.group, e.case.work) for e in SUITES[Suite.IO_VALUE]] == (
        [('programByte', Work.VALUE_PROGRAM)] * 5 + [('inputRationalLimbs2', Work.VALUE_PROGRAM)])
    assert Dedup(Kind.INT, 5, Order.PERMUTED, Operation.INTERSECT).expected() == [
        Expected(Case('dedup/int-5-permuted-intersect', 'intersect', Work.EVALUATE), Outcome.OK)]
    # a hosted job's uploaded cases file: its texts as their SHA-256, every other field as it was
    assert digested(['n\tg\t-3\tp\tb\tnull\tparse-data']) == [
        'n\tg\t-3\tsha256:148de9c5a7a44d19e56cd9ae1a554bf67847afb0c58f6e12fa29ac7ddfca9940'
        '\tsha256:3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d'
        '\tsha256:74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b\tparse-data']
    assert [identity(x) for x in digested([line(last)])] == [last]
    for bad, cause in ((line(last).rsplit('\t', 1)[0], None), (line(last).rsplit('\t', 1)[0] + '\tencode', ValueError)):
        hashed, sha256 = [], hashlib.sha256
        try:
            hashlib.sha256 = lambda data: hashed.append(data) or sha256(data)
            digested([line(last), bad])
        except MalformedLine as error:
            assert error == MalformedLine(last.name[:64]), error
            assert (cause is None and error.__cause__ is None) or isinstance(error.__cause__, cause), repr(error.__cause__)
        else:
            raise AssertionError('a line that is not a case must be refused')
        finally:
            hashlib.sha256 = sha256
        assert hashed == [], hashed
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, 'cases.tsv')
        with open(path, 'w', encoding='utf-8', newline='') as f:
            f.write(line(last) + '\n' + 'n\tg\t0\tp\tb\tnull\tevaluate\n')
        main(['--digest', path])
        assert read_lines(path) == digested([line(last), 'n\tg\t0\tp\tb\tnull\tevaluate']), read_lines(path)
    print('selftest ok')


def main(args):
    if args == ['--selftest']:
        selftest()
        return
    try:
        if len(args) == 2 and args[0] == '--outcomes':
            print(''.join(o.value + '\n' for o in outcomes(parse(args[1]))), end='')
            return
        if len(args) == 2 and args[0] == '--verify':
            verify(read_lines(args[1]))
            print(f'every suite resolves: {", ".join(f"{s.value} {len(SUITES[s])}" for s in Suite)}; '
                  f'{Rest.REST.value} {len(REST)}; excluded {", ".join(f"{s.value} {len(o)}" for s, o in EXCLUDED.items())}')
            return
        if len(args) in (3, 4) and args[0] == '--partition':
            groups = partition(read_lines(args[1]), Substrings.parse((args[3:] or [''])[0]))
            for group, out in groups:
                os.makedirs(os.path.join(args[2], group.value), exist_ok=True)
                with open(os.path.join(args[2], group.value, 'cases.tsv'), 'w', encoding='utf-8', newline='') as f:
                    f.write(''.join(line + '\n' for line in out))
            print(''.join(group.value + '\n' for group, _ in groups), end='')
            return
        if len(args) == 2 and args[0] == '--digest':
            out = digested(read_lines(args[1]))
            with open(args[1] + '.digest', 'w', encoding='utf-8', newline='') as f:
                f.write(''.join(line + '\n' for line in out))
            os.replace(args[1] + '.digest', args[1])
            return
        if len(args) != 3:
            sys.exit(__doc__.split('usage: ')[1])
        shape = parse(args[2])
        out = lines(read_lines(args[0]), shape)
    except ShapeError as error:
        sys.exit(f'refused: {error!r}')
    with open(args[1], 'w') as f:
        f.write(''.join(line + '\n' for line in out))


if __name__ == '__main__':
    main(sys.argv[1:])
