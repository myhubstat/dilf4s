#!/usr/bin/env python3
"""Statistics for the JLVM gas calibration (docs/specs/jlvm.md section 7, "Calibration").

Reads the raw rounds that GasRatios (JVM) and gas_ratios (Rust) print, one file per process, named
`<backend>-<n>.tsv` (backend `jvm` or `rust`), and prints one row per case.

Raw format (protocol `gross 4`): the header declares the cases and rounds, `U` rows give the anchor's and the
reference's batch sizes, one `W` row the process's warm-up before its first case (how it ended, `settled` or `capped`,
its steps, its nanoseconds and the median probe of its last windows), `C` rows a case's, then `B` rows its clean
baselines, and each `G` row one round: its two probes, then the occurrences anchor1, anchor2, case1, case2 and
reference in that order, then the collections over the whole round. An occurrence is three gross batches, its program and then its baseline twice, each as nanoseconds per
evaluation, the settle after it (nanoseconds in all: the allocator's deferred work, which the Rust harness forces and
times after every batch; the JVM has none and prints 0) and the collections that ran inside it (the JVM's; Rust 0).
A case's `CLEAN_BATCHES` `B` rows follow its sizing and a probe warm-up, and precede its first round: each is a
probe, then the anchor's, the case's and the reference's baseline timed once, alone, at that unit's baseline batch
size, as gross batches, then the collections over the whole row (the JVM's, read before its probe and after its last
batch; Rust 0). Every declared
case must have exactly its declared rounds and its clean batches, each numbered in order. Protocol `gross 3` has no
`W` row, `gross 2` no `B` rows either, and `gross 1` neither the round's collection count; each is read only when
admitted (`--gross-1`, `--gross-2`, `--gross-3`), and its rows are flagged. A `W` row is refused as one no harness can
print (`ImpossibleWarmUp`) for steps that are not whole windows, a level that is no whole nanosecond, a settling before
the floor or after the cap, a cap before its time or after a window that had already reached it, or less time than its
probes at or above its level took, with the fewest other windows of positive level its failed stability checks need.
That time is a lower bound, exact over which windows had a positive level but not over the levels themselves, so a row
above it can still be one no harness prints. A row whose counts or level are not spelt as the harnesses print them,
whose counts pass a Long (2^63 - 1), or whose level is above 2^53, is refused too (`MalformedRow`, `InvalidTiming`). A process whose
warm-up was capped (its probe still moving at the cap) has every case fail `Condition.WARM_UP`: flagged `warm-up` and
unconverged, never refused.

- an occurrence's cost per evaluation is program + settle / n less the mean of its baselines, each + settle / n_base:
  deferred work is charged to the batch that left it, never to the next one;
- a round is rejected when its two probes differ by more than 10% (the thread migrated or the clock moved inside it);
- rounds are clustered by probe time into two clusters (performance and efficiency cores), when the clusters' centres
  differ by more than 10%; within each cluster, rounds whose probe is more than 3 MADs from its median are rejected;
- a round is rejected when, in any of its occurrences, the two baselines differ by more than 5% of that unit's median
  cost against its lower baseline in the process, over the rounds its probes keep, or of the occurrence's own cost
  against its lower baseline where that is less (a batch carried work that is not its own; against the lower baseline,
  work a batch did not own only ever adds time, so the baseline it judges cannot inflate the scale), or the lower of
  them exceeds the unit's clean baseline by as much (both carried the same work), and when a collection ran anywhere
  but in the case's own program batches (the serial collector runs in whichever batch triggers it, after the batch
  that left the garbage). A unit's clean baseline in a cluster is the median cost (+ settle / n_base) of its clean
  batches that ran no collection (nor did their row outside its batches) and whose row's probe the rounds' classifier
  places in that cluster (the same cut, cluster medians and MAD test),
  recorded before the case's first round, so no round can move it, and no level is carried from one speed to
  another. A round's level is that, capped at the lowest of the unit's occurrences' median lower baselines over the
  case's rounds in its cluster, so the clean phase never makes the check laxer than any occurrence's own level. A
  cluster with rounds but fewer than CLEAN_QUORUM such clean batches of a unit cannot be verified: its rounds are
  judged against that cap alone, and the case is flagged `clean=unverified`; a clean baseline above the cap by more
  than 5% of the unit's cost (its clean batches carried work of their own) flags it `clean=above`. Either leaves it
  unconverged. A round outside every cluster (rejected by its probes) is judged against the level of the cluster whose
  median probe is nearest its own: a disagreement there is counted and keeps it out of any minority mode. A shift
  smaller than that 5% passes by design. (`gross 1` and `gross 2`
  take the level from the median lower baseline of the rounds being judged alone, which a shift in most of them
  moves.) Both are checked in every round, whatever its probes: a case where either happens in more than 5% of any
  process's rounds is flagged `baseline` or `collections` and unconverged;
- each rejected round is counted once, under its first reason in the order migration, probe, baseline, collection;
- the case's ratio to the anchor in a round is mean(case) / mean(anchor) over the palindrome, and the same against
  the reference (sha256 of 1024 bytes); a nonpositive or nonfinite cost or ratio in an accepted round fails the
  analysis;
- rounds rejected by their probes alone (baselines agreeing, no foreign collection) are kept aside: when at least 3 of
  them agree (within 5%) above the accepted ratio, they are a minority mode (a slower core too rare to cluster), and
  the case is priced from the highest such group and left unconverged. A round whose own timings are suspect never
  sets a price;
- per process and cluster, the median ratio and a bootstrap 95% interval of it; the case's ratio in a process is the
  HIGHER of its clusters', so no op is priced from the faster core type alone. A cluster of fewer than 15 rounds
  still counts towards that, but has no interval, which leaves the case unconverged;
- across processes, the HIGHEST (a process's heap and code layout moves allocation-heavy operations by up to tens of
  percent, and a node runs in whichever layout it gets), the second-highest, how many processes lie within 5% of the
  highest, and the spread (max - min) / median. The JVM runs in one configuration (GasRatios.Reference), which every
  JVM file must name alike, and which the table names; every file must name the same protocol;
- the cross-check: median(case/reference) x median(reference/anchor) against median(case/anchor).

A case is converged when no process fails a condition of convergence (`conditions`, `Condition`): an accepted round,
its interval half-width at most 5% (the widest over its clusters) and its cross-check within 5%, baseline
disagreements and collections outside the case's program batches each in at most 5% of all its rounds (whatever else
rejected them), clean levels verified and above its rounds' by at most 5% of the unit's cost, and a warm-up that
settled; a case no process prices is unconverged too. Processes that
disagree by more than 5% are flagged `spread`, and priced from the highest. A case with no
accepted round in a process is flagged `no-accepted` there; a case no backend prices is `unpriced`, never compared
with its charge. Both backends must name each case alike. Gas is ratio x the anchor's own charge; the schedule's
charge is beside it.

usage: ratios.py [--gross-1] [--gross-2] [--gross-3] <dir with jvm-*.tsv and rust-*.tsv> [regex] | ratios.py --selftest
"""
import enum
import functools
import glob
import itertools
import math
import random
import re
import statistics
import sys
from collections import defaultdict
from dataclasses import dataclass, field

class Protocol(enum.Enum):
    """The raw format: gross 3 lacks the process's warm-up, so its first cases may be timed while the probe still
    moves; gross 2 also lacks the clean baselines, so a unit's baseline level is learned from the rounds it judges, and
    gross 1 also lacks the round's own collection count, so collections between batches are unknown."""
    GROSS_1 = 'gross 1'
    GROSS_2 = 'gross 2'
    GROSS_3 = 'gross 3'
    GROSS_4 = 'gross 4'

    @property
    def counts_rounds(self):
        """Whether a `G` row ends with the collections over its whole round."""
        return self in (Protocol.GROSS_2, Protocol.GROSS_3, Protocol.GROSS_4)

    @property
    def clean_baselines(self):
        """Whether each case's `B` rows record its units' clean baselines before its first round."""
        return self in (Protocol.GROSS_3, Protocol.GROSS_4)

    @property
    def warms_up(self):
        """Whether the process records its warm-up (`W`) before its first case."""
        return self == Protocol.GROSS_4


PROTOCOL = Protocol.GROSS_4
MIN_ROUNDS = 15
MIGRATION = 0.10
BASELINE = 0.05
SHARE = 0.05
CONVERGED = 0.05  # the widest interval half-width and cross-check of a converged case
OCCURRENCES = ('anchor1', 'anchor2', 'case1', 'case2', 'reference')
BATCHES = ('program', 'baseline1', 'baseline2')
G_FIELDS = {p: 4 + 2 + len(OCCURRENCES) * len(BATCHES) * 3 + (1 if p.counts_rounds else 0) for p in Protocol}
CLEAN_BATCHES = 15  # `B` rows per case (GasRatios.CleanBatches, CLEAN_BATCHES in gas_ratios.rs)
# the process's warm-up (GasRatios.WarmUpWindow, WarmUpFloor and WarmUpCap; WARM_UP_* in gas_ratios.rs): its steps are
# whole windows, a settled one ran at least the floor's and ended by the cap, a capped one ended at or after it
WARM_UP_WINDOW, WARM_UP_FLOOR, WARM_UP_CAP = 1024, 16, 120 * 10 ** 9
# the highest level a W row can hold: a binary64 holds every whole nanosecond up to it and not every one above it, where
# the harnesses' formatters no longer print a level alike (the JVM's prints the fewest digits that identify it)
WARM_UP_LEVEL_LIMIT = 2 ** 53
# the highest count a W row can hold, its steps and its nanoseconds: the JVM's Long, past which the Rust harness refuses
WARM_UP_COUNT_LIMIT = 2 ** 63 - 1
WARM_UP_WINDOWS, WARM_UP_PERCENT = 4, 1  # each side of the stability test, and how far its levels may move
CLEAN_QUORUM = CLEAN_BATCHES // 2 + 1  # matched collection-free clean batches a unit needs in a cluster: a majority


class Unit(enum.Enum):
    """A timed unit, in the order a `B` row prints its clean baselines."""
    ANCHOR = 'anchor'
    CASE = 'case'
    REFERENCE = 'reference'


B_FIELDS = 4 + len(Unit) * 3 + 1


class Rejection(enum.Enum):
    """Why a round is not accepted, in precedence order: each round is counted once, under its first reason."""
    MIGRATION = 'migration'
    PROBE = 'probe'
    BASELINE = 'baseline'
    COLLECTION = 'collection'


class Cluster(enum.Enum):
    FAST = 'fast'
    SLOW = 'slow'
    REJECTED = 'rejected'  # a coherent mode among rounds rejected by their probes alone


class Flag(enum.Enum):
    PROCESSES = 'procs'
    UNCONVERGED = 'unconverged'
    SPREAD = 'spread'
    BASELINE = 'baseline'
    COLLECTIONS = 'collections'
    NO_ACCEPTED = 'no-accepted'
    CLEAN = 'clean'  # a cluster whose clean baselines are above its rounds' usual ones, or too few to verify it
    WARM_UP = 'warm-up'  # a process whose warm-up reached its cap before the probe settled (`Settling.CAPPED`)
    GROSS_1 = 'gross-1'  # an earlier protocol, read only when admitted
    GROSS_2 = 'gross-2'
    GROSS_3 = 'gross-3'


# the earlier protocols and their flags
LEGACY = {Protocol.GROSS_1: Flag.GROSS_1, Protocol.GROSS_2: Flag.GROSS_2, Protocol.GROSS_3: Flag.GROSS_3}


class Settling(enum.Enum):
    """How a process's warm-up ended (its `W` row): the probe's level settled after the floor, or the cap came first."""
    SETTLED = 'settled'
    CAPPED = 'capped'


@dataclass(frozen=True)
class WarmUp:
    """A `W` row (protocol gross 4): how the warm-up before the process's first case ended, its steps (each a probe and
    an anchor occurrence), its nanoseconds and the median probe of its last windows, in whole nanoseconds."""
    settling: Settling
    steps: int
    nanos: int
    level: int


class CleanReason(enum.Enum):
    """Why a case is flagged `clean`."""
    ABOVE = 'above'  # a cluster's clean baseline above the lowest usual lower baseline of the unit's occurrences there
    UNVERIFIED = 'unverified'  # a cluster with rounds but fewer than CLEAN_QUORUM matched collection-free clean batches


class Condition(enum.Enum):
    """A condition of convergence one process's reading of a case fails (`conditions`), in the order it is checked: the
    spec's interval and cross-check within 5% (`CONVERGED`), and the tool's accepted rounds, baseline and collection
    shares within 5% (`SHARE`), verified clean levels and a settled warm-up."""
    NO_ACCEPTED = 'no-accepted'  # no accepted round: no interval or cross-check to judge
    INTERVAL = 'interval'  # a cluster's interval half-width above CONVERGED, or a cluster too small for one
    CROSS = 'cross'  # a cluster's cross-check above CONVERGED
    BASELINE = 'baseline'  # baselines that disagree, or both above the clean level, in more than SHARE of its rounds
    COLLECTIONS = 'collections'  # a collection outside the case's program batches in more than SHARE of its rounds
    CLEAN_ABOVE = 'clean-above'  # a clean baseline above its rounds' usual level (`CleanReason.ABOVE`)
    CLEAN_UNVERIFIED = 'clean-unverified'  # too few clean batches to verify a cluster (`CleanReason.UNVERIFIED`)
    WARM_UP = 'warm-up'  # the process's warm-up reached its cap before the probe settled (`Settling.CAPPED`)


def conditions(result):
    """The conditions of convergence that one process's result for a case (`process`) fails, in `Condition`'s order:
    none when that process converged on it. A case converges over processes (`backend`, `Flag.UNCONVERGED`) when no
    process fails one."""
    out = []
    if result['ratio'] is None:
        out.append(Condition.NO_ACCEPTED)
    else:
        if result['half'] > CONVERGED:
            out.append(Condition.INTERVAL)
        if result['cross'] > CONVERGED:
            out.append(Condition.CROSS)
    if result['baseline_share'] > SHARE:
        out.append(Condition.BASELINE)
    if result['collection_share'] > SHARE:
        out.append(Condition.COLLECTIONS)
    if CleanReason.ABOVE in result['clean']:
        out.append(Condition.CLEAN_ABOVE)
    if CleanReason.UNVERIFIED in result['clean']:
        out.append(Condition.CLEAN_UNVERIFIED)
    # a process's own warm-up: an earlier protocol's has none to judge (its files are flagged with their protocol)
    if result['warm_up'] is not None and result['warm_up'].settling == Settling.CAPPED:
        out.append(Condition.WARM_UP)
    return out


def flag_label(flag, result):
    """A flag as the tables print it: `clean` with its reasons, any other by its value."""
    if flag == Flag.CLEAN:
        return f"{flag.value}={'+'.join(sorted(r.value for r in result['clean']))}"
    return flag.value


class Engine(enum.Enum):
    """The backend a raw file names in its `# backend` header."""
    JVM = 'JVM'
    RUST = 'Rust'


class Order(enum.Enum):
    """A round's order: anchor first (AXA) or case first (XAX)."""
    ANCHOR_FIRST = 'AXA'
    CASE_FIRST = 'XAX'


class Declaration(enum.Enum):
    """A raw row or header that may appear once per file."""
    CASE = 'case'
    UNIT = 'unit'
    CONFIGURATION = 'configuration'
    PROTOCOL = 'protocol'
    BACKEND = 'backend'
    ANCHOR = 'anchor'
    WARM_UP = 'warm-up'


class AnalysisError(Exception):
    """A raw file the analysis refuses: it is preserved and investigated, never dropped to produce a price."""


@dataclass
class InvalidTiming(AnalysisError):
    path: str
    line: int
    columns: tuple


@dataclass
class MalformedRow(AnalysisError):
    path: str
    line: int
    fields: int


@dataclass
class MalformedHeader(AnalysisError):
    """A header line that does not parse, or (line 0) a required header that is missing."""
    path: str
    line: int


@dataclass
class Duplicate(AnalysisError):
    path: str
    line: int
    declaration: Declaration


@dataclass
class UnknownProtocol(AnalysisError):
    path: str
    protocol: object  # the first 32 characters of the protocol named, or None


@dataclass
class MissingUnit(AnalysisError):
    path: str
    unit: Unit


@dataclass
class MissingWarmUp(AnalysisError):
    """A gross 4 file without its `W` row."""
    path: str


class WarmUpFault(enum.Enum):
    """Why a `W` row records a warm-up the harnesses cannot have run, in the order it is checked."""
    PARTIAL_WINDOW = 'partial-window'  # steps that are not a positive count of whole windows
    FRACTIONAL_LEVEL = 'fractional-level'  # a level that is no whole nanosecond: a median of whole-nanosecond probes is
    BEFORE_FLOOR = 'before-floor'  # settled in fewer than WARM_UP_FLOOR windows
    AFTER_CAP = 'after-cap'  # settled in a window that ended after WARM_UP_CAP
    BEFORE_CAP = 'before-cap'  # capped before WARM_UP_CAP
    TOO_FAST = 'too-fast'  # less time than its probes at or above its level and its failed checks took
    LATE_CAP = 'late-cap'  # capped after a window whose probes alone had reached WARM_UP_CAP, when it would have stopped


@dataclass
class ImpossibleWarmUp(AnalysisError):
    path: str
    line: int
    fault: WarmUpFault


@dataclass
class LateWarmUp(AnalysisError):
    """A `W` row after a case's row, or before a unit's: the warm-up runs on the sized anchor, before the first case."""
    path: str
    line: int


@dataclass
class UnknownCase(AnalysisError):
    path: str
    line: int
    index: str


@dataclass
class CaseCoverage(AnalysisError):
    """The header declares `declared` cases; the file has `found` C rows."""
    path: str
    declared: int
    found: int


@dataclass
class RoundCoverage(AnalysisError):
    """A case's G rows are not exactly rounds 0 .. declared - 1 in order: `unexpected` is the first round id out of
    place (its first 32 characters), or None when rounds are missing at the end."""
    path: str
    index: str
    declared: int
    found: int
    unexpected: object


@dataclass
class CleanCoverage(AnalysisError):
    """A case's `B` rows (protocol gross 3 on) are not exactly clean batches 0 .. CLEAN_BATCHES - 1 in order, all before its
    first round: `unexpected` is the first batch id out of place (its first 32 characters), or None when batches are
    missing at the end."""
    path: str
    index: str
    found: int
    unexpected: object


@dataclass
class Unadmitted(AnalysisError):
    """A file of an earlier protocol, which the analysis was not asked to admit (`--gross-1`, `--gross-2`)."""
    path: str
    protocol: Protocol


@dataclass
class NonpositiveCost(AnalysisError):
    path: str
    line: int
    occurrences: tuple


@dataclass
class NonfiniteCost(AnalysisError):
    """Finite gross timings whose costs, ratios or probe times overflow."""
    path: str
    line: int


@dataclass
class MixedConfigurations(AnalysisError):
    configurations: frozenset


@dataclass
class MixedProtocols(AnalysisError):
    protocols: frozenset


@dataclass
class EngineMismatch(AnalysisError):
    """A raw file whose header names another backend than its file name."""
    path: str
    engine: Engine


@dataclass
class CaseSets(AnalysisError):
    """Process files, or backends, that measured different sets of case indices."""
    sets: frozenset


@dataclass
class MixedCases(AnalysisError):
    """Processes that name one case index differently (name, group, charge) or charge their anchors differently."""
    index: int
    cases: frozenset


@dataclass(frozen=True)
class Batch:
    per_eval: float
    settle: float
    collections: int


@dataclass(frozen=True)
class Occurrence:
    program: Batch
    baseline1: Batch
    baseline2: Batch

    def costs(self, n, n_base):
        """(net per evaluation, first baseline, second baseline, the program's settle per evaluation)."""
        b1 = self.baseline1.per_eval + self.baseline1.settle / n_base
        b2 = self.baseline2.per_eval + self.baseline2.settle / n_base
        settle = self.program.settle / n
        return self.program.per_eval + settle - midpoint(b1, b2), b1, b2, settle

    def batches(self):
        return self.program, self.baseline1, self.baseline2


@dataclass(frozen=True)
class Round:
    line: int
    probe1: float
    probe2: float
    occurrences: tuple  # Occurrence per OCCURRENCES
    total: object  # collections over the whole round (protocol gross 2), or None

    def in_batches(self):
        return sum(b.collections for o in self.occurrences for b in o.batches())

    def foreign_collections(self):
        """Collections anywhere but in the case's own program batches, including between batches when known."""
        between = 0 if self.total is None else self.total - self.in_batches()
        return between + sum(b.collections for k, o in enumerate(self.occurrences) for j, b in enumerate(o.batches())
                             if not (k in (2, 3) and j == 0))

    def collections(self):
        """Collections in the anchor's, the case's and the reference's batches."""
        return tuple(sum(b.collections for k in ks for b in self.occurrences[k].batches()) for ks in ((0, 1), (2, 3), (4,)))


@dataclass
class Raw:
    path: str
    engine: Engine
    protocol: Protocol
    anchor: int  # the anchor's charge
    reference: int  # the reference's charge
    configuration: object  # the JVM configuration named, or None
    rounds_declared: int
    sizes: dict  # Unit -> (n, n_base)
    meta: dict = field(default_factory=dict)  # case index -> dict(name, group, charged, n, n_base)
    rounds: dict = field(default_factory=lambda: defaultdict(list))  # case index -> [Round]
    clean: dict = field(default_factory=lambda: defaultdict(list))  # case index -> [Clean] (gross 3 on)
    warm_up: object = None  # the process's WarmUp (gross 4), or None for an earlier protocol


@dataclass(frozen=True)
class Clean:
    """A `B` row: the probe before it, each unit's clean baseline batch, and the collections over the whole row."""
    line: int
    probe: float
    batches: dict  # Unit -> Batch
    total: int

    def collected(self, unit):
        """Whether the unit's batch may carry a collection: its own, or one the row counted outside its batches."""
        return self.batches[unit].collections > 0 or self.total > sum(b.collections for b in self.batches.values())


def midpoint(a, b):
    """(a + b) / 2, halving each first only when their sum overflows (halving first would round subnormal values to
    zero)."""
    total = a + b
    return total / 2 if math.isfinite(total) else a / 2 + b / 2


def median(xs):
    """The median: the midpoint of the middle pair, so two finite values never overflow."""
    s = sorted(xs)
    if not s:
        raise statistics.StatisticsError('no median for empty data')
    mid = len(s) // 2
    return s[mid] if len(s) % 2 else midpoint(s[mid - 1], s[mid])


def mad(xs):
    m = median(xs)
    return median([abs(x - m) for x in xs])


def bootstrap_ci(xs, n=400, seed=1):
    rnd = random.Random(seed)
    k = len(xs)
    meds = sorted(median([xs[rnd.randrange(k)] for _ in range(k)]) for _ in range(n))
    return meds[int(0.025 * n)], meds[int(0.975 * n) - 1]


def highest_mode(xs, band=1.05, support=3):
    """The median of the highest group of at least `support` values within a factor `band` of one another, or None."""
    s = sorted(xs, reverse=True)
    for i, top in enumerate(s):
        group = [x for x in s[i:] if x * band >= top]
        if len(group) >= support:
            return median(group)
    return None


def two_means(xs):
    """1-D k-means with k = 2 on log probe times: the split point, or None for one cluster."""
    s = sorted(xs)
    lo, hi = s[len(s) // 10], s[(9 * len(s)) // 10]
    if hi <= lo * 1.10:
        return None
    for _ in range(50):
        cut = (lo + hi) / 2
        a = [x for x in s if x <= cut]
        b = [x for x in s if x > cut]
        if not a or not b:
            return None
        nlo, nhi = statistics.fmean(a), statistics.fmean(b)
        if (nlo, nhi) == (lo, hi):
            break
        lo, hi = nlo, nhi
    return (lo + hi) / 2 if hi > lo * 1.10 else None


def number(path, line, column, text):
    """A decimal of at most 32 characters (no exponent or name: `inf` and `nan` are refused as values, below)."""
    if len(text) > 32:
        raise InvalidTiming(path, line, (column,))
    try:
        return float(text)
    except ValueError as error:
        raise InvalidTiming(path, line, (column,)) from error


def integer(path, line, fields, text, low=1):
    """A whole number (ASCII digits) of at least `low`, or a refusal of its row."""
    if not re.fullmatch(r'-?[0-9]{1,19}', text) or int(text) < low:
        raise MalformedRow(path, line, fields)
    return int(text)


def parse_batch(path, line_number, name, columns, invalid):
    """A gross batch from its three columns (per evaluation, settle, collections), naming each invalid one in
    `invalid`."""
    per_eval = number(path, line_number, name, columns[0])
    settle = number(path, line_number, f'{name}.settle', columns[1])
    collections = int(columns[2]) if re.fullmatch(r'[0-9]{1,9}', columns[2]) else -1
    if not math.isfinite(per_eval) or per_eval <= 0:
        invalid.append(name)
    if not math.isfinite(settle) or settle < 0:
        invalid.append(f'{name}.settle')
    if collections < 0:
        invalid.append(f'{name}.collections')
    return Batch(per_eval, settle, collections)


W_FIELDS = 5


# a warm-up's windows as the cover below follows them: the last 8 (a stability check's: the 4 before, then the last
# 4), each a bit, 1 when its level is positive, the latest lowest
WARM_UP_BITS = (1 << 2 * WARM_UP_WINDOWS) - 1
WARM_UP_HALF = (1 << WARM_UP_WINDOWS) - 1
WARM_UP_HEAVY = WARM_UP_WINDOWS - WARM_UP_WINDOWS // 2  # of four window levels, at or above their upper median


def warm_up_next(states, checked):
    """Each state of a warm-up's last 8 windows after one more window, with the fewest positive windows that reach it,
    from the states before and their fewest. When `checked`, the stability check at the new window's end failed: two
    equal levels pass it (both 0 included), so one of its two levels is positive, and with it two of the four window
    levels that level is the upper median of."""
    out = {}
    for state, count in states.items():
        for last in (0, 1):
            s = (state << 1 | last) & WARM_UP_BITS
            if not checked or (s & WARM_UP_HALF).bit_count() >= WARM_UP_HEAVY or \
                    (s >> WARM_UP_WINDOWS).bit_count() >= WARM_UP_HEAVY:
                out[s] = min(out.get(s, count + last), count + last)
    return out


@functools.cache
def warm_up_prefixes():
    """The states (`warm_up_next`) after each count of windows whose every check from the floor on failed, until they
    repeat: (the states by count, the count `i` at which they first repeat those `period` windows before, the fewest
    positive windows a period adds). The states after a window are a function of those before, and every count from
    the floor on is checked alike, so from `i` on each count's states are those a period before, `step` more each."""
    states = [{0: 0}]
    while True:
        states.append(warm_up_next(states[-1], len(states) >= WARM_UP_FLOOR))
        i = len(states) - 1
        low = min(states[i].values())
        for period in range(1, i - WARM_UP_FLOOR + 1):
            earlier = states[i - period]
            base = min(earlier.values())
            if {k: v - low for k, v in states[i].items()} == {k: v - base for k, v in earlier.items()}:
                return states, i, period, low - base


def warm_up_positive(settling, windows):
    """The fewest of a warm-up's `windows` windows whose level is positive, by whether its last window's is (1) or not
    (0): every stability check from the floor on, before its last window, failed (or it would have settled there;
    `warm_up_next`); a settled one's last 4 windows and the 4 before have a positive level, two of each four; a capped
    one's last min(4, windows) have its level, half of them rounded up. Exact over which windows are positive, whatever
    their levels (`warm_up_prefixes`)."""
    states, i, period, step = warm_up_prefixes()
    before = windows - 1  # its last window's check ended it: none of the others did
    repeats = max(0, -(-(before - i) // period))
    last = min(WARM_UP_WINDOWS, windows)

    def ended(state):
        match settling:
            case Settling.SETTLED:
                return (state & WARM_UP_HALF).bit_count() >= WARM_UP_HEAVY and \
                    (state >> WARM_UP_WINDOWS).bit_count() >= WARM_UP_HEAVY
            case Settling.CAPPED:
                return (state & ((1 << last) - 1)).bit_count() >= last - last // 2
    fewest = {}
    for state, count in warm_up_next(states[before - repeats * period], False).items():
        if ended(state):
            fewest[state & 1] = min(fewest.get(state & 1, count), count)
    return {bit: count + repeats * step for bit, count in sorted(fewest.items())}


def warm_up_candidates(settling, steps, level):
    """Lower bounds on the nanoseconds a warm-up of `steps` whose last windows reached `level` took, in all and before
    its last window, for each of the two ways its last window can be (`warm_up_positive`): [(in all, before its last)].
    They count only which windows had a positive level, not the levels themselves, so a warm-up may need more. Its
    level is the upper median of its last min(4, windows) window levels, so at least that many less half of them,
    rounded down, are at or above it, and each such window's level is the upper median of its probes, so 512 of them
    are at or above it too. A settled one's 4 windows before those had a level within 1% of it, at least
    ceil(100 * level / 101), with as many probes at or above that. Every other window of positive level took 512
    probes of at least 1 ns. A positive last window is one at the level (the fewest nanoseconds before it)."""
    windows = steps // WARM_UP_WINDOW
    last = min(WARM_UP_WINDOWS, windows)
    at = last - last // 2  # of its last windows, at or above its level
    probes = WARM_UP_WINDOW // 2
    match settling:
        case Settling.SETTLED:
            below = -(-100 * level // (100 + WARM_UP_PERCENT))
            high = at * probes * level + WARM_UP_HEAVY * probes * below
            highs = at + WARM_UP_HEAVY
        case Settling.CAPPED:
            high, highs = at * probes * level, at
    return [(high + (count - highs) * probes, high + (count - highs) * probes - bit * probes * level)
            for bit, count in warm_up_positive(settling, windows).items()]


def warm_up_floor_nanos(settling, steps, level):
    """A lower bound on the time a warm-up of `steps` whose last windows reached `level` (whole nanoseconds) took, by
    which of its windows had a positive level (`warm_up_candidates`)."""
    return min(total for total, _ in warm_up_candidates(settling, steps, level))


def warm_up_capped_before(steps, level, nanos):
    """A lower bound on the time a capped warm-up's windows before its last took, over the ways its windows can be
    whose bound in all is no more than its `nanos` (`warm_up_candidates`); None when none is. The harness checks the
    cap at each window's end, so a printed row's is below WARM_UP_CAP."""
    before = [b for total, b in warm_up_candidates(Settling.CAPPED, steps, level) if total <= nanos]
    return min(before) if before else None


def parse_warm_up(path, line_number, f):
    """A `W` row: how the warm-up ended, its steps, its nanoseconds and the median probe of its last windows; refused
    when the harnesses cannot have run it (`WarmUpFault`)."""
    if len(f) != W_FIELDS or f[1] not in {s.value for s in Settling}:
        raise MalformedRow(path, line_number, len(f))
    settling = Settling(f[1])
    # its counts as the harnesses print them: positive, in decimal, without a sign or a leading zero, and a Long's
    if not all(re.fullmatch(r'[1-9][0-9]{0,18}', x) and int(x) <= WARM_UP_COUNT_LIMIT for x in f[2:4]):
        raise MalformedRow(path, line_number, len(f))
    steps, nanos = int(f[2]), int(f[3])
    # its level as they print it, with one decimal: its text, never its float, says whether it is whole
    decimal = re.fullmatch(r'(0|[1-9][0-9]{0,18})\.([0-9])', f[4])
    if decimal is None or int(decimal.group(1)) == int(decimal.group(2)) == 0 or \
            (int(decimal.group(1)), int(decimal.group(2))) > (WARM_UP_LEVEL_LIMIT, 0):
        raise InvalidTiming(path, line_number, ('warm-up.level',))
    if steps % WARM_UP_WINDOW:
        raise ImpossibleWarmUp(path, line_number, WarmUpFault.PARTIAL_WINDOW)
    if decimal.group(2) != '0':
        raise ImpossibleWarmUp(path, line_number, WarmUpFault.FRACTIONAL_LEVEL)
    level = int(decimal.group(1))
    match settling:
        case Settling.SETTLED if steps < WARM_UP_FLOOR * WARM_UP_WINDOW:
            raise ImpossibleWarmUp(path, line_number, WarmUpFault.BEFORE_FLOOR)
        case Settling.SETTLED if nanos > WARM_UP_CAP:
            raise ImpossibleWarmUp(path, line_number, WarmUpFault.AFTER_CAP)
        case Settling.CAPPED if nanos < WARM_UP_CAP:
            raise ImpossibleWarmUp(path, line_number, WarmUpFault.BEFORE_CAP)
    if nanos < warm_up_floor_nanos(settling, steps, level):
        raise ImpossibleWarmUp(path, line_number, WarmUpFault.TOO_FAST)
    if settling == Settling.CAPPED and warm_up_capped_before(steps, level, nanos) >= WARM_UP_CAP:
        raise ImpossibleWarmUp(path, line_number, WarmUpFault.LATE_CAP)
    return WarmUp(settling, steps, nanos, level)


def parse_clean(path, line_number, f):
    """A `B` row: its probe and its clean baseline batches, by unit."""
    if len(f) != B_FIELDS:
        raise MalformedRow(path, line_number, len(f))
    invalid = []
    probe = number(path, line_number, 'baseline.probe', f[3])
    if not math.isfinite(probe) or probe <= 0:
        invalid.append('baseline.probe')
    batches = {unit: parse_batch(path, line_number, f'baseline.{unit.value}', f[4 + 3 * i:7 + 3 * i], invalid)
               for i, unit in enumerate(Unit)}
    total = int(f[-1]) if re.fullmatch(r'[0-9]{1,9}', f[-1]) else -1
    if total < sum(b.collections for b in batches.values()):
        invalid.append('row.collections')
    if invalid:
        raise InvalidTiming(path, line_number, tuple(invalid))
    return Clean(line_number, probe, batches, total)


def parse_round(path, line_number, f, protocol):
    if len(f) != G_FIELDS[protocol] or f[3] not in {o.value for o in Order}:
        raise MalformedRow(path, line_number, len(f))
    values = f[4:]
    invalid = []
    p1, p2 = number(path, line_number, 'probe1', values[0]), number(path, line_number, 'probe2', values[1])
    for name, v in (('probe1', p1), ('probe2', p2)):
        if not math.isfinite(v) or v <= 0:
            invalid.append(name)
    occurrences = []
    for i, occurrence in enumerate(OCCURRENCES):
        batches = []
        for j, batch in enumerate(BATCHES):
            k = 2 + 9 * i + 3 * j
            batches.append(parse_batch(path, line_number, f'{occurrence}.{batch}', values[k:k + 3], invalid))
        occurrences.append(Occurrence(*batches))
    total = None
    if protocol.counts_rounds:
        total = int(values[-1]) if re.fullmatch(r'[0-9]{1,9}', values[-1]) else -1
        if total < sum(b.collections for o in occurrences for b in o.batches()):
            invalid.append('round.collections')
    if invalid:
        raise InvalidTiming(path, line_number, tuple(invalid))
    return Round(line_number, p1, p2, tuple(occurrences), total)


def load(path):
    protocol, anchor, reference, configuration, declared, engine, sizes, meta = None, None, None, None, None, None, {}, {}
    rounds, clean, warm_up = defaultdict(list), defaultdict(list), None
    for line_number, line in enumerate(open(path, encoding='utf-8'), start=1):
        text = line.rstrip('\n')
        f = text.split('\t')
        if text.startswith('# backend '):
            m = re.match(r'# backend (JVM|Rust)\b[^;]*; ([0-9]{1,9}) cases; ([0-9]{1,9}) rounds;', text)
            if not m:
                raise MalformedHeader(path, line_number)
            if declared is not None:
                raise Duplicate(path, line_number, Declaration.BACKEND)
            engine, declared = Engine(m.group(1)), (int(m.group(2)), int(m.group(3)))
        elif re.match(r'# configuration(\s|$)', text):
            if configuration is not None:
                raise Duplicate(path, line_number, Declaration.CONFIGURATION)
            configuration = text[len('# configuration'):].strip()
            # a configuration line names one: a bare or blank one is malformed, never a configuration of its own
            if not configuration:
                raise MalformedHeader(path, line_number)
        elif text.startswith('# protocol '):
            if protocol is not None:
                raise Duplicate(path, line_number, Declaration.PROTOCOL)
            named = text[len('# protocol '):].split(';')[0].strip()
            if named not in {p.value for p in Protocol}:
                raise UnknownProtocol(path, named[:32])
            protocol = Protocol(named)
        elif text.startswith('# anchor'):
            m = re.fullmatch(r'# anchor ([0-9]{1,19}); reference ([0-9]{1,19})', text)
            if not m or int(m.group(1)) < 1 or int(m.group(2)) < 1:
                raise MalformedHeader(path, line_number)
            if anchor is not None:
                raise Duplicate(path, line_number, Declaration.ANCHOR)
            anchor, reference = int(m.group(1)), int(m.group(2))
        elif text.startswith('#'):
            continue
        elif protocol is None:
            raise UnknownProtocol(path, None)
        elif f[0] == 'U':
            if len(f) != 4 or f[1] not in ('anchor', 'reference'):
                raise MalformedRow(path, line_number, len(f))
            if Unit(f[1]) in sizes:
                raise Duplicate(path, line_number, Declaration.UNIT)
            sizes[Unit(f[1])] = (integer(path, line_number, len(f), f[2]), integer(path, line_number, len(f), f[3]))
        elif f[0] == 'W' and protocol.warms_up:
            if warm_up is not None:
                raise Duplicate(path, line_number, Declaration.WARM_UP)
            # after both units are sized, before the first case
            if meta or not {Unit.ANCHOR, Unit.REFERENCE} <= set(sizes):
                raise LateWarmUp(path, line_number)
            warm_up = parse_warm_up(path, line_number, f)
        elif f[0] == 'C':
            if protocol.warms_up and warm_up is None:
                raise LateWarmUp(path, line_number)
            if len(f) != 7 or not re.fullmatch(r'[0-9]{1,9}', f[1]):
                raise MalformedRow(path, line_number, len(f))
            if f[1] in meta:
                raise Duplicate(path, line_number, Declaration.CASE)
            meta[f[1]] = dict(name=f[2], group=f[3], charged=integer(path, line_number, len(f), f[4], low=-2**63),
                              n=integer(path, line_number, len(f), f[5]), n_base=integer(path, line_number, len(f), f[6]))
        elif f[0] == 'G':
            if len(f) < 3:
                raise MalformedRow(path, line_number, len(f))
            if f[1] not in meta:
                raise UnknownCase(path, line_number, f[1][:32])
            if declared is None:
                raise MalformedHeader(path, 0)
            n = len(rounds[f[1]])
            if f[2] != str(n) or n >= declared[1]:
                raise RoundCoverage(path, f[1], declared[1], n, f[2][:32])
            rounds[f[1]].append(parse_round(path, line_number, f, protocol))
        elif f[0] == 'B' and protocol.clean_baselines:
            if len(f) < 3:
                raise MalformedRow(path, line_number, len(f))
            if f[1] not in meta:
                raise UnknownCase(path, line_number, f[1][:32])
            n = len(clean[f[1]])
            # a case's clean batches, numbered in order, all before its first round
            if f[2] != str(n) or n >= CLEAN_BATCHES or rounds[f[1]]:
                raise CleanCoverage(path, f[1], n, f[2][:32])
            clean[f[1]].append(parse_clean(path, line_number, f))
        else:
            raise MalformedRow(path, line_number, len(f))
    if protocol is None:
        raise UnknownProtocol(path, None)
    if declared is None or anchor is None:
        raise MalformedHeader(path, 0)
    if len(meta) != declared[0]:
        raise CaseCoverage(path, declared[0], len(meta))
    for idx in meta:
        if len(rounds[idx]) != declared[1] or declared[1] < 1:
            raise RoundCoverage(path, idx, declared[1], len(rounds[idx]), None)
    for unit in (Unit.ANCHOR, Unit.REFERENCE):
        if unit not in sizes and meta:
            raise MissingUnit(path, unit)
    for idx in meta:
        if protocol.clean_baselines and len(clean[idx]) != CLEAN_BATCHES:
            raise CleanCoverage(path, idx, len(clean[idx]), None)
    if protocol.warms_up and warm_up is None:
        raise MissingWarmUp(path)
    return Raw(path, engine, protocol, anchor, reference, configuration, declared[1], sizes, meta, rounds, clean, warm_up)


def configured(named):
    """The one configuration every JVM file names, each as `load` read it (`Raw.configuration`), refusing mixed or
    unnamed ones: no file is read again for it."""
    configs = frozenset(named)
    if len(configs) != 1 or None in configs:
        raise MixedConfigurations(configs)
    return next(iter(configs))


def unpriced(raw, idx, rejected, baseline, foreign, clean, flags):
    rs = raw.rounds[idx]
    return dict(meta=raw.meta[idx], rejected=rejected, rounds_total=len(rs), collections=(0, 0, 0), clean=clean,
                warm_up=raw.warm_up,
                baseline_share=baseline / len(rs) if rs else 0.0, collection_share=foreign / len(rs) if rs else 0.0,
                ratio=None, top_half=float('inf'), half=float('inf'), cross=float('inf'), clusters={}, rounds={}, accepted=0,
                x_ns=float('nan'), a_ns=float('nan'), settle=float('nan'), flags=flags)


def process(path):
    """Per case: its ratio and diagnostics in this process (ratio None when it has no price here; `measured`)."""
    return measured(load(path))


def measured(raw):
    """Per case: its ratio and diagnostics in the process `raw` loaded (`load`), so a caller that has loaded and checked
    a file analyses it without reading it again."""
    path = raw.path
    an, anb = raw.sizes.get(Unit.ANCHOR, (1, 1))
    rn, rnb = raw.sizes.get(Unit.REFERENCE, (1, 1))

    def sized(idx):
        m = raw.meta[idx]
        return ((an, anb), (an, anb), (m['n'], m['n_base']), (m['n'], m['n_base']), (rn, rnb))

    costs = {idx: [[o.costs(*s) for o, s in zip(r.occurrences, sized(idx))] for r in rs] for idx, rs in raw.rounds.items()}
    for idx, rs in raw.rounds.items():
        for r, c in zip(rs, costs[idx]):
            if not all(math.isfinite(v) for x in c for v in x) or not math.isfinite((r.probe1 + r.probe2) / 2):
                raise NonfiniteCost(path, r.line)

    def n_base(idx, unit):
        return {Unit.ANCHOR: anb, Unit.CASE: raw.meta[idx]['n_base'], Unit.REFERENCE: rnb}[unit]

    # each clean batch's cost per evaluation, its settle over its own evaluations, as a round's baseline's
    clean_costs = {idx: [{u: b.per_eval + b.settle / n_base(idx, u) for u, b in row.batches.items()} for row in rows]
                   for idx, rows in raw.clean.items()}
    for idx, rows in raw.clean.items():
        for row, c in zip(rows, clean_costs[idx]):
            if not all(math.isfinite(v) for v in c.values()):
                raise NonfiniteCost(path, row.line)

    def clean(r, k, sizes):
        """The occurrence's cost against its lower baseline: work a batch did not own only ever adds time, so the
        suspect baseline cannot inflate it."""
        net, b1, b2, _ = r.occurrences[k].costs(*sizes)
        return net + midpoint(b1, b2) - min(b1, b2)

    probes = [(r.probe1 + r.probe2) / 2 for rs in raw.rounds.values() for r in rs
              if abs(r.probe1 - r.probe2) <= MIGRATION * (r.probe1 + r.probe2) / 2]
    cut = two_means(probes) if len(probes) > 2 * MIN_ROUNDS else None
    clusters = {}
    for name, sel in ((Cluster.FAST, lambda p: cut is None or p <= cut), (Cluster.SLOW, lambda p: cut is not None and p > cut)):
        ps = [p for p in probes if sel(p)]
        if ps:
            clusters[name] = (sel, median(ps), mad(ps))

    def classify(p):
        """The cluster a probe time falls in and within 3 MADs of its median, or None."""
        placed = [(name, m, d) for name, (sel, m, d) in clusters.items() if sel(p)]
        if not placed or abs(p - placed[0][1]) > 3 * 1.4826 * max(placed[0][2], 1e-9):
            return None
        return placed[0][0]

    def by_probe(r):
        """(the round's rejection by its probes, or None, and its cluster)."""
        p = (r.probe1 + r.probe2) / 2
        if abs(r.probe1 - r.probe2) > MIGRATION * p:
            return Rejection.MIGRATION, None
        cluster = classify(p)
        return (Rejection.PROBE, None) if cluster is None else (None, cluster)

    probed = {idx: [by_probe(r) for r in rs] for idx, rs in raw.rounds.items()}
    # each unit's median cost against its lower baseline over the rounds its probes accept: the scale its baselines
    # must agree within, which no round its probes reject can move and a baseline carrying foreign work cannot inflate
    accepted = [r for idx, rs in raw.rounds.items() for r, (why, _) in zip(rs, probed[idx]) if why is None] or \
               [r for rs in raw.rounds.values() for r in rs]
    anchor_scale = median([clean(r, k, (an, anb)) for r in accepted for k in (0, 1)]) if accepted else 1.0
    reference_scale = median([clean(r, 4, (rn, rnb)) for r in accepted]) if accepted else 1.0

    def lower(r, k, sizes):
        _, b1, b2, _ = r.occurrences[k].costs(*sizes)
        return min(b1, b2)

    def clean_levels(idx):
        """Each cluster's clean baseline of each unit before this case's rounds (gross 3): the median cost of the
        unit's clean batches whose row's probe the rounds' classifier places in that cluster and that ran no
        collection (nor did their row outside its batches), or None with fewer than CLEAN_QUORUM of them. No level is
        carried from one speed to another."""
        matched = [(classify(row.probe), row, c) for row, c in zip(raw.clean[idx], clean_costs[idx])]
        levels = {}
        for name in clusters:
            for u in Unit:
                values = [c[u] for cl, row, c in matched if cl == name and not row.collected(u)]
                levels[(name, u)] = median(values) if len(values) >= CLEAN_QUORUM else None
        return levels

    # gross 1 and 2: each unit's usual baseline over the rounds it judges, which a shift in most of them moves
    anchor_level = median([lower(r, k, (an, anb)) for r in accepted for k in (0, 1)]) if accepted else 0.0
    reference_level = median([lower(r, 4, (rn, rnb)) for r in accepted]) if accepted else 0.0
    out = {}
    for idx in raw.meta:
        rs = raw.rounds.get(idx, [])
        rejected = {reason: 0 for reason in Rejection}
        size = (raw.meta[idx]['n'], raw.meta[idx]['n_base'])
        eligible = [r for r, (why, _) in zip(rs, probed[idx]) if why is None] or rs
        case_scale = median([clean(r, k, size) for r in eligible for k in (2, 3)]) if eligible else 1.0
        scales = (anchor_scale, anchor_scale, case_scale, case_scale, reference_scale)
        units = (Unit.ANCHOR, Unit.ANCHOR, Unit.CASE, Unit.CASE, Unit.REFERENCE)
        sizes = sized(idx)
        reasons = set()  # why the case is flagged `clean`
        if raw.protocol.clean_baselines:
            # a round in a cluster is judged against that cluster's clean baseline, capped at the lowest usual lower
            # baseline of the unit's occurrences there in this case, so the clean phase never makes the check laxer
            # than any occurrence's own level. A clean baseline above that cap by more than the unit's tolerance (its
            # batches carried work of their own) and a cluster without a quorum of matched clean batches (judged
            # against its rounds' level alone) flag the case `clean`. A round outside every cluster (rejected by its
            # probes) is judged against the level of the cluster whose median probe is nearest its own, among those
            # with kept rounds of this case: a disagreement there counts, and keeps it out of any minority mode
            unit_scale = {Unit.ANCHOR: anchor_scale, Unit.CASE: case_scale, Unit.REFERENCE: reference_scale}
            reference = clean_levels(idx)
            floor = {}  # cluster -> unit -> the lowest of its occurrences' median lower baselines over the kept rounds
            for name in clusters:
                kept = [r for r, (why, cl) in zip(rs, probed[idx]) if why is None and cl == name]
                if kept:
                    usual = [median([lower(r, k, sizes[k]) for r in kept]) for k in range(len(units))]
                    floor[name] = {u: min(v for v, w in zip(usual, units) if w == u) for u in Unit}
            for name, levels in floor.items():
                for u, level in levels.items():
                    if reference[(name, u)] is None:
                        reasons.add(CleanReason.UNVERIFIED)
                    elif reference[(name, u)] - level > BASELINE * unit_scale[u]:
                        reasons.add(CleanReason.ABOVE)

            def levels_of(r, cluster):
                if cluster not in floor:
                    if not floor:  # no round of this case is kept: none is priced, and only agreement is checked
                        return (float('inf'),) * len(units)
                    p = (r.probe1 + r.probe2) / 2
                    cluster = min(floor, key=lambda name: (abs(clusters[name][1] - p), list(Cluster).index(name)))
                return tuple(floor[cluster][u] if reference[(cluster, u)] is None else
                             min(reference[(cluster, u)], floor[cluster][u]) for u in units)
        else:
            legacy = (anchor_level, anchor_level) + \
                (median([lower(r, k, size) for r in eligible for k in (2, 3)]) if eligible else 0.0,) * 2 + (reference_level,)

            def levels_of(r, cluster):
                return legacy
        by = defaultdict(list)
        outliers = []  # ratios of rounds rejected by their probes alone: a stable minority mode must not vanish with them
        collections = [0, 0, 0]  # anchor, case, reference batches of accepted rounds
        baseline_disagreements = foreign_collections = 0
        for r, c, (reason, cluster) in zip(rs, costs[idx], probed[idx]):
            nets = [x[0] for x in c]
            levels = levels_of(r, cluster)
            # a disagreement may move the net by at most 5% of the unit's clean cost, and of this occurrence's own (a cost
            # not above zero has no room), and both baselines may exceed the unit's level by no more than that
            disagree = any(max(abs(b1 - b2), min(b1, b2) - level) > BASELINE * max(min(s, net + midpoint(b1, b2) - min(b1, b2)), 0.0)
                           for (net, b1, b2, _), s, level in zip(c, scales, levels))
            foreign = r.foreign_collections() > 0
            baseline_disagreements += disagree
            foreign_collections += foreign
            if reason is None and disagree:
                reason = Rejection.BASELINE
            if reason is None and foreign:
                reason = Rejection.COLLECTION
            a, x, ref = midpoint(nets[0], nets[1]), midpoint(nets[2], nets[3]), nets[4]
            if reason is not None:
                rejected[reason] += 1
                # only a round rejected by its probe alone, with every cost positive, may join a slower mode
                if reason == Rejection.PROBE and not disagree and not foreign and all(v > 0 for v in nets) and \
                        math.isfinite(x / a) and x / a > 0 and math.isfinite(x / a * raw.anchor):
                    outliers.append(x / a)
                continue
            nonpositive = tuple(name for name, v in zip(OCCURRENCES, nets) if v <= 0)
            if nonpositive:
                raise NonpositiveCost(path, r.line, nonpositive)
            settle = midpoint(c[2][3], c[3][3])
            sample = (x / a, x / ref, ref / a, x, a, settle / x)
            if not all(math.isfinite(v) for v in sample) or not all(v > 0 for v in sample[:5]) or \
                    not math.isfinite(sample[0] * raw.anchor):
                raise NonfiniteCost(path, r.line)
            by[cluster].append(sample)
            collections = [t + u for t, u in zip(collections, r.collections())]
        per = {}
        for name, v in by.items():
            # a cluster with too few rounds still counts towards the highest ratio, but leaves the case unconverged
            ratios = [t[0] for t in v]
            m = median(ratios)
            lo, hi = bootstrap_ci(ratios) if len(v) >= MIN_ROUNDS else (float('-inf'), float('inf'))
            cross = median([t[1] for t in v]) * median([t[2] for t in v])
            # the farther endpoint: an asymmetric interval converges only when both its sides are within the bound
            per[name] = dict(ratio=m, half=max(hi - m, m - lo) / abs(m), cross=abs(cross - m) / abs(m), n=len(v),
                             x_ns=median([t[3] for t in v]), a_ns=median([t[4] for t in v]),
                             settle=median([t[5] for t in v]))
        if not per:
            out[idx] = unpriced(raw, idx, rejected, baseline_disagreements, foreign_collections, frozenset(reasons), [])
            continue
        # rejected rounds that agree with one another and sit above the accepted ratio are a mode of their own: the
        # case is priced from them and left unconverged; the highest coherent group, so cheaper ones cannot mask it
        mode = highest_mode(outliers)
        if mode is not None and mode > 1.05 * max(c['ratio'] for c in per.values()):
            per[Cluster.REJECTED] = dict(ratio=mode, half=float('inf'), cross=0.0, n=len(outliers),
                                         x_ns=float('nan'), a_ns=float('nan'), settle=float('nan'))
        top = max(per.values(), key=lambda c: c['ratio'])
        accepted = [c for k, c in per.items() if k != Cluster.REJECTED]
        # the widest interval and cross-check of any cluster: an undersampled cluster makes the whole case unconverged
        out[idx] = dict(meta=raw.meta[idx], rejected=rejected, rounds_total=len(rs), collections=tuple(collections),
                        clean=frozenset(reasons), warm_up=raw.warm_up,
                        baseline_share=baseline_disagreements / len(rs), collection_share=foreign_collections / len(rs),
                        ratio=top['ratio'], top_half=top['half'], half=max(c['half'] for c in per.values()),
                        cross=max(c['cross'] for c in per.values()),
                        clusters={k: v['ratio'] for k, v in per.items()}, rounds={k: v['n'] for k, v in per.items()},
                        accepted=sum(c['n'] for c in accepted), x_ns=top['x_ns'], a_ns=top['a_ns'],
                        settle=max(c['settle'] for c in accepted), flags=[])
    return raw.anchor, out, raw.protocol, raw.configuration


def backend(paths):
    """Per case, the processes' results combined: the highest ratio, spread, flags (`combined`)."""
    return combined([process(p) for p in paths])


def combined(runs):
    """Per case, the results of processes (`process`) combined: the highest ratio, spread, flags. It builds its own
    results and changes none of theirs, so one process's results can be combined in more than one cohort."""
    protocols = {r[2] for r in runs}
    if len(protocols) != 1:
        raise MixedProtocols(frozenset(protocols))
    if len({r[0] for r in runs}) != 1:
        raise MixedCases(0, frozenset(('anchor', r[0]) for r in runs))
    if len({frozenset(r[1]) for r in runs}) != 1:
        raise CaseSets(frozenset(frozenset(r[1]) for r in runs))
    results = {}
    for idx in sorted(runs[0][1], key=int):
        per = [r[1][idx] for r in runs if idx in r[1]]
        identities = {(p['meta']['name'], p['meta']['group'], p['meta']['charged']) for p in per}
        if len(identities) != 1:
            raise MixedCases(int(idx), frozenset(identities))
        priced = [p for p in per if p['ratio'] is not None]
        flags = []
        if len(priced) < 3:
            flags.append(Flag.PROCESSES)
        if len(priced) < len(per):
            flags.append(Flag.NO_ACCEPTED)
        if any(p['baseline_share'] > SHARE for p in per):
            flags.append(Flag.BASELINE)
        if any(p['collection_share'] > SHARE for p in per):
            flags.append(Flag.COLLECTIONS)
        clean = frozenset(r for p in per for r in p['clean'])
        if clean:
            flags.append(Flag.CLEAN)
        if any(Condition.WARM_UP in conditions(p) for p in per):
            flags.append(Flag.WARM_UP)
        rejected = {reason: sum(p['rejected'][reason] for p in per) for reason in Rejection}
        collections = tuple(sum(p['collections'][k] for p in per) for k in range(3))
        common = dict(meta=per[0]['meta'], procs=len(per), priced=len(priced), rejected=rejected, collections=collections,
                      clean=clean,
                      accepted=sum(p['accepted'] for p in per))
        # converged only where every process converged (`conditions`): the widest interval and cross-check of the
        # priced processes, and no process unpriced, nor with shares, clean levels or its warm-up out of bounds; a case
        # no process prices is unconverged too
        if any(conditions(p) for p in per):
            flags.append(Flag.UNCONVERGED)
        if not priced:
            results[idx] = dict(common, ratio=None, flags=flags)
            continue
        ratios = [p['ratio'] for p in priced]
        m = median(ratios)
        top = max(priced, key=lambda p: p['ratio'])
        half = max(p['half'] for p in per)
        cross = max(p['cross'] for p in priced)
        spread = (max(ratios) - min(ratios)) / abs(m) if len(ratios) > 1 else None
        if spread is not None and spread > 0.05:
            flags.append(Flag.SPREAD)
        results[idx] = dict(common, ratio=max(ratios), second=sorted(ratios)[-2] if len(ratios) > 1 else max(ratios),
                            near=sum(1 for x in ratios if x >= 0.95 * max(ratios)), spread=spread, half=half,
                            top_half=top['top_half'], cross=cross, clusters=top['clusters'], rounds=top['rounds'],
                            ratios=ratios, settle=top['settle'], x_us=median([p['x_ns'] for p in priced]) / 1000,
                            a_us=median([p['a_ns'] for p in priced]) / 1000, flags=flags)
    return runs[0][0], results, runs[0][2]


# each backend's file and column label (`analyse`, `main`)
FILE_LABEL = {Engine.JVM: 'jvm', Engine.RUST: 'rust'}


def admitted_result(path, engine, admitted, named):
    """One process file, loaded once: its backend, its protocol and (JVM) the configuration of every file so far,
    appended to `named`, are checked before its rounds are priced from that reading. Only the priced results outlive the
    call, so no file's rounds are held while the next one loads."""
    raw = load(path)
    if raw.engine != engine:
        raise EngineMismatch(path, raw.engine)
    if raw.protocol != PROTOCOL and raw.protocol not in admitted:
        raise Unadmitted(path, raw.protocol)
    named.append(raw.configuration)
    if engine == Engine.JVM:
        configured(named)
    return measured(raw)


def analyse(d, admitted=()):
    """Every case of both backends; files of an earlier protocol only when `admitted` names it, their cases flagged."""
    results = defaultdict(dict)
    anchors, configs, protocols = {}, {}, set()
    for engine in Engine:
        # the label names the backend's files and its columns, never what is done with them
        be = FILE_LABEL[engine]
        # the directory is a path, not a pattern: `x[2]` reads its own files, never `x2`'s
        paths = sorted(glob.glob(f'{glob.escape(d)}/{be}-*.tsv'))
        if not paths:
            continue
        named = []
        runs = [admitted_result(p, engine, admitted, named) for p in paths]
        if engine == Engine.JVM:
            configs[be] = configured(named)
        anchors[be], per_case, protocol = combined(runs)
        protocols.add(protocol)
        for idx, r in per_case.items():
            results[idx][be] = dict(r, flags=r['flags'] + ([LEGACY[protocol]] if protocol in LEGACY else []))
    if len(protocols) > 1:
        raise MixedProtocols(frozenset(protocols))
    if len(anchors) > 1 and len({frozenset(i for i, e in results.items() if be in e) for be in anchors}) != 1:
        raise CaseSets(frozenset(frozenset(i for i, e in results.items() if be in e) for be in anchors))
    for idx, e in results.items():
        identities = {(r['meta']['name'], r['meta']['group'], r['meta']['charged']) for r in e.values()}
        if len(identities) != 1:
            raise MixedCases(int(idx), frozenset(identities))
    return anchors, configs, results


def main(d, filt='', admitted=()):
    anchors, configs, results = analyse(d, admitted)
    cols = ['name', 'group', 'charged']
    for be in FILE_LABEL.values():
        cols += [f'{be}_gas', f'{be}_ci%', f'{be}_agree%', f'{be}_cross%', f'{be}_clusters', f'{be}_rej/acc', f'{be}_us',
                 f'{be}_2nd', f'{be}_near', f'{be}_rej_m/p/b/c', f'{be}_settle%', f'{be}_gc_a/x/r']
    cols += ['worst', 'worst/charged', 'flags']
    print('# anchors ' + ', '.join(f'{k} {v}' for k, v in anchors.items()))
    for be, config in configs.items():
        print(f'# configuration {be} {config}')
    print('\t'.join(cols))
    for idx in sorted(results, key=int):
        e = results[idx]
        meta = next(iter(e.values()))['meta']
        if filt and not re.search(filt, meta['name']):
            continue
        row = [meta['name'], meta['group'], str(meta['charged'])]
        worst, flags = None, []
        for be in FILE_LABEL.values():
            x = e.get(be)
            if not x:
                row += ['-'] * 12
                continue
            flags += [f'{be}:' + (f'{f.value}={x["priced"]}' if f == Flag.PROCESSES else flag_label(f, x)) for f in x['flags']]
            rej = '/'.join(str(x['rejected'][r]) for r in Rejection)
            gc = '/'.join(str(c) for c in x['collections'])
            if x['ratio'] is None:
                row += ['-'] * 5 + [f"{sum(x['rejected'].values())}/{x['accepted']}"] + ['-'] * 2 + \
                       [f"0/{x['procs']}", rej, '-', gc]
                continue
            g = x['ratio'] * anchors[be]
            worst = g if worst is None else max(worst, g)
            cl = '/'.join(f"{k.value}:{v * anchors[be]:.0f}({x['rounds'][k]})" for k, v in sorted(x['clusters'].items(), key=lambda kv: kv[0].value))
            row += [f'{g:.0f}', f"{100 * x['half']:.1f}", '-' if x['spread'] is None else f"{100 * x['spread']:.1f}",
                    f"{100 * x['cross']:.1f}", cl,
                    f"{sum(x['rejected'].values())}/{x['accepted']}", f"{x['x_us']:.3f}",
                    f"{x['second'] * anchors[be]:.0f}", f"{x['near']}/{x['procs']}", rej, f"{100 * x['settle']:.1f}", gc]
        c = meta['charged']
        if worst is None:
            row += ['-', '-']
            flags.append('unpriced')
        else:
            r = worst / c if c > 0 else float('inf')
            row += [f'{worst:.0f}', f'{r:.2f}']
            if r > 1.0:
                flags.append('UNDER')
            if r < 0.5:
                flags.append('over2x')
        row.append(','.join(flags))
        print('\t'.join(row))


def g_row(index, k, probe, occurrences, between=0, protocol=PROTOCOL):
    """A raw `G` row: occurrences are five (program, baseline1, baseline2) triples of (per_eval, settle, collections);
    from protocol gross 2 on, the round's collections follow, those in its batches plus `between`."""
    cols = ['G', str(index), str(k), 'AXA', str(probe), str(probe)]
    total = between
    for o in occurrences:
        for per_eval, settle, collections in o:
            cols += [str(per_eval), str(settle), str(collections)]
            total += int(collections) if str(collections).isdigit() else 0
    if protocol.counts_rounds:
        cols.append(str(total))
    return '\t'.join(cols) + '\n'


def b_row(index, k, batches, probe=180000, between=0):
    """A raw `B` row (protocol gross 3): its probe, then the anchor's, the case's and the reference's clean baseline
    batches, each (per_eval, settle, collections), then the row's collections, those in its batches plus `between`."""
    total = between + sum(int(b[2]) if str(b[2]).isdigit() else 0 for b in batches)
    return '\t'.join(['B', str(index), str(k), str(probe)] + [str(v) for batch in batches for v in batch] + [str(total)]) + '\n'


def clean_rows(index, batch=(300.0, 0.0, 0), units=None, probe=180000):
    """A case's CLEAN_BATCHES `B` rows: every unit's clean batch is `batch`, or `units(k)` gives the k-th row's three."""
    return ''.join(b_row(index, k, (batch,) * 3 if units is None else units(k), probe) for k in range(CLEAN_BATCHES))


# a valid `W` row's steps, nanoseconds and level, by its settling
WARM_UP_ROW = {Settling.SETTLED: '16384\t21000000000\t180000.0', Settling.CAPPED: '122880\t120000000001\t181000.0'}


def header(rounds, cases=1, protocol=PROTOCOL, settling=Settling.SETTLED):
    """A raw file's header and unit rows, then its warm-up's `W` row when the protocol records one."""
    return (f'# backend JVM selftest; {cases} cases; {rounds} rounds; probe 1 steps\n# protocol {protocol.value}; selftest\n'
            f'# anchor 6000; reference 1000\nU\tanchor\t4\t512\nU\treference\t64\t512\n'
            + (f'W\t{settling.value}\t{WARM_UP_ROW[settling]}\n' if protocol.warms_up else ''))


def selftest():
    """Exact round classification, settle accounting and refusals on synthetic raw files."""
    import os
    import tempfile
    rnd = random.Random(7)

    def occurrence(cost, base=300.0, settle=0.0, base1=None, gc=(0, 0, 0), base_settle=0.0):
        return ((cost + base, settle, gc[0]), (base if base1 is None else base1, base_settle, gc[1]), (base, base_settle, gc[2]))

    def write(path, rows, sizes=(1, 512), clean=None, protocol=PROTOCOL):
        """A one-case file: its clean batches (gross 3) are `clean`, or every unit's at 300 ns."""
        with open(path, 'w') as f:
            f.write(header(len(rows), protocol=protocol) + f'C\t2\tcase\tg\t6000\t{sizes[0]}\t{sizes[1]}\n'
                    + ((clean_rows(2) if clean is None else clean) if protocol.clean_baselines else '') + ''.join(rows))

    def shaped(shape, case_settle=0.0, first_baseline=None, anchor_gc=None, base_settle=0.0, between=None, jitter=0.01):
        rows = []
        for k, (probe, ratio) in enumerate(shape):
            p = probe * (1 + rnd.uniform(-jitter, jitter))
            a = 30000 * (1 + rnd.uniform(-jitter, jitter))
            x = a * ratio - case_settle
            first = None if first_baseline is None else first_baseline(k)
            gc = (0, 0, 0) if anchor_gc is None else anchor_gc(k)
            occ = [occurrence(a, gc=gc), occurrence(a), occurrence(x, settle=case_settle, base1=first, base_settle=base_settle),
                   occurrence(x, settle=case_settle, base1=first, base_settle=base_settle), occurrence(a / 6)]
            rows.append(g_row(2, k, p, occ, between=0 if between is None else between(k)))
        return rows

    def counts(migration=0, probe=0, baseline=0, collection=0):
        return {Rejection.MIGRATION: migration, Rejection.PROBE: probe, Rejection.BASELINE: baseline,
                Rejection.COLLECTION: collection}

    # a median's middle pair is halved before it is added: finite values never overflow
    assert median([9e307] * 8) == 9e307 and median([1.0, 3.0]) == 2.0 and median([3, 1, 2]) == 2, \
        (median([9e307] * 8), median([1.0, 3.0]), median([3, 1, 2]))
    assert median([5e-324] * 2) == 5e-324 and median([5e-324, 1.5e-323]) == 1e-323, median([5e-324] * 2)
    # the net charges each batch its own settle over its own evaluations, exactly
    o = Occurrence(Batch(1000.0, 512.0, 0), Batch(100.0, 2048.0, 0), Batch(110.0, 1024.0, 0))
    assert o.costs(4, 1024) == (1021.5, 102.0, 111.0, 128.0), o.costs(4, 1024)

    with tempfile.TemporaryDirectory() as d:
        path = f'{d}/jvm-1.tsv'
        # rare slow modes that MAD rejects must price the case and leave it unconverged:
        # 100 fast rounds at ratio 1 and 5 slow ones at ratio 3; then 8 more rounds at ratio 1 on a third probe speed
        fast = [(180000, 1)] * 100
        for name, shape in (('5 slow', fast + [(360000, 3)] * 5),
                            ('5 slow, 8 cheap outliers', fast + [(240000, 1)] * 8 + [(360000, 3)] * 5)):
            write(path, shaped(shape))
            c = process(path)[1]['2']
            assert c['ratio'] > 2.5, f'{name}: priced from the slow mode, got {c["ratio"]}'
            assert c['half'] == float('inf'), f'{name}: unconverged'
            assert c['rejected'] == counts(probe=5), f'{name}: exact rejections {c["rejected"]}'
        # the settle is charged to the program that left the work: ratio 2 whether the case pays it in its own batch
        # or in its settle (a batch of one evaluation); a baseline's settle is spread over its own 512 evaluations
        write(path, shaped([(180000, 2)] * 40, case_settle=20000.0, base_settle=512 * 50.0))
        c = process(path)[1]['2']
        assert abs(c['ratio'] - 2) < 0.05, f'settle charged to the case: ratio {c["ratio"]}'
        assert abs(c['settle'] - 20000 / (60000 - 50)) < 0.02, f'settle share of the case: {c["settle"]}'
        assert c['rejected'] == counts(), f'no rejections: {c["rejected"]}'
        # work left to the first baseline makes the baselines disagree: every such round is rejected and counted, and
        # the case is flagged, never priced from the contaminated rounds
        write(path, shaped([(180000, 2)] * 40, first_baseline=lambda k: 70000.0 if k % 4 == 0 else None))
        c = process(path)[1]['2']
        assert c['rejected'] == counts(baseline=10), f'baseline rejections: {c["rejected"]}'
        assert c['accepted'] == 30 and abs(c['ratio'] - 2) < 0.05, f'accepted rounds: {c["accepted"]}, {c["ratio"]}'
        assert c['baseline_share'] == 0.25, f'baseline share {c["baseline_share"]}'
        _, per_case, _ = backend([path])
        assert per_case['2']['flags'] == [Flag.PROCESSES, Flag.BASELINE, Flag.UNCONVERGED], per_case['2']['flags']
        # baseline-rejected rounds never set a price, however coherent: 15 accepted at 2, 3 contaminated at 6
        rows = shaped([(180000, 2)] * 15 + [(180000, 6)] * 3, first_baseline=lambda k: 70000.0 if k >= 15 else None)
        write(path, rows)
        c = process(path)[1]['2']
        assert abs(c['ratio'] - 2) < 0.05 and Cluster.REJECTED not in c['clusters'], f'priced {c["ratio"]} {c["clusters"]}'
        assert c['rejected'] == counts(baseline=3), c['rejected']
        # a baseline disagreement is judged against the clean cost, which the suspect baseline cannot inflate: a
        # 30 ns disagreement on a 1000 ns program over a 980 ns baseline moves its 20 ns net by far more than 5%
        rows = []
        for k in range(21):
            ref = ((1000.0, 0.0, 0), (1010.0 if k % 3 == 0 else 980.0, 0.0, 0), (980.0, 0.0, 0))
            rows.append(g_row(2, k, 180000, [occurrence(30000.0)] * 2 + [occurrence(60000.0)] * 2 + [ref]))
        write(path, rows, clean=clean_rows(2, units=lambda k: ((300.0, 0.0, 0),) * 2 + ((980.0, 0.0, 0),)))
        c = process(path)[1]['2']
        assert c['rejected'] == counts(baseline=7) and c['accepted'] == 14, (c['rejected'], c['accepted'])
        # and against each occurrence's own clean cost: 11 reference occurrences cleanly at 620 ns put the process scale
        # at 620, but the 10 at 20 ns may still disagree by 1 ns at most (and their 980 ns baselines sit 700 ns above
        # the reference's clean 280), so all 10 are rejected
        rows = []
        for k in range(21):
            cheap = k >= 11
            ref = ((1000.0, 0.0, 0), (1010.0 if cheap and k % 2 == 0 else 980.0, 0.0, 0), (980.0, 0.0, 0)) if cheap else \
                ((900.0, 0.0, 0), (280.0, 0.0, 0), (280.0, 0.0, 0))
            rows.append(g_row(2, k, 180000, [occurrence(30000.0)] * 2 + [occurrence(60000.0)] * 2 + [ref]))
        write(path, rows, clean=clean_rows(2, units=lambda k: ((300.0, 0.0, 0),) * 2 + ((280.0, 0.0, 0),)))
        c = process(path)[1]['2']
        assert c['rejected'] == counts(baseline=10) and c['accepted'] == 11, (c['rejected'], c['accepted'])
        # both anchor baselines carrying the same 20000 ns: they agree with each other, but not with its clean baseline
        rows = []
        for k in range(20):
            anchor = occurrence(30000.0, base=20300.0) if k % 4 == 0 else occurrence(30000.0)
            rows.append(g_row(2, k, 180000, [anchor, occurrence(30000.0)] + [occurrence(30000.0)] * 2 + [occurrence(5000.0)]))
        write(path, rows)
        c = process(path)[1]['2']
        assert c['rejected'] == counts(baseline=5) and abs(c['ratio'] - 1) < 1e-9, (c['rejected'], c['ratio'])
        # the same 20000 ns in both baselines of both anchor occurrences in 19 rounds of 20 (its programs unchanged).
        # Learned from those rounds (gross 2), the level moves with them: every round passes and the ratio goes from 1
        # to 3. The clean baseline recorded before round 0 (gross 3) does not: the 19 rounds are rejected, the case is
        # priced from the one clean round, unchanged, and flagged; without the shift, every round prices it unchanged
        shifted = ((30300.0, 0.0, 0), (20300.0, 0.0, 0), (20300.0, 0.0, 0))
        for protocol, shift, ratio, rejected, flags in (
                (Protocol.GROSS_2, 19, 3.0, counts(), [Flag.PROCESSES]),
                (Protocol.GROSS_3, 19, 1.0, counts(baseline=19), [Flag.PROCESSES, Flag.BASELINE, Flag.UNCONVERGED]),
                (Protocol.GROSS_3, 0, 1.0, counts(), [Flag.PROCESSES])):
            write(path, [g_row(2, k, 180000, [shifted if k < shift else occurrence(30000.0)] * 2 + [occurrence(30000.0)] * 2
                               + [occurrence(5000.0)], protocol=protocol) for k in range(20)], protocol=protocol)
            c = process(path)[1]['2']
            assert c['ratio'] == ratio, f'{protocol}, {shift} shifted: ratio {c["ratio"]}, expected {ratio}'
            assert c['rejected'] == rejected, f'{protocol}, {shift} shifted: rejections {c["rejected"]}'
            assert c['accepted'] == 20 - sum(rejected.values()), f'{protocol}, {shift} shifted: accepted {c["accepted"]}'
            _, per_case, _ = backend([path])
            assert per_case['2']['flags'] == flags, f'{protocol}, {shift} shifted: flags {per_case["2"]["flags"]}'
        def processes(rows, clean, name):
            """Three identical processes of `rows` after `clean`: their combined result and the first's."""
            os.makedirs(f'{d}/{name}')
            paths = [f'{d}/{name}/jvm-{i}.tsv' for i in (1, 2, 3)]
            for p in paths:
                with open(p, 'w') as f:
                    f.write(header(len(rows)) + 'C\t2\tcase\tg\t6000\t1\t512\n' + clean + ''.join(rows))
            return backend(paths)[1]['2'], process(paths[0])[1]['2']

        # a cluster is judged against clean batches whose probes the rounds' classifier places in it, never a level
        # carried from another speed: on a stable slower mode (probes, programs and baselines all 4/3 as slow) that
        # the clean phase never visited, two agreeing 400 ns baselines are judged against their own rounds' level and
        # accepted, and the cluster, unverified, flags the case `clean`
        def mode(k):
            f = 4 / 3 if k % 2 else 1.0
            return g_row(2, k, round(180000 * f), [occurrence(30000.0 * f, base=300.0 * f)] * 2 +
                         [occurrence(60000.0 * f, base=300.0 * f)] * 2 + [occurrence(900.0 * f, base=300.0 * f)])
        write(path, [mode(k) for k in range(40)])
        c = process(path)[1]['2']
        assert c['rejected'] == counts() and c['accepted'] == 40, f'slower mode: {c["rejected"]}, {c["accepted"]}'
        assert c['rounds'] == {Cluster.FAST: 20, Cluster.SLOW: 20} and abs(c['ratio'] - 2) < 1e-9, (c['rounds'], c['ratio'])
        assert c['clean'] == {CleanReason.UNVERIFIED}, c['clean']
        _, per_case, _ = backend([path])
        assert per_case['2']['flags'] == [Flag.PROCESSES, Flag.CLEAN, Flag.UNCONVERGED], per_case['2']['flags']
        # identical probe distributions in the clean rows and the rounds (180, 240, 250 and 254 us): the slower cluster's
        # 11 matched clean anchor batches put its level at 300 ns, so both anchor baselines at 325 ns in 36 of its 45
        # rounds (25 ns past the 12.5 ns that 5% of a 250 ns net allows) are rejected in each of three processes and
        # flagged `baseline`, never priced (a level carried across speeds priced them at 2.18); the 4 clean rows of the
        # faster cluster leave it unverified
        speeds = (180000, 240000, 250000, 254000)
        slow = [k for k in range(60) if k % 4]

        def shifted(k):
            return g_row(2, k, speeds[k % 4], [occurrence(275.0, base=325.0 if k in slow[:36] else 300.0)] * 2
                         + [occurrence(550.0)] * 2 + [occurrence(5000.0)])
        combined, first = processes([shifted(k) for k in range(60)],
                                    ''.join(b_row(2, k, ((300.0, 0.0, 0),) * 3, speeds[k % 4]) for k in range(CLEAN_BATCHES)),
                                    'speeds')
        assert first['rejected'] == counts(baseline=36) and first['accepted'] == 24, (first['rejected'], first['accepted'])
        assert combined['ratio'] == 2.0 and combined['priced'] == 3, (combined['ratio'], combined['priced'])
        assert combined['flags'] == [Flag.BASELINE, Flag.CLEAN, Flag.UNCONVERGED], combined['flags']
        assert combined['clean'] == {CleanReason.UNVERIFIED}, combined['clean']
        # collected clean rows never set or tighten a level, whatever their probes: 8 collection-free anchor batches at
        # 300 ns after 259 us probes and 7 collected after 180 us ones accept all 60 rounds at 259 us with 300 ns
        # baselines, in each of three processes, with no flag
        def steady(k):
            return g_row(2, k, 259000, [occurrence(275.0)] * 2 + [occurrence(550.0)] * 2 + [occurrence(5000.0)])
        collected_rows = ''.join(b_row(2, k, (((300.0, 0.0, 0),) if k < 8 else ((207.0, 0.0, 1),)) + ((300.0, 0.0, 0),) * 2,
                                       259000 if k < 8 else 180000) for k in range(CLEAN_BATCHES))
        combined, first = processes([steady(k) for k in range(60)], collected_rows, 'collected')
        assert first['rejected'] == counts() and first['accepted'] == 60, (first['rejected'], first['accepted'])
        assert combined['ratio'] == 2.0 and combined['flags'] == [], (combined['ratio'], combined['flags'])
        # with the collection-free clean rows at 375 us instead, no clean batch matches the rounds' 259 us cluster: the
        # rounds are judged against their own level and accepted, and the case is flagged `clean`, unverified
        unmatched_rows = ''.join(b_row(2, k, (((300.0, 0.0, 0),) if k < 8 else ((207.0, 0.0, 1),)) + ((300.0, 0.0, 0),) * 2,
                                       375000 if k < 8 else 259000) for k in range(CLEAN_BATCHES))
        combined, first = processes([steady(k) for k in range(60)], unmatched_rows, 'unmatched')
        assert first['rejected'] == counts() and first['accepted'] == 60, (first['rejected'], first['accepted'])
        assert combined['flags'] == [Flag.CLEAN, Flag.UNCONVERGED] and combined['clean'] == {CleanReason.UNVERIFIED}, \
            (combined['flags'], combined['clean'])
        # nor can the clean phase relax the check: clean anchor batches 100 ns above the anchor's usual 300 ns (past 5%
        # of its 1200 ns net) leave its level at the rounds' own, which rejects the 5 rounds whose anchor baselines
        # carry those 100 ns, and flag the case `clean`, above
        rows = [g_row(2, k, 180000, [occurrence(1200.0, base=400.0 if k < 5 else 300.0)] * 2 + [occurrence(2400.0)] * 2
                      + [occurrence(5000.0)]) for k in range(20)]
        write(path, rows, clean=clean_rows(2, units=lambda k: ((400.0, 0.0, 0), (300.0, 0.0, 0), (300.0, 0.0, 0))))
        c = process(path)[1]['2']
        assert c['rejected'] == counts(baseline=5) and abs(c['ratio'] - 2) < 1e-9, (c['rejected'], c['ratio'])
        _, per_case, _ = backend([path])
        assert per_case['2']['flags'] == [Flag.PROCESSES, Flag.BASELINE, Flag.CLEAN, Flag.UNCONVERGED], per_case['2']['flags']
        assert per_case['2']['clean'] == {CleanReason.ABOVE}, per_case['2']['clean']
        # and each occurrence's own usual level caps it: with the anchor's clean batches at 400 ns, its second occurrence
        # carrying 100 ns in both baselines of every round cannot hide behind the first's 300 ns (a pooled 350 ns would
        # leave both within 60 ns): every round is rejected, and the clean batches are flagged
        rows = [g_row(2, k, 180000, [occurrence(1200.0), occurrence(1200.0, base=400.0)] + [occurrence(2400.0)] * 2
                      + [occurrence(5000.0)]) for k in range(20)]
        write(path, rows, clean=clean_rows(2, units=lambda k: ((400.0, 0.0, 0), (300.0, 0.0, 0), (300.0, 0.0, 0))))
        c = process(path)[1]['2']
        assert c['ratio'] is None and c['rejected'] == counts(baseline=20), (c['ratio'], c['rejected'])
        _, per_case, _ = backend([path])
        assert per_case['2']['flags'] == [Flag.PROCESSES, Flag.NO_ACCEPTED, Flag.BASELINE, Flag.CLEAN, Flag.UNCONVERGED], \
            per_case['2']['flags']
        assert per_case['2']['clean'] == {CleanReason.ABOVE}, per_case['2']['clean']
        # the clean baseline cannot itself reject rounds: 4 slow clean batches (the JIT still compiling, an interrupted
        # batch) leave the median of the 11 others, and each clean batch's settle is charged to it over its own
        # evaluations, as a round's baseline's is. A 600 ns case may move its baselines by 30 ns at most; all of them
        # settle 50 ns per evaluation, so every round is accepted, and rejected only against clean batches without it
        cheap = ((950.0, 0.0, 0), (300.0, 512 * 50.0, 0), (300.0, 512 * 50.0, 0))
        rows = [g_row(2, k, 180000, [occurrence(30000.0)] * 2 + [cheap] * 2 + [occurrence(5000.0)]) for k in range(20)]
        for settle, ratio, rejected in ((512 * 50.0, 0.02, counts()), (0.0, None, counts(baseline=20))):
            write(path, rows, clean=clean_rows(2, units=lambda k: ((300.0, 0.0, 0), (900.0 if k < 4 else 300.0, settle, 0),
                                                                   (300.0, 0.0, 0))))
            c = process(path)[1]['2']
            assert c['rejected'] == rejected, f'clean settle {settle}: rejections {c["rejected"]}'
            assert c['accepted'] == 20 - sum(rejected.values()), f'clean settle {settle}: accepted {c["accepted"]}'
            assert c['ratio'] == ratio if ratio is None else abs(c['ratio'] - ratio) < 1e-12, f'clean settle {settle}: {c["ratio"]}'
        # nor can it overflow on finite timings: 8 collection-free clean anchor batches at 9e307 ns sit 1e306 above its
        # 8.9e307 rounds, within 5% of its 4e307 net, and flag nothing
        rows = [g_row(2, k, 180000, [occurrence(4e307, base=8.9e307)] * 2 + [occurrence(30000.0)] * 2 + [occurrence(5000.0)])
                for k in range(20)]
        write(path, rows, clean=clean_rows(2, units=lambda k: ((9e307, 0.0, 1 if k < 7 else 0), (300.0, 0.0, 0), (300.0, 0.0, 0))))
        c = process(path)[1]['2']
        assert c['clean'] == frozenset() and c['rejected'] == counts() and c['accepted'] == 20, (c['clean'], c['rejected'])
        # a round rejected by its probes is judged against the nearest cluster's level: 3 such rounds carrying 20000 ns in
        # both baselines of both anchor occurrences (a 60000 ns net, so their ratio would read 3.0) disagree, are
        # counted, and never form the minority mode, so the case prices at 2.0 from its 37 accepted rounds and is
        # flagged `baseline`, as gross 2 does on the same timings; without the shift, the 3 rounds at 3.0 still form it
        def outlying(k, shift, ratio):
            if k < 37:
                return g_row(2, k, 180000, [occurrence(60000.0)] * 2 + [occurrence(120000.0)] * 2 + [occurrence(5000.0)])
            anchor = ((60300.0, 0.0, 0), (300.0 + shift, 0.0, 0), (300.0 + shift, 0.0, 0))
            return g_row(2, k, 240000, [anchor] * 2 + [occurrence((60000.0 - shift) * ratio)] * 2 + [occurrence(5000.0)])
        for protocol in (Protocol.GROSS_3, Protocol.GROSS_2):
            write(path, [outlying(k, 20000.0, 2.0) for k in range(40)], protocol=protocol)
            c = process(path)[1]['2']
            assert c['ratio'] == 2.0 and Cluster.REJECTED not in c['clusters'], (protocol, c['ratio'], c['clusters'])
            assert c['rejected'] == counts(probe=3) and c['baseline_share'] == 3 / 40, (protocol, c['rejected'])
            _, per_case, _ = backend([path])
            assert per_case['2']['flags'] == [Flag.PROCESSES, Flag.BASELINE, Flag.UNCONVERGED], (protocol, per_case['2']['flags'])
        write(path, [outlying(k, 0.0, 3.0) for k in range(40)])
        c = process(path)[1]['2']
        assert c['ratio'] == 3.0 and c['clusters'] == {Cluster.FAST: 2.0, Cluster.REJECTED: 3.0}, (c['ratio'], c['clusters'])
        assert c['rejected'] == counts(probe=3) and c['baseline_share'] == 0.0, c['rejected']
        _, per_case, _ = backend([path])
        assert per_case['2']['flags'] == [Flag.PROCESSES, Flag.UNCONVERGED], per_case['2']['flags']
        # nor does a round's baseline mean overflow on finite timings: 1.3e308 and 1.7e308 ns programs over 9e307 ns
        # baselines net 4e307 and 8e307, a ratio of 2
        def huge(program):
            return ((program, 0.0, 0), (9e307, 0.0, 0), (9e307, 0.0, 0))
        write(path, [g_row(2, k, 180000, [huge(1.3e308)] * 2 + [huge(1.7e308)] * 2 + [occurrence(5000.0)]) for k in range(20)],
              clean=clean_rows(2, units=lambda k: ((9e307, 0.0, 0), (9e307, 0.0, 0), (300.0, 0.0, 0))))
        c = process(path)[1]['2']
        assert abs(c['ratio'] - 2) < 1e-9 and c['accepted'] == 20 and c['clean'] == frozenset(), (c['ratio'], c['accepted'])
        # nor does a round's mean of its two occurrences: 1.2e308 and 1.7e308 ns programs over 7e307 ns baselines net
        # 5e307 and 1e308, whose occurrence pairs sum past the largest float, a ratio of 2
        def huger(program):
            return ((program, 0.0, 0), (7e307, 0.0, 0), (7e307, 0.0, 0))
        write(path, [g_row(2, k, 180000, [huger(1.2e308)] * 2 + [huger(1.7e308)] * 2 + [occurrence(5000.0)]) for k in range(20)],
              clean=clean_rows(2, units=lambda k: ((7e307, 0.0, 0), (7e307, 0.0, 0), (300.0, 0.0, 0))))
        c = process(path)[1]['2']
        assert abs(c['ratio'] - 2) < 1e-9 and c['accepted'] == 20 and c['clean'] == frozenset(), (c['ratio'], c['accepted'])
        # a median of subnormal ratios stays positive: 20 rounds at a ratio of 5e-324 price without error
        tiny = ((2e-300, 0.0, 0), (1e-300, 0.0, 0), (1e-300, 0.0, 0))
        write(path, [g_row(2, k, 180000, [occurrence(2e23)] * 2 + [tiny] * 2 + [occurrence(5000.0)]) for k in range(20)],
              clean=clean_rows(2, units=lambda k: ((300.0, 0.0, 0), (1e-300, 0.0, 0), (300.0, 0.0, 0))))
        c = process(path)[1]['2']
        assert c['ratio'] == 5e-324 and c['accepted'] == 20 and c['clean'] == frozenset(), (c['ratio'], c['accepted'], c['clean'])
        # a collection a row counted outside its batches excludes the whole row: with 8 of 15 rows so, the 7 left fall
        # below the quorum and the cluster is unverified; with 7 so, the 8 left verify it
        rows = [g_row(2, k, 180000, [occurrence(30000.0)] * 2 + [occurrence(60000.0)] * 2 + [occurrence(5000.0)])
                for k in range(20)]
        for uncounted, reasons in ((8, {CleanReason.UNVERIFIED}), (7, set())):
            write(path, rows, clean=''.join(b_row(2, k, ((300.0, 0.0, 0),) * 3, between=1 if k < uncounted else 0)
                                            for k in range(CLEAN_BATCHES)))
            c = process(path)[1]['2']
            assert c['clean'] == reasons and c['accepted'] == 20, (uncounted, c['clean'], c['accepted'])
        # clean batches that collected never set the level: with 7 of 15 at 2000 ns, the 8 collection-free ones (a
        # quorum) reject the 12 rounds whose case baselines are shifted by 2000 ns (past 5% of 30000); with 8, the
        # case's cluster cannot be verified: its rounds are judged against their own level and the case is flagged
        rows = [g_row(2, k, 180000, [occurrence(30000.0)] * 2 + [occurrence(30000.0, base=2300.0) if k < 12 else
                                                                 occurrence(30000.0)] * 2 + [occurrence(5000.0)])
                for k in range(20)]
        for collected, rejected, reasons in ((7, counts(baseline=12), set()),
                                             (CLEAN_BATCHES - CLEAN_QUORUM + 1, counts(), {CleanReason.UNVERIFIED})):
            write(path, rows, clean=clean_rows(2, units=lambda k: ((300.0, 0.0, 0), (2000.0, 0.0, 1) if k < collected else
                                                                   (300.0, 0.0, 0), (300.0, 0.0, 0))))
            c = process(path)[1]['2']
            assert c['ratio'] == 1.0 and c['rejected'] == rejected, f'{collected} collected: {c["ratio"]}, {c["rejected"]}'
            assert c['clean'] == reasons, f'{collected} collected: {c["clean"]}'
        # a round whose probes migrated never sets a price, however coherent: 15 accepted at 2, 3 migrated at 6
        rows = shaped([(180000, 2)] * 15 + [(180000, 6)] * 3)
        def migrated(row):
            f = row.split('\t')
            f[4] = str(float(f[5]) * 1.5)
            return '\t'.join(f)
        rows = [r if k < 15 else migrated(r) for k, r in enumerate(rows)]
        write(path, rows)
        c = process(path)[1]['2']
        assert abs(c['ratio'] - 2) < 0.05 and Cluster.REJECTED not in c['clusters'], f'priced {c["ratio"]} {c["clusters"]}'
        assert c['rejected'] == counts(migration=3), c['rejected']
        # a collection between batches rejects its round too (protocol gross 2 counts the whole round)
        write(path, shaped([(180000, 2)] * 20, between=lambda k: 1 if k < 2 else 0))
        c = process(path)[1]['2']
        assert c['rejected'] == counts(collection=2) and c['collection_share'] == 0.1, (c['rejected'], c['collection_share'])
        # a protocol gross 1 file (no round count) is read, its collections between batches unknown
        with open(path, 'w') as f:
            f.write(header(20, protocol=Protocol.GROSS_1) + 'C\t2\tcase\tg\t6000\t1\t512\n' + ''.join(
                g_row(2, k, 180000, [occurrence(30000.0)] * 2 + [occurrence(60000.0)] * 2 + [occurrence(5000.0)],
                      protocol=Protocol.GROSS_1) for k in range(20)))
        c = process(path)[1]['2']
        assert abs(c['ratio'] - 2) < 1e-9 and c['accepted'] == 20, (c['ratio'], c['accepted'])
        # an earlier protocol is analysed only when admitted, and its cases are flagged with it
        os.mkdir(f'{d}/legacy')
        with open(path) as f, open(f'{d}/legacy/jvm-1.tsv', 'w') as g:
            g.write('# configuration selftest\n' + f.read())
        try:
            analyse(f'{d}/legacy')
        except Unadmitted as error:
            assert error == Unadmitted(f'{d}/legacy/jvm-1.tsv', Protocol.GROSS_1), repr(error)
        else:
            raise AssertionError('expected an unadmitted protocol')
        results = analyse(f'{d}/legacy', (Protocol.GROSS_1,))[2]
        assert results['2']['jvm']['flags'] == [Flag.PROCESSES, Flag.GROSS_1], results['2']['jvm']['flags']
        # a directory whose name a glob would read as a pattern is read as itself: `legacy[2]`, not `legacy2`
        os.mkdir(f'{d}/legacy[2]')
        os.mkdir(f'{d}/legacy2')
        with open(path) as f, open(f'{d}/legacy[2]/jvm-1.tsv', 'w') as g:
            g.write('# configuration selftest\n' + f.read())
        assert analyse(f'{d}/legacy[2]', (Protocol.GROSS_1,))[2] == results
        assert analyse(f'{d}/legacy2', (Protocol.GROSS_1,))[2] == {}
        # a collection outside the case's program batches rejects its round (here in the anchor's program)
        write(path, shaped([(180000, 2)] * 40, anchor_gc=lambda k: (1, 0, 0) if k % 10 == 0 else (0, 0, 0)))
        c = process(path)[1]['2']
        assert c['rejected'] == counts(collection=4) and c['collection_share'] == 0.1, (c['rejected'], c['collection_share'])
        _, per_case, _ = backend([path])
        assert per_case['2']['flags'] == [Flag.PROCESSES, Flag.COLLECTIONS, Flag.UNCONVERGED], per_case['2']['flags']
        # when every round's first baseline carries the work, no round is accepted: flagged, no price, not dropped
        write(path, shaped([(180000, 2)] * 20, first_baseline=lambda k: 70000.0))
        c = process(path)[1]['2']
        assert c['ratio'] is None and c['rejected'] == counts(baseline=20), f'all rejected: {c}'
        _, per_case, _ = backend([path])
        # a case no process prices fails every process's predicate (`conditions`), so it is unconverged as well
        assert per_case['2']['flags'] == [Flag.PROCESSES, Flag.NO_ACCEPTED, Flag.BASELINE, Flag.UNCONVERGED], \
            per_case['2']['flags']
        assert per_case['2']['ratio'] is None, 'no price without an accepted round'
        # rejected rounds cannot move the scale baselines are judged on: 9 migrated rounds with a tenfold case program
        # leave the 4 rounds whose case baselines differ by 4000 ns (over 5% of the kept rounds' 60300) rejected
        rows = shaped([(180000, 2)] * 8 + [(180000, 20)] * 9, first_baseline=lambda k: 4300.0 if 4 <= k < 8 else None)
        rows = [r if k < 8 else migrated(r) for k, r in enumerate(rows)]
        write(path, rows)
        c = process(path)[1]['2']
        assert c['rejected'] == counts(migration=9, baseline=4) and abs(c['ratio'] - 2) < 0.05, (c['rejected'], c['ratio'])
        # processes that name a case differently are never pooled
        write(path, shaped([(180000, 2)] * 3))
        other = f'{d}/jvm-3.tsv'
        with open(other, 'w') as f:
            f.write(header(3) + 'C\t2\tcase\tg\t6001\t1\t512\n' + clean_rows(2) + ''.join(shaped([(180000, 2)] * 3)))
        try:
            backend([path, other])
        except MixedCases as error:
            assert error == MixedCases(2, frozenset({('case', 'g', 6000), ('case', 'g', 6001)})), repr(error)
        else:
            raise AssertionError('expected mixed cases')

        def refused(body, expected, head=None, rounds=1, cases=1):
            with open(path, 'w') as f:
                f.write((header(rounds, cases) if head is None else head) + body)
            try:
                process(path)
            except AnalysisError as error:
                assert error == expected, f'{error!r} != {expected!r}'
                return error
            raise AssertionError(f'expected {expected!r}')

        case = 'C\t2\tcase\tg\t6000\t1\t512\n'
        good = [occurrence(30000.0)] * 5
        for i, occurrence_name in enumerate(OCCURRENCES):
            for j, batch in enumerate(BATCHES):
                for invalid in ('0', '-1', 'nan', 'inf', '-inf'):
                    occ = [list(map(list, o)) for o in good]
                    occ[i][j][0] = invalid
                    refused(case + g_row(2, 0, 100, occ), InvalidTiming(path, 8, (f'{occurrence_name}.{batch}',)))
                occ = [list(map(list, o)) for o in good]
                occ[i][j][1] = '-1'
                refused(case + g_row(2, 0, 100, occ), InvalidTiming(path, 8, (f'{occurrence_name}.{batch}.settle',)))
                occ[i][j][1] = '0'
                occ[i][j][2] = 'x'
                refused(case + g_row(2, 0, 100, occ), InvalidTiming(path, 8, (f'{occurrence_name}.{batch}.collections',)))
        occ = [list(map(list, o)) for o in good]
        occ[2][0][0] = 'x'
        error = refused(case + g_row(2, 0, 100, occ), InvalidTiming(path, 8, ('case1.program',)))
        assert isinstance(error.__cause__, ValueError), f'the conversion is retained: {error.__cause__!r}'
        for invalid in ('0', 'nan'):
            row = g_row(2, 0, 100, good).split('\t')
            row[4] = invalid
            refused(case + '\t'.join(row), InvalidTiming(path, 8, ('probe1',)))
        refused(case + g_row(2, 0, 100, good).rstrip('\n') + '\t1\n', MalformedRow(path, 8, G_FIELDS[PROTOCOL] + 1))
        refused(case + g_row(2, 0, 100, good, protocol=Protocol.GROSS_1), MalformedRow(path, 8, G_FIELDS[Protocol.GROSS_1]))
        refused(case + g_row(2, 0, 100, good).rstrip('\n')[:-1] + '\u00b2\n',
                InvalidTiming(path, 8, ('round.collections',)))
        occ = [list(map(list, o)) for o in good]
        occ[0][0][2] = 2
        refused(case + g_row(2, 0, 100, occ, between=-1), InvalidTiming(path, 8, ('round.collections',)))
        refused(case + case + g_row(2, 0, 100, good), Duplicate(path, 8, Declaration.CASE))
        refused('C\tfoo\tcase\tg\t6000\t1\t512\n', MalformedRow(path, 7, 7))
        refused(case + g_row(2, 0, 100, good), Duplicate(path, 7, Declaration.UNIT), head=header(1) + 'U\tanchor\t4\t512\n')
        refused(case + g_row(2, 0, 100, good), Duplicate(path, 3, Declaration.PROTOCOL),
                head=header(1).replace('# anchor', f'# protocol {PROTOCOL.value}\n# anchor'))
        refused(case + g_row(3, 0, 100, good), UnknownCase(path, 8, '3'))
        refused(case.replace('6000', 'x') + g_row(2, 0, 100, good), MalformedRow(path, 7, 7))
        refused(case.replace('\t512', '\t0') + g_row(2, 0, 100, good), MalformedRow(path, 7, 7))
        refused('', UnknownProtocol(path, 'gross 0'), head=header(1).replace(PROTOCOL.value, 'gross 0'))
        refused(case + g_row(2, 0, 100, good), UnknownProtocol(path, None), head=header(1).replace(f'# protocol {PROTOCOL.value}; selftest\n', ''))
        # a unit's row missing: in gross 4 the warm-up's row then comes before the units are sized; earlier, the unit
        refused(case + g_row(2, 0, 100, good), LateWarmUp(path, 5), head=header(1).replace('U\treference\t64\t512\n', ''))
        refused(case + clean_rows(2) + g_row(2, 0, 100, good), MissingUnit(path, Unit.REFERENCE),
                head=header(1, protocol=Protocol.GROSS_3).replace('U\treference\t64\t512\n', ''))
        refused(case + g_row(2, 0, 100, good), MalformedHeader(path, 3), head=header(1).replace('# anchor 6000', '# anchor x'))
        refused(case + g_row(2, 0, 100, good), MalformedHeader(path, 3), head=header(1).replace('# anchor 6000', '# anchor 0'))
        refused(case + g_row(2, 0, 100, good), MalformedHeader(path, 1), head=header(1).replace('1 rounds', 'some rounds'))
        refused(case + g_row(2, 0, 100, good), MalformedHeader(path, 0), head=header(1).replace('# anchor 6000; reference 1000\n', ''))
        # every declared case with exactly its declared rounds, in order: a case without rounds, a repeated round, a
        # missing one and an extra one are each refused, never priced from what is there
        refused(case, RoundCoverage(path, '2', 1, 0, None))
        refused(case + 'C\t3\tcase3\tg\t6000\t1\t512\n' + g_row(2, 0, 100, good), RoundCoverage(path, '3', 1, 0, None), cases=2)
        refused(case + g_row(2, 0, 100, good) * 3, RoundCoverage(path, '2', 3, 1, '0'), rounds=3)
        refused(case + g_row(2, 0, 100, good), RoundCoverage(path, '2', 2, 1, None), rounds=2)
        refused(case + g_row(2, 0, 100, good) + g_row(2, 1, 100, good), RoundCoverage(path, '2', 1, 1, '1'))
        refused(case, RoundCoverage(path, '2', 0, 0, None), rounds=0)
        refused(case + g_row(2, 0, 100, good), CaseCoverage(path, 2, 1), cases=2)
        # and exactly its clean batches, in order, before its first round (protocol gross 3), each a valid gross batch
        clean = ((300.0, 0.0, 0),) * 3
        cleaned, first = case + clean_rows(2, probe=100), 8 + CLEAN_BATCHES  # with its clean batches; its first round
        refused(case + g_row(2, 0, 100, good), CleanCoverage(path, '2', 0, None))
        refused(case + clean_rows(2)[:-len(b_row(2, CLEAN_BATCHES - 1, clean))] + g_row(2, 0, 100, good),
                CleanCoverage(path, '2', CLEAN_BATCHES - 1, None))
        refused(case + b_row(2, 0, clean) + g_row(2, 0, 100, good) + b_row(2, 1, clean), CleanCoverage(path, '2', 1, '1'))
        refused(cleaned + b_row(2, CLEAN_BATCHES, clean) + g_row(2, 0, 100, good),
                CleanCoverage(path, '2', CLEAN_BATCHES, str(CLEAN_BATCHES)))
        refused(case + b_row(2, 1, clean), CleanCoverage(path, '2', 0, '1'))
        refused(case + b_row(2, 0, clean) * 2, CleanCoverage(path, '2', 1, '0'))
        refused(case + b_row(3, 0, clean), UnknownCase(path, 8, '3'))
        refused(case + b_row(2, 0, clean).rstrip('\n') + '\t1\n', MalformedRow(path, 8, B_FIELDS + 1))
        refused(case + 'B\t2\n', MalformedRow(path, 8, 2))
        refused(case + b_row(2, 0, clean), MalformedRow(path, 7, B_FIELDS), head=header(1, protocol=Protocol.GROSS_2))
        for i, unit in enumerate(Unit):
            for column, invalid, suffix in ((0, '0', ''), (0, 'nan', ''), (1, '-1', '.settle'), (2, 'x', '.collections')):
                batches = [list(b) for b in clean]
                batches[i][column] = invalid
                refused(case + b_row(2, 0, batches), InvalidTiming(path, 8, (f'baseline.{unit.value}{suffix}',)))
        for invalid in ('0', '-1', 'inf'):
            refused(case + b_row(2, 0, clean, probe=invalid), InvalidTiming(path, 8, ('baseline.probe',)))
        # a row's collections are at least those of its batches
        counted = ((300.0, 0.0, 2), (300.0, 0.0, 0), (300.0, 0.0, 0))
        for total in ('1', 'x', '-1'):
            row = b_row(2, 0, counted).rstrip('\n').split('\t')
            row[-1] = total
            refused(case + '\t'.join(row) + '\n', InvalidTiming(path, 8, ('row.collections',)))
        # finite fields whose clean cost overflows: 1e308 + 1e308 / 1 over the case's one baseline evaluation
        huge_clean = clean_rows(2, units=lambda k: ((300.0, 0.0, 0), (1e308, 1e308, 0) if k == 3 else (300.0, 0.0, 0),
                                                    (300.0, 0.0, 0)), probe=100)
        refused(case.replace('\t512\n', '\t1\n') + huge_clean + g_row(2, 0, 100, good), NonfiniteCost(path, 11))
        # a round's probe time that overflows is refused, never classified, in every protocol
        refused(cleaned + g_row(2, 0, 1e308, good), NonfiniteCost(path, first))
        refused(case + g_row(2, 0, 1e308, good, protocol=Protocol.GROSS_2), NonfiniteCost(path, 7),
                head=header(1, protocol=Protocol.GROSS_2))
        # baselines that agree with each other but exceed the program: an accepted round costing nothing fails
        cheap = [occurrence(30000.0)] * 4 + [((100.0, 0.0, 0), (300.0, 0.0, 0), (300.0, 0.0, 0))]
        refused(cleaned + ''.join(g_row(2, k, 100, cheap) for k in range(3)), NonpositiveCost(path, first, ('reference',)),
                rounds=3)
        refused(cleaned + ''.join(g_row(2, k, 100, [occurrence(30000.0)] * 2 + [occurrence(-100.0)] * 2 + [occurrence(5000.0)])
                                  for k in range(3)), NonpositiveCost(path, first, ('case1', 'case2')), rounds=3)
        huge = [occurrence(30000.0)] * 2 + [occurrence(1e308, settle=1e308)] * 2 + [occurrence(5000.0)]
        refused(cleaned + g_row(2, 0, 100, huge), NonfiniteCost(path, first))
        refused(case + g_row(2, 0, 100, good).replace('\tAXA\t', '\tAXB\t'), MalformedRow(path, 8, G_FIELDS[PROTOCOL]))
        occ = [list(map(list, o)) for o in good]
        occ[0][0][0] = '1' * 33
        refused(case + g_row(2, 0, 100, occ), InvalidTiming(path, 8, ('anchor1.program',)))
        refused(case + g_row(2, 0, 100, good), MalformedHeader(path, 1), head=header(1).replace('JVM selftest', 'selftest'))
        # the warm-up's `W` row (gross 4): exactly one, after both units, before the first case; read exactly
        body = cleaned + g_row(2, 0, 100, good)
        w_row = 'W\tsettled\t16384\t21000000000\t180000.0\n'
        assert header(1).endswith('U\treference\t64\t512\n' + w_row)
        no_w = header(1).replace(w_row, '')
        # every row the harnesses can print is read exactly: settled after the floor, by the cap; capped at or after it
        for row, expected in ((w_row, WarmUp(Settling.SETTLED, 16384, 21 * 10 ** 9, 180000)),
                              ('W\tsettled\t16384\t120000000000\t180000.0\n',
                               WarmUp(Settling.SETTLED, 16384, WARM_UP_CAP, 180000)),
                              # the least time its probes allow: 2 of its last windows' 512 at or above its level,
                              # and 2 of the 4 before's at or above theirs, within 1% of it
                              ('W\tsettled\t16384\t2048\t1.0\n', WarmUp(Settling.SETTLED, 16384, 2048, 1)),
                              ('W\tsettled\t16384\t411648\t202.0\n', WarmUp(Settling.SETTLED, 16384, 411648, 202)),
                              # and with the windows its failed checks need: one more after 23, two after 24 (the
                              # bound's least, by which windows are positive: it does not judge their levels)
                              ('W\tsettled\t22528\t2048\t1.0\n', WarmUp(Settling.SETTLED, 22528, 2048, 1)),
                              ('W\tsettled\t23552\t2560\t1.0\n', WarmUp(Settling.SETTLED, 23552, 2560, 1)),
                              ('W\tsettled\t24576\t3072\t1.0\n', WarmUp(Settling.SETTLED, 24576, 3072, 1)),
                              # a window short of the cap before its last
                              ('W\tcapped\t3072\t250000000000\t234374999.0\n',
                               WarmUp(Settling.CAPPED, 3072, 250000000000, 234374999)),
                              ('W\tcapped\t122880\t120000000001\t181000.0\n',
                               WarmUp(Settling.CAPPED, 122880, WARM_UP_CAP + 1, 181000)),
                              ('W\tcapped\t1024\t120000000000\t181000.0\n',
                               WarmUp(Settling.CAPPED, 1024, WARM_UP_CAP, 181000)),
                              # a Long's most nanoseconds
                              ('W\tcapped\t1024\t9223372036854775807\t1.0\n',
                               WarmUp(Settling.CAPPED, 1024, 2 ** 63 - 1, 1)),
                              # 2^53 itself, and 512 probes of it
                              ('W\tcapped\t1024\t4611686018427387904\t9007199254740992.0\n',
                               WarmUp(Settling.CAPPED, 1024, 2 ** 62, 2 ** 53)),
                              # one level below those, and 512 ns more than 1024 times its level
                              ('W\tcapped\t17408\t250000000000\t234374998.0\n',
                               WarmUp(Settling.CAPPED, 17408, 250000000000, 234374998)),
                              ('W\tcapped\t17408\t120000000512\t117187500.0\n',
                               WarmUp(Settling.CAPPED, 17408, 120000000512, 117187500))):
            with open(path, 'w') as f:
                f.write(no_w + row + body)
            assert load(path).warm_up == expected, (row, load(path).warm_up)
            assert isinstance(load(path).warm_up.level, int), row
        # and none they cannot: a partial window, a settling before the floor or after the cap, a cap before its time
        for row, fault in (('W\tsettled\t16000\t21000000000\t180000.0\n', WarmUpFault.PARTIAL_WINDOW),
                           ('W\tcapped\t123000\t120000000001\t181000.0\n', WarmUpFault.PARTIAL_WINDOW),
                           ('W\tsettled\t15360\t21000000000\t180000.0\n', WarmUpFault.BEFORE_FLOOR),
                           ('W\tsettled\t1024\t21000000000\t180000.0\n', WarmUpFault.BEFORE_FLOOR),
                           ('W\tsettled\t16384\t120000000001\t180000.0\n', WarmUpFault.AFTER_CAP),
                           ('W\tcapped\t122880\t119999999999\t181000.0\n', WarmUpFault.BEFORE_CAP),
                           ('W\tcapped\t1048576\t1\t181000.0\n', WarmUpFault.BEFORE_CAP),
                           ('W\tsettled\t1048576\t1\t1.5\n', WarmUpFault.FRACTIONAL_LEVEL),
                           ('W\tsettled\t16384\t21000000000\t180000.5\n', WarmUpFault.FRACTIONAL_LEVEL),
                           ('W\tsettled\t1048576\t1023\t1.0\n', WarmUpFault.TOO_FAST),
                           ('W\tsettled\t16384\t2047\t1.0\n', WarmUpFault.TOO_FAST),
                           ('W\tsettled\t16384\t411647\t202.0\n', WarmUpFault.TOO_FAST),
                           ('W\tsettled\t16384\t21000000000\t0.5\n', WarmUpFault.FRACTIONAL_LEVEL),
                           # a settling after 23 windows failed its check after 16, whose 8 windows share one with
                           # the last 8: one more of them had a positive level, 512 probes of at least 1 ns; after 24,
                           # two more
                           ('W\tsettled\t23552\t2048\t1.0\n', WarmUpFault.TOO_FAST),
                           ('W\tsettled\t23552\t2559\t1.0\n', WarmUpFault.TOO_FAST),
                           ('W\tsettled\t24576\t2048\t1.0\n', WarmUpFault.TOO_FAST),
                           ('W\tsettled\t24576\t3071\t1.0\n', WarmUpFault.TOO_FAST),
                           # a cap after one window of 120 s probes: half its probes at or above the level
                           ('W\tcapped\t1024\t120000000000\t234375001.0\n', WarmUpFault.TOO_FAST),
                           # 2 of its 3 windows' levels at or above its own: the first of those alone took 120 s
                           ('W\tcapped\t3072\t250000000000\t234375000.0\n', WarmUpFault.LATE_CAP),
                           # after 17 windows its check after 16 failed: with its last window at its level, another
                           # of its last 4 is too, and one more window of a half of that check's is positive
                           ('W\tcapped\t17408\t250000000000\t234374999.0\n', WarmUpFault.LATE_CAP),
                           # in only 1024 times its level, its last window is not positive: its two windows at the
                           # level both precede it, 120 s
                           ('W\tcapped\t17408\t120000000000\t117187500.0\n', WarmUpFault.LATE_CAP)):
            refused(body, ImpossibleWarmUp(path, 6, fault), head=no_w + row)
        assert [f.value for f in WarmUpFault] == ['partial-window', 'fractional-level', 'before-floor', 'after-cap',
                                                  'before-cap', 'too-fast', 'late-cap']
        assert [warm_up_capped_before(w * WARM_UP_WINDOW, 3, WARM_UP_CAP) for w in (1, 2, 3, 4, 16)] == \
            [0, 0, 1536, 1536, 1536]
        assert [warm_up_floor_nanos(Settling.CAPPED, w * WARM_UP_WINDOW, 3) for w in (1, 2, 3, 4, 16)] == \
            [1536, 1536, 3072, 3072, 3072]
        # a settled level's windows before: ceil(100 * level / 101), exactly
        assert [warm_up_floor_nanos(Settling.SETTLED, 16 * WARM_UP_WINDOW, x) for x in (1, 3, 101, 202, 203)] == \
            [1024 * (1 + 1), 1024 * (3 + 3), 1024 * (101 + 100), 1024 * (202 + 200), 1024 * (203 + 201)]
        # its level only as the harnesses print it: a whole number with one decimal, positive, without a leading zero
        for level in ('1e5', '.5', '180000', '180000.00', '0180000.0', '+180000.0', '-1.0', '0.0', '1.0000000000000001',
                      '180000.0 ', '１80000.0', 'inf', 'nan', '0', ''):
            refused(body, InvalidTiming(path, 6, ('warm-up.level',)), head=no_w + f'W\tsettled\t16384\t21000000000\t{level}\n')
        # and its counts: positive decimal integers without a sign or a leading zero
        for steps, nanos in (('016384', '21000000000'), ('16384', '021000000000'), ('+16384', '21000000000'),
                             ('16384', '+21000000000'), ('0', '21000000000'), ('16384', '0'), ('16384', '-1'),
                             ('16384.0', '21000000000'), ('１6384', '21000000000')):
            refused(body, MalformedRow(path, 6, 5), head=no_w + f'W\tsettled\t{steps}\t{nanos}\t180000.0\n')
        # the fewest windows of positive level a warm-up's failed checks and its end need, against a second count of
        # them, by the windows' positive-or-not alone (their last 8 as a tuple), each count from scratch
        def fewest(settling, windows):
            best = {(): 0}
            for w in range(windows):
                step = {}
                for state, count in best.items():
                    for bit in (0, 1):
                        tail = (state + (bit,))[-8:]
                        if w + 1 < windows and w + 1 >= WARM_UP_FLOOR and sum(tail[:4]) < 2 and sum(tail[4:]) < 2:
                            continue  # the check after window w + 1 passed: it would have settled there
                        step[tail] = min(step.get(tail, count + bit), count + bit)
                best = step
            last = min(4, windows)
            out = {}
            for t, c in best.items():
                if (sum(t[-4:]) >= 2 and sum(t[-8:-4]) >= 2 if settling == Settling.SETTLED
                        else sum(t[-last:]) >= last - last // 2):
                    out[t[-1]] = min(out.get(t[-1], c), c)
            return dict(sorted(out.items()))
        for settling in Settling:
            for windows in range(WARM_UP_FLOOR if settling == Settling.SETTLED else 1, 64):
                assert warm_up_positive(settling, windows) == fewest(settling, windows), (settling, windows)
        assert warm_up_prefixes()[1:] == (46, 14, 5), warm_up_prefixes()[1:]
        assert [min(warm_up_positive(Settling.SETTLED, w).values()) - 4 for w in (16, 22, 23, 24, 27, 31, 46, 60, 74)] \
            == [0, 0, 1, 2, 3, 4, 9, 14, 19]
        assert [warm_up_positive(Settling.CAPPED, w) for w in (1, 2, 17, 120)] == \
            [{1: 1}, {0: 1, 1: 1}, {0: 2, 1: 3}, {0: 39, 1: 39}]
        # past the repeat, 5 more a period, however many windows
        for settling in Settling:
            for windows in (46, 59, 60, 10 ** 6, 10 ** 15 + 3):
                assert warm_up_positive(settling, windows + 14 * 10 ** 9) == \
                    {k: v + 5 * 10 ** 9 for k, v in warm_up_positive(settling, windows).items()}, (settling, windows)
        assert warm_up_floor_nanos(Settling.SETTLED, 23 * WARM_UP_WINDOW, 1) == 2560
        assert warm_up_floor_nanos(Settling.CAPPED, 120 * WARM_UP_WINDOW, 181000) == 2 * 512 * 181000 + 37 * 512
        assert warm_up_capped_before(120 * WARM_UP_WINDOW, 181000, WARM_UP_CAP) == 512 * 181000 + 37 * 512
        # each way its last window can be, in all and before it; before, only the ways its nanoseconds allow
        assert warm_up_candidates(Settling.CAPPED, 17 * WARM_UP_WINDOW, 117187500) == \
            [(120000000000, 120000000000), (120000000512, 60000000512)]
        assert [warm_up_capped_before(17 * WARM_UP_WINDOW, 117187500, n) for n in (119999999999, WARM_UP_CAP,
                                                                                    WARM_UP_CAP + 512)] == \
            [None, WARM_UP_CAP, 60000000512]
        # before the first case and after both units, once
        refused(body, LateWarmUp(path, 6), head=no_w)
        refused(body.replace('\nG\t', '\n' + w_row + 'G\t', 1), LateWarmUp(path, 6), head=no_w)
        refused(body, Duplicate(path, 7, Declaration.WARM_UP), head=header(1) + w_row)
        refused(body, LateWarmUp(path, 5), head=no_w.replace('U\treference\t64\t512\n', w_row + 'U\treference\t64\t512\n'))
        refused('', MissingWarmUp(path), head=no_w.replace('1 cases', '0 cases'), rounds=1, cases=0)
        for row, expected in (('W\tsettling\t16384\t21000000000\t180000.0\n', MalformedRow(path, 6, 5)),
                              ('W\tsettled\t16384\t21000000000\n', MalformedRow(path, 6, 4)),
                              ('W\tsettled\t0\t21000000000\t180000.0\n', MalformedRow(path, 6, 5)),
                              ('W\tsettled\t16384\t0\t180000.0\n', MalformedRow(path, 6, 5)),
                              ('W\tsettled\t16384\t-1\t180000.0\n', MalformedRow(path, 6, 5)),
                              # past a Long: its nanoseconds or its steps
                              ('W\tcapped\t1024\t9223372036854775808\t1.0\n', MalformedRow(path, 6, 5)),
                              ('W\tcapped\t9223372036854775808\t120000000000\t1.0\n', MalformedRow(path, 6, 5)),
                              ('W\tsettled\t16384\t21000000000\t0\n', InvalidTiming(path, 6, ('warm-up.level',))),
                              ('W\tsettled\t16384\t21000000000\tnan\n', InvalidTiming(path, 6, ('warm-up.level',))),
                              # above 2^53, a level no binary64 holds and one that both harnesses no longer print alike
                              ('W\tcapped\t1024\t4611686018427388416\t9007199254740993.0\n',
                               InvalidTiming(path, 6, ('warm-up.level',))),
                              ('W\tcapped\t1024\t4611686018427388416\t9007199254740992.1\n',
                               InvalidTiming(path, 6, ('warm-up.level',))),
                              ('W\tcapped\t1024\t4611686018427389440\t9007199254740994.0\n',
                               InvalidTiming(path, 6, ('warm-up.level',)))):
            refused(body, expected, head=no_w + row)
        # an earlier protocol has no warm-up: a `W` row there is no row of its
        refused(body, MalformedRow(path, 6, 5), head=header(1, protocol=Protocol.GROSS_3) + w_row)
        # a capped warm-up leaves the process's prices as they are, and every case unconverged and flagged: the same
        # rounds, only the `W` row changed; rounds without jitter, so both price it at exactly 2
        write(path, shaped([(180000, 2)] * 20, jitter=0))
        settled_c = process(path)[1]['2']
        assert conditions(settled_c) == [] and backend([path])[1]['2']['flags'] == [Flag.PROCESSES]
        assert settled_c['ratio'] == 2.0 and backend([path])[1]['2']['ratio'] == 2.0, settled_c['ratio']
        with open(path) as f:
            settled_text = f.read()
        capped_text = settled_text.replace(f'W\tsettled\t{WARM_UP_ROW[Settling.SETTLED]}\n',
                                           f'W\tcapped\t{WARM_UP_ROW[Settling.CAPPED]}\n')
        assert capped_text.count(f'W\tcapped\t{WARM_UP_ROW[Settling.CAPPED]}\n') == 1, capped_text
        assert capped_text.replace('W\tcapped', 'W\tsettled').replace(WARM_UP_ROW[Settling.CAPPED],
                                                                     WARM_UP_ROW[Settling.SETTLED]) == settled_text
        with open(path, 'w') as f:
            f.write(capped_text)
        c = process(path)[1]['2']
        assert (c['ratio'], c['accepted'], c['rejected'], c['half'], c['cross']) == \
            (settled_c['ratio'], settled_c['accepted'], settled_c['rejected'], settled_c['half'], settled_c['cross']), c
        assert c['accepted'] == 20 and c['ratio'] == 2.0, (c['accepted'], c['ratio'])
        assert conditions(c) == [Condition.WARM_UP] and c['warm_up'] == WarmUp(Settling.CAPPED, 122880, WARM_UP_CAP + 1,
                                                                              181000), (conditions(c), c['warm_up'])
        capped_case = backend([path])[1]['2']
        assert capped_case['flags'] == [Flag.PROCESSES, Flag.WARM_UP, Flag.UNCONVERGED], capped_case['flags']
        assert capped_case['ratio'] == 2.0, capped_case['ratio']
        # one priced process and one no round of which is accepted: priced by the one, unconverged by the other
        os.makedirs(f'{d}/mixed')
        with open(f'{d}/mixed/jvm-1.tsv', 'w') as f:
            f.write(settled_text)
        write(f'{d}/mixed/jvm-2.tsv', shaped([(180000, 2)] * 20, first_baseline=lambda k: 70000.0))
        mixed = backend([f'{d}/mixed/jvm-1.tsv', f'{d}/mixed/jvm-2.tsv'])[1]['2']
        assert conditions(process(f'{d}/mixed/jvm-2.tsv')[1]['2']) == [Condition.NO_ACCEPTED, Condition.BASELINE]
        assert mixed['flags'] == [Flag.PROCESSES, Flag.NO_ACCEPTED, Flag.BASELINE, Flag.UNCONVERGED], mixed['flags']
        assert (mixed['ratio'], mixed['procs'], mixed['priced']) == (settled_c['ratio'], 2, 1), mixed
        # gross 3, the protocol before the warm-up, is read only when admitted, and its cases flagged with it
        os.makedirs(f'{d}/gross3')
        write(f'{d}/gross3/jvm-1.tsv', shaped([(180000, 2)] * 20), protocol=Protocol.GROSS_3)
        with open(f'{d}/gross3/jvm-1.tsv') as f:
            gross3 = '# configuration selftest\n' + f.read()
        with open(f'{d}/gross3/jvm-1.tsv', 'w') as f:
            f.write(gross3)
        assert load(f'{d}/gross3/jvm-1.tsv').warm_up is None
        try:
            analyse(f'{d}/gross3')
        except Unadmitted as error:
            assert error == Unadmitted(f'{d}/gross3/jvm-1.tsv', Protocol.GROSS_3), repr(error)
        else:
            raise AssertionError('expected gross 3 unadmitted')
        assert analyse(f'{d}/gross3', (Protocol.GROSS_3,))[2]['2']['jvm']['flags'] == [Flag.PROCESSES, Flag.GROSS_3]
        assert admissions(['--gross-3', '--gross-1', 'x']) == ((Protocol.GROSS_3, Protocol.GROSS_1), ['x'])
        negative = [occurrence(30000.0)] * 4 + [occurrence(5000.0)]
        rows = ''.join(g_row(2, k, 100, negative) for k in range(5))
        rows += g_row(2, 5, 100, [occurrence(30000.0)] * 4 + [((250.0, 0.0, 0), (300.0, 0.0, 0), (300.0, 0.0, 0))])
        refused(cleaned + rows, NonpositiveCost(path, first + 5, ('reference',)), rounds=6)
        # JVM files must name one configuration, as each one's load read it
        for named, expected in ((['-Xms4g', '-Xms12g'], MixedConfigurations(frozenset({'-Xms4g', '-Xms12g'}))),
                                (['-Xms4g', None], MixedConfigurations(frozenset({'-Xms4g', None})))):
            try:
                configured(named)
            except MixedConfigurations as error:
                assert error == expected, repr(error)
            else:
                raise AssertionError(f'{named}: expected mixed configurations')
        assert configured(['-Xms4g', '-Xms4g']) == '-Xms4g'
        # a configuration line wherever load reads it, after the units and the warm-up included, is the file's, and
        # its results carry it, so nothing reads it again
        write(path, shaped([(180000, 2)] * 20, jitter=0))
        with open(path) as f:
            late = f.read().replace('C\t2\t', '# configuration -Xms4g\nC\t2\t', 1)
        assert late.index('# configuration') > late.index('\nW\t'), late[:400]
        with open(path, 'w') as f:
            f.write(late)
        assert load(path).configuration == '-Xms4g' and process(path)[3] == '-Xms4g', process(path)[3]
        # analyse loads each file once and prices it from that reading: one load, one pricing, no second reading
        os.mkdir(f'{d}/once')
        once = f'{d}/once/jvm-1.tsv'
        with open(once, 'w') as f:
            f.write(late)
        calls, real = [], dict(load=load, measured=measured, process=process)
        here = globals()
        here.update(load=lambda p: (calls.append(('load', p)), real['load'](p))[1],
                    measured=lambda raw: (calls.append(('measured', raw.path)), real['measured'](raw))[1],
                    process=lambda p: (calls.append(('process', p)), real['process'](p))[1])
        try:
            anchors, configs, results = analyse(f'{d}/once')
        finally:
            here.update(real)
        assert calls == [('load', once), ('measured', once)], calls
        assert configs == {'jvm': '-Xms4g'} and results['2']['jvm']['ratio'] is not None, (configs, results)
        # a bare or blank configuration line is refused where it stands, never read as a configuration named '', nor
        # passed over as a comment
        for k, spelling in enumerate(('# configuration ', '# configuration', '# configuration \t ')):
            os.mkdir(f'{d}/blank{k}')
            blank_text = late.replace('# configuration -Xms4g\n', spelling + '\n', 1)
            blank = f'{d}/blank{k}/jvm-1.tsv'
            with open(blank, 'w') as f:
                f.write(blank_text)
            at = blank_text.split('\n').index(spelling) + 1
            try:
                analyse(f'{d}/blank{k}')
            except MalformedHeader as error:
                assert error == MalformedHeader(blank, at), (spelling, repr(error))
            else:
                raise AssertionError(f'{spelling!r}: expected a blank configuration to be refused')
        # nor is a bare one before a named one read as a comment: the second is a duplicate's place, the first malformed
        os.mkdir(f'{d}/bare-first')
        bare_first = f'{d}/bare-first/jvm-1.tsv'
        with open(bare_first, 'w') as f:
            f.write('# configuration\n' + late)
        try:
            analyse(f'{d}/bare-first')
        except MalformedHeader as error:
            assert error == MalformedHeader(bare_first, 1), repr(error)
        else:
            raise AssertionError('expected a bare configuration line to be refused')
        # no process's rounds are held while the next file loads: two files, the first's Raw gone by the second load
        import weakref
        os.mkdir(f'{d}/two')
        for i in (1, 2):
            with open(f'{d}/two/jvm-{i}.tsv', 'w') as f:
                f.write(late)
        held, alive = [], []
        def tracked(p):
            alive.append([r() is not None for r in held])
            raw = real['load'](p)
            held.append(weakref.ref(raw))
            return raw
        here.update(load=tracked)
        try:
            analyse(f'{d}/two')
        finally:
            here.update(real)
        assert alive == [[], [False]], alive
    # one process's conditions of convergence: each failing one by itself, at its bound and past it, then all at once
    settled = WarmUp(Settling.SETTLED, 16384, 21 * 10 ** 9, 180000)
    priced = dict(ratio=2.0, half=CONVERGED, cross=CONVERGED, baseline_share=SHARE, collection_share=SHARE,
                  clean=frozenset(), warm_up=settled)
    assert conditions(priced) == []
    for key, condition in (('half', Condition.INTERVAL), ('cross', Condition.CROSS),
                           ('baseline_share', Condition.BASELINE), ('collection_share', Condition.COLLECTIONS)):
        assert conditions(dict(priced, **{key: 0.0500001})) == [condition], key
    assert conditions(dict(priced, half=float('inf'))) == [Condition.INTERVAL]
    assert conditions(dict(priced, clean=frozenset({CleanReason.UNVERIFIED}))) == [Condition.CLEAN_UNVERIFIED]
    assert conditions(dict(priced, clean=frozenset({CleanReason.ABOVE}))) == [Condition.CLEAN_ABOVE]
    # a capped warm-up fails its process's every case; an earlier protocol's file has no warm-up to judge
    capped = WarmUp(Settling.CAPPED, 122880, 120 * 10 ** 9, 181000)
    assert conditions(dict(priced, warm_up=capped)) == [Condition.WARM_UP]
    assert conditions(dict(priced, warm_up=None)) == []
    assert conditions(dict(priced, half=1.0, cross=1.0, baseline_share=1.0, collection_share=1.0,
                           clean=frozenset(CleanReason), warm_up=capped)) == [
        Condition.INTERVAL, Condition.CROSS, Condition.BASELINE, Condition.COLLECTIONS, Condition.CLEAN_ABOVE,
        Condition.CLEAN_UNVERIFIED, Condition.WARM_UP]
    # an unpriced process has no interval or cross-check to judge: its shares and clean levels still count
    unpriced_ = dict(priced, ratio=None, half=float('inf'), cross=float('inf'))
    assert conditions(unpriced_) == [Condition.NO_ACCEPTED]
    assert conditions(dict(unpriced_, baseline_share=0.5, clean=frozenset({CleanReason.UNVERIFIED}))) == [
        Condition.NO_ACCEPTED, Condition.BASELINE, Condition.CLEAN_UNVERIFIED]
    assert [c.value for c in Condition] == ['no-accepted', 'interval', 'cross', 'baseline', 'collections', 'clean-above',
                                            'clean-unverified', 'warm-up']
    assert [f.value for f in Flag] == ['procs', 'unconverged', 'spread', 'baseline', 'collections', 'no-accepted', 'clean',
                                       'warm-up', 'gross-1', 'gross-2', 'gross-3']
    print('selftest ok')


# the earlier protocols, admitted by name
OPTIONS = {'--gross-1': Protocol.GROSS_1, '--gross-2': Protocol.GROSS_2, '--gross-3': Protocol.GROSS_3}


def admissions(args):
    """The earlier protocols the leading options admit, and the arguments after them."""
    admitted = list(itertools.takewhile(lambda a: a in OPTIONS, args))
    return tuple(OPTIONS[a] for a in admitted), args[len(admitted):]


if __name__ == '__main__':
    if sys.argv[1:] == ['--selftest']:
        selftest()
    else:
        admitted, args = admissions(sys.argv[1:])
        if not args:
            sys.exit('usage: ratios.py [--gross-1] [--gross-2] [--gross-3] <dir> [regex] | ratios.py --selftest')
        try:
            main(args[0], args[1] if len(args) > 1 else '', admitted)
        except AnalysisError as error:
            sys.exit(f'refused: {error!r}')
