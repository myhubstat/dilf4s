#!/usr/bin/env python3
"""A calibration campaign's results across runner jobs (`gas-calibration.yml`): one directory per job, as job.sh
leaves it.

Prints six tables. `missing jobs`: planned jobs (from the plan, when given) without a directory, and directories
without a complete record, each with what is missing. `refused processes`: complete process files ratios.py refuses,
with the refusal; they are kept out of the measurements, which are flagged `refused`, and investigated. `jobs`: each
job's machine (CPU model, C library), check and process statuses, and the most CPU time stolen from its pinned CPU
during any process. `capacity`: whether each shape evaluated in each JVM heap, with its collections, recorded as a
capacity result and never as a timing. `measure`: per case (a deduplication shape's one case, named by the shape, or
each case of a suite, by its name), backend, heap and C library (whose allocator the Rust harness times), for all CPU
models together and for each alone, ratios.py over every complete process: the highest
process's gas and its 95% interval, the median over jobs of each job's median process with a bootstrap 95% interval
over jobs (processes on one VM are not independent samples), the spread across processes, within jobs (the median
over jobs with two or more processes) and between jobs (the spread of the job medians), the widest per-process
interval and cross-check, rejected rounds (migration/probe/baseline/collection), and ratios.py's flags. `excluded`:
the cases each measured shape and backend never times (shape.py's `EXCLUDED`), with why; no row of `measure` names one.

Every priced process must be protocol `gross 4`, which records the process's warm-up before its first case (its `W`
row), and whose clean baselines, recorded before a case's first round, set each unit's baseline level independently of
the rounds judged against it. `--gross-3` admits files of the protocol before the warm-up, `--gross-2` those of the one
that learns the baseline level from the rounds themselves, and `--gross-1` those of the one before that, which also
lacks the round's collection count (collections between batches); their rows are flagged `gross-3`, `gross-2` and
`gross-1`. A job's cases are today's plan's for its shape, whatever its protocol: a run of a shape whose cases have
changed since is not confirmed (`Unconfirmed.CASES`), and is read by the revision that planned it.

`--confirm <job directory>` applies the same confirmation to one job and exits 1 unless every planned process is
priced (job.sh's last step). A job whose group is `"pricing": "indicative"` instead lists its cases with no accepted
round as excused, and fails only for a process with no file or a refused one. It lists the cases its shape never times
on its backend (`EXCLUDED`) as excused too, each with its typed reason.

`--decisions` reads one or more runs, each a directory of job directories (named by its directory's name) with the
plan it ran, and prints the evidence a price is decided on, unrounded, one row per case of every confirmed process
file: the case's name and identity (a sha256 of its cases.tsv adjustment, program, baseline, data and work: analysis
keys on it, so a case edited between runs is never pooled with its earlier self), backend, heap, run, job, process
and CPU model, its gas (ratio x anchor), charge and their ratio, its widest interval half-width and cross-check, its
baseline, probe and collection shares, its accepted rounds, and each condition of ratios.py's convergence (`Condition`)
it fails in that process (a `fails <condition>` column each, 1 or 0; every column's name is its own). `gaps` reconciles every run against its plan: a planned job or process without a
confirmed file, a complete file it does not confirm, or a capacity job without its check's recorded outcome, and why
(`Gap`), is an error, and the command exits 1, unless an `--excuse <run>/<job>[/<process>]` covers it (a process by
its file's stem, `jvm-2`; an unreadable directory naming no planned job by its name); an excuse that covers nothing is
refused. `excluded` lists every planned measuring job's excluded cases, and `identities` a name with more than one
identity or an identity under more than one name. Run and job directories are paths, never patterns.

usage: campaign.py [--gross-1] [--gross-2] [--gross-3] <directory of job directories> [campaign.json]
       | campaign.py --confirm <job directory>
       | campaign.py --decisions [--gross-1] [--gross-2] [--gross-3] [--excuse <run>/<job>[/<process>]]...
                     <run directory> <campaign.json> [<run directory> <campaign.json>]...
       | campaign.py --selftest
"""
import csv
import dataclasses
import enum
import hashlib
import json
import math
import os
import re
import sys
import tempfile
from collections import defaultdict
from dataclasses import dataclass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # its sibling modules, also under python -I
import plan  # noqa: E402
import ratios  # noqa: E402
import shape as shapes  # noqa: E402


class Status(enum.Enum):
    """A command's outcome, from its exit status: the JVM exits 3 on an exhausted heap (ExitOnOutOfMemoryError);
    timeout(1) exits 124; 137 is a SIGKILL, from timeout's kill after its grace or from the kernel's out-of-memory
    killer alike."""
    OK = 'ok'
    HEAP_EXHAUSTED = 'heap-exhausted'
    TIMEOUT = 'timeout'
    KILLED = 'killed'
    FAILED = 'failed'

    @staticmethod
    def of(code):
        return {0: Status.OK, 3: Status.HEAP_EXHAUSTED, 124: Status.TIMEOUT, 137: Status.KILLED}.get(code, Status.FAILED)


class Unconfirmed(enum.Enum):
    """Why a process file is not priced although ratios.py reads it."""
    CHECK_FAILED = 'check-failed'
    NO_STATUS = 'no-status'
    EXIT = 'exit'
    UNPLANNED = 'unplanned'
    STEAL = 'steal'
    PROTOCOL = 'protocol'
    BACKEND = 'backend'
    ROUNDS = 'rounds'
    CASES = 'cases'
    OUTCOME = 'outcome'  # a case whose check printed another outcome than its shape expects of it
    CHARGE = 'charge'
    NAME = 'name'  # a process number not written canonically (`jvm-01.tsv`): an alias, never a process of its own
    CAPACITY = 'capacity'  # a process file in a capacity job, which times nothing


class Command(enum.Enum):
    """A status.tsv row: the backend's check, the exact-outcome validation of its rows, or a measuring process."""
    CHECK = 'check'
    EXACT = 'check-exact'
    PROCESS = 'process'


@dataclass(frozen=True)
class Label:
    command: Command
    process: int  # the process number, 0 for the check rows

    def render(self, backend):
        return {Command.CHECK: f'{backend.value}-check', Command.EXACT: 'check-exact',
                Command.PROCESS: f'{backend.value}-{self.process}'}[self.command]


CHECK, EXACT = Label(Command.CHECK, 0), Label(Command.EXACT, 0)


def label(job_name, backend, line, text):
    """A status.tsv label for this backend, typed, or a refusal of the record."""
    if text == Command.EXACT.value:
        return EXACT
    m = re.fullmatch(r'(jvm|rust)-(check|[1-9][0-9]{0,2})', text)
    if not m or m.group(1) != backend.value:
        raise MalformedRecord(job_name, 'status.tsv', line)
    return CHECK if m.group(2) == 'check' else Label(Command.PROCESS, int(m.group(2)))


class CampaignError(Exception):
    """A job directory, or a run or argument naming one, the analysis cannot read."""


@dataclass
class MissingRecord(CampaignError):
    job: str
    record: str


@dataclass
class MalformedRecord(CampaignError):
    job: str
    record: str
    line: int


@dataclass
class UnreadableListing(CampaignError):
    """A job directory whose entries cannot be listed, so its process files cannot all be found (its `OSError` is the
    cause): refused as a record is, though each file could be opened by name."""
    job: str


@dataclass
class UnreadableRecord(CampaignError):
    """A job record that exists but cannot be read as text (its `OSError` or `UnicodeDecodeError` is the cause)."""
    job: str
    record: str


@dataclass
class HeapMismatch(ratios.AnalysisError):
    """A JVM process file whose configuration names another heap than its job's."""
    path: str
    heap: int
    configuration: str


@dataclass
class UnreadableFile(ratios.AnalysisError):
    """A process file, or a record its confirmation reads, that cannot be read as text (its `OSError` or
    `UnicodeDecodeError` is the cause): refused, as any file its job does not vouch for."""
    path: str


@dataclass
class NotConfirmed(ratios.AnalysisError):
    """A process file its job does not vouch for: a failed check, a missing or nonzero exit, or other rounds or cases
    than the job planned."""
    path: str
    reason: Unconfirmed


def labelled(shape, backend):
    """The cases a job of a shape on `backend` times, as (index in its process files, name, row label): a deduplication
    shape's one case is labelled by the shape, a suite's or `rest`'s cases by their names."""
    names = shape.cases(backend)
    return [(str(i), name, shape.render() if isinstance(shape, shapes.Dedup) else name) for i, name in enumerate(names, start=2)]


@dataclass(frozen=True)
class Job:
    path: str
    id: str
    mode: plan.Mode
    backend: plan.Backend
    shape: object  # shapes.Dedup, shapes.Named or shapes.Remainder
    heap: int
    rounds: int
    processes: int
    pricing: plan.Pricing
    cpu: str
    libc: str
    statuses: dict  # Label -> (exit status, seconds)
    steal: float  # the largest share of the pinned CPU's time stolen during a process, or NaN
    snapshots: frozenset  # processes with both /proc/stat snapshots of the pinned CPU
    entries: tuple  # the names in its directory, listed once (`listing`), sorted


def read(job_dir, name):
    """A job record's text: a record that does not exist is `MissingRecord`, and one the system will not open or that
    is not UTF-8 `UnreadableRecord`, each with its cause; never a lookup that hides why it failed."""
    try:
        with open(os.path.join(job_dir, name), encoding='utf-8') as f:
            return f.read()
    except FileNotFoundError as error:
        raise MissingRecord(os.path.basename(job_dir), name) from error
    except (OSError, UnicodeDecodeError) as error:
        raise UnreadableRecord(os.path.basename(job_dir), name) from error


def statuses(job_dir, backend):
    out = {}
    name = os.path.basename(job_dir)
    lines = read(job_dir, 'status.tsv').splitlines()
    if lines[:1] != ['label\tstatus\tseconds']:
        raise MalformedRecord(name, 'status.tsv', 1)
    for n, line in enumerate(lines[1:], start=2):
        f = line.split('\t')
        if len(f) != 3 or not re.fullmatch(r'-?[0-9]{1,9}', f[1]) or not re.fullmatch(r'[0-9]{1,9}(\.[0-9]{1,9})?', f[2]):
            raise MalformedRecord(name, 'status.tsv', n)
        key = label(name, backend, n, f[0])
        if key in out:
            raise MalformedRecord(name, 'status.tsv', n)
        out[key] = (int(f[1]), float(f[2]))
    return out


def steal(job_dir, cpu_label):
    """The largest stolen share of the pinned CPU over any process (before-i to after-i)."""
    rows = {}
    name = os.path.basename(job_dir)
    lines = read(job_dir, 'stat.tsv').splitlines()
    if lines[:1] != ['label\tcpu\tuser\tnice\tsystem\tidle\tiowait\tirq\tsoftirq\tsteal']:
        raise MalformedRecord(name, 'stat.tsv', 1)
    for n, line in enumerate(lines[1:], start=2):
        f = line.split('\t')
        snapshot = re.fullmatch(r'(before|after)-([1-9][0-9]{0,2})', f[0])
        if len(f) != 10 or not snapshot or not all(re.fullmatch(r'[0-9]{1,19}', x) for x in f[2:]):
            raise MalformedRecord(name, 'stat.tsv', n)
        key = (snapshot.group(1) == 'after', int(snapshot.group(2)), f[1])
        if key in rows:
            raise MalformedRecord(name, 'stat.tsv', n)
        rows[key] = [int(x) for x in f[2:]]
    shares = []
    for (after_phase, process, cpu), before in rows.items():
        after = rows.get((True, process, cpu)) if not after_phase and cpu == cpu_label else None
        if after:
            delta = [b - a for a, b in zip(before, after)]
            total = sum(delta)
            if total > 0:
                shares.append(delta[7] / total)
    return (max(shares) if shares else float('nan'),
            frozenset(p for (after_phase, p, cpu) in rows if after_phase and cpu == cpu_label and (False, p, cpu) in rows))


PLANNED = ('mode', 'backend', 'rounds', 'processes', 'heap')


def recorded_pricing(spec):
    """A job.json's or a planned job's pricing: an earlier job.sh recorded none, and its jobs were all held to every
    price."""
    return plan.Pricing(spec.get('pricing', plan.Pricing.REQUIRED.value))


def recorded_shape(spec):
    """A job.json's shape: its token, or the deduplication fields an earlier job.sh recorded instead."""
    if 'shape' in spec:
        return shapes.parse(spec['shape'])
    count = spec['count']
    if not isinstance(count, int) or isinstance(count, bool):
        raise shapes.Malformed(str(count)[:64])
    return shapes.Dedup(plan.Kind(spec['kind']), shapes.checked(count), plan.Order(spec['order']),
                        plan.Operation(spec['op']))


@dataclass(frozen=True)
class Recorded:
    """A job directory's job.json, read and, with a plan, matched to its planned entry: the job it records."""
    id: str
    mode: plan.Mode
    backend: plan.Backend
    shape: object
    heap: int
    rounds: int
    processes: int
    pricing: plan.Pricing


def job(job_dir, planned=None):
    """A job directory's record; with a plan, its job.json must match its planned entry exactly."""
    return job_records(job_dir, recorded(job_dir, planned))


def recorded(job_dir, planned=None):
    """A job directory's job.json (`Recorded`); with a plan, it must match its planned entry exactly."""
    name = os.path.basename(job_dir)
    try:
        spec = json.loads(read(job_dir, 'job.json'))
        if not isinstance(spec, dict):
            raise MalformedRecord(name, 'job.json', 1)
        shape, pricing = recorded_shape(spec), recorded_pricing(spec)
        if planned is not None and (spec.get('id') not in planned or
                                    any(spec.get(k) != planned[spec['id']].get(k) for k in PLANNED) or
                                    pricing != recorded_pricing(planned[spec['id']]) or
                                    shape != shapes.parse(planned[spec['id']]['shape'])):
            raise MalformedRecord(name, 'job.json', 1)
        return Recorded(str(spec['id']), plan.Mode(spec['mode']), plan.Backend(spec['backend']), shape, int(spec['heap']),
                        int(spec['rounds']), int(spec['processes']), pricing)
    except (KeyError, ValueError, TypeError, AttributeError, shapes.ShapeError) as error:
        raise MalformedRecord(name, 'job.json', 1) from error


def job_records(job_dir, r):
    """The job a directory's job.json records (`r`, from `recorded`), with its other records."""
    pinned = re.search(r' cpu=(\d+)', read(job_dir, 'environment.txt'))
    if not pinned:
        raise MalformedRecord(os.path.basename(job_dir), 'environment.txt', 2)
    records = (read(job_dir, 'cpu-model').strip(), read(job_dir, 'libc').strip(), statuses(job_dir, r.backend),
               *steal(job_dir, f'cpu{pinned.group(1)}'))
    # its directory listed once, after its records: every command reads its process files from this listing
    return Job(job_dir, r.id, r.mode, r.backend, r.shape, r.heap, r.rounds, r.processes, r.pricing, *records,
               listing(job_dir))


def listing(job_dir):
    """The sorted names in a job's directory: one that cannot be listed is refused (`UnreadableListing`), never read as
    one without files."""
    try:
        with os.scandir(job_dir) as entries:
            return tuple(sorted(e.name for e in entries))
    except OSError as error:
        raise UnreadableListing(os.path.basename(job_dir)) from error


def collections(gc_log):
    """(full collections, their total pause in ms, young collections) in a -Xlog:gc file."""
    full = young = 0
    pause = 0.0
    if os.path.exists(gc_log):
        for line in open(gc_log):
            m = re.search(r'Pause (Full|Young).* ([\d.]+)ms$', line.rstrip())
            if m and m.group(1) == 'Full':
                full += 1
                pause += float(m.group(2))
            elif m:
                young += 1
    return full, pause, young


def median_interval(xs, confidence=0.95):
    """A distribution-free interval for the median of independent samples (here, job medians): the order statistics
    (x_k, x_n+1-k) with the largest k whose binomial coverage is at least `confidence`, with that coverage; None when
    even (min, max) covers less, as for fewer than 6 samples."""
    n = len(xs)
    best = None
    for k in range(1, n // 2 + 1):
        coverage = 1 - 2 * sum(math.comb(n, i) for i in range(k)) / 2 ** n
        if coverage >= confidence:
            best = (xs[k - 1], xs[n - k], coverage)
    return best


def line(fields):
    """One TSV line: each field rendered once, as its `cell`, then written as the csv module writes a tab-separated
    row, so a field holding a double quote is quoted (its quotes doubled) and a csv reader reads every cell back as
    rendered."""
    csv.writer(sys.stdout, delimiter='\t', lineterminator='\n').writerow([cell(x) for x in fields])


def table(name, header, rows):
    print(f'## {name}')
    line(header)
    for r in rows:
        line(r)
    print()




@dataclass(frozen=True)
class Checked:
    """A case as its job's check vouched for it: its identity and adjustment from `cases.tsv`, its charge and outcome from
    the check, and its line, from the same reading (hashed only once every check holds, `Measured.hashes`)."""
    case: shapes.Case
    adjust: int
    charge: int
    outcome: shapes.Outcome
    line: str


def case_line(line):
    """A `cases.tsv` line's identity and adjustment, or None. A job.sh before the seventh field wrote six, all evaluations."""
    f = line.split('\t')
    if len(f) == 6:
        f = f + [shapes.Work.EVALUATE.value]
    if len(f) != 7 or not re.fullmatch(r'-?[0-9]{1,19}', f[2]) or f[6] not in {w.value for w in shapes.Work}:
        return None
    return shapes.Case(f[0], f[1], shapes.Work(f[6])), int(f[2])


def check_rows(j):
    """The check's exact rows, one `Checked` per case of `cases.tsv` in order, each case with the outcome its row printed,
    or None unless the check exited 0 with exactly one row per case, in its order, each an outcome (`ok` or `false`; an
    evaluation's error is none a job vouches for), and every case line is well formed."""
    log, cases = os.path.join(j.path, f'{j.backend.value}-check.log'), os.path.join(j.path, 'cases.tsv')
    if j.statuses.get(CHECK, (1, 0))[0] != 0 or not os.path.exists(log) or not os.path.exists(cases):
        return None
    lines = shapes.read_lines(cases)
    named = [case_line(line) for line in lines]
    rows = [line.split('\t') for line in shapes.read_lines(log)]
    outcomes = {o.value: o for o in shapes.Outcome}
    if None in named or len(rows) != len(named) or any(
            len(f) != 3 or f[0] != c.name or f[2] not in outcomes or not re.fullmatch(r'-?[0-9]{1,19}', f[1])
            for f, (c, _) in zip(rows, named)):
        return None
    return [Checked(c, adjust, int(f[1]), outcomes[f[2]], line) for f, (c, adjust), line in zip(rows, named, lines)]


def reference_label(heap):
    """The configuration a JVM process at this heap names (GasRatios.Reference.Verified.label)."""
    return f'-Xms{heap}g -Xmx{heap}g -XX:+UseSerialGC -XX:+AlwaysPreTouch; Java 21; collectors Copy, MarkSweepCompact; 1 CPU'


@dataclass(frozen=True)
class Refused:
    """A process file `verdict` does not price, and why (a typed refusal)."""
    cause: Exception


@dataclass(frozen=True)
class Measured:
    """A process file `verdict` prices: its result as `ratios.process` returns it (its anchor, per case, protocol),
    from the one reading every check was made on, and the hash of each line of the cases file its job's check was
    confirmed against (`case_hash` of each `Checked.line`), in its order."""
    result: tuple
    hashes: tuple


def verdict(j, path, protocols=(ratios.PROTOCOL,)):
    """A process file's price (`Measured`), or why it has none (`Refused`), cheap checks first: its name, a planned
    process that exited 0 with both CPU snapshots, then the files its job vouches for it with (its check, backend,
    rounds, cases and checked charges), its JVM header's heap, and last ratios.py's statistics, of the same reading. A
    file it cannot read as text is refused (`UnreadableFile`, its cause kept)."""
    try:
        return vouched(j, path, protocols)
    except (OSError, UnicodeDecodeError) as error:
        failure = UnreadableFile(path)
        failure.__cause__ = error
        return Refused(failure)


def refusal(j, path, protocols=(ratios.PROTOCOL,)):
    """Why `verdict` does not price a process file, or None."""
    match verdict(j, path, protocols):
        case Refused(cause):
            return cause
        case Measured():
            return None


def vouched(j, path, protocols):
    named = process_file(path)
    if named is None or named[1] != str(int(named[1])):
        return Refused(NotConfirmed(path, Unconfirmed.NAME))
    owner, digits = named
    if j.mode == plan.Mode.CAPACITY:
        return Refused(NotConfirmed(path, Unconfirmed.CAPACITY))
    if owner != j.backend:
        return Refused(NotConfirmed(path, Unconfirmed.BACKEND))
    number = int(digits)
    process = Label(Command.PROCESS, number)
    if not 1 <= number <= j.processes:
        return Refused(NotConfirmed(path, Unconfirmed.UNPLANNED))
    if process not in j.statuses:
        return Refused(NotConfirmed(path, Unconfirmed.NO_STATUS))
    if j.statuses[process][0] != 0:
        return Refused(NotConfirmed(path, Unconfirmed.EXIT))
    if number not in j.snapshots:
        return Refused(NotConfirmed(path, Unconfirmed.STEAL))
    if j.statuses.get(EXACT, (1, 0))[0] != 0:
        return Refused(NotConfirmed(path, Unconfirmed.CHECK_FAILED))
    # the check's rows and the cases file, read only once every cheaper check holds
    checked = check_rows(j)
    if checked is None:
        return Refused(NotConfirmed(path, Unconfirmed.CHECK_FAILED))
    # the units, then exactly the shape's cases in its order, each with its name, group and work, as the job's check ran
    # them, and each with the outcome the shape expects of it: from the shape (its plan), never from the job's own files
    expected = list(shapes.UNITS) + j.shape.expected(j.backend)
    if [c.case for c in checked] != [e.case for e in expected]:
        return Refused(NotConfirmed(path, Unconfirmed.CASES))
    if [c.outcome for c in checked] != [e.outcome for e in expected]:
        return Refused(NotConfirmed(path, Unconfirmed.OUTCOME))
    # work other than an evaluation is charged its adjustment exactly, and that is a charge: schedule v2's rate on at
    # least one unit, never zero or less
    if any(c.adjust <= 0 or c.charge != c.adjust for c in checked if c.case.work != shapes.Work.EVALUATE):
        return Refused(NotConfirmed(path, Unconfirmed.CHARGE))
    try:
        raw = ratios.load(path)
    except ratios.AnalysisError as error:
        return Refused(error)
    if raw.protocol not in protocols:
        return Refused(NotConfirmed(path, Unconfirmed.PROTOCOL))
    if raw.engine != ratios.ENGINES[j.backend]:
        return Refused(NotConfirmed(path, Unconfirmed.BACKEND))
    if raw.rounds_declared != j.rounds:
        return Refused(NotConfirmed(path, Unconfirmed.ROUNDS))
    cases = labelled(j.shape, j.backend)
    if list(raw.meta) != [i for i, _, _ in cases] or any(
            (raw.meta[i]['name'], raw.meta[i]['group']) != (c.case.name, c.case.group) for (i, _, _), c in zip(cases, checked[2:])):
        return Refused(NotConfirmed(path, Unconfirmed.CASES))
    # the anchor, the reference and each case, charged in the raw file exactly as its job's check charged it
    if [c.charge for c in checked] != [raw.anchor, raw.reference] + [raw.meta[i]['charged'] for i, _, _ in cases]:
        return Refused(NotConfirmed(path, Unconfirmed.CHARGE))
    if j.backend == plan.Backend.JVM and raw.configuration != reference_label(j.heap):
        return Refused(HeapMismatch(path, j.heap, (raw.configuration or '')[:64]))
    # the statistics last, once every identity is confirmed, of the reading they were confirmed on
    try:
        result = ratios.priced(path, raw)
    except ratios.AnalysisError as error:
        return Refused(error)
    return Measured(result, tuple(case_hash(c.line) for c in checked))


def missing_processes(j):
    """Planned processes with neither a complete file nor an incomplete one."""
    return [f'{j.backend.value}-{i}' for i in range(1, j.processes + 1)
            if not any(f'{j.backend.value}-{i}.{ext}' in j.entries for ext in ('tsv', 'incomplete'))]


PROCESS_FILE = re.compile('(' + '|'.join(re.escape(b.value) for b in plan.Backend) + r')-([0-9]+)\.tsv')


def process_file(path):
    """A process file's backend and process number as its name writes them (`jvm-2.tsv`: JVM, '2'), or None."""
    m = PROCESS_FILE.fullmatch(os.path.basename(path))
    return None if m is None else (plan.Backend(m[1]), m[2])


def process_files(j):
    """Every file of a job's directory, as it was listed (`Job.entries`), named as any backend's process file, by
    backend, number and name: a file of another backend than the job's, or in a capacity job, is one, which `refusal`
    refuses."""
    named = [(process_file(name), os.path.join(j.path, name)) for name in j.entries]
    order = list(plan.Backend)
    return [p for f, p in sorted(((f, p) for f, p in named if f is not None),
                                 key=lambda fp: (order.index(fp[0][0]), int(fp[0][1]), fp[1]))]


def measure_rows(jobs, listed, refused, measured):
    """One row per shape, backend, heap, C library and protocol of the priced files (an earlier one only when admitted),
    for all CPU models and for each: `listed` maps each job's directory to its process files as they were listed once,
    `refused` each refused one to its refusal and `measured` each priced one to its result (`Measured.result`), its
    protocol last."""
    rows = []
    for protocol in ratios.Protocol:
        rows += protocol_rows(jobs, listed, dict(refused) | {p: None for p, m in measured.items() if m[2] != protocol},
                              protocol, measured)
    return rows


def protocol_rows(jobs, listed, excluded, protocol, measured):
    groups = defaultdict(list)
    for j in jobs:
        if j.mode == plan.Mode.MEASURE:
            groups[(j.shape, j.backend, j.heap, j.libc)].append(j)
    rows = []
    for (shape, backend, heap, libc), js in sorted(groups.items(),
                                                   key=lambda kv: (kv[0][0].render(), kv[0][1].value, kv[0][2], kv[0][3])):
        models = sorted({j.cpu for j in js})
        cohorts = [c for model in (['all'] if len(models) > 1 else []) + models
                   if (c := cohort(js, model, listed, excluded, protocol, measured)) is not None]
        for index, _, label in labelled(shape, backend):
            for c in cohorts:
                rows.append(case_row(c, index, [label, backend.value, heap, libc]))
    return rows


def cohort(js, model, listed, excluded, protocol, measured):
    """A group's jobs on one CPU model ('all' for every model) under this protocol, with their files analysed once for
    every case: None when no row is due."""
    chosen = [j for j in js if model in ('all', j.cpu)]
    # this protocol's files and every refused one; priced, only this protocol's that were not refused. A row counts the
    # jobs of its own cohort, and a group whose files are all of another protocol has no row here
    every = [(j, p) for j in chosen for p in listed[j.path] if excluded.get(p, ...) is not None]
    files = [(j, p) for j, p in every if p not in excluded]
    other = any(excluded.get(p, ...) is None for j in chosen for p in listed[j.path])
    if not files and (protocol != ratios.PROTOCOL or other):
        return None
    members = {j.id for j, _ in every}
    if protocol == ratios.PROTOCOL:
        members |= {j.id for j in chosen if not listed[j.path]}
    chosen = [j for j in chosen if j.id in members] if members else chosen
    out = dict(model=model, chosen=chosen, every=every, files=files, protocol=protocol, anchor=None, per_case={},
               processes=[])
    if files:
        # each file's own result, priced once (`verdict`); a JVM file it priced names its heap's reference configuration,
        # and a cohort has one heap
        runs = [measured[p] for _, p in files]
        out['anchor'], out['per_case'], out['protocol'] = ratios.combined(runs)
        out['processes'] = [r[1] for r in runs]
    return out


def case_row(c, index, key):
    """One case's row (its file index `index`) over a cohort: `key` is its label, backend, heap and C library."""
    chosen, every, files, protocol, anchor = c['chosen'], c['every'], c['files'], c['protocol'], c['anchor']
    planned = sum(1 for j in chosen for k in j.statuses if k.command == Command.PROCESS)
    failed_checks = sum(1 for j in chosen if j.statuses.get(EXACT, (1, 0))[0] != 0)
    base = key + [c['model'], len({j.id for j in chosen}), f'{len(files)}/{len(every) - len(files)}/{planned}', failed_checks]
    if not files:
        return base + ['-'] * 11 + ['refused' if every else 'unmeasured', '-']
    x = c['per_case'][index]
    processes = [p[index] for p in c['processes']]
    charged = x['meta']['charged']
    rej = '/'.join(str(x['rejected'][r]) for r in ratios.Rejection)
    priced_jobs = {j.id for (j, _), p in zip(files, processes) if p['ratio'] is not None}
    flags = ','.join([ratios.flag_label(f, x) for f in x['flags']] + (['refused'] if len(every) > len(files) else [])
                     + (['single-job'] if len(priced_jobs) < 2 else [])
                     + ([ratios.LEGACY[protocol].value] if protocol in ratios.LEGACY else []))
    # the processes priced, never merely complete: a cohort whose every file has no accepted round prices none
    priced = [(j, p) for (j, _), p in zip(files, processes) if p['ratio'] is not None]
    base[6] = f'{len(priced)}/{len(every) - len(files)}/{planned}'
    if x['ratio'] is None:
        return base + ['-'] * 10 + [rej, flags, charged]
    gas = [p['ratio'] * anchor for _, p in priced]
    by_job = defaultdict(list)
    for j, p in priced:
        by_job[j.id].append(p['ratio'] * anchor)
    job_medians = sorted(ratios.median(v) for v in by_job.values())
    med = ratios.median(job_medians)
    interval = median_interval(job_medians)
    within = [(max(v) - min(v)) / ratios.median(v) for v in by_job.values() if len(v) > 1]
    between = (max(job_medians) - min(job_medians)) / med if len(job_medians) > 1 else float('nan')
    steals = [j.steal for j in chosen if not math.isnan(j.steal)]
    return base + [
        f"{max(gas):.0f}", f"{100 * x['top_half']:.1f}", f'{med:.0f}',
        f'{interval[0]:.0f}..{interval[1]:.0f} ({100 * interval[2]:.1f}%)' if interval else
        f'none; range {job_medians[0]:.0f}..{job_medians[-1]:.0f}',
        f"{100 * (max(gas) - min(gas)) / ratios.median(gas):.1f}" if len(gas) > 1 else '-',
        f'{100 * ratios.median(within):.1f}' if within else '-', f'{100 * between:.1f}',
        f"{100 * x['half']:.1f}/{100 * x['cross']:.1f}", f"{max(gas) / charged if charged > 0 else math.inf:.2f}",
        f'{100 * max(steals):.2f}' if steals else '-', rej, flags, charged]


def capacity_rows(jobs):
    """Every JVM check of a capacity job, and every JVM check or process of a measuring job that exhausted its heap."""
    rows = []
    for j in jobs:
        if j.backend != plan.Backend.JVM:
            continue
        for key, (code, seconds) in j.statuses.items():
            # a capacity job's result is its check; any JVM command that exhausted its heap is a capacity result too
            if key == EXACT or not ((j.mode == plan.Mode.CAPACITY and key == CHECK) or Status.of(code) == Status.HEAP_EXHAUSTED):
                continue
            exact = key != CHECK or (j.statuses.get(EXACT, (1, 0))[0] == 0 and check_rows(j) is not None)
            name = key.render(j.backend)
            full, pause, young = collections(os.path.join(j.path, f'{name}.gc'))
            rows.append([j.shape.render(), j.heap, j.mode.value, name, j.cpu, j.libc, Status.of(code).value, code,
                         'exact' if code == 0 and exact else 'no result', f'{seconds:.0f}', young, full, f'{pause / 1000:.1f}'])
    return sorted(rows)


def planned_jobs(campaign):
    """A plan's jobs by id."""
    with open(campaign) as f:
        return {p['id']: p for p in plan.matrix(json.load(f))}


def run_entries(root):
    """A run directory's entries, by name; one that is no directory the system lets this process list and search (so
    that each entry can be examined, never skipped as unreadable) is refused (`UnreadableRun`, its `OSError` the
    cause)."""
    try:
        with os.scandir(root) as entries:
            listed = sorted(os.path.join(root, e.name) for e in entries)
        os.stat(os.path.join(root, os.curdir))
        return listed
    except OSError as error:
        raise UnreadableRun(root) from error


def planned_measures(planned):
    """A plan's measuring jobs, typed: (id, shape, backend), in its order."""
    return [(i, shapes.parse(p['shape']), plan.Backend(p['backend'])) for i, p in planned.items()
            if plan.Mode(p['mode']) == plan.Mode.MEASURE]


def read_jobs(root, planned, entries=None):
    """A run's job directories (its `entries`, else `run_entries`): the jobs each recorded by one directory, the
    refused directories (the job its job.json names, else, when that is refused, the directory's name; the refusal),
    and the id of each job two or more directories record, once per directory (none of them read past its job.json)."""
    found, unread = [], []
    for d in run_entries(root) if entries is None else entries:
        if os.path.isdir(d):
            # a directory whose job.json is refused is known only by its name
            try:
                found.append((d, recorded(d, planned)))
            except CampaignError as error:
                unread.append((os.path.basename(d), error))
    # a job two directories record is duplicated, whatever their other records hold: none of them is read further
    ids = [r.id for _, r in found]
    duplicated = [i for i in ids if ids.count(i) > 1]
    jobs = []
    for d, r in found:
        if r.id in duplicated:
            continue
        # once its job.json names the job, any later refusal, of a record or of its listing, is the job's
        try:
            jobs.append(job_records(d, r))
        except CampaignError as error:
            unread.append((r.id, error))
    return jobs, unread, duplicated


def excluded_rows(jobs, planned):
    """The cases each measured shape and backend never times (`shapes.EXCLUDED`), with why: of the planned jobs, or,
    without a plan, of the jobs read."""
    keys = {(shape, backend) for _, shape, backend in planned_measures(planned)} if planned is not None else \
        {(j.shape, j.backend) for j in jobs if j.mode == plan.Mode.MEASURE}
    return sorted([shape.render(), backend.value, e.case.name, why.value]
                  for shape, backend in keys for e, why in shape.excluded(backend))


def main(root, campaign=None, admitted=()):
    planned = planned_jobs(campaign) if campaign else None
    jobs, refused_records, duplicated = read_jobs(root, planned)
    unread = [[d, e] for d, e in refused_records] + [[i, 'duplicate job'] for i in duplicated]
    # a planned job some directory records, readable or not, is no missing artifact: its refusal is its one row
    seen = {j.id for j in jobs} | set(duplicated) | {artifact_job(d, planned or {}) or d for d, _ in refused_records}
    missing = [[i, 'no artifact'] for i in (planned or {}) if i not in seen]
    absent = [[j.id, f'no output for {p}'] for j in jobs if j.mode == plan.Mode.MEASURE and
              j.statuses.get(EXACT, (1, 0))[0] == 0 for p in missing_processes(j)]
    table('missing jobs', ['job', 'missing'], missing + unread + absent)
    accepted = (ratios.PROTOCOL,) + tuple(admitted)
    # each job's files listed once, and each file priced once, from the reading its checks were made on: its refusal,
    # or its result for every table
    listed = {j.path: process_files(j) for j in jobs}
    verdicts = {p: verdict(j, p, accepted) for j in jobs for p in listed[j.path]}
    refused = {p: v.cause for p, v in verdicts.items() if isinstance(v, Refused)}
    measured = {p: v.result for p, v in verdicts.items() if isinstance(v, Measured)}
    table('refused processes', ['file', 'refusal'], [[os.path.relpath(p, root), e] for p, e in refused.items()])
    table('jobs', ['id', 'cpu', 'libc', 'statuses', 'max steal %'],
          [[j.id, j.cpu, j.libc, ' '.join(f'{k.render(j.backend)}:{Status.of(v[0]).value}/{v[1]:.0f}s'
                                          for k, v in j.statuses.items()),
            f'{100 * j.steal:.2f}' if not math.isnan(j.steal) else '-'] for j in jobs])
    table('capacity', ['shape', 'heap GiB', 'job', 'command', 'cpu', 'libc', 'status', 'exit', 'outcome', 'seconds',
                       'young GCs', 'full GCs', 'full GC s'], capacity_rows(jobs))
    table('measure', ['shape', 'backend', 'heap', 'libc', 'cpu', 'jobs', 'procs priced/refused/run', 'failed checks',
                      'gas (highest)', 'highest ci%', 'median gas (jobs)', 'median ci >=95% (jobs, coverage)', 'spread%',
                      'within-job%', 'between-job%', 'widest ci%/cross%', 'highest/charged', 'max steal%',
                      'rej m/p/b/c', 'flags', 'charged'],
          measure_rows(jobs, listed, refused, measured))
    table('excluded', ['shape', 'backend', 'case', 'reason'], excluded_rows(jobs, planned))


class Unpriced(enum.Enum):
    """Why a planned process of a confirmed job has no price."""
    NO_FILE = 'no-file'
    NO_ACCEPTED_ROUND = 'no-accepted-round'


class Excused(enum.Enum):
    """Why `--confirm` lists a case and confirms its job all the same: the job's group is indicative (`plan.Pricing`), or
    shape.py's `EXCLUDED` declares the case unmeasurable on the job's backend, so the job never times it."""
    INDICATIVE = 'indicative'
    EXCLUDED = 'excluded'


def unpriced(j, results):
    """A confirmed process file's cases with no accepted round (`ratios.process`' results), in its shape's order, and
    whether they fail its job: a required job's do, an indicative job's are excused (`Excused.INDICATIVE`). Both
    `--confirm` and `--decisions` judge a file by this."""
    names = tuple(name for i, name, _ in labelled(j.shape, j.backend) if results[i]['ratio'] is None)
    match j.pricing:
        case plan.Pricing.REQUIRED:
            return names, bool(names)
        case plan.Pricing.INDICATIVE:
            return names, False


def cell(x):
    """A value as one TSV cell, for people to read: an enum by its value; a record (a typed error, refusal or gap
    cause) by its type and its fields, each so rendered; a sequence by its items, a set's sorted; text with its
    backslashes, tabs and line breaks escaped, so the cell stays one. Every table the tools write renders its values so
    (`line`), and no tool reads a cell back."""
    match x:
        case enum.Enum():
            return cell(x.value)
        case _ if dataclasses.is_dataclass(x) and not isinstance(x, type):
            return f'{type(x).__name__}(' + ', '.join(f'{f.name}={cell(getattr(x, f.name))}'
                                                      for f in dataclasses.fields(x)) + ')'
        case tuple() | list():
            return '[' + ', '.join(cell(i) for i in x) + ']'
        case set() | frozenset():
            return '{' + ', '.join(sorted(cell(i) for i in x)) + '}'
        case str():
            return x.replace('\\', '\\\\').replace('\t', '\\t').replace('\n', '\\n').replace('\r', '\\r')
        case _:
            return str(x)


def confirm(job_dir):
    """One job's confirmation: 0 when every planned process has a complete, vouched-for file with a price for each of
    its cases, else 1, with each process that does not and why. An indicative job's cases with no accepted round are
    listed as excused, and confirm it all the same; its missing and refused files do not. The cases its shape excludes on
    its backend are listed as excused, each with its reason (`shapes.Unmeasurable`): its process files hold none of them,
    since a file with any is refused (`Unconfirmed.CASES`)."""
    j = job(job_dir)
    problems, excused = [], []
    planned = [os.path.join(j.path, f'{j.backend.value}-{i}.tsv') for i in range(1, j.processes + 1)]
    # a complete file of no planned process (an alias, or a process past the plan) is refused (`Unconfirmed.NAME`,
    # `Unconfirmed.UNPLANNED`), and fails the job as a refused planned one does
    files = process_files(j)
    for path in planned + [p for p in files if p not in planned]:
        if path not in files:
            problems.append((path, Unpriced.NO_FILE))
            continue
        match verdict(j, path):
            case Refused(cause):
                problems.append((path, cause))
            case Measured(result):
                names, fails = unpriced(j, result[1])
                listed = [(path, name, Unpriced.NO_ACCEPTED_ROUND) for name in names]
                if fails:
                    problems += listed
                else:
                    excused += listed
    for fields in problems:
        line(fields)
    for fields in excused:
        line(fields + (Excused.INDICATIVE,))
    for e, why in j.shape.excluded(j.backend):
        line((j.path, e.case.name, why, Excused.EXCLUDED))
    return 1 if problems or j.processes < 1 else 0


class Gap(enum.Enum):
    """A planned job or process of a run without its result (`decisions`): for a measuring job, a confirmed process file;
    for a capacity job, its check's recorded outcome."""
    MISSING_JOB = 'missing-job'  # a planned job no directory records
    UNREADABLE_JOB = 'unreadable-job'  # a directory whose record is refused: the planned job its name names, or itself
    DUPLICATE_JOB = 'duplicate-job'  # a job two or more directories record: none of them is read
    NO_CAPACITY_RESULT = 'no-capacity-result'  # a capacity job without its check's and exact check's statuses
    MISSING_PROCESS = 'missing-process'  # a planned process of a measuring job without a complete file
    REFUSED_PROCESS = 'refused-process'  # a process file `refusal` refuses, planned or not, of any backend or job
    UNPRICED_PROCESS = 'unpriced-process'  # a required job's confirmed file with cases no round prices (`unpriced`)


@dataclass(frozen=True)
class UnpricedCases:
    """A required job's confirmed process file's cases with no accepted round: their names, in its shape's order."""
    names: tuple


@dataclass(frozen=True)
class Missing:
    run: str
    job: str
    process: object  # the process file's stem (`jvm-2`), or None for the whole job
    gap: Gap
    cause: object  # a refused record's or process file's typed refusal, or None


@dataclass(frozen=True)
class Excuse:
    """`--excuse <run>/<job>[/<process>]`: every gap of a job (`process` None), or one process's, accepted as missing."""
    run: str
    job: str
    process: object  # a process file's stem, or None for every gap of the job

    @staticmethod
    def parse(text):
        parts = text.split('/')
        if len(parts) not in (2, 3) or not all(parts):
            raise MalformedExcuse(text[:64])
        return Excuse(parts[0], parts[1], parts[2] if len(parts) == 3 else None)

    def covers(self, gap):
        return (self.run, self.job) == (gap.run, gap.job) and (self.process is None or self.process == gap.process)


@dataclass
class MalformedExcuse(CampaignError):
    """An `--excuse` that is not `<run>/<job>` or `<run>/<job>/<process>`: its first 64 characters."""
    text: str


@dataclass
class UnusedExcuse(CampaignError):
    """An `--excuse` that covers no gap, so that a misspelt one cannot pass unseen."""
    excuse: Excuse


@dataclass
class DuplicateRun(CampaignError):
    """Two run directories of one name, which names a run's rows."""
    run: str


@dataclass
class AliasedRun(CampaignError):
    """Two run arguments that are one directory (its device and inode): a relative path, a symlink or a mount of it."""
    first: str
    second: str


@dataclass
class UnreadableRun(CampaignError):
    """A run directory that cannot be read (its `OSError` is the cause)."""
    directory: str


class Identity(enum.Enum):
    """How a name and a case identity (`case_hash`) of the decisions disagree."""
    HASHES = 'hashes'  # a name with two or more identities: its adjustment, program, baseline, data or work changed
    NAMES = 'names'  # an identity under two or more names


DECISIONS = ['name', 'hash', 'backend', 'heap', 'run', 'job', 'process', 'cpu', 'pricing', 'protocol', 'gas', 'charged',
             'gas/charged', 'half', 'cross', 'baseline share', 'probe share', 'collection share', 'accepted', 'rounds',
             'converged'] + [f'fails {c.value}' for c in ratios.Condition]


def case_hash(line):
    """A cases.tsv line's identity: the sha256 of its adjustment, program, baseline, data and work, as JSON. A job.sh
    before the seventh field wrote six, all evaluations."""
    f = line.split('\t')
    work = f[6] if len(f) == 7 else shapes.Work.EVALUATE.value
    return hashlib.sha256(json.dumps([int(f[2]), f[3], f[4], f[5], work], separators=(',', ':')).encode()).hexdigest()


def exact(x):
    """A number unrounded: the shortest text that reads back as the same float."""
    return repr(float(x))


def process_rows(run, j, stem, measured):
    """One decision row per case of a confirmed process file (`measured`, its `verdict`), in its shape's order, each
    case identified by the line its job's check was confirmed against."""
    hashes = measured.hashes
    anchor, results, protocol = measured.result
    rows = []
    for index, name, _ in labelled(j.shape, j.backend):
        p = results[index]
        failing = ratios.conditions(p)
        charged = p['meta']['charged']
        priced = p['ratio'] is not None
        gas = p['ratio'] * anchor if priced else None
        shares = [p['baseline_share'], p['rejected'][ratios.Rejection.PROBE] / p['rounds_total'] if p['rounds_total'] else 0.0,
                  p['collection_share']]
        # the signed quotient, of a negative charge too; a zero charge's is infinite, as `case_row`'s
        rows.append([name, hashes[int(index)], j.backend.value, j.heap, run, j.id, stem, j.cpu, j.pricing.value,
                     protocol.value, exact(gas) if priced else '-', charged,
                     (exact(gas / charged) if charged != 0 else exact(math.inf)) if priced else '-',
                     exact(p['half']) if priced else '-', exact(p['cross']) if priced else '-',
                     *(exact(x) for x in shares), p['accepted'], p['rounds_total'], 'no' if failing else 'yes',
                     *(1 if c in failing else 0 for c in ratios.Condition)])
    return rows


def artifact_job(name, planned):
    """The planned job a job directory's name names: the job's id, or its artifact's name (`gas-<id>`, as the workflow
    uploads it), or None."""
    named = [i for i in planned if name in (i, f'gas-{i}')]
    return named[0] if named else None


def run_decisions(run, root, entries, planned, admitted):
    """A run's decision rows, its gaps against its plan and its excluded cases (every planned measuring job's, read or
    not), from its directory's `entries`. A directory whose record is refused is the gap of the planned job its name
    names, once, with the refusal."""
    accepted = (ratios.PROTOCOL,) + tuple(admitted)
    jobs, unread, duplicated = read_jobs(root, planned, entries)
    unreadable = [(artifact_job(d, planned) or d, e) for d, e in unread]
    gaps = [Missing(run, i, None, Gap.UNREADABLE_JOB, e) for i, e in unreadable]
    gaps += [Missing(run, i, None, Gap.DUPLICATE_JOB, None) for i in dict.fromkeys(duplicated)]
    seen = {j.id for j in jobs} | set(duplicated) | {i for i, _ in unreadable}
    gaps += [Missing(run, i, None, Gap.MISSING_JOB, None) for i in planned if i not in seen]
    excluded = [[run, i, backend.value, e.case.name, why.value] for i, shape, backend in planned_measures(planned)
                for e, why in shape.excluded(backend)]
    rows = []
    for j in jobs:
        files = [(os.path.basename(p)[:-len('.tsv')], p) for p in process_files(j)]
        if j.mode == plan.Mode.CAPACITY:
            # a capacity job's result is its check's outcome, an exhausted heap included: recorded, or a gap; it times
            # nothing, so each process file in it is refused
            if CHECK not in j.statuses or EXACT not in j.statuses:
                gaps.append(Missing(run, j.id, None, Gap.NO_CAPACITY_RESULT, None))
            gaps += [Missing(run, j.id, stem, Gap.REFUSED_PROCESS, refusal(j, path, accepted)) for stem, path in files]
            continue
        stems = {stem for stem, _ in files}
        gaps += [Missing(run, j.id, f'{j.backend.value}-{i}', Gap.MISSING_PROCESS, None)
                 for i in range(1, j.processes + 1) if f'{j.backend.value}-{i}' not in stems]
        for stem, path in files:
            # each file priced once, from the reading its checks were made on
            match verdict(j, path, accepted):
                case Refused(cause):
                    gaps.append(Missing(run, j.id, stem, Gap.REFUSED_PROCESS, cause))
                case Measured() as measured:
                    rows += process_rows(run, j, stem, measured)
                    names, fails = unpriced(j, measured.result[1])
                    if fails:
                        gaps.append(Missing(run, j.id, stem, Gap.UNPRICED_PROCESS, UnpricedCases(names)))
    return rows, gaps, excluded


def identity_rows(rows):
    """Each name and identity of the decisions whose name has another identity, or whose identity another name."""
    hashes, names = defaultdict(set), defaultdict(set)
    for r in rows:
        hashes[r[0]].add(r[1])
        names[r[1]].add(r[0])
    return sorted({(Identity.HASHES.value, n, h) for n, hs in hashes.items() if len(hs) > 1 for h in hs} |
                  {(Identity.NAMES.value, n, h) for h, ns in names.items() if len(ns) > 1 for n in ns})


def decisions(runs, excuses=(), admitted=()):
    """Every run's decision rows, gaps, excluded cases and identity conflicts (`--decisions`): `runs` are (directory of
    job directories, campaign.json) pairs. 0 when every gap is excused, else 1; an excuse that covers no gap is refused
    before anything is printed."""
    # each run is a readable directory, and one directory once however it is spelt, before any job is read; its
    # entries are read once, here, and its name is its directory's
    seen, listed, names = {}, [], []
    for d, _ in runs:
        listed.append(run_entries(d))
        try:
            st = os.stat(d)
            # the directory the system opened, its links and `..` resolved in order, never lexically
            names.append(os.path.basename(os.path.realpath(d, strict=True)))
        except OSError as error:
            raise UnreadableRun(d) from error
        if (st.st_dev, st.st_ino) in seen:
            raise AliasedRun(seen[(st.st_dev, st.st_ino)], d)
        seen[(st.st_dev, st.st_ino)] = d
    for n in names:
        if names.count(n) > 1:
            raise DuplicateRun(n)
    rows, gaps, excluded = [], [], []
    for run, (root, campaign), entries in zip(names, runs, listed):
        r, g, e = run_decisions(run, root, entries, planned_jobs(campaign), admitted)
        rows, gaps, excluded = rows + r, gaps + g, excluded + e
    for excuse in excuses:
        if not any(excuse.covers(g) for g in gaps):
            raise UnusedExcuse(excuse)
    excused = [any(e.covers(g) for e in excuses) for g in gaps]
    table('decisions', DECISIONS, rows)
    table('gaps', ['run', 'job', 'process', 'gap', 'cause', 'excused'],
          [[g.run, g.job, '-' if g.process is None else g.process, g.gap, '-' if g.cause is None else g.cause,
            'yes' if x else 'no']
           for g, x in zip(gaps, excused)])
    table('excluded', ['run', 'job', 'backend', 'case', 'reason'], excluded)
    table('identities', ['conflict', 'name', 'hash'], identity_rows(rows))
    return 0 if all(excused) else 1


def decision_args(args):
    """`--decisions`' arguments after its protocol options: its excuses, then (run directory, campaign.json) pairs; None
    when they are not that."""
    excuses = []
    while args[:1] == ['--excuse'] and len(args) > 1:
        excuses.append(Excuse.parse(args[1]))
        args = args[2:]
    if not args or len(args) % 2 or any(a.startswith('--') for a in args):
        return None
    return excuses, list(zip(args[::2], args[1::2]))


def selftest():
    """Exact confirmation, refusal and capacity outcomes on synthetic job directories."""
    import contextlib
    import io
    import shutil
    spec = dict(mode='measure', backend='jvm', shape='dedup:int:5:permuted:unique', rounds=20, processes=1, heap=4, job=1,
                runner='ubuntu-latest', id='001-measure-jvm-int-5-permuted-unique-h4-j1')
    case = 'dedup/int-5-permuted-unique'
    rnd_rows = [ratios.g_row(2, k, 180000, [((60300.0, 0.0, 0), (300.0, 0.0, 0), (300.0, 0.0, 0))] * 2 +
                             [((120300.0, 0.0, 0), (300.0, 0.0, 0), (300.0, 0.0, 0))] * 2 +
                             [((5300.0, 0.0, 0), (300.0, 0.0, 0), (300.0, 0.0, 0))]) for k in range(20)]

    def priced_first(j):
        """A job's first process file and its result, as `verdict` prices it."""
        path = os.path.join(j.path, 'jvm-1.tsv')
        return {path: ratios.process(path)}

    good_text = (ratios.header(20).replace('# protocol', f'# configuration {reference_label(4)}\n# protocol')
                 + f'C\t2\t{case}\tunique\t6000\t1\t512\n' + ratios.clean_rows(2) + ''.join(rnd_rows))

    def write(d, spec=spec, statuses=(('jvm-check', 0), ('check-exact', 0), ('jvm-1', 0)), check=(6000, 1000, 6000),
              anchor=6000, extra=(), cases=((case, 'unique'),), work='evaluate', adjust=0, outcomes=None):
        os.makedirs(d)
        named = ((shapes.ANCHOR.name, 'anchor', 'evaluate', 0), (shapes.REFERENCE.name, 'reference', 'evaluate', 0)) + \
            tuple((n, g, work, adjust) for n, g in cases)
        files = {
            'job.json': json.dumps(spec), 'environment.txt': 'job x cpu=0\n', 'cpu-model': 'model\n', 'libc': 'glibc 2.39\n',
            'status.tsv': 'label\tstatus\tseconds\n' + ''.join(f'{k}\t{v}\t1.0\n' for k, v in statuses),
            'stat.tsv': 'label\tcpu\tuser\tnice\tsystem\tidle\tiowait\tirq\tsoftirq\tsteal\n'
                        'before-1\tcpu0\t1\t0\t1\t10\t0\t0\t0\t0\nafter-1\tcpu0\t2\t0\t2\t20\t0\t0\t0\t1\n',
            'cases.tsv': ''.join(f'{n}\t{g}\t{a}\tp\tb\tnull\t{w}\n' for n, g, w, a in named),
            'jvm-check.log': ''.join(f'{n}\t{c}\t{o}\n' for (n, _, _, _), c, o in zip(named, check, outcomes or ['ok'] * len(named))),
            'jvm-1.tsv': good_text.replace('# anchor 6000', f'# anchor {anchor}'),
        }
        files.update(extra)
        for name, text in files.items():
            with open(os.path.join(d, name), 'w') as f:
                f.write(text)
        return d

    # a cell renders values, never reprs: an enum by its value, a record by its type and fields, nested values alike
    assert [cell(x) for x in (Unpriced.NO_ACCEPTED_ROUND, shapes.Unmeasurable.NONPOSITIVE_NET, 4, 'a\tb\nc\rd\\',
                              NotConfirmed('/r/jvm-1.tsv', Unconfirmed.CHARGE), UnpricedCases(('x: 1', 'y')),
                              frozenset({Gap.MISSING_JOB, Gap.DUPLICATE_JOB}))] == [
        'no-accepted-round', 'nonpositive-net', '4', 'a\\tb\\nc\\rd\\\\',
        'NotConfirmed(path=/r/jvm-1.tsv, reason=charge)', 'UnpricedCases(names=[x: 1, y])',
        '{duplicate-job, missing-job}']
    with contextlib.redirect_stdout(io.StringIO()) as printed:
        line(['a\tb', NotConfirmed('/p\tq\n', Unconfirmed.CHARGE), 3])
    assert printed.getvalue() == 'a\\tb\tNotConfirmed(path=/p\\tq\\n, reason=charge)\t3\n', printed.getvalue()

    root = tempfile.mkdtemp()
    try:
        good = job(write(os.path.join(root, 'good')), {spec['id']: spec})
        assert refusal(good, os.path.join(good.path, 'jvm-1.tsv')) is None
        with contextlib.redirect_stdout(io.StringIO()):
            assert confirm(good.path) == 0, 'a vouched-for job confirms'
            assert confirm(write(os.path.join(root, 'late'), statuses=(('jvm-check', 0), ('check-exact', 0), ('jvm-1', 1)))) == 1
            # a planned second process without a complete file: the job is not confirmed
            assert confirm(write(os.path.join(root, 'half'), spec=dict(spec, processes=2),
                                 statuses=(('jvm-check', 0), ('check-exact', 0), ('jvm-1', 0), ('jvm-2', 124)))) == 1
        # a path's tabs, line breaks and backslashes stay inside its one cell of the one line
        odd = os.path.join(root, 'odd\tdir\\x\ny')
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            assert confirm(write(odd, spec=dict(spec, processes=2),
                                 statuses=(('jvm-check', 0), ('check-exact', 0), ('jvm-1', 0), ('jvm-2', 124)))) == 1
        assert printed.getvalue() == cell(os.path.join(odd, 'jvm-2.tsv')) + '\tno-file\n', printed.getvalue()
        assert cell(odd).endswith('odd\\tdir\\\\x\\ny'), cell(odd)
        cases = [
            (dict(statuses=(('jvm-check', 3), ('check-exact', 1), ('jvm-1', 0))), Unconfirmed.CHECK_FAILED),
            (dict(statuses=(('jvm-check', 0), ('check-exact', 0), ('jvm-1', 1))), Unconfirmed.EXIT),
            (dict(statuses=(('jvm-check', 0), ('check-exact', 0))), Unconfirmed.NO_STATUS),
            (dict(statuses=(('jvm-check', 0), ('check-exact', 0), ('jvm-1', 0)), extra={'jvm-check.log': ''}),
             Unconfirmed.CHECK_FAILED),
            (dict(anchor=600000), Unconfirmed.CHARGE),
            (dict(check=(6000, 1000, 6001)), Unconfirmed.CHARGE),
            # unique gives its first occurrences, never false; an error is no outcome
            (dict(outcomes=('ok', 'ok', 'false')), Unconfirmed.OUTCOME),
            (dict(outcomes=('ok', 'ok', 'error Limit')), Unconfirmed.CHECK_FAILED),
            # the units print ok, whatever their cases expect
            (dict(outcomes=('false', 'ok', 'ok')), Unconfirmed.OUTCOME),
            (dict(outcomes=('ok', 'false', 'ok')), Unconfirmed.OUTCOME),
            (dict(spec=dict(spec, processes=0)), Unconfirmed.UNPLANNED),
            # a case grouped otherwise than its job's operation, in the check's cases and the raw file alike
            (dict(cases=((case, 'intersect'),), extra={'jvm-1.tsv': good_text.replace('\tunique\t6000', '\tintersect\t6000')}),
             Unconfirmed.CASES),
            (dict(cases=((case, 'intersect'),)), Unconfirmed.CASES),
            (dict(cases=(('dedup/int-6-permuted-unique', 'unique'),)), Unconfirmed.CASES),
            # a case whose work is not the shape's, though its files agree with each other
            (dict(work='decode-data', adjust=6000), Unconfirmed.CASES),
            # a unit that is not the anchor or not the reference
            (dict(extra={'cases.tsv': f'anchor\tanchor\t0\tp\tb\tnull\tevaluate\n{shapes.REFERENCE.name}\treference\t0\tp\tb\tnull'
                                      f'\tevaluate\n{case}\tunique\t0\tp\tb\tnull\tevaluate\n',
                         'jvm-check.log': f'anchor\t6000\tok\n{shapes.REFERENCE.name}\t1000\tok\n{case}\t6000\tok\n'}),
             Unconfirmed.CASES),
            (dict(extra={'stat.tsv': 'label\tcpu\tuser\tnice\tsystem\tidle\tiowait\tirq\tsoftirq\tsteal\n'}),
             Unconfirmed.STEAL),
        ]
        for k, (kwargs, reason) in enumerate(cases):
            j = job(write(os.path.join(root, f'c{k}'), **kwargs))
            got = refusal(j, os.path.join(j.path, 'jvm-1.tsv'))
            assert got == NotConfirmed(os.path.join(j.path, 'jvm-1.tsv'), reason), (k, got)
        # a configuration after the file's first row is no declaration: refused as ratios.py refuses it, never matched
        # against the job's heap
        configured = f'# configuration {reference_label(4)}\n'
        late = good_text.replace(configured, '').replace('U\treference', configured + 'U\treference', 1)
        assert late.splitlines()[3:5] == ['U\tanchor\t4\t512', configured.rstrip('\n')], late
        j = job(write(os.path.join(root, 'late-configuration'), extra={'jvm-1.tsv': late}))
        got = refusal(j, os.path.join(j.path, 'jvm-1.tsv'))
        assert got == ratios.LateDeclaration(os.path.join(j.path, 'jvm-1.tsv'), 5, ratios.Declaration.CONFIGURATION), got
        # a file of an earlier protocol is priced only when that protocol is admitted
        legacy = (ratios.header(20, protocol=ratios.Protocol.GROSS_2).replace('# protocol', f'# configuration {reference_label(4)}\n# protocol')
                  + f'C\t2\t{case}\tunique\t6000\t1\t512\n' + ''.join(rnd_rows))
        j = job(write(os.path.join(root, 'legacy'), extra={'jvm-1.tsv': legacy}))
        got = refusal(j, os.path.join(j.path, 'jvm-1.tsv'))
        assert got == NotConfirmed(os.path.join(j.path, 'jvm-1.tsv'), Unconfirmed.PROTOCOL), got
        assert refusal(j, os.path.join(j.path, 'jvm-1.tsv'), (ratios.PROTOCOL, ratios.Protocol.GROSS_2)) is None
        # a case charged nothing, as its check and its raw file agree, is priced at an infinite multiple of its charge
        zero = good_text.replace('\tunique\t6000\t1\t512\n', '\tunique\t0\t1\t512\n')
        j = job(write(os.path.join(root, 'zero'), check=(6000, 1000, 0), extra={'jvm-1.tsv': zero}))
        assert refusal(j, os.path.join(j.path, 'jvm-1.tsv')) is None
        rows = measure_rows([j], {j.path: process_files(j)}, {}, priced_first(j))
        assert [(r[8], r[16], r[20]) for r in rows] == [('12000', 'inf', 0)], rows
        # read back by its column names, a converged case's cross-check within 5% is the measurement, beside its zero
        # flag: the decisions table as `--decisions` writes it
        confirmed = verdict(good, os.path.join(good.path, 'jvm-1.tsv'))
        anchor, measured, protocol = confirmed.result
        assert list(measured) == ['2'] and measured['2']['cross'] == 0.0, measured
        measured['2'] = dict(measured['2'], cross=0.012)
        # (and each run's name as it is, though a run's directory may be named with double quotes, or one of them)
        runs = ['run', '"run"', '"run']
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            table('decisions', DECISIONS, [r for run in runs for r in process_rows(
                run, good, 'jvm-1', Measured((anchor, measured, protocol), confirmed.hashes))])
        written = printed.getvalue().split('\n', 1)[1]
        assert [(r['run'], r['cross'], r['fails cross'], r['half'], r['converged'], r['fails warm-up'])
                for r in csv.DictReader(io.StringIO(written), delimiter='\t')] == \
            [(run, '0.012', '0', '0.0', 'yes', '0') for run in runs], written
        assert written.splitlines()[2].split('\t')[4] == '"""run"""', written
        # a case's identity is the line its check was confirmed against: a cases file changed after the verdict, its
        # baseline replaced under the same name, changes no row
        rows_before = process_rows('run', good, 'jvm-1', confirmed)
        cases_path = os.path.join(good.path, 'cases.tsv')
        with open(cases_path) as f:
            listed = f.read()
        lines = listed.splitlines(keepends=True)
        replaced = lines[2].split('\t')
        replaced[4] = 'another baseline'
        with open(cases_path, 'w') as f:
            f.write(''.join(lines[:2] + ['\t'.join(replaced)] + lines[3:]))
        assert rows_before[0][1] == case_hash(lines[2].rstrip('\n')) != case_hash('\t'.join(replaced).rstrip('\n'))
        assert process_rows('run', good, 'jvm-1', confirmed) == rows_before
        with open(cases_path, 'w') as f:
            f.write(listed)
        # each process file is read and priced once, whichever command reads it: what its checks confirmed is what it
        # prices, and every table its result
        once = os.path.join(root, 'once')
        os.makedirs(once)
        lone = job(write(os.path.join(once, 'good')), {spec['id']: spec})
        lone_file = os.path.join(lone.path, 'jvm-1.tsv')
        calls, real_load, real_priced, real_listing = [], ratios.load, ratios.priced, listing

        def counted_load(path):
            calls.append(('load', path))
            return real_load(path)

        def counted_priced(path, raw):
            calls.append(('priced', path))
            return real_priced(path, raw)

        def counted_listing(job_dir):
            calls.append(('listing', job_dir))
            return real_listing(job_dir)
        ratios.load, ratios.priced, globals()['listing'] = counted_load, counted_priced, counted_listing
        try:
            readings = []
            for command in (lambda: confirm(lone.path), lambda: main(once),
                            lambda: run_decisions('once', once, run_entries(once), {spec['id']: spec}, ())):
                calls.clear()
                with contextlib.redirect_stdout(io.StringIO()):
                    command()
                readings.append(list(calls))
        finally:
            ratios.load, ratios.priced, globals()['listing'] = real_load, real_priced, real_listing
        # (its directory listed once too, when the job is read)
        assert readings == [[('listing', lone.path), ('load', lone_file), ('priced', lone_file)]] * 3, readings
        # the summary's tables are of the files its jobs listed once: a file that arrives or leaves after the verdicts
        # neither fails them nor changes a row
        lone_listed = {lone.path: process_files(lone)}
        lone_measured = {p: v.result for p in lone_listed[lone.path] if isinstance(v := verdict(lone, p), Measured)}
        assert list(lone_measured) == [lone_file], lone_measured
        rows_once = measure_rows([lone], lone_listed, {}, lone_measured)
        assert [r[6] for r in rows_once] == ['1/0/1'], rows_once
        with open(lone_file) as f:
            lone_text = f.read()
        with open(os.path.join(lone.path, 'jvm-2.tsv'), 'w') as f:
            f.write(lone_text)
        assert measure_rows([lone], lone_listed, {}, lone_measured) == rows_once
        os.remove(lone_file)
        assert measure_rows([lone], lone_listed, {}, lone_measured) == rows_once
        # a warm-up that reached its cap is flagged, never refused: its process confirms, priced, and each of its cases
        # fails the warm-up condition, so none converges
        capped = good_text.replace(f'W\tsettled\t{ratios.WARM_UP_ROW[ratios.Settling.SETTLED]}\n',
                                    f'W\tcapped\t{ratios.WARM_UP_ROW[ratios.Settling.CAPPED]}\n')
        assert capped != good_text
        j = job(write(os.path.join(root, 'capped'), extra={'jvm-1.tsv': capped}))
        assert refusal(j, os.path.join(j.path, 'jvm-1.tsv')) is None
        with contextlib.redirect_stdout(io.StringIO()):
            assert confirm(j.path) == 0, 'a capped warm-up confirms'
        rows = process_rows('run', j, 'jvm-1', verdict(j, os.path.join(j.path, 'jvm-1.tsv')))
        assert [(r[10], r[20], dict(zip(DECISIONS[21:], r[21:]))) for r in rows] == [
            ('12000.0', 'no', {f'fails {c.value}': int(c == ratios.Condition.WARM_UP) for c in ratios.Condition})], rows
        # a process file whose number is not written canonically is an alias, refused and never priced again
        j = job(write(os.path.join(root, 'alias'), extra={'jvm-01.tsv': good_text, 'jvm-001.tsv': good_text}))
        refused = {p: e for p in process_files(j) if (e := refusal(j, p)) is not None}
        aliases = [os.path.join(j.path, name) for name in ('jvm-001.tsv', 'jvm-01.tsv')]
        assert refused == {p: NotConfirmed(p, Unconfirmed.NAME) for p in aliases}, refused
        rows = measure_rows([j], {j.path: process_files(j)}, refused, priced_first(j))
        assert [r[6] for r in rows] == ['1/2/1'] and rows[0][19] == 'procs,refused,single-job', rows
        # a vouched-for file without an accepted round (its case baselines disagree in every round) is complete but
        # unpriced: its row prices no process
        disagreeing = [ratios.g_row(2, k, 180000, [((60300.0, 0.0, 0), (300.0, 0.0, 0), (300.0, 0.0, 0))] * 2 +
                                    [((120300.0, 0.0, 0), (30300.0, 0.0, 0), (300.0, 0.0, 0))] * 2 +
                                    [((5300.0, 0.0, 0), (300.0, 0.0, 0), (300.0, 0.0, 0))]) for k in range(20)]
        unpriced = (good_text.split('C\t2\t')[0] + f'C\t2\t{case}\tunique\t6000\t1\t512\n' + ratios.clean_rows(2)
                    + ''.join(disagreeing))
        j = job(write(os.path.join(root, 'unpriced'), extra={'jvm-1.tsv': unpriced}))
        assert refusal(j, os.path.join(j.path, 'jvm-1.tsv')) is None
        rows = measure_rows([j], {j.path: process_files(j)}, {}, priced_first(j))
        assert rows == [['int-5-permuted-unique', 'jvm', 4, 'glibc 2.39', 'model', 1, '0/0/1', 0] + ['-'] * 10 +
                        ['0/0/20/0', 'procs,no-accepted,baseline,unconverged,single-job', 6000]], rows
        legacy_spec = {k: v for k, v in spec.items() if k != 'shape'} | dict(kind='int', count=5, order='permuted', op='unique')
        for k, (kwargs, record) in enumerate([(dict(spec=[]), 'job.json'),
                                              (dict(spec=dict(spec, shape='dedup:bad-kind:5:permuted:unique')), 'job.json'),
                                              (dict(spec=dict(spec, shape='dedup:int:5:permuted:unique-x')), 'job.json'),
                                              (dict(spec=dict(spec, shape='dedup:int:0:permuted:unique')), 'job.json'),
                                              (dict(spec=dict(spec, shape='suite:io')), 'job.json'),
                                              (dict(spec=dict(legacy_spec, kind='bad-kind')), 'job.json'),
                                              (dict(spec=dict(legacy_spec, count=0)), 'job.json'),
                                              (dict(spec=dict(legacy_spec, count='5')), 'job.json'),
                                              (dict(statuses=(('jvm-check', 0), ('jvm-check', 0))), 'status.tsv'),
                                              (dict(statuses=(('jvm-check', 0), ('rust-1', 0))), 'status.tsv'),
                                              (dict(statuses=(('jvm-check', 0), ('jvm-999x', 0))), 'status.tsv')]):
            d = write(os.path.join(root, f'm{k}'), **kwargs)
            try:
                job(d)
            except MalformedRecord as error:
                assert error == MalformedRecord(f'm{k}', record, 1 if record == 'job.json' else 3), error
            else:
                raise AssertionError(f'expected a malformed {record}')
        for k, other in enumerate([dict(spec, heap=8), dict(spec, shape='dedup:int:5:ascending:unique'),
                                   dict(legacy_spec, order='ascending')]):
            try:
                job(write(os.path.join(root, f'p{k}'), spec=other), {spec['id']: spec})
            except MalformedRecord as error:
                assert error == MalformedRecord(f'p{k}', 'job.json', 1), error
            else:
                raise AssertionError('expected a job.json the plan does not name')
        # an earlier job.sh's record names its shape by its deduplication fields: the same shape as the plan's token
        assert job(write(os.path.join(root, 'old'), spec=legacy_spec), {spec['id']: spec}).shape == good.shape
        # a suite job: each case its own row, in its suite's order, and every case of every process vouched for
        suite = dict(spec, shape='suite:map-bound', id='002-measure-jvm-suite-map-bound-h4-j1')
        names = [e.case.name for e in shapes.SUITES[shapes.Suite.MAP_BOUND]]

        def suite_text(names=names, group='map', order=None, charges=None, broken=()):
            """A process file of `names`' cases, each case's rounds at the anchor's cost (its baselines disagreeing in
            every round for the cases at `broken`)."""
            order = range(len(names)) if order is None else order
            charges = charges or [6000] * len(names)
            def rounds(i):
                b1 = 30300.0 if i in broken else 300.0
                return ''.join(ratios.g_row(2 + i, k, 180000, [((60300.0, 0.0, 0), (300.0, 0.0, 0), (300.0, 0.0, 0))] * 2 +
                                            [((60300.0, 0.0, 0), (b1, 0.0, 0), (300.0, 0.0, 0))] * 2 +
                                            [((5300.0, 0.0, 0), (300.0, 0.0, 0), (300.0, 0.0, 0))]) for k in range(20))
            return (ratios.header(20, cases=len(order)).replace('# protocol', f'# configuration {reference_label(4)}\n# protocol')
                    + ''.join(f'C\t{2 + i}\t{names[i]}\t{group}\t{charges[i]}\t1\t512\n' + ratios.clean_rows(2 + i) + rounds(i)
                              for i in order))

        def suite_job(name, text=None, check=None, spec=suite, names=names, group='map', work='evaluate', adjust=0):
            return job(write(os.path.join(root, name), spec=spec, check=check or (6000, 1000) + (6000,) * len(names),
                             cases=tuple((n, group) for n in names), extra={'jvm-1.tsv': text or suite_text(names, group)},
                             work=work, adjust=adjust), {spec['id']: spec})
        s = suite_job('suite')
        assert s.shape == shapes.Named(shapes.Suite.MAP_BOUND) and refusal(s, os.path.join(s.path, 'jvm-1.tsv')) is None
        rows = measure_rows([s], {s.path: process_files(s)}, {}, priced_first(s))
        assert [(r[0], r[8]) for r in rows] == [(n, '6000') for n in names], rows
        for k, (text, check, reason) in enumerate([(suite_text(order=(1, 0, 2)), None, Unconfirmed.CASES),
                                                   (suite_text(order=(0, 1)), None, Unconfirmed.CASES),
                                                   (None, (6000, 1000, 6000, 6001, 6000), Unconfirmed.CHARGE),
                                                   (suite_text(charges=(6000, 6001, 6000)), None, Unconfirmed.CHARGE)]):
            j = suite_job(f'suite{k}', text, check)
            got = refusal(j, os.path.join(j.path, 'jvm-1.tsv'))
            assert got == NotConfirmed(os.path.join(j.path, 'jvm-1.tsv'), reason), (k, got)
        # input work: each case's group and work are the suite's, and its charge is its adjustment exactly
        exponents = [e.case.name for e in shapes.SUITES[shapes.Suite.IO_EXPONENT]]
        works = [e.case.work.value for e in shapes.SUITES[shapes.Suite.IO_EXPONENT]]
        io_spec = dict(spec, shape='suite:io-exponent', id='003-measure-jvm-suite-io-exponent-h4-j1')
        io_text = suite_text(exponents, 'literalExponent')

        def io_job(name, adjust=6000, group='literalExponent', last_work=works[-1], text=io_text, check=None):
            j = suite_job(name, text, check, spec=io_spec, names=exponents, group=group, work='parse-program', adjust=adjust)
            lines = shapes.read_lines(os.path.join(j.path, 'cases.tsv'))
            with open(os.path.join(j.path, 'cases.tsv'), 'w') as f:
                f.write('\n'.join(lines[:-1] + [lines[-1].rsplit('\t', 1)[0] + '\t' + last_work]) + '\n')
            return j
        assert works == ['parse-program'] * 5 + ['parse-data']
        for name, kwargs, reason in [('io', {}, None), ('io-adjust', dict(adjust=6001), Unconfirmed.CHARGE),
                                     # charged its adjustment exactly, in every file, but that is no charge
                                     ('io-zero', dict(adjust=0, text=suite_text(exponents, 'literalExponent', charges=[0] * 6),
                                                      check=(6000, 1000) + (0,) * 6), Unconfirmed.CHARGE),
                                     ('io-group', dict(group='programByte', text=io_text.replace('literalExponent', 'programByte')),
                                      Unconfirmed.CASES),
                                     ('io-work', dict(last_work='parse-program'), Unconfirmed.CASES)]:
            j = io_job(name, **kwargs)
            got = refusal(j, os.path.join(j.path, 'jvm-1.tsv'))
            assert got == (None if reason is None else NotConfirmed(os.path.join(j.path, 'jvm-1.tsv'), reason)), (name, got)
        # a suite whose cases answer false by design: each case's outcome is its suite's, exactly
        member = dict(spec, shape='suite:membership', id='004-measure-jvm-suite-membership-h4-j1')
        members = [e.case.name for e in shapes.SUITES[shapes.Suite.MEMBERSHIP]]
        wanted = tuple(e.outcome.value for e in shapes.SUITES[shapes.Suite.MEMBERSHIP])
        assert wanted == ('false', 'false', 'ok', 'ok', 'ok') + ('false',) * 11, wanted
        for name, outcomes, reason in [('member', wanted, None),
                                       ('member-ok', ('ok',) * len(members), Unconfirmed.OUTCOME),
                                       ('member-false', wanted[:2] + ('false',) + wanted[3:], Unconfirmed.OUTCOME),
                                       ('member-error', wanted[:-1] + ('error Limit',), Unconfirmed.CHECK_FAILED)]:
            j = job(write(os.path.join(root, name), spec=member, check=(6000, 1000) + (6000,) * len(members),
                          cases=tuple((n, 'in') for n in members), outcomes=('ok', 'ok') + outcomes,
                          extra={'jvm-1.tsv': suite_text(members, 'in')}), {member['id']: member})
            got = refusal(j, os.path.join(j.path, 'jvm-1.tsv'))
            assert got == (None if reason is None else NotConfirmed(os.path.join(j.path, 'jvm-1.tsv'), reason)), (name, got)
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            assert confirm(s.path) == 0
            # one case without an accepted round leaves the job unconfirmed, naming that case
            assert confirm(suite_job('suite-unpriced', suite_text(broken=(1,))).path) == 1
        assert printed.getvalue().endswith(f'jvm-1.tsv\t{names[1]}\tno-accepted-round\n'), \
            printed.getvalue()
        # an indicative job excuses that case, and lists it; it does not excuse a planned process with no file
        loose = dict(suite, pricing='indicative')
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            assert confirm(suite_job('suite-indicative', suite_text(broken=(1,)), spec=loose).path) == 0
        assert printed.getvalue() == (f'{os.path.join(root, "suite-indicative", "jvm-1.tsv")}\t{names[1]}'
                                      f'\tno-accepted-round\tindicative\n'), printed.getvalue()
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            assert confirm(suite_job('suite-indicative-half', spec=dict(loose, processes=2)).path) == 1
        assert printed.getvalue() == (f'{os.path.join(root, "suite-indicative-half", "jvm-2.tsv")}'
                                      f'\tno-file\n'), printed.getvalue()
        # nor a present file that is refused: its cases out of the planned order
        refused = suite_job('suite-indicative-refused', suite_text(order=(1, 0, 2)), spec=loose).path
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            assert confirm(refused) == 1
        refused_file = os.path.join(refused, 'jvm-1.tsv')
        assert printed.getvalue() == f'{refused_file}\tNotConfirmed(path={refused_file}, reason=cases)\n', \
            printed.getvalue()
        # a recorded pricing must be the planned one, and one it names; an earlier job.json without one was held to
        # every price, so it matches a plan of required jobs and no other
        def written(name, spec):
            return write(os.path.join(root, name), spec=spec, check=(6000, 1000) + (6000,) * len(names),
                         cases=tuple((n, 'map') for n in names), extra={'jvm-1.tsv': suite_text(names, 'map')})
        unrecorded = written('suite-unrecorded', suite)
        for name, spec, planned_job in (('suite-unplanned-pricing', loose, suite),
                                        ('suite-unrecorded-indicative', suite, loose),
                                        ('suite-unknown-pricing', dict(suite, pricing='optional'), suite)):
            try:
                job(written(name, spec), {suite['id']: planned_job})
            except MalformedRecord as error:
                assert error == MalformedRecord(name, 'job.json', 1), error
            else:
                raise AssertionError(f'{name}: a pricing other than the planned one must be refused')
        assert job(unrecorded, {suite['id']: dict(suite, pricing='required')}).pricing == plan.Pricing.REQUIRED
        assert job(unrecorded, {suite['id']: suite}).pricing == plan.Pricing.REQUIRED
        # with no plan to compare (--confirm), a pricing it does not name is refused, its cause kept
        alone = written('suite-unknown-alone', dict(suite, pricing='optional'))
        try:
            confirm(alone)
        except MalformedRecord as error:
            assert error == MalformedRecord('suite-unknown-alone', 'job.json', 1), error
            assert isinstance(error.__cause__, ValueError), repr(error.__cause__)
        else:
            raise AssertionError('an unknown pricing must be refused without a plan')
        # a suite with an exclusion: its job times the rest, in its order, and confirms listing the excluded case as
        # excused with its typed reason; a job that timed the excluded case too is refused, whatever its prices
        bindings = dict(suite, shape='suite:bindings', id='005-measure-jvm-suite-bindings-h4-j1')
        timed = [e.case.name for e in shapes.SUITES[shapes.Suite.BINDINGS] if e.case.name != 'let: one binding']
        assert [n for _, n, _ in labelled(shapes.Named(shapes.Suite.BINDINGS), plan.Backend.JVM)] == timed
        assert [i for i, _, _ in labelled(shapes.Named(shapes.Suite.BINDINGS), plan.Backend.RUST)] == ['2', '3', '4']
        lookups = [e.case.name for e in shapes.SUITES[shapes.Suite.LOOKUPS]]
        assert [n for _, n, _ in labelled(shapes.Named(shapes.Suite.LOOKUPS), plan.Backend.JVM)] == lookups
        assert [n for _, n, _ in labelled(shapes.Named(shapes.Suite.LOOKUPS), plan.Backend.RUST)] == lookups[:-1]
        b = suite_job('bindings', suite_text(timed, 'varAccess'), spec=bindings, names=timed, group='varAccess')
        assert refusal(b, os.path.join(b.path, 'jvm-1.tsv')) is None
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            assert confirm(b.path) == 0
        assert printed.getvalue() == (f'{b.path}\tlet: one binding\tnonpositive-net'
                                      f'\texcluded\n'), printed.getvalue()
        every = [(e.case.name, e.case.group) for e in shapes.SUITES[shapes.Suite.BINDINGS]]
        whole = job(write(os.path.join(root, 'bindings-whole'), spec=bindings, check=(6000, 1000) + (6000,) * 4,
                          cases=tuple(every), extra={'jvm-1.tsv': suite_text([n for n, _ in every], 'varAccess')}),
                    {bindings['id']: bindings})
        assert refusal(whole, os.path.join(whole.path, 'jvm-1.tsv')) == NotConfirmed(
            os.path.join(whole.path, 'jvm-1.tsv'), Unconfirmed.CASES)
        # the summary never prices an excluded case: it lists it, of each planned shape and backend that has one
        rows = measure_rows([b], {b.path: process_files(b)}, {}, priced_first(b))
        assert [r[0] for r in rows] == timed, rows
        assert excluded_rows([b], None) == [['suite-bindings', 'jvm', 'let: one binding', 'nonpositive-net']]
        lookup_plan = {i['id']: i for i in plan.matrix(dict(suites=[dict(backends=['rust', 'jvm'],
                                                                          suites=['lookups', 'bindings', 'trim'], jobs=1,
                                                                          processes=1, rounds=20, heap=4)]))}
        one_key = 'get: 65,536 lookups of one key in 1048576 keys, 1-character prefix'
        assert excluded_rows([], lookup_plan) == [['suite-bindings', 'jvm', 'let: one binding', 'nonpositive-net'],
                                                  ['suite-bindings', 'rust', 'let: one binding', 'nonpositive-net'],
                                                  ['suite-lookups', 'rust', one_key, 'nonpositive-net']]
        # decisions: runs of one plan, each process's every case unrounded, every gap reconciled against the plan
        os.makedirs(os.path.join(root, 'plans'))
        campaign_path = os.path.join(root, 'plans', 'campaign.json')
        with open(campaign_path, 'w') as f:
            json.dump(dict(suites=[dict(backends=['jvm'], suites=['bindings'], jobs=2, processes=2, rounds=20, heap=4)],
                           capacity=[dict(kinds=['int'], counts=[5], orders=['permuted'], ops=['unique'], heaps=[4])]), f)
        with open(campaign_path) as f:
            j1, j2, cap = plan.matrix(json.load(f))
        assert (j1['id'], j2['id'], cap['id']) == ('001-measure-jvm-suite-bindings-h4-j1',
                                                   '002-measure-jvm-suite-bindings-h4-j2',
                                                   '003-capacity-jvm-int-5-permuted-unique-h4-j1')
        stats = ('label\tcpu\tuser\tnice\tsystem\tidle\tiowait\tirq\tsoftirq\tsteal\n' +
                 ''.join(f'before-{i}\tcpu0\t1\t0\t1\t10\t0\t0\t0\t0\nafter-{i}\tcpu0\t2\t0\t2\t20\t0\t0\t0\t1\n'
                         for i in (1, 2)))

        def run_job(run, spec, processes, program='p', broken=(), name=None, extra=None):
            d = write(os.path.join(root, run, name or f'gas-{spec["id"]}'), spec=spec, check=(6000, 1000) + (6000,) * 3,
                      cases=tuple((n, 'varAccess') for n in timed),
                      statuses=(('jvm-check', 0), ('check-exact', 0)) + tuple((f'jvm-{i}', 0) for i in processes),
                      extra={'stat.tsv': stats, **{f'jvm-{i}.tsv': suite_text(timed, 'varAccess', broken=broken)
                                                   for i in processes}, **(extra or {})})
            if program != 'p':
                lines = shapes.read_lines(os.path.join(d, 'cases.tsv'))
                with open(os.path.join(d, 'cases.tsv'), 'w') as f:
                    f.write('\n'.join(lines[:2] + [lines[2].replace('\tp\t', f'\t{program}\t')] + lines[3:]) + '\n')
            return d

        def capacity_job(run, statuses, stray=False):
            d = write(os.path.join(root, run, f'gas-{cap["id"]}'), spec=cap, statuses=statuses)
            if not stray:
                os.remove(os.path.join(d, 'jvm-1.tsv'))
            return d

        def damage(path):
            with open(path, 'wb') as f:
                f.write(b'label\tstatus\tseconds\n\xff\xfe\n')
        # run-a: the first job's second case without an accepted round in both processes, and a Rust file in that JVM
        # job; the second job's second process without a file and a third it never planned; a directory naming no
        # planned job; a capacity job whose heap was exhausted, with a process file it cannot have timed
        a1 = run_job('run-a', j1, (1, 2), broken=(1,))
        foreign = os.path.join(a1, 'rust-1.tsv')
        shutil.copy(os.path.join(a1, 'jvm-1.tsv'), foreign)
        unplanned = os.path.join(run_job('run-a', j2, (1,)), 'jvm-3.tsv')
        shutil.copy(os.path.join(root, 'run-a', f'gas-{j2["id"]}', 'jvm-1.tsv'), unplanned)
        os.makedirs(os.path.join(root, 'run-a', 'gas-unread'))
        stray = os.path.join(capacity_job('run-a', (('jvm-check', 3), ('check-exact', 1)), stray=True), 'jvm-1.tsv')
        # run-b: the first job's first case edited; its second process file not text; no second job; a capacity job
        # interrupted before its check's status was recorded
        damaged = os.path.join(run_job('run-b', j1, (1, 2), program='p2'), 'jvm-2.tsv')
        damage(damaged)
        capacity_job('run-b', ())
        # run-c: two directories recording the first job; the second job's artifact with a status record that is not
        # text; no capacity job
        run_job('run-c', j1, (1, 2))
        run_job('run-c', j1, (1, 2), name='gas-again')
        damage(os.path.join(run_job('run-c', j2, (1, 2)), 'status.tsv'))

        def decided(runs, excuses=()):
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                status = decisions(runs, excuses)
            sections = {}
            for block in printed.getvalue().split('## ')[1:]:
                title, header, *body = block.rstrip('\n').split('\n')
                sections[title] = (header.split('\t'), [r.split('\t') for r in body])
            return status, sections
        runs = [(os.path.join(root, 'run-a'), campaign_path), (os.path.join(root, 'run-b') + os.sep, campaign_path),
                (os.path.join(root, 'run-c'), campaign_path)]
        status, sections = decided(runs)
        assert status == 1 and list(sections) == ['decisions', 'gaps', 'excluded', 'identities'], (status, sections)
        header, rows = sections['decisions']
        assert header == DECISIONS and header[21:] == [
            'fails no-accepted', 'fails interval', 'fails cross', 'fails baseline', 'fails collections',
            'fails clean-above', 'fails clean-unverified', 'fails warm-up'], header
        # every column is its own: read by its name, a cross-check reads back as the measurement, never its condition
        assert len(set(DECISIONS)) == len(DECISIONS), DECISIONS
        # each case identified by its line's adjustment, program, baseline, data and work, so the case run-b edited is
        # another case under the same name
        unedited = hashlib.sha256(b'[0,"p","b","null","evaluate"]').hexdigest()
        edited = hashlib.sha256(b'[0,"p2","b","null","evaluate"]').hexdigest()
        assert (unedited, edited) == ('9537c302a314b824b1febe65cd727fc3aea022f2228093aec617a21c6226d0c0',
                                      'dca73d604191a9ff37497288e730705a78c7b7903965ba22f4c2cb275de203b0')
        assert [(r[0], r[1], r[4], r[5], r[6]) for r in rows] == [
            (n, edited if (n, run) == (timed[0], 'run-b') else unedited, run, i, stem)
            for run, i, stem in (('run-a', j1['id'], 'jvm-1'), ('run-a', j1['id'], 'jvm-2'), ('run-a', j2['id'], 'jvm-1'),
                                 ('run-b', j1['id'], 'jvm-1')) for n in timed], rows
        # unrounded: a priced case's gas, charge and ratio, interval, cross-check and shares; an unpriced one's conditions
        assert rows[0] == [timed[0], unedited, 'jvm', '4', 'run-a', j1['id'], 'jvm-1', 'model', 'required', 'gross 4',
                           '6000.0', '6000', '1.0', '0.0', '0.0', '0.0', '0.0', '0.0', '20', '20', 'yes'] + ['0'] * 8, rows[0]
        assert rows[1] == [timed[1], unedited, 'jvm', '4', 'run-a', j1['id'], 'jvm-1', 'model', 'required', 'gross 4',
                           '-', '6000', '-', '-', '-', '1.0', '0.0', '0.0', '0', '20', 'no',
                           '1', '0', '0', '1', '0', '0', '0', '0'], rows[1]
        assert [r[20] for r in rows] == ['yes', 'no', 'yes'] * 2 + ['yes'] * 6, [r[20] for r in rows]
        unplanned_cause = NotConfirmed(unplanned, Unconfirmed.UNPLANNED)
        # a required job's confirmed file with an unpriced case is a gap, as `--confirm` fails it; its rows are kept
        unpriced_cause = UnpricedCases((timed[1],))
        gaps = [['run-a', 'gas-unread', '-', 'unreadable-job', cell(MissingRecord('gas-unread', 'job.json')), 'no'],
                ['run-a', j1['id'], 'jvm-1', 'unpriced-process', cell(unpriced_cause), 'no'],
                ['run-a', j1['id'], 'jvm-2', 'unpriced-process', cell(unpriced_cause), 'no'],
                ['run-a', j1['id'], 'rust-1', 'refused-process', cell(NotConfirmed(foreign, Unconfirmed.BACKEND)), 'no'],
                ['run-a', j2['id'], 'jvm-2', 'missing-process', '-', 'no'],
                ['run-a', j2['id'], 'jvm-3', 'refused-process', cell(unplanned_cause), 'no'],
                ['run-a', cap['id'], 'jvm-1', 'refused-process', cell(NotConfirmed(stray, Unconfirmed.CAPACITY)), 'no'],
                ['run-b', j2['id'], '-', 'missing-job', '-', 'no'],
                ['run-b', j1['id'], 'jvm-2', 'refused-process', cell(UnreadableFile(damaged)), 'no'],
                ['run-b', cap['id'], '-', 'no-capacity-result', '-', 'no'],
                # an artifact whose record is refused is its planned job's one gap, with the refusal
                ['run-c', j2['id'], '-', 'unreadable-job', cell(UnreadableRecord(f'gas-{j2["id"]}', 'status.tsv')), 'no'],
                ['run-c', j1['id'], '-', 'duplicate-job', '-', 'no'], ['run-c', cap['id'], '-', 'missing-job', '-', 'no']]
        assert sections['gaps'] == (['run', 'job', 'process', 'gap', 'cause', 'excused'], gaps), sections['gaps']
        # every planned measuring job's excluded cases, whether its artifact was read or not
        assert sections['excluded'][1] == [[run, i, 'jvm', 'let: one binding', 'nonpositive-net']
                                           for run in ('run-a', 'run-b', 'run-c') for i in (j1['id'], j2['id'])], \
            sections['excluded']
        assert sections['identities'][1] == [['hashes', timed[0], unedited], ['hashes', timed[0], edited]] + [
            ['names', n, unedited] for n in timed], sections['identities']
        # the causes the gaps render are kept: a text record's or file's decoding failure
        with contextlib.redirect_stdout(io.StringIO()):
            b_jobs, _, _ = read_jobs(os.path.join(root, 'run-b'), {p['id']: p for p in (j1, j2, cap)})
        unreadable = refusal(b_jobs[0], damaged)
        assert unreadable == UnreadableFile(damaged) and isinstance(unreadable.__cause__, UnicodeDecodeError), unreadable
        _, c_unread, _ = read_jobs(os.path.join(root, 'run-c'), {p['id']: p for p in (j1, j2, cap)})
        assert [(d, e) for d, e in c_unread] == [(j2['id'], UnreadableRecord(f'gas-{j2["id"]}', 'status.tsv'))]
        assert isinstance(c_unread[0][1].__cause__, UnicodeDecodeError), repr(c_unread[0][1].__cause__)
        # every gap excused: a job's whole, or one process; the rows are the same, and the runs are decided
        excuses = [Excuse.parse(e) for e in (
            'run-a/gas-unread', f'run-a/{j1["id"]}/jvm-1', f'run-a/{j1["id"]}/jvm-2', f'run-a/{j1["id"]}/rust-1',
            f'run-a/{j2["id"]}/jvm-2', f'run-a/{j2["id"]}/jvm-3', f'run-a/{cap["id"]}', f'run-b/{j2["id"]}',
            f'run-b/{j1["id"]}/jvm-2', f'run-b/{cap["id"]}', f'run-c/{j2["id"]}', f'run-c/{j1["id"]}', f'run-c/{cap["id"]}')]
        status, excused = decided(runs, excuses)
        assert status == 0 and excused['decisions'] == sections['decisions'], status
        assert excused['gaps'][1] == [g[:-1] + ['yes'] for g in gaps], excused['gaps']
        status, partly = decided(runs, excuses[:4] + excuses[5:])
        assert status == 1 and [g[-1] for g in partly['gaps'][1]] == ['yes'] * 4 + ['no'] + ['yes'] * 8, partly['gaps']
        assert decided(runs, [Excuse.parse(f'run-a/{j2["id"]}')] + excuses[:4] + excuses[6:])[0] == 0
        # an excuse that covers nothing is refused before anything is printed
        for text in (f'run-a/{j2["id"]}/jvm-1', f'run-b/{j1["id"]}/jvm-1', 'run-d/gas-unread', f'run-a/{j1["id"]}/jvm-3',
                     f'run-c/gas-{j2["id"]}', f'run-c/{cap["id"]}/jvm-1'):
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                try:
                    decisions(runs, [Excuse.parse(text)])
                except UnusedExcuse as error:
                    assert error == UnusedExcuse(Excuse.parse(text)) and printed.getvalue() == '', (error, printed.getvalue())
                else:
                    raise AssertionError(f'{text}: expected UnusedExcuse')
        for text in ('run-a', 'run-a//jvm-1', '/job', 'a/b/c/d', ''):
            try:
                Excuse.parse(text)
            except MalformedExcuse as error:
                assert error == MalformedExcuse(text), error
            else:
                raise AssertionError(f'{text!r}: expected MalformedExcuse')
        assert Excuse.parse('r/j/jvm-2') == Excuse('r', 'j', 'jvm-2') and Excuse.parse('r/j') == Excuse('r', 'j', None)
        # one directory given twice, however spelt, is refused before any job is read; so are two runs of one name
        os.symlink(os.path.join(root, 'run-a'), os.path.join(root, 'run-link'))
        os.makedirs(os.path.join(root, 'other', 'run-a'))
        # a regular file or a missing directory is no run, refused with its cause
        for second, expected, cause in (
                (os.path.join(root, 'run-a') + os.sep, None, type(None)), (os.path.relpath(runs[0][0]), None, type(None)),
                (os.path.join(root, 'run-link'), None, type(None)),
                (os.path.join(root, 'other', 'run-a'), DuplicateRun('run-a'), type(None)),
                (os.path.join(root, 'missing'), UnreadableRun(os.path.join(root, 'missing')), FileNotFoundError),
                (campaign_path, UnreadableRun(campaign_path), NotADirectoryError)):
            expected = expected or AliasedRun(runs[0][0], second)
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                try:
                    decisions(runs[:1] + [(second, campaign_path)])
                except CampaignError as error:
                    assert error == expected and printed.getvalue() == '', (error, expected)
                    assert type(error.__cause__) is cause, repr(error.__cause__)
                else:
                    raise AssertionError(f'{second}: expected {expected!r}')
        os.remove(os.path.join(root, 'run-link'))
        # two runs reached through links and `..` are named by the directories the system opens, never lexically
        for run in ('run-x', 'run-y'):
            os.makedirs(os.path.join(root, 'hops', run, 'sub'))
            os.symlink(os.path.join(root, 'hops', run, 'sub'), os.path.join(root, f'hop-{run}'))
        _, hopped = decided([(os.path.join(root, f'hop-{run}', '..'), campaign_path) for run in ('run-x', 'run-y')])
        assert [g[:4] for g in hopped['gaps'][1]] == [
            [run, i, '-', gap] for run in ('run-x', 'run-y')
            for i, gap in (('sub', 'unreadable-job'), (j1['id'], 'missing-job'), (j2['id'], 'missing-job'),
                           (cap['id'], 'missing-job'))], hopped['gaps']
        for run in ('run-x', 'run-y'):
            os.remove(os.path.join(root, f'hop-{run}'))
        # a run whose name holds a tab keeps every row's columns: the name is one escaped cell
        run_job('run\tt', j1, (1, 2))
        _, tabbed = decided([(os.path.join(root, 'run\tt'), campaign_path)])
        assert {len(r) for r in tabbed['decisions'][1]} == {len(DECISIONS)} and \
            {r[4] for r in tabbed['decisions'][1]} == {'run\\tt'}, tabbed['decisions']
        assert [g[:4] for g in tabbed['gaps'][1]] == [['run\\tt', j2['id'], '-', 'missing-job'],
                                                      ['run\\tt', cap['id'], '-', 'missing-job']], tabbed['gaps']
        # an artifact renamed whose job.json names its planned job but whose later record is refused is that job's one
        # gap, its cause kept, in the decisions and the summary alike; recorded twice, by a readable copy too, the job
        # is duplicated and neither read
        later = run_job('run-g', j1, (1, 2), name='renamed-later')
        damage(os.path.join(later, 'status.tsv'))
        g_planned = {p['id']: p for p in (j1, j2, cap)}
        _, g_unread, _ = read_jobs(os.path.join(root, 'run-g'), g_planned)
        assert g_unread == [(j1['id'], UnreadableRecord('renamed-later', 'status.tsv'))], g_unread
        assert isinstance(g_unread[0][1].__cause__, UnicodeDecodeError), repr(g_unread[0][1].__cause__)
        status, g_sections = decided([(os.path.join(root, 'run-g'), campaign_path)])
        assert status == 1 and g_sections['gaps'][1] == [
            ['run-g', j1['id'], '-', 'unreadable-job', cell(UnreadableRecord('renamed-later', 'status.tsv')), 'no'],
            ['run-g', j2['id'], '-', 'missing-job', '-', 'no'], ['run-g', cap['id'], '-', 'missing-job', '-', 'no']], \
            g_sections['gaps']
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            main(os.path.join(root, 'run-g'), campaign_path)
        summary = printed.getvalue().split('## missing jobs\n', 1)[1].split('\n\n', 1)[0].splitlines()
        assert summary == ['job\tmissing', f'{j2["id"]}\tno artifact', f'{cap["id"]}\tno artifact',
                           f'{j1["id"]}\tUnreadableRecord(job=renamed-later, record=status.tsv)'], summary
        run_job('run-g', j1, (1, 2))
        # its twins' job.json alone is read: their other records are never opened
        reads, real_read = [], read

        def counted(job_dir, name):
            reads.append((os.path.basename(job_dir), name))
            return real_read(job_dir, name)
        globals()['read'] = counted
        try:
            jobs_g, g_unread, g_duplicated = read_jobs(os.path.join(root, 'run-g'), g_planned)
        finally:
            globals()['read'] = real_read
        assert (jobs_g, g_unread, g_duplicated) == ([], [], [j1['id'], j1['id']]), (jobs_g, g_unread, g_duplicated)
        assert sorted(reads) == [(f'gas-{j1["id"]}', 'job.json'), ('renamed-later', 'job.json')], reads
        _, g_sections = decided([(os.path.join(root, 'run-g'), campaign_path)])
        assert [g[:4] for g in g_sections['gaps'][1]] == [['run-g', j1['id'], '-', 'duplicate-job'],
                                                          ['run-g', j2['id'], '-', 'missing-job'],
                                                          ['run-g', cap['id'], '-', 'missing-job']], g_sections['gaps']
        # a job directory that cannot be listed is its planned job's unreadable gap, its cause kept; --confirm refuses it
        # (root lists any directory, so there is nothing to deny it)
        # (an artifact renamed: its record names its planned job, which is its one gap). A job directory the system will
        # not search is refused at its first record, with that cause, never read as one missing it
        if os.geteuid() != 0:
            hidden = run_job('run-e', j1, (1, 2), name='renamed')
            unsearched = run_job('run-e', j2, (1, 2))
            os.chmod(hidden, 0o311)
            os.chmod(unsearched, 0o611)
            status, unlisted = decided([(os.path.join(root, 'run-e'), campaign_path)])
            _, e_unread, _ = read_jobs(os.path.join(root, 'run-e'), {p['id']: p for p in (j1, j2, cap)})
            try:
                confirm(hidden)
            except UnreadableListing as error:
                refused_listing = error
            os.chmod(hidden, 0o755)
            os.chmod(unsearched, 0o755)
            assert status == 1 and unlisted['decisions'][1] == [] and unlisted['gaps'][1] == [
                ['run-e', j2['id'], '-', 'unreadable-job', cell(UnreadableRecord(f'gas-{j2["id"]}', 'job.json')), 'no'],
                ['run-e', j1['id'], '-', 'unreadable-job', cell(UnreadableListing('renamed')), 'no'],
                ['run-e', cap['id'], '-', 'missing-job', '-', 'no']], unlisted
            assert [type(e.__cause__) for _, e in e_unread] == [PermissionError, PermissionError], repr(e_unread)
            # the summary accounts for them alike: each refused once, never also a missing artifact
            os.chmod(hidden, 0o311)
            os.chmod(unsearched, 0o611)
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                main(os.path.join(root, 'run-e'), campaign_path)
            os.chmod(hidden, 0o755)
            os.chmod(unsearched, 0o755)
            summary = printed.getvalue().split('## missing jobs\n', 1)[1].split('\n\n', 1)[0].splitlines()
            j2_dir = f'gas-{j2["id"]}'
            assert summary == ['job\tmissing', f'{cap["id"]}\tno artifact',
                               f'{j2_dir}\tUnreadableRecord(job={j2_dir}, record=job.json)',
                               f'{j1["id"]}\tUnreadableListing(job=renamed)'], summary
            # a run the system lists but will not search is refused, never read as one without jobs
            os.chmod(os.path.join(root, 'run-e'), 0o611)
            try:
                run_entries(os.path.join(root, 'run-e'))
            except UnreadableRun as error:
                unsearchable = error
            os.chmod(os.path.join(root, 'run-e'), 0o755)
            assert unsearchable == UnreadableRun(os.path.join(root, 'run-e')) and \
                isinstance(unsearchable.__cause__, PermissionError), repr(unsearchable)
            assert refused_listing == UnreadableListing('renamed') and \
                isinstance(refused_listing.__cause__, PermissionError), repr(refused_listing)
        # a job two directories record is duplicated even when one of them cannot be listed: neither is read
        if os.geteuid() != 0:
            run_job('run-f', j1, (1, 2))
            twin = run_job('run-f', j1, (1, 2), name='twin')
            os.chmod(twin, 0o311)
            f_jobs, f_unread, f_duplicated = read_jobs(os.path.join(root, 'run-f'), {p['id']: p for p in (j1, j2, cap)})
            os.chmod(twin, 0o755)
            assert (f_jobs, f_unread, f_duplicated) == ([], [], [j1['id']] * 2), (f_jobs, f_unread, f_duplicated)
        try:
            read(os.path.join(root, 'run-a', 'gas-unread'), 'job.json')
        except MissingRecord as error:
            assert error == MissingRecord('gas-unread', 'job.json') and isinstance(error.__cause__, FileNotFoundError)
        else:
            raise AssertionError('expected a missing record')
        # a run directory is a path, not a pattern: `run[a]` reads its own jobs, never a sibling `runa`'s
        os.makedirs(os.path.join(root, 'run[a]'))
        shutil.copytree(os.path.join(root, 'run-a', f'gas-{j1["id"]}'), os.path.join(root, 'runa', f'gas-{j1["id"]}'))
        status, literal = decided([(os.path.join(root, 'run[a]'), campaign_path)])
        assert status == 1 and literal['decisions'][1] == [] and [g[3] for g in literal['gaps'][1]] == ['missing-job'] * 3, \
            literal
        assert decision_args(['--excuse', 'r/j', '--excuse', 'r/k/jvm-1', 'd', 'c', 'e', 'f']) == (
            [Excuse('r', 'j', None), Excuse('r', 'k', 'jvm-1')], [('d', 'c'), ('e', 'f')])
        for args in ([], ['d'], ['d', 'c', 'e'], ['d', 'c', '--excuse', 'r/j'], ['--excuse'], ['--excuse', 'r/j'],
                     ['--gross-2', 'd', 'c']):
            assert decision_args(args) is None, args
        # a signed charge gives a signed quotient, unrounded; a zero charge an infinite one
        negative = suite_job('negative', suite_text(timed, 'varAccess', charges=[-3, 7, 6000]), spec=bindings, names=timed,
                             group='varAccess', check=(6000, 1000, -3, 7, 6000))
        assert refusal(negative, os.path.join(negative.path, 'jvm-1.tsv')) is None
        signed = process_rows('r', negative, 'jvm-1', verdict(negative, os.path.join(negative.path, 'jvm-1.tsv')))
        assert [(r[10], r[11], r[12]) for r in signed] == [('6000.0', -3, '-2000.0'), ('6000.0', 7, repr(6000 / 7)),
                                                           ('6000.0', 6000, '1.0')], [(r[10], r[11], r[12]) for r in signed]
        zero = suite_job('zero-charge', suite_text(timed, 'varAccess', charges=[0, 6000, 6000]), spec=bindings, names=timed,
                         group='varAccess', check=(6000, 1000, 0, 6000, 6000))
        assert process_rows('r', zero, 'jvm-1', verdict(zero, os.path.join(zero.path, 'jvm-1.tsv')))[0][11:13] == [0, 'inf']
        # --confirm reconciles every complete file: one past the plan fails a job whose planned processes all confirm
        # and so does another backend's file in it
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            extra = suite_job('bindings-extra', suite_text(timed, 'varAccess'), spec=bindings, names=timed,
                              group='varAccess')
            for name in ('jvm-2.tsv', 'rust-1.tsv'):
                shutil.copy(os.path.join(extra.path, 'jvm-1.tsv'), os.path.join(extra.path, name))
            assert confirm(extra.path) == 1
        past, other = os.path.join(extra.path, 'jvm-2.tsv'), os.path.join(extra.path, 'rust-1.tsv')
        assert printed.getvalue().splitlines()[:2] == [f'{past}\tNotConfirmed(path={past}, reason=unplanned)',
                                                       f'{other}\tNotConfirmed(path={other}, reason=backend)'], \
            printed.getvalue()
        # (a job's process files are those of its listing, made when it is read)
        assert [os.path.basename(p) for p in process_files(extra)] == ['jvm-1.tsv']
        extra = dataclasses.replace(extra, entries=listing(extra.path))
        assert [os.path.basename(p) for p in process_files(extra)] == ['jvm-1.tsv', 'jvm-2.tsv', 'rust-1.tsv']
        assert [process_file(p) for p in ('jvm-12.tsv', 'x/rust-01.tsv', 'jvm-check.tsv', 'go-1.tsv', 'jvm-1.gc')] == [
            (plan.Backend.JVM, '12'), (plan.Backend.RUST, '01'), None, None, None]
        # a case line is hashed only once every check holds: a wrong outcome is refused with none hashed
        hashed, real_hash = [], case_hash

        def counted_hash(line):
            hashed.append(line)
            return real_hash(line)
        outcome_log = os.path.join(extra.path, 'jvm-check.log')
        with open(outcome_log) as f:
            logged = f.read()
        rows = logged.splitlines(keepends=True)
        assert rows[2].split('\t')[2] == 'ok\n', rows[2]
        with open(outcome_log, 'w') as f:
            f.write(''.join(rows[:2] + [rows[2].replace('\tok\n', '\tfalse\n')] + rows[3:]))
        globals()['case_hash'] = counted_hash
        try:
            wrong = refusal(extra, os.path.join(extra.path, 'jvm-1.tsv'))
        finally:
            globals()['case_hash'] = real_hash
        assert (wrong, hashed) == (NotConfirmed(os.path.join(extra.path, 'jvm-1.tsv'), Unconfirmed.OUTCOME), []), \
            (wrong, hashed)
        with open(outcome_log, 'w') as f:
            f.write(logged)
        globals()['case_hash'] = counted_hash
        try:
            right = verdict(extra, os.path.join(extra.path, 'jvm-1.tsv'))
        finally:
            globals()['case_hash'] = real_hash
        assert type(right) is Measured and len(hashed) == len(right.hashes) == len(rows), (right, hashed)
        # cheap checks first: a file's name, plan, exit and snapshots before the check's rows and cases file are read
        damage(os.path.join(extra.path, 'cases.tsv'))
        assert refusal(extra, past) == NotConfirmed(past, Unconfirmed.UNPLANNED)
        first = os.path.join(extra.path, 'jvm-1.tsv')
        unread_cases = refusal(extra, first)
        assert unread_cases == UnreadableFile(first) and isinstance(unread_cases.__cause__, UnicodeDecodeError), \
            repr(unread_cases)
        # a measuring job whose check exhausts the heap is a capacity result, and its process is never priced
        for d in os.listdir(root):
            shutil.rmtree(os.path.join(root, d))
        oom = job(write(os.path.join(root, 'oom'), statuses=(('jvm-check', 3), ('check-exact', 1))))
        assert capacity_rows([oom]) == [['int-5-permuted-unique', 4, 'measure', 'jvm-check', 'model', 'glibc 2.39',
                                         'heap-exhausted', 3, 'no result', '1', 0, 0, '0.0']], capacity_rows([oom])
        assert capacity_rows([good]) == [], 'a measuring job that did not exhaust its heap is no capacity result'
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(root)
        assert median_interval(list(range(5))) is None and median_interval(list(range(6))) == (0, 5, 0.96875)
    finally:
        shutil.rmtree(root)
    print('selftest ok')


if __name__ == '__main__':
    if sys.argv[1:] == ['--selftest']:
        selftest()
        sys.exit()
    if sys.argv[1:2] == ['--confirm'] and len(sys.argv) == 3:
        try:
            sys.exit(confirm(sys.argv[2]))
        except (CampaignError, ratios.AnalysisError) as error:
            sys.exit(f'refused: {error!r}')
    if sys.argv[1:2] == ['--decisions']:
        admitted, args = ratios.admissions(sys.argv[2:])
        try:
            parsed = decision_args(args)
            if parsed is None:
                sys.exit('usage: campaign.py --decisions [--gross-1] [--gross-2] [--gross-3] [--excuse <run>/<job>[/<process>]]... '
                         '<run directory> <campaign.json> [<run directory> <campaign.json>]...')
            sys.exit(decisions(parsed[1], parsed[0], admitted))
        except (CampaignError, ratios.AnalysisError, plan.PlanError) as error:
            sys.exit(f'refused: {error!r}')
    admitted, args = ratios.admissions(sys.argv[1:])
    if not args:
        sys.exit('usage: campaign.py [--gross-1] [--gross-2] [--gross-3] <directory> [campaign.json] | --confirm <job> | --selftest')
    try:
        main(args[0], args[1] if len(args) > 1 else None, admitted)
    except (CampaignError, ratios.AnalysisError, plan.PlanError) as error:
        sys.exit(f'refused: {error!r}')
