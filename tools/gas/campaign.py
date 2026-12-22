#!/usr/bin/env python3
"""A calibration campaign's results across runner jobs (`gas-calibration.yml`): one directory per job, as job.sh
leaves it.

Prints six tables, each cell rendered by value (`cell`). `missing jobs`: planned jobs (from the plan, when given)
without a directory, and directories without a complete record, each with what is missing. `refused processes`: complete process files ratios.py refuses,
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
the cases each measured shape never times (shape.py's `EXCLUDED`), with why; no row of `measure` names one.

Every priced process must be protocol `gross 4`, which records the process's warm-up before its first case (its `W`
row), and whose clean baselines, recorded before a case's first round, set each unit's baseline level independently of
the rounds judged against it. `--gross-3` admits files of the protocol before the warm-up, `--gross-2` those of the one
that learns the baseline level from the rounds themselves, and `--gross-1` those of the one before that, which also
lacks the round's collection count (collections between batches); their rows are flagged `gross-3`, `gross-2` and
`gross-1`. A job's cases are today's plan's for its shape, whatever its protocol: a run of a shape whose cases have
changed since (as `rounding`, `bindings` and `lookups` did when their exclusions were declared) is not confirmed
(`Unconfirmed.CASES`), and is read by the revision that planned it.

`--confirm <job directory>` applies the same confirmation to one job and exits 1 unless every planned process is
priced (job.sh's last step). A job whose group is
`"pricing": "indicative"` instead lists its cases with no accepted round as excused, and fails only for a process with
no file or a refused one. It lists the cases its shape never times (`EXCLUDED`) as excused too, each with its typed
reason: a process file that holds one is refused (`Unconfirmed.CASES`), as is any other case its shape does not time.

`--decisions <out> <run directory>...` writes the table a rate is decided from (README, "Deciding a rate"): each run a
directory of job directories, as the summary reads one, and `<out>` a directory it creates, outside every run given
and every job directory one holds, by any link (`created`, `OutputInRun`, `OutputInJob`). A run is hosted when its jobs hold their run's record and plan (run.tsv, plan.json:
`provenance`), local when none does; a run only some of whose jobs hold one, whose jobs record two runs or commits or
two plans, whose plan plan.py refuses, or whose run another directory records too, is refused. `decisions.tsv` has one
row per case of every process `refusal` confirms, unrounded: its run's directory (resolved), where its job ran
(`Hosting`, and a hosted job's run, attempt and commit), its job, backend, heap, C library, CPU model, process and
pricing; the case's name, group and identity (`Identity`: the SHA-256 of its program's, baseline's and data's digests
and its adjustment, from the cases file a hosted job uploads, `shape.py --digest`); its gas, charge and their ratio, or
the typed reason it has no price (`Unpriced`); its interval and cross-check, rounds, accepted and rejected rounds,
baseline, probe and collection shares; whether this one process passes each condition of convergence
(`ratios.Condition`), and whether it converged. `gaps.tsv` reconciles each run with its plan (a hosted run's plan.json,
against which each job.json is checked; a local run's, as its job records carry it): every planned job of a hosted run
that no job.json records, every job directory whose records cannot be read or whose id another directory records too, or
(hosted) whose bundle another commit built (`OtherCommit`), every planned process without a complete file or whose file
is refused, every process file its job does not plan (another backend's, an alias, a capacity job's), every confirmed
job whose cases file holds no digests, and every case of a `required` job that a confirmed process does not price, each
with its typed reason (`Missing`) and cause. `excluded.tsv` lists the cases each run's measured shapes never time (a
hosted run's: every planned measuring job's), with why; `identities.tsv` each case name that has more than one identity
among the jobs with rows (a confirmed process: its cases' and units' identities), one row for each identity, run and job
that holds it, so rows of one name that are different cases are never read as one. Each run directory and job directory
is listed once and each file read once, cheapest check first (`decided`). It exits 1 when a gap is open: `--excuse`
names a gap (a job's, a process's or a case's) that is not (an unread job's by its directory, `unread-job`, any other
job's by its id), and is itself refused unless it names one. A refusal or a usage error exits 2.

usage: campaign.py [--gross-1] [--gross-2] [--gross-3] <directory of job directories> [campaign.json]
       | campaign.py --confirm <job directory>
       | campaign.py --decisions <out> [--excuse job <run directory> <job> <missing>]...
                     [--excuse process <run directory> <job> <process> <missing>]...
                     [--excuse case <run directory> <job> <process> <case>]... <run directory>...
       | campaign.py --selftest
"""
import csv
import dataclasses
import enum
import errno
import glob
import hashlib
import json
import math
import os
import re
import stat
import sys
import tempfile
from collections import Counter, defaultdict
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
    """A job directory the analysis cannot read."""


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
class UnreadableRecord(CampaignError):
    """A job's record that cannot be read as the UTF-8 its writer writes; its cause (the decoding or I/O error) kept."""
    job: str
    record: str


def detached(error):
    """`error` with its traceback dropped, and its causes' and contexts': a refusal the summary keeps holds its typed
    payload and causes, and no frame of the analysis that raised it (a `rest` process's every round)."""
    seen, pending = set(), [error]
    while pending:
        e = pending.pop()
        if e is not None and id(e) not in seen:
            seen.add(id(e))
            e.__traceback__ = None
            pending += [e.__cause__, e.__context__]
    return error


def unreadable(job_dir, record, cause):
    """An `UnreadableRecord` with its cause, for a refusal returned rather than raised."""
    error = UnreadableRecord(os.path.basename(job_dir), record)
    error.__cause__ = cause
    return error


@dataclass
class HeapMismatch(ratios.AnalysisError):
    """A JVM process file whose configuration names another heap than its job's."""
    path: str
    heap: int
    configuration: str


@dataclass
class NotConfirmed(ratios.AnalysisError):
    """A process file its job does not vouch for: a failed check, a missing or nonzero exit, or other rounds or cases
    than the job planned."""
    path: str
    reason: Unconfirmed


def labelled(shape):
    """A shape's cases as (index in its process files, name, row label): a deduplication shape's one case is labelled by
    the shape, a suite's cases by their names."""
    names = shape.cases()
    return [(str(i), name, shape.render() if isinstance(shape, shapes.Dedup) else name) for i, name in enumerate(names, start=2)]


@dataclass(frozen=True)
class Job:
    path: str
    id: str
    mode: plan.Mode
    backend: plan.Backend
    shape: object  # shapes.Dedup or shapes.Named
    heap: int
    rounds: int
    processes: int
    pricing: plan.Pricing
    cpu: str
    libc: str
    statuses: dict  # Label -> (exit status, seconds)
    steal: float  # the largest share of the pinned CPU's time stolen during a process, or NaN
    snapshots: frozenset  # processes with both /proc/stat snapshots of the pinned CPU


def read(job_dir, name):
    """A job's record, as text: `MissingRecord` when there is none (its FileNotFoundError kept), else `UnreadableRecord`
    for any other OSError or bytes that are no UTF-8 (kept): opened once, so a record that cannot be reached is never
    taken for an absent one."""
    try:
        with open(os.path.join(job_dir, name), encoding='utf-8') as f:
            return f.read()
    except FileNotFoundError as error:
        raise MissingRecord(os.path.basename(job_dir), name) from error
    except (OSError, UnicodeDecodeError) as error:
        raise UnreadableRecord(os.path.basename(job_dir), name) from error


def record_lines(job_dir, name):
    """A cases file or check log's lines (`shapes.read_lines`), or `UnreadableRecord`."""
    try:
        return shapes.read_lines(os.path.join(job_dir, name))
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
    """A job's job.json, parsed: what its job was planned to run."""
    id: str
    mode: plan.Mode
    backend: plan.Backend
    shape: object  # shapes.Dedup, shapes.Named or shapes.Remainder
    heap: int
    rounds: int
    processes: int
    pricing: plan.Pricing


RECORD_ERRORS = (KeyError, ValueError, TypeError, AttributeError, shapes.ShapeError)


def job_record(job_dir):
    """A job directory's job.json, read alone and parsed: its object, as `recorded` takes it."""
    name = os.path.basename(job_dir)
    try:
        spec = json.loads(read(job_dir, 'job.json'))
    except RECORD_ERRORS as error:
        raise MalformedRecord(name, 'job.json', 1) from error
    if not isinstance(spec, dict):
        raise MalformedRecord(name, 'job.json', 1)
    return spec


def recorded(job_dir, planned=None, parsed=None):
    """A job directory's job.json, read alone (`job_record`) unless given `parsed`, as `job_record` parsed it; with a
    plan, it must match its planned entry exactly."""
    name = os.path.basename(job_dir)
    spec = job_record(job_dir) if parsed is None else parsed
    try:
        shape, pricing = recorded_shape(spec), recorded_pricing(spec)
        if planned is not None and (spec.get('id') not in planned or
                                    any(spec.get(k) != planned[spec['id']].get(k) for k in PLANNED) or
                                    pricing != recorded_pricing(planned[spec['id']]) or
                                    shape != shapes.parse(planned[spec['id']]['shape'])):
            raise MalformedRecord(name, 'job.json', 1)
        mode, backend = plan.Mode(spec['mode']), plan.Backend(spec['backend'])
        heap, job_id, rounds, processes = int(spec['heap']), str(spec['id']), int(spec['rounds']), int(spec['processes'])
    except RECORD_ERRORS as error:
        raise MalformedRecord(name, 'job.json', 1) from error
    return Recorded(job_id, mode, backend, shape, heap, rounds, processes, pricing)


def job(job_dir, planned=None, spec=None, commit=None):
    """A job directory's record; with a plan, its job.json must match its planned entry exactly. `spec` is its job.json
    as `recorded` has read it, which is then not read again. With a `commit` (its hosted run's), its bundle must have
    been built from it (environment.txt's first line, as job.sh writes it: `OtherCommit`), checked before any other
    record is read."""
    name = os.path.basename(job_dir)
    r = recorded(job_dir, planned) if spec is None else spec
    environment = read(job_dir, 'environment.txt')
    built = re.match(r'commit ([0-9a-f]{40})\n', environment)
    if commit is not None and (built and built.group(1)) != commit:
        raise OtherCommit(name, built and built.group(1), commit)
    pinned = re.search(r' cpu=(\d+)', environment)
    if not pinned:
        raise MalformedRecord(name, 'environment.txt', 2)
    return Job(job_dir, r.id, r.mode, r.backend, r.shape, r.heap, r.rounds, r.processes, r.pricing,
               read(job_dir, 'cpu-model').strip(), read(job_dir, 'libc').strip(), statuses(job_dir, r.backend),
               *steal(job_dir, f'cpu{pinned.group(1)}'))


def collections(job_dir, name):
    """(full collections, their total pause in ms, young collections) in a job's -Xlog:gc file, or
    `UnreadableRecord`."""
    full = young = 0
    pause = 0.0
    if not os.path.exists(os.path.join(job_dir, name)):
        return full, pause, young
    for line in read(job_dir, name).splitlines():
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


def cell(x):
    """A value as one TSV cell, for people to read: an enum by its value; a record (a typed error, refusal or reason) by
    its type and its fields, each so rendered; an exception that is no record by its type and arguments; a sequence by
    its items, a set's sorted; text with its backslashes, tabs and line breaks escaped, so the cell stays one. Every
    table and line the campaign writes renders its values so (`line`), and no tool reads a cell back."""
    match x:
        case enum.Enum():
            return cell(x.value)
        case _ if dataclasses.is_dataclass(x) and not isinstance(x, type):
            return f'{type(x).__name__}(' + ', '.join(f'{f.name}={cell(getattr(x, f.name))}'
                                                      for f in dataclasses.fields(x)) + ')'
        case BaseException():
            return f'{type(x).__name__}(' + ', '.join(cell(a) for a in x.args) + ')'
        case tuple() | list():
            return '[' + ', '.join(cell(i) for i in x) + ']'
        case set() | frozenset():
            return '{' + ', '.join(sorted(cell(i) for i in x)) + '}'
        case str():
            return x.replace('\\', '\\\\').replace('\t', '\\t').replace('\n', '\\n').replace('\r', '\\r')
        case _:
            return str(x)


def line(fields, out=None):
    """One TSV line, to `out` (standard output by default): each field rendered once, as its `cell`, then written as the
    csv module writes a tab-separated row, so a field holding a double quote is quoted (its quotes doubled) and a csv
    reader reads every cell back as rendered."""
    csv.writer(sys.stdout if out is None else out, delimiter='\t', lineterminator='\n').writerow([cell(x) for x in fields])


def table(name, header, rows):
    print(f'## {name}')
    line(header)
    for r in rows:
        line(r)
    print()


ENGINES = {plan.Backend.JVM: ratios.Engine.JVM, plan.Backend.RUST: ratios.Engine.RUST}


@dataclass(frozen=True)
class Digest:
    """The SHA-256 of a case's program, baseline or data, as `shape.py --digest` writes it in the cases file a hosted job
    uploads: `sha256:` and 64 lowercase hexadecimal digits."""
    hex: str

    @staticmethod
    def parse(text):
        """The digest a cases-file field holds, or None for a field that holds the text itself (a cases file as job.sh
        wrote it, before the workflow digests it). It reads at most a field's first 71 characters, so a text of any
        length costs no more."""
        m = re.fullmatch(r'sha256:([0-9a-f]{64})', text)
        return Digest(m.group(1)) if m else None


@dataclass(frozen=True)
class Checked:
    """A case as its job's check vouched for it: its identity, adjustment and digests from `cases.tsv`, its charge and
    outcome from the check."""
    case: shapes.Case
    adjust: int
    charge: int
    outcome: shapes.Outcome
    digests: tuple  # its program's, baseline's and data's `Digest` (shapes.DIGESTED), each None in a file not digested


def case_line(line):
    """A `cases.tsv` line's identity, adjustment and digests (`Digest.parse`), or None. A job.sh before the seventh field
    wrote six, all evaluations."""
    f = line.split('\t')
    if len(f) == 6:
        f = f + [shapes.Work.EVALUATE.value]
    if len(f) != 7 or not re.fullmatch(r'-?[0-9]{1,19}', f[2]) or f[6] not in {w.value for w in shapes.Work}:
        return None
    return shapes.Case(f[0], f[1], shapes.Work(f[6])), int(f[2]), tuple(Digest.parse(f[i]) for i in shapes.DIGESTED)


def check_rows(j):
    """The check's exact rows, one `Checked` per case of `cases.tsv` in order, each case with the outcome its row printed,
    or None unless the check exited 0 with exactly one row per case, in its order, each an outcome (`ok` or `false`; an
    evaluation's error is none a job vouches for), and every case line is well formed."""
    log, cases = f'{j.backend.value}-check.log', 'cases.tsv'
    if j.statuses.get(CHECK, (1, 0))[0] != 0 or not all(os.path.exists(os.path.join(j.path, r)) for r in (log, cases)):
        return None
    named = [case_line(line) for line in record_lines(j.path, cases)]
    rows = [line.split('\t') for line in record_lines(j.path, log)]
    outcomes = {o.value: o for o in shapes.Outcome}
    if None in named or len(rows) != len(named) or any(
            len(f) != 3 or f[0] != c.name or f[2] not in outcomes or not re.fullmatch(r'-?[0-9]{1,19}', f[1])
            for f, (c, _, _) in zip(rows, named)):
        return None
    return [Checked(c, adjust, int(f[1]), outcomes[f[2]], digests) for f, (c, adjust, digests) in zip(rows, named)]


def reference_label(heap):
    """The configuration a JVM process at this heap names (GasRatios.Reference.Verified.label)."""
    return f'-Xms{heap}g -Xmx{heap}g -XX:+UseSerialGC -XX:+AlwaysPreTouch; Java 21; collectors Copy, MarkSweepCompact; 1 CPU'


def refusal(j, path, protocols=(ratios.PROTOCOL,), analysed=None, checks=None):
    """Why a process file is not priced, or None: the job does not vouch for it (its exit, a planned process, its check,
    its backend, rounds, single case and checked charge), its JVM header names another heap, or ratios.py refuses it.
    The checks that need no record come first. A refusal is kept without its frames (`detached`); a file it prices is
    kept in `analysed`, by its path, for the summary to combine. `checks` gives the job's check rows (`check_rows`) as
    one reading of its records serves every process (`once`); without it they are read for this file."""
    digits = os.path.basename(path)[len(j.backend.value) + 1:-len('.tsv')]
    number = int(digits)
    if digits != str(number):
        return NotConfirmed(path, Unconfirmed.NAME)
    process = Label(Command.PROCESS, number)
    if j.statuses.get(EXACT, (1, 0))[0] != 0:
        return NotConfirmed(path, Unconfirmed.CHECK_FAILED)
    if not 1 <= number <= j.processes:
        return NotConfirmed(path, Unconfirmed.UNPLANNED)
    if process not in j.statuses:
        return NotConfirmed(path, Unconfirmed.NO_STATUS)
    if j.statuses[process][0] != 0:
        return NotConfirmed(path, Unconfirmed.EXIT)
    if number not in j.snapshots:
        return NotConfirmed(path, Unconfirmed.STEAL)
    try:
        checked = check_rows(j) if checks is None else checks()
    except UnreadableRecord as error:
        return detached(error)
    if checked is None:
        return NotConfirmed(path, Unconfirmed.CHECK_FAILED)
    # the units, then exactly the shape's cases in its order, each with its name, group and work, as the job's check ran
    # them, and each with the outcome the shape expects of it: from the shape (its plan), never from the job's own files
    expected = list(shapes.UNITS) + j.shape.expected()
    if [c.case for c in checked] != [e.case for e in expected]:
        return NotConfirmed(path, Unconfirmed.CASES)
    if [c.outcome for c in checked] != [e.outcome for e in expected]:
        return NotConfirmed(path, Unconfirmed.OUTCOME)
    # work other than an evaluation is charged its adjustment exactly, and that is a charge: schedule v2's rate on at
    # least one unit, never zero or less
    if any(c.adjust <= 0 or c.charge != c.adjust for c in checked if c.case.work != shapes.Work.EVALUATE):
        return NotConfirmed(path, Unconfirmed.CHARGE)
    try:
        raw = ratios.load(path)
    except ratios.AnalysisError as error:
        return detached(error)
    except (OSError, UnicodeDecodeError) as error:
        return detached(unreadable(j.path, os.path.basename(path), error))
    if raw.protocol not in protocols:
        return NotConfirmed(path, Unconfirmed.PROTOCOL)
    if raw.engine != ENGINES[j.backend]:
        return NotConfirmed(path, Unconfirmed.BACKEND)
    if raw.rounds_declared != j.rounds:
        return NotConfirmed(path, Unconfirmed.ROUNDS)
    cases = labelled(j.shape)
    if list(raw.meta) != [i for i, _, _ in cases] or any(
            (raw.meta[i]['name'], raw.meta[i]['group']) != (c.case.name, c.case.group) for (i, _, _), c in zip(cases, checked[2:])):
        return NotConfirmed(path, Unconfirmed.CASES)
    # the anchor, the reference and each case, charged in the raw file exactly as its job's check charged it
    if [c.charge for c in checked] != [raw.anchor, raw.reference] + [raw.meta[i]['charged'] for i, _, _ in cases]:
        return NotConfirmed(path, Unconfirmed.CHARGE)
    if j.backend == plan.Backend.JVM and raw.configuration != reference_label(j.heap):
        return HeapMismatch(path, j.heap, (raw.configuration or '')[:64])
    # the statistics last, once every identity is confirmed, from the rounds already loaded
    try:
        result = ratios.measured(raw)
    except ratios.AnalysisError as error:
        return detached(error)
    if analysed is not None:
        analysed[path] = result
    return None


def missing_processes(j):
    """Planned processes with neither a complete file nor an incomplete one."""
    return [f'{j.backend.value}-{i}' for i in range(1, j.processes + 1)
            if not any(os.path.exists(os.path.join(j.path, f'{j.backend.value}-{i}.{ext}')) for ext in ('tsv', 'incomplete'))]


def process_files(j):
    """The job's complete process files of its backend, by name; its directory is a path, never a pattern."""
    return [p for p in sorted(glob.glob(os.path.join(glob.escape(j.path), f'{j.backend.value}-*.tsv')))
            if re.fullmatch(rf'{j.backend.value}-[0-9]+\.tsv', os.path.basename(p))]


def measure_rows(jobs, refused, protocols, analysed=None):
    """One row per shape, backend, heap, C library and protocol of the priced files (an earlier one only when admitted),
    for all CPU models and for each; `protocols` maps each priced file to its protocol."""
    rows = []
    for protocol in ratios.Protocol:
        rows += protocol_rows(jobs, dict(refused) | {p: None for p, q in protocols.items() if q != protocol}, protocol,
                              {} if analysed is None else analysed)
    return rows


def protocol_rows(jobs, excluded, protocol, analysed):
    groups = defaultdict(list)
    for j in jobs:
        if j.mode == plan.Mode.MEASURE:
            groups[(j.shape, j.backend, j.heap, j.libc)].append(j)
    rows = []
    for (shape, backend, heap, libc), js in sorted(groups.items(),
                                                   key=lambda kv: (kv[0][0].render(), kv[0][1].value, kv[0][2], kv[0][3])):
        models = sorted({j.cpu for j in js})
        cohorts = [c for model in (['all'] if len(models) > 1 else []) + models
                   if (c := cohort(js, model, excluded, protocol, analysed)) is not None]
        for index, _, label in labelled(shape):
            for c in cohorts:
                rows.append(case_row(c, index, [label, backend.value, heap, libc]))
    return rows


def cohort(js, model, excluded, protocol, analysed):
    """A group's jobs on one CPU model ('all' for every model) under this protocol, with their files analysed once for
    every case: None when no row is due."""
    chosen = [j for j in js if model in ('all', j.cpu)]
    # this protocol's files and every refused one; priced, only this protocol's that were not refused. A row counts the
    # jobs of its own cohort, and a group whose files are all of another protocol has no row here
    every = [(j, p) for j in chosen for p in process_files(j) if excluded.get(p, ...) is not None]
    files = [(j, p) for j, p in every if p not in excluded]
    other = any(excluded.get(p, ...) is None for j in chosen for p in process_files(j))
    if not files and (protocol != ratios.PROTOCOL or other):
        return None
    members = {j.id for j, _ in every}
    if protocol == ratios.PROTOCOL:
        members |= {j.id for j in chosen if not process_files(j)}
    chosen = [j for j in chosen if j.id in members] if members else chosen
    out = dict(model=model, chosen=chosen, every=every, files=files, protocol=protocol, anchor=None, per_case={},
               processes=[])
    if files:
        with tempfile.TemporaryDirectory() as d:
            paths = []
            for k, (_, p) in enumerate(files, start=1):
                paths.append(os.path.join(d, f'{chosen[0].backend.value}-{k}.tsv'))
                os.symlink(os.path.abspath(p), paths[-1])
            # each file analysed once, whatever its cohorts (`analysed`, by its path: `refusal` fills it), its
            # configuration as its load read it
            runs = []
            for (_, p), link in zip(files, paths):
                if p not in analysed:
                    analysed[p] = ratios.process(link)
                runs.append(analysed[p])
            if chosen[0].backend == plan.Backend.JVM:
                ratios.configured(r[3] for r in runs)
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


def excluded_rows(jobs, planned=None):
    """The cases each measured shape never times (`shapes.EXCLUDED`), with why, in its suite's order: of the jobs read
    and, with a plan, of every planned measuring job, read or not, each shape once."""
    shapes_measured = {j.shape for j in jobs if j.mode == plan.Mode.MEASURE} | {
        shapes.parse(p['shape']) for p in (planned or {}).values() if plan.Mode(p['mode']) == plan.Mode.MEASURE}
    return [[shape.render(), e.case.name, why] for shape in sorted(shapes_measured, key=lambda s: s.render())
            for e, why in shape.excluded()]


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
            name = key.render(j.backend)
            base = [j.shape.render(), j.heap, j.mode.value, name, j.cpu, j.libc, Status.of(code).value, code]
            try:
                exact = key != CHECK or (j.statuses.get(EXACT, (1, 0))[0] == 0 and check_rows(j) is not None)
                full, pause, young = collections(j.path, f'{name}.gc')
            except UnreadableRecord as error:
                # its outcome cell is the record it could not read
                rows.append(base + [error, f'{seconds:.0f}', '-', '-', '-'])
                continue
            rows.append(base + ['exact' if code == 0 and exact else 'no result', f'{seconds:.0f}', young, full,
                               f'{pause / 1000:.1f}'])
    # by their values, numbers as numbers (a 4 GiB heap before a 12): a column's cells are numbers or none are, but for
    # a row that could not read its GC log, whose counts are rendered
    return sorted(rows, key=lambda r: [(0, x, '') if isinstance(x, int) else (1, 0, cell(x)) for x in r])


def main(root, campaign=None, admitted=()):
    planned = None
    if campaign:
        with open(campaign) as f:
            planned = {p['id']: p for p in plan.matrix(json.load(f))}
    jobs, unread = [], []
    # the campaign's directory is a path, never a pattern: `run[1]` is read, never its sibling `run1`
    for d in sorted(glob.glob(os.path.join(glob.escape(root), '*'))):
        if os.path.isdir(d):
            try:
                jobs.append(job(d, planned))
            except CampaignError as error:
                unread.append([os.path.basename(d), error])
    duplicates = {j.id for j in jobs if sum(k.id == j.id for k in jobs) > 1}
    unread += [[j.id, 'duplicate job'] for j in jobs if j.id in duplicates]
    jobs = [j for j in jobs if j.id not in duplicates]
    seen = {j.id for j in jobs}
    missing = [[i, 'no artifact'] for i in (planned or {}) if i not in seen]
    absent = [[j.id, f'no output for {p}'] for j in jobs if j.mode == plan.Mode.MEASURE and
              j.statuses.get(EXACT, (1, 0))[0] == 0 for p in missing_processes(j)]
    table('missing jobs', ['job', 'missing'], missing + unread + absent)
    accepted = (ratios.PROTOCOL,) + tuple(admitted)
    # each file analysed once, by refusal, and its results combined in every cohort it is in
    analysed = {}
    refused = {p: e for j in jobs for p in process_files(j) if (e := refusal(j, p, accepted, analysed)) is not None}
    protocols = {p: analysed[p][2] for j in jobs for p in process_files(j) if p not in refused}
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
          measure_rows(jobs, refused, protocols, analysed))
    table('excluded', ['shape', 'case', 'reason'], excluded_rows(jobs, planned))


class Unpriced(enum.Enum):
    """Why a planned process of a confirmed job has no price."""
    NO_FILE = 'no-file'
    NO_ACCEPTED_ROUND = 'no-accepted-round'


class Excused(enum.Enum):
    """Why `--confirm` lists a case and confirms its job all the same: the job's group is indicative (`plan.Pricing`), or
    shape.py's `EXCLUDED` declares the case unmeasurable, so the job never times it."""
    INDICATIVE = 'indicative'
    EXCLUDED = 'excluded'


def confirm(job_dir):
    """One job's confirmation: 0 when every planned process has a complete, vouched-for file with a price for each of
    its cases, else 1, with each process that does not and why. An indicative job's cases with no accepted round are
    listed as excused, and confirm it all the same; its missing and refused files do not. The cases its shape excludes
    are listed as excused, each with its reason (`shapes.Unmeasurable`): its process files hold none of them, since a
    file with any is refused (`Unconfirmed.CASES`). A job whose records it cannot read is refused, on one line with its
    typed reason, as every other line is written (`line`)."""
    try:
        j = job(job_dir)
        problems, excused = findings(j)
    except (CampaignError, ratios.AnalysisError) as error:
        line((job_dir, error))
        return 1
    for fields in problems:
        line(fields)
    for fields in excused:
        line(fields + (Excused.INDICATIVE,))
    for e, why in j.shape.excluded():
        line((j.path, e.case.name, why, Excused.EXCLUDED))
    return 1 if problems or j.processes < 1 else 0


def findings(j):
    """A job's planned processes that are not priced, with why, and those its pricing excuses (`confirm`)."""
    problems, excused, analysed = [], [], {}
    for i in range(1, j.processes + 1):
        path = os.path.join(j.path, f'{j.backend.value}-{i}.tsv')
        if not os.path.exists(path):
            problems.append((path, Unpriced.NO_FILE))
        elif (e := refusal(j, path, analysed=analysed)) is not None:
            problems.append((path, e))
        else:
            results = analysed[path][1]
            unpriced = [(path, name, Unpriced.NO_ACCEPTED_ROUND) for i, name, _ in labelled(j.shape)
                        if results[i]['ratio'] is None]
            match j.pricing:
                case plan.Pricing.REQUIRED:
                    problems += unpriced
                case plan.Pricing.INDICATIVE:
                    excused += unpriced
    return problems, excused


class Missing(enum.Enum):
    """Why a job, process or case of a run has no reading in the decision table (a gap, `decided`)."""
    UNREAD_JOB = 'unread-job'  # a job directory that cannot be listed, or whose records cannot be read
    DUPLICATE_JOB = 'duplicate-job'  # a job id that two directories of one run record: neither is read past job.json
    NO_PROCESS = 'no-process'  # a measuring job that plans no process
    UNDIGESTED = 'undigested'  # a confirmed job's cases file that is not the digests file a hosted job uploads
    NO_FILE = 'no-file'  # a planned process without a complete file
    REFUSED = 'refused'  # a process file `refusal` refuses, or one its job does not plan (another backend's, a capacity job's)
    NO_ACCEPTED_ROUND = 'no-accepted-round'  # a case of a required job that a confirmed process does not price
    # a planned job of a hosted run that no job.json of the run records: it uploaded no artifact, or its directory's
    # job.json is unread (that directory's own gap)
    NO_JOB = 'no-job'


class Scope(enum.Enum):
    """What an `--excuse` names: a job's own gap, a process's, or a case's in a process."""
    JOB = 'job'
    PROCESS = 'process'
    CASE = 'case'


# whose gap each is, so the only excuse that can name it
SCOPE_OF = {Missing.UNREAD_JOB: Scope.JOB, Missing.DUPLICATE_JOB: Scope.JOB, Missing.NO_PROCESS: Scope.JOB,
            Missing.UNDIGESTED: Scope.JOB, Missing.NO_FILE: Scope.PROCESS, Missing.REFUSED: Scope.PROCESS,
            Missing.NO_ACCEPTED_ROUND: Scope.CASE, Missing.NO_JOB: Scope.JOB}


class Hosting(enum.Enum):
    """Where a run's jobs ran: on GitHub's hosted runners, each job's directory holding the run's record (run.tsv) and
    plan (plan.json), or elsewhere, no job's holding one. Only a hosted run's rows decide a rate (jlvm.md §7)."""
    HOSTED = 'hosted'
    LOCAL = 'local'


class RunField(enum.Enum):
    """A field of run.tsv that every job of one run records alike (`MixedRun`); a job's attempt is its own."""
    RUN = 'run'
    COMMIT = 'commit'


@dataclass(frozen=True)
class RunRecord:
    """A hosted job's run.tsv: its run's id, the attempt that ran the job and the commit pushed."""
    run: int
    attempt: int
    commit: str


@dataclass(frozen=True)
class Origin:
    """Where a row's job ran: hosted, with its run's id, its own attempt and the run's commit, or local, with none."""
    hosting: Hosting
    run: object = None
    attempt: object = None
    commit: object = None


@dataclass(frozen=True)
class Provenance:
    """A run as its jobs' records place it: local, or hosted, with its run's id and commit, each job's attempt (by its
    directory's name) and the jobs its plan expands to (`plan.matrix`, by id)."""
    hosting: Hosting
    run: object = None
    commit: object = None
    attempts: object = None
    planned: object = None

    def origin(self, directory):
        match self.hosting:
            case Hosting.HOSTED:
                return Origin(Hosting.HOSTED, self.run, self.attempts[directory], self.commit)
            case Hosting.LOCAL:
                return Origin(Hosting.LOCAL)


LOCAL = Provenance(Hosting.LOCAL)


class Standing(enum.Enum):
    """A gap left open, which fails `--decisions`, or excused by an `--excuse` that names it."""
    OPEN = 'open'
    EXCUSED = 'excused'


class Verdict(enum.Enum):
    """Whether one process passes a condition of convergence (`ratios.Condition`)."""
    PASS = 'pass'
    FAIL = 'fail'


class Convergence(enum.Enum):
    """Whether one process converged on a case: it passes every condition (`ratios.conditions`)."""
    CONVERGED = 'converged'
    UNCONVERGED = 'unconverged'


@dataclass(frozen=True)
class ProcessName:
    """A process file's name without `.tsv`: its backend and its number as written, so `jvm-01`, an alias of process 1,
    is never `jvm-1`."""
    backend: plan.Backend
    number: str

    def render(self):
        return f'{self.backend.value}-{self.number}'

    @staticmethod
    def parse(text):
        """The process a name names (`jvm-2`, as `render` writes it), or None."""
        m = re.fullmatch(r'(jvm|rust)-([0-9]+)', text)
        return ProcessName(plan.Backend(m.group(1)), m.group(2)) if m else None


@dataclass(frozen=True)
class Identity:
    """A case's identity across runs: the SHA-256 of its program's, baseline's and data's digests (hexadecimal, each
    followed by a tab) and its adjustment (in decimal), as its job's cases file holds them. Two rows of one name with
    different identities are different cases."""
    hex: str


@dataclass(frozen=True)
class Gap:
    """A job, process or case of a run without its reading (`Missing`): `directory` is the job's directory in the run,
    `job` its id (None when no job.json was read), `process` a `ProcessName` (None for the job's own gap) and `case` a
    case's name (None but for `NO_ACCEPTED_ROUND`). `cause` is the typed why: the record error or refusal, the
    process's recorded `Status`, `Unconfirmed.CHECK_FAILED` for a process its failed check never started, or None."""
    run: str
    directory: str
    job: object
    process: object
    case: object
    missing: Missing
    cause: object = None

    def named(self):
        """What an excuse names this gap's job by: the directory of a job not read (one name in its run, whatever
        id the job recorded, if it recorded one), else its id, which a duplicate's twins share."""
        return self.directory if self.missing == Missing.UNREAD_JOB else self.job


@dataclass(frozen=True)
class Excuse:
    """An `--excuse`: the one gap it names, by its run, job (`Gap.named`: an unread job's directory), process, case and
    why. Its run is the directory as given until `decided` resolves it (`resolved_excuse`), as it resolves each run's. A
    job's excuse names no process; only a case's names a case, whose why is `NO_ACCEPTED_ROUND`."""
    run: str
    job: str
    process: object
    case: object
    missing: Missing

    def covers(self, gap):
        return (self.run, self.job, self.process, self.case, self.missing) == \
            (gap.run, gap.named(), gap.process, gap.case, gap.missing)


@dataclass(frozen=True)
class Run:
    """A run directory as `--decisions` read it: its resolved path, which names it, its device and inode, and its one
    listing: each entry's name, and for a directory (a job's, by any link to it) its device and inode, else None."""
    path: str
    key: tuple
    entries: tuple


@dataclass
class UnreadableRun(CampaignError):
    """A run directory that cannot be resolved or listed (a missing path, a file): its cause, the OSError, kept."""
    path: str


@dataclass
class JobAsRun(CampaignError):
    """A job's directory (one `gas-<id>` artifact) given as a run: a run is the directory of its jobs' directories."""
    path: str


@dataclass
class EmptyRun(CampaignError):
    """A run directory that holds no job directory."""
    path: str


@dataclass
class ReusedJob(CampaignError):
    """A job directory a run holds, by any link to it, that an earlier entry of the runs given holds: its readings
    would count twice, as two runs' or two jobs'."""
    path: str
    first: str


@dataclass
class UnreadableRunRecord(CampaignError):
    """A hosted job's run.tsv that cannot be read, or is not its one header and one row of a run id and attempt (positive
    integers) and a commit (40 lowercase hexadecimal digits); its cause kept."""
    run: str
    directory: str


@dataclass
class PartlyHosted(CampaignError):
    """A run some of whose jobs record their run (run.tsv) and some not, by the first directory of each."""
    run: str
    hosted: str
    local: str


@dataclass
class MixedRun(CampaignError):
    """A run two of whose jobs record different runs or commits (`RunField`), by the first directory and the first that
    differs from it."""
    run: str
    field: RunField
    first: str
    other: str


@dataclass
class MixedPlan(CampaignError):
    """A hosted run two of whose jobs ran under plans (plan.json) whose bytes differ."""
    run: str
    first: str
    other: str


@dataclass
class UnreadablePlan(CampaignError):
    """A hosted run's plan (a job's plan.json) that cannot be read, or that plan.py refuses; its cause kept."""
    run: str
    directory: str


@dataclass
class OtherCommit(CampaignError):
    """A hosted job whose bundle was built from a commit (environment.txt's first line; None when it names none) that is
    not its run's (run.tsv): its readings would be counted against the wrong code (jlvm.md §7, rule 3)."""
    job: str
    bundle: object
    run: str


@dataclass
class RepeatedRun(CampaignError):
    """Two run directories that record one hosted run: its readings would count as two runs'."""
    run_id: int
    first: str
    other: str


@dataclass
class ReusedProcess(CampaignError):
    """A process file a job holds, by any link to it, that an earlier job of the runs given holds: one timing would
    count as two processes', or two runs'."""
    path: str
    first: str


@dataclass
class DuplicateRun(CampaignError):
    """A run directory given twice, by any path: its readings would count as two runs' (rule 1's independent runs)."""
    path: str


@dataclass
class UnlistableJob(CampaignError):
    """A job directory that cannot be listed: its cause, the OSError, kept."""
    job: str


@dataclass
class Undigested(CampaignError):
    """A cases-file line (from 1) whose program, baseline or data is its text, not its digest (`Digest`): the cases file
    as job.sh wrote it, not as a hosted job uploads it (`shape.py --digest`)."""
    job: str
    line: int


@dataclass
class MalformedExcuse(CampaignError):
    """An `--excuse` that is not a scope and its fields (`Scope`), or whose process or why names none (a parse's
    ValueError kept as its cause)."""
    arguments: tuple


@dataclass
class UnusedExcuses(CampaignError):
    """Excuses that name no gap of the runs read."""
    excuses: tuple


@dataclass
class OutputExists(CampaignError):
    """An output directory that exists: `--decisions` writes a fresh one, so no earlier table is read as this one's."""
    path: str


@dataclass
class OutputInRun(CampaignError):
    """An output directory (resolved) inside a run given: the next reading of that run would take its tables for one of
    its jobs, or a job's records."""
    path: str
    run: str


@dataclass
class OutputInJob(CampaignError):
    """An output directory (resolved) inside a job directory a run given holds, by any link to it (`job`, as the run
    lists it): its tables would be written among that job's records."""
    path: str
    job: str


@dataclass
class UnwritableOutput(CampaignError):
    """An output directory or table that cannot be written: its cause, the OSError, kept."""
    path: str


# the decision table's columns, each header once (a reader keys a row by its headers)
DECISIONS = (('run directory', 'hosting', 'run', 'attempt', 'commit', 'job', 'backend', 'heap', 'libc', 'cpu', 'process',
              'pricing', 'case', 'group', 'identity', 'gas', 'charge', 'gas/charge', 'unpriced', 'interval', 'cross', 'rounds',
              'accepted')
             + tuple(f'rejected {r.value}' for r in ratios.Rejection)
             + ('baseline share', 'probe share', 'collection share')
             + tuple(f'condition {c.value}' for c in ratios.Condition) + ('converged',))
GAPS = ('run directory', 'job directory', 'job', 'process', 'case', 'missing', 'cause', 'standing')
EXCLUSIONS = ('run directory', 'shape', 'case', 'reason')
IDENTITIES = ('case', 'identity', 'run directory', 'job')
RUN_RECORD = 'run\tattempt\tcommit'
POSITIVE = re.compile(r'[1-9][0-9]*')
COMMIT = re.compile(r'[0-9a-f]{40}')
PROCESS_FILE = re.compile(r'(jvm|rust)-([0-9]+)\.tsv')


def once(read):
    """`read`, called at most once: its value, or the `CampaignError` it raised, given again at every later call, so a
    job's records are read once however many of its processes need them."""
    outcome = []

    def call():
        if not outcome:
            try:
                outcome.append((read(), None))
            except CampaignError as error:
                outcome.append((None, error))
        value, error = outcome[0]
        if error is not None:
            raise error
        return value
    return call


def inode(status):
    return status.st_dev, status.st_ino


def ancestors(out):
    """The device and inode of each existing directory an output (`created`'s, resolved) lies in, and of the output
    itself when it exists; refused (`UnwritableOutput`, its OSError kept) when one's status cannot be read."""
    keys, current = set(), out
    while True:
        if os.path.lexists(current):
            try:
                keys.add(inode(os.stat(current)))
            except OSError as error:
                raise UnwritableOutput(out) from error
        parent = os.path.dirname(current)
        if parent == current:
            return keys
        current = parent


def resolved_run(path):
    """A run directory's path, resolved, and its device and inode, which identify it whatever the path; refused
    (`UnreadableRun`, its OSError kept) when it cannot be resolved or is no directory, before any run is listed."""
    try:
        status = os.stat(path)  # as given: realpath reads an empty path as the working directory
        resolved = os.path.realpath(path, strict=True)
    except OSError as error:
        raise UnreadableRun(path) from error
    if not stat.S_ISDIR(status.st_mode):
        raise UnreadableRun(path) from NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), resolved)
    return resolved, inode(status)


def run_listing(path, resolved, key):
    """A run directory (`Run`), from its path as given and as `resolved_run` resolved it, listed once; refused
    (`UnreadableRun`, its OSError kept) when it is no directory or cannot be listed, and from its listing alone when it
    is a job's directory, holding a job.json file (`JobAsRun`), or holds no directory (`EmptyRun`): its jobs would be
    skipped, and it would add no row and no gap."""
    try:
        with os.scandir(resolved) as entries:
            listed = tuple((e.name, inode(e.stat()) if e.is_dir() else None) for e in entries)
    except OSError as error:
        raise UnreadableRun(path) from error
    if any(name == 'job.json' and key is None for name, key in listed):
        raise JobAsRun(path)
    if all(key is None for _, key in listed):
        raise EmptyRun(path)
    return Run(resolved, key, listed)


def job_listing(job_dir):
    """A job directory's entries, listed once: each name, with a process file's device and inode (by any link to it),
    else None; refused (`UnlistableJob`, its OSError kept) when it cannot be listed or a process file's status read."""
    try:
        with os.scandir(job_dir) as entries:
            return {e.name: inode(e.stat()) if PROCESS_FILE.fullmatch(e.name) else None for e in entries}
    except OSError as error:
        raise UnlistableJob(os.path.basename(job_dir)) from error


def identity(checked, job_name, line):
    """A case's `Identity`, from its cases-file line (`line`, from 1) as `check_rows` read it; `Undigested` unless the
    line holds its program's, baseline's and data's digests."""
    if None in checked.digests:
        raise Undigested(job_name, line)
    text = ''.join(d.hex + '\t' for d in checked.digests) + str(checked.adjust)
    return Identity(hashlib.sha256(text.encode('ascii')).hexdigest())


def absence(j, process):
    """Why a planned process has no complete file, as far as its job recorded it: the process's exit `Status`, or, for
    a process its job never started, `Unconfirmed.CHECK_FAILED` when its backend's check or the check's exact outcomes
    recorded a failure, else None (a job stopped before either recorded one, or before the process)."""
    status = j.statuses.get(Label(Command.PROCESS, int(process.number)))
    if status is not None:
        return Status.of(status[0])
    failed = any(j.statuses.get(c, (0, 0))[0] != 0 for c in (CHECK, EXACT))
    return Unconfirmed.CHECK_FAILED if failed else None


def decision_row(run, origin, j, process, checked, case_identity, anchor, result):
    """One case's row in one confirmed process: its run's directory, where its job ran (`Origin`), its job and machine,
    the case's name, group and identity, and the
    process's reading of it, unrounded: no gas, ratio, interval or cross-check (None, an empty cell as written:
    `row_cells`) but a typed reason when it has no price, and no reason when it has one."""
    charge, rejected, rounds = result['meta']['charged'], result['rejected'], result['rounds_total']
    if result['ratio'] is None:
        reading = [None, charge, None, Unpriced.NO_ACCEPTED_ROUND, None, None]
    else:
        gas = result['ratio'] * anchor
        reading = [gas, charge, gas / charge if charge > 0 else math.inf, None, result['half'], result['cross']]
    failed = ratios.conditions(result)
    probe = (rejected[ratios.Rejection.MIGRATION] + rejected[ratios.Rejection.PROBE]) / rounds
    return ([run.path, origin.hosting, origin.run, origin.attempt, origin.commit, j.id, j.backend, j.heap, j.libc, j.cpu,
             process.render(), j.pricing, checked.case.name, checked.case.group, case_identity.hex] + reading +
            [rounds, result['accepted']]
            + [rejected[r] for r in ratios.Rejection] + [result['baseline_share'], probe, result['collection_share']]
            + [Verdict.FAIL if c in failed else Verdict.PASS for c in ratios.Condition]
            + [Convergence.UNCONVERGED if failed else Convergence.CONVERGED])


def job_decisions(run, origin, directory, j, names):
    """A job's rows, gaps and identities (`decided`), from its one listing (`names`, `job_listing`) and one reading of
    each record: each
    planned process, then each other process file it holds, of either backend, in order. Its check rows are read once,
    for the first file that needs them, and its cases' identities taken from that reading once a process is confirmed;
    each process file is loaded and priced once, by its refusal."""
    rows, gaps, seen = [], [], []

    def gap(process, case, missing, cause=None):
        gaps.append(Gap(run.path, directory, j.id, process, case, missing, cause))

    files = {}
    for name in names:
        m = PROCESS_FILE.fullmatch(name)
        if m:
            files[ProcessName(plan.Backend(m.group(1)), m.group(2))] = os.path.join(j.path, name)
    match j.mode:
        case plan.Mode.CAPACITY:
            planned = []
        case plan.Mode.MEASURE:
            planned = [ProcessName(j.backend, str(i)) for i in range(1, j.processes + 1)]
            if j.processes < 1:
                gap(None, None, Missing.NO_PROCESS)
    others = sorted((p for p in files if p not in planned), key=lambda p: (p.backend.value, int(p.number), p.number))
    checks, analysed, confirmed = once(lambda: check_rows(j)), {}, []
    for p in planned + others:
        if p not in files:
            gap(p, None, Missing.NO_FILE, absence(j, p))
        elif j.mode == plan.Mode.CAPACITY:
            gap(p, None, Missing.REFUSED, NotConfirmed(files[p], Unconfirmed.UNPLANNED))
        elif p.backend != j.backend:
            gap(p, None, Missing.REFUSED, NotConfirmed(files[p], Unconfirmed.BACKEND))
        elif (e := refusal(j, files[p], analysed=analysed, checks=checks)) is not None:
            gap(p, None, Missing.REFUSED, e)
        else:
            confirmed.append((p, analysed.pop(files[p])))
    if not confirmed:
        # no row to read by its cases' identities, which `identities.tsv` therefore does not list: its gaps say why
        return rows, gaps, seen
    # a confirmed process's check rows were read, so this reads nothing again
    checked = checks()
    try:
        identities = [identity(c, directory, k) for k, c in enumerate(checked, start=1)]
    except Undigested as error:
        gap(None, None, Missing.UNDIGESTED, detached(error))
        identities = None
    if identities is not None:
        seen += [(c.case.name, i, run.path, j.id) for c, i in zip(checked[:len(shapes.UNITS)], identities)]
    for p, (anchor, results, _, _) in confirmed:
        for index, name, _ in labelled(j.shape):
            k, result = int(index), results[index]
            if identities is not None:
                rows.append(decision_row(run, origin, j, p, checked[k], identities[k], anchor, result))
                seen.append((name, identities[k], run.path, j.id))
            if result['ratio'] is None:
                match j.pricing:
                    case plan.Pricing.REQUIRED:
                        gap(p, name, Missing.NO_ACCEPTED_ROUND)
                    case plan.Pricing.INDICATIVE:
                        pass
    return rows, gaps, seen


@dataclass
class Listed:
    """A run's job directories, each listed once (`job_listing`): each listed one's name, path and listing, and each
    it could not list, by its name and refusal."""
    listed: list
    unlisted: list


def job_listings(run):
    listed, unlisted = [], []
    for name in sorted(n for n, key in run.entries if key is not None):
        d = os.path.join(run.path, name)
        try:
            listed.append((name, d, job_listing(d)))
        except CampaignError as error:
            unlisted.append((name, detached(error)))
    return Listed(listed, unlisted)


def read_bytes(job_dir, name):
    """A job's record, as its bytes; `MissingRecord` or `UnreadableRecord`, each its OSError kept, as `read`."""
    try:
        with open(os.path.join(job_dir, name), 'rb') as f:
            return f.read()
    except FileNotFoundError as error:
        raise MissingRecord(os.path.basename(job_dir), name) from error
    except OSError as error:
        raise UnreadableRecord(os.path.basename(job_dir), name) from error


def run_record(job_dir):
    """A hosted job's run.tsv (`RunRecord`), its bytes as the workflow writes them (no line ending translated): its
    header, then one row of the run's id and the attempt (positive integers, without a leading zero) and the commit (40
    lowercase hexadecimal digits), each line ended by a line feed; else `MalformedRecord` at the line that is not so,
    or `UnreadableRecord` for bytes that are no UTF-8 (its cause kept)."""
    name = os.path.basename(job_dir)
    try:
        lines = read_bytes(job_dir, 'run.tsv').decode('utf-8').split('\n')
    except UnicodeDecodeError as error:
        raise UnreadableRecord(name, 'run.tsv') from error
    if lines[0] != RUN_RECORD:
        raise MalformedRecord(name, 'run.tsv', 1)
    fields = lines[1].split('\t') if len(lines) > 2 else []
    if len(fields) != 3 or not POSITIVE.fullmatch(fields[0]) or not POSITIVE.fullmatch(fields[1]) or \
            not COMMIT.fullmatch(fields[2]):
        raise MalformedRecord(name, 'run.tsv', 2)
    if lines[2:] != ['']:
        raise MalformedRecord(name, 'run.tsv', 3)
    return RunRecord(int(fields[0]), int(fields[1]), fields[2])


def provenance(run, listed):
    """Where a run's jobs ran, from its listed jobs' records, cheapest first: local when none holds a run.tsv; refused
    when only some do (`PartlyHosted`); else hosted, each run.tsv read once (`UnreadableRunRecord`) and its run id and
    commit the first's (`MixedRun`), compared as soon as it is read, every plan.json's bytes the first's
    (`UnreadablePlan`, `MixedPlan`), and that plan expanded by plan.py (`plan.matrix`; `UnreadablePlan`, plan.py's
    refusal kept)."""
    hosted = [(name, d) for name, d, names in listed.listed if 'run.tsv' in names]
    if not hosted:
        return LOCAL
    local = [name for name, _, names in listed.listed if 'run.tsv' not in names]
    if local:
        raise PartlyHosted(run.path, hosted[0][0], local[0])
    records, first = {}, hosted[0][0]
    for name, d in hosted:  # each compared with the first as soon as it is read
        try:
            records[name] = r = run_record(d)
        except CampaignError as error:
            raise UnreadableRunRecord(run.path, name) from error
        record = records[first]
        for field, value, expected in ((RunField.RUN, r.run, record.run), (RunField.COMMIT, r.commit, record.commit)):
            if value != expected:
                raise MixedRun(run.path, field, first, name)
    plans = {}
    for name, d in hosted:
        try:
            plans[name] = read_bytes(d, 'plan.json')
        except CampaignError as error:
            raise UnreadablePlan(run.path, name) from error
        if plans[name] != plans[first]:
            raise MixedPlan(run.path, first, name)
    try:
        planned = {p['id']: p for p in plan.matrix(json.loads(plans[first]))}
    except (ValueError, plan.PlanError, shapes.ShapeError) as error:
        raise UnreadablePlan(run.path, first) from error
    return Provenance(Hosting.HOSTED, record.run, record.commit, {n: r.attempt for n, r in records.items()}, planned)


@dataclass
class Jobs:
    """A run's job directories as `run_jobs` found them: each it could not list or whose job.json it could not read, in
    its name's order, by its directory name, the id its job.json records (None unless it parsed and holds one) and the
    refusal; and each other's directory name, path, listing and job.json (`Recorded`)."""
    unread: list
    readable: list


def run_jobs(listed, run_provenance):
    """Each listed job's job.json, read once (`job_record`, then `recorded`), and in a hosted run matched to its entry
    in the run's plan (`recorded`'s planned check, `MalformedRecord` when it is none or differs)."""
    unread, readable = [(name, None, error) for name, error in listed.unlisted], []
    for name, d, names in listed.listed:
        job_id = None
        try:
            parsed = job_record(d)
            job_id = str(parsed['id']) if 'id' in parsed else None
            readable.append((name, d, names, recorded(d, run_provenance.planned, parsed=parsed)))
        except CampaignError as error:
            unread.append((name, job_id, detached(error)))
    return Jobs(sorted(unread, key=lambda u: u[0]), readable)


def run_decisions(run, jobs, run_provenance):
    """A run's rows, gaps, exclusions and identities, from its jobs as `run_jobs` found them: a job id that two
    directories record, in a job.json valid or not, is a gap, and neither is read further; every other job's records
    are read once (`job`, `job_decisions`); and in a hosted run, each planned job no job.json records is a gap."""
    readable = jobs.readable
    ids = Counter(spec.id for _, _, _, spec in readable) + Counter(i for _, i, _ in jobs.unread if i is not None)
    # an unread job whose job.json records an id another job records is a duplicate, its refusal kept
    rows, seen = [], []
    gaps = [Gap(run.path, name, job_id, None, None, Missing.DUPLICATE_JOB if ids[job_id] > 1 else Missing.UNREAD_JOB,
                error) for name, job_id, error in jobs.unread]
    for name, d, names, spec in readable:
        if ids[spec.id] > 1:
            gaps.append(Gap(run.path, name, spec.id, None, None, Missing.DUPLICATE_JOB))
            continue
        try:
            j = job(d, spec=spec, commit=run_provenance.commit)
        except CampaignError as error:
            gaps.append(Gap(run.path, name, spec.id, None, None, Missing.UNREAD_JOB, detached(error)))
            continue
        r, g, s = job_decisions(run, run_provenance.origin(name), name, j, names)
        rows, gaps, seen = rows + r, gaps + g, seen + s
    gaps += [Gap(run.path, None, job_id, None, None, Missing.NO_JOB) for job_id in run_provenance.planned or ()
             if job_id not in ids]
    # the shapes of its jobs read and, in a hosted run, of every planned measuring job, read or not (as the summary's)
    excluded = [[run.path] + e for e in excluded_rows([spec for _, _, _, spec in readable], run_provenance.planned)]
    return rows, gaps, excluded, seen


@dataclass
class Decided:
    """What `--decisions` writes, typed: its rows, gaps with their standing, exclusions and identities' rows."""
    rows: list
    gaps: list  # (Gap, Standing)
    excluded: list
    identities: list


def decided(paths, excuses=(), out=None):
    """Every run's decision rows, gaps, exclusions and the identities of each name with more than one, cheapest check
    first. Every run is resolved, and a run given twice, by any path, refused (`DuplicateRun`), as is an output (`out`,
    resolved) inside one, by any path (`OutputInRun`: a run's device and inode among the output's `ancestors`); each
    excuse's run is
    resolved (`resolved_excuse`), and an excuse of no run given refused (`UnusedExcuses`); each run is listed, once,
    and a job directory two runs' entries (or two of one's) hold, by any link, refused (`ReusedJob`), as is an output
    inside a job directory a run holds, by any link (`OutputInJob`); every run's
    jobs are listed (`job_listings`), and a process file two listed jobs hold, by any link, refused
    (`ReusedProcess`); each run's provenance is read from its jobs' run.tsv and plan.json (`provenance`), and two
    run directories of one hosted run refused (`RepeatedRun`) as soon as the second's provenance is read, before any
    later run's; only then is any job.json read (`run_jobs`, against a
    hosted run's plan), and any other record. Every gap is open but those an excuse names, and an excuse that names
    none is refused (`UnusedExcuses`)."""
    named, keys = [], set()
    for path in paths:
        resolved, key = resolved_run(path)
        if key in keys:
            raise DuplicateRun(path)
        keys.add(key)
        named.append((path, resolved, key))
    within = frozenset() if out is None else ancestors(out)
    for path, _, key in named:
        if key in within:
            raise OutputInRun(out, path)
    excuses = [resolved_excuse(e) for e in excuses]
    given = {resolved for _, resolved, _ in named}
    elsewhere = tuple(e for e in excuses if e.run not in given)
    if elsewhere:
        raise UnusedExcuses(elsewhere)
    runs = [run_listing(path, resolved, key) for path, resolved, key in named]
    held = {}
    for run in runs:
        for name, key in sorted((n, k) for n, k in run.entries if k is not None):
            d = os.path.join(run.path, name)
            if key in held:
                raise ReusedJob(d, held[key])
            held[key] = d
    inside = next((d for key, d in held.items() if key in within), None)
    if inside is not None:
        raise OutputInJob(out, inside)
    listings = [job_listings(run) for run in runs]
    timed = {}
    for listed in listings:
        for _, d, names in listed.listed:
            for name, key in sorted((n, k) for n, k in names.items() if k is not None):
                if key in timed:
                    raise ReusedProcess(os.path.join(d, name), timed[key])
                timed[key] = os.path.join(d, name)
    provenances, hosted = [], {}
    for run, listed in zip(runs, listings):  # a repeated run refused before any later run's records are read
        run_provenance = provenance(run, listed)
        if run_provenance.hosting == Hosting.HOSTED:
            if run_provenance.run in hosted:
                raise RepeatedRun(run_provenance.run, hosted[run_provenance.run], run.path)
            hosted[run_provenance.run] = run.path
        provenances.append(run_provenance)
    found = [run_jobs(listed, run_provenance) for listed, run_provenance in zip(listings, provenances)]
    rows, gaps, excluded, seen = [], [], [], []
    for run, jobs, run_provenance in zip(runs, found, provenances):
        r, g, x, s = run_decisions(run, jobs, run_provenance)
        rows, gaps, excluded, seen = rows + r, gaps + g, excluded + x, seen + s
    unused = tuple(e for e in excuses if not any(e.covers(g) for g in gaps))
    if unused:
        raise UnusedExcuses(unused)
    standing = [(g, Standing.EXCUSED if any(e.covers(g) for e in excuses) else Standing.OPEN) for g in gaps]
    return Decided(rows, standing, excluded, identity_rows(seen))


def identity_rows(seen):
    """`identities.tsv`'s rows, from each case's and unit's (name, `Identity`, run, job id) in every job with rows: for
    each name with more than one identity, one row per identity, run and job that holds it, each job id one cell."""
    by_name = defaultdict(lambda: defaultdict(set))
    for name, case_identity, run, job_id in seen:
        by_name[name][case_identity.hex].add((run, job_id))
    return [[name, hex_, run, job_id] for name in sorted(by_name) if len(by_name[name]) > 1
            for hex_, held in sorted(by_name[name].items()) for run, job_id in sorted(held)]


def row_cells(row):
    """A table row as written: each value as itself, and a value it does not have (None) as an empty cell."""
    return ['' if x is None else x for x in row]


def gap_cells(g, standing):
    """A gap's row as written (`row_cells`): its process by its name."""
    return row_cells([g.run, g.directory, g.job, None if g.process is None else g.process.render(), g.case, g.missing,
                      g.cause, standing])


def created(out):
    """The directory `--decisions` makes for `out`, resolved: its path walked component by component, in the order the
    filesystem traverses them, as making each missing one would leave it (an existing one followed through its links, a
    missing one made, `..` its parent's), so `new/../old/.` is `old`. Refused when a component the walk passes through
    is no directory (`a/file/../b` passes through `a/file`, and `new/../a/file/../b` too: `UnwritableOutput`), or when
    what it resolves to exists (`OutputExists`); or when it passes through a directory it cannot search
    (`UnwritableOutput`, the OSError kept). A trailing `/` or `/.` asks its last component to be a directory too."""
    current = os.sep if os.path.isabs(out) else os.path.realpath(os.curdir)
    given = out.split(os.sep)
    parts = [c for c in given if c not in ('', os.curdir)]
    last = len(parts) - 1 if given[-1] not in ('', os.curdir) else len(parts)  # the one that may be a file
    for i, c in enumerate(parts):
        step = os.path.dirname(current) if c == os.pardir else os.path.join(current, c)
        if c == os.pardir or not os.path.lexists(step):
            current = step
        elif os.path.isdir(step):
            current = os.path.realpath(step)
            if i < len(parts) - 1:
                try:
                    os.stat(os.path.join(current, os.curdir))  # searched, as traversing it is
                except OSError as error:
                    raise UnwritableOutput(out) from error
        elif i == last:
            raise OutputExists(out)
        else:
            raise UnwritableOutput(out) from NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), step)
    if os.path.lexists(current):
        raise OutputExists(out)
    return current


def decisions(out, paths, excuses=()):
    """`--decisions`: the tables (`decided`) written to `out`, a directory it creates, and each table's row count and
    every open gap printed; 1 when a gap is open, else 0. An existing `out` (`created`), one whose path passes
    through a file or a directory it cannot search, or one inside a run given, is refused before any run is listed,
    and one inside a job directory a run holds, by any link, before any job directory is listed."""
    target = created(out)
    d = decided(paths, excuses, target)
    tables = (('decisions.tsv', DECISIONS, d.rows), ('gaps.tsv', GAPS, [gap_cells(g, s) for g, s in d.gaps]),
              ('excluded.tsv', EXCLUSIONS, d.excluded), ('identities.tsv', IDENTITIES, d.identities))
    try:
        os.makedirs(target)  # its last component made here, or refused when it exists
        for name, header, rows in tables:
            with open(os.path.join(target, name), 'w', encoding='utf-8', newline='') as f:
                line(header, f)
                for r in rows:
                    line(row_cells(r), f)
    except OSError as error:
        raise UnwritableOutput(out) from error
    for name, _, rows in tables:
        line((name, len(rows)))
    for g, s in d.gaps:
        if s == Standing.OPEN:
            line(gap_cells(g, s))
    return 1 if any(s == Standing.OPEN for _, s in d.gaps) else 0


# each excuse scope's fields after the scope: run, job, then the process and why, or the process and case
EXCUSE_FIELDS = {Scope.JOB: 3, Scope.PROCESS: 4, Scope.CASE: 4}


def excuse(scope, fields):
    """An `--excuse` of `scope`, from its fields, typed, its process and why parsed (`MalformedExcuse`, a parse's
    ValueError kept, and a why no gap of its scope has, `SCOPE_OF`), reading nothing: its run is its path as given,
    which `decided` resolves (`resolved_excuse`)."""
    malformed = MalformedExcuse((scope.value,) + tuple(fields))
    try:
        match scope:
            case Scope.JOB:
                process, case, missing = None, None, Missing(fields[2])
            case Scope.PROCESS:
                process, case, missing = ProcessName.parse(fields[2]), None, Missing(fields[3])
            case Scope.CASE:
                process, case, missing = ProcessName.parse(fields[2]), fields[3], Missing.NO_ACCEPTED_ROUND
    except ValueError as error:
        raise malformed from error
    if (scope != Scope.JOB and process is None) or SCOPE_OF[missing] != scope:
        raise malformed
    return Excuse(fields[0], fields[1], process, case, missing)


def resolved_excuse(e):
    """An excuse whose run is resolved as a run's path is (`resolved_run`), so it names the run by any path to it;
    `UnreadableRun` when it cannot be."""
    return dataclasses.replace(e, run=resolved_run(e.run)[0])


def decisions_arguments(args):
    """`--decisions`' arguments, typed: its output directory, its excuses (`excuse`) and its run directories; None when
    they are not that shape, and `MalformedExcuse` for an excuse whose scope or fields are not one's."""
    if len(args) < 2:
        return None
    out, rest, excuses = args[0], args[1:], []
    while rest[:1] == ['--excuse']:
        if len(rest) < 2:
            raise MalformedExcuse(())
        try:
            scope = Scope(rest[1])
        except ValueError as error:
            raise MalformedExcuse((rest[1],)) from error
        fields = rest[2:2 + EXCUSE_FIELDS[scope]]
        if len(fields) != EXCUSE_FIELDS[scope]:
            raise MalformedExcuse((scope.value,) + tuple(fields))
        excuses.append(excuse(scope, fields))
        rest = rest[2 + EXCUSE_FIELDS[scope]:]
    return (out, rest, excuses) if rest else None


def decisions_main(args):
    """`campaign.py --decisions <args>`: its exit status, 2 for arguments that are no command's; a refusal is raised
    (`CampaignError`), the arguments' shape checked before anything is read, then the output (`decisions`)."""
    parsed = decisions_arguments(args)
    if parsed is None:
        print(__doc__.split('usage: ')[1], end='', file=sys.stderr)
        return 2
    return decisions(*parsed)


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

    # a cell is its value: an enum's value, a record's fields, an exception's arguments, a sequence's items, a set's
    # sorted, text with its backslashes, tabs and line breaks escaped; a line quotes a cell with a double quote
    assert [cell(x) for x in (Unpriced.NO_ACCEPTED_ROUND, shapes.Unmeasurable.NONPOSITIVE_NET, 4, 'a\tb\nc\rd\\',
                              MissingRecord('j', 'job.json'), ValueError('x', 2), ('a', Excused.EXCLUDED),
                              frozenset({'b', 'a'}), NotConfirmed('p\t', Unconfirmed.CASES))] == [
        'no-accepted-round', 'nonpositive-net', '4', 'a\\tb\\nc\\rd\\\\', 'MissingRecord(job=j, record=job.json)',
        'ValueError(x, 2)', '[a, excluded]', '{a, b}', 'NotConfirmed(path=p\\t, reason=cases)'], [
        cell(x) for x in (Unpriced.NO_ACCEPTED_ROUND,)]
    with contextlib.redirect_stdout(io.StringIO()) as printed:
        line(('a"b', 'c\td', Excused.INDICATIVE))
    assert printed.getvalue() == '"a""b"\tc\\td\tindicative\n', printed.getvalue()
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
        # a path's tabs, line breaks, backslashes and glob characters stay inside its one cell of the one line, and the
        # summary lists a directory's process files by its own name, never as a pattern
        odd = os.path.join(root, 'odd\tdir\\x\ny[1]')
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            assert confirm(write(odd, spec=dict(spec, processes=2),
                                 statuses=(('jvm-check', 0), ('check-exact', 0), ('jvm-1', 0), ('jvm-2', 124)))) == 1
        assert printed.getvalue() == cell(os.path.join(odd, 'jvm-2.tsv')) + '\tno-file\n', printed.getvalue()
        # the typed findings behind those lines, the rendering aside
        assert findings(job(odd)) == ([(os.path.join(odd, 'jvm-2.tsv'), Unpriced.NO_FILE)], []), findings(job(odd))
        assert cell(odd).endswith('odd\\tdir\\\\x\\ny[1]'), cell(odd)
        assert process_files(job(odd)) == [os.path.join(odd, 'jvm-1.tsv')], process_files(job(odd))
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
        rows = measure_rows([j], {}, {os.path.join(j.path, 'jvm-1.tsv'): ratios.PROTOCOL})
        assert [(r[8], r[16], r[20]) for r in rows] == [('12000', 'inf', 0)], rows
        # a process file whose number is not written canonically is an alias, refused and never priced again
        j = job(write(os.path.join(root, 'alias'), extra={'jvm-01.tsv': good_text, 'jvm-001.tsv': good_text}))
        refused = {p: e for p in process_files(j) if (e := refusal(j, p)) is not None}
        aliases = [os.path.join(j.path, name) for name in ('jvm-001.tsv', 'jvm-01.tsv')]
        assert refused == {p: NotConfirmed(p, Unconfirmed.NAME) for p in aliases}, refused
        rows = measure_rows([j], refused, {os.path.join(j.path, 'jvm-1.tsv'): ratios.PROTOCOL})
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
        rows = measure_rows([j], {}, {os.path.join(j.path, 'jvm-1.tsv'): ratios.PROTOCOL})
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
            groups = [group] * len(names) if isinstance(group, str) else group
            def rounds(i):
                b1 = 30300.0 if i in broken else 300.0
                return ''.join(ratios.g_row(2 + i, k, 180000, [((60300.0, 0.0, 0), (300.0, 0.0, 0), (300.0, 0.0, 0))] * 2 +
                                            [((60300.0, 0.0, 0), (b1, 0.0, 0), (300.0, 0.0, 0))] * 2 +
                                            [((5300.0, 0.0, 0), (300.0, 0.0, 0), (300.0, 0.0, 0))]) for k in range(20))
            return (ratios.header(20, cases=len(order)).replace('# protocol', f'# configuration {reference_label(4)}\n# protocol')
                    + ''.join(f'C\t{2 + i}\t{names[i]}\t{groups[i]}\t{charges[i]}\t1\t512\n' + ratios.clean_rows(2 + i)
                              + rounds(i) for i in order))

        def suite_job(name, text=None, check=None, spec=suite, names=names, group='map', work='evaluate', adjust=0):
            groups = [group] * len(names) if isinstance(group, str) else group
            return job(write(os.path.join(root, name), spec=spec, check=check or (6000, 1000) + (6000,) * len(names),
                             cases=tuple(zip(names, groups)), extra={'jvm-1.tsv': text or suite_text(names, group)},
                             work=work, adjust=adjust), {spec['id']: spec})
        s = suite_job('suite')
        assert s.shape == shapes.Named(shapes.Suite.MAP_BOUND) and refusal(s, os.path.join(s.path, 'jvm-1.tsv')) is None
        rows = measure_rows([s], {}, {os.path.join(s.path, 'jvm-1.tsv'): ratios.PROTOCOL})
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
        assert printed.getvalue() == '', printed.getvalue()
        # one case without an accepted round leaves the job unconfirmed, naming that case, and nothing else
        unpriced_job = suite_job('suite-unpriced', suite_text(broken=(1,)))
        unpriced_file = os.path.join(unpriced_job.path, 'jvm-1.tsv')
        assert findings(unpriced_job) == ([(unpriced_file, names[1], Unpriced.NO_ACCEPTED_ROUND)], []), \
            findings(unpriced_job)
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            assert confirm(unpriced_job.path) == 1
        assert printed.getvalue() == f'{unpriced_file}\t{names[1]}\tno-accepted-round\n', printed.getvalue()
        # an indicative job excuses that case, and lists it; it does not excuse a planned process with no file
        loose = dict(suite, pricing='indicative')
        indicative_job = suite_job('suite-indicative', suite_text(broken=(1,)), spec=loose)
        indicative_file = os.path.join(indicative_job.path, 'jvm-1.tsv')
        assert findings(indicative_job) == ([], [(indicative_file, names[1], Unpriced.NO_ACCEPTED_ROUND)]), \
            findings(indicative_job)
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            assert confirm(indicative_job.path) == 0
        assert printed.getvalue() == f'{indicative_file}\t{names[1]}\tno-accepted-round\tindicative\n', printed.getvalue()
        half_job = suite_job('suite-indicative-half', spec=dict(loose, processes=2))
        half_file = os.path.join(half_job.path, 'jvm-2.tsv')
        assert findings(half_job) == ([(half_file, Unpriced.NO_FILE)], []), findings(half_job)
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            assert confirm(half_job.path) == 1
        assert printed.getvalue() == f'{half_file}\tno-file\n', printed.getvalue()
        # nor a present file that is refused: its cases out of the planned order
        refused = suite_job('suite-indicative-refused', suite_text(order=(1, 0, 2)), spec=loose).path
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            assert confirm(refused) == 1
        refused_file = os.path.join(refused, 'jvm-1.tsv')
        assert printed.getvalue() == f'{refused_file}\tNotConfirmed(path={refused_file}, reason=cases)\n', \
            printed.getvalue()
        # a suite with an exclusion: its job times the others, in its order, and confirms listing the excluded case as
        # excused with its typed reason; a job that timed the excluded case too is refused, whatever its prices
        bindings = dict(spec, shape='suite:bindings', id='005-measure-jvm-suite-bindings-h4-j1')
        timed = shapes.Named(shapes.Suite.BINDINGS).cases()
        assert timed == [e.case.name for e in shapes.SUITES[shapes.Suite.BINDINGS] if e.case.name != 'let: one binding']
        b = suite_job('bindings', spec=bindings, names=timed, group='varAccess')
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            assert confirm(b.path) == 0
        assert printed.getvalue() == f'{b.path}\tlet: one binding\tnonpositive-net\texcluded\n', printed.getvalue()
        every = [e.case for e in shapes.SUITES[shapes.Suite.BINDINGS]]
        held = suite_job('bindings-held', spec=bindings, names=[c.name for c in every], group=[c.group for c in every])
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            assert confirm(held.path) == 1
        held_file = os.path.join(held.path, 'jvm-1.tsv')
        assert printed.getvalue() == (f'{held_file}\tNotConfirmed(path={held_file}, reason=cases)\n'
                                      f'{held.path}\tlet: one binding\tnonpositive-net\texcluded\n'), printed.getvalue()
        # a process file holding the excluded case is refused on its own, its check vouching only for the timed cases;
        # the summary prices nothing from it
        raw_held = suite_job('bindings-raw-held', suite_text([c.name for c in every], [c.group for c in every]),
                             spec=bindings, names=timed, group='varAccess')
        raw_file = os.path.join(raw_held.path, 'jvm-1.tsv')
        assert [c.case.name for c in check_rows(raw_held)][2:] == timed, check_rows(raw_held)
        assert refusal(raw_held, raw_file) == NotConfirmed(raw_file, Unconfirmed.CASES), refusal(raw_held, raw_file)
        rows = measure_rows([raw_held], {raw_file: refusal(raw_held, raw_file)}, {})
        assert [(r[0], r[6]) for r in rows] == [(n, '0/1/1') for n in timed], rows
        # the summary never prices an excluded case: it lists it, of each shape read or planned, once
        rows = measure_rows([b], {}, {os.path.join(b.path, 'jvm-1.tsv'): ratios.PROTOCOL})
        assert [r[0] for r in rows] == timed, rows
        assert excluded_rows([b, held]) == [['suite-bindings', 'let: one binding', shapes.Unmeasurable.NONPOSITIVE_NET]]
        rounding_plan = {j['id']: j for j in plan.matrix(dict(suites=[dict(backends=['jvm', 'rust'], suites=['rounding'],
                                                                            jobs=1, processes=1, rounds=201, heap=4)]))}
        assert excluded_rows([b], rounding_plan) == [['suite-bindings', 'let: one binding', shapes.Unmeasurable.NONPOSITIVE_NET]] + [
            ['suite-rounding', f'{o}: a 2000-bit rational', shapes.Unmeasurable.DOMINANT_BASELINE]
            for o in ('floor', 'ceil', 'round', 'round_half_up')]
        assert excluded_rows([], {}) == [] and excluded_rows([s]) == []
        summary_root = os.path.join(root, 'summary-root')
        shutil.copytree(b.path, os.path.join(summary_root, 'bindings'))
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            main(summary_root)
        sections = printed.getvalue().split('## ')
        assert [x.split('\n', 1)[0] for x in sections[1:]] == ['missing jobs', 'refused processes', 'jobs', 'capacity',
                                                                'measure', 'excluded'], sections
        assert sections[-1] == 'excluded\nshape\tcase\treason\nsuite-bindings\tlet: one binding\tnonpositive-net\n\n', \
            sections[-1]
        assert [r.split('\t')[0] for r in sections[5].splitlines()[2:] if r] == timed, sections[5]
        # a campaign directory is read as itself: `run[1]`'s jobs, never those of its sibling `run1`
        shutil.copytree(b.path, os.path.join(root, 'run[1]', 'bindings'))
        shutil.copytree(s.path, os.path.join(root, 'run1', 'map-bound'))
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            main(os.path.join(root, 'run[1]'))
        measured = printed.getvalue().split('## measure\n')[1].split('\n\n')[0].splitlines()[1:]
        assert [r.split('\t')[0] for r in measured] == timed, measured
        # `rest` is a shape a job records by its token: every case of REST, labelled by name, none excluded
        assert recorded_shape(dict(shape='rest')) == shapes.Remainder()
        assert labelled(shapes.Remainder()) == [(str(i), e.case.name, e.case.name) for i, e in enumerate(shapes.REST, start=2)]
        assert len(shapes.REST) == 290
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
        # with no plan to compare (--confirm), a pricing it does not name is refused, its cause kept, and confirm prints
        # that refusal as its one line
        alone = written('suite-unknown-alone', dict(suite, pricing='optional'))
        try:
            job(alone)
        except MalformedRecord as error:
            assert error == MalformedRecord('suite-unknown-alone', 'job.json', 1), error
            assert isinstance(error.__cause__, ValueError), repr(error.__cause__)
        else:
            raise AssertionError('an unknown pricing must be refused without a plan')
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            assert confirm(alone) == 1
        assert printed.getvalue() == f'{alone}\tMalformedRecord(job=suite-unknown-alone, record=job.json, line=1)\n', \
            printed.getvalue()
        # a job whose name holds a double quote, without its record: one line, each quoted cell's quotes doubled
        quoted = os.path.join(root, 'odd"job')
        os.makedirs(quoted)
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            assert confirm(quoted) == 1
        assert printed.getvalue() == \
            '"' + root.replace('"', '""') + '/odd""job"\t"MissingRecord(job=odd""job, record=job.json)"\n', \
            printed.getvalue()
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
        # a record that is no UTF-8 is refused, its cause kept: a GC log's in its capacity row
        with open(os.path.join(oom.path, 'jvm-check.gc'), 'wb') as f:
            f.write(b'Pause Young \xff 1.0ms\n')
        rows = capacity_rows([oom])
        assert rows == [['int-5-permuted-unique', 4, 'measure', 'jvm-check', 'model', 'glibc 2.39', 'heap-exhausted', 3,
                         UnreadableRecord('oom', 'jvm-check.gc'), '1', '-', '-', '-']], rows
        assert isinstance(rows[0][8].__cause__, UnicodeDecodeError), repr(rows[0][8].__cause__)
        # a check log's or a process file's as that process's refusal
        for record in ('jvm-check.log', 'cases.tsv', 'jvm-1.tsv'):
            j = job(write(os.path.join(root, f'undecodable-{record}')))
            with open(os.path.join(j.path, record), 'ab') as f:
                f.write(b'\xff\n')
            got = refusal(j, os.path.join(j.path, 'jvm-1.tsv'))
            assert got == UnreadableRecord(f'undecodable-{record}', record), (record, got)
            assert isinstance(got.__cause__, UnicodeDecodeError), (record, repr(got.__cause__))
        # a job's own record's as the job's: confirm prints that refusal alone, and the summary lists the job and reads
        # the next (named to sort after it)
        decode = os.path.join(root, 'decode')
        bad = write(os.path.join(decode, 'a-unreadable'))
        with open(os.path.join(bad, 'status.tsv'), 'ab') as f:
            f.write(b'\xff\n')
        try:
            job(bad)
        except UnreadableRecord as error:
            assert error == UnreadableRecord('a-unreadable', 'status.tsv'), error
            assert isinstance(error.__cause__, UnicodeDecodeError), repr(error.__cause__)
        else:
            raise AssertionError('an undecodable record must be refused')
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            assert confirm(bad) == 1
        assert printed.getvalue() == f'{bad}\tUnreadableRecord(job=a-unreadable, record=status.tsv)\n', printed.getvalue()
        write(os.path.join(decode, 'b-readable'))
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            main(decode)
        sections = printed.getvalue().split('## ')
        assert sections[1] == 'missing jobs\njob\tmissing\na-unreadable\tUnreadableRecord(job=a-unreadable, record=status.tsv)\n\n', \
            sections[1]
        assert sections[3].splitlines()[2:] == ['001-measure-jvm-int-5-permuted-unique-h4-j1\tmodel\tglibc 2.39\t'
                                                 'jvm-check:ok/1s check-exact:ok/1s jvm-1:ok/1s\t7.69', ''], sections[3]
        # the checks that need no record come first: a failed exact check is that refusal, its unreadable cases file
        # never read
        j = job(write(os.path.join(root, 'exact-failed-unreadable'), statuses=(('jvm-check', 0), ('check-exact', 1),
                                                                                ('jvm-1', 0))))
        with open(os.path.join(j.path, 'cases.tsv'), 'ab') as f:
            f.write(b'\xff\n')
        assert refusal(j, os.path.join(j.path, 'jvm-1.tsv')) == \
            NotConfirmed(os.path.join(j.path, 'jvm-1.tsv'), Unconfirmed.CHECK_FAILED)
        # a refusal is kept without its frames, its causes and their payloads kept: a first round whose case programs
        # cost no more than their baselines, raised by the statistics
        unpriced_round = ratios.g_row(2, 0, 180000, [((60300.0, 0.0, 0), (300.0, 0.0, 0), (300.0, 0.0, 0))] * 2 +
                                      [((300.0, 0.0, 0), (300.0, 0.0, 0), (300.0, 0.0, 0))] * 2 +
                                      [((5300.0, 0.0, 0), (300.0, 0.0, 0), (300.0, 0.0, 0))])
        refused_text = good_text.replace(rnd_rows[0], unpriced_round, 1)
        assert refused_text != good_text and refused_text.count(unpriced_round) == 1
        j = job(write(os.path.join(root, 'analysis-refused'), extra={'jvm-1.tsv': refused_text}))
        refused_path = os.path.join(j.path, 'jvm-1.tsv')
        got = refusal(j, refused_path)
        assert got == ratios.NonpositiveCost(refused_path, 24, ('case1', 'case2')), got
        assert got.__traceback__ is None, got.__traceback__
        try:
            try:
                raise ValueError('inner')
            except ValueError as inner:
                raise MissingRecord('j', 'job.json') from inner
        except MissingRecord as outer:
            chained = outer
        assert chained.__traceback__ is not None and chained.__cause__.__traceback__ is not None
        assert detached(chained) is chained and chained.__traceback__ is None and chained.__cause__.__traceback__ is None
        assert chained == MissingRecord('j', 'job.json') and chained.__cause__.args == ('inner',), repr(chained.__cause__)
        # the summary and confirm each load and analyse a file once, by its refusal; the summary combines that in every
        # cohort
        once = os.path.join(root, 'once')
        once_job = write(os.path.join(once, 'job'))
        calls, load, measure, process = [], ratios.load, ratios.measured, ratios.process
        try:
            ratios.load = lambda p: calls.append(('load', p)) or load(p)
            ratios.measured = lambda raw: calls.append(('measured', raw.path)) or measure(raw)
            ratios.process = lambda p: calls.append(('process', p)) or process(p)
            with contextlib.redirect_stdout(io.StringIO()):
                main(once)
            summarised, calls[:] = list(calls), []
            with contextlib.redirect_stdout(io.StringIO()):
                assert confirm(once_job) == 0
        finally:
            ratios.load, ratios.measured, ratios.process = load, measure, process
        once_file = os.path.join(once_job, 'jvm-1.tsv')
        assert summarised == [('load', once_file), ('measured', once_file)], summarised
        assert calls == [('load', once_file), ('measured', once_file)], calls
        # a configuration line after the warm-up is the file's, as its load read it: confirm and the summary agree,
        # and the summary reads it with another job's, reading neither file again
        moved = good_text.replace(f'# configuration {reference_label(4)}\n', '', 1).replace(
            'C\t2\t', f'# configuration {reference_label(4)}\nC\t2\t', 1)
        assert moved.index('# configuration') > moved.index('\nW\t'), moved[:300]
        late_root = os.path.join(root, 'late')
        late_job = write(os.path.join(late_root, 'a-late'), extra={'jvm-1.tsv': moved})
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            assert confirm(late_job) == 0
        assert printed.getvalue() == '', printed.getvalue()
        late_spec = json.loads(read(late_job, 'job.json'))
        write(os.path.join(late_root, 'b-other'), spec=dict(late_spec, id='002-' + late_spec['id'][4:]))
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            main(late_root)
        sections = printed.getvalue().split('## ')
        assert sections[2] == 'refused processes\nfile\trefusal\n\n', sections[2]
        assert [r.split('\t')[0] for r in sections[3].splitlines()[2:] if r] == \
            [late_spec['id'], '002-' + late_spec['id'][4:]], sections[3]
        # the capacity table in its heaps' order, by number
        oom_spec = json.loads(read(oom.path, 'job.json'))
        by_heap = [job(write(os.path.join(root, f'oom-{h}'), spec=dict(oom_spec, heap=h),
                             statuses=(('jvm-check', 3), ('check-exact', 1)))) for h in (12, 4, 8)]
        assert [r[1] for r in capacity_rows(by_heap)] == [4, 8, 12], capacity_rows(by_heap)
        assert median_interval(list(range(5))) is None and median_interval(list(range(6))) == (0, 5, 0.96875)
        decisions_selftest(os.path.join(root, 'decided'), write, suite, names)
    finally:
        shutil.rmtree(root)
    print('selftest ok')


def decisions_selftest(root, write, suite, names):
    """Exact decision rows, gaps, exclusions, identities and excuses (`decided`, `decisions`) over two synthetic runs,
    and each run directory and job directory listed once and each file read once. `write` writes a job directory (as
    `selftest`'s), `suite` is a map-bound job's spec and `names` its cases."""
    import builtins
    import contextlib
    import io
    os.makedirs(root)
    run_a, run_b = os.path.realpath(os.path.join(root, 'run-a')), os.path.realpath(os.path.join(root, 'run-b'))

    def text(programs, broken=(), mixed=()):
        """A map-bound process file: each case's program batches at `programs`' cost, its baselines disagreeing in every
        round for the cases at `broken`; for the cases at `mixed`, in rounds 0 and 1 only, and the thread migrating
        (its two probes 20% apart) in rounds 2 to 4."""
        def row(i, k):
            b1 = 30300.0 if i in broken or (i in mixed and k < 2) else 300.0
            g = ratios.g_row(2 + i, k, 180000, [((60300.0, 0.0, 0), (300.0, 0.0, 0), (300.0, 0.0, 0))] * 2 +
                             [((programs[i], 0.0, 0), (b1, 0.0, 0), (300.0, 0.0, 0))] * 2 +
                             [((5300.0, 0.0, 0), (300.0, 0.0, 0), (300.0, 0.0, 0))]).split('\t')
            if i in mixed and 2 <= k < 5:
                g[5] = '216000'
            return '\t'.join(g)
        return (ratios.header(20, cases=len(names)).replace('# protocol', f'# configuration {reference_label(4)}\n# protocol')
                + ''.join(f'C\t{2 + i}\t{names[i]}\tmap\t6000\t1\t512\n' + ratios.clean_rows(2 + i)
                          + ''.join(row(i, k) for k in range(20)) for i in range(len(names))))

    def snapshots(processes):
        return 'label\tcpu\tuser\tnice\tsystem\tidle\tiowait\tirq\tsoftirq\tsteal\n' + ''.join(
            f'before-{i}\tcpu0\t1\t0\t1\t10\t0\t0\t0\t0\nafter-{i}\tcpu0\t2\t0\t2\t20\t0\t0\t0\t0\n' for i in range(1, processes + 1))

    def mapped(d, spec, files, statuses, other=False):
        """A map-bound job directory whose cases file is digested as a hosted job uploads it; `other` gives the
        reference another data text and the third case another baseline text first."""
        d = write(d, spec=spec, statuses=statuses, check=(6000, 1000) + (6000,) * len(names),
                  cases=tuple((n, 'map') for n in names), extra=dict(files, **{'stat.tsv': snapshots(3)}))
        path = os.path.join(d, 'cases.tsv')
        lines = shapes.read_lines(path)
        if other:
            lines[1] = lines[1].replace('\tp\tb\tnull\t', '\tp\tb\tr2\t', 1)
            lines[4] = lines[4].replace('\tp\tb\tnull\t', '\tp\tb2\tnull\t', 1)
        with open(path, 'w', encoding='utf-8', newline='') as f:
            f.write(''.join(x + '\n' for x in shapes.digested(lines)))
        return d

    ok = ('jvm-check', 0), ('check-exact', 0)
    priced, broken = text((60374.1234, 60300.0, 60300.0)), text((60300.0,) * 3, broken=(1,))
    a_map = dict(suite, processes=3)
    mapped(os.path.join(run_a, 'a-map'), a_map, {'jvm-1.tsv': priced, 'jvm-3.tsv': broken, 'jvm-01.tsv': priced,
                                                 'rust-1.tsv': priced, 'jvm-2.incomplete': ''},
           ok + (('jvm-1', 0), ('jvm-2', 124), ('jvm-3', 0)))
    loose = dict(suite, pricing='indicative', id='003-measure-jvm-suite-map-bound-h4-j2')
    mapped(os.path.join(run_a, 'b-indicative'), loose, {'jvm-1.tsv': broken}, ok + (('jvm-1', 0),))
    twin = dict(suite, id='004-measure-jvm-suite-map-bound-h4-j3')
    for name in ('c-twin', 'd-twin'):
        mapped(os.path.join(run_a, name), twin, {'jvm-1.tsv': priced}, ok + (('jvm-1', 0),))
    os.makedirs(os.path.join(run_a, 'e-unread'))
    undigested = dict(suite, id='006-measure-jvm-suite-map-bound-h4-j4')
    write(os.path.join(run_a, 'f-undigested'), spec=undigested, statuses=ok + (('jvm-1', 0),),
          check=(6000, 1000) + (6000,) * len(names), cases=tuple((n, 'map') for n in names), extra={'jvm-1.tsv': priced})
    bindings = dict(suite, shape='suite:bindings', id='007-measure-jvm-suite-bindings-h4-j1')
    os.remove(os.path.join(write(os.path.join(run_a, 'g-bindings'), spec=bindings,
                                 statuses=(('jvm-check', 1), ('check-exact', 1))), 'jvm-1.tsv'))
    capacity = dict(suite, mode='capacity', processes=0, rounds=0, id='008-capacity-jvm-suite-map-bound-h4-j1')
    write(os.path.join(run_a, 'h-capacity'), spec=capacity, statuses=ok)
    # a job stopped before its check recorded an outcome: its status.tsv has its header alone
    interrupted = dict(suite, id='009-measure-jvm-suite-map-bound-h4-j5')
    os.remove(os.path.join(write(os.path.join(run_a, 'i-interrupted'), spec=interrupted, statuses=()), 'jvm-1.tsv'))
    # a measuring job that plans no process, and one stopped after its backend's check failed and before its exact
    # outcomes were recorded
    none = dict(suite, processes=0, id='010-measure-jvm-suite-map-bound-h4-j6')
    os.remove(os.path.join(write(os.path.join(run_a, 'j-none'), spec=none, statuses=ok), 'jvm-1.tsv'))
    stopped = dict(suite, id='011-measure-jvm-suite-map-bound-h4-j7')
    os.remove(os.path.join(write(os.path.join(run_a, 'k-stopped'), spec=stopped, statuses=(('jvm-check', 124),)), 'jvm-1.tsv'))
    with open(os.path.join(run_a, 'done'), 'w') as f:
        f.write('a run directory\'s files that are no job directory are not read\n')
    mixed = text((60300.0,) * 3, mixed=(2,))
    mapped(os.path.join(run_b, 'a-map'), suite, {'jvm-1.tsv': mixed}, ok + (('jvm-1', 0),), other=True)

    # every directory listed once and every file read once, in one pass, every run before any job (a run given twice is
    # refused before any is listed); none listed by pattern
    listed, opened, loads, measures = [], [], [], []
    real_scandir, real_open, real_glob, real_load, real_measured = os.scandir, builtins.open, glob.glob, ratios.load, ratios.measured

    def counted_scandir(path='.'):
        listed.append(os.fspath(path))
        return real_scandir(path)

    def counted_open(file, *args, **kwargs):
        opened.append(os.fspath(file))
        return real_open(file, *args, **kwargs)

    def no_glob(*args, **kwargs):
        raise AssertionError(f'listed by pattern: {args}')
    try:
        os.scandir, builtins.open, glob.glob = counted_scandir, counted_open, no_glob
        ratios.load = lambda p: loads.append(p) or real_load(p)
        ratios.measured = lambda raw: measures.append(raw.path) or real_measured(raw)
        got = decided([run_a, os.path.join(root, 'run-b')])
    finally:
        os.scandir, builtins.open, glob.glob, ratios.load, ratios.measured = \
            real_scandir, real_open, real_glob, real_load, real_measured
    dirs = ['a-map', 'b-indicative', 'c-twin', 'd-twin', 'e-unread', 'f-undigested', 'g-bindings', 'h-capacity',
            'i-interrupted', 'j-none', 'k-stopped']
    assert listed == [run_a, run_b] + [os.path.join(run_a, d) for d in dirs] + [os.path.join(run_b, 'a-map')], listed
    machine = ('job.json', 'environment.txt', 'cpu-model', 'libc', 'status.tsv', 'stat.tsv')
    checked = machine + ('cases.tsv', 'jvm-check.log')
    expected = [os.path.join(run_a, 'a-map', f) for f in checked + ('jvm-1.tsv', 'jvm-3.tsv')] + \
        [os.path.join(run_a, 'b-indicative', f) for f in checked + ('jvm-1.tsv',)] + \
        [os.path.join(run_a, d, 'job.json') for d in ('c-twin', 'd-twin', 'e-unread')] + \
        [os.path.join(run_a, 'f-undigested', f) for f in checked + ('jvm-1.tsv',)] + \
        [os.path.join(run_a, d, f) for d in ('g-bindings', 'h-capacity', 'i-interrupted', 'j-none', 'k-stopped')
         for f in machine] + \
        [os.path.join(run_b, 'a-map', f) for f in checked + ('jvm-1.tsv',)]
    assert Counter(opened) == Counter(expected), sorted((Counter(opened) - Counter(expected)).items())
    confirmed = [os.path.join(run_a, 'a-map', 'jvm-1.tsv'), os.path.join(run_a, 'a-map', 'jvm-3.tsv'),
                 os.path.join(run_a, 'b-indicative', 'jvm-1.tsv'), os.path.join(run_a, 'f-undigested', 'jvm-1.tsv'),
                 os.path.join(run_b, 'a-map', 'jvm-1.tsv')]
    assert loads == confirmed and measures == confirmed, (loads, measures)

    # the gaps, typed, each with its cause, in each run's order: the jobs unread, then each job's
    a_id = suite['id']

    def path(run, d, f):
        return os.path.join(run, d, f)
    jvm, rust = plan.Backend.JVM, plan.Backend.RUST
    gaps = [
        Gap(run_a, 'e-unread', None, None, None, Missing.UNREAD_JOB, MissingRecord('e-unread', 'job.json')),
        Gap(run_a, 'a-map', a_id, ProcessName(jvm, '2'), None, Missing.NO_FILE, Status.TIMEOUT),
        Gap(run_a, 'a-map', a_id, ProcessName(jvm, '01'), None, Missing.REFUSED,
            NotConfirmed(path(run_a, 'a-map', 'jvm-01.tsv'), Unconfirmed.NAME)),
        Gap(run_a, 'a-map', a_id, ProcessName(rust, '1'), None, Missing.REFUSED,
            NotConfirmed(path(run_a, 'a-map', 'rust-1.tsv'), Unconfirmed.BACKEND)),
        Gap(run_a, 'a-map', a_id, ProcessName(jvm, '3'), names[1], Missing.NO_ACCEPTED_ROUND),
        Gap(run_a, 'c-twin', twin['id'], None, None, Missing.DUPLICATE_JOB),
        Gap(run_a, 'd-twin', twin['id'], None, None, Missing.DUPLICATE_JOB),
        Gap(run_a, 'f-undigested', undigested['id'], None, None, Missing.UNDIGESTED, Undigested('f-undigested', 1)),
        Gap(run_a, 'g-bindings', bindings['id'], ProcessName(jvm, '1'), None, Missing.NO_FILE, Unconfirmed.CHECK_FAILED),
        Gap(run_a, 'h-capacity', capacity['id'], ProcessName(jvm, '1'), None, Missing.REFUSED,
            NotConfirmed(path(run_a, 'h-capacity', 'jvm-1.tsv'), Unconfirmed.UNPLANNED)),
        Gap(run_a, 'i-interrupted', interrupted['id'], ProcessName(jvm, '1'), None, Missing.NO_FILE, None),
        Gap(run_a, 'j-none', none['id'], None, None, Missing.NO_PROCESS),
        Gap(run_a, 'k-stopped', stopped['id'], ProcessName(jvm, '1'), None, Missing.NO_FILE, Unconfirmed.CHECK_FAILED),
    ]
    assert got.gaps == [(g, Standing.OPEN) for g in gaps], got.gaps
    # an absent record keeps the FileNotFoundError its one open raised, and no frame of the analysis
    absent = got.gaps[0][0].cause
    assert type(absent.__cause__) is FileNotFoundError and absent.__cause__.filename == os.path.join(run_a, 'e-unread', 'job.json'), \
        repr(absent.__cause__)
    assert absent.__traceback__ is None and absent.__cause__.__traceback__ is None, absent
    assert got.gaps[7][0].cause.__traceback__ is None, 'a kept cause holds no frame of the analysis'
    # a job directory that cannot be listed is that job's gap, its OSError kept, and its job.json is never read
    denied = PermissionError(13, 'denied')

    def denying_scandir(path='.'):
        if os.fspath(path) == os.path.join(run_a, 'b-indicative'):
            raise denied
        return real_scandir(path)
    try:
        os.scandir = denying_scandir
        unlisted = decided([run_a])
    finally:
        os.scandir = real_scandir
    assert unlisted.gaps[:2] == [(Gap(run_a, 'b-indicative', None, None, None, Missing.UNREAD_JOB,
                                      UnlistableJob('b-indicative')), Standing.OPEN), (gaps[0], Standing.OPEN)], unlisted.gaps
    assert unlisted.gaps[0][0].cause.__cause__ is denied and [g for g, _ in unlisted.gaps[2:]] == gaps[1:], unlisted.gaps

    # one row per case of each confirmed process, in order, each with its typed reason when it has no price (None when it
    # has one) and whether it converged; a process whose job's cases file holds no digests has none
    rows = [dict(zip(DECISIONS, r)) for r in got.rows]
    no_round, converged, unconverged = Unpriced.NO_ACCEPTED_ROUND, Convergence.CONVERGED, Convergence.UNCONVERGED
    assert [(r['run directory'], r['job'], r['process'], r['case'], r['unpriced'], r['converged']) for r in rows] == [
        (run_a, a_id, 'jvm-1', names[0], None, converged), (run_a, a_id, 'jvm-1', names[1], None, converged),
        (run_a, a_id, 'jvm-1', names[2], None, converged),
        (run_a, a_id, 'jvm-3', names[0], None, converged), (run_a, a_id, 'jvm-3', names[1], no_round, unconverged),
        (run_a, a_id, 'jvm-3', names[2], None, converged),
        (run_a, loose['id'], 'jvm-1', names[0], None, converged),
        (run_a, loose['id'], 'jvm-1', names[1], no_round, unconverged),
        (run_a, loose['id'], 'jvm-1', names[2], None, converged),
        (run_b, a_id, 'jvm-1', names[0], None, converged), (run_b, a_id, 'jvm-1', names[1], None, converged),
        (run_b, a_id, 'jvm-1', names[2], None, unconverged)], rows
    # no job of these runs records its run: they are local, and no row names a run, attempt or commit
    assert {(r['hosting'], r['run'], r['attempt'], r['commit']) for r in rows} == {(Hosting.LOCAL, None, None, None)}, rows
    assert {(r['backend'], r['heap'], r['libc'], r['cpu'], r['group'], r['charge'], r['rounds']) for r in rows} == {
        (jvm, 4, 'glibc 2.39', 'model', 'map', 6000, 20)}, rows
    assert [r['pricing'] for r in rows] == [plan.Pricing.REQUIRED] * 6 + [plan.Pricing.INDICATIVE] * 3 + \
        [plan.Pricing.REQUIRED] * 3, rows
    # the reading as the analysis gives it, unrounded: ratios.py's measurement of the same file, read again here
    anchor, measured, _, _ = ratios.measured(ratios.load(path(run_a, 'a-map', 'jvm-1.tsv')))
    first = measured['2']
    gas = first['ratio'] * anchor
    assert gas != round(gas, 2) and rows[0]['gas'] == gas and rows[0]['gas/charge'] == gas / 6000, (gas, rows[0])
    assert (rows[0]['interval'], rows[0]['cross'], rows[0]['accepted']) == (first['half'], first['cross'], 20), rows[0]
    assert [rows[0][f'condition {c.value}'] for c in ratios.Condition] == [Verdict.PASS] * len(ratios.Condition), rows[0]
    unpriced = rows[4]
    assert [unpriced[k] for k in ('gas', 'gas/charge', 'interval', 'cross', 'accepted')] == [None] * 4 + [0], unpriced
    assert [unpriced[f'rejected {r.value}'] for r in ratios.Rejection] == [0, 0, 20, 0], unpriced
    assert (unpriced['baseline share'], unpriced['probe share'], unpriced['collection share']) == (1.0, 0.0, 0.0), unpriced
    assert [c for c in ratios.Condition if unpriced[f'condition {c.value}'] == Verdict.FAIL] == [
        ratios.Condition.NO_ACCEPTED, ratios.Condition.BASELINE], unpriced
    # priced and unconverged: its baselines disagree in 2 of its 20 rounds and its thread migrates in 3, so 15 rounds
    # price it, its probe share is 3/20 and its baseline share 2/20, and that share alone fails
    late = rows[11]
    assert (late['gas'], late['gas/charge'], late['interval'], late['cross'], late['accepted']) == (6000.0, 1.0, 0.0, 0.0, 15), \
        late
    assert [late[f'rejected {r.value}'] for r in ratios.Rejection] == [3, 0, 2, 0], late
    assert (late['baseline share'], late['probe share'], late['collection share']) == (0.1, 0.15, 0.0), late
    assert [c for c in ratios.Condition if late[f'condition {c.value}'] == Verdict.FAIL] == [ratios.Condition.BASELINE], late

    # each case's identity, from its digests and adjustment; run b gives the third case another baseline and the
    # reference other data, so each of those names has two identities, each listed with the runs and jobs that hold it
    def digest_of(program, baseline, data, adjust):
        return hashlib.sha256((''.join(hashlib.sha256(x.encode()).hexdigest() + '\t' for x in (program, baseline, data))
                               + str(adjust)).encode()).hexdigest()
    same, other, reference = digest_of('p', 'b', 'null', 0), digest_of('p', 'b2', 'null', 0), digest_of('p', 'b', 'r2', 0)
    assert [r['identity'] for r in rows] == [same] * 11 + [other], [r['identity'] for r in rows]
    def held(name, *holders):
        return [[name, h, run, job_id] for h, run, job_id in sorted(holders)]
    assert got.identities == held(names[2], (same, run_a, a_id), (same, run_a, loose['id']), (other, run_b, a_id)) + \
        held(shapes.REFERENCE.name, (same, run_a, a_id), (same, run_a, loose['id']), (reference, run_b, a_id)), got.identities
    assert names[2] < shapes.REFERENCE.name, names
    # only the jobs with rows hold identities: the twins' digested cases, never read, and the jobs without a confirmed
    # process, none
    assert {(run, job_id) for _, _, run, job_id in got.identities} == {(r['run directory'], r['job']) for r in rows}, got.identities
    # each job that holds an identity is its own row, so a job id holding ', ' and two ids read back apart, as do a job
    # id holding a tab and one holding a backslash and a t (each cell as rendered: `cell`); a name of one identity has none
    first_id, second_id = Identity('a' * 64), Identity('b' * 64)
    for holders, expected in ((['control, repeat'], ['control, repeat']), (['control', 'repeat'], ['control', 'repeat']),
                              (['tab\tbed'], ['tab\\tbed']), (['tab\\tbed'], ['tab\\\\tbed'])):
        held_seen = [('n', first_id, 'r', h) for h in holders] + [('n', second_id, 'r', 'x'), ('m', first_id, 'r', 'x')]
        written_rows = io.StringIO()
        for r in identity_rows(held_seen):
            line(row_cells(r), written_rows)
        back = list(csv.reader(io.StringIO(written_rows.getvalue()), delimiter='\t'))
        assert back == [['n', 'a' * 64, 'r', h] for h in expected] + [['n', 'b' * 64, 'r', 'x']], back
    assert got.excluded == [[run_a, 'suite-bindings', 'let: one binding', shapes.Unmeasurable.NONPOSITIVE_NET]], got.excluded

    # an excuse names one gap, by its run (resolved from any path to it), job, process, case and why; every open gap
    # excused, the command exits 0, and an excuse that names no gap is refused
    via = os.path.join(root, 'run-a', '..', 'run-a')

    def excused(scope, *fields):
        return excuse(scope, list(fields))
    excuses = [excused(Scope.JOB, via, 'e-unread', 'unread-job'), excused(Scope.PROCESS, via, a_id, 'jvm-2', 'no-file'),
               excused(Scope.PROCESS, via, a_id, 'jvm-01', 'refused'), excused(Scope.PROCESS, via, a_id, 'rust-1', 'refused'),
               excused(Scope.CASE, via, a_id, 'jvm-3', names[1]), excused(Scope.JOB, via, twin['id'], 'duplicate-job'),
               excused(Scope.JOB, via, undigested['id'], 'undigested'),
               excused(Scope.PROCESS, via, bindings['id'], 'jvm-1', 'no-file'),
               excused(Scope.PROCESS, via, capacity['id'], 'jvm-1', 'refused'),
               excused(Scope.PROCESS, via, interrupted['id'], 'jvm-1', 'no-file'),
               excused(Scope.JOB, via, none['id'], 'no-process'), excused(Scope.PROCESS, via, stopped['id'], 'jvm-1', 'no-file')]
    # an excuse as parsed names its run as given; resolved, as `decided` resolves it, by its directory
    assert excuses[4] == Excuse(via, a_id, ProcessName(jvm, '3'), names[1], Missing.NO_ACCEPTED_ROUND), excuses[4]
    assert resolved_excuse(excuses[4]) == Excuse(run_a, a_id, ProcessName(jvm, '3'), names[1], Missing.NO_ACCEPTED_ROUND)
    assert decided([run_a, run_b], excuses).gaps == [(g, Standing.EXCUSED) for g in gaps]
    # one excuse covers both twins, which share their id
    assert [s for _, s in decided([run_a, run_b], excuses[:5]).gaps] == [Standing.EXCUSED] * 5 + [Standing.OPEN] * 8
    stray = excused(Scope.PROCESS, via, a_id, 'jvm-2', 'refused')
    try:
        decided([run_a, run_b], excuses + [stray])
    except UnusedExcuses as error:
        assert error == UnusedExcuses((resolved_excuse(stray),)), error
    else:
        raise AssertionError('an excuse that names no gap must be refused')

    # the tables as written: each header once, every cell read back by a csv reader as rendered, the gas unrounded and a
    # value a row does not have an empty cell; 1 while a gap is open, 0 once each is excused
    out = os.path.join(root, 'out')
    with contextlib.redirect_stdout(io.StringIO()) as printed:
        assert decisions(out, [run_a, run_b]) == 1
    assert sorted(os.listdir(out)) == ['decisions.tsv', 'excluded.tsv', 'gaps.tsv', 'identities.tsv'], os.listdir(out)

    def table_of(name):
        with open(os.path.join(out, name), encoding='utf-8', newline='') as f:
            return list(csv.reader(f, delimiter='\t'))
    written = table_of('decisions.tsv')
    assert len(set(written[0])) == len(written[0]) == len(DECISIONS) and tuple(written[0]) == DECISIONS, written[0]
    assert written[1:] == [[cell(x) for x in row_cells(r)] for r in got.rows], written[1:]
    assert float(written[1][DECISIONS.index('gas')]) == gas and written[1][DECISIONS.index('gas')] == repr(gas), written[1]
    assert [written[5][DECISIONS.index(k)] for k in ('gas', 'gas/charge', 'unpriced', 'interval', 'cross')] == \
        ['', '', 'no-accepted-round', '', ''], written[5]
    assert [written[12][DECISIONS.index(k)] for k in ('unpriced', 'baseline share', 'probe share', 'converged')] == \
        ['', '0.1', '0.15', 'unconverged'], written[12]
    assert table_of('gaps.tsv') == [list(GAPS)] + [[cell(x) for x in gap_cells(g, s)] for g, s in got.gaps]
    assert table_of('gaps.tsv')[2] == [run_a, 'a-map', a_id, 'jvm-2', '', 'no-file', 'timeout', 'open'], table_of('gaps.tsv')[2]
    assert table_of('excluded.tsv') == [list(EXCLUSIONS), [run_a, 'suite-bindings', 'let: one binding', 'nonpositive-net']], \
        table_of('excluded.tsv')
    assert table_of('identities.tsv') == [list(IDENTITIES)] + got.identities, table_of('identities.tsv')
    assert printed.getvalue().splitlines()[:4] == ['decisions.tsv\t12', 'gaps.tsv\t13', 'excluded.tsv\t1',
                                                   'identities.tsv\t6'], printed.getvalue()
    assert printed.getvalue().splitlines()[4:] == ['\t'.join(cell(x) for x in gap_cells(g, Standing.OPEN)) for g in gaps], \
        printed.getvalue()
    with contextlib.redirect_stdout(io.StringIO()) as printed:
        assert decisions(os.path.join(root, 'excused'), [run_a, run_b], excuses) == 0
    assert printed.getvalue().splitlines() == ['decisions.tsv\t12', 'gaps.tsv\t13', 'excluded.tsv\t1', 'identities.tsv\t6'], \
        printed.getvalue()

    # cheapest first: the arguments' shape, then an existing output, refused before an excuse's run is resolved or any
    # run listed; then every run and every excuse resolved, and a run given twice refused, before any run is listed
    try:
        os.scandir = counted_scandir
        listed[:] = []
        for args in ([out, run_a], [out, '--excuse', 'job', os.path.join(root, 'absent'), a_id, 'unread-job', run_a]):
            try:
                decisions_main(args)
            except OutputExists as error:
                assert error == OutputExists(out) and listed == [], (error, listed)
            else:
                raise AssertionError('an existing output must be refused')
        try:
            decided([run_a], [excused(Scope.JOB, os.path.join(root, 'absent'), a_id, 'no-process')])
        except UnreadableRun as error:
            assert error == UnreadableRun(os.path.join(root, 'absent')) and type(error.__cause__) is FileNotFoundError and \
                listed == [], (error, listed)
        else:
            raise AssertionError('an excuse of no run must be refused')
        # an excuse of a run not given names no gap, and is refused before any run is listed or file read
        opened[:] = []
        builtins.open = counted_open
        try:
            decided([run_a], [excused(Scope.JOB, run_b, 'gas-123', 'unread-job')])
        except UnusedExcuses as error:
            assert error == UnusedExcuses((Excuse(run_b, 'gas-123', None, None, Missing.UNREAD_JOB),)) and listed == [] and \
                opened == [], (error, listed, opened)
        else:
            raise AssertionError('an excuse of a run not given names no gap')
        finally:
            builtins.open = real_open
        for given in ([''], [run_a]):
            try:
                decided(given, [excused(Scope.JOB, '', a_id, 'no-process')] if given == [run_a] else [])
            except UnreadableRun as error:
                assert error == UnreadableRun('') and type(error.__cause__) is FileNotFoundError and listed == [], \
                    (error, repr(error.__cause__), listed)
            else:
                raise AssertionError('an empty path is no run')
        os.symlink(run_a, os.path.join(root, 'link'))
        for again in (os.path.join(root, 'run-a', '.'), os.path.join(root, 'link')):
            try:
                decided([run_a, again])
            except DuplicateRun as error:
                assert error == DuplicateRun(again) and listed == [], (error, listed)
            else:
                raise AssertionError(f'{again} is run a again')
    finally:
        os.scandir = real_scandir
    # a job's directory given as a run, a directory of no job, and a run holding another run's job directory (by a
    # link) are refused from the runs' listings, before any job is read
    run_c = os.path.realpath(os.path.join(root, 'run-c'))
    os.makedirs(run_c)
    os.symlink(os.path.join(run_a, 'b-indicative'), os.path.join(run_c, 'gas-x'))
    for bad, refusal in ((os.path.join(run_b, 'a-map'), JobAsRun(os.path.join(run_b, 'a-map'))),
                         (os.path.join(root, 'link', 'e-unread'), EmptyRun(os.path.join(root, 'link', 'e-unread'))),
                         (run_c, ReusedJob(os.path.join(run_c, 'gas-x'), os.path.join(run_a, 'b-indicative')))):
        listed[:], opened[:] = [], []
        try:
            os.scandir, builtins.open = counted_scandir, counted_open
            decided([run_a, bad])
        except CampaignError as error:
            assert error == refusal and listed == [run_a, os.path.realpath(bad)] and opened == [], (error, listed, opened)
        else:
            raise AssertionError(f'{bad} is no run directory of its own')
        finally:
            os.scandir, builtins.open = real_scandir, real_open
    # a process file two jobs hold (here two runs', by a hard link) is refused from the jobs' listings, before any record
    # is read
    run_f = os.path.realpath(os.path.join(root, 'run-f'))
    reused = os.path.join(write(os.path.join(run_f, 'gas-y'), spec=dict(suite, id='012-measure-jvm-suite-map-bound-h4-j8'),
                                statuses=ok + (('jvm-1', 0),)), 'jvm-1.tsv')
    os.remove(reused)
    os.link(os.path.join(run_a, 'a-map', 'jvm-1.tsv'), reused)
    listed[:], opened[:] = [], []
    try:
        os.scandir, builtins.open = counted_scandir, counted_open
        decided([run_a, run_f])
    except ReusedProcess as error:
        assert error == ReusedProcess(reused, os.path.join(run_a, 'a-map', 'jvm-1.tsv')), error
        assert listed == [run_a, run_f] + [os.path.join(run_a, d) for d in dirs] + [os.path.join(run_f, 'gas-y')], listed
        assert opened == [], opened
    else:
        raise AssertionError('one process file counts once')
    finally:
        os.scandir, builtins.open = real_scandir, real_open
    # so is one that a job whose job.json cannot be read holds: its listing is checked all the same
    run_g = os.path.realpath(os.path.join(root, 'run-g'))
    os.makedirs(os.path.join(run_g, 'source'))
    os.link(os.path.join(run_a, 'a-map', 'jvm-1.tsv'), os.path.join(run_g, 'source', 'jvm-1.tsv'))
    try:
        decided([run_g, run_f])
    except ReusedProcess as error:
        assert error == ReusedProcess(reused, os.path.join(run_g, 'source', 'jvm-1.tsv')), error
    else:
        raise AssertionError('an unread job\'s process file counts too')
    # a job whose job.json records another's id is that job's twin, even when the rest of its job.json is malformed
    # (here its shape): both are duplicates, the malformed one's refusal kept, and neither is read past its job.json
    run_h = os.path.realpath(os.path.join(root, 'run-h'))
    twin_id = '013-measure-jvm-suite-map-bound-h4-j9'
    mapped(os.path.join(run_h, 'p'), dict(suite, id=twin_id), {'jvm-1.tsv': priced}, ok + (('jvm-1', 0),))
    os.makedirs(os.path.join(run_h, 'q'))
    with open(os.path.join(run_h, 'q', 'job.json'), 'w', encoding='utf-8') as f:
        f.write(json.dumps(dict(suite, id=twin_id, shape='suite:typo')))
    opened[:] = []
    try:
        builtins.open = counted_open
        twins = decided([run_h])
    finally:
        builtins.open = real_open
    assert twins.rows == [] and twins.gaps == [
        (Gap(run_h, 'q', twin_id, None, None, Missing.DUPLICATE_JOB, MalformedRecord('q', 'job.json', 1)), Standing.OPEN),
        (Gap(run_h, 'p', twin_id, None, None, Missing.DUPLICATE_JOB), Standing.OPEN)], twins.gaps
    kept = twins.gaps[0][0].cause.__cause__
    assert kept == shapes.Malformed('suite:typo') and type(kept.__cause__) is ValueError, (repr(kept), repr(kept.__cause__))
    assert sorted(opened) == [os.path.join(run_h, 'p', 'job.json'), os.path.join(run_h, 'q', 'job.json')], opened
    # a job's directory named job.json is a job's directory like any other (here one that records nothing)
    run_d = os.path.realpath(os.path.join(root, 'run-d'))
    os.makedirs(os.path.join(run_d, 'job.json'))
    assert decided([run_d]).gaps == [(Gap(run_d, 'job.json', None, None, None, Missing.UNREAD_JOB,
                                          MissingRecord('job.json', 'job.json')), Standing.OPEN)], decided([run_d]).gaps
    # an unread job is excused by its directory, which no other job of its run has, though another unread job records
    # that name as its id
    run_e = os.path.realpath(os.path.join(root, 'run-e'))
    os.makedirs(os.path.join(run_e, 'left'))
    os.remove(os.path.join(write(os.path.join(run_e, 'right'), spec=dict(suite, id='left'), statuses=ok), 'status.tsv'))
    unread = [Gap(run_e, 'left', None, None, None, Missing.UNREAD_JOB, MissingRecord('left', 'job.json')),
              Gap(run_e, 'right', 'left', None, None, Missing.UNREAD_JOB, MissingRecord('right', 'status.tsv'))]
    for directory, standings in (('left', [Standing.EXCUSED, Standing.OPEN]), ('right', [Standing.OPEN, Standing.EXCUSED])):
        assert decided([run_e], [excused(Scope.JOB, run_e, directory, 'unread-job')]).gaps == list(zip(unread, standings)), \
            directory
    # a path that is no directory is refused, its OSError kept, before any run is listed; so is an output that cannot be
    # made, a missing directory under a file, before any run is listed or file read
    try:
        os.scandir, builtins.open = counted_scandir, counted_open
        for bad, cause in ((os.path.join(run_a, 'done'), NotADirectoryError), (os.path.join(root, 'absent'), FileNotFoundError)):
            listed[:] = []
            try:
                decided([run_a, bad])
            except UnreadableRun as error:
                assert error == UnreadableRun(bad) and type(error.__cause__) is cause and listed == [], \
                    (error, repr(error.__cause__), listed)
            else:
                raise AssertionError(f'{bad} is no run directory')
        under_file = os.path.join(run_a, 'done', 'out', 'deeper')
        listed[:], opened[:] = [], []
        try:
            decisions(under_file, [run_b])
        except UnwritableOutput as error:
            assert error == UnwritableOutput(under_file) and type(error.__cause__) is NotADirectoryError and \
                error.__cause__.filename == os.path.join(run_a, 'done') and listed == [] and opened == [], \
                (repr(error.__cause__), listed, opened)
        else:
            raise AssertionError('an output under a file must be refused')
    finally:
        os.scandir, builtins.open = real_scandir, real_open
    # so is one whose path as given passes through a file, though it normalises to none (`done/../prices`), before any run
    # is resolved
    through = os.path.join(run_a, 'done', '..', 'prices')
    try:
        decisions(through, [os.path.join(root, 'absent')])
    except UnwritableOutput as error:
        assert error == UnwritableOutput(through) and type(error.__cause__) is NotADirectoryError and \
            error.__cause__.filename == os.path.join(run_a, 'done'), repr(error.__cause__)
    else:
        raise AssertionError('an output through a file must be refused')
    # and one that passes through a file after a directory it would make and leave (`new/../done/../prices`)
    beyond = os.path.join(root, 'new', '..', 'run-a', 'done', '..', 'prices')
    try:
        decisions(beyond, [os.path.join(root, 'absent')])
    except UnwritableOutput as error:
        assert error == UnwritableOutput(beyond) and type(error.__cause__) is NotADirectoryError and \
            error.__cause__.filename == os.path.join(run_a, 'done'), repr(error.__cause__)
    else:
        raise AssertionError('an output through a file must be refused, wherever the file is')
    assert not os.path.lexists(os.path.join(root, 'new')) and not os.path.lexists(os.path.join(run_a, 'prices'))
    # so is one that makes a directory only to leave it (`new/../old/.`), when what it resolves to exists: an earlier
    # table there is kept, and no run is read
    earlier = os.path.join(root, 'earlier')
    with contextlib.redirect_stdout(io.StringIO()):
        assert decisions(earlier, [run_b]) == 0
    kept = {name: open(os.path.join(earlier, name), 'rb').read() for name in sorted(os.listdir(earlier))}
    assert sorted(kept) == ['decisions.tsv', 'excluded.tsv', 'gaps.tsv', 'identities.tsv'], kept
    back = os.path.join(root, 'new', '..', 'earlier', '.')
    try:
        decisions(back, [os.path.join(root, 'absent')])
    except OutputExists as error:
        assert error == OutputExists(back), error
    else:
        raise AssertionError('an output that resolves to an existing directory must be refused')
    assert {name: open(os.path.join(earlier, name), 'rb').read() for name in sorted(os.listdir(earlier))} == kept
    assert not os.path.lexists(os.path.join(root, 'new'))
    # an output inside a run given, at any depth, is refused before any run is listed: the run's next reading would take
    # it for a job
    listed[:], opened[:] = [], []
    os.scandir, builtins.open = counted_scandir, counted_open
    try:
        for inside in (os.path.join(run_b, 'table'), os.path.join(run_b, 'b-indicative', 'deeper', 'table')):
            try:
                decisions(inside, [run_a, run_b])
            except OutputInRun as error:
                assert error == OutputInRun(inside, run_b) and listed == [] and opened == [], (error, listed, opened)
            else:
                raise AssertionError(f'{inside} is inside run b')
    finally:
        os.scandir, builtins.open = real_scandir, real_open
    assert not os.path.lexists(os.path.join(run_b, 'table')) and not os.path.lexists(os.path.join(run_b, 'b-indicative', 'deeper'))
    # so is one inside a job directory a run holds through a link (run c's gas-x is run a's b-indicative), at any depth,
    # once the run is listed and before any job directory is: its tables would be written among that job's records
    for inside in (os.path.join(run_c, 'gas-x', 'table'), os.path.join(run_c, 'gas-x', 'deeper', 'table')):
        listed[:], opened[:] = [], []
        os.scandir, builtins.open = counted_scandir, counted_open
        try:
            decisions(inside, [run_c])
        except OutputInJob as error:
            resolved = os.path.join(run_a, 'b-indicative', *os.path.relpath(inside, os.path.join(run_c, 'gas-x')).split(os.sep))
            assert error == OutputInJob(resolved, os.path.join(run_c, 'gas-x')) and listed == [run_c] and opened == [], \
                (error, listed, opened)
        else:
            raise AssertionError(f'{inside} is inside run a\'s job b-indicative')
        finally:
            os.scandir, builtins.open = real_scandir, real_open
    assert not os.path.lexists(os.path.join(run_a, 'b-indicative', 'table')) and \
        not os.path.lexists(os.path.join(run_a, 'b-indicative', 'deeper'))
    # and one inside a run reached by a path no link resolves, as through a bind mount (here `twin`, whose status is run
    # b's): matched by device and inode, before any run is listed
    twin = os.path.join(root, 'twin')
    os.mkdir(twin)
    real_stat = os.stat

    def bound_stat(path, *args, **kwargs):
        return real_stat(run_b if os.fspath(path) == twin else path, *args, **kwargs)
    listed[:], opened[:] = [], []
    os.scandir, builtins.open, os.stat = counted_scandir, counted_open, bound_stat
    try:
        decisions(os.path.join(twin, 'table'), [run_a, run_b])
    except OutputInRun as error:
        assert error == OutputInRun(os.path.join(twin, 'table'), run_b) and listed == [] and opened == [], \
            (error, listed, opened)
    else:
        raise AssertionError('twin is run b, mounted again')
    finally:
        os.scandir, builtins.open, os.stat = real_scandir, real_open, real_stat
    assert not os.path.lexists(os.path.join(twin, 'table'))
    # a trailing `/` or `/.` asks for a directory, so a file there is passed through, not an existing output
    for trailing in (os.path.join(run_a, 'done', ''), os.path.join(run_a, 'done', '.')):
        try:
            decisions(trailing, [os.path.join(root, 'absent')])
        except UnwritableOutput as error:
            assert error == UnwritableOutput(trailing) and type(error.__cause__) is NotADirectoryError and \
                error.__cause__.filename == os.path.join(run_a, 'done'), (error, repr(error.__cause__))
        else:
            raise AssertionError(f'{trailing} passes through a file')
    # a directory it cannot search is not passed through, even to leave it (`sealed/../x`), as the filesystem would not
    sealed = os.path.join(root, 'sealed')
    os.mkdir(sealed, 0o600)
    try:
        searchable = os.access(sealed, os.X_OK)  # true only for a superuser, who searches any directory
        try:
            decisions(os.path.join(sealed, '..', 'unsealed'), [os.path.join(root, 'absent')])
        except UnwritableOutput as error:
            assert not searchable and error == UnwritableOutput(os.path.join(sealed, '..', 'unsealed')) and \
                type(error.__cause__) is PermissionError, (error, repr(error.__cause__))
        except UnreadableRun as error:
            assert searchable and error == UnreadableRun(os.path.join(root, 'absent')), error
        else:
            raise AssertionError('a run that is absent is refused')
    finally:
        os.chmod(sealed, 0o700)
    assert not os.path.lexists(os.path.join(root, 'unsealed'))
    # a file or a dangling link at the output exists too
    os.symlink(os.path.join(root, 'nowhere'), os.path.join(root, 'dangling'))
    for there in (os.path.join(run_a, 'done'), os.path.join(root, 'dangling')):
        try:
            decisions(there, [os.path.join(root, 'absent')])
        except OutputExists as error:
            assert error == OutputExists(there), error
        else:
            raise AssertionError(f'{there} exists')
    # `..` after a link is its target's parent, as the filesystem traverses it
    os.makedirs(os.path.join(root, 'scratch', 'inner'))
    os.symlink(os.path.join(root, 'scratch', 'inner'), os.path.join(root, 'into'))
    with contextlib.redirect_stdout(io.StringIO()):
        assert decisions(os.path.join(root, 'into', '..', 'made'), [run_b]) == 0
    assert sorted(os.listdir(os.path.join(root, 'scratch', 'made'))) == sorted(kept) and \
        not os.path.lexists(os.path.join(root, 'made'))
    # a relative output is walked from the working directory
    with contextlib.chdir(root), contextlib.redirect_stdout(io.StringIO()):
        assert decisions(os.path.join('relative', 'out'), [run_b]) == 0
        try:
            decisions(os.path.join('fresh', '..', 'earlier'), [os.path.join(root, 'absent')])
        except OutputExists as error:
            assert error == OutputExists(os.path.join('fresh', '..', 'earlier')), error
        else:
            raise AssertionError('a relative output that resolves to an existing directory must be refused')
    assert sorted(os.listdir(os.path.join(root, 'relative', 'out'))) == sorted(kept)
    # one that resolves to a fresh directory is made there alone
    with contextlib.redirect_stdout(io.StringIO()):
        assert decisions(os.path.join(root, 'new', '..', 'later'), [run_b]) == 0
    assert sorted(os.listdir(os.path.join(root, 'later'))) == sorted(kept) and not os.path.lexists(os.path.join(root, 'new'))
    # an output whose ancestors are missing directories is made, with them
    with contextlib.redirect_stdout(io.StringIO()):
        assert decisions(os.path.join(root, 'made', 'deeper', 'out'), [run_b]) == 0
    assert sorted(os.listdir(os.path.join(root, 'made', 'deeper', 'out'))) == \
        ['decisions.tsv', 'excluded.tsv', 'gaps.tsv', 'identities.tsv']

    # the arguments, typed, reading nothing: an output, excuses of each scope, runs; a scope, process or why that is none
    # refused, each parse's ValueError kept, and a shape that is no command's none (usage, exit 2)
    assert decisions_arguments(['o', '--excuse', 'process', via, a_id, 'jvm-2', 'no-file', run_a, run_b]) == (
        'o', [run_a, run_b], [Excuse(via, a_id, ProcessName(jvm, '2'), None, Missing.NO_FILE)])
    assert decisions_arguments(['o', '--excuse', 'job', via, 'e-unread', 'unread-job', '--excuse', 'case', via, a_id,
                                'jvm-3', names[1], run_a]) == ('o', [run_a], excuses[:1] + excuses[4:5])
    assert decisions_arguments(['o', '--excuse', 'job', os.path.join(root, 'absent'), a_id, 'no-process', run_a]) == (
        'o', [run_a], [Excuse(os.path.join(root, 'absent'), a_id, None, None, Missing.NO_PROCESS)])
    for args, fields, cause in [(['--excuse', 'stage', via], ('stage',), ValueError),
                                (['--excuse'], (), None),
                                (['--excuse', 'job', via, a_id, 'gone', run_a], ('job', via, a_id, 'gone'), ValueError),
                                (['--excuse', 'process', via, a_id, 'jvm-x', 'no-file', run_a],
                                 ('process', via, a_id, 'jvm-x', 'no-file'), None),
                                (['--excuse', 'case', via, a_id], ('case', via, a_id), None),
                                # a why that no gap of the excuse's scope has
                                (['--excuse', 'job', via, a_id, 'no-file', run_a], ('job', via, a_id, 'no-file'), None),
                                (['--excuse', 'process', via, a_id, 'jvm-1', 'unread-job', run_a],
                                 ('process', via, a_id, 'jvm-1', 'unread-job'), None)]:
        try:
            decisions_arguments(['o'] + args)
        except MalformedExcuse as error:
            assert error == MalformedExcuse(fields) and (cause is None) == (error.__cause__ is None) and \
                (cause is None or type(error.__cause__) is cause), (args, error, repr(error.__cause__))
        else:
            raise AssertionError(f'{args} names no excuse')
    assert decisions_arguments(['o']) is None and decisions_arguments(['o', '--excuse', 'job', via, a_id, 'no-process']) is None
    assert set(SCOPE_OF) == set(Missing), SCOPE_OF
    # an excuse no gap can match is refused by the command before anything is listed or read
    listed[:], opened[:] = [], []
    try:
        os.scandir, builtins.open = counted_scandir, counted_open
        decisions_main([os.path.join(root, 'fresh'), '--excuse', 'job', run_a, a_id, 'no-file', run_a])
    except MalformedExcuse as error:
        assert error == MalformedExcuse(('job', run_a, a_id, 'no-file')) and listed == [] and opened == [], (error, listed, opened)
    else:
        raise AssertionError('a job excuse of a process gap names no gap')
    finally:
        os.scandir, builtins.open = real_scandir, real_open
    assert not os.path.lexists(os.path.join(root, 'fresh'))
    with contextlib.redirect_stderr(io.StringIO()) as usage:
        assert decisions_main(['o']) == 2
    assert usage.getvalue() == __doc__.split('usage: ')[1], usage.getvalue()

    # hosted runs: each job's directory holds its run's record (run.tsv) and plan (plan.json), as the workflow writes them
    import shutil
    commit = '0123456789abcdef0123456789abcdef01234567'
    campaign = dict(suites=[dict(backends=['jvm'], suites=['map-bound'], jobs=3, processes=1, rounds=20, heap=4)])
    plan_text, single_text = json.dumps(campaign), json.dumps(dict(suites=[dict(campaign['suites'][0], jobs=1)]))
    planned, single = plan.matrix(json.loads(plan_text)), plan.matrix(json.loads(single_text))
    assert [p['id'] for p in planned] == [f'00{k}-measure-jvm-suite-map-bound-h4-j{k}' for k in (1, 2, 3)], planned
    assert [p['id'] for p in single] == [planned[0]['id']], single

    def recorded_run(run_id, attempt, at=commit):
        return f'run\tattempt\tcommit\n{run_id}\t{attempt}\t{at}\n'

    def hosted(run_dir, run_id, entries, text=plan_text, built=f'commit {commit}\n'):
        """A hosted run's job directories, as `gh run download` leaves them: one `gas-<id>` per (planned entry, attempt),
        each job's job.json its entry, its environment.txt opening with its bundle's commit (`built`), as job.sh's."""
        for entry, attempt in entries:
            mapped(os.path.join(run_dir, f"gas-{entry['id']}"), entry,
                   {'jvm-1.tsv': priced, 'run.tsv': recorded_run(run_id, attempt), 'plan.json': text,
                    'environment.txt': built + 'job x cpu=0\n'}, ok + (('jvm-1', 0),))
        return os.path.realpath(run_dir)
    # run 101 ran its plan's first two jobs, the second in a re-run's attempt, and uploaded nothing for its third; run 202
    # ran a one-job plan; run 303 holds a job whose record differs from its planned entry (its heap) and one its plan
    # never planned, so neither is read past its job.json
    h1 = hosted(os.path.join(root, 'hosted-1'), 101, [(planned[0], 1), (planned[1], 2)])
    h2 = hosted(os.path.join(root, 'hosted-2'), 202, [(single[0], 1)], single_text)
    h3 = os.path.realpath(os.path.join(root, 'hosted-3'))
    stray_id = '009-measure-jvm-suite-map-bound-h4-j9'
    for name, entry in (('gas-a', dict(single[0], heap=8)), ('gas-b', dict(single[0], id=stray_id))):
        write(os.path.join(h3, name), spec=entry, extra={'run.tsv': recorded_run(303, 1), 'plan.json': single_text})
    listed[:], opened[:] = [], []
    try:
        os.scandir, builtins.open = counted_scandir, counted_open
        got = decided([h1, h2, h3])
    finally:
        os.scandir, builtins.open = real_scandir, real_open
    jobs_of = {h1: [f"gas-{p['id']}" for p in planned[:2]], h2: [f"gas-{single[0]['id']}"], h3: ['gas-a', 'gas-b']}
    assert listed == [h1, h2, h3] + [os.path.join(r, d) for r in (h1, h2, h3) for d in jobs_of[r]], listed
    provenance_reads = [os.path.join(r, d, f) for r in (h1, h2, h3) for d in jobs_of[r] for f in ('run.tsv', 'plan.json')]
    # each job's run.tsv and plan.json once, then its job.json once, and only then a confirmed job's other records
    specs_read = [os.path.join(r, d, 'job.json') for r in (h1, h2, h3) for d in jobs_of[r]]
    job_reads = specs_read + [os.path.join(r, d, f) for r in (h1, h2) for d in jobs_of[r] for f in checked[1:] + ('jvm-1.tsv',)]
    assert Counter(opened) == Counter(provenance_reads + job_reads), sorted((Counter(opened) - Counter(provenance_reads)).items())
    assert set(opened[:len(provenance_reads)]) == set(provenance_reads), opened
    # every run's job.json, read or refused, before any other job record of any run
    assert len(specs_read) == 5 and set(opened[len(provenance_reads):len(provenance_reads) + 5]) == set(specs_read), opened
    hosted_rows = [dict(zip(DECISIONS, r)) for r in got.rows]
    assert [(r['run directory'], r['hosting'], r['run'], r['attempt'], r['commit'], r['job'], r['case']) for r in hosted_rows] == [
        (run, Hosting.HOSTED, run_id, attempt, commit, entry['id'], name)
        for run, run_id, entry, attempt in ((h1, 101, planned[0], 1), (h1, 101, planned[1], 2), (h2, 202, single[0], 1))
        for name in names], hosted_rows
    assert got.gaps == [(Gap(h1, None, planned[2]['id'], None, None, Missing.NO_JOB), Standing.OPEN),
                        (Gap(h3, 'gas-a', single[0]['id'], None, None, Missing.UNREAD_JOB, MalformedRecord('gas-a', 'job.json', 1)),
                         Standing.OPEN),
                        (Gap(h3, 'gas-b', stray_id, None, None, Missing.UNREAD_JOB, MalformedRecord('gas-b', 'job.json', 1)),
                         Standing.OPEN)], got.gaps
    assert got.gaps[1][0].cause.__cause__ is None and got.gaps[2][0].cause.__cause__ is None, got.gaps
    # a job the run's plan names but no job.json records is excused by its id, as a job's own gap, and only so
    no_job = excused(Scope.JOB, h1, planned[2]['id'], 'no-job')
    assert decided([h1], [no_job]).gaps == [(got.gaps[0][0], Standing.EXCUSED)]
    try:
        excused(Scope.PROCESS, h1, planned[2]['id'], 'jvm-1', 'no-job')
    except MalformedExcuse as error:
        assert error == MalformedExcuse(('process', h1, planned[2]['id'], 'jvm-1', 'no-job')) and error.__cause__ is None, error
    else:
        raise AssertionError('a planned job that no job.json records is no process\'s gap')
    # a hosted job whose bundle was built from another commit than its run's, or names none, is not read past its records;
    # a hosted run's exclusions are its plan's, so a planned shape no artifact holds still lists its exclusion
    h4 = hosted(os.path.join(root, 'hosted-4'), 404, [(planned[0], 1)], built='commit ' + 'f' * 40 + '\n')
    hosted(h4, 404, [(planned[1], 1)], built=f'uname\ncommit {commit}\n')  # its first line names none
    two_suites = json.dumps(dict(suites=[dict(campaign['suites'][0], suites=['map-bound', 'bindings'], jobs=1)]))
    both = plan.matrix(json.loads(two_suites))
    assert [p['id'] for p in both] == ['001-measure-jvm-suite-map-bound-h4-j1', '002-measure-jvm-suite-bindings-h4-j1'], both
    h5 = hosted(os.path.join(root, 'hosted-5'), 505, [(both[0], 1)], two_suites)
    os.remove(os.path.join(h4, f"gas-{planned[0]['id']}", 'status.tsv'))  # its commit is refused before it is missed
    listed[:], opened[:] = [], []
    os.scandir, builtins.open = counted_scandir, counted_open
    try:
        other = decided([h4, h5])
    finally:
        os.scandir, builtins.open = real_scandir, real_open
    # each of run 404's jobs' run record, then plan, then job.json, then environment.txt, and no record after it
    assert [f for f in opened if f.startswith(h4 + os.sep)] == [
        os.path.join(h4, f"gas-{p['id']}", f) for f in ('run.tsv', 'plan.json', 'job.json', 'environment.txt')
        for p in planned[:2]], opened
    assert len(other.rows) == len(names) and {r[0] for r in other.rows} == {h5}, other.rows
    assert other.gaps == [(Gap(h4, f"gas-{planned[0]['id']}", planned[0]['id'], None, None, Missing.UNREAD_JOB,
                               OtherCommit(f"gas-{planned[0]['id']}", 'f' * 40, commit)), Standing.OPEN),
                          (Gap(h4, f"gas-{planned[1]['id']}", planned[1]['id'], None, None, Missing.UNREAD_JOB,
                               OtherCommit(f"gas-{planned[1]['id']}", None, commit)), Standing.OPEN),
                          (Gap(h4, None, planned[2]['id'], None, None, Missing.NO_JOB), Standing.OPEN),
                          (Gap(h5, None, both[1]['id'], None, None, Missing.NO_JOB), Standing.OPEN)], other.gaps
    assert other.excluded == [[h5, 'suite-bindings', 'let: one binding', shapes.Unmeasurable.NONPOSITIVE_NET]], other.excluded
    # as written: a hosted row's run, attempt and commit, a local row's none
    out_h = os.path.join(root, 'out-hosted')
    with contextlib.redirect_stdout(io.StringIO()):
        assert decisions(out_h, [h1, run_b], [no_job]) == 0
    with open(os.path.join(out_h, 'decisions.tsv'), encoding='utf-8', newline='') as f:
        origins = [r[:5] for r in csv.reader(f, delimiter='\t')]
    assert origins == [list(DECISIONS[:5])] + [[h1, 'hosted', '101', a, commit] for a in ('1',) * 3 + ('2',) * 3] + \
        [[run_b, 'local', '', '', '']] * 3, origins

    # a run.tsv is one header and one row of a positive run id and attempt and a 40-digit lowercase commit, each line ended
    one = os.path.join(root, 'records', 'gas-1')
    os.makedirs(one)
    for text, expected in [(recorded_run(7, 1), RunRecord(7, 1, commit)), (recorded_run(70, 12), RunRecord(70, 12, commit)),
                           ('run\tattempt\n7\t1\t' + commit + '\n', 1), ('Run\tattempt\tcommit\n7\t1\t' + commit + '\n', 1),
                           (recorded_run(0, 1), 2), (recorded_run('07', 1), 2), (recorded_run(7, 0), 2),
                           (recorded_run(-7, 1), 2), (recorded_run('\u0667', 1), 2), (recorded_run(7, 1, commit.upper()), 2),
                           (recorded_run(7, 1, commit[:39]), 2), (recorded_run(7, 1, commit + '0'), 2),
                           (recorded_run(7, 1, commit + '\tx'), 2), (recorded_run(7, 1, commit + '\r'), 2),
                           ('run\tattempt\tcommit\n', 2), ('run\tattempt\tcommit\n7\t1\t' + commit, 2),
                           (recorded_run(7, 1) + '\n', 3), (recorded_run(7, 1) + recorded_run(7, 1).split('\n', 1)[1], 3),
                           ('run\tattempt\tcommit\r\n7\t1\t' + commit + '\r\n', 1)]:
        with open(os.path.join(one, 'run.tsv'), 'w', encoding='utf-8', newline='') as f:
            f.write(text)
        try:
            outcome = run_record(one)
        except MalformedRecord as error:
            outcome = error
        assert outcome == (expected if isinstance(expected, RunRecord) else MalformedRecord('gas-1', 'run.tsv', expected)), \
            (text, outcome)
    # bytes that are no UTF-8 are unreadable, the decoding error kept
    with open(os.path.join(one, 'run.tsv'), 'wb') as f:
        f.write(b'run\tattempt\tcommit\n7\t1\t\xff\n')
    try:
        run_record(one)
    except UnreadableRecord as error:
        assert error == UnreadableRecord('gas-1', 'run.tsv') and type(error.__cause__) is UnicodeDecodeError, repr(error.__cause__)
    else:
        raise AssertionError('a run.tsv of no UTF-8 is unreadable')

    # each refused from the runs' records before any job.json is read, its cause kept: a run some of whose jobs record their
    # run and some not; two of whose jobs record different runs or commits, or plans whose bytes differ; whose plan is
    # absent, no JSON or one plan.py refuses; whose run.tsv is malformed; and two run directories of one hosted run
    a_dir, b_dir = (f"gas-{p['id']}" for p in planned[:2])

    def variant(name, change):
        """A copy of hosted run 101 (new files, so no job directory or process file is held twice), changed."""
        path = os.path.realpath(os.path.join(root, name))
        shutil.copytree(h1, path)
        change(path)
        return path

    def put(path, job_dir, record, text):
        with open(os.path.join(path, job_dir, record), 'w', encoding='utf-8', newline='') as f:
            f.write(text)
    partly = variant('partly', lambda p: os.remove(os.path.join(p, b_dir, 'run.tsv')))
    other_run = variant('other-run', lambda p: put(p, b_dir, 'run.tsv', recorded_run(102, 1)))
    other_commit = variant('other-commit', lambda p: put(p, b_dir, 'run.tsv', recorded_run(101, 1, 'f' * 40)))
    other_plan = variant('other-plan', lambda p: put(p, b_dir, 'plan.json', plan_text + '\n'))
    no_plan = variant('no-plan', lambda p: [os.remove(os.path.join(p, d, 'plan.json')) for d in (a_dir, b_dir)])
    not_json = variant('not-json', lambda p: [put(p, d, 'plan.json', '{') for d in (a_dir, b_dir)])
    refused_plan = variant('refused-plan', lambda p: [put(p, d, 'plan.json', '{"suites": [{"bogus": 1}]}') for d in (a_dir, b_dir)])
    bad_record = variant('bad-record', lambda p: put(p, a_dir, 'run.tsv', recorded_run(101, 0)))
    again = variant('again', lambda p: None)

    def masked_record(p):
        """run 101's second job records run 102, and a third after it no run at all: the second's is refused, unread."""
        put(p, b_dir, 'run.tsv', recorded_run(102, 1))
        shutil.copytree(os.path.join(p, b_dir), os.path.join(p, 'gas-z'))
        put(p, 'gas-z', 'run.tsv', 'run')
    masked = variant('masked', masked_record)

    def reads(path, *records):
        return [os.path.join(path, d, r) for r in records for d in (a_dir, b_dir)]
    for runs_given, refusal, cause, records_read in [
            ([partly], PartlyHosted(partly, a_dir, b_dir), None, []),
            ([other_run], MixedRun(other_run, RunField.RUN, a_dir, b_dir), None, reads(other_run, 'run.tsv')),
            ([other_commit], MixedRun(other_commit, RunField.COMMIT, a_dir, b_dir), None, reads(other_commit, 'run.tsv')),
            ([other_plan], MixedPlan(other_plan, a_dir, b_dir), None, reads(other_plan, 'run.tsv', 'plan.json')),
            ([no_plan], UnreadablePlan(no_plan, a_dir), MissingRecord(a_dir, 'plan.json'),
             reads(no_plan, 'run.tsv') + [os.path.join(no_plan, a_dir, 'plan.json')]),
            ([not_json], UnreadablePlan(not_json, a_dir), json.JSONDecodeError, reads(not_json, 'run.tsv', 'plan.json')),
            ([refused_plan], UnreadablePlan(refused_plan, a_dir), plan.UnknownField(0, 'bogus'),
             reads(refused_plan, 'run.tsv', 'plan.json')),
            ([bad_record], UnreadableRunRecord(bad_record, a_dir), MalformedRecord(a_dir, 'run.tsv', 2),
             [os.path.join(bad_record, a_dir, 'run.tsv')]),
            ([masked], MixedRun(masked, RunField.RUN, a_dir, b_dir), None, reads(masked, 'run.tsv')),
            ([h1, again], RepeatedRun(101, h1, again), None, reads(h1, 'run.tsv', 'plan.json') + reads(again, 'run.tsv', 'plan.json')),
            # a later run with no plan is never read: the repeated run is refused first
            ([h1, again, no_plan], RepeatedRun(101, h1, again), None,
             reads(h1, 'run.tsv', 'plan.json') + reads(again, 'run.tsv', 'plan.json'))]:
        opened[:] = []
        try:
            builtins.open = counted_open
            decided(runs_given)
        except CampaignError as error:
            kept = error.__cause__
            assert error == refusal and (kept == cause if not isinstance(cause, type) else type(kept) is cause), \
                (error, repr(kept))
            assert Counter(opened) == Counter(records_read) and records_read[:1] == opened[:1], (refusal, opened)
        else:
            raise AssertionError(f'{refusal} must be refused')
        finally:
            builtins.open = real_open
    # a listed run.tsv or plan.json that cannot be opened (here, a search permission denied) is unreadable, never
    # missing: the refusal keeps the very OSError its one open raised
    unopened = variant('unopened', lambda p: None)
    for record, refusal in (('run.tsv', UnreadableRunRecord(unopened, a_dir)), ('plan.json', UnreadablePlan(unopened, a_dir))):
        denied = PermissionError(13, 'denied', os.path.join(unopened, a_dir, record))

        def denying_open(path, *args, **kwargs):
            if os.fspath(path) == denied.filename:
                raise denied
            return real_open(path, *args, **kwargs)
        try:
            builtins.open = denying_open
            decided([unopened])
        except CampaignError as error:
            assert error == refusal and error.__cause__ == UnreadableRecord(a_dir, record) and \
                error.__cause__.__cause__ is denied, (error, repr(error.__cause__), repr(error.__cause__.__cause__))
        else:
            raise AssertionError(f'a {record} that cannot be opened is unreadable')
        finally:
            builtins.open = real_open
    # and so is any record `read` or `read_bytes` cannot open, while an absent one is missing, its FileNotFoundError kept
    for reader in (read, read_bytes):
        denied = PermissionError(13, 'denied', os.path.join(h1, a_dir, 'job.json'))

        def denying_open(path, *args, **kwargs):
            if os.fspath(path) == denied.filename:
                raise denied
            return real_open(path, *args, **kwargs)
        try:
            builtins.open = denying_open
            reader(os.path.join(h1, a_dir), 'job.json')
        except UnreadableRecord as error:
            assert error == UnreadableRecord(a_dir, 'job.json') and error.__cause__ is denied, (error, repr(error.__cause__))
        else:
            raise AssertionError(f'{reader.__name__} of a job.json it cannot open is unreadable')
        finally:
            builtins.open = real_open
        try:
            reader(os.path.join(h1, a_dir), 'absent')
        except MissingRecord as error:
            assert error == MissingRecord(a_dir, 'absent') and type(error.__cause__) is FileNotFoundError and \
                error.__cause__.filename == os.path.join(h1, a_dir, 'absent'), (error, repr(error.__cause__))
        else:
            raise AssertionError(f'{reader.__name__} of an absent record is missing')
    # no plan.json is read for a local run, and a local run's jobs may be given with a hosted run's
    with contextlib.redirect_stdout(io.StringIO()):
        assert decisions(os.path.join(root, 'out-mixed'), [run_b, h2]) == 0

if __name__ == '__main__':
    if sys.argv[1:] == ['--selftest']:
        selftest()
        sys.exit()
    if sys.argv[1:2] == ['--confirm'] and len(sys.argv) == 3:
        sys.exit(confirm(sys.argv[2]))
    if sys.argv[1:2] == ['--decisions']:
        try:
            sys.exit(decisions_main(sys.argv[2:]))
        except CampaignError as error:
            print(f'refused: {error!r}', file=sys.stderr)
            sys.exit(2)
    admitted, args = ratios.admissions(sys.argv[1:])
    if not args:
        sys.exit('usage: campaign.py [--gross-1] [--gross-2] [--gross-3] <directory> [campaign.json] | --confirm <job> '
                 '| --selftest')
    try:
        main(args[0], args[1] if len(args) > 1 else None, admitted)
    except (CampaignError, ratios.AnalysisError, plan.PlanError) as error:
        sys.exit(f'refused: {error!r}')
