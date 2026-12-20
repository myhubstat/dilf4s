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

usage: campaign.py [--gross-1] [--gross-2] [--gross-3] <directory of job directories> [campaign.json]
       | campaign.py --confirm <job directory>
       | campaign.py --selftest
"""
import csv
import dataclasses
import enum
import glob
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
    path = os.path.join(job_dir, name)
    if not os.path.exists(path):
        raise MissingRecord(os.path.basename(job_dir), name)
    try:
        with open(path, encoding='utf-8') as f:
            return f.read()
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


def job(job_dir, planned=None):
    """A job directory's record; with a plan, its job.json must match its planned entry exactly."""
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
        mode, backend = plan.Mode(spec['mode']), plan.Backend(spec['backend'])
        heap, job_id, rounds, processes = int(spec['heap']), str(spec['id']), int(spec['rounds']), int(spec['processes'])
    except (KeyError, ValueError, TypeError, AttributeError, shapes.ShapeError) as error:
        raise MalformedRecord(name, 'job.json', 1) from error
    pinned = re.search(r' cpu=(\d+)', read(job_dir, 'environment.txt'))
    if not pinned:
        raise MalformedRecord(name, 'environment.txt', 2)
    return Job(job_dir, job_id, mode, backend, shape, heap, rounds, processes, pricing, read(job_dir, 'cpu-model').strip(),
               read(job_dir, 'libc').strip(), statuses(job_dir, backend), *steal(job_dir, f'cpu{pinned.group(1)}'))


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


ENGINES = {plan.Backend.JVM: ratios.Engine.JVM, plan.Backend.RUST: ratios.Engine.RUST}


@dataclass(frozen=True)
class Checked:
    """A case as its job's check vouched for it: its identity and adjustment from `cases.tsv`, its charge and outcome from
    the check."""
    case: shapes.Case
    adjust: int
    charge: int
    outcome: shapes.Outcome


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
    log, cases = f'{j.backend.value}-check.log', 'cases.tsv'
    if j.statuses.get(CHECK, (1, 0))[0] != 0 or not all(os.path.exists(os.path.join(j.path, r)) for r in (log, cases)):
        return None
    named = [case_line(line) for line in record_lines(j.path, cases)]
    rows = [line.split('\t') for line in record_lines(j.path, log)]
    outcomes = {o.value: o for o in shapes.Outcome}
    if None in named or len(rows) != len(named) or any(
            len(f) != 3 or f[0] != c.name or f[2] not in outcomes or not re.fullmatch(r'-?[0-9]{1,19}', f[1])
            for f, (c, _) in zip(rows, named)):
        return None
    return [Checked(c, adjust, int(f[1]), outcomes[f[2]]) for f, (c, adjust) in zip(rows, named)]


def reference_label(heap):
    """The configuration a JVM process at this heap names (GasRatios.Reference.Verified.label)."""
    return f'-Xms{heap}g -Xmx{heap}g -XX:+UseSerialGC -XX:+AlwaysPreTouch; Java 21; collectors Copy, MarkSweepCompact; 1 CPU'


def refusal(j, path, protocols=(ratios.PROTOCOL,), analysed=None):
    """Why a process file is not priced, or None: the job does not vouch for it (its exit, a planned process, its check,
    its backend, rounds, single case and checked charge), its JVM header names another heap, or ratios.py refuses it.
    The checks that need no record come first. A refusal is kept without its frames (`detached`); a file it prices is
    kept in `analysed`, by its path, for the summary to combine."""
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
        checked = check_rows(j)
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
        assert len(shapes.REST) == 288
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
    finally:
        shutil.rmtree(root)
    print('selftest ok')


if __name__ == '__main__':
    if sys.argv[1:] == ['--selftest']:
        selftest()
        sys.exit()
    if sys.argv[1:2] == ['--confirm'] and len(sys.argv) == 3:
        sys.exit(confirm(sys.argv[2]))
    admitted, args = ratios.admissions(sys.argv[1:])
    if not args:
        sys.exit('usage: campaign.py [--gross-1] [--gross-2] [--gross-3] <directory> [campaign.json] | --confirm <job> '
                 '| --selftest')
    try:
        main(args[0], args[1] if len(args) > 1 else None, admitted)
    except (CampaignError, ratios.AnalysisError, plan.PlanError) as error:
        sys.exit(f'refused: {error!r}')
