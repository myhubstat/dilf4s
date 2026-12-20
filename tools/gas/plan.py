#!/usr/bin/env python3
"""The job matrix of a calibration campaign (`gas-calibration.yml`), from its plan (`campaign.json`).

A plan has `measure` groups, each a cartesian product of backends, kinds, counts, orders and operations (deduplication
shapes), `suites` groups, each a cartesian product of backends and suites (`shape.py`'s named case lists), and `rest`
groups, each the export's cases no suite names (`shape.py`'s `REST`, one shape) on each of its backends, all run as
`jobs` independent runner jobs per shape and backend, each starting `processes` measuring processes of `rounds` rounds
(JVM heap `heap` GiB; 4 is the reference configuration); and `capacity` groups: one JVM check per operation and heap,
which records whether the shape evaluates in that heap at all. A group may name its runner image (`runner`, default
ubuntu-latest), and a measuring group its pricing (`pricing`, `Pricing`, default required). Each job names its shape
by its token (`shape.py`). A plan may also cap how many of its jobs run at once (`max-parallel`, a positive count), so
a campaign leaves runner slots to other work; without it, every job may run at once (as many as the account allows).
A field the plan or a group of its kind does not take is refused (`UnknownField`), never read as absent. Prints
`matrix=<json>` and `max-parallel=<count>` (the job count when the plan sets none), one a line, for `$GITHUB_OUTPUT`.

usage: plan.py <campaign.json> | plan.py --selftest
"""
import enum
import itertools
import json
import math
import os
import sys
from dataclasses import dataclass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # its sibling module, also under python -I
import shape  # noqa: E402
from shape import Dedup, Kind, Named, Operation, Order, Remainder, Suite  # noqa: E402,F401


class Backend(enum.Enum):
    JVM = 'jvm'
    RUST = 'rust'


class Runner(enum.Enum):
    """A GitHub-hosted runner image: its glibc decides how the Rust harness's allocator defers work."""
    LATEST = 'ubuntu-latest'
    NOBLE = 'ubuntu-24.04'


class Mode(enum.Enum):
    MEASURE = 'measure'
    CAPACITY = 'capacity'


class Pricing(enum.Enum):
    """What a measuring job's confirmation holds its processes to (`campaign.py --confirm`)."""
    # every planned process prices every case
    REQUIRED = 'required'
    # a process may leave a case with no accepted round, listed and excused: for runs outside the reference
    # configuration whose readings are indicative, such as JVM layout cases at a 12 GiB heap (jlvm.md §7, "Walks")
    INDICATIVE = 'indicative'


class PlanError(Exception):
    """A plan the matrix refuses."""


@dataclass
class InvalidField(PlanError):
    group: int
    field: str


@dataclass
class TooManyJobs(PlanError):
    jobs: int


@dataclass
class UnknownField(PlanError):
    """A field the plan's top level (group -1: `Group`'s keys and `MAX_PARALLEL`) or a group of its kind (`FIELDS`)
    does not take, by its first 64 characters, so that a misspelt optional field is never read as absent."""
    group: int
    field: str


MAX_JOBS = 256
# the plan's optional cap on its jobs running at once (the measure job's `strategy.max-parallel`)
MAX_PARALLEL = 'max-parallel'
# the largest array of each kind unique and intersect read: within the canonical weight cap, and for integers the
# 2^22 elements past which both refuse (jlvm-max-dedup-elements; README.md)
MAX_COUNT = {Kind.INT: 4194304, Kind.SHORT: 1864135, Kind.PREFIX: 16241}


def positive(group, g, name, upper):
    v = g.get(name)
    if not isinstance(v, int) or isinstance(v, bool) or not 0 < v <= upper:
        raise InvalidField(group, name)
    return v


def values(group, g, name, kind):
    v = g.get(name)
    if not isinstance(v, list) or not v:
        raise InvalidField(group, name)
    try:
        return [kind(x) for x in v]
    except (ValueError, TypeError) as error:
        raise InvalidField(group, name) from error


def counts(group, g):
    v = g.get('counts')
    if not isinstance(v, list) or not v or any(
            not isinstance(n, int) or isinstance(n, bool) or not 0 < n < 2**24 or n % 104729 == 0 for n in v):
        raise InvalidField(group, 'counts')
    return v


def runner(group, g):
    try:
        return Runner(g.get('runner', Runner.LATEST.value))
    except ValueError as error:
        raise InvalidField(group, 'runner') from error


def pricing(group, g):
    try:
        return Pricing(g.get('pricing', Pricing.REQUIRED.value))
    except (ValueError, TypeError) as error:
        raise InvalidField(group, 'pricing') from error


class Group(enum.Enum):
    """A plan's kind of group, by its key in campaign.json, in the order the matrix lists their jobs."""
    MEASURE = 'measure'
    SUITES = 'suites'
    REST = 'rest'
    CAPACITY = 'capacity'


# the fields each kind of group takes: a measuring group's shapes, then its jobs' scalars; a capacity group takes no
# pricing, since it prices nothing
MEASURING = ('jobs', 'processes', 'rounds', 'heap', 'runner', 'pricing')
FIELDS = {Group.MEASURE: frozenset(('backends', 'kinds', 'counts', 'orders', 'ops') + MEASURING),
          Group.SUITES: frozenset(('backends', 'suites') + MEASURING),
          Group.REST: frozenset(('backends',) + MEASURING),
          Group.CAPACITY: frozenset(('kinds', 'counts', 'orders', 'ops', 'heaps', 'runner'))}


@dataclass(frozen=True)
class Parsed:
    """A group, read into closed types: how many shapes it names and, per shape, the jobs it starts (backends x jobs,
    or heaps). Its shapes are built only once the whole plan's count is within MAX_JOBS."""
    group: Group
    shapes: int
    backends: list
    per: int
    rounds: int
    processes: int
    heaps: list
    image: Runner
    pricing: Pricing

    def count(self):
        return self.shapes * len(self.backends) * self.per * len(self.heaps)

    def jobs(self, shapes):
        mode = Mode.CAPACITY if self.group == Group.CAPACITY else Mode.MEASURE
        return [dict(mode=mode.value, backend=be.value, shape=s.token(), rounds=self.rounds, processes=self.processes,
                     heap=heap, job=job, runner=self.image.value, pricing=self.pricing.value)
                for s, heap, be, job in itertools.product(shapes, self.heaps, self.backends, range(1, self.per + 1))]


def dedup_count(i, g):
    """How many deduplication shapes a group names, from its lists' lengths alone, before any is built."""
    return math.prod(len(values(i, g, k, kind)) for k, kind in (('kinds', Kind), ('orders', Order), ('ops', Operation))) * \
        len(counts(i, g))


def dedups(i, g):
    """A group's deduplication shapes, each count within its kind's largest array."""
    out = []
    for kind, n, order, op in itertools.product(values(i, g, 'kinds', Kind), counts(i, g), values(i, g, 'orders', Order),
                                                values(i, g, 'ops', Operation)):
        if n > MAX_COUNT[kind]:
            raise InvalidField(i, 'counts')
        out.append(Dedup(kind, n, order, op))
    return out


def parsed(i, group, g):
    """A group read into closed types, its scalar fields first; its shapes are built only once the whole plan's job
    count is known to be within MAX_JOBS (`matrix`)."""
    for field in g:
        if field not in FIELDS[group]:
            raise UnknownField(i, str(field)[:64])
    if group == Group.CAPACITY:
        image, heaps = runner(i, g), g.get('heaps')
        if not isinstance(heaps, list) or not heaps or any(
                not isinstance(h, int) or isinstance(h, bool) or not 0 < h <= 64 for h in heaps):
            raise InvalidField(i, 'heaps')
        return Parsed(group, dedup_count(i, g), [Backend.JVM], 1, 0, 0, heaps, image, Pricing.REQUIRED)
    rounds, processes, per = positive(i, g, 'rounds', 1001), positive(i, g, 'processes', 20), positive(i, g, 'jobs', 64)
    heap, image, priced = positive(i, g, 'heap', 64), runner(i, g), pricing(i, g)
    match group:
        case Group.MEASURE:
            count = dedup_count(i, g)
        case Group.SUITES:
            count = len(values(i, g, 'suites', Suite))
        case Group.REST:
            count = 1
    return Parsed(group, count, values(i, g, 'backends', Backend), per, rounds, processes, [heap], image, priced)


def shapes_of(i, group, g):
    """A group's shapes, built once the plan's job count is within MAX_JOBS."""
    match group:
        case Group.MEASURE | Group.CAPACITY:
            return dedups(i, g)
        case Group.SUITES:
            return [Named(s) for s in values(i, g, 'suites', Suite)]
        case Group.REST:
            return [Remainder()]


def checked_plan(plan):
    """A plan's top level, cheap checks first: an object of no field but `Group`'s keys and `MAX_PARALLEL`, its
    `MAX_PARALLEL`, when given, a positive count of at most MAX_JOBS, and its groups each a list of objects. Returns its
    `MAX_PARALLEL`, or None."""
    if not isinstance(plan, dict):
        raise InvalidField(-1, 'plan')
    known = {k.value for k in Group} | {MAX_PARALLEL}
    for field in plan:
        if field not in known:
            raise UnknownField(-1, str(field)[:64])
    cap = positive(-1, plan, MAX_PARALLEL, MAX_JOBS) if MAX_PARALLEL in plan else None
    if not all(isinstance(plan.get(k.value, []), list) for k in Group) or \
            not all(isinstance(g, dict) for k in Group for g in plan.get(k.value, [])):
        raise InvalidField(-1, 'plan')
    return cap


def matrix(plan):
    checked_plan(plan)
    groups = [(group, g) for group in Group for g in plan.get(group.value, [])]
    read = [parsed(i, group, g) for i, (group, g) in enumerate(groups)]
    total = sum(p.count() for p in read)
    if not 0 < total <= MAX_JOBS:
        raise TooManyJobs(total)
    jobs = []
    for i, ((group, g), p) in enumerate(zip(groups, read)):
        jobs += p.jobs(shapes_of(i, group, g))
    for k, j in enumerate(jobs, start=1):
        j['id'] = (f"{k:03d}-{j['mode']}-{j['backend']}-{shape.parse(j['shape']).render()}-h{j['heap']}-j{j['job']}"
                   + ('' if j['runner'] == Runner.LATEST.value else f"-{j['runner']}"))
    return jobs


def max_parallel(plan, jobs):
    """How many of the plan's jobs (its `matrix`) may run at once: its `max-parallel`, or, when it sets none, every one
    of them, which caps nothing."""
    cap = checked_plan(plan)
    return len(jobs) if cap is None else cap


def selftest():
    """Exact expansion and exact refusals."""
    group = dict(backends=['jvm', 'rust'], kinds=['int'], counts=[65536], orders=['permuted', 'repeated'], ops=['unique'],
                 jobs=2, processes=3, rounds=31, heap=4)
    jobs = matrix(dict(measure=[group, dict(group, backends=['rust'], orders=['permuted'], jobs=1, runner='ubuntu-24.04')],
                       capacity=[dict(kinds=['int'], counts=[4194304], orders=['permuted'], ops=['unique', 'intersect'],
                                      heaps=[4, 12])]))
    ids = [j['id'] for j in jobs]
    assert ids == ['001-measure-jvm-int-65536-permuted-unique-h4-j1', '002-measure-jvm-int-65536-permuted-unique-h4-j2',
                   '003-measure-rust-int-65536-permuted-unique-h4-j1', '004-measure-rust-int-65536-permuted-unique-h4-j2',
                   '005-measure-jvm-int-65536-repeated-unique-h4-j1', '006-measure-jvm-int-65536-repeated-unique-h4-j2',
                   '007-measure-rust-int-65536-repeated-unique-h4-j1', '008-measure-rust-int-65536-repeated-unique-h4-j2',
                   '009-measure-rust-int-65536-permuted-unique-h4-j1-ubuntu-24.04',
                   '010-capacity-jvm-int-4194304-permuted-unique-h4-j1',
                   '011-capacity-jvm-int-4194304-permuted-unique-h12-j1',
                   '012-capacity-jvm-int-4194304-permuted-intersect-h4-j1',
                   '013-capacity-jvm-int-4194304-permuted-intersect-h12-j1'], ids
    assert jobs[0] == dict(mode='measure', backend='jvm', shape='dedup:int:65536:permuted:unique', rounds=31, processes=3,
                           heap=4, job=1, runner='ubuntu-latest', pricing='required', id=ids[0]), jobs[0]
    assert jobs[9] == dict(mode='capacity', backend='jvm', shape='dedup:int:4194304:permuted:unique', rounds=0, processes=0,
                           heap=4, job=1, runner='ubuntu-latest', pricing='required', id=ids[9]), jobs[9]
    # suites between the deduplication groups and the capacity checks, in group order
    named = dict(backends=['rust', 'jvm'], suites=['io-result', 'ed25519'], jobs=2, processes=2, rounds=51, heap=4)
    jobs = matrix(dict(measure=[dict(group, orders=['permuted'], backends=['jvm'], jobs=1)], suites=[named],
                       capacity=[dict(kinds=['int'], counts=[5], orders=['permuted'], ops=['unique'], heaps=[4])]))
    assert [j['id'] for j in jobs] == [
        '001-measure-jvm-int-65536-permuted-unique-h4-j1',
        '002-measure-rust-suite-io-result-h4-j1', '003-measure-rust-suite-io-result-h4-j2',
        '004-measure-jvm-suite-io-result-h4-j1', '005-measure-jvm-suite-io-result-h4-j2',
        '006-measure-rust-suite-ed25519-h4-j1', '007-measure-rust-suite-ed25519-h4-j2',
        '008-measure-jvm-suite-ed25519-h4-j1', '009-measure-jvm-suite-ed25519-h4-j2',
        '010-capacity-jvm-int-5-permuted-unique-h4-j1'], [j['id'] for j in jobs]
    assert jobs[1] == dict(mode='measure', backend='rust', shape='suite:io-result', rounds=51, processes=2, heap=4, job=1,
                           runner='ubuntu-latest', pricing='required', id='002-measure-rust-suite-io-result-h4-j1'), jobs[1]
    # a group's pricing reaches each of its jobs, and changes no id
    indicative = matrix(dict(suites=[dict(named, suites=['layout'], backends=['jvm'], jobs=1, heap=12,
                                          pricing='indicative')]))
    assert indicative == [dict(mode='measure', backend='jvm', shape='suite:layout', rounds=51, processes=2, heap=12, job=1,
                               runner='ubuntu-latest', pricing='indicative', id='001-measure-jvm-suite-layout-h12-j1')], \
        indicative
    # the export's cases no suite names: one shape a backend, after the suites and before the capacity checks
    rest = dict(backends=['jvm', 'rust'], jobs=2, processes=2, rounds=201, heap=4)
    plan = dict(capacity=[dict(kinds=['int'], counts=[5], orders=['permuted'], ops=['unique'], heaps=[4])],
                rest=[rest, dict(rest, backends=['rust'], jobs=1, pricing='indicative', runner='ubuntu-24.04')],
                suites=[dict(named, suites=['trim'], backends=['jvm'], jobs=1)])
    jobs = matrix(plan)
    assert [j['id'] for j in jobs] == [
        '001-measure-jvm-suite-trim-h4-j1', '002-measure-jvm-rest-h4-j1', '003-measure-jvm-rest-h4-j2',
        '004-measure-rust-rest-h4-j1', '005-measure-rust-rest-h4-j2', '006-measure-rust-rest-h4-j1-ubuntu-24.04',
        '007-capacity-jvm-int-5-permuted-unique-h4-j1'], [j['id'] for j in jobs]
    assert jobs[1] == dict(mode='measure', backend='jvm', shape='rest', rounds=201, processes=2, heap=4, job=1,
                           runner='ubuntu-latest', pricing='required', id='002-measure-jvm-rest-h4-j1'), jobs[1]
    assert jobs[5] == dict(mode='measure', backend='rust', shape='rest', rounds=201, processes=2, heap=4, job=1,
                           runner='ubuntu-24.04', pricing='indicative', id='006-measure-rust-rest-h4-j1-ubuntu-24.04'), \
        jobs[5]
    # no cap runs every job at once; a cap is the plan's own, within MAX_JOBS
    assert max_parallel(plan, jobs) == 7
    assert max_parallel(dict(plan, **{'max-parallel': 3}), matrix(dict(plan, **{'max-parallel': 3}))) == 3
    assert matrix(dict(plan, **{'max-parallel': 3})) == jobs
    assert max_parallel(dict(plan, **{'max-parallel': 256}), jobs) == 256
    refusals = [
        (dict(measure=[dict(group, kinds=['prefix'], counts=[16242])]), InvalidField(0, 'counts')),
        (dict(measure=[dict(group, counts=[4194305])]), InvalidField(0, 'counts')),
        (dict(measure=[dict(group, counts=[104729])]), InvalidField(0, 'counts')),
        (dict(measure=[dict(group, orders=['sorted'])]), InvalidField(0, 'orders'), ValueError),
        (dict(measure=[dict(group, rounds=0)]), InvalidField(0, 'rounds')),
        (dict(measure=[dict(group, heap=True)]), InvalidField(0, 'heap')),
        (dict(measure=[dict(group, runner='macos-latest')]), InvalidField(0, 'runner'), ValueError),
        (dict(measure=[dict(group, pricing='optional')]), InvalidField(0, 'pricing'), ValueError),
        (dict(suites=[dict(named, pricing=None)]), InvalidField(0, 'pricing'), ValueError),
        # a scalar field is refused before the group's collections are read
        (dict(suites=[dict(named, pricing='optional', suites=[None])]), InvalidField(0, 'pricing'), ValueError),
        (dict(measure=[dict(group, pricing='optional', kinds=[None])]), InvalidField(0, 'pricing'), ValueError),
        # a capacity group takes no pricing, refused before any of its values is read
        (dict(capacity=[dict(kinds=['int'], counts=[5], orders=['permuted'], ops=['unique'], heaps=[4],
                             pricing='indicative')]), UnknownField(0, 'pricing')),
        (dict(capacity=[dict(kinds=['int'], counts=[5], orders=['permuted'], ops=['unique'], heaps=[None],
                             pricing='indicative')]), UnknownField(0, 'pricing')),
        (dict(measure=[group], capacity=[dict(kinds=['int'], counts=[5], orders=['permuted'], ops=['unique'], heaps=[])]),
         InvalidField(1, 'heaps')),
        (dict(capacity=[dict(kinds=['int'], counts=[5], orders=['permuted'], ops=['unique'], heaps=[True])]),
         InvalidField(0, 'heaps')),
        (dict(measure=[dict(group, jobs=64, processes=1, kinds=['int', 'short'], orders=['permuted', 'repeated'])]),
         TooManyJobs(512)),
        (dict(), TooManyJobs(0)),
        ([], InvalidField(-1, 'plan')),
        (dict(measure=[None]), InvalidField(-1, 'plan')),
        (dict(measure=None), InvalidField(-1, 'plan')),
        (dict(measure={}), InvalidField(-1, 'plan')),
        (dict(suites=[dict(named, suites=['io'])]), InvalidField(0, 'suites'), ValueError),
        (dict(suites=[dict(named, suites=[])]), InvalidField(0, 'suites')),
        (dict(suites=[dict(named, suites=['io'], rounds=0)]), InvalidField(0, 'rounds')),
        (dict(measure=[group], suites=[dict(named, backends=['go'])]), InvalidField(1, 'backends'), ValueError),
        (dict(suites=[named], capacity=[dict(kinds=['int'], counts=[5], orders=['permuted'], ops=['unique'], heaps=[])]),
         InvalidField(1, 'heaps')),
        (dict(suites=None), InvalidField(-1, 'plan')),
        (dict(measure=[dict(group, counts=[104729], rounds=0)]), InvalidField(0, 'rounds')),
        # the job count comes from the lists' lengths, before any shape or job is built
        (dict(measure=[dict(group, counts=list(range(1, 5001)))]), TooManyJobs(40000)),
        (dict(capacity=[dict(kinds=['int', 'short'], counts=list(range(1, 201)), orders=['permuted'], ops=['unique'],
                             heaps=[4])]), TooManyJobs(400)),
        # a Cartesian product of 10^8 shapes is counted, never listed
        (dict(measure=[dict(group, kinds=['int'] * 100, counts=list(range(1, 101)), orders=['permuted'] * 100,
                            ops=['unique'] * 100, backends=['jvm'], jobs=1)]), TooManyJobs(100000000)),
        # a rest group's jobs are counted with every other group's
        (dict(suites=[dict(named, suites=['trim'], backends=['jvm'], jobs=64)] * 3, rest=[dict(rest, jobs=33)]),
         TooManyJobs(258)),
        (dict(rest=[dict(rest, rounds=0)]), InvalidField(0, 'rounds')),
        (dict(rest=[dict(rest, backends=['go'])]), InvalidField(0, 'backends'), ValueError),
        (dict(rest=[dict(rest, pricing='optional')]), InvalidField(0, 'pricing'), ValueError),
        (dict(rest=[dict(rest, heap=None)]), InvalidField(0, 'heap')),
        (dict(suites=[named], rest=[dict(rest, jobs=0)]), InvalidField(1, 'jobs')),
        (dict(rest=None), InvalidField(-1, 'plan')),
        (dict(rest=[[]]), InvalidField(-1, 'plan')),
        # the top level: no field but the groups and max-parallel, a positive count of at most MAX_JOBS, refused before
        # any group is read
        (dict(suites=[named], max_parallel=8), UnknownField(-1, 'max_parallel')),
        (dict(suites=[named], Suites=[named]), UnknownField(-1, 'Suites')),
        (dict(suites=[named], **{'x' * 100: 1}), UnknownField(-1, 'x' * 64)),
        *((dict(suites=[named], **{'max-parallel': v}), InvalidField(-1, 'max-parallel'))
          for v in (0, -1, 257, True, '8', 1.5, None, [8])),
        (dict(suites=[dict(named, rounds=0)], **{'max-parallel': 0}), InvalidField(-1, 'max-parallel')),
        (dict(suites=None, **{'max-parallel': 0}), InvalidField(-1, 'max-parallel')),
        (dict(suites=None, other=1), UnknownField(-1, 'other')),
        # each group's fields: a misspelt optional field, another kind's field, or a plan's, refused before its values
        (dict(suites=[dict(named, pricng='indicative')]), UnknownField(0, 'pricng')),
        (dict(measure=[group], suites=[dict(named, runners='ubuntu-24.04')]), UnknownField(1, 'runners')),
        (dict(rest=[dict(rest, suites=['trim'])]), UnknownField(0, 'suites')),
        (dict(rest=[dict(rest, kinds=['int'], rounds=0)]), UnknownField(0, 'kinds')),
        (dict(suites=[dict(named, kinds=['int'])]), UnknownField(0, 'kinds')),
        (dict(measure=[dict(group, suites=['trim'])]), UnknownField(0, 'suites')),
        (dict(measure=[dict(group, heaps=[4])]), UnknownField(0, 'heaps')),
        (dict(capacity=[dict(kinds=['int'], counts=[5], orders=['permuted'], ops=['unique'], heaps=[4], heap=4)]),
         UnknownField(0, 'heap')),
        (dict(suites=[dict(named, **{'max-parallel': 2})]), UnknownField(0, 'max-parallel')),
        (dict(suites=[dict(named, **{'y' * 100: 1})]), UnknownField(0, 'y' * 64)),
    ]
    # each refusal with its retained cause: the parse error it came from, or none
    for plan, expected, *cause in refusals:
        try:
            matrix(plan)
        except PlanError as error:
            assert error == expected, f'{error!r} != {expected!r}'
            assert (type(error.__cause__) is cause[0]) if cause else error.__cause__ is None, \
                f'{expected!r}: cause {error.__cause__!r}'
        else:
            raise AssertionError(f'expected {expected!r}')
    print('selftest ok')


if __name__ == '__main__':
    if sys.argv[1:] == ['--selftest']:
        selftest()
        sys.exit()
    try:
        with open(sys.argv[1]) as f:
            read = json.load(f)
        jobs = matrix(read)
        cap = max_parallel(read, jobs)
    except PlanError as error:
        sys.exit(f'refused: {error!r}')
    print('matrix=' + json.dumps(jobs, separators=(',', ':')))
    print(f'{MAX_PARALLEL}={cap}')
