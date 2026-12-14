#!/usr/bin/env python3
"""The job matrix of a calibration campaign (`gas-calibration.yml`), from its plan (`campaign.json`).

A plan has `measure` groups, each a cartesian product of backends, kinds, counts, orders and operations (deduplication
shapes), and `suites` groups, each a cartesian product of backends and suites (`shape.py`'s named case lists), both run
as `jobs` independent runner jobs per shape and backend, each starting `processes` measuring processes of `rounds`
rounds (JVM heap `heap` GiB; 4 is the reference configuration); and `capacity` groups: one JVM check per operation and
heap, which records whether the shape evaluates in that heap at all. A group may name its runner image (`runner`,
default ubuntu-latest), and a measuring group its pricing (`pricing`, `Pricing`, default required). Each job names its
shape by its token (`shape.py`). Prints `matrix=<json>` for `$GITHUB_OUTPUT`.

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
from shape import Dedup, Kind, Named, Operation, Order, Suite  # noqa: E402,F401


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


MAX_JOBS = 256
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
    CAPACITY = 'capacity'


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
    if group == Group.CAPACITY:
        if 'pricing' in g:
            raise InvalidField(i, 'pricing')
        image, heaps = runner(i, g), g.get('heaps')
        if not isinstance(heaps, list) or not heaps or any(
                not isinstance(h, int) or isinstance(h, bool) or not 0 < h <= 64 for h in heaps):
            raise InvalidField(i, 'heaps')
        return Parsed(group, dedup_count(i, g), [Backend.JVM], 1, 0, 0, heaps, image, Pricing.REQUIRED)
    rounds, processes, per = positive(i, g, 'rounds', 1001), positive(i, g, 'processes', 20), positive(i, g, 'jobs', 64)
    heap, image, priced = positive(i, g, 'heap', 64), runner(i, g), pricing(i, g)
    count = dedup_count(i, g) if group == Group.MEASURE else len(values(i, g, 'suites', Suite))
    return Parsed(group, count, values(i, g, 'backends', Backend), per, rounds, processes, [heap], image, priced)


def matrix(plan):
    if not isinstance(plan, dict) or not all(isinstance(plan.get(k.value, []), list) for k in Group) or \
            not all(isinstance(g, dict) for k in Group for g in plan.get(k.value, [])):
        raise InvalidField(-1, 'plan')
    groups = [(group, g) for group in Group for g in plan.get(group.value, [])]
    read = [parsed(i, group, g) for i, (group, g) in enumerate(groups)]
    total = sum(p.count() for p in read)
    if not 0 < total <= MAX_JOBS:
        raise TooManyJobs(total)
    jobs = []
    for i, ((group, g), p) in enumerate(zip(groups, read)):
        jobs += p.jobs([Named(s) for s in values(i, g, 'suites', Suite)] if group == Group.SUITES else dedups(i, g))
    for k, j in enumerate(jobs, start=1):
        j['id'] = (f"{k:03d}-{j['mode']}-{j['backend']}-{shape.parse(j['shape']).render()}-h{j['heap']}-j{j['job']}"
                   + ('' if j['runner'] == Runner.LATEST.value else f"-{j['runner']}"))
    return jobs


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
    refusals = [
        (dict(measure=[dict(group, kinds=['prefix'], counts=[16242])]), InvalidField(0, 'counts')),
        (dict(measure=[dict(group, counts=[4194305])]), InvalidField(0, 'counts')),
        (dict(measure=[dict(group, counts=[104729])]), InvalidField(0, 'counts')),
        (dict(measure=[dict(group, orders=['sorted'])]), InvalidField(0, 'orders')),
        (dict(measure=[dict(group, rounds=0)]), InvalidField(0, 'rounds')),
        (dict(measure=[dict(group, heap=True)]), InvalidField(0, 'heap')),
        (dict(measure=[dict(group, runner='macos-latest')]), InvalidField(0, 'runner')),
        (dict(measure=[dict(group, pricing='optional')]), InvalidField(0, 'pricing')),
        (dict(suites=[dict(named, pricing=None)]), InvalidField(0, 'pricing')),
        # a scalar field is refused before the group's collections are read
        (dict(suites=[dict(named, pricing='optional', suites=[None])]), InvalidField(0, 'pricing')),
        (dict(measure=[dict(group, pricing='optional', kinds=[None])]), InvalidField(0, 'pricing')),
        (dict(capacity=[dict(kinds=['int'], counts=[5], orders=['permuted'], ops=['unique'], heaps=[4],
                             pricing='indicative')]), InvalidField(0, 'pricing')),
        (dict(capacity=[dict(kinds=['int'], counts=[5], orders=['permuted'], ops=['unique'], heaps=[None],
                             pricing='indicative')]), InvalidField(0, 'pricing')),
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
        (dict(suites=[dict(named, suites=['io'])]), InvalidField(0, 'suites')),
        (dict(suites=[dict(named, suites=[])]), InvalidField(0, 'suites')),
        (dict(suites=[dict(named, suites=['io'], rounds=0)]), InvalidField(0, 'rounds')),
        (dict(measure=[group], suites=[dict(named, backends=['go'])]), InvalidField(1, 'backends')),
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
    ]
    for plan, expected in refusals:
        try:
            matrix(plan)
        except PlanError as error:
            assert error == expected, f'{error!r} != {expected!r}'
        else:
            raise AssertionError(f'expected {expected!r}')
    print('selftest ok')


if __name__ == '__main__':
    if sys.argv[1:] == ['--selftest']:
        selftest()
        sys.exit()
    try:
        with open(sys.argv[1]) as f:
            print('matrix=' + json.dumps(matrix(json.load(f)), separators=(',', ':')))
    except PlanError as error:
        sys.exit(f'refused: {error!r}')
