#!/usr/bin/env python3
"""Measured gas against a schedule's charges: one row per case, worst backend first.

Joins `ratios.py`'s table (the measured gas per case and backend) with one or two `GasRatios check` outputs (what a
schedule charges each case, and what its program evaluates to), and flags every case charged less than it costs
(UNDER) or more than twice (over2x). A case no backend priced is `unpriced`, never compared with its charge; a
measured case the schedule's check does not list is `uncharged`; a check line that does not parse is refused.

usage: compare.py <ratios table> <check output (new schedule)> [check output (old schedule)]
"""
import enum
import os
import re
import sys
from dataclasses import dataclass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # its sibling modules, also under python -I
from ratios import CleanReason, Flag, flag_label  # noqa: E402

KEPT = {Flag.UNCONVERGED, Flag.SPREAD, Flag.BASELINE, Flag.COLLECTIONS, Flag.CLEAN, Flag.NO_ACCEPTED, Flag.WARM_UP,
        Flag.GROSS_1, Flag.GROSS_2, Flag.GROSS_3}


class Result(enum.Enum):
    """What a case's program evaluated to in `GasRatios check`: `ok`, `false`, or `error <kind>`."""
    OK = 'ok'
    FALSE = 'false'
    ERROR = 'error'


class ErrorKind(enum.Enum):
    """A JLVM error's kind, by its wire name (`jlvm-error-kind` in shared/schemas/jlvm-errors.cddl)."""
    MALFORMED = 'Malformed'
    TYPE = 'Type'
    ARITY = 'Arity'
    ARITHMETIC = 'Arithmetic'
    DOMAIN = 'Domain'
    CRYPTO = 'Crypto'
    LIMIT = 'Limit'
    OUT_OF_GAS = 'OutOfGas'


@dataclass(frozen=True)
class Outcome:
    result: Result
    kind: object  # the error's ErrorKind, or None


def outcome(text):
    """A check's third column as a typed outcome, or None for a line that is not a check row (an unknown error kind
    included)."""
    head, _, kind = text.partition(' ')
    try:
        result = Result(head)
    except ValueError:
        return None
    if result == Result.ERROR:
        return Outcome(result, ErrorKind(kind)) if kind in {k.value for k in ErrorKind} else None
    return Outcome(result, None) if text == result.value else None


@dataclass
class MalformedFlag(Exception):
    """A ratios.py `clean` flag whose reasons are not CleanReasons."""
    token: str


def flags_of(column):
    """The backend flags in a ratios.py `flags` column, as (backend, Flag, its CleanReasons) triples: `jvm:spread`,
    `rust:procs=2`, `jvm:clean=above+unverified`, ..."""
    out = []
    for token in filter(None, column.split(',')):
        backend, _, rest = token.partition(':')
        value, _, detail = rest.partition('=')
        if rest and value in {f.value for f in Flag}:
            flag = Flag(value)
            reasons = detail.split('+') if flag == Flag.CLEAN else []
            if any(r not in {c.value for c in CleanReason} for r in reasons):
                raise MalformedFlag(token[:64])
            out.append((backend, flag, frozenset(CleanReason(r) for r in reasons)))
    return out


def flag_text(backend, flag, reasons):
    """A kept flag as the comparison prints it: `clean` with its reasons."""
    return f'{backend}:{flag_label(flag, dict(clean=reasons))}'


@dataclass
class MalformedCheck(Exception):
    """A line of a `GasRatios check` output that is not `name, charge, outcome`, or names a case twice."""
    path: str
    line: int


def charges(path):
    out = {}
    for n, line in enumerate(open(path), start=1):
        f = line.rstrip('\n').split('\t')
        if len(f) != 3 or not f[0] or not re.fullmatch(r'-?[0-9]{1,19}', f[1]) or outcome(f[2]) is None or f[0] in out:
            raise MalformedCheck(path, n)
        out[f[0]] = (int(f[1]), outcome(f[2]))
    return out


def gas(text):
    """A ratios.py gas column: the measured gas, or None where the backend has no price."""
    return float(text) if text not in ('-', '') else None


def main(table, new, old=None):
    rows = [line.rstrip('\n').split('\t') for line in open(table) if not line.startswith('#')]
    ix = {h: i for i, h in enumerate(rows[0])}
    now = charges(new)
    before = charges(old) if old else {}
    print('\t'.join(['name', 'jvm_gas', 'rust_gas', 'worst', 'old', 'new', 'worst/new', 'flags']))
    for r in rows[1:]:
        name = r[0]
        # the measurement's own flags first, whatever the new schedule charges
        flags = [flag_text(*f) for f in flags_of(r[ix['flags']]) if f[1] in KEPT]
        if name not in now:
            print('\t'.join([name, r[ix['jvm_gas']], r[ix['rust_gas']], '-', '-', '-', '-', ','.join(flags + ['uncharged'])]))
            continue
        measured = [g for g in (gas(r[ix['jvm_gas']]), gas(r[ix['rust_gas']])) if g is not None]
        c, result = now[name]
        if result.result != Result.OK:
            flags.append(result.result.value + ('' if result.kind is None else f' {result.kind.value}'))
        o = str(before[name][0]) if name in before else '-'
        if not measured:
            flags.append('unpriced')
            print('\t'.join([name, r[ix['jvm_gas']], r[ix['rust_gas']], '-', o, str(c), '-', ','.join(flags)]))
            continue
        worst = max(measured)
        ratio = worst / c if c > 0 else float('inf')
        if ratio > 1.0:
            flags.append('UNDER')
        if 0 < ratio < 0.5:
            flags.append('over2x')
        print('\t'.join([name, r[ix['jvm_gas']], r[ix['rust_gas']], f'{worst:.0f}', o, str(c), f'{ratio:.2f}', ','.join(flags)]))


def selftest():
    """Exact flag parsing and rendering."""
    flags = flags_of('jvm:procs=2,jvm:clean=above+unverified,rust:clean=unverified,rust:spread,UNDER')
    assert flags == [('jvm', Flag.PROCESSES, frozenset()),
                     ('jvm', Flag.CLEAN, frozenset({CleanReason.ABOVE, CleanReason.UNVERIFIED})),
                     ('rust', Flag.CLEAN, frozenset({CleanReason.UNVERIFIED})), ('rust', Flag.SPREAD, frozenset())], flags
    assert [flag_text(*f) for f in flags if f[1] in KEPT] == ['jvm:clean=above+unverified', 'rust:clean=unverified',
                                                              'rust:spread'], flags
    for column in ('jvm:clean=bogus', 'jvm:clean', 'jvm:clean=above+'):
        try:
            flags_of(column)
        except MalformedFlag as error:
            assert error == MalformedFlag(column), repr(error)
        else:
            raise AssertionError(f'expected a malformed flag in {column}')
    # the error kinds are exactly the schema's closed set, parsed at the check file's boundary
    schema = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'shared', 'schemas', 'jlvm-errors.cddl')
    line = next(text for text in open(schema) if text.startswith('jlvm-error-kind = '))
    assert set(re.findall(r'"([A-Za-z]+)"', line)) == {k.value for k in ErrorKind}, line
    outcomes = [outcome(t) for t in ('ok', 'false', 'error Type', 'error OutOfGas', 'error Bogus', 'error', 'ok x')]
    assert outcomes == [Outcome(Result.OK, None), Outcome(Result.FALSE, None), Outcome(Result.ERROR, ErrorKind.TYPE),
                        Outcome(Result.ERROR, ErrorKind.OUT_OF_GAS), None, None, None], outcomes
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, 'check.log')
        with open(path, 'w') as f:
            f.write('a\t5\tok\nb\t7\terror Limit\n')
        assert charges(path) == {'a': (5, Outcome(Result.OK, None)), 'b': (7, Outcome(Result.ERROR, ErrorKind.LIMIT))}
        with open(path, 'w') as f:
            f.write('a\t5\tok\nb\t7\terror Bogus\n')
        try:
            charges(path)
        except MalformedCheck as error:
            assert error == MalformedCheck(path, 2), repr(error)
        else:
            raise AssertionError('expected a malformed check line')
        # a measured case the new schedule does not charge keeps its measurement's flags, then `uncharged`; a charged
        # one its flags and its verdict
        summary = os.path.join(d, 'summary.tsv')
        with open(summary, 'w') as f:
            f.write('# anchors jvm 7318\nname\tjvm_gas\trust_gas\tflags\n'
                    'gone\t1310\t-\tjvm:procs=1,jvm:warm-up,jvm:unconverged\n'
                    'kept\t1310\t-\tjvm:procs=1,jvm:warm-up,jvm:unconverged\n')
        with open(path, 'w') as f:
            f.write('kept\t1000\tok\n')
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            main(summary, path)
        assert printed.getvalue().splitlines() == [
            'name\tjvm_gas\trust_gas\tworst\told\tnew\tworst/new\tflags',
            'gone\t1310\t-\t-\t-\t-\t-\tjvm:warm-up,jvm:unconverged,uncharged',
            'kept\t1310\t-\t1310\t-\t1000\t1.31\tjvm:warm-up,jvm:unconverged,UNDER'], printed.getvalue()
    print('selftest ok')


if __name__ == '__main__':
    if sys.argv[1:] == ['--selftest']:
        selftest()
        sys.exit()
    try:
        main(*sys.argv[1:])
    except (MalformedCheck, MalformedFlag) as error:
        sys.exit(f'refused: {error!r}')
