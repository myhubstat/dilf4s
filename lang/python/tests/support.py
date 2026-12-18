"""Reading shared/vectors, and unwrapping results with a message that says what was expected."""

import dataclasses
import importlib
import json
import os
import re
import types
import typing
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any, Final, Literal, TypeGuard, assert_never, final

import pytest

from dilf4s import Err, Ok, Preview, Result
from dilf4s.core import Buffer, Value, build_value
from dilf4s.errors import canonical, schema_reason
from dilf4s.signing import SCHEMES, SIGNERS, VRF_SUITES, Scheme, Signer, VrfSuite

VECTORS: Final = Path(__file__).resolve().parents[3] / "shared" / "vectors"

type Json = Any
"""A vector file's JSON, as `json` reads it: the vectors are checked against their schemas by every SDK's own tests."""


def load(file: str) -> Json:
    """A vector file; a number with a fraction or exponent is a `Decimal`, never a float."""
    return json.loads((VECTORS / file).read_text(encoding="utf-8"), parse_float=Decimal)


def ok[T, E](result: Result[T, E], what: str) -> T:
    """The value of an `Ok`, or a failure naming `what` and the refusal."""
    match result:
        case Ok(value):
            return value
        case Err(error):
            msg = f"{what}: expected Ok, got Err({error!r})"
            raise AssertionError(msg)
        case _:
            assert_never(result)


def err[T, E](result: Result[T, E], what: str) -> E:
    """The refusal of an `Err`, or a failure naming `what` and the value."""
    match result:
        case Err(error):
            return error
        case Ok(value):
            msg = f"{what}: expected Err, got Ok({value!r})"
            raise AssertionError(msg)
        case _:
            assert_never(result)


def kind_of(error: object) -> str:
    """An error's kind: every refusal the SDK gives has one."""
    kind = getattr(error, "kind", None)
    assert isinstance(kind, str), f"{error!r} has no kind"
    return kind


def as_row(error: object) -> Json:
    """An SDK error as a vector row writes it (conformance.md sections 2 and 6): its kind and each field under its schema
    key (camelCase), a nested error the same way, a preview as its own map, an absent optional field left out, so a
    row's error compares whole. The converse of `wire`, which reads a row's error into the family's dataclasses."""
    if isinstance(error, Preview):
        return {"head": error.head, "length": error.length}
    if dataclasses.is_dataclass(error) and not isinstance(error, type):
        fields = ((f.name, getattr(error, f.name)) for f in dataclasses.fields(error))
        return {re.sub(r"_([a-z0-9])", lambda m: m[1].upper(), name): as_row(v) for name, v in fields if v is not None}
    if isinstance(error, tuple):
        return [as_row(x) for x in error]
    return error


def refusal(error: object) -> Json:
    """A row's refusal: `{"error": <the error, as a row writes it>}`."""
    return {"error": as_row(error)}


def built(recipe: Mapping[str, Json]) -> Value:
    """A `built-value` (refusal-vectors.cddl): the leaf, then each step, built with sharing by the SDK's builder."""
    steps: list[tuple[Literal["wrap"], Buffer, int] | tuple[Literal["copies"], int]] = []
    for step in recipe.get("steps", []):
        if "copies" in step:
            steps.append(("copies", step["copies"]))
        else:
            steps.append(("wrap", bytes.fromhex(step["template"]), step["times"]))
    return ok(build_value(bytes.fromhex(recipe["leaf"]), steps), f"built {recipe}")


def argument(expected: schema_reason.HostType, position: int, element: int | None = None) -> schema_reason.ArgumentType:
    """The reason an argument (or its element) is refused: not of its host type."""
    return schema_reason.ArgumentType(expected=expected, position=position, element=element)


def mismatch(reason: schema_reason.SchemaReason) -> Err[canonical.TypeMismatch]:
    """A call's refusal of an argument not of its type, as `canonical.TypeMismatch`."""
    return Err(canonical.TypeMismatch(reason=reason))


def untyped(x: object) -> Any:
    """`x`, typed as anything: an argument of the wrong type, passed on purpose."""
    return x


def buffers(b: bytes) -> tuple[tuple[str, Buffer], ...]:
    """`b` as every mutable buffer the SDK reads alike: a `bytearray`, a `memoryview` of one, a view at an offset, a
    strided view, a view of rows every other one of which it skips, and, for a length that is a multiple of 4, a view
    of 32-bit words, contiguous, strided and in rows."""
    spread = bytearray(len(b) * 2)
    spread[::2] = b
    views: list[tuple[str, Buffer]] = [
        ("a bytearray", bytearray(b)),
        ("a memoryview of a bytearray", memoryview(bytearray(b))),
        ("a memoryview at an offset", memoryview(b"x" + b)[1:]),
        ("a strided memoryview", memoryview(spread)[::2]),
    ]
    if b:
        width = 4 if len(b) % 4 == 0 else 1
        rows = bytearray().join(b[i : i + width] + b"\xff" * width for i in range(0, len(b), width))
        views.append(("a memoryview of every other row", memoryview(rows).cast("B", (2 * len(b) // width, width))[::2]))
    if len(b) % 4 == 0:
        words = bytearray(len(b) * 2)
        for i in range(0, len(b), 4):
            words[2 * i : 2 * i + 4] = b[i : i + 4]
        views.append(("a memoryview of 32-bit words", memoryview(bytearray(b)).cast("I")))
        views.append(("a strided memoryview of 32-bit words", memoryview(words).cast("I")[::2]))
        views.append(("every other row of 32-bit words", memoryview(words).cast("I", (len(b) // 2, 1))[::2]))
    return tuple(views)


def cpython_test_buffer() -> types.ModuleType:
    """CPython's `_testbuffer`, whose `ndarray` exports layouts no Python object can (indirect items, indirect rows, any
    strides). Required in CI, where both interpreters ship it; an interpreter whose distribution packages CPython's test
    modules apart (Fedora's `python3-test`, say) skips, by name, the tests that use it, and only there."""
    if os.environ.get("CI") != "true":
        pytest.importorskip("_testbuffer", reason="CPython's test modules are not installed")
    return importlib.import_module("_testbuffer")


def is_scheme(name: str) -> TypeGuard[Scheme]:
    """Whether a vector's scheme name is one of the SDK's."""
    return name in SCHEMES


def is_signer(name: str) -> TypeGuard[Signer]:
    """Whether a vector's scheme name is one a signing key signs for."""
    return name in SIGNERS


def is_suite(name: str) -> TypeGuard[VrfSuite]:
    """Whether a vector's suite name is one of the SDK's."""
    return name in VRF_SUITES


@final
@dataclass(frozen=True, slots=True)
class Mismatch:
    """A case whose outcome is not its row's, held as values until a failing run's report renders it.

    Attributes:
        case: The case, as its row names it.
        check: What was checked.
        expected: The row's outcome.
        actual: The SDK's.
    """

    case: str
    check: str
    expected: object
    actual: object


def differs(case: str, check: str, expected: object, actual: object) -> Mismatch | None:
    """The `Mismatch` of `actual` and `expected`, if they differ."""
    return None if actual == expected else Mismatch(case=case, check=check, expected=expected, actual=actual)


def failures[T](cases: Sequence[T], check: Callable[[T], Mismatch | None]) -> int:
    """Checks every case, collecting mismatches so one run reports all of them; the number of cases."""
    found = [m for m in map(check, cases) if m is not None]
    rendered = (f"{m.case}: {m.check}: expected {m.expected!r}, got {m.actual!r}" for m in found[:60])
    assert not found, f"{len(found)} of {len(cases)} cases failed:\n" + "\n".join(rendered)
    return len(cases)


def camel(field: str) -> str:
    """A dataclass field's schema name: the generator writes the schema's camelCase names in snake_case."""
    head, *rest = field.split("_")
    return head + "".join(part[:1].upper() + part[1:] for part in rest)


def wire(family: object, row: Json) -> object:
    """A vector's error (its generated canonical codec's JSON: a map of a `"kind"` and that kind's fields, a preview
    `{"head", "length"}`) as the dataclasses of `family`, read by the dataclasses' own annotations: every key the row
    holds is a field of its kind, an absent one an optional field's `None`, and each value of its field's type."""
    return _wire(family, row, "<error>")


def _wire(tp: object, row: Json, at: str) -> object:
    origin = typing.get_origin(tp)
    if tp is Preview:
        assert isinstance(row, dict), f"{at}: a preview is a map"
        assert set(row) == {"head", "length"}, f"{at}: a preview's keys: {sorted(row)}"
        head, length = row["head"], row["length"]
        assert isinstance(head, str), f"{at}: a preview's head is text"
        assert isinstance(length, int), f"{at}: a preview's length is an int"
        return Preview(head=head, length=length, truncated=len(head.encode("utf-8")) < length)
    if tp is bool:
        assert isinstance(row, bool), f"{at}: expected a bool, got {row!r}"
        return row
    if tp is int:
        assert isinstance(row, int), f"{at}: expected an int, got {row!r}"
        assert not isinstance(row, bool), f"{at}: expected an int, got {row!r}"
        return row
    if tp is str:
        assert isinstance(row, str), f"{at}: expected text, got {row!r}"
        return row
    if origin is Literal:
        assert row in typing.get_args(tp), f"{at}: {row!r} is none of {typing.get_args(tp)}"
        return row
    if origin is tuple:
        element, more = typing.get_args(tp)
        assert more is Ellipsis, f"{at}: a tuple of any length"
        assert isinstance(row, list), f"{at}: expected an array, got {row!r}"
        return tuple(_wire(element, x, f"{at}[{i}]") for i, x in enumerate(row))
    if origin in {types.UnionType, typing.Union}:
        members = [m for m in typing.get_args(tp) if m is not type(None)]
        if row is None:
            assert len(members) < len(typing.get_args(tp)), f"{at}: null where {tp} holds no None"
            return None
        kinds = {m: getattr(m, "__dataclass_fields__", {}).get("kind") for m in members}
        if len(members) > 1 and all(f is not None for f in kinds.values()):
            assert isinstance(row, dict), f"{at}: a family's kind is a map"
            chosen = [m for m, f in kinds.items() if f is not None and f.default == row.get("kind")]
            assert len(chosen) == 1, f"{at}: no kind {row.get('kind')!r} of {tp}"
            return _wire(chosen[0], row, at)
        assert len(members) == 1, f"{at}: an untyped union {tp}"
        return _wire(members[0], row, at)
    if isinstance(tp, type) and dataclasses.is_dataclass(tp):
        assert isinstance(row, dict), f"{at}: a {tp.__name__} is a map"
        hints = typing.get_type_hints(tp)
        fields = [f.name for f in dataclasses.fields(tp) if f.name != "kind"]
        assert row.get("kind") == tp.__dataclass_fields__["kind"].default, f"{at}: the kind of {tp.__name__}"
        unknown = set(row) - {"kind", *map(camel, fields)}
        assert not unknown, f"{at}: {tp.__name__} has no {sorted(unknown)}"
        values = {f: _wire(hints[f], row.get(camel(f)), f"{at}.{camel(f)}") for f in fields}
        return tp(**values)
    msg = f"{at}: no reading of {tp!r}"
    raise AssertionError(msg)
