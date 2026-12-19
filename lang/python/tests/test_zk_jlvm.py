"""`shared/vectors/zk_jlvm_v5.json` (docs/specs/zk-jlvm.md) through `dilf4s.jlvm`, as the reference's
`ZkJlvmVectorsSuite` runs it: each call's statement is the file's, `check_statement` accepts each call's public values
and refuses each field changed, naming it, in its order, and a call the guest cannot read, or public values that are not
a statement, are refused with their typed case."""

from dataclasses import dataclass
from typing import Final, assert_never

from dilf4s import Err, Ok, Preview, Result, Value, jlvm
from dilf4s.core import TypeMismatch, cbor_decode, cbor_encode
from dilf4s.errors import canonical, decode_reason, decode_refusal, encode
from dilf4s.jlvm import (
    MAX_PROVED_GAS_LIMIT,
    BindingNameUnencodable,
    BindingsMismatch,
    BindingValueTooLarge,
    DuplicateBinding,
    Failed,
    GasLimitMismatch,
    GasLimitOutOfRange,
    GasUsedMismatch,
    Groth16Cause,
    HashCause,
    InputMismatch,
    InputTooLarge,
    LanguageMismatch,
    MerkleCause,
    Mismatch,
    NoStatement,
    NoStatementRefused,
    NotAnErrorRecord,
    NotCbor,
    NotStatement,
    OutcomeMismatch,
    PoseidonCause,
    PoseidonMerkleCause,
    ProgramMismatch,
    PublicValuesRefused,
    Returned,
    ScheduleMismatch,
    SigmaCause,
    SigningCause,
    Statement,
    StatementCause,
    StatementField,
    StatementMismatch,
    StatementOutcome,
    StatementRefusal,
    TrieCause,
    VrfCause,
    ZkCause,
)

from .support import Json, argument, load, ok, untyped
from .support import mismatch as type_mismatch

FILE: Final = load("zk_jlvm_v5.json")

CALLS: Final = (
    "contract multisig_wallet: 2 of 3 owners sign",
    "contract multisig_wallet: an unrecoverable signature is an error",
    "contract erc721: mint with too little gas",
    "contract threshold_treasury: 2 of 3 sign",
    "contract vesting: release at 1333",
    "metakit HexOpsSuite: hex_to_int rejects a non-string argument (integer 5)",
    "metakit JsonLogicSpec: division by zero should throw error for integer division",
    "dilf4s sigma_verify: a 64-byte key (metakit's encoding) is InvalidPoint, its proof and message bytes",
    "dilf4s gas limit: 2^53 is Limit, with no gas used",
    "dilf4s input charges: a program that does not compile uses its input charges",
)

FIELDS: Final[tuple[StatementField, ...]] = (
    "language",
    "schedule",
    "program",
    "input",
    "bindings",
    "gasLimit",
    "gasUsed",
    "outcome",
)
CHECK_ORDER: Final[tuple[StatementField, ...]] = (
    "language",
    "schedule",
    "gasLimit",
    "program",
    "input",
    "bindings",
    "gasUsed",
    "outcome",
)
"""The order `check_statement` compares the fields in: those the call alone gives, the cheapest first, then its run's."""


@dataclass(frozen=True)
class Call:
    """A row's call, read from its texts."""

    name: str
    program: jlvm.Program
    data: Value
    bindings: dict[str, Value]
    gas_limit: int


def call(row: Json) -> Call:
    name = row["name"]
    env = {k: ok(jlvm.parse_value(v), k) for k, v in (row.get("env") or {}).items()}
    return Call(
        name, ok(jlvm.parse(row["program"]), name), ok(jlvm.parse_value(row["data"]), name), env, row["gasLimit"]
    )


def statement_of(c: Call, gas_limit: int | None = None) -> Result[Statement, NoStatement | TypeMismatch]:
    return jlvm.statement(c.program, c.data, c.bindings, c.gas_limit if gas_limit is None else gas_limit)


def check(
    c: Call, public_values: bytes, gas_limit: int | None = None
) -> Result[Statement, StatementRefusal | TypeMismatch]:
    limit = c.gas_limit if gas_limit is None else gas_limit
    return jlvm.check_statement(c.program, c.data, public_values, c.bindings, limit)


def cause_view(cause: StatementCause) -> Json:
    """A committed cause as the file writes it: its family's key and its kind."""
    match cause:
        case SigningCause(signing=k):
            return {"signing": k}
        case SigmaCause(sigma=k):
            return {"sigma": k}
        case ZkCause(zk=k):
            return {"zk": k}
        case Groth16Cause(groth16=k):
            return {"groth16": k}
        case VrfCause(vrf=k):
            return {"vrf": k}
        case HashCause(hash=k):
            return {"hash": k}
        case MerkleCause(merkle=k):
            return {"merkle": k}
        case TrieCause(trie=k):
            return {"trie": k}
        case PoseidonCause(poseidon=k):
            return {"poseidon": k}
        case PoseidonMerkleCause(poseidon_merkle=k):
            return {"poseidonMerkle": k}
        case _:
            assert_never(cause)


def outcome_view(o: StatementOutcome) -> Json:
    """The outcome as the file writes it."""
    match o:
        case Returned(result=r):
            return {"result": r.hex()}
        case Failed(error=e, op=op, cause=cause):
            view: dict[str, Json] = {"error": e}
            if op is not None:
                view["op"] = op
            if cause is not None:
                view["cause"] = cause_view(cause)
            return view
        case _:
            assert_never(o)


def view(s: Statement) -> Json:
    return {
        "language": s.language,
        "schedule": s.schedule,
        "program": s.program.hex(),
        "input": s.input.hex(),
        "bindings": s.bindings.hex(),
        "gasLimit": s.gas_limit,
        "gasUsed": s.gas_used,
        "outcome": outcome_view(s.outcome),
    }


def test_each_statement_is_its_calls_and_the_public_values_decode_to_it() -> None:
    assert tuple(r["name"] for r in FILE["calls"]) == CALLS
    for row in FILE["calls"]:
        c = call(row)
        s = ok(statement_of(c), c.name)
        assert view(s) == row["statement"], c.name
        assert jlvm.decode_statement(bytes.fromhex(row["publicValues"])) == Ok(s), f"{c.name}: the public values"


def flipped(b: bytes) -> bytes:
    return bytes([b[0] ^ 1]) + b[1:]


def mutated(pv: dict[str, Value], f: StatementField) -> dict[str, Value]:
    """`f` of the public values changed: an integer's low bit flipped, a digest's first byte's, an outcome made another."""
    old = pv[f]
    match f:
        case "language" | "schedule" | "gasLimit" | "gasUsed":
            n = old.as_int()
            assert n is not None
            new = ok(Value.int(n ^ 1), f)
        case "program" | "input" | "bindings":
            b = old.as_bytes()
            assert b is not None
            new = ok(Value.bytes(flipped(b)), f)
        case "outcome":
            result = old.get("result")
            digest = flipped(result.as_bytes() or b"") if result is not None else bytes(32)
            new = ok(Value.map({"result": ok(Value.bytes(digest), f)}), f)
        case _:
            assert_never(f)
    return {**pv, f: new}


def encoded(pv: dict[str, Value]) -> bytes:
    return ok(cbor_encode(ok(Value.map(pv), "statement")), "encode")


def mismatch(s: Statement, c: Statement, f: StatementField) -> Mismatch:
    match f:
        case "language":
            return LanguageMismatch(s.language, c.language)
        case "schedule":
            return ScheduleMismatch(s.schedule, c.schedule)
        case "program":
            return ProgramMismatch(s.program, c.program)
        case "input":
            return InputMismatch(s.input, c.input)
        case "bindings":
            return BindingsMismatch(s.bindings, c.bindings)
        case "gasLimit":
            return GasLimitMismatch(s.gas_limit, c.gas_limit)
        case "gasUsed":
            return GasUsedMismatch(s.gas_used, c.gas_used)
        case "outcome":
            return OutcomeMismatch(s.outcome, c.outcome)
        case _:
            assert_never(f)


def fields_of(public_values: bytes) -> dict[str, Value]:
    m = ok(cbor_decode(public_values), "decode").as_map()
    assert m is not None
    return m


def test_check_statement_accepts_each_calls_public_values_and_refuses_each_field_changed() -> None:
    refused = 0
    for row in FILE["calls"]:
        c = call(row)
        pv = bytes.fromhex(row["publicValues"])
        s = ok(jlvm.decode_statement(pv), c.name)
        assert check(c, pv) == Ok(s), f"{c.name}: accepted"
        for f in FIELDS:
            changed = encoded(mutated(fields_of(pv), f))
            committed = ok(jlvm.decode_statement(changed), f)
            assert check(c, changed) == Err(StatementMismatch(mismatch(s, committed, f))), f"{c.name}: {f} changed"
            refused += 1
    assert refused == 80, "10 calls, each with its 8 fields changed in turn"


def test_check_statement_refuses_the_first_field_in_its_order_that_differs() -> None:
    assert sorted(CHECK_ORDER) == sorted(FIELDS)
    for row in FILE["calls"]:
        c = call(row)
        pv = bytes.fromhex(row["publicValues"])
        s = ok(jlvm.decode_statement(pv), c.name)
        for k, first in enumerate(CHECK_ORDER):
            fields = fields_of(pv)
            for f in CHECK_ORDER[k:]:
                fields = mutated(fields, f)
            changed = encoded(fields)
            committed = ok(jlvm.decode_statement(changed), first)
            assert check(c, changed) == Err(StatementMismatch(mismatch(s, committed, first))), f"{c.name}: from {first}"


def test_a_call_the_guest_cannot_read_or_public_values_that_are_not_a_statement_are_refused() -> None:
    row = FILE["calls"][0]
    c = call(row)
    pv = bytes.fromhex(row["publicValues"])
    over = MAX_PROVED_GAS_LIMIT + 1
    # the gas limit, a caller's 64-bit unsigned integer, before the public values are read
    # named by its sign and its magnitude's bit length, never its digits
    assert statement_of(c, gas_limit=-1) == Err(GasLimitOutOfRange(True, 1))
    assert statement_of(c, gas_limit=over) == Err(GasLimitOutOfRange(False, 65))
    assert statement_of(c, gas_limit=1 << 4096) == Err(GasLimitOutOfRange(False, 4097))
    assert check(c, b"\xff", gas_limit=over) == Err(NoStatementRefused(GasLimitOutOfRange(False, 65)))
    # 2**64 - 1 is a limit: the guest reads it, and it is Limit, with no gas used, whatever the program
    limited = ok(statement_of(c, gas_limit=MAX_PROVED_GAS_LIMIT), "2**64 - 1")
    assert (limited.outcome, limited.gas_limit, limited.gas_used) == (
        Failed("Limit", None, None),
        MAX_PROVED_GAS_LIMIT,
        0,
    )
    limited_fields = {
        **fields_of(pv),
        "gasLimit": ok(Value.int(MAX_PROVED_GAS_LIMIT), "limit"),
        "gasUsed": ok(Value.int(0), "used"),
        "outcome": ok(Value.map({"error": ok(Value.text("Limit"), "Limit")}), "outcome"),
    }
    assert check(c, encoded(limited_fields), gas_limit=MAX_PROVED_GAS_LIMIT) == Ok(limited)
    # a value whose commitment passes the ceiling, refused where its digest is computed
    heavy = NULL
    for _ in range(40):
        heavy = ok(Value.array([heavy, heavy]), "doubled")
    ceiling = encode.TooLarge(limit=CEILING)
    assert jlvm.statement(c.program, heavy, c.bindings, c.gas_limit) == Err(InputTooLarge(ceiling))
    assert jlvm.check_statement(c.program, heavy, pv, c.bindings, c.gas_limit) == Err(
        NoStatementRefused(InputTooLarge(ceiling))
    )
    named = {**c.bindings, "x": heavy}
    assert jlvm.statement(c.program, c.data, named, c.gas_limit) == Err(
        BindingValueTooLarge(Preview("x", 1, False), ceiling)
    )
    assert check(c, pv + b"\x00") == Err(PublicValuesRefused(NotCbor(canonical.TrailingBytes(len(pv)))))
    assert check(c, b"\xf6") == Err(
        PublicValuesRefused(NotStatement(decode_refusal.Decode(decode_reason.ExpectedType(("map",), "null"), (), 0)))
    )


CEILING: Final = 2**31 - 9
"""The encoding ceiling (conformance.md section 4)."""

NULL: Final = Value.null()


def test_each_argument_type_then_the_gas_limit_then_the_bindings_are_checked_in_that_order() -> None:
    row = FILE["calls"][0]
    c = call(row)
    over = MAX_PROVED_GAS_LIMIT + 1
    # the public values' type, in O(1), before the gas limit's range
    assert check(c, untyped("x"), gas_limit=over) == type_mismatch(argument("bytes", 2))
    # the gas limit's range before the bindings are read
    assert jlvm.statement(c.program, c.data, untyped({"x": 1}), over) == Err(GasLimitOutOfRange(False, 65))
    assert jlvm.statement(c.program, c.data, untyped({"x": 1}), c.gas_limit) == type_mismatch(argument("bindings", 2))
    # the bindings' entries' types before any name is read
    mistyped = untyped({"\ud800": NULL, "y": 1})
    assert jlvm.statement(c.program, c.data, mistyped, c.gas_limit) == type_mismatch(argument("bindings", 2))


class Twin(str):
    """A name a dict holds apart from every other: its own `__eq__` and `__hash__` are by identity."""

    __slots__ = ()

    def __eq__(self, other: object) -> bool:
        return self is other

    def __hash__(self) -> int:
        return id(self)


def test_a_name_the_bindings_give_twice_is_refused() -> None:
    row = FILE["calls"][0]
    c = call(row)
    twice: dict[str, Value] = {Twin("x"): NULL, Twin("x"): NULL}
    assert len(twice) == 2, "two keys"
    duplicate = DuplicateBinding(Preview("x", 1, False))
    assert jlvm.statement(c.program, c.data, twice, c.gas_limit) == Err(duplicate)
    pv = bytes.fromhex(row["publicValues"])
    assert jlvm.check_statement(c.program, c.data, pv, twice, c.gas_limit) == Err(NoStatementRefused(duplicate))
    # every entry's type before any name is read: a value not a `Value` after the name given twice
    mistyped = untyped({Twin("x"): NULL, Twin("x"): NULL, "y": 1})
    assert jlvm.statement(c.program, c.data, mistyped, c.gas_limit) == type_mismatch(argument("bindings", 2))
    # a name given twice before a name that is not text, wherever it stands
    for names in (
        {Twin("x"): NULL, Twin("x"): NULL, "\ud800": NULL},
        {"\ud800": NULL, Twin("x"): NULL, Twin("x"): NULL},
    ):
        assert jlvm.statement(c.program, c.data, names, c.gas_limit) == Err(duplicate)
    # names that are not text are compared by their code points: a surrogate given twice is a name given twice
    surrogate_twice: dict[str, Value] = {Twin("\ud800"): NULL, Twin("\ud800"): NULL}
    assert jlvm.statement(c.program, c.data, surrogate_twice, c.gas_limit) == Err(
        DuplicateBinding(Preview("\ufffd", 3, False))
    )


def test_a_name_that_is_not_text_is_binding_name_where_the_bindings_digest_is_computed() -> None:
    """A name holding a surrogate code point has no CBOR text: `BindingName`, with the canonical refusal of its
    unpaired surrogate, as the reference refuses it: the first such name in code-point order, after the program's and
    the input's digests (and, checked, after the fields compared before the bindings)."""
    row = FILE["calls"][0]
    c = call(row)
    pv = bytes.fromhex(row["publicValues"])
    unpaired = canonical.UnpairedSurrogate()
    lone = BindingNameUnencodable(Preview("\ufffd", 3, False), unpaired)
    assert jlvm.statement(c.program, c.data, {"\ud800": NULL}, c.gas_limit) == Err(lone)
    assert jlvm.check_statement(c.program, c.data, pv, {"\ud800": NULL}, c.gas_limit) == Err(NoStatementRefused(lone))
    # U+FF00 orders before U+1F600 by code point, after it by UTF-16 code unit (0xD83D); a surrogate is its own code
    # point, after U+D7FF and before U+E000
    bmp, astral = "\uff00\ud800", "\U0001f600\ud800"
    first = BindingNameUnencodable(Preview("\uff00\ufffd", 6, False), unpaired)
    for names in ({**c.bindings, astral: NULL, bmp: NULL}, {bmp: NULL, astral: NULL, **c.bindings}):
        assert jlvm.statement(c.program, c.data, names, c.gas_limit) == Err(first), "the first in code-point order"
        assert jlvm.check_statement(c.program, c.data, pv, names, c.gas_limit) == Err(NoStatementRefused(first))
    three = {"\ue000": NULL, bmp: NULL, "\udc00x": NULL, "\ud7ff": NULL}
    assert jlvm.statement(c.program, c.data, three, c.gas_limit) == Err(
        BindingNameUnencodable(Preview("\ufffdx", 4, False), unpaired)
    )
    # after the input's digest
    heavy = NULL
    for _ in range(40):
        heavy = ok(Value.array([heavy, heavy]), "doubled")
    ceiling = encode.TooLarge(limit=CEILING)
    assert jlvm.statement(c.program, heavy, {"\ud800": NULL}, c.gas_limit) == Err(InputTooLarge(ceiling))
    assert jlvm.check_statement(c.program, heavy, pv, {"\ud800": NULL}, c.gas_limit) == Err(
        NoStatementRefused(InputTooLarge(ceiling))
    )
    # before any value's commitment: the names are all read first
    assert jlvm.statement(c.program, c.data, {"a": heavy, "\ud800": NULL}, c.gas_limit) == Err(lone)
    # checked: after the public values are decoded and each field before the bindings compared, in the check's order;
    # a field after them changed is never reached
    lone_name = {"\ud800": NULL}
    assert jlvm.check_statement(c.program, c.data, pv + b"\x00", lone_name, c.gas_limit) == Err(
        PublicValuesRefused(NotCbor(canonical.TrailingBytes(len(pv))))
    )
    s = ok(statement_of(c), "the statement")
    for f in FIELDS:
        changed = encoded(mutated(fields_of(pv), f))
        committed = ok(jlvm.decode_statement(changed), f)
        before = f in ("language", "schedule", "gasLimit", "program", "input")
        want = StatementMismatch(mismatch(s, committed, f)) if before else NoStatementRefused(lone)
        assert jlvm.check_statement(c.program, c.data, changed, lone_name, c.gas_limit) == Err(want), f
    # the gas limit's range before it
    assert jlvm.statement(c.program, c.data, lone_name, MAX_PROVED_GAS_LIMIT + 1) == Err(GasLimitOutOfRange(False, 65))


def text(t: str) -> Value:
    return ok(Value.text(t), t)


def test_public_values_whose_outcome_is_no_errors_record_are_refused() -> None:
    row = FILE["calls"][0]
    c = call(row)
    fields = fields_of(bytes.fromhex(row["publicValues"]))
    hash_cause = ok(Value.map({"hash": text("InvalidLength")}), "cause")
    impossible = [
        ({"error": text("Type")}, Failed("Type", None, None)),
        ({"error": text("Limit"), "op": text("var")}, Failed("Limit", "var", None)),
        (
            {"error": text("Arity"), "op": text("var"), "cause": hash_cause},
            Failed("Arity", "var", HashCause("InvalidLength")),
        ),
        ({"error": text("OutOfGas"), "cause": hash_cause}, Failed("OutOfGas", None, HashCause("InvalidLength"))),
    ]
    for outcome, record in impossible:
        pv = encoded({**fields, "outcome": ok(Value.map(outcome), "outcome")})
        assert jlvm.decode_statement(pv) == Err(NotAnErrorRecord(record)), record
        assert check(c, pv) == Err(PublicValuesRefused(NotAnErrorRecord(record))), record
