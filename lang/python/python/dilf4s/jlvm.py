"""The JLVM: a strict, deterministic, gas-metered expression language for ledgers, in JsonLogic syntax.

Language version 1 on gas schedule version 2 (docs/specs/jlvm.md): the Rust SDK's evaluator, over its native
cryptographic backend. A result is a function of the program, the data, the bindings, the gas limit, the language
version and the gas schedule; an evaluation reports the gas it used whether it succeeded or failed. A program and data
are given as text (`str`), canonical CBOR (`bytes`) or the SDK's own objects, and charged as given::

    outcome = jlvm.evaluate('{"+": [1, {"var": "x"}]}', '{"x": 2}')

Evaluation releases the GIL, so contracts run on other threads in parallel.

A proved call (docs/specs/zk-jlvm.md): `statement` computes what the SP1 guest commits for a call, and
`check_statement` checks a proof's public values against a call, after Groth16 verification of the proof under the
guest's key (`dilf4s.proofs`, or the JLVM's `groth16_verify`) has accepted them.
"""

from typing import Final

from dilf4s import _native
from dilf4s._jlvm_types import Outcome, Refused
from dilf4s._native import Compiled, Program
from dilf4s._native import jlvm_check_statement as check_statement
from dilf4s._native import jlvm_compile as compile  # noqa: A004 - the Rust SDK's name
from dilf4s._native import jlvm_decode as decode
from dilf4s._native import jlvm_decode_statement as decode_statement
from dilf4s._native import jlvm_evaluate as evaluate
from dilf4s._native import jlvm_from_canonical as from_canonical
from dilf4s._native import jlvm_parse as parse
from dilf4s._native import jlvm_parse_value as parse_value
from dilf4s._native import jlvm_render as render
from dilf4s._native import jlvm_statement as statement
from dilf4s._proved_types import (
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
    NotCanonical,
    NotCbor,
    NotEncodable,
    NotStatement,
    OutcomeMismatch,
    PoseidonCause,
    PoseidonMerkleCause,
    ProgramMismatch,
    ProgramUnencodable,
    PublicValuesRefused,
    ResultTooLarge,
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
    Undecodable,
    VrfCause,
    ZkCause,
)
from dilf4s.errors.jlvm import JlvmError, JlvmErrorKind, JlvmSite
from dilf4s.errors.jlvm_crypto_cause import JlvmCryptoCause
from dilf4s.errors.jlvm_warning import AmbiguousPath, JlvmWarning, JlvmWarningKind

VERSION: Final[int] = _native.JLVM_VERSION
"""The language version."""
GAS_SCHEDULE: Final[int] = _native.JLVM_GAS_SCHEDULE
"""The gas schedule version every evaluation uses."""
DEFAULT_GAS_LIMIT: Final[int] = _native.JLVM_DEFAULT_GAS_LIMIT
"""The gas limit when none is given: 2**24."""
MAX_GAS_LIMIT: Final[int] = _native.JLVM_MAX_GAS_LIMIT
"""The largest gas limit, 2**53 - 1: a limit outside 0 to it is the `Limit` outcome, with no gas used."""
MAX_WARNINGS: Final[int] = _native.JLVM_MAX_WARNINGS
"""At most this many distinct warnings are kept per evaluation."""
PROGRAM_TAG: Final[str] = _native.JLVM_PROGRAM_TAG
"""The domain tag of a program's identity."""

INPUT_TAG: Final[str] = _native.JLVM_INPUT_TAG
"""The domain tag of a proved call's data digest."""

BINDING_TAG: Final[str] = _native.JLVM_BINDING_TAG
"""The domain tag of each of a proved call's binding digests."""

BINDINGS_TAG: Final[str] = _native.JLVM_BINDINGS_TAG
"""The domain tag of a proved call's bindings digest."""

RESULT_TAG: Final[str] = _native.JLVM_RESULT_TAG
"""The domain tag of a proved call's result digest."""

MAX_PROVED_GAS_LIMIT: Final[int] = 2**64 - 1
"""The largest gas limit the guest reads: a proved call's is from 0 to it."""

__all__ = [
    "BINDINGS_TAG",
    "BINDING_TAG",
    "DEFAULT_GAS_LIMIT",
    "GAS_SCHEDULE",
    "INPUT_TAG",
    "MAX_GAS_LIMIT",
    "MAX_PROVED_GAS_LIMIT",
    "MAX_WARNINGS",
    "PROGRAM_TAG",
    "RESULT_TAG",
    "VERSION",
    "AmbiguousPath",
    "BindingNameUnencodable",
    "BindingValueTooLarge",
    "BindingsMismatch",
    "Compiled",
    "DuplicateBinding",
    "Failed",
    "GasLimitMismatch",
    "GasLimitOutOfRange",
    "GasUsedMismatch",
    "Groth16Cause",
    "HashCause",
    "InputMismatch",
    "InputTooLarge",
    "JlvmCryptoCause",
    "JlvmError",
    "JlvmErrorKind",
    "JlvmSite",
    "JlvmWarning",
    "JlvmWarningKind",
    "LanguageMismatch",
    "MerkleCause",
    "Mismatch",
    "NoStatement",
    "NoStatementRefused",
    "NotAnErrorRecord",
    "NotCanonical",
    "NotCbor",
    "NotEncodable",
    "NotStatement",
    "Outcome",
    "OutcomeMismatch",
    "PoseidonCause",
    "PoseidonMerkleCause",
    "Program",
    "ProgramMismatch",
    "ProgramUnencodable",
    "PublicValuesRefused",
    "Refused",
    "ResultTooLarge",
    "Returned",
    "ScheduleMismatch",
    "SigmaCause",
    "SigningCause",
    "Statement",
    "StatementCause",
    "StatementField",
    "StatementMismatch",
    "StatementOutcome",
    "StatementRefusal",
    "TrieCause",
    "Undecodable",
    "VrfCause",
    "ZkCause",
    "check_statement",
    "compile",
    "decode",
    "decode_statement",
    "evaluate",
    "from_canonical",
    "parse",
    "parse_value",
    "render",
    "statement",
]
