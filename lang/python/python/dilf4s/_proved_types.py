"""A proved call's statement and the refusals of computing and checking it, as the native module builds them.

The statement is `zk-jlvm.md` section 2's; checking a proof's public values against a call is section 3's. A refusal's
`kind` names its case as every SDK does; a mismatch's `field` names the statement's field, as the schema writes it.
"""

from dataclasses import dataclass, field
from typing import Literal, final

from dilf4s._preview import Preview
from dilf4s.errors import (
    canonical,
    crypto,
    decode_refusal,
    encode,
    groth16,
    merkle,
    poseidon,
    poseidon_merkle,
    sigma,
    trie,
    vrf,
    zk,
)
from dilf4s.errors import hash as _hash
from dilf4s.errors.jlvm import JlvmError, JlvmErrorKind, JlvmSite


@final
@dataclass(frozen=True, slots=True)
class SigningCause:
    """A crypto cause of the `Signing` family: its kind.

    Attributes:
        signing: The kind.
    """

    signing: crypto.CryptoErrorKind
    family: Literal["Signing"] = field(default="Signing", init=False)


@final
@dataclass(frozen=True, slots=True)
class SigmaCause:
    """A crypto cause of the `Sigma` family: its kind.

    Attributes:
        sigma: The kind.
    """

    sigma: sigma.SigmaErrorKind
    family: Literal["Sigma"] = field(default="Sigma", init=False)


@final
@dataclass(frozen=True, slots=True)
class ZkCause:
    """A crypto cause of the `Zk` family: its kind.

    Attributes:
        zk: The kind.
    """

    zk: zk.ZkErrorKind
    family: Literal["Zk"] = field(default="Zk", init=False)


@final
@dataclass(frozen=True, slots=True)
class Groth16Cause:
    """A crypto cause of the `Groth16` family: its kind.

    Attributes:
        groth16: The kind.
    """

    groth16: groth16.Groth16ErrorKind
    family: Literal["Groth16"] = field(default="Groth16", init=False)


@final
@dataclass(frozen=True, slots=True)
class VrfCause:
    """A crypto cause of the `Vrf` family: its kind.

    Attributes:
        vrf: The kind.
    """

    vrf: vrf.VrfErrorKind
    family: Literal["Vrf"] = field(default="Vrf", init=False)


@final
@dataclass(frozen=True, slots=True)
class HashCause:
    """A crypto cause of the `Hash` family: its kind.

    Attributes:
        hash: The kind.
    """

    hash: _hash.HashErrorKind
    family: Literal["Hash"] = field(default="Hash", init=False)


@final
@dataclass(frozen=True, slots=True)
class MerkleCause:
    """A crypto cause of the `Merkle` family: its kind.

    Attributes:
        merkle: The kind.
    """

    merkle: merkle.MerkleErrorKind
    family: Literal["Merkle"] = field(default="Merkle", init=False)


@final
@dataclass(frozen=True, slots=True)
class TrieCause:
    """A crypto cause of the `Trie` family: its kind.

    Attributes:
        trie: The kind.
    """

    trie: trie.TrieErrorKind
    family: Literal["Trie"] = field(default="Trie", init=False)


@final
@dataclass(frozen=True, slots=True)
class PoseidonCause:
    """A crypto cause of the `Poseidon` family: its kind.

    Attributes:
        poseidon: The kind.
    """

    poseidon: poseidon.PoseidonErrorKind
    family: Literal["Poseidon"] = field(default="Poseidon", init=False)


@final
@dataclass(frozen=True, slots=True)
class PoseidonMerkleCause:
    """A crypto cause of the `PoseidonMerkle` family: its kind.

    Attributes:
        poseidon_merkle: The kind.
    """

    poseidon_merkle: poseidon_merkle.PoseidonMerkleErrorKind
    family: Literal["PoseidonMerkle"] = field(default="PoseidonMerkle", init=False)


type StatementCause = (
    SigningCause
    | SigmaCause
    | ZkCause
    | Groth16Cause
    | VrfCause
    | HashCause
    | MerkleCause
    | TrieCause
    | PoseidonCause
    | PoseidonMerkleCause
)
"""A committed crypto cause: its family and kind, never its reason."""


@final
@dataclass(frozen=True, slots=True)
class Returned:
    """The call returned a value: its digest.

    Attributes:
        result: The value's digest, 32 bytes.
    """

    result: bytes
    kind: Literal["Returned"] = field(default="Returned", init=False)


@final
@dataclass(frozen=True, slots=True)
class Failed:
    """The call failed: its error's kind, the site it names, and its crypto cause's family and kind.

    Attributes:
        error: The error's kind.
        op: The site, if the error names one.
        cause: The crypto cause, if it has one.
    """

    error: JlvmErrorKind
    op: JlvmSite | None
    cause: StatementCause | None
    kind: Literal["Failed"] = field(default="Failed", init=False)


type StatementOutcome = Returned | Failed
"""A statement's outcome."""


@final
@dataclass(frozen=True, slots=True)
class Statement:
    """A `zk-jlvm-statement`: what the SP1 guest commits for a call, as its public values' canonical CBOR.

    Attributes:
        language: The JLVM language version the call ran under.
        schedule: The gas schedule version it ran under.
        program: The program's id, 32 bytes.
        input: The data's digest, 32 bytes.
        bindings: The bindings' digest, 32 bytes.
        gas_limit: The call's gas limit.
        gas_used: The gas it used.
        outcome: Its result's digest, or its error's record.
    """

    language: int
    schedule: int
    program: bytes
    input: bytes
    bindings: bytes
    gas_limit: int
    gas_used: int
    outcome: StatementOutcome


type StatementField = Literal["language", "schedule", "program", "input", "bindings", "gasLimit", "gasUsed", "outcome"]
"""A statement's fields, in the schema's order, by the schema's names."""


@final
@dataclass(frozen=True, slots=True)
class GasLimitOutOfRange:
    """The gas limit is not a 64-bit unsigned integer, named by its sign and magnitude, never its digits.

    Attributes:
        negative: Whether it is negative.
        bits: The bit length of its magnitude.
    """

    negative: bool
    bits: int
    kind: Literal["GasLimit"] = field(default="GasLimit", init=False)


@final
@dataclass(frozen=True, slots=True)
class DuplicateBinding:
    """The bindings name a binding twice: two keys the dict holds apart are the same text.

    Attributes:
        name: The name, previewed: the first found again, in the dict's order.
    """

    name: Preview
    kind: Literal["DuplicateBinding"] = field(default="DuplicateBinding", init=False)


@final
@dataclass(frozen=True, slots=True)
class ProgramUnencodable:
    """The program has no canonical encoding, so no id.

    Attributes:
        cause: Why.
    """

    cause: JlvmError
    kind: Literal["Program"] = field(default="Program", init=False)


@final
@dataclass(frozen=True, slots=True)
class InputTooLarge:
    """The data's commitment is past the encoder's ceiling.

    Attributes:
        cause: The ceiling.
    """

    cause: encode.TooLarge
    kind: Literal["Input"] = field(default="Input", init=False)


@final
@dataclass(frozen=True, slots=True)
class BindingNameUnencodable:
    """A binding's name has no CBOR encoding: the first such name in code-point order, a surrogate its own code point.

    It is not text (it holds a surrogate code point), or its encoding is past the encoder's ceiling.

    Attributes:
        name: The name, previewed: each surrogate as U+FFFD.
        cause: Why: its unpaired surrogate, or the ceiling.
    """

    name: Preview
    cause: canonical.UnpairedSurrogate | encode.TooLarge
    kind: Literal["BindingName"] = field(default="BindingName", init=False)


@final
@dataclass(frozen=True, slots=True)
class BindingValueTooLarge:
    """A binding's value's commitment is past the encoder's ceiling.

    Attributes:
        name: The binding's name, previewed.
        cause: The ceiling.
    """

    name: Preview
    cause: encode.TooLarge
    kind: Literal["BindingValue"] = field(default="BindingValue", init=False)


@final
@dataclass(frozen=True, slots=True)
class ResultTooLarge:
    """The result's commitment is past the encoder's ceiling.

    Attributes:
        cause: The ceiling.
    """

    cause: encode.TooLarge
    kind: Literal["Result"] = field(default="Result", init=False)


type NoStatement = (
    GasLimitOutOfRange
    | DuplicateBinding
    | ProgramUnencodable
    | InputTooLarge
    | BindingNameUnencodable
    | BindingValueTooLarge
    | ResultTooLarge
)
"""Why a call has no statement: the guest cannot read it."""


@final
@dataclass(frozen=True, slots=True)
class NotCbor:
    """The public values are not canonical CBOR.

    Attributes:
        cause: Why.
    """

    cause: canonical.CanonicalError
    kind: Literal["Cbor"] = field(default="Cbor", init=False)


@final
@dataclass(frozen=True, slots=True)
class NotStatement:
    """The public values are not a `zk-jlvm-statement`.

    Attributes:
        cause: Where and why.
    """

    cause: decode_refusal.Decode
    kind: Literal["Statement"] = field(default="Statement", init=False)


@final
@dataclass(frozen=True, slots=True)
class NotEncodable:
    """The decoded statement cannot be encoded again.

    Attributes:
        cause: Why.
    """

    cause: canonical.CanonicalError | encode.TooLarge
    kind: Literal["Encode"] = field(default="Encode", init=False)


@final
@dataclass(frozen=True, slots=True)
class NotCanonical:
    """The public values are not the decoded statement's canonical encoding."""

    kind: Literal["NotCanonical"] = field(default="NotCanonical", init=False)


@final
@dataclass(frozen=True, slots=True)
class NotAnErrorRecord:
    """The public values' outcome is no error's record: `op` exactly for a kind with a site, `cause` for `Crypto` alone.

    Attributes:
        record: The record.
    """

    record: Failed
    kind: Literal["ErrorRecord"] = field(default="ErrorRecord", init=False)


type Undecodable = NotCbor | NotStatement | NotEncodable | NotCanonical | NotAnErrorRecord
"""Why public values are not a statement."""


@final
@dataclass(frozen=True, slots=True)
class LanguageMismatch:
    """`language` differs.

    Attributes:
        expected: The call's.
        committed: The public values'.
    """

    expected: int
    committed: int
    field: Literal["language"] = field(default="language", init=False)


@final
@dataclass(frozen=True, slots=True)
class ScheduleMismatch:
    """`schedule` differs.

    Attributes:
        expected: The call's.
        committed: The public values'.
    """

    expected: int
    committed: int
    field: Literal["schedule"] = field(default="schedule", init=False)


@final
@dataclass(frozen=True, slots=True)
class ProgramMismatch:
    """`program` differs.

    Attributes:
        expected: The call's.
        committed: The public values'.
    """

    expected: bytes
    committed: bytes
    field: Literal["program"] = field(default="program", init=False)


@final
@dataclass(frozen=True, slots=True)
class InputMismatch:
    """`input` differs.

    Attributes:
        expected: The call's.
        committed: The public values'.
    """

    expected: bytes
    committed: bytes
    field: Literal["input"] = field(default="input", init=False)


@final
@dataclass(frozen=True, slots=True)
class BindingsMismatch:
    """`bindings` differs.

    Attributes:
        expected: The call's.
        committed: The public values'.
    """

    expected: bytes
    committed: bytes
    field: Literal["bindings"] = field(default="bindings", init=False)


@final
@dataclass(frozen=True, slots=True)
class GasLimitMismatch:
    """`gasLimit` differs.

    Attributes:
        expected: The call's.
        committed: The public values'.
    """

    expected: int
    committed: int
    field: Literal["gasLimit"] = field(default="gasLimit", init=False)


@final
@dataclass(frozen=True, slots=True)
class GasUsedMismatch:
    """`gasUsed` differs.

    Attributes:
        expected: The call's.
        committed: The public values'.
    """

    expected: int
    committed: int
    field: Literal["gasUsed"] = field(default="gasUsed", init=False)


@final
@dataclass(frozen=True, slots=True)
class OutcomeMismatch:
    """`outcome` differs.

    Attributes:
        expected: The call's.
        committed: The public values'.
    """

    expected: StatementOutcome
    committed: StatementOutcome
    field: Literal["outcome"] = field(default="outcome", init=False)


type Mismatch = (
    LanguageMismatch
    | ScheduleMismatch
    | ProgramMismatch
    | InputMismatch
    | BindingsMismatch
    | GasLimitMismatch
    | GasUsedMismatch
    | OutcomeMismatch
)
"""A field of the public values that differs from the call's."""


@final
@dataclass(frozen=True, slots=True)
class PublicValuesRefused:
    """The public values are not a statement.

    Attributes:
        cause: Why.
    """

    cause: Undecodable
    kind: Literal["PublicValues"] = field(default="PublicValues", init=False)


@final
@dataclass(frozen=True, slots=True)
class NoStatementRefused:
    """The call has no statement.

    Attributes:
        cause: Why.
    """

    cause: NoStatement
    kind: Literal["NoStatement"] = field(default="NoStatement", init=False)


@final
@dataclass(frozen=True, slots=True)
class StatementMismatch:
    """A field differs: the first in the check's order.

    Attributes:
        mismatch: The field and both values.
    """

    mismatch: Mismatch
    kind: Literal["Mismatch"] = field(default="Mismatch", init=False)


type StatementRefusal = PublicValuesRefused | NoStatementRefused | StatementMismatch
"""Why public values are not a call's statement."""
