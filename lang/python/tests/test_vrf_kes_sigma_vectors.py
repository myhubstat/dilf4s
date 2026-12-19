"""`vrf_v3.json`, `kes_v2.json`, `sigma_v1.json`, `sigma_dilf4s_v2.json` and `sigma_refusals_v3.json` through the
Python API."""

from enum import Enum
from typing import TYPE_CHECKING, Final, get_args

from dilf4s import Err, Ok, Value
from dilf4s.core import Data, cbor_decode
from dilf4s.errors import kes as kes_errors
from dilf4s.errors import kes_malformed_reason
from dilf4s.errors import sigma as sigma_errors
from dilf4s.errors import sigma_prover as sigma_prover_errors
from dilf4s.errors import vrf as vrf_errors
from dilf4s.signing import (
    VRF_SUITES,
    Kes,
    SigmaProposition,
    VrfSigningKey,
    sigma_prove,
    sigma_verify,
    sigma_verify_dlog,
    vrf_verify,
)
from tests.support import (
    Json,
    Mismatch,
    argument,
    buffers,
    differs,
    err,
    failures,
    load,
    mismatch,
    ok,
    refusal,
    wire,
)
from tests.test_proofs_vectors import SMALL, Traced, in_own_tracer

if TYPE_CHECKING:
    from dilf4s._native_types import Buffer

VRF: Final = load("vrf_v3.json")
KES: Final = load("kes_v2.json")
SIGMA_REFUSALS: Final = load("sigma_refusals_v3.json")


# ------------------------------------------------------------------------------------------------ VRF


def test_vrf_keys_proofs_and_outputs() -> None:
    count = 0
    for suite in VRF["suites"]:
        name = suite["suite"]
        for k in suite["keys"]:
            sk = ok(VrfSigningKey.from_seed(name, bytes.fromhex(k["seed"])), f"{name} key")
            assert sk.to_bytes().hex() == k["signingKey"], f"{name} signing key"
            assert sk.verifying_key().hex() == k["verifyingKey"], f"{name} verifying key"
            for p in k["proofs"]:
                alpha = bytes.fromhex(p["alpha"])
                beta = vrf_verify(name, bytes.fromhex(k["verifyingKey"]), alpha, bytes.fromhex(p["pi"]))
                assert beta == Ok(bytes.fromhex(p["beta"])), f"{name} verify"
                pi, out = ok(sk.prove(alpha), f"{name} prove")
                assert (pi.hex(), out.hex()) == (p["pi"], p["beta"]), f"{name} prove {p['alpha']}"
                count += 1
    assert count == 27
    assert {s["suite"] for s in VRF["suites"]} == set(VRF_SUITES), "every suite has keys"


def row_kind(outcome: Json) -> str:
    """A row's outcome: its literal, or its refusal's kind."""
    return outcome if isinstance(outcome, str) else outcome["error"]["kind"]


def test_vrf_rejections() -> None:
    def check(r: Json) -> Mismatch | None:
        got = vrf_verify(r["suite"], *(bytes.fromhex(r[f]) for f in ("verifyingKey", "alpha", "pi")))
        outcome = "valid" if isinstance(got, Ok) else refusal(got.error)
        return differs(f"{r['suite']} {r['name']}", "verdict", r["result"], outcome)

    assert failures(VRF["rejections"], check) == 36


def test_vrf_signing_key_decoding() -> None:
    def check(c: Json) -> Mismatch | None:
        got = VrfSigningKey.from_bytes(c["suite"], bytes.fromhex(c["bytes"]))
        outcome = "accepted" if isinstance(got, Ok) else refusal(got.error)
        return differs(f"{c['suite']} {c['name']}", "decoding", c["result"], outcome)

    assert failures(VRF["keyDecoding"], check) == 13


def test_every_vrf_error_kind_has_a_row() -> None:
    rejected = {row_kind(r["result"]) for r in VRF["rejections"]}
    decoded = {row_kind(c["result"]) for c in VRF["keyDecoding"]}
    # the exempt kinds by their generated classes, so a kind the schema drops cannot stay exempt here
    exempt = {c.__dataclass_fields__["kind"].default for c in (vrf_errors.HashToCurveFailed, vrf_errors.ZeroNonce)}
    unpinned = {k for k in get_args(vrf_errors.VrfErrorKind) if k not in rejected | decoded}
    assert unpinned == exempt, "a row pins every kind but the exempt ones, and none of those"
    verification = {"Malformed", "InvalidPublicKey", "SmallOrderPublicKey", "InvalidGamma", "NonCanonicalScalar"}
    assert verification | {"ChallengeMismatch"} <= rejected, "verification refuses malformed input and rejects the rest"
    assert {"Malformed", "KeyMismatch"} <= decoded, "signing-key decoding refuses a wrong length and another key"


# ------------------------------------------------------------------------------------------------ KES


def scheme_of(construction: str, p: Json) -> Ok[Kes] | Err[object]:
    match construction:
        case "dilf4s-sum":
            return Kes.sum(p["hash"], p["height"])
        case "dilf4s-product":
            return Kes.product(p["hash"], p["superHeight"], p["subHeight"])
        case "cardano-sum":
            return Kes.cardano(p["depth"])
    msg = f"unknown construction {construction}"
    raise AssertionError(msg)


def outcome(r: Ok[object] | Err[object]) -> Json:
    """A key operation's outcome as a row records it: `accepted`, or the whole refusal."""
    return "accepted" if isinstance(r, Ok) else refusal(r.error)


def refusal_outcome(c: Json) -> Json:
    scheme = scheme_of(c["construction"], c["parameters"])
    if isinstance(scheme, Err):
        return refusal(scheme.error)
    kes = scheme.value

    def field(f: str) -> bytes:
        return bytes.fromhex(c.get(f, ""))

    period = c.get("period", 0)
    match c["check"]:
        case "parameters":
            return "accepted"
        case "verify":
            verdict = kes.verify(field("verifyingKey"), period, field("message"), field("signature"))
            if isinstance(verdict, Ok):
                return "accepted" if verdict.value else "rejected"
            return refusal(verdict.error)
        case "generate":
            return outcome(kes.generate(field("seed")))
        case "load":
            return outcome(kes.load(field("key"), period))
        case "evolve":
            loaded = kes.load(field("key"), period)
            return outcome(loaded.value.evolve() if isinstance(loaded, Ok) else loaded)
    msg = f"unknown check {c['check']}"
    raise AssertionError(msg)


def test_kes_refusals_whole() -> None:
    rows = KES["refusals"]
    assert failures(rows, lambda c: differs(c["name"], "outcome", c["outcome"], refusal_outcome(c))) == 70
    outcomes = {row_kind(c["outcome"]) for c in rows}
    assert {"accepted", "rejected", *get_args(kes_errors.KesErrorKind)} <= outcomes, "every outcome has a row"


def test_every_kes_period_verifies_and_nowhere_else() -> None:
    count = 0
    for v in KES["vectors"]:
        kes = ok(scheme_of(v["construction"], v["parameters"]), v["construction"])
        vk, message = bytes.fromhex(v["verifyingKey"]), bytes.fromhex(v["message"])
        assert len(v["periods"]) == kes.total_periods
        for p in v["periods"]:
            sig = bytes.fromhex(p["signature"])
            assert kes.verify(vk, p["period"], message, sig) == Ok(True), f"{v['construction']} period {p['period']}"
            for other in (t for t in range(kes.total_periods) if t != p["period"]):
                assert kes.verify(vk, other, message, sig) == Ok(False), f"other period {other}"
            assert kes.verify(vk, p["period"], message + b"\0", sig) == Ok(False), "another message"
            total = kes.total_periods
            assert err(kes.verify(vk, total, message, sig), "past") == kes_errors.PeriodOutOfRange(
                period=total, first=0, total=total
            )
            assert err(kes.verify(vk[1:], p["period"], message, sig), "short key") == kes_errors.Malformed(
                reason=kes_malformed_reason.Width(subject="verifyingKey", expected=len(vk), actual=len(vk) - 1)
            )
            assert err(kes.verify(vk, p["period"], message, sig[1:]), "short sig") == kes_errors.Malformed(
                reason=kes_malformed_reason.Width(subject="signature", expected=len(sig), actual=len(sig) - 1)
            )
            count += 1
    assert count == 4 + 2 + 8 + 4


def test_kes_keys_signatures_loading_and_evolution_byte_for_byte() -> None:
    for v in KES["vectors"]:
        kes = ok(scheme_of(v["construction"], v["parameters"]), v["construction"])
        message = bytes.fromhex(v["message"])
        last = v["periods"][-1]["period"]
        key = ok(kes.generate(bytes.fromhex(v["seed"])), "generate")
        assert key.verifying_key().hex() == v["verifyingKey"]
        for p in v["periods"]:
            assert key.period == p["period"]
            assert key.to_bytes().hex() == p["key"], f"{v['construction']} key at {p['period']}"
            assert ok(key.sign(message), "sign").hex() == p["signature"], f"signature at {p['period']}"
            loaded = ok(kes.load(bytes.fromhex(p["key"]), p["period"]), "load")
            assert ok(loaded.sign(message), "sign loaded").hex() == p["signature"]
            assert loaded.verifying_key() == key.verifying_key()
            if p["period"] != last:
                assert isinstance(kes.load(bytes.fromhex(p["key"]), p["period"] + 1), Err), "loads only at its period"
                key = ok(key.evolve(), "evolve")
        assert err(key.evolve(), "exhausted") == kes_errors.Exhausted(period=last)
        first = ok(kes.generate(bytes.fromhex(v["seed"])), "generate")
        assert ok(first.evolve_to(last), "evolve_to").to_bytes().hex() == v["periods"][-1]["key"], "evolve_to the last"


RELEASED: Final = memoryview(b"")
RELEASED.release()


def test_vrf_verify_measures_before_it_copies() -> None:
    in_own_tracer(vrf_verify_measures_before_it_copies)


def vrf_verify_measures_before_it_copies() -> None:
    """`vrf_verify` checks every argument's type, then the proof's and the key's widths, before it copies a buffer: a
    width refused copies none (a `memoryview`'s copy is a Python allocation, which tracemalloc sees), and the refusal is
    `verify_bytes`' own, the proof's width before the key's."""
    big, mb = memoryview(bytes(1 << 20)), 1 << 20
    key, proof = memoryview(bytes(32)), memoryview(bytes(80))
    with Traced() as traced:
        for suite in VRF_SUITES:
            got = vrf_verify(suite, big, big, big)
            assert got == Err(vrf_errors.Malformed(subject="proof", expected=80, actual=mb)), f"{suite}: {got}"
            assert traced.step() < SMALL, f"{suite}: the proof's width, nothing copied"
            got = vrf_verify(suite, big, big, proof)
            assert got == Err(vrf_errors.Malformed(subject="publicKey", expected=32, actual=mb)), f"{suite}: {got}"
            assert traced.step() < SMALL, f"{suite}: the key's width, nothing copied"
        got = vrf_verify(VRF_SUITES[0], key, big, proof)
        assert got == Err(vrf_errors.SmallOrderPublicKey()), f"widths that fit, then the key: {got}"
        assert traced.step() > mb - SMALL, "past the widths, the buffers are copied: a mebibyte, within what is freed"


def test_vrf_and_kes_secrets_read_alike_from_any_bytes_buffer() -> None:
    """A VRF key's seed or encoding, and a KES seed or key encoding, give the same key from `bytes` and from every
    mutable buffer (whose one copy the binding wipes); a released view is refused as the argument's type, and only
    after the suite's."""
    for suite in VRF["suites"]:
        name = suite["suite"]
        seed = bytes.fromhex(suite["keys"][0]["seed"])
        want = ok(VrfSigningKey.from_seed(name, seed), f"{name} from bytes").to_bytes()
        for what, given in buffers(seed):
            assert ok(VrfSigningKey.from_seed(name, given), f"{name} {what}").to_bytes() == want, f"{name} seed {what}"
        for what, given in buffers(want):
            assert ok(VrfSigningKey.from_bytes(name, given), f"{name} {what}").to_bytes() == want, f"{name} key {what}"
        assert VrfSigningKey.from_seed(name, RELEASED) == mismatch(argument("bytes", 1)), f"{name} released seed"
        assert VrfSigningKey.from_bytes(name, RELEASED) == mismatch(argument("bytes", 1)), f"{name} released key"
    assert len(VRF["suites"]) == 3, "every suite"
    for v in KES["vectors"]:
        kes = ok(scheme_of(v["construction"], v["parameters"]), v["construction"])
        seed = bytes.fromhex(v["seed"])
        key = ok(kes.generate(seed), "generate").to_bytes()
        for what, given in buffers(seed):
            assert ok(kes.generate(given), what).to_bytes() == key, f"{v['construction']} seed as {what}"
        for what, given in buffers(key):
            assert ok(kes.load(given, 0), what).to_bytes() == key, f"{v['construction']} key as {what}"
        assert kes.generate(RELEASED) == mismatch(argument("bytes", 0)), f"{v['construction']} released seed"
        assert kes.load(RELEASED, 0) == mismatch(argument("bytes", 0)), f"{v['construction']} released key"


# ------------------------------------------------------------------------------------------------ sigma


def hex0x(text: str) -> bytes:
    assert text.startswith("0x"), f"not 0x-hex: {text}"
    return bytes.fromhex(text[2:])


def to_value(p: Json) -> Value:
    """A vector proposition's canonical form: its hex fields as bytes, as the JLVM holds them."""
    entries: dict[str, Data] = {"type": p["type"]}
    for k in ("pk", "g", "h", "u", "v"):
        if k in p:
            entries[k] = hex0x(p[k])
    if "k" in p:
        entries["k"] = p["k"]
    if "children" in p:
        entries["children"] = [to_value(c) for c in p["children"]]
    return ok(Value.of(entries), "proposition form")


def build(p: Json) -> Ok[SigmaProposition] | Err[object]:
    """The same proposition through the constructors."""
    children = [ok(build(c), "child") for c in p.get("children", [])]
    match p["type"]:
        case "dlog":
            return SigmaProposition.dlog(hex0x(p["pk"]))
        case "dhtuple":
            return SigmaProposition.dh_tuple(*(hex0x(p[f]) for f in ("g", "h", "u", "v")))
        case "and":
            return SigmaProposition.and_(children)
        case "or":
            return SigmaProposition.or_(children)
        case "threshold":
            return SigmaProposition.threshold(p["k"], children)
    msg = f"unknown type {p['type']}"
    raise AssertionError(msg)


def sigma_outcome(r: Ok[bool] | Err[object]) -> Json:
    match r:
        case Ok(v):
            return "accepted" if v else "rejected"
        case Err(e):
            return refusal(e)


class SigmaKind(Enum):
    """A sigma vector case's kind (`sigma-kind`, shared/schemas/sigma-vectors.cddl), read from its wire name."""

    VALID = "valid"
    OTHER_MESSAGE = "other-message"
    FLIPPED_RESPONSE = "flipped-response"
    FLIPPED_CHALLENGE = "flipped-challenge"
    TRAILING_BYTE = "trailing-byte"
    TRUNCATED = "truncated"


def run_sigma(file: str, outcomes: list[Json]) -> None:
    cases = load(file)["cases"]
    assert len(cases) == len(outcomes) == 120, f"{file}: one outcome per case"
    tally = {"valid": 0, "wrong_length": 0}
    for c, expected in zip(cases, outcomes, strict=True):
        what, kind = f"{file} {c['name']} ({c['kind']})", SigmaKind(c["kind"])
        value = to_value(c["proposition"])
        prop = ok(SigmaProposition.from_value(value), f"{what}: proposition")
        assert build(c["proposition"]) == Ok(prop), f"{what}: the constructors build the same proposition"
        proof, message = hex0x(c["proof"]), hex0x(c["message"])
        ours = sigma_verify(value, proof, message)
        assert ours == sigma_verify(prop, proof, message), f"{what}: a proposition and its form verify alike"
        if c["proposition"]["type"] == "dlog":
            assert sigma_verify_dlog(hex0x(c["proposition"]["pk"]), message, proof) == ours, f"{what}: dlog"
        assert sigma_outcome(ours) == expected, f"{what}: expected {expected}, got {ours}"
        if kind is SigmaKind.VALID and c["ergo"]:
            assert ours == Ok(True), f"{what}: valid"
            assert len(proof) == prop.proof_length, f"{what}: proof length"
            tally["valid"] += 1
        if kind in {SigmaKind.TRAILING_BYTE, SigmaKind.TRUNCATED} and isinstance(ours, Err):
            assert isinstance(ours.error, sigma_errors.ProofLength), f"{what}: a length refusal"
            assert ours.error.expected == prop.proof_length, f"{what}: the expected length"
            tally["wrong_length"] += 1
    assert tally == {"valid": 20, "wrong_length": 40}, f"{file}: valid proofs and length refusals"


def test_ergo_proofs() -> None:
    run_sigma("sigma_v1.json", SIGMA_REFUSALS["ergoCases"])


def test_dilf4s_proofs() -> None:
    run_sigma("sigma_dilf4s_v2.json", SIGMA_REFUSALS["dilf4sCases"])


def test_sigma_refusals_whole() -> None:
    def check(c: Json) -> Mismatch | None:
        prop = ok(cbor_decode(bytes.fromhex(c["proposition"])), c["name"])
        got = sigma_outcome(sigma_verify(prop, bytes.fromhex(c["proof"]), bytes.fromhex(c["message"])))
        return differs(c["name"], "outcome", c["outcome"], got)

    assert failures(SIGMA_REFUSALS["cases"], check) == 21
    outcomes = {row_kind(c["outcome"]) for c in SIGMA_REFUSALS["cases"]}
    assert {"accepted", "rejected", *get_args(sigma_errors.SigmaErrorKind)} <= outcomes, "every outcome has a row"


# ------------------------------------------------------------------------------------------------ sigma proving


def vector_seed(name: str) -> bytes:
    """The seed the reference proves a case under (`SigmaVectors.seed`): its name, after a prefix."""
    return f"dilf4s sigma vector: {name}".encode()


VALID_NAMES: Final = frozenset(
    {
        "dlog",
        "dhtuple",
        "and of two",
        "and of one",
        "ring of two, the first signs",
        "ring of three, the middle signs",
        "ring of three, the last signs",
        "or of one",
        "2-of-3, the first two",
        "2-of-3, the outer two",
        "1-of-2 threshold",
        "2-of-2 threshold",
        "3-of-5",
        "and with or",
        "or with and",
        "or of a threshold and a key",
        "threshold over connectives and a DH tuple",
        "ZeroJoin half-mix, Bob spends",
        "ZeroJoin full-mix, Alice spends",
        "ZeroJoin full-mix, Bob spends",
    }
)
"""The 20 cases whose proofs the reference made (`SigmaProofsGen`), each from the seed its name gives."""


def test_every_valid_dilf4s_proof_is_proved_again_from_its_seed() -> None:
    """Each valid proof of sigma_dilf4s_v2.json, byte for byte, from the proposition and from its form. Each of the
    other 100 cases tampers with a valid one once in each way, holding its proposition and secrets: `other-message` is
    proved for its own message, and the 80 others keep their valid case's message."""
    cases = [(SigmaKind(c["kind"]), c) for c in load("sigma_dilf4s_v2.json")["cases"]]
    assert len(cases) == 120
    valid = {c["name"]: c for kind, c in cases if kind is SigmaKind.VALID}
    assert set(valid) == VALID_NAMES, "the valid cases, by name"
    for name, c in valid.items():
        value = to_value(c["proposition"])
        prop = ok(SigmaProposition.from_value(value), name)
        secrets = [hex0x(w) for w in c["secrets"]]
        message, proof = hex0x(c["message"]), hex0x(c["proof"])
        assert sigma_prove(value, secrets, message, vector_seed(name)) == Ok(proof), f"{name}: from its form"
        assert sigma_prove(prop, tuple(secrets), message, vector_seed(name)) == Ok(proof), name
    tampered: list[tuple[str, SigmaKind]] = []
    for kind, c in ((kind, c) for kind, c in cases if kind is not SigmaKind.VALID):
        what, of = f"{c['name']} ({c['kind']})", valid[c["name"]]
        assert (c["proposition"], c["secrets"]) == (of["proposition"], of["secrets"]), what
        assert (c["message"] == of["message"]) == (kind is not SigmaKind.OTHER_MESSAGE), what
        if kind is SigmaKind.OTHER_MESSAGE:
            value, message = to_value(c["proposition"]), hex0x(c["message"])
            secrets = [hex0x(w) for w in c["secrets"]]
            proof = ok(sigma_prove(value, secrets, message, vector_seed(c["name"])), what)
            assert sigma_verify(value, proof, message) == Ok(True), f"{what}: the verifier accepts it"
        tampered.append((c["name"], kind))
    every = {(name, kind) for name in VALID_NAMES for kind in SigmaKind if kind is not SigmaKind.VALID}
    assert len(tampered) == len(set(tampered)) == 100, "each tampering once"
    assert set(tampered) == every, "each valid case tampered once in each way"


FORTY_TWO: Final = bytes([42])
"""The secret of every refusal row's proposition that decodes: dlog(42·G)."""

REFUSED_PROPOSITIONS: Final = frozenset(
    {
        "not-an-object",
        "unknown-type",
        "missing-field",
        "extra-field",
        "pk-not-bytes",
        "identity-pk",
        "empty-and",
        "threshold-k-0",
        "threshold-k-over-n",
        "pk-32-bytes",
        "pk-prefix-05",
        "pk-x-equal-to-p",
        "pk-off-curve",
        "bad-proposition-and-short-proof",
        "bad-point-and-short-proof",
    }
)
PROVABLE: Final = frozenset(
    {
        "valid",
        "other-message",
        "short-proof",
        "long-proof",
        "empty-proof",
        "response-out-of-range",
    }
)


def test_the_prover_refuses_every_refusal_row_whose_proposition_it_reaches() -> None:
    """A row whose proposition does not decode is `InvalidProposition`, holding the row's refusal whole. The others
    refuse a proof, which the prover does not read: each proves from 42, and `valid`'s proof is the row's own."""
    refused: set[str] = set()
    proved: set[str] = set()
    for row in SIGMA_REFUSALS["cases"]:
        name = row["name"]
        form = ok(cbor_decode(bytes.fromhex(row["proposition"])), name)
        message = bytes.fromhex(row["message"])
        ours = sigma_prove(form, [FORTY_TWO], message, vector_seed("refusals"))
        expected = wire(sigma_errors.SigmaError, row["outcome"]["error"]) if isinstance(row["outcome"], dict) else None
        if isinstance(expected, sigma_errors.InvalidProposition | sigma_errors.InvalidPoint):
            assert ours == Err(sigma_prover_errors.InvalidProposition(error=expected)), name
            refused.add(name)
        else:
            proof = ok(ours, name)
            assert sigma_verify(form, proof, message) == Ok(True), f"{name}: the verifier accepts it"
            assert name != "valid" or proof.hex() == row["proof"], "valid: the row's proof"
            proved.add(name)
    assert refused == REFUSED_PROPOSITIONS
    assert proved == PROVABLE


ORDER: Final = bytes.fromhex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
"""secp256k1's group order q."""


def test_secrets_that_satisfy_nothing_are_refused() -> None:
    """A secret is a big-endian integer of any length; outside `[1, q)` it witnesses nothing."""
    valid = next(c for c in SIGMA_REFUSALS["cases"] if c["name"] == "valid")
    form = ok(cbor_decode(bytes.fromhex(valid["proposition"])), "dlog(42·G)")
    unsatisfied = Err(sigma_prover_errors.UnsatisfiedProposition())
    for secrets in ([], [b""], [bytes(32)], [ORDER], [bytes([7])], [b"\x01" + ORDER]):
        assert sigma_prove(form, secrets, b"m", b"seed") == unsatisfied, secrets
    one = ok(sigma_prove(form, [FORTY_TWO], b"m", b"seed"), "42")
    assert sigma_prove(form, [bytes(39) + FORTY_TWO], b"m", b"seed") == Ok(one), "leading zeros"
    assert sigma_prove(form, [ORDER, FORTY_TWO], b"m", b"seed") == Ok(one), "q is left out"
    assert ok(sigma_prove(form, [FORTY_TWO], b"m", b"another seed"), "another seed") != one, "another seed"


def test_secrets_and_the_seed_read_alike_from_any_bytes_buffer() -> None:
    """A secret or the seed is the same from `bytes`, a `bytearray` (copied once however often it is named) or a
    `memoryview`, of bytes or of another format, contiguous or strided."""
    valid = next(c for c in SIGMA_REFUSALS["cases"] if c["name"] == "valid")
    form = ok(cbor_decode(bytes.fromhex(valid["proposition"])), "dlog(42·G)")
    padded = bytes(31) + FORTY_TWO
    one = ok(sigma_prove(form, [FORTY_TWO], b"m", b"seed"), "bytes")
    buffers: tuple[tuple[str, Buffer], ...] = (
        ("a bytearray", bytearray(FORTY_TWO)),
        ("a memoryview of bytes", memoryview(bytearray(padded))),
        ("a memoryview of 32-bit words", memoryview(padded).cast("I")),
    )
    for what, secret in buffers:
        assert sigma_prove(form, [secret], b"m", b"seed") == Ok(one), what
    for what, seed in (("a bytearray", bytearray(b"seed")), ("a memoryview", memoryview(b"xseed")[1:])):
        assert sigma_prove(form, [FORTY_TWO], b"m", seed) == Ok(one), f"the seed as {what}"
    shared = bytearray(FORTY_TWO)
    twice = ok(sigma_prove(form, [FORTY_TWO, FORTY_TWO], b"m", b"seed"), "42 twice")
    assert twice != one, "each usable secret enters the randomness"
    assert sigma_prove(form, [shared, shared], b"m", b"seed") == Ok(twice), "one bytearray named twice"
    strided: list[Buffer] = [memoryview(bytes([0, 7, 0, 0]))[1::2], FORTY_TWO]
    in_order = ok(sigma_prove(form, [bytes([7, 0]), FORTY_TWO], b"m", b"seed"), "7·256 and 42")
    assert sigma_prove(form, strided, b"m", b"seed") == Ok(in_order), "a strided view's bytes in order"
