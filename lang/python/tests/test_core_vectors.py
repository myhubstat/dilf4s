"""`canonical_encoding_v3.json` and `diagnostics_v1.json` through the Python API."""

import re
from enum import Enum
from typing import Final, Literal, assert_never, get_args

from dilf4s import Err, Ok
from dilf4s.core import (
    HASH_ALGORITHMS,
    Value,
    build_value,
    cbor_decode,
    cbor_encode,
    cbor_encode_within,
    cbor_encoded_length_within,
    content_hash,
    content_hash_within,
    digest,
    digest_from_hex,
    domain_tag,
    expand_message_xmd,
    hash_algorithm,
    json_parse,
    json_render,
    preview,
    tagged_hash,
)
from dilf4s.errors import canonical, decode_reason, encode, integer_bound, render, schema_reason
from dilf4s.errors import hash as hash_errors
from tests.support import Json, Mismatch, differs, err, failures, kind_of, load, ok, wire

V: Final = load("canonical_encoding_v3.json")
TAG: Final = V["contentHashTag"]
ALGORITHM: Final = V["contentHashAlgorithm"]


def test_json_cases() -> None:
    def check(c: Json) -> Mismatch | None:
        r = json_parse(c["json"])
        if "error" in c:
            return differs(c["json"][:60], "refusal", Err(wire(canonical.CanonicalError, c["error"])), r)
        v = ok(r, c["json"])
        reencoded = ok(cbor_encode(ok(cbor_decode(bytes.fromhex(c["cbor"])), "decode")), "re-encode").hex()
        got = (
            ok(cbor_encode(v), "encode").hex(),
            ok(content_hash(ALGORITHM, TAG, v), "hash").hex(),
            ok(json_render(v, 2**64 - 1), "render"),
            reencoded,
        )
        want = (c["cbor"], c["contentHash"], c["render"], c["cbor"])
        return differs(c["json"][:60], "cbor, content hash, render, decode then encode", want, got)

    assert failures(V["json"], check) == 138
    assert sum("error" in c for c in V["json"]) == 67, "the refusals among them"


def test_model_cases() -> None:
    def check(c: Json) -> Mismatch | None:
        v = ok(cbor_decode(bytes.fromhex(c["cbor"])), c["value"])
        got = (ok(cbor_encode(v), "encode").hex(), ok(content_hash(ALGORITHM, TAG, v), "hash").hex())
        return differs(c["value"], "cbor, content hash", (c["cbor"], c["contentHash"]), got)

    failures(V["model"], check)


def test_render_rejections() -> None:
    def check(c: Json) -> Mismatch | None:
        r = json_render(ok(cbor_decode(bytes.fromhex(c["cbor"])), c["cbor"][:40]), 2**64 - 1)
        return differs(c["cbor"][:40], "refusal", Err(wire(render.RenderError, c["error"])), r)

    assert failures(V["renderRejections"], check) == 3


class LimitEncoding(Enum):
    """A `limits` row's encoding (canonical-vectors.cddl's canonical-limit-encoding), parsed once from its text."""

    CBOR = "cbor"
    JSON = "json"
    CONTENT_HASH = "contentHash"


#: The encoding and rendering ceilings (limits.cddl), which a larger limit is applied as.
MAX_ENCODED_BYTES: Final = 2**31 - 9
MAX_RENDER_BYTES: Final = 2**29 - 24


def limit_value(c: Json) -> Value:
    """A limit row's value: its leaf, then each wrap, built with shared parts."""
    wraps: tuple[tuple[Literal["wrap"], bytes, int], ...] = tuple(
        ("wrap", bytes.fromhex(w["template"]), w["times"]) for w in c.get("steps", [])
    )
    return ok(build_value(bytes.fromhex(c["value"]), wraps), c["name"])


def limited(c: Json, encoding: LimitEncoding) -> Ok[object] | Err[object]:
    """A `limits` row's outcome: its output, or its whole refusal (`encode` for CBOR and the content hash, `render`
    for JSON)."""
    match c["outcome"]:
        case "accepted":
            match encoding:
                case LimitEncoding.CBOR | LimitEncoding.CONTENT_HASH:
                    return Ok(bytes.fromhex(c["output"]))
                case LimitEncoding.JSON:
                    return Ok(c["output"])
                case _:
                    assert_never(encoding)
        case {"encodeError": e}:
            assert "output" not in c, f"{c['name']}: a refusal has no output"
            return Err(wire(encode.EncodeError, e))
        case {"renderError": e}:
            assert "output" not in c, f"{c['name']}: a refusal has no output"
            return Err(wire(render.RenderError, e))
    msg = f"{c['name']}: no outcome {c['outcome']!r}"
    raise AssertionError(msg)


def test_limits() -> None:
    """Encoding, rendering, the content hash and CBOR length measurement match each row's exact outcome and output;
    where the limit is past the ceiling, so does the form without a limit."""
    encodings = [LimitEncoding(c["encoding"]) for c in V["limits"]]
    assert [encodings.count(e) for e in LimitEncoding] == [11, 12, 5], "CBOR, JSON and content hash rows"

    def check(c: Json) -> Mismatch | None:
        v = limit_value(c)
        encoding = LimitEncoding(c["encoding"])
        unbudgeted: Ok[object] | Err[object] | None = None
        match encoding:
            case LimitEncoding.CBOR:
                r: Ok[object] | Err[object] = cbor_encode_within(v, c["maxBytes"])
                measured = cbor_encoded_length_within(v, c["maxBytes"])
                length = Ok(len(r.value)) if isinstance(r, Ok) and isinstance(r.value, bytes) else r
                if (unmeasured := differs(c["name"], "measured length", length, measured)) is not None:
                    return unmeasured
                if c["maxBytes"] >= MAX_ENCODED_BYTES:
                    unbudgeted = cbor_encode(v)
            case LimitEncoding.JSON:
                r = json_render(v, c["maxBytes"])
            case LimitEncoding.CONTENT_HASH:
                r = content_hash_within(V["contentHashAlgorithm"], V["contentHashTag"], v, c["maxBytes"])
                if c["maxBytes"] >= MAX_ENCODED_BYTES:
                    unbudgeted = content_hash(V["contentHashAlgorithm"], V["contentHashTag"], v)
            case _:
                assert_never(encoding)
        expected = limited(c, encoding)
        if (
            unbudgeted is not None
            and (whole := differs(c["name"], "without a limit", expected, unbudgeted)) is not None
        ):
            return whole
        return differs(c["name"], "outcome", expected, r)

    assert failures(V["limits"], check) == 28


def test_cbor_rejections() -> None:
    def check(c: Json) -> Mismatch | None:
        r = cbor_decode(bytes.fromhex(c["cbor"]))
        return differs(c["cbor"][:40], "refusal", Err(wire(canonical.CanonicalError, c["error"])), r)

    assert failures(V["cborRejections"], check) == 80


EXEMPT: Final = {"TypeMismatch"}
"""The kinds no canonical row this harness executes reaches. TypeMismatch is a typed encoder's refusal: its rows are
`versioned_trie_v3.json`'s state-key "schema" outcomes, whose producer is the generated STATE_KEY codec (run by
lang/rust/core/tests/conformance.rs), and the `typedMaps` rows, a typed text-keyed map's. Python binds no generated
model codec or typed codec, so it accounts for those rows as exclusions
(`test_the_state_key_schema_rows_are_excluded_with_their_whole_outcome`,
`test_the_typed_map_rows_are_excluded_with_their_whole_outcome`), never as coverage."""


def test_every_canonical_error_kind_has_a_row() -> None:
    """Every kind is reached by a row this harness executes (the JSON, render and CBOR tests above), but the exempt."""
    executed = {c["error"]["kind"] for c in V["json"] if "error" in c}
    executed |= {c["error"]["cause"]["kind"] for c in V["renderRejections"] if c["error"]["kind"] == "Canonical"}
    executed |= {c["error"]["kind"] for c in V["cborRejections"]}
    assert executed.isdisjoint(EXEMPT), "an exempt kind a row reaches is covered by it, never exempt"
    assert executed | EXEMPT == set(get_args(canonical.CanonicalErrorKind))


STATE_KEY_PATTERN: Final = "[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*"
STATE_KEY_SIZE: Final = (1, 256)
"""The `.size` of versioned-trie.cddl's `state-key`, in UTF-8 bytes, checked before its pattern."""


def test_the_state_key_schema_rows_are_excluded_with_their_whole_outcome() -> None:
    """Harness exclusion: the 34 state-key "schema" outcomes are the generated STATE_KEY codec's (Rust's, run by
    lang/rust/core/tests/conformance.rs), which Python does not bind. Each row's outcome is still asserted whole:
    the TextLength of a key outside the schema's size, else the TypeMismatch of the pattern a key does not match, with
    its preview, else "accepted"."""
    assert STATE_KEY_PATTERN in get_args(decode_reason.ProfilePattern)
    rows = load("versioned_trie_v3.json")["stateKeys"]
    assert len(rows) == 34, "excluded: every state-key row's schema outcome"
    assert sum(c["schema"] != "accepted" for c in rows) == 23, "of which refused"
    lower, upper = STATE_KEY_SIZE

    def check(c: Json) -> Mismatch | None:
        key = c["key"]
        size = len(key.encode())
        expected: object = "accepted"
        if not lower <= size <= upper:
            expected = canonical.TypeMismatch(reason=schema_reason.TextLength(actual=size, lower=lower, upper=upper))
        elif not re.fullmatch(STATE_KEY_PATTERN, key):
            reason = schema_reason.PatternMismatch(pattern=STATE_KEY_PATTERN, actual=ok(preview(key), "preview"))
            expected = canonical.TypeMismatch(reason=reason)
        schema = c["schema"]
        recorded = "accepted" if schema == "accepted" else wire(canonical.CanonicalError, schema["error"])
        return differs(key[:60], "schema outcome", expected, recorded)

    assert failures(rows, check) == 34
    assert sum(len(c["key"].encode()) not in range(lower, upper + 1) for c in rows) == 4, "of which refused by size"


def outside(bits: int) -> canonical.CanonicalError:
    """A value outside 0..0, by its bit length: the typed encoder's refusal of it."""
    zero = integer_bound.Exact(value=0)
    return canonical.TypeMismatch(reason=schema_reason.IntegerRange(negative=False, bits=bits, lower=zero, upper=zero))


TYPED_MAPS: Final[dict[str, tuple[canonical.CanonicalError | encode.EncodeError | Literal["accepted"], str | None]]] = {
    "two values refused: the shorter key's, though code-point order puts it last": (outside(3), None),
    "two values refused, the shorter key given first: the shorter key's": (outside(3), None),
    "two values refused under keys of one UTF-8 length: the first in code-point order": (outside(3), None),
    "a key's UTF-8 length, not its UTF-16 length: 3 bytes before 4": (outside(1), None),
    "code-point order, not UTF-16 order: U+E000 before U+10000": (outside(1), None),
    "the budget passed at the shorter key's value, before the longer key's refused value": (
        encode.TooLarge(limit=1),
        None,
    ),
    "the budget passed at the shorter key, before the longer key's refused value": (encode.TooLarge(limit=3), None),
    "the longer key's refused value, once the shorter key fits": (outside(1), None),
    "the shorter key's refused value, before the budget passed at the longer key": (outside(3), None),
    "every value within it, at its weight: accepted, the keys in the encoded order": ("accepted", "a2617a0062616100"),
    "every value within it, one under its weight: the longer key passes the budget": (encode.TooLarge(limit=7), None),
    "a map past the entries its budget and allowance left can hold: refused by its count, the budget": (
        encode.TooLarge(limit=20),
        None,
    ),
    "a map within the entries its budget and allowance left can hold: the allowance passed at its third dropped key": (
        encode.TooLarge(limit=1 << 24),
        None,
    ),
    "nulls that spend the allowance exactly: accepted, each dropped": ("accepted", "a26161a06162a0"),
}
"""Every `typedMaps` row, by exact name, with its whole outcome and output."""


def test_the_typed_map_rows_are_excluded_with_their_whole_outcome() -> None:
    """Harness exclusion: the 14 `typedMaps` rows are a typed encoder's text-keyed map of integers in 0..0, or of maps
    of nulls (canonical-encoding.md section 2), run by the Scala, Rust, Go and TypeScript harnesses. Python binds no
    typed codec, so each row is left out by exact name, its whole recorded outcome and output still asserted."""
    rows = V["typedMaps"]
    assert len(rows) == 14, "excluded: every typed map row"
    assert {c["name"] for c in rows} == set(TYPED_MAPS), "the rows left out, by name"

    def check(c: Json) -> Mismatch | None:
        outcome = c["outcome"]
        match outcome:
            case "accepted":
                recorded: object = "accepted"
            case {"error": error}:
                recorded = wire(canonical.CanonicalError, error)
            case {"encodeError": error}:
                recorded = wire(encode.EncodeError, error)
            case _:
                return differs(c["name"], "an outcome's kind", "accepted, error or encodeError", outcome)
        return differs(c["name"], "outcome and output", TYPED_MAPS[c["name"]], (recorded, c.get("output")))

    assert failures(rows, check) == 14


def test_tagged_hashes_and_digests() -> None:
    for c in V["taggedHash"]:
        assert ok(tagged_hash(c["algorithm"], c["tag"], bytes.fromhex(c["message"])), "tagged").hex() == c["digest"], c
    for c in V["digests"]:
        assert ok(digest(c["algorithm"], bytes.fromhex(c["message"])), "digest").hex() == c["digest"], c


def hash_outcome(r: Ok[object] | Err[object]) -> tuple[str, int | None, str | None]:
    """A hash call's outcome as a row records it: "accepted", or the kind with its `offset` or `refusal`."""
    match r:
        case Ok(_):
            return ("accepted", None, None)
        case Err(hash_errors.InvalidHex(offset=o)):
            return ("InvalidHex", o, None)
        case Err(hash_errors.InvalidExpansion(refusal=x)):
            return ("InvalidExpansion", None, x)
        case Err(e):
            return (kind_of(e), None, None)


def test_domain_tags_algorithms_digest_hex_and_expansions() -> None:
    for c in V["domainTags"]:
        assert hash_outcome(domain_tag(c["tag"]))[0] == c["outcome"], repr(c["tag"])
    for c in V["algorithms"]:
        named = hash_algorithm(c["name"])
        assert hash_outcome(named)[0] == c["outcome"], repr(c["name"])
        if isinstance(named, Ok):
            assert named.value == c["name"]
    for c in V["digestHex"]:
        d = digest_from_hex(c["algorithm"], c["hex"])
        assert hash_outcome(d)[:2] == (c["outcome"], c.get("offset")), f"{c['algorithm']} {c['hex']!r}"
        if isinstance(d, Ok):
            assert d.value.hex() == c["hex"].removeprefix("0x").removeprefix("0X").lower()
    for c in V["expansions"]:
        x = expand_message_xmd(c["algorithm"], [bytes.fromhex(c["message"])], bytes.fromhex(c["dst"]), c["length"])
        assert hash_outcome(x) == (c["outcome"], None, c.get("refusal")), f"{c['algorithm']} {c['length']}"
        assert (x.value.hex() if isinstance(x, Ok) else None) == c.get("output")
    assert {c["name"] for c in V["algorithms"] if c["outcome"] == "accepted"} == set(HASH_ALGORITHMS)


def test_hash_refusals_name_their_algorithm_as_a_typed_member() -> None:
    assert digest_from_hex("SHA3-512", "ab") == Err(
        hash_errors.InvalidLength(algorithm="SHA3-512", expected=64, actual=1)
    )
    assert expand_message_xmd("BLAKE2b-512", [b""], b"", 32) == Err(
        hash_errors.InvalidExpansion(refusal="emptyDst", algorithm="BLAKE2b-512", limit=16320)
    )
    assert get_args(hash_errors.HashAlgorithm) == tuple(HASH_ALGORITHMS)


def test_every_hash_error_kind_has_a_row() -> None:
    pinned = {c["outcome"] for section in ("domainTags", "algorithms", "digestHex", "expansions") for c in V[section]}
    assert set(get_args(hash_errors.HashErrorKind)) <= pinned
    assert set(get_args(hash_errors.ExpansionRefusal)) <= {c.get("refusal") for c in V["expansions"]}


def test_a_preview_keeps_the_first_32_code_points_and_the_utf8_length() -> None:
    rows = load("diagnostics_v1.json")["previews"]
    assert len(rows) == 11
    for c in rows:
        e = err(json_parse(c["json"]), c["json"])
        assert isinstance(e, canonical.DuplicateKey), c["json"]
        assert (e.key.head, e.key.length, e.key.truncated) == (c["head"], c["length"], c["truncated"]), c["json"]
        assert ok(preview(e.key.head), "preview").head == c["head"]


def test_a_repeated_1_mib_member_name_is_a_preview() -> None:
    key = "k" * (1 << 20)
    e = err(json_parse(f'{{"{key}":1,"{key}":2}}'), "duplicate")
    assert isinstance(e, canonical.DuplicateKey)
    assert (len(e.key.head), e.key.length, e.key.truncated) == (32, 1 << 20, True)
    assert len(repr(e)) < 512, "a refusal renders boundedly"
