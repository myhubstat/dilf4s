"""Every refusal of an argument not of its type, whole: the host type the call takes there and the argument's place
(its position in the Python signature, a method's `self` not counted, and the element refused of a list or tuple),
or the receiver of a method a key of another scheme cannot answer, or a part of Python data `Value.of` cannot read. A
call whose own family holds a type mismatch (`encode`, `number`, `render`, `build`, `decode_refusal`) gives it so."""

from collections.abc import Callable
from typing import Final

import pytest

from dilf4s import Err, Ok, Preview, Value, core, jlvm, proofs, signing
from dilf4s.errors import build, canonical, decode_refusal, encode, number, render, schema_reason
from dilf4s.errors import hash as hash_errors
from tests.support import argument, load, mismatch, ok, untyped
from tests.test_proofs_vectors import SMALL, Traced, in_own_tracer

G: Final = bytes.fromhex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
"""secp256k1's generator, compressed: a key and a point that decode."""
R32: Final = bytes(32)
NULL: Final = Value.null()
TAGGED: Final = ok(proofs.MerkleHashing.tagged(), "tagged")
RFC6962: Final = ok(proofs.MerkleHashing.rfc6962(), "rfc6962")
SHA512: Final = ok(proofs.MerkleHashing.tagged("SHA-512"), "SHA-512")
TRIE: Final = ok(proofs.TrieHashing.of(), "trie")
MODE: Final = ok(proofs.KeyMode.fixed(1), "mode")
VT: Final = ok(proofs.VersionedTrie.of(ok(proofs.VersionKey.unsigned_long(), "key")), "vt")
BYTES_VT: Final = ok(proofs.VersionedTrie.of(ok(proofs.VersionKey.bytes(4), "key")), "bytes vt")
HEAD: Final = proofs.VersionedHead(version=0, state_root=R32, history_root=R32)
PROGRAM: Final = ok(jlvm.parse('{"+": [1, 2]}'), "program")
ED25519: Final = ok(signing.SigningKey.from_seed("Ed25519", R32), "Ed25519")
BIP340: Final = ok(signing.SigningKey.from_seed("BIP-340", bytes(range(1, 33))), "BIP-340")
BLS: Final = ok(signing.SigningKey.from_seed("BLS12-381-PoP", R32), "BLS")
BLS_KEY: Final = ok(BLS.verifying_key(), "BLS key")
EXTENDED: Final = ok(signing.ExtendedKey.bip32_master(R32), "extended")
VRF: Final = ok(signing.VrfSigningKey.from_seed("ECVRF-EDWARDS25519-SHA512-TAI", R32), "vrf")
KES: Final = ok(signing.Kes.sum("BLAKE2b-256", 1), "kes")
KES_KEY: Final = ok(KES.generate(R32), "kes key")
LEAF: Final = ok(signing.SigmaProposition.dlog(G), "leaf")
PHRASE: Final = ok(signing.mnemonic_from_entropy(bytes(16)), "phrase")
PMT: Final = ok(proofs.PoseidonMerkleProof.of(0, [0]), "a proof of depth 1")
SP1: Final = ok(proofs.Groth16VerifyingKey.sp1(), "sp1")
PROOF: Final = (1).to_bytes(32, "big") + (2).to_bytes(32, "big") + b"\x01" * 192
"""A proof starting with BN254's G1 generator: it passes Rust's own checks, so the inputs are read next."""
VERIFIED_TRIE: Final = ok(proofs.trie_check(TRIE, MODE, TRIE.empty, ok(Value.array([]), "[]")), "verified")
REPLICA: Final = ok(proofs.Replica.empty(VT), "replica")
RELEASED: Final = memoryview(b"")
RELEASED.release()


def verified_state() -> proofs.VerifiedState:
    """A state proof of the vectors, checked."""
    versioned = load("versioned_trie_v3.json")
    current = next(p for p in versioned["proofs"] if p["kind"] == "state")
    proof = ok(core.cbor_decode(bytes.fromhex(current["cbor"])), "proof")
    return ok(VT.verify_state(bytes.fromhex(versioned["root"]), proof), "state")


STATE: Final = verified_state()


def of_another_algorithm() -> tuple[proofs.InclusionProof, proofs.ConsistencyProof]:
    """Proofs over SHA-512, which a SHA-256 hashing does not take."""
    return ok(proofs.InclusionProof.of(SHA512, 0, 1, []), "inclusion"), ok(
        proofs.ConsistencyProof.of(SHA512, 1, 1, []), "c"
    )


INCLUSION, CONSISTENCY = of_another_algorithm()
OWN_INCLUSION: Final = ok(proofs.InclusionProof.of(TAGGED, 0, 1, []), "own inclusion")

type Call = Callable[[], object]


def arg(expected: schema_reason.HostType, position: int, element: int | None = None) -> Err[canonical.TypeMismatch]:
    return mismatch(argument(expected, position, element))


CASES: Final[list[tuple[str, Call, object]]] = [
    # core: each helper, by the host type and place it refuses
    (
        "cbor_encode value",
        lambda: core.cbor_encode(untyped(1)),
        Err(encode.TypeMismatch(reason=argument("value", 0))),
    ),
    ("cbor_decode bytes", lambda: core.cbor_decode(untyped("x")), arg("bytes", 0)),
    ("cbor_decode released view", lambda: core.cbor_decode(RELEASED), arg("bytes", 0)),
    ("cbor_decode_with_limit depth", lambda: core.cbor_decode_with_limit(b"", -1), arg("uint64", 1)),
    ("json_parse text", lambda: core.json_parse(untyped(b"1")), arg("text", 0)),
    ("json_parse_with_max_scale u32", lambda: core.json_parse_with_max_scale("1", 2**32), arg("uint32", 1)),
    (
        "json_parse_with_max_scale bound",
        lambda: core.json_parse_with_max_scale("1", 10**6),
        mismatch(schema_reason.ScaleBound(actual=10**6, maximum=10_000)),
    ),
    (
        "value_commitment value",
        lambda: core.value_commitment(untyped(b"")),
        Err(encode.TypeMismatch(reason=argument("value", 0))),
    ),
    ("hash_algorithm text", lambda: core.hash_algorithm(untyped(1)), arg("text", 0)),
    ("hash_sizes algorithm", lambda: core.hash_sizes(untyped(1)), arg("hashAlgorithm", 0)),
    ("domain_tag text", lambda: core.domain_tag(untyped(1)), arg("text", 0)),
    ("digest algorithm", lambda: core.digest(untyped(1), b""), arg("hashAlgorithm", 0)),
    ("digest data", lambda: core.digest("SHA-256", untyped(1)), arg("bytes", 1)),
    ("hash_parts parts", lambda: core.hash_parts("SHA-256", untyped(b"")), arg("array", 1)),
    ("hash_parts part", lambda: core.hash_parts("SHA-256", untyped([b"", 1])), arg("bytes", 1, 1)),
    ("tagged_hash tag", lambda: core.tagged_hash("SHA-256", untyped(1), b""), arg("domainTag", 1)),
    ("tagged_hash message", lambda: core.tagged_hash("SHA-256", "a/v1", untyped(1)), arg("bytes", 2)),
    (
        "content_hash value",
        lambda: core.content_hash("SHA-256", "a/v1", untyped(1)),
        Err(encode.TypeMismatch(reason=argument("value", 2))),
    ),
    (
        "content_hash_within limit",
        lambda: core.content_hash_within("SHA-256", "a/v1", NULL, untyped("1")),
        Err(encode.TypeMismatch(reason=argument("integer", 3))),
    ),
    ("expand_message_xmd part", lambda: core.expand_message_xmd("SHA-256", untyped([1]), b"", 1), arg("bytes", 1, 0)),
    ("expand_message_xmd dst", lambda: core.expand_message_xmd("SHA-256", [], untyped(1), 1), arg("bytes", 2)),
    ("expand_message_xmd length", lambda: core.expand_message_xmd("SHA-256", [], b"", -1), arg("uint64", 3)),
    ("digest_from_hex text", lambda: core.digest_from_hex("SHA-256", untyped(1)), arg("text", 1)),
    ("preview text", lambda: core.preview(untyped(1)), arg("text", 0)),
    # the encode family
    (
        "cbor_encode_within value",
        lambda: core.cbor_encode_within(untyped(1), 1),
        Err(encode.TypeMismatch(reason=argument("value", 0))),
    ),
    (
        "cbor_encode_within limit",
        lambda: core.cbor_encode_within(NULL, untyped(1.0)),
        Err(encode.TypeMismatch(reason=argument("integer", 1))),
    ),
    (
        "cbor_encoded_length_within limit",
        lambda: core.cbor_encoded_length_within(NULL, untyped("1")),
        Err(encode.TypeMismatch(reason=argument("integer", 1))),
    ),
    # any int is a limit: a negative one is 0, one past every encoding is the ceiling
    ("cbor_encode_within negative", lambda: core.cbor_encode_within(NULL, -1), Err(encode.TooLarge(limit=0))),
    (
        "value_commitment_within negative",
        lambda: core.value_commitment_within(NULL, -(2**70)),
        Err(encode.TooLarge(limit=0)),
    ),
    ("cbor_encode_within over", lambda: core.cbor_encode_within(NULL, 0), Err(encode.TooLarge(limit=0))),
    (
        "cbor_encoded_length_within over",
        lambda: core.cbor_encoded_length_within(NULL, 0),
        Err(encode.TooLarge(limit=0)),
    ),
    # the render family
    (
        "json_render value",
        lambda: core.json_render(untyped(1), 10),
        Err(render.Canonical(cause=canonical.TypeMismatch(reason=argument("value", 0)))),
    ),
    (
        "json_render limit",
        lambda: core.json_render(NULL, untyped("1")),
        Err(render.Canonical(cause=canonical.TypeMismatch(reason=argument("integer", 1)))),
    ),
    ("json_render negative", lambda: core.json_render(NULL, -1), Err(render.TooLarge(limit=0))),
    ("json_render over", lambda: core.json_render(NULL, 3), Err(render.TooLarge(limit=3))),
    (
        "json_render bytes",
        lambda: core.json_render(ok(Value.bytes(b""), "bytes"), 10),
        Err(render.Canonical(cause=canonical.NotJsonRepresentable(what="bytes"))),
    ),
    # the build family: a step by its place among the steps
    (
        "build_value leaf",
        lambda: core.build_value(untyped(1), []),
        Err(build.Canonical(cause=canonical.TypeMismatch(reason=argument("bytes", 0)))),
    ),
    (
        "build_value steps",
        lambda: core.build_value(b"\xf6", untyped(1)),
        Err(build.Canonical(cause=canonical.TypeMismatch(reason=argument("array", 1)))),
    ),
    *(
        (
            f"build_value step {ascii(steps)[:40]}",
            (lambda steps=steps: core.build_value(b"\xf6", untyped(steps))),
            Err(build.Canonical(cause=canonical.TypeMismatch(reason=argument("buildStep", 1, len(steps) - 1)))),
        )
        for steps in (
            [1],
            [("wrap", 1, 1)],
            [("wrap", b"\xf6", -1)],
            [("copies", -1)],
            [("copies", 1, 2, 3)],
            [("copies", 1), ("x", 1)],
            [("copies", 1), (1, 1)],
            [()],
            [("wrap",)],
            [("copies", 1, 2)],
            # a step of one item is refused by its count, its label (1 MiB, holding surrogates) never read
            [("\ud800" * (1 << 20),)],
            # a label holding a surrogate is none, whatever its repair would read
            [("copies\ud800", 1)],
        )
    ),
    # Value
    ("Value.bool", lambda: Value.bool(untyped(1)), arg("boolean", 0)),
    ("Value.int", lambda: Value.int(untyped("1")), arg("integer", 0)),
    ("Value.text", lambda: Value.text(untyped(1)), arg("text", 0)),
    ("Value.bytes", lambda: Value.bytes(untyped("x")), arg("bytes", 0)),
    ("Value.array", lambda: Value.array(untyped(1)), arg("array", 0)),
    ("Value.array element", lambda: Value.array(untyped([NULL, 1])), arg("value", 0, 1)),
    ("Value.map", lambda: Value.map(untyped([])), arg("map", 0)),
    ("Value.map key", lambda: Value.map(untyped({1: NULL})), arg("map", 0)),
    ("Value.map value", lambda: Value.map(untyped({"a": 1})), arg("map", 0)),
    ("Value.of root", lambda: Value.of(untyped(1.5)), arg("value", 0)),
    ("Value.of root view", lambda: Value.of(RELEASED), arg("bytes", 0)),
    ("Value.of part", lambda: Value.of(untyped([1.5])), mismatch(schema_reason.ValueType(expected="value"))),
    (
        "Value.of deep part",
        lambda: Value.of(untyped({"a": [set()]})),
        mismatch(schema_reason.ValueType(expected="value")),
    ),
    ("Value.of key", lambda: Value.of(untyped({1: 2})), mismatch(schema_reason.ValueType(expected="text"))),
    ("Value.of part view", lambda: Value.of([RELEASED]), mismatch(schema_reason.ValueType(expected="bytes"))),
    (
        "Value.number denominator",
        lambda: Value.number(1, untyped(1.5)),
        Err(number.TypeMismatch(reason=argument("integer", 1))),
    ),
    (
        "Value.to_python limit",
        lambda: NULL.to_python(-1),
        Err(decode_refusal.Canonical(cause=canonical.TypeMismatch(reason=argument("uint64", 0)))),
    ),
    # JLVM
    ("jlvm.parse", lambda: jlvm.parse(untyped(1)), arg("text", 0)),
    ("jlvm.parse_value", lambda: jlvm.parse_value(untyped(1)), arg("text", 0)),
    ("jlvm.from_canonical", lambda: jlvm.from_canonical(untyped(1)), arg("value", 0)),
    ("jlvm.decode", lambda: jlvm.decode(untyped(1)), arg("bytes", 0)),
    ("jlvm.render", lambda: jlvm.render(untyped(1)), arg("program", 0)),
    ("jlvm.compile", lambda: jlvm.compile(untyped(1)), arg("programSource", 0)),
    ("jlvm.compile released view", lambda: jlvm.compile(RELEASED), arg("bytes", 0)),
    ("jlvm.evaluate released data view", lambda: jlvm.evaluate(PROGRAM, RELEASED), arg("bytes", 1)),
    ("jlvm.evaluate program", lambda: jlvm.evaluate(untyped(1), NULL), arg("givenProgram", 0)),
    ("jlvm.evaluate data", lambda: jlvm.evaluate(PROGRAM, untyped(1)), arg("givenData", 1)),
    ("jlvm.evaluate bindings", lambda: jlvm.evaluate(PROGRAM, NULL, untyped([])), arg("bindings", 2)),
    ("jlvm.evaluate binding name", lambda: jlvm.evaluate(PROGRAM, NULL, untyped({1: NULL})), arg("bindings", 2)),
    ("jlvm.evaluate binding value", lambda: jlvm.evaluate(PROGRAM, NULL, untyped({"a": 1})), arg("bindings", 2)),
    ("jlvm.evaluate gas", lambda: jlvm.evaluate(PROGRAM, NULL, None, untyped("1")), arg("integer", 3)),
    ("Program.id", lambda: PROGRAM.id(untyped(1)), arg("hashAlgorithm", 0)),
    # signing
    ("verify scheme", lambda: signing.verify(untyped(1), b"", b"", b""), arg("signatureScheme", 0)),
    ("verify key", lambda: signing.verify("Ed25519", untyped(1), b"", b""), arg("bytes", 1)),
    ("verify message", lambda: signing.verify("Ed25519", b"", untyped(1), b""), arg("bytes", 2)),
    ("verify signature", lambda: signing.verify("Ed25519", b"", b"", untyped(1)), arg("bytes", 3)),
    ("decode_verifying_key key", lambda: signing.decode_verifying_key("Ed25519", untyped(1)), arg("bytes", 1)),
    ("bls_aggregate", lambda: signing.bls_aggregate(untyped(b"")), arg("array", 0)),
    ("bls_aggregate signature", lambda: signing.bls_aggregate(untyped([1])), arg("bytes", 0, 0)),
    (
        "bls_aggregate later signature after a short one",
        lambda: signing.bls_aggregate(untyped([b"", 1])),
        arg("bytes", 0, 1),
    ),
    (
        "bls_fast_aggregate_verify key",
        lambda: signing.bls_fast_aggregate_verify(untyped([1]), b"", b""),
        arg("bytes", 0, 0),
    ),
    (
        "bls_fast_aggregate_verify message",
        lambda: signing.bls_fast_aggregate_verify([], untyped(1), b""),
        arg("bytes", 1),
    ),
    ("bls_aggregate_verify pair", lambda: signing.bls_aggregate_verify(untyped([1]), b""), arg("array", 0, 0)),
    ("bls_aggregate_verify key", lambda: signing.bls_aggregate_verify(untyped([(1, b"")]), b""), arg("bytes", 0, 0)),
    (
        "bls_aggregate_verify message",
        lambda: signing.bls_aggregate_verify(untyped([(BLS_KEY, b""), (BLS_KEY, 1)]), b""),
        arg("bytes", 0, 1),
    ),
    ("bls_aggregate_verify signature", lambda: signing.bls_aggregate_verify([], untyped(1)), arg("bytes", 1)),
    ("bls_batch_verify triple", lambda: signing.bls_batch_verify(untyped([(1, 2, 3, 4)])), arg("array", 0, 0)),
    ("bls_batch_verify key", lambda: signing.bls_batch_verify(untyped([(1, b"", b"")])), arg("bytes", 0, 0)),
    ("bls_pop_verify key", lambda: signing.bls_pop_verify(untyped(1), b""), arg("bytes", 0)),
    # every argument's type before any width: a later argument of another type, after an earlier one of another width
    (
        "bls_fast_aggregate_verify message after a short key",
        lambda: signing.bls_fast_aggregate_verify([b""], untyped(1), b""),
        arg("bytes", 1),
    ),
    (
        "bls_aggregate_verify signature after a short key",
        lambda: signing.bls_aggregate_verify([(b"", b"")], untyped(1)),
        arg("bytes", 1),
    ),
    (
        "bls_batch_verify later triple after a short key",
        lambda: signing.bls_batch_verify(untyped([(b"", b"", b""), (1, b"", b"")])),
        arg("bytes", 0, 1),
    ),
    ("bls_pop_verify proof after a short key", lambda: signing.bls_pop_verify(b"", untyped(1)), arg("bytes", 1)),
    ("ecrecover_address digest", lambda: signing.ecrecover_address(untyped(1), b""), arg("bytes", 0)),
    (
        "ecrecover_address signature after a short digest",
        lambda: signing.ecrecover_address(bytes(31), untyped(1)),
        arg("bytes", 1),
    ),
    ("eth_address_of_key", lambda: signing.eth_address_of_key(untyped(1)), arg("bytes", 0)),
    ("SigningKey.from_seed scheme", lambda: signing.SigningKey.from_seed(untyped(1), R32), arg("signingScheme", 0)),
    ("SigningKey.from_seed seed", lambda: signing.SigningKey.from_seed("Ed25519", untyped(1)), arg("bytes", 1)),
    ("SigningKey.from_bytes key", lambda: signing.SigningKey.from_bytes("Ed25519", untyped(1)), arg("bytes", 1)),
    ("SigningKey.bls_derive_master", lambda: signing.SigningKey.bls_derive_master(untyped(1)), arg("bytes", 0)),
    ("sign message", lambda: ED25519.sign(untyped(1)), arg("bytes", 0)),
    ("sign no randomness", lambda: ED25519.sign(b"", R32), arg("noRandomness", 1)),
    ("sign randomness absent", lambda: BIP340.sign(R32), arg("randomness", 1)),
    ("sign randomness not bytes", lambda: BIP340.sign(R32, untyped(1)), arg("randomness", 1)),
    ("sign randomness released", lambda: BIP340.sign(R32, RELEASED), arg("randomness", 1)),
    ("pop_prove receiver", ED25519.pop_prove, mismatch(schema_reason.ReceiverType(expected="blsSigningKey"))),
    (
        "bls_derive_child receiver",
        lambda: ED25519.bls_derive_child(0),
        mismatch(schema_reason.ReceiverType(expected="blsSigningKey")),
    ),
    ("bls_derive_child index", lambda: BLS.bls_derive_child(untyped("0")), arg("integer", 0)),
    ("parse_path", lambda: signing.parse_path(untyped(1)), arg("text", 0)),
    ("WordList.of words", lambda: signing.WordList.of(untyped("words")), arg("array", 0)),
    ("WordList.of separator", lambda: signing.WordList.of(["x"] * 5, untyped(1)), arg("text", 1)),
    ("mnemonic_from_entropy entropy", lambda: signing.mnemonic_from_entropy(untyped(1)), arg("bytes", 0)),
    ("mnemonic_from_entropy words", lambda: signing.mnemonic_from_entropy(bytes(16), untyped([])), arg("wordList", 1)),
    ("mnemonic_to_entropy phrase", lambda: signing.mnemonic_to_entropy(untyped(1)), arg("text", 0)),
    ("mnemonic_to_entropy words", lambda: signing.mnemonic_to_entropy(PHRASE, untyped(1)), arg("wordList", 1)),
    ("mnemonic_to_seed words", lambda: signing.mnemonic_to_seed(PHRASE, None, untyped(1)), arg("wordList", 2)),
    ("ExtendedKey.slip10_master", lambda: signing.ExtendedKey.slip10_master(untyped(1)), arg("bytes", 0)),
    ("ExtendedKey.bip32_master", lambda: signing.ExtendedKey.bip32_master(untyped(1)), arg("bytes", 0)),
    ("icarus_from_entropy entropy", lambda: signing.ExtendedKey.icarus_from_entropy(untyped(1)), arg("bytes", 0)),
    (
        "icarus_from_entropy passphrase",
        lambda: signing.ExtendedKey.icarus_from_entropy(bytes(16), untyped(1)),
        arg("text", 1),
    ),
    ("ExtendedKey.icarus_root", lambda: signing.ExtendedKey.icarus_root(untyped(1)), arg("bytes", 0)),
    ("ExtendedKey.child str", lambda: EXTENDED.child(untyped("0")), arg("childIndex", 0)),
    ("ExtendedKey.child bool", lambda: EXTENDED.child(untyped(True)), arg("childIndex", 0)),
    ("ExtendedKey.derive", lambda: EXTENDED.derive(untyped(1)), arg("text", 0)),
    ("bip32_public_child key", lambda: signing.bip32_public_child(untyped(1), R32, 0), arg("bytes", 0)),
    ("bip32_public_child chain code", lambda: signing.bip32_public_child(G, untyped(1), 0), arg("bytes", 1)),
    ("bip32_public_child index", lambda: signing.bip32_public_child(G, R32, untyped("0")), arg("childIndex", 2)),
    ("vrf_verify suite", lambda: signing.vrf_verify(untyped("x"), b"", b"", b""), arg("vrfSuite", 0)),
    (
        "vrf_verify proof",
        lambda: signing.vrf_verify("ECVRF-EDWARDS25519-SHA512-TAI", b"", b"", untyped(1)),
        arg("bytes", 3),
    ),
    ("VrfSigningKey.from_seed suite", lambda: signing.VrfSigningKey.from_seed(untyped(1), R32), arg("vrfSuite", 0)),
    (
        "VrfSigningKey.from_bytes key",
        lambda: signing.VrfSigningKey.from_bytes("ECVRF-EDWARDS25519-SHA512-TAI", untyped(1)),
        arg("bytes", 1),
    ),
    ("VrfSigningKey.prove", lambda: VRF.prove(untyped(1)), arg("bytes", 0)),
    ("Kes.sum algorithm", lambda: signing.Kes.sum(untyped(1), 1), arg("hashAlgorithm", 0)),
    ("Kes.sum height", lambda: signing.Kes.sum("SHA-256", -1), arg("uint32", 1)),
    ("Kes.product sub height", lambda: signing.Kes.product("SHA-256", 1, -1), arg("uint32", 2)),
    ("Kes.cardano depth", lambda: signing.Kes.cardano(2**32), arg("uint32", 0)),
    ("Kes.verify key", lambda: KES.verify(untyped(1), 0, b"", b""), arg("bytes", 0)),
    ("Kes.verify period", lambda: KES.verify(b"", 2**63, b"", b""), arg("int64", 1)),
    ("Kes.generate", lambda: KES.generate(untyped(1)), arg("bytes", 0)),
    ("Kes.load period", lambda: KES.load(b"", untyped("0")), arg("int64", 1)),
    ("KesKey.sign", lambda: KES_KEY.sign(untyped(1)), arg("bytes", 0)),
    ("KesKey.evolve_to", lambda: KES_KEY.evolve_to(-(2**63) - 1), arg("int64", 0)),
    ("SigmaProposition.dlog", lambda: signing.SigmaProposition.dlog(untyped(1)), arg("bytes", 0)),
    ("SigmaProposition.dh_tuple v", lambda: signing.SigmaProposition.dh_tuple(G, G, G, untyped(1)), arg("bytes", 3)),
    ("SigmaProposition.and_", lambda: signing.SigmaProposition.and_(untyped(1)), arg("array", 0)),
    (
        "SigmaProposition.and_ child",
        lambda: signing.SigmaProposition.and_(untyped([LEAF, 1])),
        arg("sigmaProposition", 0, 1),
    ),
    ("SigmaProposition.threshold k", lambda: signing.SigmaProposition.threshold(-1, [LEAF]), arg("uint64", 0)),
    (
        "SigmaProposition.threshold child",
        lambda: signing.SigmaProposition.threshold(1, untyped([1])),
        arg("sigmaProposition", 1, 0),
    ),
    ("SigmaProposition.from_value", lambda: signing.SigmaProposition.from_value(untyped(1)), arg("value", 0)),
    ("sigma_verify proposition", lambda: signing.sigma_verify(untyped(1), b"", b""), arg("sigmaProposition", 0)),
    ("sigma_verify proof", lambda: signing.sigma_verify(LEAF, untyped(1), b""), arg("bytes", 1)),
    ("sigma_verify_dlog proof", lambda: signing.sigma_verify_dlog(G, b"", untyped(1)), arg("bytes", 2)),
    ("sigma_prove proposition", lambda: signing.sigma_prove(untyped(1), [], b"", b""), arg("sigmaProposition", 0)),
    ("sigma_prove secrets", lambda: signing.sigma_prove(LEAF, untyped(b""), b"", b""), arg("array", 1)),
    ("sigma_prove secret", lambda: signing.sigma_prove(LEAF, untyped([b"", 1]), b"", b""), arg("bytes", 1, 1)),
    ("sigma_prove message", lambda: signing.sigma_prove(LEAF, [], untyped(1), b""), arg("bytes", 2)),
    ("sigma_prove seed", lambda: signing.sigma_prove(LEAF, [], b"", untyped(1)), arg("bytes", 3)),
    # Merkle trees
    ("MerkleHashing.tagged algorithm", lambda: proofs.MerkleHashing.tagged(untyped(1)), arg("hashAlgorithm", 0)),
    ("MerkleHashing.leaf_hash value", lambda: TAGGED.leaf_hash(untyped(b"")), arg("value", 0)),
    ("MerkleHashing.leaf_hash bytes", lambda: RFC6962.leaf_hash(untyped(NULL)), arg("bytes", 0)),
    ("MerkleHashing.node_hash right", lambda: TAGGED.node_hash(R32, untyped(1)), arg("bytes", 1)),
    ("merkle_root hashing", lambda: proofs.merkle_root(untyped(1), []), arg("merkleHashing", 0)),
    ("merkle_root leaves", lambda: proofs.merkle_root(TAGGED, untyped(1)), arg("array", 1)),
    (
        "merkle_inclusion_proof hashing",
        lambda: proofs.merkle_inclusion_proof(untyped(1), [], 0),
        arg("merkleHashing", 0),
    ),
    ("merkle_inclusion_proof leaves", lambda: proofs.merkle_inclusion_proof(TAGGED, untyped(1), 0), arg("array", 1)),
    (
        "merkle_inclusion_proof index",
        lambda: proofs.merkle_inclusion_proof(TAGGED, [], untyped("0")),
        arg("uint64", 2),
    ),
    (
        "merkle_inclusion_proof leaf",
        lambda: proofs.merkle_inclusion_proof(TAGGED, untyped([R32, 1]), 0),
        arg("bytes", 1, 1),
    ),
    (
        "merkle_consistency_proof size",
        lambda: proofs.merkle_consistency_proof(TAGGED, [], untyped(0.0)),
        arg("uint64", 2),
    ),
    (
        "merkle_consistency_proof leaf",
        lambda: proofs.merkle_consistency_proof(TAGGED, untyped([1]), 0),
        arg("bytes", 1, 0),
    ),
    ("InclusionProof.decode form", lambda: proofs.InclusionProof.decode(TAGGED, untyped(1)), arg("value", 1)),
    ("InclusionProof.of index", lambda: proofs.InclusionProof.of(TAGGED, -1, 1, []), arg("uint64", 1)),
    ("InclusionProof.of path", lambda: proofs.InclusionProof.of(TAGGED, 0, 1, untyped([1])), arg("bytes", 3, 0)),
    ("ConsistencyProof.of new size", lambda: proofs.ConsistencyProof.of(TAGGED, 0, -1, []), arg("uint64", 2)),
    (
        "merkle_check_inclusion proof",
        lambda: proofs.merkle_check_inclusion(TAGGED, R32, R32, untyped(1)),
        arg("inclusionProof", 3),
    ),
    (
        "merkle_check_inclusion algorithm",
        lambda: proofs.merkle_check_inclusion(TAGGED, R32, R32, INCLUSION),
        arg("proofOfAlgorithm", 3),
    ),
    (
        "merkle_verify_inclusion leaf",
        lambda: proofs.merkle_verify_inclusion(TAGGED, R32, untyped(1), OWN_INCLUSION),
        arg("bytes", 2),
    ),
    (
        "merkle_check_consistency proof",
        lambda: proofs.merkle_check_consistency(TAGGED, R32, R32, untyped(1)),
        arg("consistencyProof", 3),
    ),
    (
        "merkle_verify_consistency algorithm",
        lambda: proofs.merkle_verify_consistency(TAGGED, R32, R32, CONSISTENCY),
        arg("proofOfAlgorithm", 3),
    ),
    ("merkle_verify size", lambda: proofs.merkle_verify(TAGGED, R32, untyped("1"), NULL, NULL), arg("integer", 2)),
    ("merkle_verify leaf", lambda: proofs.merkle_verify(TAGGED, R32, 1, untyped(1), NULL), arg("value", 3)),
    ("merkle_verify bytes leaf", lambda: proofs.merkle_verify(RFC6962, R32, 1, untyped(NULL), NULL), arg("bytes", 3)),
    ("merkle_verify proof", lambda: proofs.merkle_verify(TAGGED, R32, 1, NULL, untyped(1)), arg("value", 4)),
    (
        "merkle_consistency_verify new size",
        lambda: proofs.merkle_consistency_verify(TAGGED, R32, 1, R32, untyped(-1.0), NULL),
        arg("integer", 4),
    ),
    (
        "merkle_consistency_verify proof",
        lambda: proofs.merkle_consistency_verify(TAGGED, R32, 1, R32, 1, untyped(1)),
        arg("value", 5),
    ),
    ("merkle_head form", lambda: proofs.merkle_head(TAGGED, untyped(1)), arg("value", 1)),
    ("merkle_head head", lambda: proofs.merkle_head(TAGGED, NULL, untyped("tail")), arg("merkleHead", 2)),
    ("merkle_head head no str", lambda: proofs.merkle_head(TAGGED, NULL, untyped(2)), arg("merkleHead", 2)),
    # tries
    ("TrieHashing.of algorithm", lambda: proofs.TrieHashing.of(untyped(1)), arg("hashAlgorithm", 0)),
    ("TrieHashing.value_hash", lambda: TRIE.value_hash(untyped(1)), arg("value", 0)),
    ("TrieHashing.leaf_hash bits", lambda: TRIE.leaf_hash(-1, b"", R32), arg("uint64", 0)),
    ("TrieHashing.leaf_hash segment", lambda: TRIE.leaf_hash(8, b"", R32), arg("segment", 1)),
    ("TrieHashing.leaf_hash padding", lambda: TRIE.leaf_hash(1, b"\x01", R32), arg("segment", 1)),
    ("TrieHashing.leaf_hash value hash", lambda: TRIE.leaf_hash(8, b"\x00", untyped(1)), arg("bytes", 2)),
    ("TrieHashing.branch_hash right", lambda: TRIE.branch_hash(0, b"", None, None, untyped(1)), arg("bytes", 4)),
    ("KeyMode.fixed", lambda: proofs.KeyMode.fixed(-1), arg("uint64", 0)),
    ("KeyMode.variable", lambda: proofs.KeyMode.variable(untyped("8")), arg("uint64", 0)),
    ("KeyMode.from_value", lambda: proofs.KeyMode.from_value(untyped(1)), arg("value", 0)),
    ("KeyMode.check_key", lambda: MODE.check_key(untyped(1)), arg("bytes", 0)),
    ("trie_root hashing", lambda: proofs.trie_root(untyped(1), MODE, []), arg("trieHashing", 0)),
    ("trie_root mode", lambda: proofs.trie_root(TRIE, untyped(1), []), arg("keyMode", 1)),
    (
        "trie_root entry",
        lambda: proofs.trie_root(TRIE, MODE, untyped([(b"k", R32), (b"k", 1)])),
        arg("keyValueHash", 2, 1),
    ),
    ("trie_prove hashing", lambda: proofs.trie_prove(untyped(1), MODE, []), arg("trieHashing", 0)),
    ("trie_prove mode", lambda: proofs.trie_prove(TRIE, untyped(1), []), arg("keyMode", 1)),
    ("trie_prove entry", lambda: proofs.trie_prove(TRIE, MODE, untyped([(b"k", 1)])), arg("keyValueHash", 2, 0)),
    ("trie_prove keys", lambda: proofs.trie_prove(TRIE, MODE, [], untyped(None)), arg("array", 3)),
    ("trie_prove key", lambda: proofs.trie_prove(TRIE, MODE, [], untyped([1])), arg("bytes", 3, 0)),
    ("trie_prove prefix", lambda: proofs.trie_prove(TRIE, MODE, [], [], untyped([b"", 1])), arg("bytes", 4, 1)),
    ("trie_prove range", lambda: proofs.trie_prove(TRIE, MODE, [], [], [], untyped([b""])), arg("mapEntry", 5, 0)),
    ("trie_prove until", lambda: proofs.trie_prove(TRIE, MODE, [], [], [], untyped([(b"", 1)])), arg("bytes", 5, 0)),
    ("trie_verify claimed", lambda: proofs.trie_verify(TRIE, MODE, R32, b"k", untyped(1), NULL), arg("value", 4)),
    ("trie_verify proof", lambda: proofs.trie_verify(TRIE, MODE, R32, b"k", None, untyped(1)), arg("value", 5)),
    (
        "trie_prefix_verify entry",
        lambda: proofs.trie_prefix_verify(TRIE, MODE, R32, b"", untyped([(b"k", 1)]), NULL),
        arg("keyValue", 4, 0),
    ),
    (
        "trie_range_verify until",
        lambda: proofs.trie_range_verify(TRIE, MODE, R32, b"", untyped(1), [], NULL),
        arg("bytes", 4),
    ),
    (
        "trie_range_verify entry",
        lambda: proofs.trie_range_verify(TRIE, MODE, R32, b"", None, untyped([(1, NULL)]), NULL),
        arg("keyValue", 5, 0),
    ),
    ("trie_check proof", lambda: proofs.trie_check(TRIE, MODE, R32, untyped(1)), arg("value", 3)),
    ("VerifiedTrieProof.lookup", lambda: VERIFIED_TRIE.lookup(untyped(1)), arg("bytes", 0)),
    ("VerifiedTrieProof.range until", lambda: VERIFIED_TRIE.range(b"", untyped(1)), arg("bytes", 1)),
    # Poseidon
    ("poseidon_hash input", lambda: proofs.poseidon_hash(untyped([1, "x"])), arg("fr", 0, 1)),
    ("poseidon_compress right", lambda: proofs.poseidon_compress(0, untyped("x")), arg("fr", 1)),
    ("fr_from_bytes", lambda: proofs.fr_from_bytes(untyped(1)), arg("bytes", 0)),
    ("fr_to_bytes", lambda: proofs.fr_to_bytes(untyped(1.0)), arg("fr", 0)),
    ("PoseidonMerkleProof.of negative", lambda: proofs.PoseidonMerkleProof.of(-1, []), arg("natural", 0)),
    ("PoseidonMerkleProof.of no int", lambda: proofs.PoseidonMerkleProof.of(untyped("0"), []), arg("natural", 0)),
    ("PoseidonMerkleProof.of siblings", lambda: proofs.PoseidonMerkleProof.of(0, untyped(1)), arg("array", 1)),
    ("PoseidonMerkleProof.decode", lambda: proofs.PoseidonMerkleProof.decode(untyped(1)), arg("value", 0)),
    ("poseidon_merkle_root proof", lambda: proofs.poseidon_merkle_root(0, untyped(1)), arg("poseidonMerkleProof", 1)),
    (
        "poseidon_verify_inclusion depth",
        lambda: proofs.poseidon_verify_inclusion(0, PMT, 0, untyped("1")),
        arg("integer", 3),
    ),
    ("poseidon_verify_inclusion root", lambda: proofs.poseidon_verify_inclusion(0, PMT, untyped("x"), 1), arg("fr", 2)),
    ("poseidon_verify_absence depth", lambda: proofs.poseidon_verify_absence(PMT, 0, untyped(1.0)), arg("integer", 2)),
    (
        "poseidon_verify_absence proof",
        lambda: proofs.poseidon_verify_absence(untyped(1), 0, 1),
        arg("poseidonMerkleProof", 0),
    ),
    ("poseidon_zero_hashes", lambda: proofs.poseidon_zero_hashes(untyped("1")), arg("integer", 0)),
    ("poseidon_tree_root depth", lambda: proofs.poseidon_tree_root(untyped(1.0), []), arg("integer", 0)),
    ("poseidon_tree_root entries", lambda: proofs.poseidon_tree_root(1, untyped(1)), arg("array", 1)),
    (
        "poseidon_tree_root entry",
        lambda: proofs.poseidon_tree_root(1, untyped([(0, 1), (0, "1")])),
        arg("positionedLeaf", 1, 1),
    ),
    # BN254 and Groth16
    ("bn254_add a", lambda: proofs.bn254_add(untyped(1), b""), arg("bytes", 0)),
    ("bn254_mul scalar", lambda: proofs.bn254_mul(b"", untyped(1)), arg("bytes", 1)),
    ("bn254_pairing", lambda: proofs.bn254_pairing(untyped(1)), arg("array", 0)),
    ("bn254_pairing pair", lambda: proofs.bn254_pairing(untyped([(b"", b""), (b"", 1)])), arg("pointPair", 0, 1)),
    # each element checked as it is taken, none past the first refused; every element's type before any width
    ("bn254_pairing first pair", lambda: proofs.bn254_pairing(untyped([(b"", 1), 2])), arg("pointPair", 0, 0)),
    (
        "Groth16VerifyingKey.from_bytes IC type before width",
        lambda: proofs.Groth16VerifyingKey.from_bytes(bytes(64), bytes(128), bytes(128), bytes(128), untyped([b"", 1])),
        arg("bytes", 4, 1),
    ),
    (
        "Groth16VerifyingKey.from_bytes IC type before an earlier argument's width",
        lambda: proofs.Groth16VerifyingKey.from_bytes(b"", bytes(128), bytes(128), bytes(128), untyped([1])),
        arg("bytes", 4, 0),
    ),
    (
        "groth16_verify input type before the proof's width",
        lambda: proofs.groth16_verify(SP1, b"", untyped([1])),
        arg("bytes", 2, 0),
    ),
    (
        "groth16_verify input type before width",
        lambda: proofs.groth16_verify(SP1, PROOF, untyped([b"", 1, R32, R32, R32])),
        arg("bytes", 2, 1),
    ),
    (
        "trie_prefix_verify entry type before width",
        lambda: proofs.trie_prefix_verify(TRIE, MODE, R32, b"", untyped([(b"", NULL), 1]), NULL),
        arg("keyValue", 4, 1),
    ),
    (
        "Groth16VerifyingKey.from_bytes delta",
        lambda: proofs.Groth16VerifyingKey.from_bytes(bytes(64), bytes(128), bytes(128), untyped(1), []),
        arg("bytes", 3),
    ),
    (
        "Groth16VerifyingKey.from_bytes IC point",
        lambda: proofs.Groth16VerifyingKey.from_bytes(bytes(64), bytes(128), bytes(128), bytes(128), untyped([1])),
        arg("bytes", 4, 0),
    ),
    ("groth16_verify key", lambda: proofs.groth16_verify(untyped(1), b"", []), arg("groth16VerifyingKey", 0)),
    ("groth16_verify proof", lambda: proofs.groth16_verify(SP1, untyped(1), []), arg("bytes", 1)),
    ("groth16_verify inputs", lambda: proofs.groth16_verify(SP1, b"", untyped(1)), arg("array", 2)),
    ("sp1_verify proof", lambda: proofs.sp1_verify(b"", b"", untyped(1)), arg("bytes", 2)),
    ("sp1_hash_public_values", lambda: proofs.sp1_hash_public_values(untyped(1)), arg("bytes", 0)),
    # versioned tries
    ("VersionKey.unsigned_long", lambda: proofs.VersionKey.unsigned_long(-1), arg("uint64", 0)),
    ("VersionKey.bytes", lambda: proofs.VersionKey.bytes(untyped(b"")), arg("uint64", 0)),
    ("VersionedTrie.of key", lambda: proofs.VersionedTrie.of(untyped(1)), arg("versionKey", 0)),
    (
        "VersionedTrie.of algorithm",
        lambda: proofs.VersionedTrie.of(ok(proofs.VersionKey.unsigned_long(), "k"), untyped(1)),
        arg("hashAlgorithm", 1),
    ),
    ("VersionedTrie.vkey int", lambda: VT.vkey(untyped(b"")), arg("integer", 0)),
    ("VersionedTrie.vkey bytes", lambda: BYTES_VT.vkey(untyped(1)), arg("bytes", 0)),
    ("VersionedTrie.value_hash", lambda: VT.value_hash(untyped(1)), arg("value", 0)),
    ("VersionedTrie.bytes_hash", lambda: VT.bytes_hash(untyped(1)), arg("bytes", 0)),
    ("VersionedTrie.check_value key", lambda: VT.check_value(untyped(1), NULL), arg("stateKey", 0)),
    ("VersionedTrie.check_value value", lambda: VT.check_value("a", untyped(1)), arg("value", 1)),
    ("VersionedTrie.decode_head", lambda: VT.decode_head(untyped(1)), arg("value", 0)),
    ("VersionedTrie.encode_head", lambda: VT.encode_head(untyped(1)), arg("versionedHead", 0)),
    (
        "VersionedTrie.encode_head version",
        lambda: VT.encode_head(proofs.VersionedHead(version=untyped(b""), state_root=R32, history_root=R32)),
        arg("versionedHead", 0),
    ),
    (
        "VersionedTrie.root state root",
        lambda: VT.root(proofs.VersionedHead(version=0, state_root=untyped(1), history_root=R32)),
        arg("versionedHead", 0),
    ),
    ("VersionedTrie.decode_delta", lambda: VT.decode_delta(untyped(1)), arg("value", 0)),
    ("VersionedTrie.decode_chunk", lambda: VT.decode_chunk(untyped(1)), arg("bytes", 0)),
    ("VersionedTrie.decode_proof", lambda: VT.decode_proof(untyped(1)), arg("value", 0)),
    ("VersionedTrie.verify_head root", lambda: VT.verify_head(untyped(1), NULL), arg("bytes", 0)),
    ("VersionedTrie.verify_state proof", lambda: VT.verify_state(R32, untyped(1)), arg("value", 1)),
    (
        "VersionedTrie.verify_historical_key at",
        lambda: VT.verify_historical_key(R32, NULL, untyped(1.0)),
        arg("integer", 2),
    ),
    ("VersionedTrie.verify_version at", lambda: BYTES_VT.verify_version(R32, NULL, untyped(1)), arg("bytes", 2)),
    (
        "VersionedTrie.verify_versions until",
        lambda: VT.verify_versions(R32, NULL, 0, untyped("x"), []),
        arg("integer", 3),
    ),
    (
        "VersionedTrie.verify_versions claim",
        lambda: VT.verify_versions(R32, NULL, 0, None, untyped([1])),
        arg("versionRoot", 4, 0),
    ),
    (
        "VersionedTrie.verify_versions claim version",
        lambda: VT.verify_versions(R32, NULL, 0, None, untyped([(0, R32), (b"", R32)])),
        arg("versionRoot", 4, 1),
    ),
    (
        "VersionedTrie.verify_versions claim root",
        lambda: VT.verify_versions(R32, NULL, 0, None, untyped([(0, 1)])),
        arg("versionRoot", 4, 0),
    ),
    ("VersionedTrie.verify_as_of at", lambda: VT.verify_as_of(R32, NULL, untyped(1.0)), arg("integer", 2)),
    ("Replica.empty", lambda: proofs.Replica.empty(untyped(1)), arg("versionedTrie", 0)),
    ("Replica.restore trusted", lambda: proofs.Replica.restore(VT, untyped(1), [], 1, 1), arg("versionedHead", 1)),
    ("Replica.restore chunks", lambda: proofs.Replica.restore(VT, HEAD, untyped(1), 1, 1), arg("iterable", 2)),
    ("Replica.restore chunk", lambda: proofs.Replica.restore(VT, HEAD, untyped([1]), 1, 1), arg("bytes", 2, 0)),
    ("Replica.restore items", lambda: proofs.Replica.restore(VT, HEAD, [], 2**53, 1), arg("safeSize", 3)),
    ("Replica.restore bytes", lambda: proofs.Replica.restore(VT, HEAD, [], 1, -1), arg("safeSize", 4)),
    ("Replica.get", lambda: REPLICA.get(untyped(1)), arg("stateKey", 0)),
    ("VerifiedState.lookup", lambda: STATE.lookup(untyped(1)), arg("stateKey", 0)),
    ("VerifiedState.holds", lambda: STATE.holds("a", untyped(1)), arg("value", 1)),
    ("VerifiedState.namespace", lambda: STATE.namespace(untyped(1)), arg("stateNamespace", 0)),
    ("VerifiedState.range until", lambda: STATE.range("a", untyped(1)), arg("stateKey", 1)),
    ("Replica.apply_delta", lambda: REPLICA.apply_delta(untyped(1)), arg("value", 0)),
    ("state_key_parse", lambda: proofs.state_key_parse(untyped(1)), arg("text", 0)),
    ("state_key_from_bytes", lambda: proofs.state_key_from_bytes(untyped("a")), arg("bytes", 0)),
    ("state_namespace_parse", lambda: proofs.state_namespace_parse(untyped(1)), arg("text", 0)),
]


@pytest.mark.parametrize(("name", "call", "expected"), CASES, ids=[c[0] for c in CASES])
def test_an_argument_not_of_its_type_is_refused_by_its_type_and_place(name: str, call: Call, expected: object) -> None:
    assert call() == expected, name


def test_the_cases_are_exactly_these() -> None:
    assert len(CASES) == len({c[0] for c in CASES}), "each case named once"
    assert len(CASES) == 302


TAI: Final = "ECVRF-EDWARDS25519-SHA512-TAI"

ORDERED: Final[list[tuple[str, Call, object]]] = [
    # several arguments not of their types: the first, in argument order, is refused, and each argument's type is
    # checked before any later argument is read, measured or copied
    ("digest", lambda: core.digest(untyped(1), untyped(1)), arg("hashAlgorithm", 0)),
    # a name that names no algorithm, or text that is no domain tag, is of its host type (`str`): resolved only once
    # every argument's type is checked (conformance.md section 5, stage 1)
    ("digest the data's type before the algorithm's name", lambda: core.digest("SHA-0", untyped(1)), arg("bytes", 1)),
    (
        "digest an unknown algorithm",
        lambda: core.digest("SHA-0", b""),
        Err(hash_errors.UnknownAlgorithm(name=Preview(head="SHA-0", length=5, truncated=False))),
    ),
    (
        "hash_parts a part's type before the name",
        lambda: core.hash_parts("SHA-0", [b"", untyped(1)]),
        arg("bytes", 1, 1),
    ),
    (
        "tagged_hash the message's type before the tag",
        lambda: core.tagged_hash("SHA-256", "!", untyped(1)),
        arg("bytes", 2),
    ),
    (
        "tagged_hash the algorithm's name before the tag",
        lambda: core.tagged_hash("SHA-0", "!", b""),
        Err(hash_errors.UnknownAlgorithm(name=Preview(head="SHA-0", length=5, truncated=False))),
    ),
    (
        "tagged_hash an invalid tag",
        lambda: core.tagged_hash("SHA-256", "!", b""),
        Err(hash_errors.InvalidDomainTag(tag=Preview(head="!", length=1, truncated=False))),
    ),
    (
        "content_hash_within the limit's type before the tag",
        lambda: core.content_hash_within("SHA-256", "!", NULL, untyped("1")),
        Err(encode.TypeMismatch(reason=argument("integer", 3))),
    ),
    (
        "expand_message_xmd the length's type before the name",
        lambda: core.expand_message_xmd("SHA-0", [b""], b"dst", untyped("1")),
        arg("uint64", 3),
    ),
    (
        "digest_from_hex the text's type before the name",
        lambda: core.digest_from_hex("SHA-0", untyped(1)),
        arg("text", 1),
    ),
    ("Kes.sum the height's type before the name", lambda: signing.Kes.sum("SHA-0", untyped("1")), arg("uint32", 1)),
    (
        "Kes.product a height's type before the name",
        lambda: signing.Kes.product("SHA-0", 1, untyped("1")),
        arg("uint32", 2),
    ),
    ("hash_parts", lambda: core.hash_parts(untyped(1), untyped(1)), arg("hashAlgorithm", 0)),
    ("tagged_hash", lambda: core.tagged_hash(untyped(1), untyped(1), untyped(1)), arg("hashAlgorithm", 0)),
    (
        "tagged_hash tag before message",
        lambda: core.tagged_hash("SHA-256", untyped(1), untyped(1)),
        arg("domainTag", 1),
    ),
    ("content_hash", lambda: core.content_hash(untyped(1), untyped(1), untyped(1)), arg("hashAlgorithm", 0)),
    (
        "content_hash tag before value",
        lambda: core.content_hash("SHA-256", untyped(1), untyped(1)),
        arg("domainTag", 1),
    ),
    (
        "content_hash_within",
        lambda: core.content_hash_within(untyped(1), untyped(1), untyped(1), untyped("1")),
        arg("hashAlgorithm", 0),
    ),
    (
        "content_hash_within tag before value and limit",
        lambda: core.content_hash_within("SHA-256", untyped(1), untyped(1), untyped("1")),
        arg("domainTag", 1),
    ),
    (
        "content_hash_within value before limit",
        lambda: core.content_hash_within("SHA-256", "a/v1", untyped(1), untyped("1")),
        Err(encode.TypeMismatch(reason=argument("value", 2))),
    ),
    (
        "expand_message_xmd",
        lambda: core.expand_message_xmd(untyped(1), untyped(1), untyped(1), untyped("1")),
        arg("hashAlgorithm", 0),
    ),
    (
        "expand_message_xmd message before dst and length",
        lambda: core.expand_message_xmd("SHA-256", untyped(1), untyped(1), untyped("1")),
        arg("array", 1),
    ),
    ("digest_from_hex", lambda: core.digest_from_hex(untyped(1), untyped(1)), arg("hashAlgorithm", 0)),
    ("SigningKey.from_seed", lambda: signing.SigningKey.from_seed(untyped(1), untyped(1)), arg("signingScheme", 0)),
    (
        "SigningKey.from_seed an unknown scheme before the seed",
        lambda: signing.SigningKey.from_seed(untyped("Ed25519x"), untyped(1)),
        arg("signingScheme", 0),
    ),
    ("SigningKey.from_bytes", lambda: signing.SigningKey.from_bytes(untyped(1), untyped(1)), arg("signingScheme", 0)),
    (
        "SigningKey.from_bytes scheme before a released view",
        lambda: signing.SigningKey.from_bytes(untyped(1), RELEASED),
        arg("signingScheme", 0),
    ),
    ("VrfSigningKey.from_seed", lambda: signing.VrfSigningKey.from_seed(untyped(1), untyped(1)), arg("vrfSuite", 0)),
    ("VrfSigningKey.from_bytes", lambda: signing.VrfSigningKey.from_bytes(untyped(1), untyped(1)), arg("vrfSuite", 0)),
    ("vrf_verify", lambda: signing.vrf_verify(untyped(1), untyped(1), untyped(1), untyped(1)), arg("vrfSuite", 0)),
    (
        "vrf_verify key before alpha and proof",
        lambda: signing.vrf_verify(TAI, untyped(1), untyped(1), untyped(1)),
        arg("bytes", 1),
    ),
    (
        "vrf_verify every type before a width",
        lambda: signing.vrf_verify(TAI, bytearray(31), untyped(1), bytearray(79)),
        arg("bytes", 2),
    ),
    ("sigma_verify", lambda: signing.sigma_verify(untyped(1), untyped(1), untyped(1)), arg("sigmaProposition", 0)),
    ("sigma_verify proof before message", lambda: signing.sigma_verify(LEAF, untyped(1), untyped(1)), arg("bytes", 1)),
    (
        "poseidon_verify_inclusion",
        lambda: proofs.poseidon_verify_inclusion(untyped("0"), untyped(1), untyped("0"), untyped("1")),
        arg("fr", 0),
    ),
    (
        "poseidon_verify_inclusion proof before root and depth",
        lambda: proofs.poseidon_verify_inclusion(0, untyped(1), untyped("0"), untyped("1")),
        arg("poseidonMerkleProof", 1),
    ),
    (
        "poseidon_verify_inclusion root before the depth's range",
        lambda: proofs.poseidon_verify_inclusion(0, PMT, untyped("0"), 0),
        arg("fr", 2),
    ),
    (
        "poseidon_verify_absence",
        lambda: proofs.poseidon_verify_absence(untyped(1), untyped("0"), untyped("1")),
        arg("poseidonMerkleProof", 0),
    ),
    (
        "poseidon_verify_absence root before the depth's range",
        lambda: proofs.poseidon_verify_absence(PMT, untyped("0"), 0),
        arg("fr", 1),
    ),
    (
        "Replica.restore",
        lambda: proofs.Replica.restore(untyped(1), untyped(1), untyped(1), untyped("1"), untyped("1")),
        arg("versionedTrie", 0),
    ),
    (
        "Replica.restore trusted before chunks and budget",
        lambda: proofs.Replica.restore(VT, untyped(1), untyped(1), 2**53, -1),
        arg("versionedHead", 1),
    ),
    (
        "Replica.restore chunks before the budget",
        lambda: proofs.Replica.restore(VT, HEAD, untyped(1), 2**53, -1),
        arg("iterable", 2),
    ),
    (
        "jlvm.evaluate a released program view before the data's type",
        lambda: jlvm.evaluate(RELEASED, untyped(1)),
        arg("bytes", 0),
    ),
    ("jlvm.compile a program's limit of its type", lambda: jlvm.compile(PROGRAM, untyped("1")), arg("integer", 1)),
    ("jlvm.compile the source's type first", lambda: jlvm.compile(untyped(1), untyped("1")), arg("programSource", 0)),
    ("poseidon_compress both types first", lambda: proofs.poseidon_compress(-1, untyped("0")), arg("fr", 1)),
    ("poseidon_hash every input's type first", lambda: proofs.poseidon_hash([-1, untyped("0")]), arg("fr", 0, 1)),
    (
        "poseidon_merkle_root the proof's type first",
        lambda: proofs.poseidon_merkle_root(-1, untyped(1)),
        arg("poseidonMerkleProof", 1),
    ),
    (
        "mnemonic_to_entropy the list's type before the phrase's text",
        lambda: signing.mnemonic_to_entropy("\ud800", untyped(1)),
        arg("wordList", 1),
    ),
    (
        "mnemonic_to_seed the passphrase's type before the phrase's text",
        lambda: signing.mnemonic_to_seed("\ud800", untyped(1)),
        arg("text", 1),
    ),
    (
        "mnemonic_to_seed the list's type before the phrase's text",
        lambda: signing.mnemonic_to_seed("\ud800", None, untyped(1)),
        arg("wordList", 2),
    ),
    (
        "Replica.restore the chunks' type before the head's version",
        lambda: proofs.Replica.restore(VT, proofs.VersionedHead(-1, R32, R32), untyped(1), 1, 1),
        arg("iterable", 2),
    ),
    (
        "Replica.restore the items' limit before the bytes'",
        lambda: proofs.Replica.restore(VT, HEAD, [], 2**53, -1),
        arg("safeSize", 3),
    ),
]


@pytest.mark.parametrize(("name", "call", "expected"), ORDERED, ids=[c[0] for c in ORDERED])
def test_arguments_not_of_their_types_are_refused_in_argument_order(name: str, call: Call, expected: object) -> None:
    assert call() == expected, name


def test_the_ordered_cases_are_exactly_these() -> None:
    assert len(ORDERED) == len({c[0] for c in ORDERED}), "each case named once"
    assert len(ORDERED) == 53


def test_a_text_is_read_only_past_every_argument_type() -> None:
    in_own_tracer(a_text_is_read_only_past_every_argument_type)


def a_text_is_read_only_past_every_argument_type() -> None:
    """An algorithm's name, a domain tag, a mnemonic and a passphrase are checked as a `str` with the other arguments,
    and read (their UTF-8 made) only once every argument's type is checked: a later argument of another type is refused
    with nothing read. Each call is given a text of its own, which nothing has read before."""
    name, tag, parts, phrase, passphrase, first = ("\u00e9" * (1 << 18) + c for c in "abcdef")
    with Traced() as traced:
        assert core.digest(name, untyped(None)) == arg("bytes", 1), "digest"
        assert traced.step() < SMALL, "digest: the name unread"
        assert core.tagged_hash("SHA-256", tag, untyped(None)) == arg("bytes", 2), "tagged_hash"
        assert traced.step() < SMALL, "tagged_hash: the tag unread"
        assert core.hash_parts(parts, [untyped(None)]) == arg("bytes", 1, 0), "hash_parts"
        assert traced.step() < SMALL, "hash_parts: the name unread"
        assert signing.mnemonic_to_entropy(phrase, untyped(1)) == arg("wordList", 1), "mnemonic_to_entropy"
        assert traced.step() < SMALL, "mnemonic_to_entropy: the phrase unread"
        assert signing.mnemonic_to_seed(PHRASE, passphrase, untyped(1)) == arg("wordList", 2), "mnemonic_to_seed"
        assert traced.step() < SMALL, "mnemonic_to_seed: the passphrase unread"
        assert signing.mnemonic_to_seed(first, untyped(1)) == arg("text", 1), "mnemonic_to_seed, the passphrase's type"
        assert traced.step() < SMALL, "mnemonic_to_seed: the phrase unread"


def test_any_int_is_a_byte_limit() -> None:
    """A byte limit is any int, applied as every SDK applies one: past 2**64 it is the ceiling, so a value within it
    encodes and renders (a negative one is 0: the cases above)."""
    assert core.cbor_encode_within(NULL, 2**64) == Ok(b"\xf6")
    assert core.value_commitment_within(NULL, 2**70) == Ok(b"\x01\xf6")
    assert core.json_render(NULL, 2**64) == Ok("null")


def test_every_host_type_the_bindings_refuse_with_has_a_case() -> None:
    """The host types this SDK's refusals name, exactly: every other is one only another SDK can be given."""
    named: set[str] = set()
    for _, _, expected in CASES:
        assert isinstance(expected, Err)
        reason = getattr(expected.error, "reason", None) or getattr(
            getattr(expected.error, "cause", None), "reason", None
        )
        if isinstance(reason, schema_reason.ArgumentType | schema_reason.ReceiverType | schema_reason.ValueType):
            named.add(reason.expected)
    assert named == {
        "array",
        "bindings",
        "blsSigningKey",
        "boolean",
        "buildStep",
        "bytes",
        "childIndex",
        "consistencyProof",
        "domainTag",
        "fr",
        "groth16VerifyingKey",
        "hashAlgorithm",
        "inclusionProof",
        "int64",
        "integer",
        "iterable",
        "keyMode",
        "keyValue",
        "keyValueHash",
        "map",
        "mapEntry",
        "merkleHashing",
        "merkleHead",
        "natural",
        "noRandomness",
        "pointPair",
        "poseidonMerkleProof",
        "positionedLeaf",
        "program",
        "programSource",
        "givenProgram",
        "givenData",
        "proofOfAlgorithm",
        "randomness",
        "safeSize",
        "segment",
        "sigmaProposition",
        "signatureScheme",
        "signingScheme",
        "stateKey",
        "stateNamespace",
        "text",
        "trieHashing",
        "uint32",
        "uint64",
        "value",
        "versionKey",
        "versionRoot",
        "versionedHead",
        "versionedTrie",
        "vrfSuite",
        "wordList",
    }
