"""`merkle_v3.json`, `trie_v4.json`, `poseidon_v1.json`, `zk_v3.json` and `zk_jlvm_v5.json` through the Python API."""

import os
import subprocess
import sys
import tracemalloc
from collections.abc import Callable
from enum import Enum
from pathlib import Path
from typing import Final, Literal, Self, assert_never, get_args

from dilf4s import Err, Ok, Result, Value
from dilf4s.core import (
    Data,
    Preview,
    TypeMismatch,
    build_value,
    cbor_decode,
    cbor_encode,
    tagged_hash,
    value_commitment,
    value_commitment_within,
)
from dilf4s.errors import (
    decode_reason,
    decode_refusal,
    encode,
    groth16_malformed_reason,
    integer_bound,
    path_segment,
    trie_key_reason,
)
from dilf4s.errors import groth16 as groth16_errors
from dilf4s.errors import hash as hash_errors
from dilf4s.errors import merkle as merkle_errors
from dilf4s.errors import merkle_digest_subject as merkle_subject
from dilf4s.errors import merkle_encoding_reason as merkle_encoding
from dilf4s.errors import merkle_proof_reason as merkle_proof
from dilf4s.errors import poseidon as poseidon_errors
from dilf4s.errors import poseidon_element_subject as pmt_subject
from dilf4s.errors import poseidon_encoding_reason as pmt_encoding
from dilf4s.errors import poseidon_merkle as pmt_errors
from dilf4s.errors import trie as trie_errors
from dilf4s.errors import trie_digest_subject as trie_subject
from dilf4s.errors import trie_encoding_reason as trie_encoding
from dilf4s.errors import zk as zk_errors
from dilf4s.jlvm import Outcome, evaluate, parse, parse_value
from dilf4s.proofs import (
    FR_MODULUS,
    MAX_PROOF_WEIGHT,
    Absent,
    ConsistencyProof,
    Groth16VerifyingKey,
    InclusionProof,
    KeyMode,
    MerkleHashing,
    NotCovered,
    PoseidonMerkleProof,
    Present,
    TrieHashing,
    VerifiedTrieProof,
    bn254_add,
    bn254_mul,
    bn254_pairing,
    groth16_verify,
    merkle_check_consistency,
    merkle_check_inclusion,
    merkle_consistency_proof,
    merkle_consistency_verify,
    merkle_head,
    merkle_inclusion_proof,
    merkle_root,
    merkle_verify,
    merkle_verify_consistency,
    merkle_verify_inclusion,
    poseidon_compress,
    poseidon_hash,
    poseidon_merkle_root,
    poseidon_tree_root,
    poseidon_verify_absence,
    poseidon_verify_inclusion,
    poseidon_zero_hashes,
    sp1_hash_public_values,
    sp1_verify,
    trie_check,
    trie_prefix_verify,
    trie_prove,
    trie_range_verify,
    trie_root,
    trie_verify,
    trie_verify_proof,
)
from tests.support import (
    Json,
    Mismatch,
    argument,
    differs,
    err,
    failures,
    load,
    mismatch,
    ok,
    refusal,
    untyped,
    wire,
)

MERKLE: Final = load("merkle_v3.json")
TAGGED: Final = ok(MerkleHashing.tagged("SHA-256"), "tagged")
RFC: Final = ok(MerkleHashing.rfc6962(), "rfc6962")


def value_of(hex_cbor: str) -> Value:
    return ok(cbor_decode(bytes.fromhex(hex_cbor)), hex_cbor[:40])


def preview(text: str) -> Preview:
    """Short ASCII caller text, as a refusal holds it."""
    return Preview(head=text, length=len(text), truncated=False)


def width(actual: int) -> hash_errors.InvalidLength:
    """A SHA-256 digest of `actual` bytes, where 32 are expected: the hash family's refusal."""
    return hash_errors.InvalidLength(algorithm="SHA-256", expected=32, actual=actual)


def merkle_digest(subject: merkle_subject.MerkleDigestSubject, actual: int) -> merkle_errors.Encoding:
    """A Merkle digest of `actual` bytes, named by its subject."""
    return merkle_errors.Encoding(reason=merkle_encoding.InvalidDigest(subject=subject, error=width(actual)))


def key(name: str) -> path_segment.Key:
    """A decode path's step into a map, by its key."""
    return path_segment.Key(key=preview(name))


def index(i: int) -> path_segment.Index:
    """A decode path's step into an array, by its index."""
    return path_segment.Index(index=i)


def decode(reason: decode_reason.DecodeReason, *path: path_segment.PathSegment) -> decode_refusal.Decode:
    """A decoder's refusal at `path` from the root (every step: none is past the first 16)."""
    return decode_refusal.Decode(reason=reason, path=path, depth=len(path))


# ------------------------------------------------------------------------------------------------ Merkle


def test_merkle_trees_under_both_profiles() -> None:
    leaves = [bytes.fromhex(x) for x in MERKLE["leaves"]]
    leaf_hashes = [bytes.fromhex(x) for x in MERKLE["leafHashes"]]
    rfc_hashes = [ok(RFC.leaf_hash(x), "rfc leaf") for x in leaves]
    for leaf, h in zip(leaves, leaf_hashes, strict=True):
        assert ok(tagged_hash("SHA-256", "dilf4s/merkle/leaf/v1", leaf), "leaf") == h, "a raw leaf's tagged hash"
    assert ok(merkle_root(TAGGED, []), "empty").hex() == MERKLE["trees"][0]["root"], "the empty tagged root"
    assert RFC.empty.hex() == MERKLE["trees"][0]["rfc6962Root"], "the empty RFC 6962 root"
    for t in MERKLE["trees"]:
        n = t["size"]
        assert ok(merkle_root(TAGGED, leaf_hashes[:n]), "root").hex() == t["root"], f"tagged root of {n}"
        assert ok(merkle_root(RFC, rfc_hashes[:n]), "root").hex() == t["rfc6962Root"], f"rfc6962 root of {n}"
        for profile, hashes, inclusion, consistency, root_hex in (
            (TAGGED, leaf_hashes, t["inclusion"], t["consistency"], t["root"]),
            (RFC, rfc_hashes, t["rfc6962Inclusion"], t["rfc6962Consistency"], t["rfc6962Root"]),
        ):
            root = bytes.fromhex(root_hex)
            assert len(inclusion) == n
            for i, proof_hex in enumerate(inclusion):
                p = ok(InclusionProof.decode(profile, value_of(proof_hex)), f"inclusion {i} of {n}")
                assert (p.index, p.size) == (i, n)
                assert ok(cbor_encode(ok(p.encode(), "encode")), "cbor").hex() == proof_hex, "re-encodes"
                assert merkle_verify_inclusion(profile, root, hashes[i], p) == Ok(True), f"{profile} {i} of {n}"
                other = hashes[(i + 1) % 8]
                assert merkle_verify_inclusion(profile, root, other, p) == Ok(False), "another leaf"
                assert merkle_check_inclusion(profile, root, hashes[i], p) == Ok(None), "checks"
            assert len(consistency) == n + 1
            for m, proof_hex in enumerate(consistency):
                q = ok(ConsistencyProof.decode(profile, value_of(proof_hex)), f"consistency {m} -> {n}")
                assert (q.old_size, q.new_size) == (m, n)
                assert ok(cbor_encode(ok(q.encode(), "encode")), "cbor").hex() == proof_hex, "re-encodes"
                old = ok(merkle_root(profile, hashes[:m]), "old root")
                assert merkle_verify_consistency(profile, old, root, q) == Ok(True), f"{profile} {m} -> {n}"
                jlvm = merkle_consistency_verify(profile, old, m, root, n, value_of(proof_hex))
                assert jlvm == Ok(True), "the JLVM's form"
                if 0 < m < n:
                    wrong = ok(merkle_root(profile, hashes[: m - 1]), "wrong root")
                    assert merkle_verify_consistency(profile, wrong, root, q) == Ok(False), "a wrong old root"


def test_merkle_producers_give_every_vector_proof() -> None:
    """For every tree of `merkle_v3.json` under both profiles, the proofs the producers give from the tree's leaf hashes
    are the rows' exactly, by their canonical CBOR, and the verifiers accept them: an inclusion proof per leaf and a
    consistency proof per old size, 0 to the tree's, 162 in all."""
    leaves = [bytes.fromhex(x) for x in MERKLE["leaves"]]
    tagged_hashes = [bytes.fromhex(x) for x in MERKLE["leafHashes"]]
    rfc_hashes = [ok(RFC.leaf_hash(x), "rfc leaf") for x in leaves]
    assert [t["size"] for t in MERKLE["trees"]] == list(range(9)), "the trees, by size"
    produced = {"inclusion": 0, "consistency": 0}
    for t in MERKLE["trees"]:
        n = t["size"]
        for profile, all_hashes, inclusion, consistency, root_hex in (
            (TAGGED, tagged_hashes, t["inclusion"], t["consistency"], t["root"]),
            (RFC, rfc_hashes, t["rfc6962Inclusion"], t["rfc6962Consistency"], t["rfc6962Root"]),
        ):
            hashes, root = all_hashes[:n], bytes.fromhex(root_hex)
            assert len(inclusion) == n, f"{profile} of {n}: an inclusion row per leaf"
            for i, row in enumerate(inclusion):
                p = ok(merkle_inclusion_proof(profile, hashes, i), f"{profile} inclusion {i} of {n}")
                assert (p.index, p.size) == (i, n), f"{profile} inclusion {i} of {n}: its index and size"
                assert ok(cbor_encode(ok(p.encode(), "encode")), "cbor").hex() == row, f"{profile} {i} of {n}: the row"
                assert merkle_verify_inclusion(profile, root, hashes[i], p) == Ok(True), f"{profile} {i} of {n}"
                produced["inclusion"] += 1
            assert len(consistency) == n + 1, f"{profile} of {n}: a consistency row per old size"
            for m, row in enumerate(consistency):
                q = ok(merkle_consistency_proof(profile, hashes, m), f"{profile} consistency {m} -> {n}")
                assert (q.old_size, q.new_size) == (m, n), f"{profile} consistency {m} -> {n}: its sizes"
                assert ok(cbor_encode(ok(q.encode(), "encode")), "cbor").hex() == row, f"{profile} {m} -> {n}: the row"
                old = ok(merkle_root(profile, hashes[:m]), "old root")
                assert merkle_verify_consistency(profile, old, root, q) == Ok(True), f"{profile} {m} -> {n}"
                produced["consistency"] += 1
    assert produced == {"inclusion": 72, "consistency": 90}, "every proof of the trees, 162 in all"


def test_merkle_producers_read_leaf_hashes_as_any_bytes_and_take_the_hashings_width() -> None:
    hashes = [bytes.fromhex(h) for h in MERKLE["leafHashes"][:7]]
    tree = next(t for t in MERKLE["trees"] if t["size"] == 7)
    mutable = tuple(bytearray(h) if i % 2 else memoryview(h) for i, h in enumerate(hashes))
    p = ok(merkle_inclusion_proof(TAGGED, mutable, 3), "a tuple of mutable buffers")
    assert ok(cbor_encode(ok(p.encode(), "encode")), "cbor").hex() == tree["inclusion"][3], "the same proof"
    q = ok(merkle_consistency_proof(TAGGED, mutable, 3), "a tuple of mutable buffers")
    assert ok(cbor_encode(ok(q.encode(), "encode")), "cbor").hex() == tree["consistency"][3], "the same proof"
    # a SHA-512 hashing's proofs are of SHA-512 digests, which its verifiers take
    sha512 = ok(MerkleHashing.tagged("SHA-512"), "SHA-512")
    wide = [ok(sha512.leaf_hash(ok(Value.int(i), "i")), "leaf") for i in range(5)]
    root = ok(merkle_root(sha512, wide), "root")
    for i in range(5):
        proof = ok(merkle_inclusion_proof(sha512, wide, i), f"SHA-512 inclusion {i}")
        assert merkle_verify_inclusion(sha512, root, wide[i], proof) == Ok(True), f"SHA-512 inclusion {i}"
    old = ok(merkle_root(sha512, wide[:3]), "old root")
    proof_3_5 = ok(merkle_consistency_proof(sha512, wide, 3), "SHA-512 consistency")
    assert merkle_verify_consistency(sha512, old, root, proof_3_5) == Ok(True), "SHA-512 consistency"
    assert merkle_inclusion_proof(sha512, hashes, 0) == Err(
        merkle_errors.Encoding(
            reason=merkle_encoding.InvalidDigest(
                subject=merkle_subject.LeafHashes(index=0),
                error=hash_errors.InvalidLength(algorithm="SHA-512", expected=64, actual=32),
            )
        )
    ), "a SHA-256 leaf hash is no SHA-512 digest"


def test_merkle_producers_refuse_the_index_or_size_before_reading_a_leaf_hash() -> None:
    """Cheap checks first: every argument's type (the leaf hashes counted, none read; the index or old size a `u64`, as
    `InclusionProof.of` reads its own), then the index or old size against the count, the refusal naming the caller's
    value exactly (conformance.md section 8), then every leaf hash's type, then the first one's width, before anything
    is copied or hashed."""
    hashes = [bytes.fromhex(h) for h in MERKLE["leafHashes"][:5]]
    out_of_range, invalid_sizes = merkle_errors.IndexOutOfRange, merkle_errors.InvalidSizes
    for index in (5, 6, 2**63 - 1, 2**63, 2**64 - 1):
        assert merkle_inclusion_proof(TAGGED, hashes, index) == Err(out_of_range(index=index, size=5)), index
    assert merkle_inclusion_proof(RFC, [], 0) == Err(out_of_range(index=0, size=0)), "the empty tree has no leaf"
    for old_size in (6, 2**63 - 1, 2**63, 2**64 - 1):
        assert merkle_consistency_proof(TAGGED, hashes, old_size) == Err(
            invalid_sizes(old_size=old_size, new_size=5)
        ), old_size
    # outside the u64 range, the argument's type: a TypeMismatch, before the count or a leaf hash is read
    for outside in (-1, 2**64, -(2**100), 2**100):
        for produce in (merkle_inclusion_proof, merkle_consistency_proof):
            assert produce(TAGGED, hashes, outside) == mismatch(argument("uint64", 2)), (produce.__name__, outside)
            assert produce(TAGGED, untyped([object()]), outside) == mismatch(argument("uint64", 2)), "before a type"
    assert ok(merkle_inclusion_proof(TAGGED, hashes, 4), "the last leaf").index == 4, "the last leaf"
    assert ok(merkle_consistency_proof(TAGGED, hashes, 0), "from the empty tree").path == (), "from the empty tree"
    assert ok(merkle_consistency_proof(TAGGED, hashes, 5), "to itself").path == (), "to itself"
    assert ok(merkle_consistency_proof(RFC, [], 0), "the empty tree to itself").path == (), "the empty tree"

    # a leaf hash of another width, by its index, with the hash family's refusal, whatever the proof reads
    bad = [*hashes[:2], b"x", *hashes[3:]]
    leaf_width = Err(merkle_digest(merkle_subject.LeafHashes(index=2), 1))
    assert merkle_inclusion_proof(TAGGED, bad, 0) == leaf_width, "an inclusion proof"
    assert merkle_consistency_proof(TAGGED, bad, 0) == leaf_width, "an empty consistency path, from 0"
    assert merkle_consistency_proof(TAGGED, bad, 5) == leaf_width, "an empty consistency path, to itself"
    assert merkle_consistency_proof(TAGGED, [*hashes, b"", b"yy"], 1) == Err(
        merkle_digest(merkle_subject.LeafHashes(index=5), 0)
    ), "the first of another width"

    # the index or size first: before a leaf hash of the wrong width or type is read
    assert merkle_inclusion_proof(TAGGED, bad, 5) == Err(out_of_range(index=5, size=5)), "before a width"
    assert merkle_consistency_proof(TAGGED, bad, 6) == Err(invalid_sizes(old_size=6, new_size=5)), "before a width"
    assert merkle_inclusion_proof(TAGGED, untyped([object()]), 1) == Err(out_of_range(index=1, size=1)), "a type"
    assert merkle_consistency_proof(TAGGED, untyped([object()]), 2) == Err(invalid_sizes(old_size=2, new_size=1)), (
        "before a type"
    )
    # each leaf hash's type before any width: element 3 is no bytes, after element 2 of the wrong width
    mixed = untyped([*hashes[:2], b"x", 1, hashes[4]])
    assert merkle_inclusion_proof(TAGGED, mixed, 0) == mismatch(argument("bytes", 1, 3)), "inclusion"
    assert merkle_consistency_proof(TAGGED, mixed, 0) == mismatch(argument("bytes", 1, 3)), "consistency"

    # every argument's type, by its position, before the index's range
    for produce in (merkle_inclusion_proof, merkle_consistency_proof):
        assert produce(untyped(T), untyped(None), -1) == mismatch(argument("merkleHashing", 0)), produce.__name__
        assert produce(TAGGED, untyped(iter(hashes)), -1) == mismatch(argument("array", 1)), produce.__name__
        assert produce(TAGGED, untyped(b"".join(hashes)), 9) == mismatch(argument("array", 1)), produce.__name__
        for wrong in ("0", 0.0, True, None):
            assert produce(TAGGED, hashes, untyped(wrong)) == mismatch(argument("uint64", 2)), repr(wrong)


def test_merkle_digest_lists_keep_exact_refusals_after_an_invalid_width() -> None:
    """Every reader of a list of Merkle digests (`merkle_root`'s and the producers' leaf hashes, the constructors'
    paths) refuses the first of another width by its index and measured length, as `merkle::digest_of` refuses the
    digest itself, and only once every element is of a bytes type."""
    valid = bytes(32)
    bad = b"x"

    type Subject = Callable[[int], merkle_subject.MerkleDigestSubject]

    def leaf_hash(index: int) -> merkle_subject.MerkleDigestSubject:
        return merkle_subject.LeafHashes(index=index)

    def path_element(index: int) -> merkle_subject.MerkleDigestSubject:
        return merkle_subject.Path(index=index)

    def readers(digests: object) -> tuple[tuple[str, object, Subject, int], ...]:
        """Each reader's refusal of `digests`, the subject it names a digest by, and its argument's position."""
        return (
            ("merkle_root", merkle_root(TAGGED, untyped(digests)), leaf_hash, 1),
            ("merkle_inclusion_proof", merkle_inclusion_proof(TAGGED, untyped(digests), 0), leaf_hash, 1),
            ("merkle_consistency_proof", merkle_consistency_proof(TAGGED, untyped(digests), 0), leaf_hash, 1),
            ("InclusionProof.of", InclusionProof.of(TAGGED, 0, 1, untyped(digests)), path_element, 3),
            ("ConsistencyProof.of", ConsistencyProof.of(TAGGED, 0, 1, untyped(digests)), path_element, 3),
        )

    def width_at(subject: Subject, index: int, actual: int) -> Err[merkle_errors.Encoding]:
        return Err(merkle_digest(subject(index), actual))

    cases = (
        ([bad], 0, 1),
        ([valid, bad], 1, 1),
        ([valid, bad, *([valid] * 64)], 1, 1),
        ([bad, b"yy"], 0, 1),
        ([valid, valid + b"\x00", b""], 1, 33),
        ([valid, memoryview(bytes(1 << 20))], 1, 1 << 20),
        ([bytearray(valid), bytearray(31)], 1, 31),
    )
    for digests, index, actual in cases:
        for name, refused, subject, _ in readers(digests):
            assert refused == width_at(subject, index, actual), (name, index, actual)
    # Boundary type errors still take precedence, including after an invalid-width digest: the list's element 1
    for name, refused, _, position in readers([bad, object()]):
        assert refused == mismatch(argument("bytes", position, 1)), name
    for tail in (bytearray(valid), memoryview(valid)):
        for name, refused, subject, _ in readers([bad, tail]):
            assert refused == width_at(subject, 0, 1), (name, type(tail).__name__)
    released = memoryview(valid)
    released.release()
    for name, refused, _, position in readers([bad, released]):
        assert refused == mismatch(argument("bytes", position, 1)), f"{name}: a released memoryview is no bytes"
    # the constructors measure their path, then check the index or sizes, and only then copy it
    path: list[bytes | bytearray | memoryview] = [valid, memoryview(valid), bytearray(valid)]
    assert InclusionProof.of(TAGGED, 2, 1, path) == Err(merkle_errors.IndexOutOfRange(index=2, size=1))
    assert ConsistencyProof.of(TAGGED, 2, 1, path) == Err(merkle_errors.InvalidSizes(old_size=2, new_size=1))
    assert InclusionProof.of(TAGGED, 2, 1, [*path, bad]) == width_at(path_element, 3, 1), "a width before the index"
    assert ConsistencyProof.of(TAGGED, 2, 1, [*path, bad]) == width_at(path_element, 3, 1), "a width before the sizes"
    copied = ok(InclusionProof.of(TAGGED, 0, 1, path), "a path of each bytes type")
    assert copied.path == (valid,) * 3, "each element copied as its bytes"


def test_value_commitments_hash_as_the_leaf_of_a_value() -> None:
    for c in MERKLE["valueCommitments"]:
        v = value_of(c["cbor"])
        assert ok(value_commitment(v), "commit").hex() == c["commitment"], "commit(v)"
        assert ok(TAGGED.leaf_hash(v), "leaf").hex() == c["leafHash"], "leaf hash"


def test_commitment_limits() -> None:
    """The commitment within each row's limit (its tag and a byte string's raw bytes, or any other value's encoding,
    counted), and the commitment without a limit where the limit is past the ceiling (2^31 - 9)."""

    def check(c: Json) -> Mismatch | None:
        wraps: tuple[tuple[Literal["wrap"], bytes, int], ...] = tuple(
            ("wrap", bytes.fromhex(w["template"]), w["times"]) for w in c.get("steps", [])
        )
        v = ok(build_value(bytes.fromhex(c["value"]), wraps), c["name"])
        match c["outcome"]:
            case "accepted":
                expected: Result[bytes, object] = Ok(bytes.fromhex(c["commitment"]))
            case {"encodeError": e}:
                assert "commitment" not in c, f"{c['name']}: a refusal has no commitment"
                expected = Err(wire(encode.EncodeError, e))
            case other:
                msg = f"{c['name']}: no outcome {other!r}"
                raise AssertionError(msg)
        if c["maxBytes"] >= 2**31 - 9 and (
            whole := differs(c["name"], "without a limit", expected, value_commitment(v))
        ):
            return whole
        return differs(c["name"], "outcome", expected, value_commitment_within(v, c["maxBytes"]))

    assert failures(MERKLE["commitmentLimits"], check) == 8


def test_merkle_verify_through_a_value_leaf() -> None:
    tree = next(t for t in MERKLE["trees"] if t["size"] == 5)
    text = ok(Value.text("a"), "text")
    hashes = [ok(TAGGED.leaf_hash(text), "leaf"), *(bytes.fromhex(h) for h in MERKLE["leafHashes"][1:5])]
    root = ok(merkle_root(TAGGED, hashes), "root")
    proof = value_of(tree["inclusion"][0])
    assert merkle_verify(TAGGED, root, 5, text, proof) == Ok(True), "a value leaf verifies through its commitment"
    as_bytes = ok(Value.bytes(b"\x61\x61"), "bytes")
    assert merkle_verify(TAGGED, root, 5, as_bytes, proof) == Ok(False), "bytes with the text's CBOR do not"
    assert merkle_verify(TAGGED, root, 6, text, proof) == Ok(False), "a head of another size"
    assert merkle_verify(TAGGED, root[:31], 5, text, proof) == Err(merkle_digest(merkle_subject.Root(), 31))
    wide = merkle_errors.Encoding(reason=merkle_encoding.HeadSize(head="head", negative=False, bits=64))
    assert merkle_verify(TAGGED, root, 2**63, text, proof) == Err(wide), "a head size past 2**63 - 1"
    heads: tuple[tuple[int, int, merkle_encoding.MerkleHead], ...] = ((2**63, 5, "oldHead"), (5, 2**64 - 1, "newHead"))
    for old, new, head in heads:
        refused = merkle_errors.Encoding(reason=merkle_encoding.HeadSize(head=head, negative=False, bits=64))
        assert merkle_consistency_verify(TAGGED, root, old, root, new, proof) == Err(refused), head
    # a size no u64 holds is the family's refusal too, by its sign and its magnitude's bit length, after the root
    for size, negative, bits in ((-1, True, 1), (2**64, False, 65), (-(2**70), True, 71)):
        refused = merkle_errors.Encoding(reason=merkle_encoding.HeadSize(head="head", negative=negative, bits=bits))
        assert merkle_verify(TAGGED, root, size, text, proof) == Err(refused), size
        assert merkle_verify(TAGGED, root[:31], size, text, proof) == Err(merkle_digest(merkle_subject.Root(), 31))
        old_head = merkle_errors.Encoding(reason=merkle_encoding.HeadSize(head="oldHead", negative=negative, bits=bits))
        assert merkle_consistency_verify(TAGGED, root, size, root, size, proof) == Err(old_head), f"{size}: old head"
        new_head = merkle_errors.Encoding(reason=merkle_encoding.HeadSize(head="newHead", negative=negative, bits=bits))
        assert merkle_consistency_verify(TAGGED, root, 5, root, size, proof) == Err(new_head), f"{size}: new head"
    assert merkle_verify(TAGGED, root, untyped("5"), text, proof) == mismatch(argument("integer", 2)), (
        "the size: an int"
    )


def test_merkle_head_reads_a_heads_jlvm_form_by_its_shape_root_and_size() -> None:
    """A head's JLVM form, refused in order: its shape, its root's width (named as the head's root), then its size."""
    root = bytes(range(32))
    assert merkle_head(TAGGED, ok(Value.of({"root": root, "size": 5}), "head")) == Ok((root, 5))
    subjects: dict[merkle_encoding.MerkleHead, merkle_subject.MerkleDigestSubject] = {
        "head": merkle_subject.Root(),
        "oldHead": merkle_subject.OldRoot(),
        "newHead": merkle_subject.NewRoot(),
    }
    heads: tuple[merkle_encoding.MerkleHead, ...] = ("head", "oldHead", "newHead")
    for head in heads:
        shape = Err(merkle_errors.Encoding(reason=merkle_encoding.HeadShape(head=head)))
        forms: list[Data] = [
            1,
            {"root": root},
            {"root": root[:31], "size": -1, "x": 1},
            {"root": "r", "size": 5},
            {"root": root, "size": "5"},
        ]
        for form in forms:
            assert merkle_head(TAGGED, ok(Value.of(form), "form"), head) == shape, (head, form)
        short = ok(Value.of({"root": root[:31], "size": -1}), "short")
        assert merkle_head(TAGGED, short, head) == Err(merkle_digest(subjects[head], 31)), f"{head}: the root first"
        for size, negative, bits in ((-1, True, 1), (2**63, False, 64), (2**64, False, 65)):
            refused = merkle_errors.Encoding(reason=merkle_encoding.HeadSize(head=head, negative=negative, bits=bits))
            assert merkle_head(TAGGED, ok(Value.of({"root": root, "size": size}), "size"), head) == Err(refused), size
        top = ok(Value.of({"root": root, "size": 2**63 - 1}), "top")
        assert merkle_head(TAGGED, top, head) == Ok((root, 2**63 - 1)), head
    other = merkle_head(TAGGED, ok(Value.of({"root": root, "size": 5}), "head"), untyped("tail"))
    assert other == mismatch(argument("merkleHead", 2)), "no head's name"
    assert merkle_head(TAGGED, ok(Value.of({"root": root, "size": 5}), "head"), untyped(1)) == mismatch(
        argument("merkleHead", 2)
    ), "no str"


MERKLE_MALFORMED: Final = (
    "index-equals-size",
    "index-above-size",
    "empty-tree",
    "short-digest",
    "negative-index",
    "index-2-63",
    "index-minus-2-64",
    "missing-size",
    "old-above-new",
    "old-above-empty",
    "long-digest",
    "negative-old",
    "extra-field",
)
"""The `malformed` rows of `merkle_v3.json`, by name, in order."""


class MerkleProofKind(Enum):
    """The proof a `malformed` row of `merkle_v3.json` decodes, read from its label once: an unknown label fails."""

    INCLUSION = "inclusion"
    CONSISTENCY = "consistency"


def test_merkle_malformed_rows() -> None:
    """Every row is refused exactly as the row records it whole, the reference's refusal (`MerkleVectors.scala`)."""
    assert tuple(c["name"] for c in MERKLE["malformed"]) == MERKLE_MALFORMED, "the malformed rows, and no other"

    def check(c: Json) -> Mismatch | None:
        form = value_of(c["cbor"])
        kind = MerkleProofKind(c["kind"])
        got: Ok[object] | Err[object]
        match kind:
            case MerkleProofKind.INCLUSION:
                got = InclusionProof.decode(TAGGED, form)
            case MerkleProofKind.CONSISTENCY:
                got = ConsistencyProof.decode(TAGGED, form)
            case _:
                assert_never(kind)
        return differs(c["name"], "refusal", Err(wire(merkle_errors.MerkleError, c["error"])), got)

    assert failures(MERKLE["malformed"], check) == 13


def test_merkle_constructors_take_sizes_up_to_2_63_minus_1() -> None:
    top = 2**63 - 1
    assert isinstance(InclusionProof.of(TAGGED, top - 1, top, []), Ok)
    assert InclusionProof.of(TAGGED, top, 2**63, []) == Err(merkle_errors.IndexOutOfRange(index=top, size=2**63))
    assert isinstance(ConsistencyProof.of(TAGGED, top, top, []), Ok)
    assert ConsistencyProof.of(TAGGED, 0, 2**63, []) == Err(merkle_errors.InvalidSizes(old_size=0, new_size=2**63))
    assert InclusionProof.of(TAGGED, 2**64, 1, []) == mismatch(argument("uint64", 1)), "past u64"


def test_merkle_paths_break_rfc_9162_by_their_reasons() -> None:
    """A well-formed path of the wrong length, and the empty-tree rules, each by its reason."""
    tree = next(t for t in MERKLE["trees"] if t["size"] == 7)
    root, leaf = bytes.fromhex(tree["root"]), bytes.fromhex(MERKLE["leafHashes"][3])
    good = ok(InclusionProof.decode(TAGGED, value_of(tree["inclusion"][3])), "inclusion")
    short = ok(InclusionProof.of(TAGGED, 3, 7, list(good.path[1:])), "short")
    long = ok(InclusionProof.of(TAGGED, 3, 7, [*good.path, leaf]), "long")
    invalid = merkle_errors.InvalidProof
    assert merkle_check_inclusion(TAGGED, root, leaf, short) == Err(
        invalid(reason=merkle_proof.PathTooShort(proof="inclusion"))
    )
    assert merkle_check_inclusion(TAGGED, root, leaf, long) == Err(
        invalid(reason=merkle_proof.PathTooLong(proof="inclusion"))
    )
    zero = ok(ConsistencyProof.of(TAGGED, 0, 7, []), "from zero")
    assert merkle_check_consistency(TAGGED, root, root, zero) == Err(invalid(reason=merkle_proof.EmptyOldTree()))
    equal = ok(ConsistencyProof.of(TAGGED, 7, 7, [root]), "equal sizes")
    assert merkle_check_consistency(TAGGED, root, root, equal) == Err(invalid(reason=merkle_proof.EqualSizes()))
    old = bytes.fromhex(next(t for t in MERKLE["trees"] if t["size"] == 3)["root"])
    empty = ok(ConsistencyProof.of(TAGGED, 3, 7, []), "no path")
    assert merkle_check_consistency(TAGGED, old, root, empty) == Err(invalid(reason=merkle_proof.EmptyPath()))


# ------------------------------------------------------------------------------------------------ tries

TRIE: Final = load("trie_v4.json")
# the fixtures whose proofs hold a stub that a range row reaches
STUBBED_FIXTURES: Final = ["fixed-2-range", "variable-3-range", "fixed-2-twins"]
T: Final = ok(TrieHashing.of("SHA-256"), "trie hashing")


def mode_of(m: Json) -> KeyMode:
    return ok(KeyMode.fixed(m["fixed"]) if "fixed" in m else KeyMode.variable(m["variable"]), "mode")


def lookup_hex(found: object) -> Json:
    match found:
        case Present(value_hash=h):
            return {"present": h.hex()}
        case Absent():
            return "absent"
        case NotCovered():
            return "notCovered"
    msg = f"not a lookup: {found!r}"
    raise AssertionError(msg)


def listing_hex(listed: object) -> Json:
    if isinstance(listed, NotCovered):
        return "notCovered"
    assert isinstance(listed, tuple)
    return [{"key": k.hex(), "valueHash": v.hex()} for k, v in listed]


def test_trie_empty_root_and_node_hashes() -> None:
    assert T.empty.hex() == TRIE["emptyRoot"]
    leaf, branch = TRIE["nodeHashes"]["leaf"], TRIE["nodeHashes"]["branch"]
    s = leaf["segment"]
    assert (
        ok(T.leaf_hash(s["bits"], bytes.fromhex(s["bytes"]), bytes.fromhex(leaf["valueHash"])), "leaf").hex()
        == leaf["hash"]
    )
    s = branch["segment"]
    got = T.branch_hash(
        s["bits"], bytes.fromhex(s["bytes"]), bytes.fromhex(branch["valueHash"]), bytes.fromhex(branch["left"])
    )
    assert ok(got, "branch").hex() == branch["hash"]


def test_trie_fixtures() -> None:
    for f in TRIE["fixtures"]:
        mode, root = mode_of(f["mode"]), bytes.fromhex(f["root"])
        entries = [(bytes.fromhex(e["key"]), bytes.fromhex(e["valueHash"])) for e in f["entries"]]
        assert ok(trie_root(T, mode, entries), "root").hex() == f["root"], f"{f['name']}: builds the root"
        assert ok(trie_root(T, mode, entries[::-1]), "root").hex() == f["root"], f"{f['name']}: in any order"
        proof = value_of(f["proof"]["cbor"])
        checked = ok(trie_check(T, mode, root, proof), f["name"])
        assert isinstance(checked, VerifiedTrieProof)
        assert ok(checked.encode(), "encode") == proof, f"{f['name']}: re-encodes to the same records"
        for row in f["proof"]["lookups"]:
            assert lookup_hex(ok(checked.lookup(bytes.fromhex(row["key"])), "lookup")) == row["result"], row["key"]
        for row in f["proof"]["prefixListings"]:
            assert listing_hex(ok(checked.prefix(bytes.fromhex(row["prefix"])), "prefix")) == row["entries"], row[
                "prefix"
            ]
        for row in f["proof"]["rangeListings"]:
            until = None if row.get("until") is None else bytes.fromhex(row["until"])
            got = listing_hex(ok(checked.range(bytes.fromhex(row["from"]), until), "range"))
            expected = row["result"] if row["result"] == "notCovered" else row["result"]["entries"]
            assert got == expected, f"[{row['from']}, {row.get('until')})"
            first = entries[0][0] if entries else b""
            verdict = trie_range_verify(
                T, mode, root, bytes.fromhex(row["from"]), until, [(first, ok(Value.int(0), "0"))], proof
            )
            if row["result"] == "notCovered":
                assert verdict == Err(trie_errors.NotCovered(query="range"))
            else:
                assert verdict == Ok(False), "a covered range with a wrong claim"
        for row in f["proof"]["ranges"]:
            until = None if row.get("until") is None else bytes.fromhex(row["until"])
            assert not isinstance(ok(checked.range(bytes.fromhex(row["from"]), until), "range"), NotCovered)
        other = bytes([root[0] ^ 1]) + root[1:]
        assert trie_verify_proof(T, mode, other, proof) == Ok(None), "another root is no proof of it"
        assert trie_check(T, mode, other, proof) == Err(
            trie_errors.RootMismatch(expected=other.hex(), computed=f["root"])
        )


def test_a_prefix_that_reaches_a_stub_is_not_covered() -> None:
    """No prefix row reaches a stub, so this pins `NotCovered(prefix)` as Scala's, Rust's and TypeScript's tests do: the
    empty prefix spans every key, so it reaches the stub each not-covered range row reaches."""
    stubbed = [f for f in TRIE["fixtures"] if any(r["result"] == "notCovered" for r in f["proof"]["rangeListings"])]
    assert [f["name"] for f in stubbed] == STUBBED_FIXTURES
    for f in stubbed:
        mode, root = mode_of(f["mode"]), bytes.fromhex(f["root"])
        proof = value_of(f["proof"]["cbor"])
        checked = ok(trie_check(T, mode, root, proof), f["name"])
        assert isinstance(checked, VerifiedTrieProof)
        assert ok(checked.prefix(b""), "prefix") == NotCovered(), f["name"]
        claim = [(bytes.fromhex(e["key"]), ok(Value.int(0), "0")) for e in f["entries"][:1]]
        verdict = trie_prefix_verify(T, mode, root, b"", claim, proof)
        assert verdict == Err(trie_errors.NotCovered(query="prefix")), f["name"]


def listed_range(row: Json) -> NotCovered | tuple[tuple[bytes, bytes], ...]:
    """A range row's expected listing as the SDK gives one: its entries as byte pairs, or `NotCovered()`."""
    match row["result"]:
        case {"entries": entries}:
            return tuple((bytes.fromhex(e["key"]), bytes.fromhex(e["valueHash"])) for e in entries)
        case "notCovered":
            return NotCovered()
    msg = f"not a range result: {row['result']!r}"
    raise AssertionError(msg)


def test_a_checked_trie_proof_answers_the_same_every_time() -> None:
    """One check, kept: repeated and interleaved queries of one checked proof give the vectors' answers each time."""
    assert [f["name"] for f in TRIE["fixtures"]] == [
        "fixed-2",
        "fixed-2-prefix",
        "variable-3",
        "variable-3-prefix",
        "fixed-2-range",
        "variable-3-range",
        "variable-3-everything",
        "fixed-2-twins",
    ]
    queries = {"lookups": 0, "prefixListings": 0, "rangeListings": 0}
    for f in TRIE["fixtures"]:
        mode, proof = mode_of(f["mode"]), value_of(f["proof"]["cbor"])
        checked = ok(trie_check(T, mode, bytes.fromhex(f["root"]), proof), f["name"])
        for section in queries:
            queries[section] += len(f["proof"][section])
        ranges = [
            (
                bytes.fromhex(row["from"]),
                None if row.get("until") is None else bytes.fromhex(row["until"]),
                listed_range(row),
            )
            for row in f["proof"]["rangeListings"]
        ]
        for turn in range(3):
            for row in f["proof"]["lookups"]:
                got = lookup_hex(ok(checked.lookup(bytes.fromhex(row["key"])), "lookup"))
                assert got == row["result"], f"{f['name']}: lookup {row['key']}, turn {turn}"
            for row in f["proof"]["prefixListings"]:
                got = listing_hex(ok(checked.prefix(bytes.fromhex(row["prefix"])), "prefix"))
                assert got == row["entries"], f"{f['name']}: prefix {row['prefix']}, turn {turn}"
            for start, until, expected in ranges:
                listed = ok(checked.range(start, until), "range")
                assert listed == expected, f"{f['name']}: range from {start.hex()}, turn {turn}"
            assert ok(checked.encode(), "encode") == proof, f"{f['name']}: encode, turn {turn}"
    assert queries == {"lookups": 29, "prefixListings": 2, "rangeListings": 21}
    listings = [row for f in TRIE["fixtures"] for row in f["proof"]["rangeListings"]]
    assert sum(row["result"] == "notCovered" for row in listings) == 7, "range listings not covered"


def bounds_of(row: Json) -> tuple[bytes, bytes | None]:
    """A proof's range query: `from`, and `until` (`None` unbounded)."""
    return bytes.fromhex(row["from"]), None if row.get("until") is None else bytes.fromhex(row["until"])


def test_trie_prove_gives_every_fixtures_proof() -> None:
    """`trie_prove` over each fixture's entries, answering its proof's keys, prefixes and ranges, is the fixture's proof
    exactly, by its canonical CBOR, in any order of the entries; it checks against the fixture's root and covers every
    query it was made for."""
    queries = {"keys": 0, "prefixes": 0, "ranges": 0}
    proved = 0
    for f in TRIE["fixtures"]:
        name, mode, root = f["name"], mode_of(f["mode"]), bytes.fromhex(f["root"])
        entries = [(bytes.fromhex(e["key"]), bytes.fromhex(e["valueHash"])) for e in f["entries"]]
        keys = [bytes.fromhex(k) for k in f["proof"]["keys"]]
        prefixes = [bytes.fromhex(x) for x in f["proof"]["prefixes"]]
        ranges = [bounds_of(r) for r in f["proof"]["ranges"]]
        for section, asked in (("keys", keys), ("prefixes", prefixes), ("ranges", ranges)):
            queries[section] += len(asked)
        proof = ok(trie_prove(T, mode, entries, keys, prefixes, ranges), name)
        assert ok(cbor_encode(proof), "cbor").hex() == f["proof"]["cbor"], f"{name}: the fixture's proof"
        assert trie_prove(T, mode, entries[::-1], keys, prefixes, ranges) == Ok(proof), f"{name}: in any order"
        assert trie_prove(T, mode, tuple(entries), tuple(keys), tuple(prefixes), tuple(ranges)) == Ok(proof), (
            f"{name}: tuples"
        )
        named = trie_prove(T, mode, entries, keys=keys, prefixes=prefixes, ranges=ranges)
        assert named == Ok(proof), f"{name}: by name"
        checked = ok(trie_check(T, mode, root, proof), f"{name}: checks against the root")
        assert isinstance(checked, VerifiedTrieProof)
        for key in keys:
            assert not isinstance(ok(checked.lookup(key), "lookup"), NotCovered), f"{name}: covers {key.hex()}"
        for prefix in prefixes:
            assert not isinstance(ok(checked.prefix(prefix), "prefix"), NotCovered), f"{name}: covers {prefix.hex()}"
        for start, until in ranges:
            assert not isinstance(ok(checked.range(start, until), "range"), NotCovered), f"{name}: covers the range"
        proved += 1
    assert proved == 8, "every fixture"
    assert queries == {"keys": 6, "prefixes": 2, "ranges": 7}, "every query of the fixtures"


def test_trie_prove_without_queries_and_of_the_empty_trie() -> None:
    mode = ok(KeyMode.fixed(2), "fixed 2")
    v1, v2 = bytes([1]) * 32, bytes([2]) * 32
    entries = [(b"\x00\x01", v1), (b"\x80\x01", v1)]
    root = ok(trie_root(T, mode, entries), "root")
    # no query: the root alone, a stub, which checks against the root and covers nothing
    bare = ok(trie_prove(T, mode, entries), "no query")
    assert bare == ok(trie_prove(T, mode, entries, (), (), ()), "empty queries"), "the defaults are no queries"
    checked = ok(trie_check(T, mode, root, bare), "a stub of the root")
    assert ok(checked.lookup(b"\x00\x01"), "lookup") == NotCovered(), "a stub covers nothing"
    # the empty trie's proof is empty, whatever the queries, and checks against the empty root
    empty = ok(trie_prove(T, mode, [], [b"\x00\x01"], [b""], [(b"", None)]), "the empty trie")
    assert empty == ok(Value.array([]), "[]"), "the empty trie's proof"
    assert ok(ok(trie_check(T, mode, T.empty, empty), "check").lookup(b"\x00\x01"), "lookup") == Absent()
    # later duplicates win, as trie_root builds them
    replaced = ok(trie_prove(T, mode, [*entries, (b"\x00\x01", v2)], [b"\x00\x01"]), "a replaced value")
    replaced_root = ok(trie_root(T, mode, [(b"\x00\x01", v2), (b"\x80\x01", v1)]), "the replaced root")
    found = ok(ok(trie_check(T, mode, replaced_root, replaced), "check").lookup(b"\x00\x01"), "lookup")
    assert found == Present(value_hash=v2), "the later value"
    # prefixes and bounds are bit strings, never checked against the mode
    assert isinstance(trie_prove(T, mode, entries, [], [b"\x00\x01\x02\x03"], [(b"", b"\x00\x01\x02")]), Ok)


def test_trie_prove_refuses_by_cheap_checks_first() -> None:
    """Every argument's own type, in order; then each list's elements' types, list by list in order; then each value
    hash's width, each entry's key and each query key against the mode, in order, by measured lengths (the reference's
    refusals: building the trie, then proving); then the proof's weight."""
    mode = ok(KeyMode.fixed(2), "fixed 2")
    v = bytes(32)
    entries = [(b"\x00\x01", v), (b"\x80\x01", v)]

    def fixed(actual: int) -> Err[trie_errors.TrieError]:
        return Err(trie_errors.InvalidKey(reason=trie_key_reason.FixedLength(bytes=2, actual=actual)))

    assert trie_prove(T, mode, [*entries, (b"\x01", v), (b"\x01\x02\x03", v)]) == fixed(1), "the first entry's key"
    assert trie_prove(T, mode, entries, [b"\x00\x01", b"\x01\x02\x03", b"\x01"]) == fixed(3), "the first query key"
    assert trie_prove(T, mode, [(b"\x01", v)], [b"\x01\x02\x03"]) == fixed(1), "an entry's key before a query key"
    variable = ok(KeyMode.variable(2), "variable 2")
    assert trie_prove(T, variable, entries, [b"", b"\x01\x02\x03"]) == Err(
        trie_errors.InvalidKey(reason=trie_key_reason.VariableLength(max_bytes=2, actual=3))
    ), "past a variable mode's longest key"

    def value_width(index: int, actual: int) -> Err[trie_errors.TrieError]:
        subject = trie_subject.ValueHash(index=index)
        return Err(trie_errors.Encoding(reason=trie_encoding.InvalidDigest(subject=subject, error=width(actual))))

    widths = [(b"\x00\x01", v), (b"\x01", v[:31]), (b"\x02\x02", v[:30])]
    assert trie_prove(T, mode, widths) == value_width(1, 31), "the first value hash of another width"
    assert trie_prove(T, mode, widths, [b"\x01"]) == value_width(1, 31), "every width before any key"
    assert trie_prove(T, mode, [(b"\x01", v + b"\x00")], [b"\x01"]) == value_width(0, 33), "too wide"
    # trie_root checks its entries in the same order
    assert trie_root(T, mode, widths) == value_width(1, 31), "trie_root: every width before any key"
    assert trie_root(T, mode, [*entries, (b"\x01", v), (b"\x01\x02\x03", v)]) == fixed(1), "trie_root: then each key"

    # a proof over the cap is never made; one just under it is
    longest = ok(KeyMode.variable(65535), "the widest mode")
    filler = bytes(65533)
    heavy = [(i.to_bytes(2, "big") + filler, v) for i in range(257)]
    assert trie_prove(T, longest, heavy, prefixes=[b""]) == Err(trie_errors.TooLarge(limit=MAX_PROOF_WEIGHT))
    under = ok(trie_prove(T, longest, heavy[:255], prefixes=[b""]), "under the cap")
    assert 16_000_000 < under.weight <= MAX_PROOF_WEIGHT, f"just under the cap: {under.weight}"
    assert isinstance(trie_prove(T, longest, heavy, [heavy[0][0]]), Ok), "one key's path is light"

    # every argument's type, by its position and place, before any width or key
    keyed = [(b"\x01", v[:31])]
    assert trie_prove(untyped(TAGGED), mode, keyed) == mismatch(argument("trieHashing", 0))
    assert trie_prove(T, untyped(1), keyed) == mismatch(argument("keyMode", 1))
    assert trie_prove(T, mode, untyped(iter(keyed))) == mismatch(argument("array", 2))
    assert trie_prove(T, mode, untyped([(b"\x01", v), (b"\x01", 1)])) == mismatch(argument("keyValueHash", 2, 1))
    assert trie_prove(T, mode, untyped([(b"\x01", v, v)])) == mismatch(argument("keyValueHash", 2, 0))
    assert trie_prove(T, mode, keyed, untyped(None)) == mismatch(argument("array", 3)), "None is no keys"
    assert trie_prove(T, mode, keyed, untyped([b"\x01", "k"])) == mismatch(argument("bytes", 3, 1))
    assert trie_prove(T, mode, keyed, prefixes=untyped(b"")) == mismatch(argument("array", 4))
    assert trie_prove(T, mode, keyed, prefixes=untyped([1])) == mismatch(argument("bytes", 4, 0))
    assert trie_prove(T, mode, keyed, ranges=untyped(None)) == mismatch(argument("array", 5)), "None is no ranges"
    assert trie_prove(T, mode, keyed, ranges=untyped([(b"", None), b""])) == mismatch(argument("mapEntry", 5, 1)), (
        "a range that is no pair"
    )
    assert trie_prove(T, mode, keyed, ranges=untyped([(b"", None, None)])) == mismatch(argument("mapEntry", 5, 0)), (
        "nor a triple"
    )
    assert trie_prove(T, mode, keyed, ranges=untyped([(None, b"")])) == mismatch(argument("bytes", 5, 0)), "from"
    assert trie_prove(T, mode, keyed, ranges=untyped([(b"", "z")])) == mismatch(argument("bytes", 5, 0)), "until"
    assert trie_prove(T, mode, keyed, [b"\x01\x02\x03"], [], untyped([1])) == mismatch(argument("mapEntry", 5, 0)), (
        "the last argument's type before the first width or key"
    )
    # every argument's own type before any list's elements, then the elements, list by list
    assert trie_prove(T, mode, untyped([None]), untyped(None)) == mismatch(argument("array", 3)), "keys before entry 0"
    assert trie_prove(T, mode, untyped([None]), [], [], untyped(None)) == mismatch(argument("array", 5)), "ranges"
    assert trie_prove(T, mode, keyed, untyped([1]), untyped(b"")) == mismatch(argument("array", 4)), (
        "prefixes before key 0"
    )
    assert trie_prove(T, untyped(None), untyped(None), untyped(None)) == mismatch(argument("keyMode", 1)), "in order"
    assert trie_prove(T, mode, untyped([None]), untyped([1]), untyped([1]), untyped([1])) == mismatch(
        argument("keyValueHash", 2, 0)
    ), "the entries' elements first"
    assert trie_prove(T, mode, keyed, untyped([1]), untyped([1]), untyped([1])) == mismatch(argument("bytes", 3, 0)), (
        "then the keys'"
    )
    assert trie_prove(T, mode, keyed, [], untyped([1]), untyped([1])) == mismatch(argument("bytes", 4, 0)), (
        "then the prefixes'"
    )
    # a range is a pair, a list or a tuple
    listed = trie_prove(T, mode, entries, ranges=untyped([[b"\x00", None], [b"\x00", b"\x80"]]))
    assert listed == trie_prove(T, mode, entries, ranges=[(b"\x00", None), (b"\x00", b"\x80")]), "a list pair"


TRIE_MALFORMED: Final = (
    "branch-one-child-no-value",
    "branch-one-child-no-value-fixed",
    "branch-no-children",
    "branch-children-minus-1",
    "branch-children-4",
    "branch-children-minus-4",
    "non-zero-padding",
    "segment-length-mismatch",
    "short-digest",
    "trailing-record",
    "unfinished-branch",
    "fixed-leaf-too-short",
    "fixed-leaf-too-long",
    "fixed-branch-value",
    "fixed-branch-too-deep",
    "variable-leaf-unaligned",
    "variable-leaf-too-long",
    "variable-branch-value-unaligned",
)
"""The `malformed` rows of `trie_v4.json`, by name, in order."""


def test_trie_malformed_rows() -> None:
    """Every row is refused exactly as the row records it whole, the reference's refusal (`TrieVectors.scala`):
    decoding refuses the mode-free rules as Encoding, verification against the root the records hash to the mode's
    rules as InvalidProof."""
    assert tuple(c["name"] for c in TRIE["malformed"]) == TRIE_MALFORMED, "the malformed rows, and no other"

    def check(c: Json) -> Mismatch | None:
        got = trie_verify_proof(T, mode_of(c["mode"]), bytes.fromhex(c["root"]), value_of(c["cbor"]))
        return differs(c["name"], "refusal", Err(wire(trie_errors.TrieError, c["error"])), got)

    assert failures(TRIE["malformed"], check) == 18


# ------------------------------------------------------------------------------------------------ Poseidon

POSEIDON: Final = load("poseidon_v1.json")


def test_poseidon_hash_vectors() -> None:
    for c in POSEIDON["poseidon"]:
        assert poseidon_hash([int(x) for x in c["inputs"]]) == Ok(int(c["output"])), c["inputs"]
    assert (
        ok(poseidon_hash([FR_MODULUS - 1]), "r - 1")
        == 3366645945435192953002076803303112651887535928162668198103357554665518664470
    )
    assert err(poseidon_hash([]), "none") == poseidon_errors.InputCount(count=0, max=4)
    assert err(poseidon_hash([1] * 5), "five") == poseidon_errors.InputCount(count=5, max=4)
    assert poseidon_compress(1, 2) == poseidon_hash([1, 2])
    assert err(poseidon_hash([FR_MODULUS]), "r") == poseidon_errors.NonCanonical(negative=False, bits=254)
    assert err(poseidon_hash([2**100_000]), "huge") == poseidon_errors.NonCanonical(negative=False, bits=100_001)


def test_a_refused_field_element_is_named_by_its_sign_and_magnitudes_bit_length() -> None:
    """-1, 0, 1, 2**k and -2**k by conformance.md section 8's rule: -1 has 1 bit and -2**k has k + 1 (Java's
    `bitLength` would give 0 and k)."""
    refused = {
        -1: (True, 1),
        -2: (True, 2),
        -255: (True, 8),
        -256: (True, 9),
        -(2**300): (True, 301),
        2**254: (False, 255),
        2**300: (False, 301),
        FR_MODULUS: (False, 254),
    }
    for n, (negative, bits) in refused.items():
        assert err(poseidon_hash([n]), str(n)) == poseidon_errors.NonCanonical(negative=negative, bits=bits), n
    for n in (0, 1):
        assert isinstance(poseidon_hash([n]), Ok), n


def sparse_root(depth: int, leaves: dict[int, int]) -> int:
    """zk.md section 4's root of a sparse tree, by its definition: zero subtrees by the zero hashes."""
    zeros = ok(poseidon_zero_hashes(depth), "zeros")
    level = dict(leaves)
    for d in range(depth):
        parents: dict[int, int] = {}
        for p in {k >> 1 for k in level}:
            left, right = level.get(2 * p, zeros[d]), level.get(2 * p + 1, zeros[d])
            parents[p] = ok(poseidon_compress(left, right), "compress")
        level = parents
    return level.get(0, zeros[depth])


def test_poseidon_build_vectors() -> None:
    """Every build through `poseidon_tree_root`, its entries applied in order (a later entry for a position replacing an
    earlier one, a 0 emptying it), and by the definition, from the leaves that stand."""
    assert len(POSEIDON["builds"]) == 5
    for b in POSEIDON["builds"]:
        entries = [(int(e["position"]), int(e["leaf"])) for e in b["entries"]]
        assert poseidon_tree_root(b["depth"], entries) == Ok(int(b["root"])), b["entries"]
        assert poseidon_tree_root(b["depth"], tuple(entries)) == Ok(int(b["root"])), f"a tuple: {b['entries']}"
        leaves: dict[int, int] = {}
        for position, leaf in entries:
            if leaf == 0:
                leaves.pop(position, None)
            else:
                leaves[position] = leaf
        assert sparse_root(b["depth"], leaves) == int(b["root"]), b["entries"]


def test_poseidon_merkle_vectors() -> None:
    m = POSEIDON["merkle"]
    depth, root = m["depth"], int(m["root"])
    leaves = {int(p): int(x) for p, x in m["leaves"].items()}
    assert sparse_root(depth, leaves) == root
    assert poseidon_tree_root(depth, list(leaves.items())) == Ok(root), "the tree of the proofs, from its leaves"
    for p in m["proofs"]:
        position = int(p["position"])
        proof = ok(PoseidonMerkleProof.of(position, [int(s) for s in p["siblings"]]), "proof")
        assert ok(PoseidonMerkleProof.decode(ok(proof.encode(), "encode")), "decode") == proof, "round trip"
        if position in leaves:
            leaf = leaves[position]
            assert poseidon_verify_inclusion(leaf, proof, root, depth) == Ok(True), f"position {position}"
            assert poseidon_verify_absence(proof, root, depth) == Ok(False)
            assert poseidon_verify_inclusion(leaf + 1, proof, root, depth) == Ok(False)
        else:
            assert poseidon_verify_absence(proof, root, depth) == Ok(True), f"position {position} empty"
            assert poseidon_verify_inclusion(1, proof, root, depth) == Ok(False)
        assert poseidon_merkle_root(0, proof) != poseidon_merkle_root(5, proof)
    zeros = ok(poseidon_zero_hashes(depth), "zeros")
    empty = ok(PoseidonMerkleProof.of(3, list(reversed(zeros[:depth]))), "empty proof")
    assert poseidon_verify_absence(empty, zeros[depth], depth) == Ok(True), "an empty tree's root is the top zero hash"


def test_poseidon_tree_root_refuses_the_depth_then_each_entry() -> None:
    """Each argument's own type first; then the depth's range, as the verifiers read theirs; then every entry's type (a
    pair of ints); then every leaf as a field element (`Encoding`, naming the entry), then each position against
    `2**depth`, each in order, as the reference's binding reads its entries' leaves and then inserts them."""
    zeros = ok(poseidon_zero_hashes(4), "zeros")
    assert poseidon_tree_root(4, []) == Ok(zeros[4]), "the empty tree's root is the top zero hash"
    assert poseidon_tree_root(4, [(3, 5), (3, 0)]) == Ok(zeros[4]), "a later 0 empties a position"
    # the deepest tree's last position: every sibling on its path is a zero subtree on its left
    deepest = ok(poseidon_zero_hashes(256), "the deepest tree's zeros")
    last = 1
    for level in range(256):
        last = ok(poseidon_compress(deepest[level], last), "compress")
    assert poseidon_tree_root(256, [(2**256 - 1, 1)]) == Ok(last), "the deepest tree's last position"
    # each argument's own type, in order, before the depth's range
    assert poseidon_tree_root(untyped("4"), []) == mismatch(argument("integer", 0)), "the depth: an int"
    assert poseidon_tree_root(untyped(4.0), []) == mismatch(argument("integer", 0)), "nor a float"
    assert poseidon_tree_root(untyped(True), untyped(None)) == mismatch(argument("integer", 0)), "nor a bool, first"
    assert poseidon_tree_root(4, untyped({3: 5})) == mismatch(argument("array", 1)), "the entries: a list or tuple"
    assert poseidon_tree_root(0, untyped(None)) == mismatch(argument("array", 1)), "the entries' type before Depth"
    assert poseidon_tree_root(2**100, untyped("no entries")) == mismatch(argument("array", 1)), "before a wide Depth"
    # the depth: Depth by its sign and bit length, before any entry is read
    for depth, negative, bits in ((0, False, 0), (257, False, 9), (-1, True, 1), (2**100, False, 101), (-256, True, 9)):
        refused = poseidon_tree_root(depth, untyped([None, (0, FR_MODULUS), (-1, 1)]))
        assert refused == Err(pmt_errors.Depth(negative=negative, depth_bits=bits)), depth
    # each entry: a pair of ints, at its place
    for bad in ((3,), (3, 5, 7), [3, "5"], ("3", 5), (True, 5), (3, 5.0), 3, None):
        assert poseidon_tree_root(4, untyped([(0, 1), bad])) == mismatch(argument("positionedLeaf", 1, 1)), repr(bad)
    listed = poseidon_tree_root(4, untyped([[0, 1], [15, 2]]))
    assert listed == poseidon_tree_root(4, [(0, 1), (15, 2)]), "a list pair"
    every_type_first = untyped([(16, FR_MODULUS), (-1, 1), (0,)])
    assert poseidon_tree_root(4, every_type_first) == mismatch(argument("positionedLeaf", 1, 2)), "types first"

    # a position by its sign and bit length, one past 64 bits refused before it is converted: the first, in order
    def position(negative: bool, bits: int, depth: int = 4) -> Err[pmt_errors.PoseidonMerkleError]:
        return Err(pmt_errors.Position(negative=negative, position_bits=bits, depth=depth))

    assert poseidon_tree_root(4, [(16, 1)]) == position(False, 5), "2**depth"
    assert poseidon_tree_root(4, [(-1, 1)]) == position(True, 1), "negative"
    assert poseidon_tree_root(4, [(-(2**100), 1)]) == position(True, 101), "wide and negative"
    assert poseidon_tree_root(4, [(2**100_000, 1)]) == position(False, 100_001), "refused before it is converted"
    assert poseidon_tree_root(64, [(2**64, 1)]) == position(False, 65, 64), "past what a u64 holds"
    assert poseidon_tree_root(256, [(2**256, 1)]) == position(False, 257, 256), "past the deepest tree"
    assert poseidon_tree_root(4, [(3, 1), (17, 1), (-1, 1)]) == position(False, 5), "the first refused, in order"

    # a leaf as a field element: `Encoding`, the element naming its entry, with Poseidon's `NonCanonical` (by the
    # leaf's sign and bit length); every leaf before any position
    def leaf(index: int, negative: bool, bits: int) -> Err[pmt_errors.PoseidonMerkleError]:
        error = poseidon_errors.NonCanonical(negative=negative, bits=bits)
        return Err(
            pmt_errors.Encoding(reason=pmt_encoding.Element(subject=pmt_subject.Entry(index=index), error=error))
        )

    assert poseidon_tree_root(4, [(0, FR_MODULUS)]) == leaf(0, False, 254), "r"
    assert poseidon_tree_root(4, [(0, -1)]) == leaf(0, True, 1), "negative"
    assert poseidon_tree_root(4, [(0, 2**100_000)]) == leaf(0, False, 100_001), "wide"
    assert poseidon_tree_root(4, [(0, 1), (1, FR_MODULUS - 1), (2, -(2**300))]) == leaf(2, True, 301), "by its index"
    assert poseidon_tree_root(4, [(0, 2**256), (1, -1)]) == leaf(0, False, 257), "the first refused, in order"
    assert poseidon_tree_root(4, [(16, 1), (0, FR_MODULUS)]) == leaf(1, False, 254), "every leaf before any position"


def test_poseidon_verifier_depth_binds_the_proof() -> None:
    leaf, right = 5, 7
    node = ok(poseidon_compress(leaf, right), "node")
    root = ok(poseidon_compress(node, 0), "root")
    full = ok(PoseidonMerkleProof.of(0, [0, right]), "full")
    assert poseidon_verify_inclusion(leaf, full, root, 2) == Ok(True)
    assert poseidon_verify_inclusion(leaf, full, root + 1, 2) == Ok(False)
    # the inner node as a leaf, through a path one level short, and the root through an empty one
    short = ok(PoseidonMerkleProof.of(0, [0]), "short")
    assert poseidon_merkle_root(node, short) == Ok(root)
    forged = err(poseidon_verify_inclusion(node, short, root, 2), "forged")
    assert forged == pmt_errors.DepthMismatch(expected=2, actual=1)
    empty = ok(PoseidonMerkleProof.of(0, []), "empty")
    as_leaf = err(poseidon_verify_inclusion(root, empty, root, 1), "root")
    assert as_leaf == pmt_errors.DepthMismatch(expected=1, actual=0)
    assert err(poseidon_verify_absence(full, root, 1), "longer") == pmt_errors.DepthMismatch(expected=1, actual=2)
    # the depth's range first, whatever the path
    assert err(poseidon_verify_absence(full, root, 0), "zero") == pmt_errors.Depth(negative=False, depth_bits=0)
    assert err(poseidon_verify_absence(full, root, 257), "257") == pmt_errors.Depth(negative=False, depth_bits=9)
    assert err(poseidon_verify_absence(full, root, -1), "negative") == pmt_errors.Depth(negative=True, depth_bits=1)
    assert err(poseidon_verify_absence(full, root, -256), "-2**8") == pmt_errors.Depth(negative=True, depth_bits=9)
    assert err(poseidon_verify_absence(full, root, 2**100), "wide") == pmt_errors.Depth(negative=False, depth_bits=101)
    # the zero hashes' depth, read as the verifiers read theirs (as TypeScript and Java read it): 0 and a negative
    # depth are refused too, and a wide one by its bit length, never saturated at 2**63 - 1
    assert err(poseidon_zero_hashes(0), "zeros 0") == pmt_errors.Depth(negative=False, depth_bits=0)
    assert err(poseidon_zero_hashes(-1), "zeros -1") == pmt_errors.Depth(negative=True, depth_bits=1)
    assert err(poseidon_zero_hashes(-(2**100)), "zeros -2**100") == pmt_errors.Depth(negative=True, depth_bits=101)
    assert err(poseidon_zero_hashes(257), "zeros 257") == pmt_errors.Depth(negative=False, depth_bits=9)
    assert err(poseidon_zero_hashes(2**63), "zeros 2**63") == pmt_errors.Depth(negative=False, depth_bits=64)
    assert poseidon_zero_hashes(untyped(1.0)) == mismatch(argument("integer", 0)), "the zero hashes' depth: an int"
    assert ok(poseidon_zero_hashes(1), "zeros 1") == (0, ok(poseidon_compress(0, 0), "zero_1")), "the least depth"
    assert err(poseidon_verify_absence(full, root, -(2**100)), "wide") == pmt_errors.Depth(
        negative=True, depth_bits=101
    )
    assert poseidon_verify_absence(full, root, untyped("2")) == mismatch(argument("integer", 2)), "the depth: an int"
    assert poseidon_verify_inclusion(0, full, root, untyped(2.0)) == mismatch(argument("integer", 3)), "nor a float"
    # every argument's host type first, in argument order (conformance.md section 5), then the depth's range, before
    # the path's length, and before the leaf or the root is read as a field element
    not_a_proof = untyped("a proof")
    assert poseidon_verify_inclusion(FR_MODULUS, not_a_proof, FR_MODULUS, 0) == mismatch(
        argument("poseidonMerkleProof", 1)
    ), "the proof's type before the depth's range"
    assert poseidon_verify_absence(not_a_proof, FR_MODULUS, 257) == mismatch(argument("poseidonMerkleProof", 0))
    assert err(poseidon_verify_inclusion(FR_MODULUS, short, FR_MODULUS, 0), "the depth") == pmt_errors.Depth(
        negative=False, depth_bits=0
    )
    assert err(poseidon_verify_absence(short, FR_MODULUS, 257), "the depth") == pmt_errors.Depth(
        negative=False, depth_bits=9
    )
    # the path's length comes before the leaf and the root are read
    length_first = err(poseidon_verify_inclusion(FR_MODULUS, short, FR_MODULUS, 2), "length first")
    assert length_first == pmt_errors.DepthMismatch(expected=2, actual=1)
    assert err(poseidon_verify_absence(short, FR_MODULUS, 2), "length first") == pmt_errors.DepthMismatch(
        expected=2, actual=1
    )
    assert poseidon_verify_absence(not_a_proof, root, 2) == mismatch(argument("poseidonMerkleProof", 0))


def test_poseidon_malformed_proofs() -> None:
    assert PoseidonMerkleProof.of(4, [7, 7]) == Err(pmt_errors.Position(negative=False, position_bits=3, depth=2))
    assert isinstance(PoseidonMerkleProof.of(3, [7, 7]), Ok)
    assert PoseidonMerkleProof.of(1, []) == Err(pmt_errors.Position(negative=False, position_bits=1, depth=0))

    def wire(pos: int, sib: list[int]) -> Value:
        return ok(Value.of({"position": pos, "siblings": list[Data](sib)}), "wire")

    def undecodable(reason: decode_reason.DecodeReason, *path: path_segment.PathSegment) -> pmt_errors.Encoding:
        return pmt_errors.Encoding(reason=pmt_encoding.Value(cause=decode(reason, *path)))

    zero = integer_bound.Exact(value=0)
    assert PoseidonMerkleProof.decode(wire(2, [1])) == Err(
        pmt_errors.Position(negative=False, position_bits=2, depth=1)
    )
    # the schema's refusals, at the position and at a sibling, each by its typed path
    negative = err(PoseidonMerkleProof.decode(wire(-1, [])), "negative")
    upper = integer_bound.Wide(negative=False, bits=256)
    assert negative == undecodable(
        decode_reason.IntegerRange(negative=True, bits=1, lower=zero, upper=upper), key("position")
    )
    wide_negative = err(PoseidonMerkleProof.decode(wire(-(2**64), [])), "-2**64")
    assert wide_negative == undecodable(
        decode_reason.IntegerRange(negative=True, bits=65, lower=zero, upper=upper), key("position")
    )
    not_below_r = err(PoseidonMerkleProof.decode(wire(0, [FR_MODULUS])), "r")
    field = integer_bound.Wide(negative=False, bits=254)
    sibling = (key("siblings"), index(0))
    assert not_below_r == undecodable(
        decode_reason.IntegerRange(negative=False, bits=254, lower=zero, upper=field), *sibling
    )
    deep = err(PoseidonMerkleProof.decode(wire(0, [0] * 257)), "deep")
    assert deep == undecodable(decode_reason.ArrayLength(actual=257, lower=0, upper=256), key("siblings"))
    assert PoseidonMerkleProof.of(0, [7] * 257) == Err(pmt_errors.Position(negative=False, position_bits=0, depth=257))


# ------------------------------------------------------------------------------------------------ BN254, Groth16, SP1

ZK: Final = load("zk_v3.json")


def point_result(r: Ok[bytes] | Err[object]) -> Json:
    return {"point": r.value.hex()} if isinstance(r, Ok) else refusal(r.error)


def test_bn254_add_mul_and_pairing() -> None:
    assert len(ZK["add"]) == 21
    for c in ZK["add"]:
        assert point_result(bn254_add(bytes.fromhex(c["a"]), bytes.fromhex(c["b"]))) == c["result"], c["name"]
    assert len(ZK["mul"]) == 24
    for c in ZK["mul"]:
        assert point_result(bn254_mul(bytes.fromhex(c["point"]), bytes.fromhex(c["scalar"]))) == c["result"], c["name"]
    assert len(ZK["pairing"]) == 22
    for c in ZK["pairing"]:
        got = bn254_pairing([(bytes.fromhex(p["g1"]), bytes.fromhex(p["g2"])) for p in c["pairs"]])
        assert ({"value": got.value} if isinstance(got, Ok) else refusal(got.error)) == c["result"], c["name"]


def test_sp1_groth16() -> None:
    assert len(ZK["sp1Groth16"]) == 31
    vk = ok(Groth16VerifyingKey.sp1(), "the SP1 verifying key")
    assert vk.public_inputs == 5
    for c in ZK["sp1Groth16"]:
        got = sp1_verify(*(bytes.fromhex(c[f]) for f in ("programVKey", "publicValues", "proofBytes")))
        outcome = "verified" if got == Ok(None) else refusal(err(got, c["name"]))
        assert outcome == c["result"], c["name"]
    assert ok(sp1_hash_public_values(b"any public values"), "hash")[0] & 0xE0 == 0, "below 2**253"


def test_groth16_under_a_key_built_from_its_points() -> None:
    assert len(ZK["groth16"]) == 17
    for c in ZK["groth16"]:
        k = c["key"]
        alpha, beta, gamma, delta = (bytes.fromhex(k[f]) for f in ("alpha", "beta", "gamma", "delta"))
        key = Groth16VerifyingKey.from_bytes(alpha, beta, gamma, delta, [bytes.fromhex(p) for p in k["ic"]])
        inputs = [bytes.fromhex(x) for x in c["inputs"]]
        got = groth16_verify(key.value, bytes.fromhex(c["proof"]), inputs) if isinstance(key, Ok) else key
        outcome = "verified" if got == Ok(None) else refusal(err(got, c["name"]))
        assert outcome == c["result"], c["name"]


def test_every_zk_error_kind_has_a_row() -> None:
    results = [c["result"] for c in ZK["add"] + ZK["mul"] + ZK["pairing"]]
    pinned = {r["error"]["kind"] for r in results if "error" in r}
    assert set(get_args(zk_errors.ZkErrorKind)) <= pinned
    sp1 = {r if isinstance(r, str) else r["error"]["kind"] for r in (c["result"] for c in ZK["sp1Groth16"])}
    assert set(get_args(groth16_errors.Groth16ErrorKind)) | {"verified"} <= sp1


def test_a_groth16_key_with_an_identity_point_is_refused() -> None:
    g1 = bytes.fromhex("00" * 31 + "01" + "00" * 31 + "02")
    g2 = bytes.fromhex(
        "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c21800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa"
    )
    o1, o2 = bytes(64), bytes(128)
    assert isinstance(Groth16VerifyingKey.from_bytes(g1, g2, g2, g2, [g1, g1]), Ok), "finite points make a key"
    cases: list[tuple[tuple[bytes, bytes, bytes, bytes, list[bytes]], Literal["alpha", "beta", "ic"], int | None]] = [
        ((o1, g2, g2, g2, [g1, g1]), "alpha", None),
        ((g1, o2, g2, g2, [g1, g1]), "beta", None),
        ((g1, g2, g2, g2, [o1, g1]), "ic", 0),
        ((g1, g2, g2, g2, [g1, g1, o1]), "ic", 2),
    ]
    for args, point, index in cases:
        assert err(Groth16VerifyingKey.from_bytes(*args), "identity") == groth16_errors.Malformed(
            reason=groth16_malformed_reason.KeyIdentity(point=point, index=index)
        ), (point, index)
    # each distinct point is checked once: a refusal names its first position in the caller's list
    assert err(Groth16VerifyingKey.from_bytes(g1, g2, g2, g2, [g1, o1, g1, o1]), "repeat") == groth16_errors.Malformed(
        reason=groth16_malformed_reason.KeyIdentity(point="ic", index=1)
    )
    assert err(Groth16VerifyingKey.from_bytes(g1[1:], g2, g2, g2, [g1]), "short alpha") == groth16_errors.Malformed(
        reason=groth16_malformed_reason.Width(subject="alpha", index=None, expected=64, actual=63)
    )
    assert err(Groth16VerifyingKey.from_bytes(g1, g2, g2, g2, [g1, g1[1:]]), "short IC") == groth16_errors.Malformed(
        reason=groth16_malformed_reason.Width(subject="ic", index=1, expected=64, actual=63)
    )


# ------------------------------------------------------------------------------------------------ zk_jlvm_v5.json

ZK_JLVM: Final = load("zk_jlvm_v5.json")


def commitment_digest(tag: str, v: Value) -> str:
    return ok(tagged_hash("SHA-256", tag, ok(value_commitment(v), "commit")), tag).hex()


def statement_of(call: Json) -> Json:
    """A call's statement from zk-jlvm.md's definitions alone, through the Python API."""
    program = ok(parse(call["program"]), "program")
    data = ok(parse_value(call["data"]), "data")
    env = {k: ok(parse_value(v), k) for k, v in call.get("env", {}).items()}
    outcome = ok(evaluate(program, data, env, call["gasLimit"]), "evaluate")
    parts = b""
    for name in sorted(env):
        named = ok(cbor_encode(ok(Value.text(name), name)), name) + ok(value_commitment(env[name]), name)
        parts += ok(tagged_hash("SHA-256", "dilf4s/zk/jlvm/binding/v1", named), name)
    result: Json
    match outcome.result:
        case Ok(v):
            result = {"result": commitment_digest("dilf4s/zk/jlvm/result/v1", v)}
        case Err(e):
            result = {"error": e.kind, "op": getattr(e, "op", None)}
    return {
        "language": 1,
        "schedule": 3,
        "program": ok(program.id(), "id").hex(),
        "input": commitment_digest("dilf4s/zk/jlvm/input/v1", data),
        "bindings": ok(tagged_hash("SHA-256", "dilf4s/zk/jlvm/bindings/v1", parts), "bindings").hex(),
        "gasLimit": call["gasLimit"],
        "gasUsed": outcome.gas_used,
        "outcome": result,
    }


def test_each_statement_is_its_call_and_the_public_values_its_encoding() -> None:
    assert len(ZK_JLVM["calls"]) == 10, "zk_jlvm_v5.json call coverage"
    for c in ZK_JLVM["calls"]:
        expected = dict(c["statement"])
        if "error" in expected["outcome"]:
            expected["outcome"] = {"error": expected["outcome"]["error"], "op": expected["outcome"].get("op")}
        assert statement_of(c) == expected, f"{c['name']}: the statement"
        public = bytes.fromhex(c["publicValues"])
        decoded = ok(cbor_decode(public), "public values")
        assert ok(cbor_encode(decoded), "encode") == public, f"{c['name']}: canonical, once"
        fields = ok(decoded.to_python(1 << 16), "fields")
        assert isinstance(fields, dict)
        program = fields["program"]
        assert isinstance(program, bytes)
        assert program.hex() == c["statement"]["program"], f"{c['name']}: the public values hold the statement"
        assert fields["gasUsed"] == c["statement"]["gasUsed"], f"{c['name']}: and its gas"


def test_each_pinned_proof_verifies_under_the_guests_key_and_only_for_its_public_values() -> None:
    proved = [c for c in ZK_JLVM["calls"] if "proofBytes" in c]
    assert [c["name"] for c in proved] == ["contract multisig_wallet: 2 of 3 owners sign"]
    vkey = bytes.fromhex(ZK_JLVM["programVKey"])
    for c in proved:
        public, proof = bytes.fromhex(c["publicValues"]), bytes.fromhex(c["proofBytes"])
        assert sp1_verify(vkey, public, proof) == Ok(None), f"{c['name']}: the SDK's verifier"

        def run(k: bytes, p: bytes, proof: bytes = proof) -> Result[Outcome, TypeMismatch]:
            text = f'{{"groth16_verify": ["0x{k.hex()}", "0x{p.hex()}", "0x{proof.hex()}"]}}'
            return evaluate(ok(parse(text), "program"), Value.null())

        true, false = ok(Value.bool(True), "true"), ok(Value.bool(False), "false")
        assert ok(run(vkey, public), "evaluate").result == Ok(true), c["name"]
        other = public[:-1] + bytes([public[-1] ^ 1])
        assert ok(run(vkey, other), "evaluate").result == Ok(false), "other public values"
        key = vkey[:31] + bytes([vkey[31] ^ 1])
        assert ok(run(key, public), "evaluate").result == Ok(false), "another key"


def test_caller_arguments_are_checked_before_the_proof() -> None:
    """Cheap checks first (conformance.md, decoding order): a root of the wrong width is `Encoding` naming the root,
    before the claim, the key, the entries or the proof is read."""
    tree = next(t for t in MERKLE["trees"] if t["size"] == 5)
    hashes = [bytes.fromhex(h) for h in MERKLE["leafHashes"][:5]]
    root = ok(merkle_root(TAGGED, hashes), "root")
    proof = value_of(tree["inclusion"][0])
    heavy = ok(Value.bytes(bytes(MAX_PROOF_WEIGHT)), "a leaf over the cap")
    merkle_root_refusal = Err(merkle_digest(merkle_subject.Root(), 31))
    assert merkle_verify(TAGGED, root[:31], 5, heavy, proof) == merkle_root_refusal, "the head before the leaf"
    decoded = ok(InclusionProof.decode(TAGGED, proof), "proof")
    assert merkle_check_inclusion(TAGGED, root[:31], hashes[0][:31], decoded) == merkle_root_refusal, "root first"
    assert merkle_check_inclusion(TAGGED, root, hashes[0][:31], decoded) == Err(
        merkle_digest(merkle_subject.LeafHash(), 31)
    ), "then the leaf hash"
    q = ok(ConsistencyProof.of(TAGGED, 1, 5, []), "consistency")
    assert merkle_check_consistency(TAGGED, root[:31], root[:30], q) == Err(
        merkle_digest(merkle_subject.OldRoot(), 31)
    ), "the old root first"
    assert merkle_check_consistency(TAGGED, root, root[:30], q) == Err(merkle_digest(merkle_subject.NewRoot(), 30)), (
        "then the new root"
    )

    trie_root_refusal = Err(
        trie_errors.Encoding(reason=trie_encoding.InvalidDigest(subject=trie_subject.Root(), error=width(31)))
    )
    mode = ok(KeyMode.fixed(1), "mode")
    not_a_proof = ok(Value.int(1), "not a proof")
    assert trie_check(T, mode, root[:31], not_a_proof) == trie_root_refusal, "trie check: the root before the proof"
    assert trie_verify(T, mode, root[:31], b"\x01\x02", heavy, not_a_proof) == trie_root_refusal, "verify: root first"
    assert trie_verify(T, mode, root, b"\x01\x02", heavy, not_a_proof) == Err(
        trie_errors.InvalidKey(reason=trie_key_reason.FixedLength(bytes=1, actual=2))
    ), "then the key"
    assert trie_verify(T, mode, root, b"\x01", heavy, not_a_proof) == Err(
        trie_errors.TooLarge(limit=MAX_PROOF_WEIGHT)
    ), "then the claim, before the proof"
    assert trie_prefix_verify(T, mode, root[:31], b"", [(b"\x01", heavy)], not_a_proof) == trie_root_refusal
    assert trie_range_verify(T, mode, root[:31], b"", None, [(b"\x01", heavy)], not_a_proof) == trie_root_refusal

    # mutable buffers are measured, never copied, until the root's width has passed: the same refusal, whatever holds them
    short = bytearray(root[:31])
    assert trie_verify(T, mode, memoryview(short), bytearray(b"\x01\x02"), heavy, not_a_proof) == trie_root_refusal
    claims = [(bytearray(b"\x01"), heavy), (bytearray(b"\x02"), heavy)]
    assert trie_prefix_verify(T, mode, short, bytearray(1 << 20), claims, not_a_proof) == trie_root_refusal
    wide = Err(trie_errors.Encoding(reason=trie_encoding.InvalidDigest(subject=trie_subject.Root(), error=width(33))))
    assert (
        trie_range_verify(T, mode, bytearray(33), bytearray(1 << 20), memoryview(bytes(1 << 20)), claims, not_a_proof)
        == wide
    )
    assert trie_range_verify(T, mode, bytearray(root), b"", None, claims, not_a_proof) == Err(
        trie_errors.TooLarge(limit=MAX_PROOF_WEIGHT)
    ), "past the root, the claims as the reference checks them"

    # the proof's weight, its decoding's first step, after the key or the claims and their weight
    over = Err(
        trie_errors.Encoding(reason=trie_encoding.Value(cause=decode(decode_reason.OverWeight(limit=MAX_PROOF_WEIGHT))))
    )
    assert trie_verify(T, mode, root, b"\x01\x02", None, heavy) == Err(
        trie_errors.InvalidKey(reason=trie_key_reason.FixedLength(bytes=1, actual=2))
    ), "the key before the proof's weight"
    assert trie_verify(T, mode, root, b"\x01", heavy, heavy) == Err(trie_errors.TooLarge(limit=MAX_PROOF_WEIGHT)), (
        "the claim's weight before the proof's"
    )
    assert trie_verify(T, mode, root, b"\x01", None, heavy) == over, "then the proof's weight"
    null_first = [(b"\x01", Value.null()), (b"\x01\x02", not_a_proof)]
    assert trie_prefix_verify(T, mode, root, b"", null_first, heavy) == Err(
        trie_errors.Encoding(reason=trie_encoding.NullEntryValue())
    ), "a null claim before the proof's weight"
    assert trie_range_verify(T, mode, root, b"", None, [(b"\x01", heavy)], heavy) == Err(
        trie_errors.TooLarge(limit=MAX_PROOF_WEIGHT)
    ), "the claims' weight before the proof's"
    assert trie_prefix_verify(T, mode, root, b"", [(b"\x01", not_a_proof)], heavy) == over, "a prefix, then the proof"
    assert trie_range_verify(T, mode, root, b"", None, [(b"\x01", not_a_proof)], heavy) == over, (
        "bounds, then the proof"
    )


def test_trie_verifiers_copy_no_buffer_before_a_refusal() -> None:
    in_own_tracer(no_buffer_copied_before_a_refusal)


def no_buffer_copied_before_a_refusal() -> None:
    """Past a root of the digest's width, the key and the claims are checked by their measured lengths and their values'
    weight, then the proof's weight, and the prefix or bounds are read only to list a verified proof: a refusal copies
    no caller buffer (a `memoryview`'s copy is a Python allocation, which tracemalloc sees)."""
    big = memoryview(bytes(1 << 20))
    longest = memoryview(bytes(65535))
    root = bytes(32)
    mode = ok(KeyMode.fixed(1), "mode")
    wide = ok(KeyMode.variable(65535), "the widest mode")
    one = ok(Value.int(1), "1")
    heavy = ok(Value.bytes(bytes(MAX_PROOF_WEIGHT)), "a claim over the cap")
    null_first = [(memoryview(b"\x01"), Value.null()), (big, one)]
    checked = [(memoryview(b"\x01"), one)]
    overweight = [(longest, heavy)]
    null_entry = Err(trie_errors.Encoding(reason=trie_encoding.NullEntryValue()))
    too_large = Err(trie_errors.TooLarge(limit=MAX_PROOF_WEIGHT))
    not_an_array = decode_reason.ExpectedType(expected=("array",), actual="int")
    undecodable = Err(trie_errors.Encoding(reason=trie_encoding.Value(cause=decode(not_an_array))))
    key_past = Err(trie_errors.InvalidKey(reason=trie_key_reason.FixedLength(bytes=1, actual=1 << 20)))
    over = Err(
        trie_errors.Encoding(reason=trie_encoding.Value(cause=decode(decode_reason.OverWeight(limit=MAX_PROOF_WEIGHT))))
    )
    longest_checked = [(longest, one)]
    with Traced() as traced:
        assert trie_verify(T, mode, root, big, one, one) == key_past
        assert traced.step() < SMALL, "a key past the mode"
        assert trie_verify(T, wide, root, longest, heavy, one) == too_large
        assert traced.step() < SMALL, "the longest key, a claim over the cap"
        assert trie_prefix_verify(T, mode, root, big, null_first, one) == null_entry
        assert traced.step() < SMALL, "a prefix, a null first claim"
        assert trie_range_verify(T, mode, root, big, big, null_first, one) == null_entry
        assert traced.step() < SMALL, "bounds, a null first claim"
        assert trie_prefix_verify(T, wide, root, big, overweight, one) == too_large
        assert traced.step() < SMALL, "a prefix, the longest key with a claim over the cap"
        assert trie_range_verify(T, wide, root, big, big, overweight, one) == too_large
        assert traced.step() < SMALL, "bounds, the longest key with a claim over the cap"
        assert trie_prefix_verify(T, mode, root, big, checked, one) == undecodable
        assert traced.step() < SMALL, "a prefix, an undecodable proof"
        assert trie_range_verify(T, mode, root, big, big, checked, one) == undecodable
        assert traced.step() < SMALL, "bounds, an undecodable proof"
        assert trie_verify(T, wide, root, longest, one, heavy) == over
        assert traced.step() < SMALL, "the longest key, a proof over the cap"
        assert trie_prefix_verify(T, wide, root, big, longest_checked, heavy) == over
        assert traced.step() < SMALL, "a prefix, the longest key, a proof over the cap"
        assert trie_range_verify(T, wide, root, big, big, longest_checked, heavy) == over
        assert traced.step() < SMALL, "bounds, the longest key, a proof over the cap"


def test_producers_copy_no_buffer_before_a_refusal() -> None:
    in_own_tracer(producers_copy_no_buffer_before_a_refusal)


def producers_copy_no_buffer_before_a_refusal() -> None:
    """The producers, and every reader of a list of Merkle digests, measure before they copy: a refusal of an index or
    old size, a Merkle digest's width, a value hash's width, or an entry's or a query's key copies no caller buffer (a
    `memoryview`'s copy is a Python allocation, which tracemalloc sees)."""
    big = memoryview(bytes(1 << 20))
    one = memoryview(b"\x01")
    v = memoryview(bytes(32))
    mode = ok(KeyMode.fixed(1), "mode")
    leaves = [big, big]
    past = Err(trie_errors.InvalidKey(reason=trie_key_reason.FixedLength(bytes=1, actual=1 << 20)))
    value_width = Err(
        trie_errors.Encoding(
            reason=trie_encoding.InvalidDigest(subject=trie_subject.ValueHash(index=0), error=width(1 << 20))
        )
    )
    wide = [v, big, v]
    leaf_width = Err(merkle_digest(merkle_subject.LeafHashes(index=1), 1 << 20))
    path_width = Err(merkle_digest(merkle_subject.Path(index=1), 1 << 20))
    with Traced() as traced:
        assert merkle_root(TAGGED, wide) == leaf_width
        assert traced.step() < SMALL, "merkle_root: a leaf hash of another width"
        assert merkle_inclusion_proof(TAGGED, wide, 0) == leaf_width
        assert traced.step() < SMALL, "merkle_inclusion_proof: a leaf hash of another width"
        assert merkle_consistency_proof(TAGGED, wide, 1) == leaf_width
        assert traced.step() < SMALL, "merkle_consistency_proof: a leaf hash of another width"
        assert InclusionProof.of(TAGGED, 0, 8, wide) == path_width
        assert traced.step() < SMALL, "InclusionProof.of: a path element of another width"
        assert ConsistencyProof.of(TAGGED, 1, 8, wide) == path_width
        assert traced.step() < SMALL, "ConsistencyProof.of: a path element of another width"
        assert merkle_inclusion_proof(TAGGED, leaves, 2) == Err(merkle_errors.IndexOutOfRange(index=2, size=2))
        assert traced.step() < SMALL, "an index past the leaves"
        assert merkle_consistency_proof(TAGGED, leaves, 3) == Err(merkle_errors.InvalidSizes(old_size=3, new_size=2))
        assert traced.step() < SMALL, "an old size past the leaves"
        assert trie_prove(T, mode, [(one, big)], [big], [big], [(big, big)]) == value_width
        assert traced.step() < SMALL, "a value hash of another width"
        assert trie_prove(T, mode, [(big, v)], [one], [big], [(big, big)]) == past
        assert traced.step() < SMALL, "an entry's key past the mode"
        assert trie_prove(T, mode, [(one, v)], [big], [big], [(big, big)]) == past
        assert traced.step() < SMALL, "a query key past the mode"


def test_a_verified_range_reads_its_bounds_to_list_them() -> None:
    in_own_tracer(bounds_read_to_list)


def bounds_read_to_list() -> None:
    """Past a verified proof the bounds are read to list: one `memoryview` as both bounds answers as two equal buffers
    do, and the Python memory the call holds at once stays within one copy of it."""
    fixture = next(f for f in TRIE["fixtures"] if f["name"] == "variable-3-everything")
    mode, root = mode_of(fixture["mode"]), bytes.fromhex(fixture["root"])
    proof = value_of(fixture["proof"]["cbor"])
    big = memoryview(bytes(1 << 20))
    assert trie_range_verify(T, mode, root, big, memoryview(bytes(1 << 20)), [], proof) == Ok(True), "two buffers"
    with Traced() as traced:
        assert trie_range_verify(T, mode, root, big, big, [], proof) == Ok(True), "one buffer as both bounds"
        step = traced.step()
        assert 1 << 20 <= step < (1 << 20) + SMALL, f"read to list, one copy at a time: {step} bytes"


def test_a_tracing_caller_keeps_its_tracer_and_peak() -> None:
    in_fresh_interpreter(a_tracing_caller_keeps_its_tracer_and_peak)


def a_tracing_caller_keeps_its_tracer_and_peak() -> None:
    """A caller already tracing keeps its tracer and its peak: the measurements run in an interpreter of their own. It
    runs where it owns the tracer it starts, so the caller of the suite keeps its own."""
    tracemalloc.start()
    held = bytearray(1 << 21)
    del held
    before = tracemalloc.get_traced_memory()[1]
    in_own_tracer(no_buffer_copied_before_a_refusal)
    tracing, after = tracemalloc.is_tracing(), tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert tracing, "the caller's tracer still runs"
    assert after >= before >= 1 << 21, f"the caller's peak kept: {before} bytes, then {after}"


SMALL: Final = 1 << 12
"""Python memory a refusal allocates: its own objects, never a copy of a caller's buffer."""


def in_own_tracer(check: Callable[[], None]) -> None:
    """Runs `check`, which measures with `Traced`: here when nothing traces; when the caller already traces, in a fresh
    interpreter, so the caller's tracer and its peak stay as they were."""
    if tracemalloc.is_tracing():
        in_fresh_interpreter(check)
    else:
        check()


def in_fresh_interpreter(check: Callable[[], None]) -> None:
    """Runs `check`, a module-level function of a test module, in a fresh interpreter that does not trace (`PYTHONTRACEMALLOC` unset):
    it must pass there, and this process's tracer, if any, and its peak stay as they were."""
    env = {k: v for k, v in os.environ.items() if k != "PYTHONTRACEMALLOC"}
    code = f"from {check.__module__} import {check.__name__}; {check.__name__}()"
    run = subprocess.run([sys.executable, "-c", code], cwd=PACKAGE, env=env, capture_output=True, check=False)  # noqa: S603
    assert run.returncode == 0, f"{check.__name__} in its own interpreter ({run.returncode}): {run.stderr[-800:]!r}"


PACKAGE: Final = Path(__file__).resolve().parents[1]
"""The directory `tests` is a package of, where a fresh interpreter imports it."""


class Traced:
    """Python allocations step by step, under a tracer started here and stopped on exit (`in_own_tracer` runs it
    where nothing else traces): `step()` gives the peak a step allocated past the memory live when it began."""

    def __init__(self) -> None:
        self.live = 0

    def __enter__(self) -> Self:
        assert not tracemalloc.is_tracing(), "measured only where nothing else traces (in_own_tracer)"
        tracemalloc.start()
        self.live = tracemalloc.get_traced_memory()[0]
        return self

    def step(self) -> int:
        current, peak = tracemalloc.get_traced_memory()
        allocated, self.live = peak - self.live, current
        tracemalloc.reset_peak()
        return allocated

    def __exit__(self, *_: object) -> None:
        tracemalloc.stop()
