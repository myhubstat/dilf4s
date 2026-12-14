"""`versioned_trie_v3.json` and `refusals_v3.json` through the Python API."""

import threading
import tracemalloc
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Final, assert_never, final, get_args

import pytest

from dilf4s import Err, Ok, Value
from dilf4s.core import Data, cbor_decode, cbor_encode
from dilf4s.errors import hash as hash_errors
from dilf4s.errors import merkle as merkle_errors
from dilf4s.errors import poseidon_merkle as pmt_errors
from dilf4s.errors import state_key as state_key_errors
from dilf4s.errors import trie as trie_errors
from dilf4s.errors import trusted_root, version_refusal, vt_limit_subject, vt_malformed_reason, vt_snapshot_refusal
from dilf4s.errors import versioned_trie as vt_errors
from dilf4s.proofs import (
    MAX_PROOF_WEIGHT,
    VERSIONED_MAX_VALUE_BYTES,
    VERSIONED_MAX_VALUE_DEPTH,
    ConsistencyProof,
    HeadChunk,
    HistoryChunk,
    InclusionProof,
    KeyMode,
    MerkleHashing,
    NotCovered,
    PoseidonMerkleProof,
    Replica,
    SnapshotBudgetExceeded,
    StateChunk,
    TrieHashing,
    VersionedHead,
    VersionedTrie,
    VersionKey,
    merkle_check_consistency,
    merkle_check_inclusion,
    merkle_consistency_verify,
    merkle_verify,
    state_key_from_bytes,
    state_key_parse,
    state_namespace_parse,
    trie_check,
    trie_prefix_verify,
    trie_range_verify,
    trie_verify,
)
from tests.support import (
    Json,
    Mismatch,
    argument,
    built,
    differs,
    err,
    failures,
    kind_of,
    load,
    mismatch,
    ok,
    untyped,
    wire,
)

VECTORS: Final = load("versioned_trie_v3.json")
VT: Final = ok(VersionedTrie.of(ok(VersionKey.unsigned_long(VECTORS["width"]), "key"), "SHA-256"), "profile")
ROOT: Final = bytes.fromhex(VECTORS["root"])


def value_of(hex_cbor: str) -> Value:
    return ok(cbor_decode(bytes.fromhex(hex_cbor)), hex_cbor[:40])


def head_of(h: Json) -> VersionedHead:
    return ok(VT.decode_head(value_of(h["cbor"])), "head")


FINAL: Final = head_of(VECTORS["head"])
# a reader budget no snapshot here reaches
ANY: Final = 2**53 - 1


@final
@dataclass(frozen=True, slots=True)
class Accepted:
    """The outcome of a call the SDK accepts: a row's "accepted", read at the boundary."""


def key_outcome(r: Ok[str] | Err[object]) -> object:
    """A state-key call's outcome, as a row's compares: Accepted, or the binding's whole refusal."""
    return Accepted() if isinstance(r, Ok) else r.error


def key_row(outcome: Json) -> object:
    """A state-key row's outcome (`vt-state-key-outcome`): Accepted, or its whole StateKeyError, read into the
    family's dataclasses."""
    return Accepted() if outcome == "accepted" else wire(state_key_errors.StateKeyError, outcome["error"])


def test_the_empty_state_root_and_the_head() -> None:
    assert VT.empty_state_root.hex() == VECTORS["emptyStateRoot"]
    h = VECTORS["head"]
    assert FINAL.version == h["version"]
    assert ok(VT.vkey(h["version"]), "vkey").hex() == h["vkey"]
    assert (FINAL.state_root.hex(), FINAL.history_root.hex()) == (h["stateRoot"], h["historyRoot"])
    assert ok(cbor_encode(ok(VT.encode_head(FINAL), "encode")), "cbor").hex() == h["cbor"]
    assert ok(VT.root(FINAL), "root").hex() == h["root"] == VECTORS["root"]


def test_every_commits_delta_replays_through_a_replica_to_its_roots() -> None:
    replica = ok(Replica.empty(VT), "empty")
    for c in VECTORS["commits"]:
        delta = ok(VT.decode_delta(value_of(c["delta"])), f"delta {c['version']}")
        assert [(k, ok(cbor_encode(v), "v").hex()) for k, v in delta.upserts] == [
            (u["key"], u["value"]) for u in c["upserts"]
        ]
        assert list(delta.removes) == c["removes"]
        before = replica
        replica = ok(replica.apply_delta(value_of(c["delta"])), f"applies {c['version']}")
        assert replica.head is not None
        assert replica.head.version == c["version"]
        assert (replica.head.state_root.hex(), replica.head.history_root.hex()) == (c["stateRoot"], c["historyRoot"])
        assert ok(replica.root(), "root") == bytes.fromhex(c["root"])
        assert before.head is None or before.head.version < c["version"], "the replica it applied to is unchanged"
    assert ok(replica.root(), "root") == ROOT


def test_the_snapshot_restores_chunk_by_chunk_to_the_root() -> None:
    chunks = [bytes.fromhex(c) for c in VECTORS["snapshot"]["chunks"]]
    for c in chunks:
        decoded = ok(VT.decode_chunk(c), "chunk")
        match decoded:
            case StateChunk(entries=es):
                assert len(es) <= VECTORS["snapshot"]["chunkEntries"]
            case HistoryChunk(versions=vs):
                assert len(vs) <= VECTORS["snapshot"]["chunkEntries"]
            case HeadChunk(head=h):
                assert h == FINAL
    replica = ok(Replica.restore(VT, FINAL, chunks, ANY, ANY), "restores")
    assert ok(replica.root(), "root") == ROOT
    assert ok(replica.get("oracle/a/b"), "get") == ok(Value.text("a"), "a")
    assert len(replica) == len(replica.entries())


def test_restore_refuses_at_the_first_chunk_that_fails_reading_none_after_it() -> None:
    """Each chunk is decoded and fed in turn: state chunks before the head are refused by their order, before a later
    chunk that does not decode is read (and a list of many references to one chunk costs it once)."""
    chunks = [bytes.fromhex(c) for c in VECTORS["snapshot"]["chunks"]]
    state = next(c for c in chunks if isinstance(ok(VT.decode_chunk(c), "chunk"), StateChunk))
    refusal = err(Replica.restore(VT, FINAL, [state] * 3 + [b"\xff"], ANY, ANY), "out of order")
    missing_head = vt_malformed_reason.Snapshot(refusal=vt_snapshot_refusal.MissingInitialHead())
    assert refusal == vt_errors.Malformed(reason=missing_head)


ITEMS: Final = vt_limit_subject.SnapshotTotal(resource="items")
"""A snapshot reader's total of items, as its budget's refusal names it."""


def snapshot_totals(chunks: list[bytes]) -> tuple[int, int]:
    """The items and bytes the reader budget counts (versioned-trie.md section 7): a state entry's key and canonical
    CBOR value, a history entry's version key and state root."""
    items, size = 0, 0
    for c in chunks:
        match ok(VT.decode_chunk(c), "chunk"):
            case StateChunk(entries=es):
                items += len(es)
                size += sum(len(k.encode()) + len(ok(cbor_encode(v), "encode")) for k, v in es)
            case HistoryChunk(versions=vs):
                items += len(vs)
                size += sum(VECTORS["width"] + len(s) for _, s in vs)
            case HeadChunk():
                pass
    return items, size


def test_restore_is_bounded_by_the_callers_budget() -> None:
    """Exactly at the budget a snapshot restores; one under either limit it is refused, by the last chunk, as the
    family's TooLarge with the budget's limit, and the total the chunk would reach."""
    chunks = [bytes.fromhex(c) for c in VECTORS["snapshot"]["chunks"]]
    items, size = snapshot_totals(chunks)
    replica = ok(Replica.restore(VT, FINAL, chunks, items, size), "at the budget")
    assert ok(replica.root(), "root") == ROOT
    over_items = err(Replica.restore(VT, FINAL, chunks, items - 1, size), "one item over")
    assert over_items == SnapshotBudgetExceeded(error=vt_errors.TooLarge(subject=ITEMS, limit=items - 1), reached=items)
    over_bytes = err(Replica.restore(VT, FINAL, chunks, items, size - 1), "one byte over")
    assert over_bytes == SnapshotBudgetExceeded(
        error=vt_errors.TooLarge(subject=vt_limit_subject.SnapshotTotal(resource="bytes"), limit=size - 1), reached=size
    )
    # the first state chunk over a zero budget is refused before a later chunk that does not decode is read
    first = snapshot_totals(chunks[:2])[0]
    nothing = err(Replica.restore(VT, FINAL, [*chunks[:2], b"\xff"], 0, 0), "zero budget")
    assert nothing == SnapshotBudgetExceeded(error=vt_errors.TooLarge(subject=ITEMS, limit=0), reached=first)


BUDGET_ROWS: Final = [
    "items and bytes at the snapshot's totals",
    "items one under the snapshot's total",
    "items one over the snapshot's total",
    "bytes one under the snapshot's total",
    "bytes one over the snapshot's total",
    "items and bytes each one under: the items first",
    "a zero budget: the first state chunk's items first",
    "bytes up to the first state chunk: the second is refused",
    "items up to the state: the first history chunk is refused",
    "items up to the first state chunk, and bytes one under: the second state chunk's items",
    "the largest budget, 2^53 - 1 of each",
]
"""The `snapshot.budgets` rows, by exact name, in order."""


def budgeted(chunks: Sequence[bytes], max_items: int, max_bytes: int) -> object:
    """A restore of the chunks, streamed, within the budget, as a `snapshot.budgets` row records it: Accepted, or the
    refused chunk's index (the last one taken), its refusal in the family and the total it would reach."""
    pulls = Pulls(chunks)
    match Replica.restore(VT, FINAL, pulls, max_items, max_bytes):
        case Ok(_):
            return Accepted()
        case Err(SnapshotBudgetExceeded(error=error, reached=reached)):
            return {"chunk": pulls.taken[-1], "error": error, "reached": reached}
        case Err(other):
            return other


def test_every_snapshot_budget_row_is_the_restores_outcome_whole() -> None:
    rows = VECTORS["snapshot"]["budgets"]
    assert [r["name"] for r in rows] == BUDGET_ROWS, "the rows"
    chunks = [bytes.fromhex(c) for c in VECTORS["snapshot"]["chunks"]]

    def row_outcome(o: Json) -> object:
        if o == "accepted":
            return Accepted()
        return {"chunk": o["chunk"], "error": wire(vt_errors.VersionedTrieError, o["error"]), "reached": o["reached"]}

    def check(r: Json) -> Mismatch | None:
        return differs(r["name"], "outcome", row_outcome(r["outcome"]), budgeted(chunks, r["items"], r["bytes"]))

    assert failures(rows, check) == 11


def test_a_budget_limit_is_an_int_up_to_2_53_minus_1() -> None:
    chunks = [bytes.fromhex(c) for c in VECTORS["snapshot"]["chunks"]]
    # the budget is Replica.restore's arguments 3 (max_items) and 4 (max_bytes)
    over_items = mismatch(argument("safeSize", 3))
    over_bytes = mismatch(argument("safeSize", 4))
    for items, size, expected in [
        (2**53, ANY, over_items),
        (ANY, 2**53, over_bytes),
        (-1, ANY, over_items),
        (ANY, "1", over_bytes),
    ]:
        refusal = Replica.restore(VT, FINAL, chunks, items, size)  # type: ignore[arg-type]
        assert refusal == expected, (items, size)


class Pulls[T](Iterator[T]):
    """Chunks as a stream: an iterator that records the index of each chunk the reader takes from it."""

    def __init__(self, chunks: Sequence[T]) -> None:
        self.taken: list[int] = []
        self._chunks = chunks

    def __next__(self) -> T:
        at = len(self.taken)
        if at == len(self._chunks):
            raise StopIteration
        self.taken.append(at)
        return self._chunks[at]


def test_restore_streams_its_chunks_taking_none_after_a_refusal() -> None:
    """From an iterator, a snapshot restores as from a list; a refusal at a chunk takes no chunk after it, so a stream
    over the budget is read only as far as the chunk that passes it."""
    chunks = [bytes.fromhex(c) for c in VECTORS["snapshot"]["chunks"]]
    whole = Pulls(chunks)
    replica = ok(Replica.restore(VT, FINAL, whole, ANY, ANY), "streamed")
    assert ok(replica.root(), "root") == ROOT
    assert whole.taken == list(range(len(chunks)))
    # the head, then the first state chunk, which passes a zero item budget
    over = Pulls(chunks)
    refusal = err(Replica.restore(VT, FINAL, over, 0, ANY), "zero items")
    assert refusal == SnapshotBudgetExceeded(
        error=vt_errors.TooLarge(subject=ITEMS, limit=0), reached=snapshot_totals(chunks[:2])[0]
    )
    assert len(chunks) == 6, "the snapshot's six chunks: four follow the refused one"
    assert over.taken == [0, 1], "no chunk after the refused one is taken"


def test_restore_measures_a_chunk_before_copying_it_and_takes_no_item_after_a_refusal() -> None:
    """A memoryview or bytearray over the 4 MiB chunk limit is refused by its length, before it is copied: no copy of
    the view's bytes is ever allocated. The item after it, which is not bytes, is never taken."""
    chunks = [bytes.fromhex(c) for c in VECTORS["snapshot"]["chunks"]]
    limit = 4 * 1024 * 1024
    too_large = vt_errors.TooLarge(subject=vt_limit_subject.SnapshotChunk(), limit=limit)
    for huge in [memoryview(bytearray(limit + 1)), bytearray(limit + 1)]:
        stream = Pulls([chunks[0], huge, "not bytes"])
        tracemalloc.start()
        try:
            refusal = err(Replica.restore(VT, FINAL, stream, ANY, ANY), "too large")  # type: ignore[type-var]
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert refusal == too_large, type(huge)
        assert stream.taken == [0, 1], type(huge)
        assert peak < limit // 4, f"{type(huge).__name__}: {peak} bytes allocated, as if the chunk were copied"


def test_restore_takes_a_list_a_tuple_or_an_iterator_and_raises_what_the_iterator_raises() -> None:
    chunks = [bytes.fromhex(c) for c in VECTORS["snapshot"]["chunks"]]
    shapes: list[tuple[bytes, ...] | Iterator[bytes]] = [tuple(chunks), iter(chunks), (c for c in chunks)]
    for shape in shapes:
        assert ok(ok(Replica.restore(VT, FINAL, shape, ANY, ANY), "restores").root(), "root") == ROOT
    for not_a_stream in [set(chunks), {c: c for c in chunks}, chunks[0], range(3)]:
        refusal = Replica.restore(VT, FINAL, not_a_stream, ANY, ANY)  # type: ignore[arg-type]
        assert refusal == mismatch(argument("iterable", 2)), type(not_a_stream)
    # a chunk that is not bytes, by its place in the stream
    stream = untyped(iter([chunks[0], "x"]))
    assert Replica.restore(VT, FINAL, stream, ANY, ANY) == mismatch(argument("bytes", 2, 1))
    closed = ConnectionResetError("the stream closed")

    def broken() -> Iterator[bytes]:
        yield chunks[0]
        raise closed

    with pytest.raises(ConnectionResetError) as raised:
        Replica.restore(VT, FINAL, broken(), ANY, ANY)
    assert raised.value is closed


def refused_rows(rows: list[Json]) -> int:
    """The number of a section's rows whose outcome is a refusal."""
    return sum(c["outcome"] != "accepted" for c in rows)


def test_state_keys_namespaces_and_their_bytes() -> None:
    """Every `stateKeys`, `stateKeyBytes` and `namespaces` row: the binding's outcome is the row's whole, a refusal
    exactly the reference's."""
    keys, key_bytes, namespaces = VECTORS["stateKeys"], VECTORS["stateKeyBytes"], VECTORS["namespaces"]
    assert (len(keys), refused_rows(keys)) == (34, 26), "state keys, refused"
    assert (len(key_bytes), refused_rows(key_bytes)) == (8, 6), "state key bytes, refused"
    assert (len(namespaces), refused_rows(namespaces)) == (8, 5), "namespaces, refused"

    def parsed(c: Json) -> Mismatch | None:
        got = key_outcome(state_key_parse(c["key"]))
        return differs(repr(c["key"])[:40], "state key", key_row(c["outcome"]), got)

    def from_bytes(c: Json) -> Mismatch | None:
        got = key_outcome(state_key_from_bytes(bytes.fromhex(c["bytes"])))
        return differs(c["bytes"][:40], "state key bytes", key_row(c["outcome"]), got)

    def namespace(c: Json) -> Mismatch | None:
        got = key_outcome(state_namespace_parse(c["namespace"]))
        return differs(repr(c["namespace"])[:40], "namespace", key_row(c["outcome"]), got)

    assert failures(keys, parsed) == 34
    assert failures(key_bytes, from_bytes) == 8
    assert failures(namespaces, namespace) == 8
    rows = [key_row(c["outcome"]) for c in keys + key_bytes + namespaces]
    pinned = {kind_of(e) for e in rows if not isinstance(e, Accepted)}
    assert pinned == set(get_args(state_key_errors.StateKeyErrorKind)), "every state key error kind has a row"


def test_a_surrogate_counts_three_utf8_bytes_as_in_typescript() -> None:
    assert err(state_key_parse("\ud800" * 86), "258 bytes") == state_key_errors.TooLong(limit=256)
    assert kind_of(err(state_key_parse("\ud800" * 85), "255 bytes")) == "InvalidSegment"


def test_version_keys() -> None:
    """Each row's key is `int_to_bytes [version, 8]`, and decoding it (as a head's version) gives the row's whole
    outcome: the version, or the reference's refusal (EncodedRange, by the key's bit length). Encoding a version past
    2**63 - 1 is no row's (the reference holds no such version): the binding's own refusal of it is exact here,
    ValueRange by the version's sign and bit length, keyed by the row's version."""
    rows = VECTORS["versionKeys"]
    past = Err(vt_errors.InvalidVersion(reason=version_refusal.ValueRange(negative=False, bits=64, maximum=2**63 - 1)))
    on_encode = {2**63: past, 2**63 + 1: past, 2**64 - 1: past}
    assert len(rows) == 9, "version keys"
    assert [c["version"] for c in rows if c["outcome"] != "accepted"] == list(on_encode), "the refused rows, no other"

    def check(c: Json) -> Mismatch | None:
        version, key = c["version"], bytes.fromhex(c["key"])
        assert key == version.to_bytes(8, "big"), f"version {version}: int_to_bytes [v, 8]"
        head = VT.decode_head(ok(Value.of({"v": key, "s": bytes(32), "h": bytes(32)}), "head"))
        decoded = Ok(head.value.version) if isinstance(head, Ok) else head
        row = Ok(version) if c["outcome"] == "accepted" else Err(wire(vt_errors.VersionedTrieError, c["outcome"]))
        decode_mismatch = differs(str(version), "decode", row, decoded)
        return decode_mismatch or differs(str(version), "encode", on_encode.get(version, Ok(key)), VT.vkey(version))

    assert failures(rows, check) == 9


def test_an_int_version_no_u64_holds_is_the_keys_refusal_in_its_turn() -> None:
    """A negative version, or one past 2**64 - 1, is the version key's ValueRange (by its sign and its magnitude's bit
    length, with the key's maximum), never a TypeMismatch, and refused after the root, before the proof is read."""
    proof = value_of(next(p for p in VECTORS["proofs"] if p["kind"] == "versions")["cbor"])
    not_a_proof = ok(Value.int(1), "not a proof")
    short_root = Err(
        vt_errors.Malformed(
            reason=vt_malformed_reason.InvalidDigest(
                subject="root", error=hash_errors.InvalidLength(algorithm="SHA-256", expected=32, actual=31)
            )
        )
    )
    for version, negative, bits in ((-1, True, 1), (2**64, False, 65)):
        refused = Err(
            vt_errors.InvalidVersion(reason=version_refusal.ValueRange(negative=negative, bits=bits, maximum=2**63 - 1))
        )
        assert VT.vkey(version) == refused, version
        assert VT.verify_version(ROOT, not_a_proof, version) == refused, f"{version}: before the proof"
        assert VT.verify_historical_key(ROOT, not_a_proof, version) == refused
        assert VT.verify_as_of(ROOT, not_a_proof, version) == refused
        assert VT.verify_versions(ROOT, not_a_proof, version, None, []) == refused, "from"
        assert VT.verify_versions(ROOT, not_a_proof, 1, version, []) == refused, "until"
        assert VT.verify_versions(ROOT, not_a_proof, 1, None, [(version, ROOT)]) == refused, "a claim"
        assert VT.verify_version(ROOT[:31], proof, version) == short_root, f"{version}: the root first"
        assert VT.verify_versions(ROOT[:31], proof, 1, None, [(version, ROOT)]) == short_root
    assert VT.vkey(untyped("1")) == mismatch(argument("integer", 0)), "a version of an unsigned-long key is an int"


def test_claimed_versions_are_checked_one_by_one_their_roots_read_in_turn() -> None:
    """Each claim in order: its version's key (a bytes version of another width by its length, never copied), then
    its state root's width, so the first claim at fault answers, with nothing standing in for those after it."""
    c = next(r for r in VECTORS["versionErrors"] if r["name"] == "historical: version b was never committed, width 32")
    vt = ok(VersionedTrie.of(ok(VersionKey.bytes(32), "key")), "profile")
    proof, good = value_of(c["proof"]), bytes.fromhex(c["at"])
    root = vt.empty_state_root
    short = Err(vt_errors.InvalidVersion(reason=version_refusal.EncodedWidth(expected=32, actual=31)))
    long = Err(vt_errors.InvalidVersion(reason=version_refusal.EncodedWidth(expected=32, actual=1_000_000)))
    state_root = Err(
        vt_errors.Malformed(
            reason=vt_malformed_reason.InvalidDigest(
                subject="stateRoot", error=hash_errors.InvalidLength(algorithm="SHA-256", expected=32, actual=31)
            )
        )
    )
    big = bytes(1_000_000)
    assert vt.verify_versions(root, proof, good, None, [(good, root), (good[:31], root)]) == short, "the second claim"
    assert vt.verify_versions(root, proof, good, None, [(good, root[:31]), (good[:31], root)]) == state_root, (
        "the first claim's root, before the second claim's version"
    )
    assert vt.verify_versions(root, proof, good, None, [(good[:31], root[:31])]) == short, "a version before its root"
    assert vt.verify_versions(root, proof, good, None, [(good, root), (big, root), (big, root)]) == long, (
        "a long version by its length"
    )


def test_requested_versions_are_checked_before_the_proof_is_bound() -> None:
    """Cheapest first (conformance.md section 5, stage 1): a requested version, either bound of a range, and every
    claimed version are the caller's arguments, so a key of another width is refused before the proof is decoded or
    bound, never as the binding's RootMismatch."""
    c = next(r for r in VECTORS["versionErrors"] if r["width"] == 32 and r["check"] == "historical")
    vt = ok(VersionedTrie.of(ok(VersionKey.bytes(32), "key")), "profile")
    proof, good, short = value_of(c["proof"]), bytes.fromhex(c["at"]), b"\x31" * 31
    other = vt.empty_state_root
    unbound = vt_errors.RootMismatch(
        component="root", expected=trusted_root.Digest(hex=other.hex()), computed=c["root"]
    )
    assert vt.verify_version(other, proof, good) == Err(unbound), "a well-formed version reaches the binding"
    assert vt.verify_versions(other, proof, good, None, []) == Err(unbound)
    refused = Err(vt_errors.InvalidVersion(reason=version_refusal.EncodedWidth(expected=32, actual=31)))
    assert vt.verify_version(other, proof, short) == refused, "verify_version"
    assert vt.verify_historical_key(other, proof, short) == refused, "verify_historical_key"
    assert vt.verify_as_of(other, proof, short) == refused, "verify_as_of"
    assert vt.verify_versions(other, proof, short, None, []) == refused, "from"
    assert vt.verify_versions(other, proof, good, short, []) == refused, "until"
    assert vt.verify_versions(other, proof, good, None, [(short, other)]) == refused, "a claim"
    assert vt.verify_versions(other, proof, good, short, [(b"\x32" * 33, other)]) == refused, "the bounds first"
    not_a_proof = ok(Value.int(1), "not a proof")
    assert vt.verify_version(other, not_a_proof, short) == refused, "before the proof is decoded"
    assert vt.verify_versions(other, not_a_proof, good, None, [(short, other)]) == refused, "a claim, before decoding"


class VersionCheck(Enum):
    """A check of `versioned_trie_v3.json`'s `versionErrors`, read from its label once: an unknown label fails."""

    REPLICA = "replica"
    HISTORICAL = "historical"


def version_error(c: Json) -> Json:
    """A row's refusal, under the bytes key of its width: "at" is the version itself, given to the verifier as it is
    (at width 8 the default key's decoding of it is the same version's key), so a version of another width reaches
    the verifier, which refuses it before it binds the proof."""
    vt = ok(VersionedTrie.of(ok(VersionKey.bytes(c["width"]), "key")), "profile")
    check = VersionCheck(c["check"])
    match check:
        case VersionCheck.REPLICA:
            replica = ok(Replica.empty(vt), "empty")
            for d in c["deltas"]:
                match replica.apply_delta(value_of(d)):
                    case Ok(next_replica):
                        replica = next_replica
                    case Err(e):
                        return e
            return None
        case VersionCheck.HISTORICAL:
            state = vt.verify_historical_key(bytes.fromhex(c["root"]), value_of(c["proof"]), bytes.fromhex(c["at"]))
            return state.error if isinstance(state, Err) else None
        case _:
            assert_never(check)


def version_key(first: int, width: int) -> str:
    """The key of version `first` of `width` bytes, as the reference builds the rows' versions a < b < c: its first
    byte, then `0x30 + i % 0x4f` at each later byte `i`, so a truncated key could not pass for the full one."""
    return bytes([first, *(0x30 + i % 0x4F for i in range(1, width))]).hex()


def expected_version_errors() -> dict[str, object]:
    """The reference's refusal of every `versionErrors` row, by its name: a and c committed, b never; at the bytes
    key's widths, a version one byte short of b refused before the proof is bound."""
    rows: dict[str, object] = {}
    for width in (8, 32, 1024):
        rows[f"replica: version a after c, width {width}"] = vt_errors.VersionNotIncreasing(
            head=version_key(3, width), next=version_key(1, width)
        )
        rows[f"historical: version b was never committed, width {width}"] = vt_errors.UnknownVersion(
            version=version_key(2, width)
        )
        if width != 8:
            short = f"historical precedence: a version one byte short, against another root: the version first, width {width}"
            rows[short] = vt_errors.InvalidVersion(
                reason=version_refusal.EncodedWidth(expected=width, actual=width - 1)
            )
    return rows


def test_version_errors_name_versions_by_their_full_keys() -> None:
    """Each row's refusal is exactly the reference's, by its name, and the outcome the row records: the versions a
    refusal names in full, and a version of another width refused before the proof is bound."""
    expected = expected_version_errors()
    names = [c["name"] for c in VECTORS["versionErrors"]]
    assert set(names) == set(expected), "every row has its refusal, and no other"
    assert len(names) == len(expected) == 8, "no row repeats a name"
    for c in VECTORS["versionErrors"]:
        e = version_error(c)
        assert e == expected[c["name"]], c["name"]
        o = c["outcome"]
        match e:
            case vt_errors.VersionNotIncreasing(head=h, next=n):
                assert {"kind": e.kind, "head": h, "next": n} == o, c["name"]
            case vt_errors.UnknownVersion(version=v):
                assert {"kind": e.kind, "version": v} == o, c["name"]
            case vt_errors.InvalidVersion(reason=version_refusal.EncodedWidth(expected=w, actual=n)):
                assert {"kind": e.kind, "reason": {"kind": "EncodedWidth", "expected": w, "actual": n}} == o, c["name"]
            case _:
                msg = f"{c['name']}: {e!r}"
                raise AssertionError(msg)


def test_every_proof_answers_its_claims() -> None:
    assert {p["kind"] for p in VECTORS["proofs"]} == {"state", "historical", "version", "asOf", "head", "versions"}
    for p in VECTORS["proofs"]:
        proof = value_of(p["cbor"])
        assert ok(VT.decode_proof(proof), p["name"]) == FINAL, f"{p['name']}: the head binds to the root"
        at = p.get("at")
        match p["kind"]:
            case "state" | "historical":
                state = ok(
                    VT.verify_state(ROOT, proof) if p["kind"] == "state" else VT.verify_historical_key(ROOT, proof, at),
                    p["name"],
                )
                for c in p.get("claims", []):
                    claimed = None if "value" not in c else value_of(c["value"])
                    assert state.holds(c["key"], claimed) == Ok(True), f"{p['name']}: {c['key']}"
                    looked = ok(state.lookup(c["key"]), "lookup")
                    assert looked == (None if claimed is None else ok(VT.value_hash(claimed), "hash"))
                    if claimed is not None:
                        assert state.holds(c["key"], ok(Value.int(424242), "other")) == Ok(False), "another value"
                for listing in p.get("listings", []):
                    got = [(k, h.hex()) for k, h in ok(state.namespace(listing["namespace"]), "namespace")]
                    want = [
                        (e["key"], ok(VT.value_hash(value_of(e["value"])), "hash").hex()) for e in listing["entries"]
                    ]
                    assert got == want, f"{p['name']}: {listing['namespace']}"
            case "version":
                state_root = ok(VT.verify_version(ROOT, proof, at), p["name"])
                assert (None if state_root is None else state_root.hex()) == p.get("answer", {}).get("stateRoot")
                mismatch = vt_malformed_reason.VersionMismatch(
                    actual=ok(VT.vkey(at), "vkey").hex(), expected=ok(VT.vkey(at + 1), "vkey").hex()
                )
                assert VT.verify_version(ROOT, proof, at + 1) == Err(vt_errors.Malformed(reason=mismatch))
            case "asOf":
                found = ok(VT.verify_as_of(ROOT, proof, at), p["name"])
                assert ({} if found is None else {"version": found[0], "stateRoot": found[1].hex()}) == p["answer"]
            case "head":
                assert ok(VT.verify_head(ROOT, proof), p["name"]) == FINAL
            case "versions":
                versions = [(v["version"], bytes.fromhex(v["stateRoot"])) for v in p.get("versions", [])]
                assert VT.verify_versions(ROOT, proof, at, p.get("until"), versions) == Ok(True), p["name"]
                assert VT.verify_versions(ROOT, proof, at, p.get("until"), versions[1:]) == Ok(False), "one left out"
        unbound = vt_errors.RootMismatch(
            component="root", expected=trusted_root.Digest(hex=VT.empty_state_root.hex()), computed=ROOT.hex()
        )
        assert VT.verify_head(VT.empty_state_root, proof) == Err(unbound), f"{p['name']}: the binding fails"


# ------------------------------------------------------------------------------------------------ refusals_v3.json

REFUSALS: Final = load("refusals_v3.json")
TAGGED: Final = ok(MerkleHashing.tagged(), "tagged")
T: Final = ok(TrieHashing.of(), "trie")
# proofs that decode, so a check of them refuses a caller's digest of the wrong width before anything else: the SDK
# takes a decoded proof, and these probe its digest arguments ahead of the row's own proof's decoding
ANY_INCLUSION: Final = ok(InclusionProof.of(TAGGED, 0, 1, []), "a proof that decodes")
ANY_CONSISTENCY: Final = ok(ConsistencyProof.of(TAGGED, 0, 0, []), "a proof that decodes")


def mode_of(m: Json) -> KeyMode:
    return ok(KeyMode.fixed(m["fixed"]) if "fixed" in m else KeyMode.variable(m["variable"]), "mode")


class Check(Enum):
    """A check of `refusals_v3.json` (`refusal-check` of refusal-vectors.cddl), read from its label once: an unknown
    label fails the read."""

    VT_VALUE = "vt-value"
    VT_CHUNK = "vt-chunk"
    VT_DELTA = "vt-delta"
    VT_PROOF = "vt-proof"
    VT_STATE = "vt-state"
    VT_HISTORICAL = "vt-historical"
    VT_REPLICA = "vt-replica"
    VT_COMMIT = "vt-commit"
    MERKLE_INCLUSION = "merkle-inclusion"
    MERKLE_CONSISTENCY = "merkle-consistency"
    TRIE_LOOKUP = "trie-lookup"
    POSEIDON_PROOF = "poseidon-proof"
    MERKLE_VERIFY = "merkle-verify"
    TRIE_VERIFY = "trie-verify"
    TRIE_PREFIX_VERIFY = "trie-prefix-verify"
    MERKLE_CONSISTENCY_VERIFY = "merkle-consistency-verify"
    TRIE_RANGE_VERIFY = "trie-range-verify"


FAMILIES: Final[dict[str, object]] = {
    "versionedTrie": vt_errors.VersionedTrieError,
    "merkle": merkle_errors.MerkleError,
    "trie": trie_errors.TrieError,
    "poseidonMerkle": pmt_errors.PoseidonMerkleError,
}
"""Each family of `refusal-outcome`, by the one key a refusal row names it by: its errors' dataclasses."""


def recorded(outcome: Json) -> object:
    """A row's outcome (refusal-vectors.cddl `refusal-outcome`): Accepted, or the whole error its family's key holds,
    read into that family's dataclasses."""
    if outcome == "accepted":
        return Accepted()
    [(family, error)] = outcome.items()
    return wire(FAMILIES[family], error)


def refused(r: Ok[object] | Err[object]) -> object:
    """A call's outcome, as a row's compares: Accepted, or the binding's whole refusal."""
    return Accepted() if isinstance(r, Ok) else r.error


@final
@dataclass(frozen=True, slots=True)
class Holds:
    """An accepted call of a Boolean check: its verdict, a row's "accepted" with its "holds"."""

    verdict: bool


def held(r: Ok[bool] | Err[object]) -> object:
    """A Boolean check's outcome, as a row's compares: Holds with the verdict, or the binding's whole refusal."""
    return Holds(r.value) if isinstance(r, Ok) else r.error


def expected(c: Json) -> object:
    """A row's outcome with its verdict: Holds for a row with "holds" (an accepted Boolean check's), else `recorded`."""
    return Holds(c["holds"]) if "holds" in c else recorded(c["outcome"])


def commit(c: Json) -> object:
    """`vt-commit`: each value's depth and weight alone, then the delta's weight, then each value's measured length."""
    upserts = [(u["stateKey"], built(u["value"])) for u in c["batch"]]
    for k, v in upserts:
        if v.depth > VERSIONED_MAX_VALUE_DEPTH or v.weight > VERSIONED_MAX_VALUE_BYTES:
            r = VT.check_value(k, v)
            if isinstance(r, Err):
                return r.error
    head: dict[str, Data] = {"v": bytes.fromhex("0000000000000001"), "s": bytes(32), "h": bytes(32)}
    writes: list[Data] = [{"k": k, "v": v} for k, v in upserts]
    delta = ok(Value.of({"head": head, "upserts": writes, "removes": []}), "delta")
    if delta.weight > MAX_PROOF_WEIGHT:
        return vt_errors.TooLarge(subject=vt_limit_subject.Delta(), limit=MAX_PROOF_WEIGHT)
    for k, v in upserts:
        r = VT.check_value(k, v)
        if isinstance(r, Err):
            return r.error
    return Accepted()


def run(c: Json) -> object:
    """A case's outcome, by its check (conformance.md section 6): Accepted (Holds, with its verdict, for a Boolean
    check), or the binding's whole refusal."""
    check = Check(c["check"])
    match check:
        case Check.VT_VALUE:
            return refused(VT.check_value(c["stateKey"], built(c["input"])))
        case Check.VT_CHUNK:
            return refused(VT.decode_chunk(bytes.fromhex(c["chunk"]) if "chunk" in c else bytes(c["zeros"])))
        case Check.VT_DELTA:
            return refused(VT.decode_delta(built(c["input"])))
        case Check.VT_PROOF:
            return refused(VT.decode_proof(built(c["input"])))
        case Check.VT_STATE | Check.VT_HISTORICAL:
            # the binding parses the caller's root first, then decodes the proof
            proof, root = built(c["input"]), bytes.fromhex(c["root"])
            state = (
                VT.verify_state(root, proof)
                if check is Check.VT_STATE
                else VT.verify_historical_key(root, proof, c["at"])
            )
            return refused(state.value.lookup(c["stateKey"]) if isinstance(state, Ok) else state)
        case Check.VT_REPLICA:
            replica = ok(Replica.empty(VT), "empty")
            for d in c["inputs"]:
                match replica.apply_delta(built(d)):
                    case Err(e):
                        return e
                    case Ok(next_replica):
                        replica = next_replica
            return Accepted()
        # cheap checks first: the caller's digests are parsed before the proof is decoded
        case Check.MERKLE_INCLUSION:
            probe = merkle_check_inclusion(
                TAGGED, bytes.fromhex(c["root"]), bytes.fromhex(c["leafHash"]), ANY_INCLUSION
            )
            if isinstance(probe, Err) and isinstance(probe.error, merkle_errors.Encoding):
                return probe.error
            p = InclusionProof.decode(TAGGED, built(c["input"]))
            if isinstance(p, Err):
                return p.error
            return refused(
                merkle_check_inclusion(TAGGED, bytes.fromhex(c["root"]), bytes.fromhex(c["leafHash"]), p.value)
            )
        case Check.MERKLE_CONSISTENCY:
            probe = merkle_check_consistency(
                TAGGED, bytes.fromhex(c["oldRoot"]), bytes.fromhex(c["root"]), ANY_CONSISTENCY
            )
            if isinstance(probe, Err) and isinstance(probe.error, merkle_errors.Encoding):
                return probe.error
            q = ConsistencyProof.decode(TAGGED, built(c["input"]))
            if isinstance(q, Err):
                return q.error
            return refused(
                merkle_check_consistency(TAGGED, bytes.fromhex(c["oldRoot"]), bytes.fromhex(c["root"]), q.value)
            )
        case Check.TRIE_LOOKUP:
            checked = trie_check(T, mode_of(c["mode"]), bytes.fromhex(c["root"]), built(c["input"]))
            if isinstance(checked, Err):
                return checked.error
            found = checked.value.lookup(bytes.fromhex(c["key"]))
            if isinstance(found, Err):
                return found.error
            return trie_errors.NotCovered(query="key") if isinstance(found.value, NotCovered) else Accepted()
        case Check.POSEIDON_PROOF:
            return refused(PoseidonMerkleProof.decode(built(c["input"])))
        case Check.VT_COMMIT:
            return commit(c)
        case Check.MERKLE_VERIFY:
            claim = built(c["claim"])
            return held(merkle_verify(TAGGED, bytes.fromhex(c["root"]), c["size"], claim, built(c["input"])))
        case Check.TRIE_VERIFY:
            claimed = built(c["claim"]) if "claim" in c else None
            return held(
                trie_verify(
                    T,
                    mode_of(c["mode"]),
                    bytes.fromhex(c["root"]),
                    bytes.fromhex(c["key"]),
                    claimed,
                    built(c["input"]),
                )
            )
        case Check.TRIE_PREFIX_VERIFY:
            entries = [(bytes.fromhex(e["key"]), built(e["value"])) for e in c["entries"]]
            return held(
                trie_prefix_verify(
                    T,
                    mode_of(c["mode"]),
                    bytes.fromhex(c["root"]),
                    bytes.fromhex(c["prefix"]),
                    entries,
                    built(c["input"]),
                )
            )
        case Check.MERKLE_CONSISTENCY_VERIFY:
            # each head whole, in argument order, before the proof is decoded
            return held(
                merkle_consistency_verify(
                    TAGGED,
                    bytes.fromhex(c["oldRoot"]),
                    c["oldSize"],
                    bytes.fromhex(c["root"]),
                    c["size"],
                    built(c["input"]),
                )
            )
        case Check.TRIE_RANGE_VERIFY:
            entries = [(bytes.fromhex(e["key"]), built(e["value"])) for e in c["entries"]]
            # no "until" is unbounded above
            return held(
                trie_range_verify(
                    T,
                    mode_of(c["mode"]),
                    bytes.fromhex(c["root"]),
                    bytes.fromhex(c["from"]),
                    bytes.fromhex(c["until"]) if "until" in c else None,
                    entries,
                    built(c["input"]),
                )
            )
        case _:
            assert_never(check)


def test_every_refusal_case_gives_its_whole_outcome() -> None:
    cases = REFUSALS["cases"]
    assert len(cases) == 123, "refusal cases"
    assert {Check(c["check"]) for c in cases} == set(Check), "a case for every check"
    rows = [recorded(c["outcome"]) for c in cases]
    families = (
        sum(isinstance(o, Accepted) for o in rows),
        sum(isinstance(o, vt_errors.VersionedTrieError) for o in rows),
        sum(isinstance(o, merkle_errors.MerkleError) for o in rows),
        sum(isinstance(o, trie_errors.TrieError) for o in rows),
        sum(isinstance(o, pmt_errors.PoseidonMerkleError) for o in rows),
    )
    assert families == (25, 37, 28, 29, 4), "rows accepted, and refused as the versioned trie, Merkle, trie, Poseidon"
    verdicts = [c["name"] for c in cases if "holds" in c]
    assert len(verdicts) == 15, "the accepted rows of the Boolean checks, each with its verdict"
    assert all(c["outcome"] == "accepted" for c in cases if "holds" in c), "a verdict only on an accepted row"
    assert failures(cases, lambda c: differs(c["name"], "outcome", expected(c), run(c))) == 123


def test_every_kind_of_the_proof_families_has_a_row_or_is_exempt() -> None:
    """The gate of conformance.md section 6, read from the rows' whole errors: every kind has a row in
    `refusals_v3.json` (a versioned trie's wrapped Trie refusal among the trie's), the malformed sections of
    `merkle_v3.json` and `trie_v3.json`, or `versioned_trie_v3.json`'s version errors, or is exempt; no exempt kind
    has one."""
    rows = [recorded(c["outcome"]) for c in REFUSALS["cases"]]
    version_errors = [wire(vt_errors.VersionedTrieError, r["outcome"]) for r in VECTORS["versionErrors"]]
    merkle_malformed = [wire(merkle_errors.MerkleError, r["error"]) for r in load("merkle_v3.json")["malformed"]]
    trie_malformed = [wire(trie_errors.TrieError, r["error"]) for r in load("trie_v3.json")["malformed"]]
    vt_rows = [e for e in rows + version_errors if isinstance(e, vt_errors.VersionedTrieError)]
    vts = {kind_of(e) for e in vt_rows}
    merkles = {kind_of(e) for e in rows + merkle_malformed if isinstance(e, merkle_errors.MerkleError)}
    tries = {kind_of(e) for e in rows + trie_malformed if isinstance(e, trie_errors.TrieError)}
    tries |= {kind_of(e.error) for e in vt_rows if isinstance(e, vt_errors.Trie)}
    poseidons = {kind_of(e) for e in rows if isinstance(e, pmt_errors.PoseidonMerkleError)}
    exempt_vt = {"Empty", "VersionConflict", "CommitRewrite", "NotRetained", "Store"}
    for k in get_args(vt_errors.VersionedTrieErrorKind):
        assert (k in vts) != (k in exempt_vt), f"versioned trie {k}: a row exactly when not exempt"
    assert set(get_args(merkle_errors.MerkleErrorKind)) == merkles, "every Merkle kind has a row"
    for k in get_args(trie_errors.TrieErrorKind):
        assert (k in tries) != (k in {"MissingNode", "InvalidNode"}), f"trie {k}: a row exactly when not exempt"
    # DepthMismatch is a verifier's, which poseidon-proof (a decoding) never reaches: jlvm_v3.json's pmt_verify rows pin it
    exempt_poseidon = {"Depth", "OccupiedPosition", "DepthMismatch"}
    for k in get_args(pmt_errors.PoseidonMerkleErrorKind):
        assert (k in poseidons) != (k in exempt_poseidon), f"Poseidon {k}: a row exactly when not exempt"


def test_an_over_long_state_key_is_refused_by_its_size_on_a_small_stack() -> None:
    """A state key of a million characters ("a", then 500,000 times "/a") in a delta or snapshot chunk is malformed by
    its size, which the schema checks before its pattern reads the key; the parser refuses it by its length. Each call
    runs on a thread of 256 KiB of stack, the binding's Rust on that thread."""
    many = "a" + "/a" * 500_000
    bad_end = many[:-1] + "A"

    def text(s: str) -> Value:
        return ok(Value.text(s), "text")

    def by_size(path: list[Json], key: str) -> object:
        reason = {"kind": "TextLength", "actual": len(key), "lower": 1, "upper": 256}
        cause = {"kind": "Decode", "reason": reason, "path": path, "depth": len(path)}
        return wire(vt_errors.VersionedTrieError, {"kind": "Malformed", "reason": {"kind": "Value", "cause": cause}})

    def key(name: str) -> Json:
        return {"kind": "Key", "key": {"head": name, "length": len(name)}}

    index0: Json = {"kind": "Index", "index": 0}
    zeros8, zeros32 = ok(Value.bytes(bytes(8)), "v"), ok(Value.bytes(bytes(32)), "root")
    head = ok(Value.map({"v": zeros8, "s": zeros32, "h": zeros32}), "head")
    upsert = ok(Value.map({"k": text(bad_end), "v": ok(Value.int(1), "1")}), "upsert")
    none = ok(Value.array([]), "none")
    upserting = ok(Value.map({"head": head, "upserts": ok(Value.array([upsert]), "upserts"), "removes": none}), "delta")
    removing = ok(
        Value.map({"head": head, "upserts": none, "removes": ok(Value.array([text(many)]), "removes")}), "delta"
    )
    chunk = ok(cbor_encode(ok(Value.map({"state": ok(Value.array([upsert]), "state")}), "chunk")), "chunk bytes")
    results: dict[str, object] = {}

    def run() -> None:
        results["upserting"] = err(VT.decode_delta(upserting), "a delta upserting it")
        results["removing"] = err(VT.decode_delta(removing), "a delta removing it")
        results["chunk"] = err(VT.decode_chunk(chunk), "a snapshot state chunk holding it")
        results["parsed"] = err(state_key_parse(many), "the parser")

    previous = threading.stack_size(256 * 1024)
    try:
        worker = threading.Thread(target=run)
        worker.start()
        worker.join()
    finally:
        threading.stack_size(previous)
    assert results == {
        "upserting": by_size([key("upserts"), index0, key("k")], bad_end),
        "removing": by_size([key("removes"), index0], many),
        "chunk": by_size([key("state"), index0, key("k")], bad_end),
        "parsed": wire(state_key_errors.StateKeyError, {"kind": "TooLong", "limit": 256}),
    }
