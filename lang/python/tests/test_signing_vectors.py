"""`shared/vectors/signing_v3.json` through the Python API: every scheme signs and verifies byte for byte, every verdict
and refusal, key decoding, BIP-39, SLIP-10, BIP-32, Icarus and path strictness."""

import ctypes
import struct
from typing import Final, assert_never, get_args

import pytest

from dilf4s import Err, Ok
from dilf4s.errors import (
    canonical,
    crypto,
    crypto_encoding_reason,
    crypto_key_reason,
    crypto_subject,
    derivation_reason,
    key,
    mnemonic_reason,
    schema_reason,
    word_list_reason,
)
from dilf4s.signing import (
    SCHEMES,
    SIGNERS,
    ExtendedKey,
    SigningKey,
    WordList,
    bip32_public_child,
    bls_aggregate_verify,
    bls_batch_verify,
    bls_fast_aggregate_verify,
    bls_pop_verify,
    decode_verifying_key,
    ecrecover_address,
    eth_address_of_key,
    icarus_public_child,
    mnemonic_from_entropy,
    mnemonic_to_entropy,
    mnemonic_to_seed,
    parse_path,
    verify,
)
from tests.support import (
    Json,
    Mismatch,
    argument,
    as_row,
    buffers,
    cpython_test_buffer,
    differs,
    err,
    failures,
    is_scheme,
    is_signer,
    load,
    mismatch,
    ok,
    refusal,
    untyped,
)
from tests.test_proofs_vectors import Traced, in_own_tracer

VECTORS: Final = load("signing_v3.json")
RANDOMISED: Final = {"BIP-340", "secp256k1-tagged-Schnorr", "ristretto255-Schnorr"}


def check_key(scheme: str, k: Json, aux: bytes) -> Mismatch | None:
    """One key of one scheme: the derived key pair, then every signature re-signed and verified."""
    signer, verifier = scheme, scheme
    assert is_signer(signer), scheme
    assert is_scheme(verifier), scheme
    sk = ok(SigningKey.from_seed(signer, bytes.fromhex(k["seed"])), f"{scheme} from seed")
    if (bad := differs(scheme, "signing key", k["signingKey"], sk.to_bytes().hex())) is not None:
        return bad
    vk = ok(sk.verifying_key(), f"{scheme} verifying key")
    if (bad := differs(scheme, "verifying key", k["verifyingKey"], vk.hex())) is not None:
        return bad
    for s in k["signatures"]:
        m = bytes.fromhex(s["message"])
        sig = ok(sk.sign(m, aux if scheme in RANDOMISED else None), f"{scheme} sign {s['message']}")
        if (bad := differs(scheme, f"signature on {s['message']}", s["signature"], sig.hex())) is not None:
            return bad
        if (bad := differs(scheme, f"verifies {s['message']}", Ok(True), verify(verifier, vk, m, sig))) is not None:
            return bad
    return None


def test_every_scheme_signs_and_verifies_byte_for_byte() -> None:
    aux = bytes.fromhex(VECTORS["randomness"])
    count = 0
    for s in VECTORS["signing"]:
        scheme: str = s["scheme"]

        def check(k: Json, scheme: str = scheme) -> Mismatch | None:
            return check_key(scheme, k, aux)

        count += failures(s["keys"], check)
    assert count == 21, "7 schemes x 3 keys"


def test_every_committed_signature_verifies() -> None:
    count = 0
    for scheme in VECTORS["signing"]:
        for k in scheme["keys"]:
            for s in k["signatures"]:
                vk, m, sig = (bytes.fromhex(x) for x in (k["verifyingKey"], s["message"], s["signature"]))
                assert verify(scheme["scheme"], vk, m, sig) == Ok(True), f"{scheme['scheme']} {s['message']}"
                count += 1
    icarus = VECTORS["ed25519Bip32"]
    for s in icarus["signatures"]:
        vk, m, sig = (bytes.fromhex(x) for x in (icarus["addressVerifyingKey"], s["message"], s["signature"]))
        assert verify("Ed25519", vk, m, sig) == Ok(True), f"Icarus {s['message']}"
        count += 1
    assert count == 7 * 3 * 3 + 3


def subject_part(s: crypto_subject.CryptoSubject) -> str | None:
    """The verification part an encoding refusal's subject names; none for a subject verification never reads."""
    match s:
        case crypto_subject.VerifyingKey():
            return "verifyingKey"
        case crypto_subject.Bip340Message():
            return "message"
        case crypto_subject.Signature():
            return "signature"
        case (
            crypto_subject.SigningKey()
            | crypto_subject.Bip340AuxiliaryRandomness()
            | crypto_subject.NonceRandomness()
            | crypto_subject.RistrettoSeed()
            | crypto_subject.BlsAggregate()
            | crypto_subject.HashToCurveDst()
            | crypto_subject.EcrecoverDigest()
            | crypto_subject.EcrecoverSignature()
        ):
            return None
        case _:
            assert_never(s)


def part(e: crypto.CryptoError | canonical.TypeMismatch) -> str | None:
    """The part a verification refusal names, by its typed subject (an `InvalidKey` is always the key's); none for a
    refusal of no part, a `TypeMismatch` among them, as a row's inputs are bytes."""
    match e:
        case crypto.InvalidKey():
            return "verifyingKey"
        case crypto.InvalidEncoding():
            return subject_part(e.subject)
        case crypto.BackendFailure() | canonical.TypeMismatch():
            return None
        case _:
            assert_never(e)


def verdict(c: Json) -> Json:
    """A verification row's result: with several faults, the first in conformance.md section 5's order. A malformed
    key that verifies, or a refusal that names no part, fails the test at once: no row records either."""
    what = f"{c['scheme']} {c['name']}"
    k, m, s = (bytes.fromhex(c[f]) for f in ("verifyingKey", "message", "signature"))
    match verify(c["scheme"], k, m, s):
        case Ok(verified):
            decoded = decode_verifying_key(c["scheme"], k)
            assert isinstance(decoded, Ok), f"{what}: a key refused as {decoded} verified as {verified}"
            return "valid" if verified else "invalid"
        case Err(e):
            refused = part(e)
            assert refused is not None, f"{what}: {e} names no part"
            return {"part": refused, "error": as_row(e)}


def test_verification_verdicts() -> None:
    rows = VECTORS["verification"]
    failures(rows, lambda c: differs(f"{c['scheme']} {c['name']}", "verdict", c["result"], verdict(c)))
    assert len(rows) == 708, f"{len(rows)} verification cases"


def test_verifying_key_decoding() -> None:
    assert len(VECTORS["keyDecoding"]) == 105, "every keyDecoding row is a signing key's or a verifying key's"
    rows = [c for c in VECTORS["keyDecoding"] if c["part"] == "verifyingKey"]

    def check(c: Json) -> Mismatch | None:
        r = decode_verifying_key(c["scheme"], bytes.fromhex(c["bytes"]))
        got = "accepted" if isinstance(r, Ok) else {"error": as_row(r.error)}
        return differs(f"{c['scheme']} {c['name']}", "decoding", c["result"], got)

    assert failures(rows, check) == 57


def test_signing_key_decoding() -> None:
    rows = [c for c in VECTORS["keyDecoding"] if c["part"] == "signingKey"]

    def check(c: Json) -> Mismatch | None:
        r = SigningKey.from_bytes(c["scheme"], bytes.fromhex(c["bytes"]))
        got = "accepted" if isinstance(r, Ok) else {"error": as_row(r.error)}
        return differs(f"{c['scheme']} {c['name']}", "decoding", c["result"], got)

    assert failures(rows, check) == 48


def test_every_signing_error_kind_has_a_row_but_backend_failure() -> None:
    decoded = {c["result"]["error"]["kind"] for c in VECTORS["keyDecoding"] if isinstance(c["result"], dict)}
    verified = {c["result"]["error"]["kind"] for c in VECTORS["verification"] if isinstance(c["result"], dict)}
    for k in get_args(crypto.CryptoErrorKind):
        exempt = k == "BackendFailure"
        assert (k in decoded) != exempt, f"keyDecoding pins {k} exactly when it is not exempt"
        assert (k in verified) != exempt, f"verification pins {k} exactly when it is not exempt"


def test_bls_proofs_of_possession() -> None:
    for p in VECTORS["blsPop"]:
        sk = ok(SigningKey.from_bytes("BLS12-381-PoP", bytes.fromhex(p["signingKey"])), "BLS key")
        vk = ok(sk.verifying_key(), "verifying key")
        assert vk.hex() == p["verifyingKey"], "PoP verifying key"
        proof = ok(sk.pop_prove(), "PoP")
        assert proof.hex() == p["proof"], "PoP"
        assert bls_pop_verify(vk, proof) == Ok(True), "PopVerify"
        assert verify("BLS12-381-PoP", vk, vk, proof) == Ok(False), "a PoP is not a message signature"
    assert len(VECTORS["blsPop"]) == 3


def test_bls_verification_of_several_keys_refuses_in_section_5_order() -> None:
    """Fast aggregate, aggregate, batch and proof-of-possession verification refuse a call with several faults for the
    first in conformance.md section 5's order (signing.md section 1): every key's and every signature's width, in
    argument order, then every key's point, then every signature's rules."""
    rows = {c["name"]: c for c in VECTORS["verification"] if c["scheme"] == "BLS12-381-PoP"}
    vk, m, sig = (bytes.fromhex(rows["valid"][f]) for f in ("verifyingKey", "message", "signature"))
    off_curve, not_g1 = (
        bytes.fromhex(rows["key-off-curve"]["verifyingKey"]),
        bytes.fromhex(rows["key-not-in-G1"]["verifyingKey"]),
    )
    not_g2 = bytes.fromhex(rows["signature-not-in-G2"]["signature"])
    short_key, short_sig = vk[:47], sig[:95]
    scheme: Final = "BLS12-381-PoP"
    key_width = crypto.InvalidEncoding(crypto_subject.VerifyingKey(scheme), crypto_encoding_reason.Width(48, 47))
    sig_width = crypto.InvalidEncoding(crypto_subject.Signature(scheme), crypto_encoding_reason.Width(96, 95))
    key_group = crypto.InvalidKey(crypto_key_reason.NotInGroup(scheme))
    sig_group = crypto.InvalidEncoding(crypto_subject.Signature(scheme), crypto_encoding_reason.NotInGroup())
    cases = [
        (
            "fast: a later short signature, a key off the curve",
            bls_fast_aggregate_verify([off_curve], m, short_sig),
            sig_width,
        ),
        (
            "fast: a later short signature, a key not in G1",
            bls_fast_aggregate_verify([not_g1], m, short_sig),
            sig_width,
        ),
        (
            "fast: a later short key, an earlier key not in G1",
            bls_fast_aggregate_verify([vk, not_g1, short_key], m, sig),
            key_width,
        ),
        ("fast: a short key, a short signature", bls_fast_aggregate_verify([vk, short_key], m, short_sig), key_width),
        ("fast: a key not in G1, a signature not in G2", bls_fast_aggregate_verify([not_g1], m, not_g2), key_group),
        (
            "aggregate: a later short signature, a key off the curve",
            bls_aggregate_verify([(off_curve, m)], short_sig),
            sig_width,
        ),
        (
            "aggregate: a later short key, an earlier key not in G1",
            bls_aggregate_verify([(not_g1, m), (short_key, m)], sig),
            key_width,
        ),
        (
            "aggregate: a short key, a short signature",
            bls_aggregate_verify([(vk, m), (short_key, m)], short_sig),
            key_width,
        ),
        ("aggregate: a key not in G1, a signature not in G2", bls_aggregate_verify([(not_g1, m)], not_g2), key_group),
        (
            "batch: a later short signature, an earlier key off the curve",
            bls_batch_verify([(off_curve, m, sig), (vk, m, short_sig)]),
            sig_width,
        ),
        (
            "batch: a later short signature, an earlier key not in G1",
            bls_batch_verify([(not_g1, m, sig), (vk, m, short_sig)]),
            sig_width,
        ),
        (
            "batch: a later short key, an earlier short signature",
            bls_batch_verify([(vk, m, short_sig), (short_key, m, sig)]),
            sig_width,
        ),
        (
            "batch: an earlier short key, a later short signature",
            bls_batch_verify([(short_key, m, sig), (vk, m, short_sig)]),
            key_width,
        ),
        (
            "batch: a later key not in G1, an earlier signature not in G2",
            bls_batch_verify([(vk, m, not_g2), (not_g1, m, sig)]),
            key_group,
        ),
        (
            "batch: a short key and a short signature in one triple",
            bls_batch_verify([(short_key, m, short_sig)]),
            key_width,
        ),
        (
            "batch: a signature not in G2, every key a point",
            bls_batch_verify([(vk, m, sig), (vk, m, not_g2)]),
            sig_group,
        ),
        ("pop: a key not in G1, a short proof", bls_pop_verify(not_g1, short_sig), sig_width),
        ("pop: a key off the curve, a short proof", bls_pop_verify(off_curve, short_sig), sig_width),
        ("pop: a short key, a short proof", bls_pop_verify(short_key, short_sig), key_width),
        ("pop: a key not in G1, a proof not in G2", bls_pop_verify(not_g1, not_g2), key_group),
    ]
    for what, got, expected in cases:
        assert got == Err(expected), f"{what}: {got}"
    assert len(cases) == 20


def test_bip39_mnemonics_and_seeds() -> None:
    english = WordList.english()
    for c in VECTORS["bip39"]:
        entropy = bytes.fromhex(c["entropy"])
        assert ok(mnemonic_from_entropy(entropy), "mnemonic") == c["mnemonic"]
        assert ok(mnemonic_from_entropy(entropy, english), "mnemonic, the list named") == c["mnemonic"]
        assert ok(mnemonic_to_entropy(c["mnemonic"]), "entropy").hex() == c["entropy"]
        assert ok(mnemonic_to_seed(c["mnemonic"], c["passphrase"]), "seed").hex() == c["seed"]
    assert len(VECTORS["bip39"]) == 7, "bip39 rows"


def test_slip10_bip32_and_icarus_derivations() -> None:
    s = VECTORS["slip10Ed25519"]
    master = ok(ExtendedKey.slip10_master(bytes.fromhex(s["seed"])), "slip10 master")
    assert (master.key.to_bytes().hex(), master.chain_code.hex()) == (s["master"]["key"], s["master"]["chainCode"])
    child = ok(master.derive(s["path"]), "slip10 derive")
    assert (child.key.to_bytes().hex(), child.chain_code.hex()) == (s["child"]["key"], s["child"]["chainCode"])

    b = VECTORS["bip32Secp256k1"]
    master = ok(ExtendedKey.bip32_master(bytes.fromhex(b["seed"])), "bip32 master")
    assert (master.key.to_bytes().hex(), master.chain_code.hex()) == (b["master"]["key"], b["master"]["chainCode"])
    child = ok(master.derive(b["path"]), "bip32 derive")
    assert (child.key.to_bytes().hex(), child.chain_code.hex()) == (b["child"]["key"], b["child"]["chainCode"])
    assert ok(child.key.verifying_key(), "vk").hex() == b["verifyingKey"]

    p = b["publicDerivation"]
    parent = ok(master.derive(p["parentPath"]), "bip32 parent")
    assert ok(parent.key.verifying_key(), "vk").hex() == p["parentVerifyingKey"]
    assert parent.chain_code.hex() == p["parentChainCode"]
    vk, cc = bytes.fromhex(p["parentVerifyingKey"]), bytes.fromhex(p["parentChainCode"])
    for index in ok(parse_path(p["path"]), "path"):
        vk, cc = ok(bip32_public_child(vk, cc, index), f"CKDpub {index}")
    assert (vk.hex(), cc.hex()) == (p["verifyingKey"], p["chainCode"])
    assert p["verifyingKey"] == b["verifyingKey"], "CKDpub reaches the private path's key"

    i = VECTORS["ed25519Bip32"]
    root = ok(ExtendedKey.icarus_from_entropy(bytes.fromhex(i["entropy"]), i["passphrase"]), "icarus root")
    assert (root.key.to_bytes().hex(), root.chain_code.hex()) == (i["root"]["key"], i["root"]["chainCode"])
    account = ok(root.derive(i["accountPath"]), "icarus account")
    assert (account.key.to_bytes().hex(), account.chain_code.hex()) == (i["account"]["key"], i["account"]["chainCode"])
    assert ok(account.key.verifying_key(), "vk").hex() == i["accountVerifyingKey"]
    address = ok(account.derive(i["addressPath"]), "icarus address")
    assert (address.key.to_bytes().hex(), address.chain_code.hex()) == (i["address"]["key"], i["address"]["chainCode"])
    address_vk = ok(address.key.verifying_key(), "vk")
    assert address_vk.hex() == i["addressVerifyingKey"]
    pk, code = ok(account.key.verifying_key(), "vk"), account.chain_code
    for index in ok(parse_path(i["addressPath"]), "path"):
        pk, code = ok(icarus_public_child(pk, code, index), f"public child {index}")
    assert (pk, code) == (address_vk, address.chain_code), "public derivation reaches the address key"
    for sig in i["signatures"]:
        m = bytes.fromhex(sig["message"])
        signed = ok(address.key.sign(m), "Icarus sign")
        assert signed.hex() == sig["signature"], "Icarus signature"
        assert verify("Ed25519", address_vk, m, signed) == Ok(True), "Icarus signature verifies"


def test_path_strictness() -> None:
    rows = VECTORS["paths"]

    def check(c: Json) -> Mismatch | None:
        parsed = parse_path(c["path"])
        got: Json = {"indices": list(parsed.value)} if isinstance(parsed, Ok) else {"error": as_row(parsed.error)}
        return differs(c["path"][:40], "path", c["result"], got)

    assert failures(rows, check) == 54
    refused = [c["result"]["error"] for c in rows if "error" in c["result"]]
    assert {e["kind"] for e in refused} == {"InvalidPath"}, "a refused path is InvalidPath"
    assert {e["refusal"] for e in refused} == set(get_args(key.PathRefusal)), "every path refusal has a row"


def key_call(c: Json) -> object:
    """What a `keyRefusals` row's call gives: the refusal, or the value when accepted."""
    match c["check"]:
        case "bip39-entropy":
            return mnemonic_from_entropy(bytes.fromhex(c["entropy"]))
        case "bip39-phrase":
            return mnemonic_to_entropy(c["phrase"])
        case "bip39-seed":
            return mnemonic_to_seed(c["phrase"], c["passphrase"])
        case "word-list":
            return WordList.of(c["words"], " ")
        case "slip10":
            master = ExtendedKey.slip10_master(bytes.fromhex(c["seed"]))
            return master.value.derive(c["path"]) if isinstance(master, Ok) else master
        case "bip32":
            master = ExtendedKey.bip32_master(bytes.fromhex(c["seed"]))
            return master.value.derive(c["path"]) if isinstance(master, Ok) else master
        case "bip32-public" | "icarus-public":
            step = bip32_public_child if c["check"] == "bip32-public" else icarus_public_child
            vk, cc = bytes.fromhex(c["verifyingKey"]), bytes.fromhex(c["chainCode"])
            parsed = parse_path(c["path"])
            if isinstance(parsed, Err):
                return parsed
            for index in parsed.value:
                child = step(vk, cc, index)
                if isinstance(child, Err):
                    return child
                vk, cc = child.value
            return Ok((vk, cc))
    msg = f"unknown check {c['check']}"
    raise AssertionError(msg)


def test_key_derivation_refusals() -> None:
    rows = VECTORS["keyRefusals"]

    def check(c: Json) -> Mismatch | None:
        r = key_call(c)
        got = as_row(r.error) if isinstance(r, Err) else "accepted"
        return differs(f"{c['check']} {c['name']}", "refusal", c["error"], got)

    assert failures(rows, check) == 23
    pinned = {c["error"]["kind"] for c in rows}
    assert set(get_args(key.KeyErrorKind)) - pinned == {"InvalidPath"}, (
        "every key error kind, the paths rows pinning InvalidPath"
    )


def test_the_scheme_names_are_the_vectors() -> None:
    assert {c["scheme"] for c in VECTORS["verification"]} == set(SCHEMES), "every scheme has verification rows"
    assert {c["scheme"] for c in VECTORS["keyDecoding"] if c["part"] == "signingKey"} == set(SIGNERS), "every signer"
    assert verify(untyped("Ed448"), b"", b"", b"") == mismatch(argument("signatureScheme", 0)), "an unknown scheme"
    assert verify(untyped(1), b"", b"", b"") == mismatch(argument("signatureScheme", 0)), "no name"
    signer = argument("signingScheme", 0)
    assert SigningKey.from_seed(untyped("Ed448"), bytes(32)) == mismatch(signer), "an unknown signer"
    assert SigningKey.from_bytes(untyped("Ed25519ph"), bytes(32)) == mismatch(signer), "an unknown signer's key"


def test_a_mnemonic_holding_a_surrogate_is_refused_never_repaired() -> None:
    """A word list may hold U+FFFD; a phrase with a surrogate where it stands is another text, refused as such."""
    words = ok(WordList.of([f"�{i}" for i in range(2048)]), "a word list holding U+FFFD")
    phrase = ok(mnemonic_from_entropy(bytes(16), words), "mnemonic")
    assert ok(mnemonic_to_entropy(phrase, words), "entropy") == bytes(16)
    spoiled = phrase.replace("�", "\ud800")
    unassigned = key.InvalidMnemonic(mnemonic_reason.UnassignedCodePoint())
    assert err(mnemonic_to_entropy(spoiled, words), "entropy of a spoiled phrase") == unassigned
    assert err(mnemonic_to_seed(spoiled, "", words), "seed of a spoiled phrase") == unassigned
    assert err(mnemonic_to_seed(phrase, "\ud800", words), "a spoiled passphrase") == key.InvalidPassphrase(
        "unassignedCodePoint"
    )
    # the phrase is checked before the passphrase's text, as in every SDK
    assert err(mnemonic_to_seed(spoiled, "\ud800", words), "both spoiled") == unassigned
    passphrase = mismatch(argument("text", 1))
    assert mnemonic_to_seed(phrase, 7, words) == passphrase, "a passphrase that is not a str"  # type: ignore[arg-type]
    assert err(WordList.of(["abandon\ud800", *[f"w{i}" for i in range(2047)]], " "), "a spoiled word") == (
        key.InvalidWordList(word_list_reason.UnassignedCodePoint(0), None)
    )


def test_correctly_typed_arguments_that_break_a_rule_are_typed_refusals() -> None:
    """A bytes, int or str argument of the right type is refused by the rule it breaks, as every SDK refuses it."""
    seed = bytes(range(32))
    tagged = ok(SigningKey.from_seed("secp256k1-tagged-Schnorr", seed), "tagged")
    ristretto = ok(SigningKey.from_seed("ristretto255-Schnorr", seed), "ristretto")
    bls_key = ok(SigningKey.from_seed("BLS12-381-PoP", seed), "bls")
    key_of_ed25519 = ok(SigningKey.from_seed("Ed25519", seed), "ed25519")
    assert err(tagged.sign(b"m", bytes(31)), "31 bytes of auxiliary randomness") == crypto.InvalidEncoding(
        crypto_subject.Bip340AuxiliaryRandomness(), crypto_encoding_reason.Width(32, 31)
    )
    assert err(ristretto.sign(b"m", bytes(33)), "33 bytes of nonce randomness") == crypto.InvalidEncoding(
        crypto_subject.NonceRandomness(), crypto_encoding_reason.Width(32, 33)
    )
    assert err(bls_key.bls_derive_child(2**32), "an index past 32 bits") == crypto.InvalidKey(
        crypto_key_reason.Eip2333Index()
    )
    assert err(bls_key.bls_derive_child(-1), "a negative index") == crypto.InvalidKey(crypto_key_reason.Eip2333Index())
    # the receiver comes before the index: another scheme's key has no child, whatever the index
    not_bls = mismatch(schema_reason.ReceiverType(expected="blsSigningKey"))
    assert key_of_ed25519.bls_derive_child(-1) == not_bls, "an Ed25519 key with an index out of range"
    assert key_of_ed25519.bls_derive_child(untyped("0")) == not_bls, "an Ed25519 key with an index of no integer"
    no_separator = key.InvalidWordList(word_list_reason.Separator(), None)
    english = [f"w{i}" for i in range(2048)]
    assert err(WordList.of(english, "ab"), "two code points") == no_separator
    assert err(WordList.of(english, ""), "none") == no_separator
    assert err(WordList.of(english, "\ud800"), "a lone surrogate is no character") == no_separator
    astral = err(WordList.of(english, "\U0001f600"), "one code point that is not a separator")
    assert isinstance(astral, key.InvalidWordList)
    assert astral.reason == word_list_reason.Separator()
    assert astral.separator is not None
    assert astral.separator.head == "\U0001f600"
    assert err(ExtendedKey.icarus_from_entropy(bytes(16), "x\udc00"), "a lone surrogate") == key.InvalidPassphrase(
        "loneSurrogate"
    )


def test_public_derivation_checks_its_arguments_in_order() -> None:
    """The key's width, the chain code's, the index's hardening, then the key's point (conformance.md section 5)."""
    v = VECTORS["bip32Secp256k1"]["publicDerivation"]
    vk, cc = bytes.fromhex(v["parentVerifyingKey"]), bytes.fromhex(v["parentChainCode"])
    hardened = 2**31
    derivation = key.InvalidDerivation
    # every argument's host type comes first, whatever the others' rules: a short key beside a bool index, a str chain
    # code or a str key
    for public_child in (bip32_public_child, icarus_public_child):
        for args, expected in (
            ((b"", b"", untyped(True)), argument("childIndex", 2)),
            ((b"", untyped("cc"), 0), argument("bytes", 1)),
            ((untyped("key"), b"", 0), argument("bytes", 0)),
        ):
            assert public_child(*args) == mismatch(expected), f"{public_child.__name__}{args!r}"
    assert err(bip32_public_child(vk[:32], b"", hardened), "a short key first") == derivation(
        derivation_reason.Crypto(
            crypto.InvalidEncoding(crypto_subject.VerifyingKey("secp256k1-ECDSA"), crypto_encoding_reason.Width(33, 32))
        )
    )
    assert err(bip32_public_child(vk, b"", hardened), "then the chain code") == derivation(
        derivation_reason.ChainCodeLength(0)
    )
    assert err(bip32_public_child(vk, cc, hardened), "then the hardening") == derivation(
        derivation_reason.PrivateKeyRequired()
    )
    off_curve = b"\x02" + bytes(31) + b"\x05"
    assert err(bip32_public_child(off_curve, cc, 0), "then the key's point") == derivation(
        derivation_reason.Crypto(crypto.InvalidKey(crypto_key_reason.NotAPoint("secp256k1-ECDSA")))
    )
    icarus_vk = bytes.fromhex(VECTORS["ed25519Bip32"]["accountVerifyingKey"])
    assert err(icarus_public_child(icarus_vk, cc[:31], hardened), "the chain code before the hardening") == derivation(
        derivation_reason.ChainCodeLength(31)
    )
    no_point = b"\x02" + bytes(31)  # y = 2 is on no Edwards point
    twin = b"\xee" + b"\xff" * 30 + b"\x7f"  # y = p + 1: the identity, not as it encodes
    for parent, label in ((no_point, "a key that is no point"), (twin, "a non-canonical encoding")):
        assert err(icarus_public_child(parent, cc, 0), label) == derivation(derivation_reason.NonCanonicalPoint())


def test_a_child_index_outside_32_bits_is_out_of_range() -> None:
    """An int that is no serialized index is the derivation's `IndexRange`, in private and public derivation alike;
    anything that is not an int is a `TypeMismatch`."""
    v = VECTORS["bip32Secp256k1"]["publicDerivation"]
    vk, cc = bytes.fromhex(v["parentVerifyingKey"]), bytes.fromhex(v["parentChainCode"])
    root = ok(ExtendedKey.bip32_master(bytes(range(32))), "root")
    out_of_range = key.InvalidDerivation(derivation_reason.IndexRange())
    for index in (-1, 2**32, 2**64):
        assert err(root.child(index), f"child {index}") == out_of_range
        assert err(bip32_public_child(vk, cc, index), f"public child {index}") == out_of_range
    for index in (untyped("1"), untyped(1.0), untyped(True)):
        assert root.child(index) == mismatch(argument("childIndex", 0)), f"child {index!r}"
        assert bip32_public_child(vk, cc, index) == mismatch(argument("childIndex", 2)), f"public child {index!r}"


def test_a_signature_checks_its_widths_in_argument_order() -> None:
    """BIP-340's message, then its auxiliary randomness, each by its length before either is read."""
    k = ok(SigningKey.from_seed("BIP-340", bytes(range(32))), "key")
    assert err(k.sign(bytes(31), bytes(31)), "both short") == crypto.InvalidEncoding(
        crypto_subject.Bip340Message(), crypto_encoding_reason.Width(32, 31)
    )
    assert err(k.sign(bytearray(33), memoryview(bytes(30))), "a mutable message and a view") == crypto.InvalidEncoding(
        crypto_subject.Bip340Message(), crypto_encoding_reason.Width(32, 33)
    )
    assert err(k.sign(bytes(32), bytearray(31)), "then the randomness") == crypto.InvalidEncoding(
        crypto_subject.Bip340AuxiliaryRandomness(), crypto_encoding_reason.Width(32, 31)
    )
    assert err(
        k.sign(bytes(32), memoryview(bytes(33))), "a long view of randomness, by its width"
    ) == crypto.InvalidEncoding(crypto_subject.Bip340AuxiliaryRandomness(), crypto_encoding_reason.Width(32, 33))


def test_a_separator_is_read_by_its_own_code_points() -> None:
    """A `str` subclass's `__len__` is never called: the separator's own code points decide."""

    class Short(str):
        __slots__ = ()

        def __len__(self) -> int:
            return 1

    class Raising(str):
        __slots__ = ()

        def __len__(self) -> int:
            raise NotImplementedError

    english = [f"w{i}" for i in range(2048)]
    # every argument's host type before any rule, then the separator before the count
    assert WordList.of(untyped(None), "ab") == mismatch(argument("array", 0)), "words that are no list"
    assert WordList.of(["a", "b"], untyped(1)) == mismatch(argument("text", 1)), "a separator that is no str"
    assert err(WordList.of(["a", "b"], "ab"), "the separator, then the count") == key.InvalidWordList(
        word_list_reason.Separator(), None
    )
    assert err(WordList.of(english, Short(" a")), "two code points") == key.InvalidWordList(
        word_list_reason.Separator(), None
    )
    assert ok(WordList.of(english, Raising("\u3000")), "one code point").separator == "\u3000"


def recovered(c: Json) -> Json:
    """An `ecrecover` recovery as its row records it: the address, `noKey`, or the whole refusal."""
    match ecrecover_address(bytes.fromhex(c["digest"]), bytes.fromhex(c["signature"])):
        case Ok(bytes() as address):
            return {"address": address.hex()}
        case Ok(None):
            return "noKey"
        case Err(e):
            return refusal(e)


def addressed(c: Json) -> Json:
    """A public key's address as its row records it: the address, or the whole refusal."""
    match eth_address_of_key(bytes.fromhex(c["publicKey"])):
        case Ok(address):
            return {"address": address.hex()}
        case Err(e):
            return refusal(e)


def test_ecrecover_recoveries_and_addresses() -> None:
    section = VECTORS["ecrecover"]
    recoveries = failures(section["recoveries"], lambda c: differs(c["name"], "recovery", c["result"], recovered(c)))
    keys = failures(section["publicKeys"], lambda c: differs(c["name"], "address", c["result"], addressed(c)))
    assert (recoveries, keys) == (38, 34), "the recovery and public-key rows"


def test_eip2333_test_cases_and_refusals() -> None:
    section = VECTORS["eip2333"]

    def case(c: Json) -> Mismatch | None:
        master = ok(SigningKey.bls_derive_master(bytes.fromhex(c["seed"])), "master")
        child = ok(master.bls_derive_child(c["childIndex"]), "child")
        keys = {"masterKey": master.to_bytes().hex(), "childKey": child.to_bytes().hex()}
        return differs(c["seed"], "keys", {k: c[k] for k in keys}, keys)

    def master(c: Json) -> Mismatch | None:
        got = as_row(err(SigningKey.bls_derive_master(bytes.fromhex(c["seed"])), c["name"]))
        return differs(c["name"], "master refusal", c["error"], got)

    def child(c: Json) -> Mismatch | None:
        parent = ok(SigningKey.from_bytes("BLS12-381-PoP", bytes.fromhex(c["parentKey"])), "parent")
        got = as_row(err(parent.bls_derive_child(c["childIndex"]), c["name"]))
        return differs(c["name"], "child refusal", c["error"], got)

    counts = (
        failures(section["cases"], case),
        failures(section["masterRefusals"], master),
        failures(section["childRefusals"], child),
    )
    assert counts == (4, 2, 3), "EIP-2333's test cases, and the master-key and child-key refusals"


RELEASED: Final = memoryview(b"")
RELEASED.release()


def test_a_secret_view_is_copied_with_no_python_temporary() -> None:
    in_own_tracer(a_secret_view_is_copied_with_no_python_temporary)


def a_secret_view_is_copied_with_no_python_temporary() -> None:
    """A secret given as a `memoryview` is copied straight into the binding's wiped storage, whatever its layout: no
    copy of it passes through memory Python allocates and frees unwiped (which tracemalloc sees), here shown by a
    seed of a mebibyte, refused for its width after its one copy."""
    mib = 1 << 20

    def width(actual: int) -> Err[crypto.CryptoError]:
        subject = crypto_subject.SigningKey("Ed25519")
        return Err(crypto.InvalidEncoding(subject, crypto_encoding_reason.Width(32, actual)))

    spread = bytearray(2 * mib)

    class Seed(ctypes.Structure):
        _fields_ = (("bytes", ctypes.c_ubyte * mib),)

    views = (
        ("contiguous", memoryview(bytearray(mib))),
        ("strided", memoryview(spread)[::2]),
        ("32-bit words", memoryview(bytearray(mib)).cast("I")),
        ("strided 32-bit words", memoryview(spread).cast("I")[::2]),
        ("every other row", memoryview(spread).cast("B", (mib // 2, 4))[::2]),
        ("every other row of 32-bit words", memoryview(spread).cast("I", (mib // 4, 2))[::2]),
        ("ctypes bytes, <B", memoryview((ctypes.c_ubyte * mib)())),
        ("ctypes chars, <c", memoryview(ctypes.create_string_buffer(mib))[:mib]),
        ("ctypes words, <I", memoryview((ctypes.c_uint32 * (mib // 4))())),
        ("a ctypes structure, a scalar", memoryview(Seed())),
        # cast a slice at a time: smaller views, as each item is a slice
        ("strided ctypes bytes, <B", memoryview((ctypes.c_ubyte * (mib // 4))())[::2]),
        ("strided ctypes words, <I", memoryview((ctypes.c_uint32 * (mib // 8))())[::2]),
    )
    # a view copied an item or a slice at a time makes and frees a few Python objects for each: some kibibytes at a
    # peak, never the mebibyte a temporary of Python's holds
    within = mib // 16
    with Traced() as traced:
        for what, view in views:
            assert SigningKey.from_seed("Ed25519", view) == width(view.nbytes), what
            assert traced.step() < min(within, view.nbytes // 4), f"{what}: no copy of Python's"


def test_an_empty_or_scalar_secret_view_is_read() -> None:
    """A view with no bytes, of several dimensions (which `cast` refuses), is empty: refused for its width. A scalar
    view (a ctypes structure) gives the same key as its bytes."""
    empty = memoryview(bytearray(32)).cast("I", (4, 2))[:0]
    assert empty.shape == (0, 2), f"an empty view of two dimensions: {empty.shape}"
    want = Err(crypto.InvalidEncoding(crypto_subject.SigningKey("Ed25519"), crypto_encoding_reason.Width(32, 0)))
    assert SigningKey.from_seed("Ed25519", empty) == want, "empty"
    seed = bytes(range(32))

    class Seed(ctypes.Structure):
        _fields_ = (("bytes", ctypes.c_ubyte * 32),)

    scalar = memoryview(Seed.from_buffer_copy(seed))
    assert scalar.ndim == 0, f"a scalar: {scalar.ndim}"
    assert SigningKey.from_seed("Ed25519", scalar) == SigningKey.from_seed("Ed25519", seed), "a scalar"


def test_a_secret_reads_alike_from_ctypes_buffers() -> None:
    """ctypes' arrays, of formats `<B`, `<c` and `<I`, whole and every other item, and a string buffer give the same
    key as their bytes."""
    seed = bytes(range(32))
    want = SigningKey.from_seed("Ed25519", seed)
    for item in (ctypes.c_ubyte, ctypes.c_char, ctypes.c_uint32):
        size = ctypes.sizeof(item)
        array = (item * (len(seed) // size)).from_buffer_copy(seed)
        assert SigningKey.from_seed("Ed25519", memoryview(array)) == want, item.__name__
        spread = bytearray(2 * len(seed))
        for i in range(0, len(seed), size):
            spread[2 * i : 2 * i + size] = seed[i : i + size]
        strided = memoryview((item * (len(spread) // size)).from_buffer_copy(spread))[::2]
        assert SigningKey.from_seed("Ed25519", strided) == want, f"{item.__name__}, every other item"
    string = memoryview(ctypes.create_string_buffer(seed))[: len(seed)]
    assert SigningKey.from_seed("Ed25519", string) == want, "create_string_buffer"


def test_a_secret_view_read_while_its_buffer_is_released_is_read() -> None:
    """The view Python hands an exporter's `__release_buffer__`, live but exporting no buffer of its own, is read as
    `bytes` reads it: the same key as its bytes give."""
    seed = bytes(range(32))
    want = SigningKey.from_seed("Ed25519", seed)

    class Exporter:
        def __init__(self) -> None:
            self.data = bytearray(seed)
            self.got: object = None

        def __buffer__(self, flags: int) -> memoryview:
            return memoryview(self.data)

        def __release_buffer__(self, view: memoryview) -> None:
            self.got = SigningKey.from_seed("Ed25519", view)

    exporter = Exporter()
    with memoryview(exporter):
        pass
    assert exporter.got == want, f"read while released: {exporter.got}"


def layouts_of_test_buffer(b: bytes) -> tuple[tuple[str, memoryview], ...]:
    """`b` (of a multiple of 8 bytes) in layouts only CPython's `_testbuffer` exports, each giving `b` in C order: bytes
    and one-byte chars behind pointers (suboffsets), rows behind pointers, rows strided within (each copied straight
    into the binding's storage); rows of 32-bit words behind pointers (staged in a private bytearray); and 32-bit words
    behind pointers, which only `tobytes()` reads."""
    tb = cpython_test_buffer()
    n = len(b)
    spread = bytearray(2 * n)
    spread[::2] = b
    words = list(struct.unpack(f"{n // 4}I", b))
    return (
        ("indirect bytes", memoryview(tb.ndarray(list(b), shape=[n], format="B", flags=tb.ND_PIL))),
        ("indirect chars", memoryview(tb.ndarray([bytes([x]) for x in b], shape=[n], format="c", flags=tb.ND_PIL))),
        ("indirect rows", memoryview(tb.ndarray(list(b), shape=[n // 4, 4], format="B", flags=tb.ND_PIL))),
        ("rows strided within", memoryview(tb.ndarray(list(spread), shape=[n // 4, 4], strides=[8, 2], format="B"))),
        ("indirect rows of words", memoryview(tb.ndarray(words, shape=[n // 8, 2], format="I", flags=tb.ND_PIL))),
        ("indirect words", memoryview(tb.ndarray(words, shape=[n // 4], format="I", flags=tb.ND_PIL))),
    )


def test_a_secret_reads_alike_from_layouts_only_cpythons_test_buffer_exports() -> None:
    """Every signer's seed and BIP-39 entropy give the same key or mnemonic from `bytes` and from each layout of
    `layouts_of_test_buffer`."""
    for s in VECTORS["signing"]:
        scheme: str = s["scheme"]
        assert is_signer(scheme), scheme
        seed = bytes.fromhex(s["keys"][0]["seed"])
        want = ok(SigningKey.from_seed(scheme, seed), f"{scheme} from bytes")
        views = layouts_of_test_buffer(seed)
        assert len(views) == 6, "every layout"
        for what, view in views:
            assert view.tobytes() == seed, f"{what}: the seed in C order"
            assert SigningKey.from_seed(scheme, view) == Ok(want), f"{scheme} seed as {what}"
    c = VECTORS["bip39"][0]
    for what, view in layouts_of_test_buffer(bytes.fromhex(c["entropy"])):
        assert mnemonic_from_entropy(view) == Ok(c["mnemonic"]), f"entropy as {what}"


def test_an_indirect_secret_view_is_copied_with_no_python_temporary() -> None:
    cpython_test_buffer()
    in_own_tracer(an_indirect_secret_view_is_copied_with_no_python_temporary)


def an_indirect_secret_view_is_copied_with_no_python_temporary() -> None:
    """Bytes behind pointers, rows behind pointers and rows strided within are copied straight into the binding's
    wiped storage (bytes one at a time by index, each a cached small int or one-byte `bytes`; rows whole), no copy of
    them in memory Python allocates. Rows of words behind pointers take one staging copy, which the binding wipes;
    words behind pointers are the exception `tobytes()` reads, through a copy of Python's. Both pinned here, as the
    README states them."""
    n = 1 << 17
    refused = Err(crypto.InvalidEncoding(crypto_subject.SigningKey("Ed25519"), crypto_encoding_reason.Width(32, n)))
    views = layouts_of_test_buffer(bytes(n))
    within = n // 4
    with Traced() as traced:
        for what, view in views[:4]:
            assert SigningKey.from_seed("Ed25519", view) == refused, what
            assert traced.step() < within, f"{what}: no copy of Python's"
        (staged, view) = views[4]
        assert SigningKey.from_seed("Ed25519", view) == refused, staged
        step = traced.step()
        assert n - within < step < n + within, f"{staged}: one staging copy, which the binding wipes: {step}"
        (unread, view) = views[5]
        assert SigningKey.from_seed("Ed25519", view) == refused, unread
        step = traced.step()
        assert step > 2 * n - within, f"{unread}: tobytes() and the temporary it gathers through: {step}"


def test_a_secret_view_too_large_to_copy_is_memory_error() -> None:
    """A view's logical size can be any, its strides zero: storage the binding cannot reserve for its copy is Python's
    `MemoryError`, raised as it is, never an abort of the process."""
    tb = cpython_test_buffer()
    huge = memoryview(tb.ndarray([7], shape=[2**62], strides=[0], format="B"))
    with pytest.raises(MemoryError):
        SigningKey.from_seed("Ed25519", huge)


def test_a_secret_reads_alike_from_any_bytes_buffer() -> None:
    """A key's seed or encoding, a BLS master seed, BIP-39 entropy, an extended key's seed, entropy or root, and the
    signing randomness give the same key, mnemonic or signature from `bytes` and from every mutable buffer (whose one
    copy the binding wipes); a released view is refused as the argument's type, and only after the scheme's."""
    aux = bytes.fromhex(VECTORS["randomness"])
    for s in VECTORS["signing"]:
        scheme: str = s["scheme"]
        assert is_signer(scheme), scheme
        k = s["keys"][0]
        seed = bytes.fromhex(k["seed"])
        want = ok(SigningKey.from_seed(scheme, seed), f"{scheme} from bytes")
        for what, given in buffers(seed):
            assert SigningKey.from_seed(scheme, given) == Ok(want), f"{scheme} seed as {what}"
        for what, given in buffers(want.to_bytes()):
            assert SigningKey.from_bytes(scheme, given) == Ok(want), f"{scheme} key as {what}"
        if scheme in RANDOMISED:
            message = bytes.fromhex(k["signatures"][0]["message"])
            signed = ok(want.sign(message, aux), f"{scheme} sign")
            for what, given in buffers(aux):
                assert want.sign(message, given) == Ok(signed), f"{scheme} randomness as {what}"
        assert SigningKey.from_seed(scheme, RELEASED) == mismatch(argument("bytes", 1)), f"{scheme} released seed"
        assert SigningKey.from_bytes(scheme, RELEASED) == mismatch(argument("bytes", 1)), f"{scheme} released key"
    assert len(VECTORS["signing"]) == 7, "every scheme with signing rows"
    bls_seed = bytes(range(32))
    bls = ok(SigningKey.bls_derive_master(bls_seed), "BLS master")
    for what, given in buffers(bls_seed):
        assert SigningKey.bls_derive_master(given) == Ok(bls), f"BLS master seed as {what}"
    for c in VECTORS["bip39"]:
        for what, given in buffers(bytes.fromhex(c["entropy"])):
            assert mnemonic_from_entropy(given) == Ok(c["mnemonic"]), f"entropy as {what}"
    masters = (
        (ExtendedKey.slip10_master, bytes.fromhex(VECTORS["slip10Ed25519"]["seed"])),
        (ExtendedKey.bip32_master, bytes.fromhex(VECTORS["bip32Secp256k1"]["seed"])),
    )
    for master, seed in masters:
        root = ok(master(seed), "master")
        for what, given in buffers(seed):
            got = ok(master(given), f"master of a seed as {what}")
            assert (got.key, got.chain_code) == (root.key, root.chain_code), f"master of a seed as {what}"
    i = VECTORS["ed25519Bip32"]
    entropy = bytes.fromhex(i["entropy"])
    icarus = ok(ExtendedKey.icarus_from_entropy(entropy, i["passphrase"]), "icarus root")
    for what, given in buffers(entropy):
        got = ok(ExtendedKey.icarus_from_entropy(given, i["passphrase"]), f"icarus entropy as {what}")
        assert (got.key, got.chain_code) == (icarus.key, icarus.chain_code), f"icarus entropy as {what}"
    secret = icarus.key.to_bytes() + icarus.chain_code
    for what, given in buffers(secret):
        got = ok(ExtendedKey.icarus_root(given), f"icarus root as {what}")
        assert (got.key, got.chain_code) == (icarus.key, icarus.chain_code), f"icarus root as {what}"
