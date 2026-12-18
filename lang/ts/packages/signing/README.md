# @kd5ujc/dilf4s-signing

dilf4s signatures, key derivation, VRFs, key-evolving signatures and sigma protocols. The normative specifications
are [`signing.md`](../../../../docs/specs/signing.md), [`vrf.md`](../../../../docs/specs/vrf.md),
[`kes.md`](../../../../docs/specs/kes.md) and [`sigma.md`](../../../../docs/specs/sigma.md); the conformance vectors in
`shared/vectors` are part of them. `ecrecover` is Ethereum's signer recovery as the JLVM's `ecrecover` defines it
([`jlvm.md`](../../../../docs/specs/jlvm.md) section 6): a high-`s` signature recovers nothing.

## Sigma protocols

`sigma` proves and verifies Ergo-compatible sigma proofs over secp256k1 (`sigma.md`): a tree of `and`, `or` and
`threshold` over `dlog` and `dhtuple` statements, proven without revealing which branches the prover knew. The prover
follows §7, as Scala's and Rust's do, and makes their proofs byte for byte from the same seed.

| Export | What it does |
|---|---|
| `sigma.Proposition.fromValue(value)` | Decodes a proposition from its canonical form, a core `Value` (§3), in the reference's order; the JLVM's `sigma_verify` does this once it has checked that the proof and the message are bytes. |
| `proposition.depth`, `.leaves`, `.proofLength` | The nesting depth, the leaf count and the exact length of every proof (§5). |
| `sigma.verify(proposition, proof, message)` | Checks a proof of a decoded proposition (§6): the JLVM's `sigma_verify`. |
| `sigma.verifyValue(value, proof, message)` | `fromValue`, then `verify`. |
| `sigma.verifyDlogBytes(key, message, proof)` | A one-leaf `dlog` proof over a 33-byte key (Ergo's P2PK signature): the JLVM's `schnorr_verify`. |
| `sigma.prove(proposition, secrets, message, random)` | A proof of a decoded proposition from the secrets (each big-endian bytes of any length; one outside `[1, q)` witnesses nothing), under a seed of `SEED_LENGTH` (32) bytes drawn once from `random`, your cryptographic generator (`randomBytes` from `@noble/hashes/utils.js`, or `crypto.getRandomValues` into a fresh array). The package has no source of its own. What `random` throws propagates. |
| `sigma.proveValue(value, secrets, message, random)` | `fromValue`, then `prove`: a form that does not decode draws nothing. |
| `sigma.proveWithSeed(proposition, secrets, message, seed)`, `sigma.proveValueWithSeed(value, secrets, message, seed)` | The same under your seed: the same seed, ordered usable secrets, proposition and message give the same proof, which is how the vectors pin it. For known answers; otherwise pass 32 fresh bytes for every proof. |
| `sigma.CHALLENGE_LENGTH`, `ELEMENT_LENGTH`, `SCALAR_LENGTH`, `MAX_DEPTH`, `MAX_LEAVES`, `MAX_CHILDREN`, `MAX_WEIGHT`, `SEED_LENGTH` | The protocol's sizes and the bounds of `limits.cddl`. |

Each returns a `Result`: `true` or `false` for a well-formed proof; a `SigmaError` for malformed input, checked in
the reference's order (the proposition, whose `InvalidProposition` and `InvalidPoint` follow §3's decoding order, then
the proof's length, `ProofLength`, then each response, `ResponseOutOfRange`); or core's `TypeMismatch` for an argument
of the wrong type, checked first. A proof is measured before it is read, and a
proposition's weight before it is decoded, so the work is bounded by the proof and the proposition's limits; nothing
recurses on the input's shape.

The prover returns the proof's bytes or a `SigmaProverError`: `InvalidProposition` holding the decoder's `SigmaError`
whole, or `UnsatisfiedProposition` when the secrets do not satisfy it; or core's `TypeMismatch` for an argument of the
wrong type, each argument checked in order before anything is copied (a `random` that is no function, or gives
anything but 32 bytes, is one of host type `randomness`). It reads only its own copies of the secrets, the message
and the seed, and zeroes those of the secrets and the seed, and the key, when it returns; it never throws.

## Side channels

This package is **not side-channel hardened**. JavaScript gives no constant-time guarantee, and part of the
secret-key arithmetic (BIP32 and Icarus child keys, VRF, ristretto255 and sigma responses) is plain `bigint`. Verification
handles only public data and is unaffected.

Where an attacker can time your signing (a server, a shared host), sign with the Rust SDK (`dilf4s-signing`), whose
secret scalars are constant time.
