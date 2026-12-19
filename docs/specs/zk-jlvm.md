# dilf4s proved JLVM calls (v1)

Status: normative. Schema: `shared/schemas/zk-jlvm.cddl` (the statement). Conformance vectors:
`shared/vectors/zk_jlvm_v5.json` (schema `shared/schemas/zk-jlvm-vectors.cddl`): calls with their statements and public
values, the guest's verifying key, and a real SP1 Groth16 proof.

A JLVM call is proved by running it in an SP1 guest that commits one **statement**: what was run, on what, and what
came of it. An SP1 Groth16 proof of the guest's public values, checked with `groth16_verify` (`jlvm.md` §6, `zk.md`
§2) under the guest's verifying key, then shows that the JLVM gave that outcome on that call. The proof is a
validity proof, not a hiding one (§4).

## 1. The call

A call is exactly the six things a JLVM result is a function of (`jlvm.md`), the two versions in one item:

- the program;
- the input data;
- the host bindings, each a name and a value;
- the gas limit;
- the language version and the gas schedule, which are the guest's: language 1, the latest schedule (3).

The guest `dilf4s-zk-jlvm-call` (`lang/rust/zk/guest/src/bin/jlvm_call.rs`) reads the call in canonical form:

- the program's canonical CBOR, the encoding of its canonical form (`jlvm.md` §1);
- the input data's canonical CBOR (`canonical-encoding.md` §2);
- the host bindings as a list, never a map, each a name and its value's canonical CBOR;
- the gas limit.

It decodes each strictly: the program as `jlvm.md` §1, "Reading a canonical form", gives it, and the data and each
value with the canonical CBOR decoder, a value as it is (a byte string is bytes, with no `0x` text to convert). It
then evaluates with the Rust JLVM (`dilf4s-jlvm`, its `Native` backend on the SP1-patched cryptography) and commits
the statement. The evaluation charges the program and the data as the canonical CBOR the guest read (`jlvm.md` §7,
"Inputs given as values"): `programByte` per byte of the program's canonical CBOR, `dataByte` per byte of the data's
(a byte string's head and payload, not its commitment's `0x00 ‖ b`), `inputRationalLimbs2` per non-integer rational in
either, and no exponent charge. A call's `gasUsed` is therefore that of the same evaluation given those bytes. Where
`jlvm_v5.json`'s row of the same name gives the program and the data as text, its `gasUsed` differs by the inputs'
charges; where it gives them as canonical CBOR (`programCbor` and `dataCbor`), it is the same. Decoding before the evaluation is the prover's work, never metered: bytes that do not decode make a
call with no statement (below). The guest links no JSON parser. Whoever runs the guest writes the call: the host
(`dilf4s-zk-jlvm`) writes it from surface texts (`jlvm.md` §1, as `jlvm_v5.json` holds them), each parsed as the
conformance vectors are run and then encoded.

- **A call with no statement.** The guest halts with exit code 1 when the program's bytes are not a program's
  canonical form (any refusal of `jlvm.md` §1, "Reading a canonical form"), the data's or a binding's bytes are not
  canonical CBOR, or a binding is named twice; with 2 when the JLVM does not start. Neither commits anything. SP1's
  Groth16 wrapper carries the exit code as a public input, and `groth16_verify` refuses any exit code but 0 (`zk.md`
  §2), so no such run has a proof that verifies.
- **Every evaluation has one.** A program that decodes but does not compile (with the inputs' charges as its gas), an
  error, and running out of gas are outcomes like a value (§2), committed with exit code 0. So is a gas limit over
  2^53 − 1, which the guest reads as any 64-bit unsigned integer: it is `Limit` with no gas used, whatever the program
  (`jlvm.md` §7).
- **The input is transport.** The statement holds the program's identity, the tagged hash of its canonical form
  (`jlvm.md` §1), and digests of the data and the bindings (§2), never the bytes the guest read. A program has one
  canonical form and a value one canonical encoding, so any texts that parse to one program and one input give one
  call, one identity and one evaluation, and no other bytes decode to them.
- **Why canonical form.** The guest does less work, and links less code, than when it read surface text and parsed it
  (measured in execute mode, SP1 v6.10.0, 2026-11-08, on the eight calls `zk_jlvm_v1.json` then held):
  - the proved call `contract multisig_wallet: 2 of 3 owners sign` runs in 4,087,928 cycles, not 4,357,118 (6.2%
    fewer); the other contracts' calls, 5.0% to 6.0% fewer; `metakit gas vector 203` (then the file's `Crypto` error
    with a cause), 2.2% fewer; the two calls of one operation on a literal, 0.4% more (about 6,500 cycles over 1.77
    million);
  - the ELF is 2,210,192 bytes, not 2,233,880, without the JSON parser;
  - the statements, and so the public values, are the same.

## 2. The statement

The public values are exactly the canonical CBOR (`canonical-encoding.md` §2) of one `zk-jlvm-statement`: nothing
before or after it, and no SP1 framing (the guest writes them with `commit_slice`). A verifier decodes them and
re-encodes the decoded statement; bytes that do not re-encode to themselves are not a statement.

```cddl
;# import jlvm-errors as errors
;# import crypto-errors as crypto
;# import hash-errors as hash
;# import proofs-errors as proofs
; dilf4s SP1 JLVM call statement, v1 (docs/specs/zk-jlvm.md). Normative for shape. The SP1 guest dilf4s-zk-jlvm-call
; commits exactly the canonical CBOR of one statement as its public values. Digests are SHA-256 tagged hashes
; (canonical-encoding.md section 4) of value commitments (merkle.md section 2), never raw values.

zk-jlvm-statement = {
  "version": 1,
  ; the JLVM language version the call ran under (jlvm.md)
  "language": uint,
  ; the gas schedule version the call ran under (jlvm.md section 7)
  "schedule": uint,
  ; the program's identity, taggedHash_SHA-256("dilf4s/jlvm/program/v1", cbor(program)) (jlvm.md section 1)
  "program": bytes .size 32,
  ; taggedHash_SHA-256("dilf4s/zk/jlvm/input/v1", commit(data))
  "input": bytes .size 32,
  ; the host bindings: taggedHash_SHA-256("dilf4s/zk/jlvm/bindings/v1", e1 || ... || en) over the bindings in name
  ; order, each ei = taggedHash_SHA-256("dilf4s/zk/jlvm/binding/v1", cbor(name) || commit(value))
  "bindings": bytes .size 32,
  "gasLimit": uint,
  "gasUsed": uint,
  "outcome": zk-jlvm-outcome,
}

; A value by its digest, or an error by its kind, its `op` and its cause's family and kind: what a proof commits of an
; error (jlvm.md section 3). The vectors record the whole typed error; a statement never does, so refining a reason
; never changes what a proof commits.
zk-jlvm-outcome = zk-jlvm-result / zk-jlvm-error

; taggedHash_SHA-256("dilf4s/zk/jlvm/result/v1", commit(value))
zk-jlvm-result = { "result": bytes .size 32 }

; "op" is present exactly for the kinds Type, Arity, Arithmetic, Domain and Crypto: the wire name of the operation that
; refused (jlvm.cddl), or "var" for the read of a computed path. "cause" is present exactly when a Crypto error wraps a
; cryptographic family's refusal (jlvm.md section 3).
zk-jlvm-error = { "error": errors.jlvm-error-kind, ? "op": errors.jlvm-site, ? "cause": zk-jlvm-cause }

; The refusal a Crypto error wraps (jlvm-errors.cddl `jlvm-crypto-cause`): its family, as the one key, and that family's
; kind.
zk-jlvm-cause =
  zk-jlvm-signing-cause / zk-jlvm-sigma-cause / zk-jlvm-zk-cause / zk-jlvm-groth16-cause / zk-jlvm-vrf-cause /
  zk-jlvm-hash-cause / zk-jlvm-merkle-cause / zk-jlvm-trie-cause / zk-jlvm-poseidon-cause /
  zk-jlvm-poseidon-merkle-cause

zk-jlvm-signing-cause = { "signing": crypto.crypto-error-kind }

zk-jlvm-sigma-cause = { "sigma": crypto.sigma-error-kind }

zk-jlvm-zk-cause = { "zk": crypto.zk-error-kind }

zk-jlvm-groth16-cause = { "groth16": crypto.groth16-error-kind }

zk-jlvm-vrf-cause = { "vrf": crypto.vrf-error-kind }

zk-jlvm-hash-cause = { "hash": hash.hash-error-kind }

zk-jlvm-merkle-cause = { "merkle": proofs.merkle-error-kind }

zk-jlvm-trie-cause = { "trie": proofs.trie-error-kind }

zk-jlvm-poseidon-cause = { "poseidon": proofs.poseidon-error-kind }

zk-jlvm-poseidon-merkle-cause = { "poseidonMerkle": proofs.poseidon-merkle-error-kind }
```

`zk-jlvm-error` commits an error by its kind, its `op` and its cause's family and kind (`jlvm.md` §3). The typed
reason the error holds (`jlvm-errors.cddl`), normative in `jlvm_v5.json`, is never committed: a statement's bytes do
not change when a reason is refined, and a proof does not attest one. An error's message is presentation and never
committed. `OutOfGas` is pinned by its kind and `gasUsed`, which is then the limit.

| Field | Value |
|---|---|
| `language` | the JLVM language version, 1 |
| `schedule` | the gas schedule's version, 3 |
| `program` | the program's identity, `taggedHash_SHA-256("dilf4s/jlvm/program/v1", cbor(program))` |
| `input` | `taggedHash_SHA-256("dilf4s/zk/jlvm/input/v1", commit(data))` |
| `bindings` | `taggedHash_SHA-256("dilf4s/zk/jlvm/bindings/v1", e₁ ‖ … ‖ eₙ)`, the bindings in name order (UTF-8 byte order, which is code-point order; an SDK whose names can hold a lone surrogate, which is not text, ranks it as its own code point, the order of the names' WTF-8 encodings, so that every SDK refuses the same one first), each `eᵢ = taggedHash_SHA-256("dilf4s/zk/jlvm/binding/v1", cbor(nameᵢ) ‖ commit(valueᵢ))`; no bindings is the tagged hash of nothing |
| `gasLimit` | the call's gas limit, as the guest read it, even one over the maximum |
| `gasUsed` | the gas the evaluation used (`jlvm.md` §7), the inputs' charges included (§1); for a program that does not compile, the inputs' charges; 0 for a gas limit over the maximum |
| `outcome` | `{"result": taggedHash_SHA-256("dilf4s/zk/jlvm/result/v1", commit(value))}`, or the error record |

`commit(v)` is the value commitment of `merkle.md` §2: `0x00 ‖ b` for a byte string `b`, `0x01 ‖ cbor(v)` for any
other value. Tagged hashing is `canonical-encoding.md` §4, over SHA-256.

**Why this shape.**
- **Everything the result depends on is committed**, so a prover cannot vary any part of the call, the language or
  the schedule and keep the statement. The guest's verifying key fixes the code that computed it (§3).
- **Digests, not values.** The input, the bindings and a result can each weigh up to 2^24 (`jlvm.md` §2). Their
  digests keep the public values small and constant in size, whatever the call. A verifier who knows the value
  computes its digest and compares. Each digest hashes a value commitment (`merkle.md` §2) within the encoding
  ceiling (`conformance.md` §4), as every form without a caller's limit does: a call with a binding name whose
  encoding passes it (known from the name's length, and checked before any of the call is decoded), or whose data or
  a binding commits past it, is refused before it runs, and one whose result does is refused with that `TooLarge`;
  neither has a statement. No JLVM value reaches the ceiling (its weight is capped at 2^24).
- **Bindings are not a map.** A canonical map drops a null value, and a binding to null (which reads as null) differs
  from an unbound name (which is `Malformed`, `jlvm.md` §4.1). Each binding is hashed on its own, its name's CBOR
  first (self-delimiting), so no two binding sets share a digest, and no binding value's depth limits the call.
- **`gasLimit` is committed** although a value's outcome does not depend on it past `gasUsed`: with it the statement
  says exactly which call ran, and an `OutOfGas` outcome is checkable from the statement alone.
- **Warnings** (`jlvm.md` §4.1) change neither the result nor the gas, and are not committed.

## 3. Proof and verification

The proof is SP1's Groth16 wrapper (`zk.md` §2, `SP1VerifierGroth16.sol`, circuit v6.1.0) of the guest's run, made
with SP1 v6.10.0. Its public inputs are `[programVKey, sha256(publicValues) & (2^253 − 1), exitCode, vkRoot, nonce]`.

- **`programVKey`** is the guest's verifying-key hash, SP1's `bytes32` of the key `setup` derives from the guest's
  ELF. `zk_jlvm_v5.json` pins it with the ELF's SHA-256. A verifier must take it from there (or recompute it from the
  ELF), never from the prover: another program could commit any bytes.
- **`exitCode`** must be 0 (§1). **`vkRoot`** is SP1's recursion root, a constant of the circuit.
- **`nonce`** is a public input the prover chooses (`ProveRequest::with_proof_nonce`), not part of the statement:
  two proofs of one call may differ in it. Use the statement, never the proof bytes, as a call's identity.
- **Verifying** a proved call is `groth16_verify([programVKey, publicValues, proofBytes])` (`jlvm.md` §6), then
  `checkStatement(call, publicValues)` for the call the verifier has in mind. Every JLVM SDK has it, with
  `statement(call)`, which computes a call's statement (§2). It refuses, with a typed case and in this order:
  1. an argument not of its host type (`TypeMismatch`, where the SDK's host types admit one), each in O(1) and in
     parameter order, the public values measured and never copied;
  2. a gas limit that is not a 64-bit unsigned integer (`NoStatement`, naming it by its sign and the bit length of its
     magnitude, `conformance.md` §8), before the bindings are read; then a binding name the host map holds twice, as
     two keys that are the same text (`NoStatement`, `DuplicateBinding`: in Scala, Java and Python, whose maps can
     hold one), the names read in order up to the first given twice and compared, never hashed, before any value is
     converted;
  3. public values that are not the canonical CBOR of exactly one `zk-jlvm-statement` (`PublicValues`, with the
     decode's cause), or whose outcome is an error record no error has (`PublicValues`, `ErrorRecord`): `op` present
     for a kind other than `Type`, `Arity`, `Arithmetic`, `Domain` and `Crypto`, absent for one of them, or `cause`
     present for a kind other than `Crypto`;
  4. the fields the call alone gives, the cheapest first: `language`, `schedule`, `gasLimit`, then the digests
     `program`, `input` and `bindings` (a call whose program, data or bindings have no digest is `NoStatement`: every
     binding name is checked, in the bindings' order, then every binding value's commitment against the ceiling,
     before any binding is hashed);
  5. after the call runs, `gasUsed`, then `outcome`.

  A field that differs is `Mismatch`, naming the field and carrying the call's value and the committed one; the first
  in this order is refused. `checkStatement` runs the call, so it costs the call's evaluation: a verifier that does
  not run the call compares only what it knows of the statement.

The guest's ELF must not depend on where it was built, so that CI, a developer and the prover derive one
`programVKey`: the host's build remaps the checkout and `CARGO_HOME` out of the paths the ELF embeds
(`lang/rust/zk/host/build.rs`), and the guest's workspace root (`lang/rust/Cargo.toml`) contains every path dependency, so
cargo hashes them by relative path (`lang/rust/zk/README.md`, "Layout"). Any change to the guest or the code it links (the JLVM, the cryptography, the SP1
patches) changes the ELF and the key. The gates then fail, naming both keys, until the call is proved again under
the new key and the proof pinned: the pinned proof must always verify under the pinned key, and the pinned key must
always be the guest's (`lang/rust/zk/README.md`).

## 4. Informative notes

- **Not hiding.** The digests bind, they do not hide: whoever can guess a low-entropy input, binding or result can
  check the guess against the statement. A call that needs hiding puts a random salt in its data.
- **Cost.** The guest's cycles are the prover's cost, not gas: gas prices the validating nodes that evaluate the call
  (`jlvm.md` §7) and is the same in the guest as anywhere.
- **Reference values.** Each statement in `zk_jlvm_v5.json` is computed by each SDK's `statement`, from the call's
  texts, and the guest commits the same bytes (`lang/rust/zk/host/tests`). The guest's `cases` crate, the SP1 host
  and the Rust SDK share one implementation (`dilf4s_jlvm::proved`).
