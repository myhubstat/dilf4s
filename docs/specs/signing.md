# dilf4s signatures and key derivation (v1)

Status: normative. Conformance vectors: `shared/vectors/signing_v3.json`.
Refusals (their kinds, normative fields and the work allowed before them) follow `conformance.md`.

All byte strings are written in hex. `‖` is concatenation. `LE`/`BE` are little/big-endian. `L` is the order of the
ed25519 / ristretto255 prime-order group, `n` the order of the named elliptic curve.

## 1. Signature schemes

| Scheme | Secret key | Verifying key | Signature | Message input |
|---|---|---|---|---|
| Ed25519 | 32-byte RFC 8032 seed | 32-byte point | 64 `R ‖ S` | raw message |
| Ed25519-BIP32 | 64-byte `kL ‖ kR` | 32-byte point | 64 `R ‖ S` | raw message |
| P-256-ECDSA | 32-byte BE scalar in `[1, n)` | 33-byte compressed SEC1 | 64 `r ‖ s` (BE) | `SHA-256(message)` |
| secp256k1-ECDSA | 32-byte BE scalar in `[1, n)` | 33-byte compressed SEC1 | 64 `r ‖ s` (BE) | `SHA-256(message)` |
| BIP-340 | 32-byte BE scalar in `[1, n)` | 32-byte x-only | 64 `R.x ‖ s` | exactly 32 bytes, as given |
| secp256k1-tagged-Schnorr | 32-byte BE scalar in `[1, n)` | 32-byte x-only | 64 `R.x ‖ s` | `taggedHash_SHA256("dilf4s/sig/bip340/v1", message)` |
| BLS12-381-PoP | 32-byte BE scalar in `[1, r)` | 48-byte compressed G1 | 96-byte compressed G2 | raw message |
| ristretto255-Schnorr | 32-byte LE canonical scalar, non-zero | 32-byte ristretto255 | 64 `R ‖ z` | raw message |

Every decoder checks lengths, and rejects keys and signatures that fail the scheme's validity rules below. The two
error kinds are distinct:

- **A wrong length** is `InvalidEncoding`, for secret keys, verifying keys and signatures alike.
- **A key of the right length that is not a key** is `InvalidKey`: a secret scalar out of range (or an Ed25519-BIP32
  `kL` that is not a multiple of 8 below 2^255), or a verifying key that does not decode or fails validation. That a
  backend library failed to parse it changes nothing: it is still `InvalidKey`.
- A malformed signature is `InvalidEncoding`, under the per-scheme rules below.

Each refusal also names what failed, typed (`crypto-error` in `shared/schemas/crypto-errors.cddl`): `InvalidEncoding`
names what the bytes were read as (`subject`: a scheme's signing key, verifying key or signature, or another input) and
the first rule they break (`reason`: `Width`, with the expected and actual lengths, or a rule below); `InvalidKey` names
the first rule the key breaks (`reason`: `ScalarRange`, `NotCompressed`, `NotAPoint`, `NotInGroup`, `Identity`, with
the scheme). The length is checked first, then each scheme's rules in the order below. The `keyDecoding` and
`verification` vectors record each refusal whole, and every implementation must give it exactly.

**Verification over raw encodings** (`verify_bytes`, `verifyBytes`, the JLVM's signature operations) takes a verifying
key, a message and a signature, and refuses a call with several faults for the first in `conformance.md` §5's order:
the key's, the message's and the signature's widths, in argument order, then the key's rules (its point), then the
signature's. Only BIP-340 fixes a message's width (32 bytes, §1.4); the other schemes take a message of any length.
So a key that is no point beside a signature of the wrong length is refused for the signature's width, and a key that
is no point beside a signature breaking its scheme's rules for the key. A decoded key and signature then verify or not.
The `verification` vectors pin this order for every scheme with rows that hold two faults.

BLS verification of several keys or signatures over raw encodings (the bindings' fast aggregate, aggregate and batch
verification, and proof-of-possession verification, whose proof is a signature encoding) follows the same order across
all of its arguments: every key's and every signature's width, in argument order (a batch's triples in turn, each
key before its signature), then every key's point, then every signature's rules. So a short signature after a key
that is no point in G1 is refused for its width, and in a batch an earlier triple's short signature is refused before
a later triple's short key. The Java and Python bindings' tests pin these two-fault cases.

### 1.1 Ed25519

Signing follows RFC 8032 §5.1.6 (pure Ed25519, no context). The secret key is the 32-byte seed.

**A zero nonce is refused.** When the nonce `r = SHA-512(prefix ‖ M) mod L` is zero, every implementation refuses to
sign, as `InvalidKey` of reason `ZeroNonce` (`crypto-errors.cddl`), right after that reduction and before anything is
multiplied: the signature would be the identity as `R` and `k · s` as `S`, which gives the secret scalar away. No input
is known to reach it (SHA-512 of the nonce's input would have to be a multiple of `L`); each implementation tests the
refusal through a nonce hash made to give zero. The same rule holds for Ed25519-BIP32 (§1.2), each KES leaf, an Ed25519 key
signing under this section (`kes.md`), and ristretto255's hedged nonce (§1.5). BIP-340's own rule (fail if
`k' = 0`) is the same refusal. The ECVRF provers refuse a zero nonce too, as `VrfError`'s `ZeroNonce` (`vrf.md`).

**Verification is ZIP-215**, the consensus rule:

- `A` and `R` must decode to curve points. Non-canonical `y` encodings (`y ≥ p`) and the sign bit on `x = 0` are accepted.
- `S` must be canonical (`S < L`).
- Accept if and only if `[8]([S]B − R − [k]A) = 0`, where `k = SHA-512(R ‖ A ‖ M) mod L` over the encodings as given.

Another rule, **libsodium** (`crypto_sign_ed25519_verify_detached`), exists only for compatibility with systems built on
it, such as Cardano KES leaves. It requires all of the following:

- `S < L`;
- `A` with canonical `y` and not of small order;
- `[S]B − [k]A`, computed cofactorless, encodes exactly to `R` and is not of small order.

**Strict verification** is RFC 8032 §5.1.7 with its open choices fixed, plus one policy of its own: neither `A` nor
`R` may be of small order, which RFC 8032 does not require. It is offered beside ZIP-215, never in place of it, and
requires all of the following:

- `S < L`;
- `A` and `R` canonical encodings: `y < p`, and no sign bit when `x = 0`. Equivalently, each decodes and re-encodes to
  the same 32 bytes;
- neither `A` nor `R` of small order (`[8]P ≠ 0`);
- the cofactored equation `[8]([S]B − R − [k]A) = 0`, with `k = SHA-512(R ‖ A ‖ M) mod L`.

Strict verification accepts a signature only if ZIP-215 accepts it. ZIP-215 also accepts non-canonical encodings and
small-order points when its own checks pass, and strict verification refuses them. Among them is the all-zero
signature under a small-order key. Both rules are cofactored, so a mixed-order `A` or `R` (a canonical point with a
torsion component) fails neither of them by itself, and verifies when the remaining checks pass. The libsodium rule
above, as this specification defines it, checks the cofactorless equation, so a mixed-order signature passes it only
when the torsion components of `R` and `[k]A` cancel. Use ZIP-215 where every node must reach the same verdict, as in
consensus and batch verification. Use strict verification where a signature must bind its key: under ZIP-215, a
small-order key accepts an `S = 0` signature on every message.

ZIP-215 fixes the accept set exactly, so every implementation agrees on every signature (batch-compatible). Strict
verification and libsodium's rule are fixed exactly too. A verifying key decodes under ZIP-215 in every mode, so a
non-canonical or small-order key is a key, and strict verification reports `false` for it rather than a refusal.

**A small-order key authorises anything.** ZIP-215 does not refuse a key `A` of small order (one of the eight points
of order dividing 8, under any encoding it accepts). Under such a key, `S = 0` with a small-order `R` verifies for
every message: the all-zero key accepts the all-zero signature on any message. This is the rule as specified, and
verifiers must keep it. A verification shows only that someone able to sign under the key signed, and anyone can sign
under a small-order key. A caller that acts on a verification must therefore check two things itself: that the key is
bound to the signer it authorises (by a record it trusts, not by the signer's word), and that the key is not of small
order, a key fixed in advance included. A small-order encoding, such as all zeros, standing in for an unset key lets
anyone sign.

### 1.2 Ed25519-BIP32 (Khovratovich–Law, as used by Icarus / CIP-0003)

- `kL` is read as a 256-bit LE integer. It must be a multiple of 8 with bit 255 clear. Decoders reject anything else.
- `A = [kL mod L]B`.
- `r = SHA-512(kR ‖ M) mod L`, `R = [r]B`; `r = 0` is refused as in §1.1.
- `S = (r + SHA-512(R ‖ A ‖ M) · kL) mod L`.

Signatures verify under §1.1.

### 1.3 ECDSA (P-256, secp256k1)

Nonces are deterministic, per RFC 6979 with HMAC-SHA-256 over the SHA-256 digest of the message.

**Verifying keys** are compressed SEC1: tag `02` or `03`, then `x`, naming a point on the curve. Any other tag is
`InvalidKey` (`NotCompressed`), even where a SEC1 parser would accept it (`00`, `04`, `06` and `07` belong to other
lengths, and some parsers take others); an `x` naming no point is `InvalidKey` (`NotAPoint`). A 65-byte uncompressed key
is a wrong length, `InvalidEncoding`.

**Only low-S is valid:**

- The signer outputs `s ≤ n/2`, replacing `s` by `n − s` if needed.
- Decoders and verifiers reject `s > n/2`, so each signature has a single encoding.
- A signature's `r` and `s` must lie in `[1, n)` (`InvalidEncoding`, `ScalarRange`), checked before `s ≤ n/2` (`HighS`).

### 1.4 BIP-340 and tagged Schnorr

There are two distinct schemes. They share key encodings.

- **BIP-340** here is dilf4s's profile of the standard algorithm: a message of exactly 32 bytes (BIP-340 itself allows
  any length). It is byte-compatible with Bitcoin (Taproot), Nostr and external wallets. Implementations expose it
  with a 32-byte message type, so a message of any other length is unrepresentable and never silently hashed or
  padded.
- **secp256k1-tagged-Schnorr** is BIP-340 applied to the tagged digest `taggedHash(m)` of a message `m` of any length,
  under the tag `dilf4s/sig/bip340/v1`. The tagged hash follows `canonical-encoding.md` §4. This is the dilf4s default
  for signing dilf4s data.

The relation is exact: verifying a tagged signature of `m` is verifying a BIP-340 signature of the 32-byte message
`taggedHash(m)`. The schemes therefore separate signatures by the message signed, not by the key. A signature valid
in one is valid in the other whenever the BIP-340 message is the tagged digest of the tagged message: BIP-340 accepts
a tagged signature of `m` as a signature of `taggedHash(m)`, and tagged Schnorr accepts a BIP-340 signature of `d` as
a signature of any `m` with `taggedHash(m) = d`. The vectors pin both sides with one key and `m = "abc"`. BIP-340
accepts the tagged signature of `m` over `taggedHash(m)` (`tagged-signature-of-tagged-digest`) and refuses it over
`SHA-256(m)` (`tagged-signature`). Tagged Schnorr refuses the BIP-340 signature of `SHA-256(m)` as a signature of `m`
(`bip340-signature`) and of `SHA-256(m)` (`bip340-signature-of-digest`).

So a key that signs both ways is only as safe as its BIP-340 use. A BIP-340 signer that signs 32 bytes another party
chose may sign `taggedHash(m)` for a dilf4s message `m` of that party's choosing. Hashing that party's bytes first
does not prevent it: `taggedHash(m)` is SHA-256 of a public prefix and `m`, so SHA-256 of chosen bytes can equal it.
Use a secp256k1 key for one of the two schemes only.

In both schemes:

- The 32-byte auxiliary randomness `a` is fresh per signature in production.
- The vectors use `a = 42…42` (32 bytes). The BIP-340 vectors sign `SHA-256(m)` for each test message `m`.

### 1.5 ristretto255 Schnorr (FROST ciphersuite)

This is a single-signer Schnorr signature that verifies under the rule of FROST(ristretto255, SHA-512), RFC 9591. Its
signer is a dilf4s construction: the nonce is hedged, bound to the message as well as to fresh randomness and the
secret. Let `ctx = "FROST-RISTRETTO255-SHA512-v1"`. Each hash below reads its 64-byte SHA-512 digest as a
little-endian integer and reduces it modulo `L`:

- `H2(m) = SHA-512(ctx ‖ "chal" ‖ m) mod L`, the ciphersuite's challenge hash.
- `Hn(m) = SHA-512(ctx ‖ "hedged-nonce-v1" ‖ m) mod L`, the signer's nonce hash.

Signing:

- `k = Hn(a ‖ sk ‖ M)`, where `a` is 32 bytes of fresh randomness (`42…42` in the vectors), `sk` is the 32-byte
  canonical little-endian secret scalar, and `M` is the message bytes, of any length including zero. `a` and `sk` are
  fixed width, so the input needs no length prefix. `k = 0` is refused as in §1.1, before `R` is computed.
- `R = [k]G`.
- `c = H2(R ‖ PK ‖ M)`.
- `z = k + c · sk mod L`.

The nonce follows the precedents that bind it to the message. RFC 8032 derives it deterministically from the secret
and the message. BIP-340 hashes fresh auxiliary randomness, the secret and the message. schnorrkel (sr25519) draws it
from a transcript that has absorbed the message and is then keyed with the secret and fresh randomness. Two different
messages give two different inputs to `Hn`, so repeating `a` under one key no longer forces a repeated nonce, and
signatures over two messages with the same `a` do not reveal `sk` the way a shared nonce does. `a` should still be fresh
for every signature: fresh randomness can mitigate some fault and side-channel attacks on the deterministic part. A
repeated `a` with the same message repeats the same signature.

`Hn`'s label begins with a byte that none of the labels of FROST(ristretto255, SHA-512)'s hashes `H1` to `H5`
(`rho`, `chal`, `nonce`, `msg`, `com`) begins with, so no nonce input collides with an input of those hashes. In
particular an empty `M` does not reproduce RFC 9591's `nonce_generate(secret)`, which is `H3(random_bytes ‖ secret_enc)`
with `H3(m) = SHA-512(ctx ‖ "nonce" ‖ m) mod L`.

FROST threshold signing is outside this rule. Its first round takes no message: each participant generates and commits
to its nonces with `nonce_generate` (RFC 9591 §4.1, §5.1), and the coordinator supplies the message only in the second
round.

Signatures made under the earlier derivation, `k = SHA-512(ctx ‖ "nonce" ‖ a ‖ sk) mod L`, still verify: the
verification rule never sees the nonce. The `verification` vectors keep one such signature (`legacy-nonce`), and their
mutated rows are built from it.

Verification:

- Decode `PK` and `R` as canonical ristretto255 encodings, **rejecting the identity**. A non-canonical encoding is
  `NotAPoint`, checked before the identity (`Identity`): `InvalidKey` for `PK`, `InvalidEncoding` for `R`.
- `z` must be canonical (`InvalidEncoding`, `ScalarRange`), checked after `R`.
- Accept if and only if `[z]G = R + [c]PK`.

A FROST threshold signature over the group key verifies under the same rule.

### 1.6 BLS12-381 (Ethereum consensus profile)

This is the minimal-pubkey-size variant with the proof-of-possession ciphersuite
`BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_` (draft-irtf-cfrg-bls-signature, as in Eth2). It is byte-compatible with
the ethereum/bls12-381-tests v0.1.2 suite and with tessellation-bls.

- **Public keys.** Must pass KeyValidate: decode, lie in G1, and are **not the identity**. Bytes that are no
  compressed G1 point and a point outside the order-r subgroup are one refusal, `InvalidKey` `NotInGroup` (the BLS
  libraries check the subgroup while decoding, so an implementation cannot tell them apart); the identity is
  `Identity`.
- **Signatures.** Must decode and lie in G2. The identity decodes but never verifies. Bytes that are no compressed G2
  point, or a point outside the subgroup, are `InvalidEncoding` `NotInGroup`.
- **Operations.**
  - `Sign` and `Verify`;
  - `Aggregate` (one or more signatures);
  - `FastAggregateVerify` (one message, keys with proofs of possession);
  - `AggregateVerify`;
  - `PopProve` and `PopVerify`, which use DST `BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`.
- **Seed derivation and the key tree.** Keys derive as EIP-2333 (<https://eips.ethereum.org/EIPS/eip-2333>, BLS12-381
  Key Generation, as updated on 17 September 2020) defines them: the master key `derive_master_SK(seed)` (§1.7), and
  a child `derive_child_SK(parent_SK, index)`. In EIP-2333's own definitions, with SHA-256 for the hash `H`,
  HKDF-Extract and HKDF-Expand of RFC 5869 over SHA-256, `I2OSP` and `OS2IP` big-endian (RFC 3447), `‖` for `|`, and
  `r` the order of G1:
  - `HKDF_mod_r(IKM)`, with EIP-2333's `key_info` empty: `salt = "BLS-SIG-KEYGEN-SALT-"` (20 ASCII bytes) and
    `SK = 0`; while `SK = 0`: `salt = H(salt)`, `PRK = HKDF-Extract(salt, IKM ‖ I2OSP(0, 1))`,
    `OKM = HKDF-Expand(PRK, I2OSP(48, 2), 48)` and `SK = OS2IP(OKM) mod r`. Then `SK`. The first salt is therefore
    `H("BLS-SIG-KEYGEN-SALT-")`, and a second round runs only if the first gives 0.
  - `derive_master_SK(seed) = HKDF_mod_r(seed)`, for a seed of at least 32 bytes. A shorter seed is refused as
    `InvalidKey` `Eip2333SeedLength` with its length.
  - `IKM_to_lamport_SK(IKM, salt)`: `PRK = HKDF-Extract(salt, IKM)` and `OKM = HKDF-Expand(PRK, "", 32 · 255)`, split
    into 255 chunks of 32 bytes, `lamport_SK[1]` to `lamport_SK[255]`.
  - `parent_SK_to_lamport_PK(parent_SK, index)`: `salt = I2OSP(index, 4)`, `IKM = I2OSP(parent_SK, 32)`,
    `lamport_0 = IKM_to_lamport_SK(IKM, salt)` and `lamport_1 = IKM_to_lamport_SK(flip_bits(IKM), salt)`, where
    `flip_bits` negates every bit. The result, `compressed_lamport_PK`, is
    `H(H(lamport_0[1]) ‖ … ‖ H(lamport_0[255]) ‖ H(lamport_1[1]) ‖ … ‖ H(lamport_1[255]))`.
  - `derive_child_SK(parent_SK, index) = HKDF_mod_r(parent_SK_to_lamport_PK(parent_SK, index))`, for
    `0 ≤ index < 2^32`. Another index is refused as `InvalidKey` `Eip2333Index`; an implementation whose index type
    holds only 32-bit unsigned integers cannot be given one. Given the parent as bytes (the Java binding), the
    caller's arguments come first, by their shape (`conformance.md` §5): the parent's width, then the index, then the
    parent as a key.

  A key is `I2OSP(SK, 32)`, this scheme's secret key encoding. EIP-2333 has hardened children only: no public
  derivation exists. The `eip2333` section of `signing_v3.json` holds EIP-2333's four test cases (its "Test Case 0" to
  "Test Case 3", each a seed, its master key, a child index and the child key), whose keys the EIP writes as decimal
  integers and the vectors as `I2OSP(SK, 32)`, and the refusals above. The EIP's fifth vector, "Test Vector with
  Intermediate values", is test case 0 with its Lamport keys and `compressed_lamport_PK`, which no implementation
  exposes. Test case 0's seed is the BIP-39 seed (§2.1) of `abandon` eleven times then `about`, with passphrase
  `TREZOR`, as the EIP says, and the reference's generator checks it.

The backend is blst (`tech.pegasys:jblst`), which runs secret-key operations in constant time.

### 1.7 Seeds to keys

`SeedDerivation` maps a 32-byte seed to a key pair:

| Scheme | Mapping |
|---|---|
| Ed25519 | the identity |
| ECDSA and BIP-340 | the BE scalar, which must lie in `[1, n)` |
| ristretto255 | `SHA-512(seed) mod L` (non-zero) |
| BLS12-381 | EIP-2333 `derive_master_SK(seed)` |

## 2. Key derivation

### 2.1 BIP-39

Entropy is 16, 20, 24, 28 or 32 bytes. Each mnemonic word encodes 11 bits of `entropy ‖ SHA-256(entropy)[0 : ENT/32 bits]`.

- **Unicode:** NFKD is Unicode 15.0's. A phrase, a passphrase or a word of a caller's list holding a code point that
  Unicode 15.0 does not assign (General_Category `Cn`, noncharacters included) or a lone surrogate is refused before
  it is normalised: `InvalidMnemonic`, `InvalidPassphrase` and `InvalidWordList` respectively.
  `shared/unicode/assigned-15.0.txt` lists the code points 15.0 assigns. Unicode's normalisation stability policy
  keeps the NFKD of an assigned code point the same in every later version, so every runtime from 15.0 on derives the
  same seed, and none derives one that another refuses or reads differently.
- **Parsing:** NFKD-normalise, split on ASCII whitespace (U+0009–000D, U+0020) and U+3000, and look each word up in the
  2048-word list.
- **Word lists:** a caller's 2048 words are NFKD-normalised, and must be distinct, non-empty and free of separators
  (`InvalidWordList`). The arguments' host types come first (words that are not a list, a separator that is not
  text); then the list is checked in this order: the separator its phrases are joined with (`Separator`: one ASCII
  whitespace character or U+3000; text that is not one Unicode scalar value is refused in O(1), by its stored length
  and at most its first two UTF-16 units in TypeScript, by its stored code-point count and then its one code point in
  Python), the count (`Count`), each word's code points (`UnassignedCodePoint`, naming the first such word by
  position), then the normalised words together (`InvalidWords`).
- **Rejected:** wrong word counts, unknown words and checksum mismatches are all errors. A phrase is checked in this
  order (`InvalidMnemonic`): its code points (`UnassignedCodePoint`), then, normalised and split, its word count
  (`WordCount`), each word's membership in the list (`UnknownWord`, naming the first unknown word by position) and the
  checksum (`Checksum`). Entropy of another length is `InvalidEntropy`, with its length in bytes.
- **Seed:** `PBKDF2-HMAC-SHA512(NFKD(words joined by " "), "mnemonic" ‖ NFKD(passphrase), 2048, 64)`.

### 2.2 SLIP-10 (Ed25519)

- **Master:** `I = HMAC-SHA512("ed25519 seed", seed)`, where the seed is 16–64 bytes.
- **Child:** `I = HMAC-SHA512(cc, 00 ‖ k ‖ BE32(i))`. Only hardened `i` is allowed.
- In both cases the key is `I[0:32]` (an Ed25519 seed) and the chain code is `I[32:64]`.

### 2.3 BIP32 (secp256k1)

Derivation follows BIP32 for private keys:

- master key `"Bitcoin seed"`;
- hardened data `00 ‖ k ‖ BE32(i)`, normal data `serP(K) ‖ BE32(i)`;
- `k' = I[0:32] + k mod n`.

An index whose `I[0:32] ≥ n` (`InvalidDerivation`, `TweakRange`), or whose resulting key is zero (`ZeroKey`), is an
error, checked in that order. The caller moves to the next index.
`I[0:32] = 0` is not an error for a child: it adds nothing, so the child's key is the parent's (BIP32 skips only
`I_L ≥ n`). For the master key, `I[0:32]` is the key itself, so 0 is an error.

Public derivation (CKDpub, soft indices only): `I = HMAC-SHA512(cc, serP(K) ‖ BE32(i))`, `K' = K + [I[0:32]]G`. A
`K'` that is the identity is `ZeroKey`, as a zero private key is.

### 2.4 BIP32-Ed25519 (Icarus, CIP-0003)

**Root.** `PBKDF2-HMAC-SHA512(passphrase, entropy, 4096, 96)`, then clamp:

- `b[0] &= f8`;
- `b[31] &= 1f`;
- `b[31] |= 40`.

The result is `kL ‖ kR ‖ cc`. A 96-byte root may also be supplied directly (`RootLength` when it is not 96 bytes); it
is clamped the same way. The passphrase is its UTF-8 bytes: one holding a lone surrogate, which has none (a JVM,
TypeScript or Python string can hold one; a Rust string cannot), is `InvalidPassphrase` (`loneSurrogate`).

**Child.** Index `i` is `LE32`, and `A` is the parent verifying key:

| | `Z` | chain code |
|---|---|---|
| hardened | `HMAC-SHA512(cc, 00 ‖ kL ‖ kR ‖ i)` | `HMAC-SHA512(cc, 01 ‖ kL ‖ kR ‖ i)[32:64]` |
| soft | `HMAC-SHA512(cc, 02 ‖ A ‖ i)` | `HMAC-SHA512(cc, 03 ‖ A ‖ i)[32:64]` |

The child keys are:

- `kL' = 8 · LE(Z[0:28]) + LE(kL)`;
- `kR' = (LE(Z[32:64]) + LE(kR)) mod 2^256`.

The additions are fixed-width LE byte arithmetic.

**Public derivation (soft only).** `A' = A + [8 · LE(Z[0:28])]B`. `A` must be the canonical encoding.

## 3. Indices and paths

- An index is below 2^31. Hardened indices are serialised with bit 31 set.
- Path syntax is `m/a/b'/c`; `m` alone is the master key. Both hardening marks, `'` and `h`, are accepted: they are
  the standard notations of BIP32 and of output descriptors.
- A segment is the index in decimal with no leading zero: `0`, or a nonzero ASCII digit followed by ASCII digits
  `0`–`9`. Then comes optionally `'` or `h`. So each index has one spelling: `007`, `00` and `00'` are errors.
- Nothing else is accepted, and nothing is trimmed: whitespace anywhere, a sign (`+5`, `-0`), a non-ASCII digit, an
  empty segment (`m/`, `m//1`, `m/1/`), an uppercase `M` or `H`, or a lone `'` is an error. So is an index of 2^31 or
  more. The `paths` vectors pin these cases.
- A path has at most 255 segments after `m`, since BIP32 serialises the depth in one byte. A 256th segment is an error
  whatever it holds.
- Parsing is linear in the path's length. Segments are checked in order and parsing stops at the first error, so a
  longer path is never scanned past its 256th segment. A segment with more than 10 digits (2^31 − 1 has ten) is refused
  before its digits are converted; only then is it converted and checked to be below 2^31. No implementation needs
  arbitrary-precision arithmetic.
- A refused path is an `InvalidPath` error typed by the first rule it breaks, checked in this order. The refusal is
  normative, and the `paths` vectors record it:

  | Refusal | Rule broken |
  |---------|-------------|
  | `missingMaster` | The path is not `m` and does not start with `m/`. |
  | `malformed` | A segment is not ASCII digits and an optional `'` or `h`. An empty segment is malformed. |
  | `leadingZero` | A segment other than `0` starts with `0`. |
  | `tooManyDigits` | A segment has more than 10 digits. |
  | `outOfRange` | A segment's index is 2^31 or more. |
  | `tooDeep` | The path has a 256th segment. |

  Within a segment the checks run in the order of the table, so `m/0123456789012` is `leadingZero`. The segments are
  checked one after another, so `m/x/…` is `malformed` however deep it goes. Segment 256 is `tooDeep` before its text
  is looked at.
- The error names the segment by its position (`segment`, 0 being the first after `m`; none for `missingMaster` and
  `tooDeep`) and, when the segment has too many digits, how many it has (`digits`). Both are normative, and the `paths`
  vectors record them. It never echoes the segment's text.

## 4. Sizes

The sizes of every cryptographic byte string in dilf4s are fixed by the normative schema `shared/schemas/crypto.cddl`,
reproduced verbatim and checked by a test against real outputs of every implementation. Validity rules beyond size
are in the sections above.

```cddl
; dilf4s cryptographic byte strings: their sizes (docs/specs/signing.md, vrf.md, kes.md, zk.md). Normative for size;
; the internal layout and validity rules (curve membership, canonical scalars, low-S, ...) are in the specs.

; Ed25519 (RFC 8032; ZIP-215 verification)
ed25519-signing-key = bytes .size 32
ed25519-verifying-key = bytes .size 32
ed25519-signature = bytes .size 64

; Ed25519-BIP32 (Icarus / CIP-0003): kL || kR, and an extended key's chain code
ed25519-bip32-signing-key = bytes .size 64
chain-code = bytes .size 32

; ECDSA over P-256 and secp256k1: compressed SEC1 keys, compact low-S r || s
ecdsa-signing-key = bytes .size 32
ecdsa-verifying-key = bytes .size 33
ecdsa-signature = bytes .size 64

; BIP-340 and dilf4s tagged Schnorr over secp256k1: x-only keys
schnorr-signing-key = bytes .size 32
schnorr-verifying-key = bytes .size 32
schnorr-signature = bytes .size 64
bip340-message = bytes .size 32

; ristretto255 Schnorr (FROST ciphersuite)
ristretto255-signing-key = bytes .size 32
ristretto255-verifying-key = bytes .size 32
ristretto255-signature = bytes .size 64

; BLS12-381, Ethereum PoP profile (keys in G1, signatures in G2, compressed)
bls-signing-key = bytes .size 32
bls-verifying-key = bytes .size 48
bls-signature = bytes .size 96

; ECVRF (RFC 9381 TAI and ELL2: 32-byte seed keys; Cardano draft-03: 64-byte seed || pk)
vrf-signing-key = bytes .size 32
vrf-draft03-signing-key = bytes .size 64
vrf-verifying-key = bytes .size 32
vrf-proof = bytes .size 80
vrf-output = bytes .size 64

; Cardano Sum6KES (the Praos hot key); other depths are 32 + 96 d (key) and 64 + 64 d (signature)
sum6-kes-signing-key = bytes .size 608
sum6-kes-verifying-key = bytes .size 32
sum6-kes-signature = bytes .size 448

; BIP-39 entropy (16, 20, 24, 28 or 32 bytes; the step of 4 is checked by the domain)
bip39-entropy = bytes .size (16..32)

; Groth16 over BN254 (EIP-197 layout) and the SP1 v6.1.0 wrapper
groth16-proof = bytes .size 256
sp1-proof = bytes .size 356
sp1-program-vkey = bytes .size 32
```
