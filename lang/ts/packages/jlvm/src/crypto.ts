/**
 * The cryptographic and proof operations (jlvm.md section 6; `CryptoOps.scala`, `ZkOps.scala`, `ProofOps.scala`): the
 * JLVM's own argument checks, then the `signing` and `proofs` packages and core's hashing for the cryptography. Every
 * handler runs after its operation's base, its arguments and its size charge (section 7), so a handler only decides the
 * outcome: the gas is already right, refusals included. {@link CRYPTO}'s type is a record over every
 * {@link CryptoOp}, so a missing or extra handler does not compile.
 *
 * The JLVM checks what needs no cryptographic library: arity, kinds, fixed widths, canonical Poseidon field elements,
 * Merkle tree heads, trie key modes and key lengths, the Merkle profile, and the claims' weight. The packages decode
 * keys, signatures, propositions and proofs, and verify. Cheap checks come first (`conformance.md` section 5, "Decoding
 * order"): every argument's kind, in argument order, before any argument is decoded (`sigma_verify`'s proposition after
 * its proof's and message's kinds, `merkle_verify`'s proof after its RFC 6962 leaf's kind), as the reference checks
 * them, so the first refusal is the same. A refusal that a family's library made is a `Crypto` error whose `cause` is
 * that family's typed error (jlvm.md section 3); the operations' own shape checks carry no cause, as the reference's do.
 *
 * Arguments are values the machine owns, so no caller bytes cross here: a byte string is read through core's
 * `bytesView`, uncopied, and measured before the packages copy it, so a fixed-width argument charged per argument (an
 * `ecrecover` signature, a `bls_aggregate_verify` key) is never copied past its width.
 */
import { BytesValue, MapValue, digestFromBytes, models, thrownCause, type IntValue, type TypeMismatch, type Value } from "@kd5ujc/dilf4s-core";
import { bytesView, keepThrown } from "@kd5ujc/dilf4s-core/internal";
import { MAX_PROOF_WEIGHT, merkle, poseidon, trie, zk } from "@kd5ujc/dilf4s-proofs";
import { bip340, blsPop, ecrecover, ecvrfTai, ed25519, secp256k1Ecdsa, sigma, type VerifyingKey } from "@kd5ujc/dilf4s-signing";

import { ARGUMENT, arity, between, canonicalLimit, cryptoError, domain, exactly, expectedKind, KINDS, refusedError, typeError, type CryptoFault, type CryptoReason, type JlvmError, type Refusal, type Role, type TreeHead } from "./error.js";
import type { CryptoOp } from "./op.js";
import { bad, bool, bounded, bytes as bytesResult, FALSE, good, TRUE, type Out } from "./values.js";

/** A cryptographic operation's handler: its evaluated arguments. */
export type CryptoHandler = (args: readonly Value[]) => Out;

type Cause = models.jlvmErrors.JlvmCryptoCause;
type Family = Cause["kind"];
/** The typed error of family `F`. */
type ErrorOf<F extends Family> = Extract<Cause, { readonly kind: F }>["error"];

/** The most pairs `bn254_pairing` accepts. */
const MAX_PAIRS = models.limits.JLVM_MAX_PAIRS;
/** The deepest Poseidon Merkle tree `pmt_verify` accepts. */
const MAX_DEPTH = poseidon.MAX_DEPTH;
const FIELD_BYTES = 32;
const G1_BYTES = 64;
const G2_BYTES = 128;
const VRF_KEY_BYTES = 32;
const VRF_PROOF_BYTES = 80;

// ------------------------------------------------------------------ refusals

/** A `Crypto` error the operation's own checks make: no normative cause. */
const crypto = (op: CryptoOp, reason: Exclude<CryptoReason, Refusal>): JlvmError => cryptoError(op, reason);

/** An evaluator's own fault: `Crypto` with no normative cause (`Unavailable`), the fault kept typed. */
const fault = (op: CryptoOp, f: CryptoFault): JlvmError => crypto(op, { kind: "Unavailable", fault: f });

/**
 * A family's refusal as the `Crypto` error that holds it, its cause the family and the refusal, about `role`. A
 * `TypeMismatch` (a package refusing an argument's JavaScript type) cannot happen, since every argument passed here is
 * of its type; it would be an evaluator's fault, `Unavailable` with the refusal kept, never a verdict.
 */
function refused<F extends Family>(op: CryptoOp, family: F, e: ErrorOf<F> | TypeMismatch, role: Role = ARGUMENT): JlvmError {
  if (e.kind === "TypeMismatch") return invalid(op, family, e);
  return refusal(op, { kind: family, error: e } as Cause, role);
}

/** A family's refusal, its cause built and checked by the caller. */
const refusal = (op: CryptoOp, cause: Cause, role: Role = ARGUMENT): JlvmError => refusedError(op, cause, role);

/** A package refusing an argument's JavaScript type: an evaluator's fault, the refusal kept. */
const invalid = (op: CryptoOp, family: Family, cause: TypeMismatch): JlvmError => fault(op, { kind: "ArgumentType", family, cause });

/** A package's result, its refusal as {@link refused}, about `role`. */
function from<T, F extends Family>(op: CryptoOp, family: F, r: { readonly ok: true; readonly value: T } | { readonly ok: false; readonly error: ErrorOf<F> | TypeMismatch }, role: Role = ARGUMENT): Out<T> {
  return r.ok ? good(r.value) : bad(refused(op, family, r.error, role));
}

const arityError = (op: CryptoOp, expected: number, args: readonly Value[]): Out<never> => bad(arity(op, exactly(expected), args.length));

// ------------------------------------------------------------------ argument decoding

/** Bytes, read in place; another kind is `Type`, about `role`. */
function raw(op: CryptoOp, v: Value, role: Role = ARGUMENT): Out<Uint8Array> {
  if (v.kind === "bytes") return good(bytesView(v));
  return bad(expectedKind(op, KINDS.bytes, v, role));
}

/** Bytes of exactly `width`, measured before they are read: the wrong kind is `Type`, the wrong width `Crypto`. */
function sized(op: CryptoOp, role: Role, v: Value, width: number): Out<Uint8Array> {
  const b = raw(op, v, role);
  if (!b.ok || b.value.length === width) return b;
  return bad(crypto(op, { kind: "ByteWidth", role, expected: width, actual: BigInt(b.value.length) }));
}

/** 32 bytes, big-endian, below the BN254 scalar field modulus `r`: else `Crypto`, caused by Poseidon's `NonCanonical`. */
function fr(op: CryptoOp, role: Role, v: Value): Out<poseidon.Fr> {
  const b = sized(op, role, v, FIELD_BYTES);
  if (!b.ok) return b;
  const x = poseidon.Fr.of(beToBig(b.value));
  if (x.ok) return x;
  const error = x.error;
  return bad(error.kind === "TypeMismatch" ? invalid(op, "Poseidon", error) : refusal(op, { kind: "Poseidon", error }, role));
}

function beToBig(b: Uint8Array): bigint {
  let n = 0n;
  for (const x of b) n = (n << 8n) | BigInt(x);
  return n;
}

/** An integer argument, kept as the value, whose bit length is cached. */
function intValue(op: CryptoOp, role: Role, v: Value): Out<IntValue> {
  return v.kind === "int" ? good(v) : bad(expectedKind(op, KINDS.int, v, role));
}

function array(op: CryptoOp, role: Role, v: Value): Out<readonly Value[]> {
  return v.kind === "array" ? good(v.items) : bad(expectedKind(op, KINDS.array, v, role));
}

/** `[key, message, signature]`, all bytes. */
function triple(op: CryptoOp, args: readonly Value[]): Out<readonly [Uint8Array, Uint8Array, Uint8Array]> {
  const [k, m, s] = args;
  if (args.length !== 3 || k === undefined || m === undefined || s === undefined) return arityError(op, 3, args);
  const key = raw(op, k);
  if (!key.ok) return key;
  const message = raw(op, m);
  if (!message.ok) return message;
  const signature = raw(op, s);
  return signature.ok ? good([key.value, message.value, signature.value] as const) : signature;
}

// ------------------------------------------------------------------ signatures

type BytesVerify = (key: Uint8Array, message: Uint8Array, signature: Uint8Array) => { readonly ok: true; readonly value: boolean } | { readonly ok: false; readonly error: ErrorOf<"Signing"> | TypeMismatch };

/**
 * `[key, message, signature]` over raw encodings: every width in argument order, then the key's rules, then the
 * signature's (`conformance.md` section 5), then the verdict.
 */
const signature =
  (op: CryptoOp, verify: BytesVerify): CryptoHandler =>
  (args) => {
    const t = triple(op, args);
    if (!t.ok) return t;
    const r = from(op, "Signing", verify(...t.value));
    return r.ok ? good(bool(r.value)) : r;
  };


/**
 * `[digest32, signature65]`: the signer's 20-byte Ethereum address. A signature that recovers no key is an error with no
 * cause, never a value: the zero address, or a null, would equal an unset owner.
 */
const ecrecoverOp: CryptoHandler = (args) => {
  const op = "ecrecover";
  const [d, s] = args;
  if (args.length !== 2 || d === undefined || s === undefined) return arityError(op, 2, args);
  const digest = raw(op, d);
  if (!digest.ok) return digest;
  const sig = raw(op, s);
  if (!sig.ok) return sig;
  const address = from(op, "Signing", ecrecover(digest.value, sig.value));
  if (!address.ok) return address;
  if (address.value instanceof Uint8Array) return bytesResult(op, address.value);
  // what noble threw when `r` is no x-coordinate, kept beside the signing package's answer, is kept beside this refusal
  const refused = crypto(op, { kind: "NoRecoveredKey" });
  const thrown = thrownCause(address.value);
  return bad(thrown === undefined ? refused : keepThrown(refused, thrown));
};

/**
 * `[[key, ...], message, signature]`: one message signed by every key (fast aggregate verification). The keys must carry
 * proofs of possession, checked by whoever admitted them. Every argument's kind first; then, in `conformance.md` section
 * 5's order, every key's width in order and the signature's, measured by the scheme's encodings, then each key's point
 * in order, then the signature's rules.
 */
const blsAggregate: CryptoHandler = (args) => {
  const op = "bls_aggregate_verify";
  const [ks, m, s] = args;
  if (args.length !== 3 || ks === undefined || m === undefined || s === undefined) return arityError(op, 3, args);
  if (ks.kind !== "array") return bad(expectedKind(op, KINDS.array, ks, { kind: "Keys" }));
  const keyBytes: Uint8Array[] = [];
  for (const k of ks.items) {
    const b = raw(op, k);
    if (!b.ok) return b;
    keyBytes.push(b.value);
  }
  const message = raw(op, m);
  if (!message.ok) return message;
  const sigBytes = raw(op, s);
  if (!sigBytes.ok) return sigBytes;
  for (const k of keyBytes) {
    const width = from(op, "Signing", blsPop.encodings.verifyingKey.measure(k));
    if (!width.ok) return width;
  }
  const width = from(op, "Signing", blsPop.encodings.signature.measure(sigBytes.value));
  if (!width.ok) return width;
  const keys: VerifyingKey<"BLS12-381-PoP">[] = [];
  for (const k of keyBytes) {
    const key = from(op, "Signing", blsPop.verifyingKey(k));
    if (!key.ok) return key;
    keys.push(key.value);
  }
  const sig = from(op, "Signing", blsPop.signature(sigBytes.value));
  if (!sig.ok) return sig;
  const r = from(op, "Signing", blsPop.fastAggregateVerify(keys, message.value, sig.value));
  return r.ok ? good(bool(r.value)) : r;
};

// ------------------------------------------------------------------ sigma protocols (sigma.md)

/**
 * `sigma_verify [proposition, proof, message]`: the proof's and the message's kinds first, each O(1), then the
 * proposition decoded (its refusal is `Sigma`'s), then the proof checked (cheap checks first).
 */
const sigmaVerify: CryptoHandler = (args) => {
  const op = "sigma_verify";
  const [p, pf, m] = args;
  if (args.length !== 3 || p === undefined || pf === undefined || m === undefined) return arityError(op, 3, args);
  const proof = raw(op, pf);
  if (!proof.ok) return proof;
  const message = raw(op, m);
  if (!message.ok) return message;
  const proposition = from(op, "Sigma", sigma.Proposition.fromValue(p));
  if (!proposition.ok) return proposition;
  const r = from(op, "Sigma", sigma.verify(proposition.value, proof.value, message.value));
  return r.ok ? good(bool(r.value)) : r;
};

/** `schnorr_verify [key33, message, proof56]`: a one-leaf `dlog` sigma proof (Ergo's P2PK signature), the key decoded first. */
const schnorrVerify: CryptoHandler = (args) => {
  const op = "schnorr_verify";
  const t = triple(op, args);
  if (!t.ok) return t;
  const r = from(op, "Sigma", sigma.verifyDlogBytes(...t.value));
  return r.ok ? good(bool(r.value)) : r;
};

// ------------------------------------------------------------------ Poseidon, Groth16, VRF and BN254

/** `poseidon [x1, .., xn]` or `[[x1, .., xn]]`, `1 <= n <= 4`: 32 bytes. */
const poseidonOp: CryptoHandler = (args) => {
  const op = "poseidon";
  const [first] = args;
  const inputs = args.length === 1 && first?.kind === "array" && first.items.length > 0 ? first.items : args;
  if (inputs.length === 0 || inputs.length > poseidon.MAX_INPUTS) {
    return bad(arity(op, between(1, poseidon.MAX_INPUTS), inputs.length));
  }
  const xs: poseidon.Fr[] = [];
  for (const [i, v] of inputs.entries()) {
    const x = fr(op, { kind: "Input", index: i }, v);
    if (!x.ok) return x;
    xs.push(x.value);
  }
  const digest = from(op, "Poseidon", poseidon.hash(xs));
  return digest.ok ? bytesResult(op, be32(digest.value.value)) : digest;
};

function be32(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let x = n;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

/**
 * `pmt_verify [root, leaf, index, [siblings, root-first], depth]`, `depth` the tree's, which the program trusts, never
 * the proof's (zk.md section 4). The arguments' kinds in order, then the depth's range (`PoseidonMerkle`'s `Depth`,
 * naming the depth by its sign and bit length), then the number of siblings against it (`DepthMismatch`), then the index against it
 * (`Position`), all before any sibling is decoded (conformance.md's decoding order).
 */
const pmtVerify: CryptoHandler = (args) => {
  const op = "pmt_verify";
  const [rootV, leafV, indexV, siblingsV, depthV] = args;
  if (args.length !== 5 || rootV === undefined || leafV === undefined || indexV === undefined || siblingsV === undefined || depthV === undefined) {
    return arityError(op, 5, args);
  }
  const root = fr(op, { kind: "Root" }, rootV);
  if (!root.ok) return root;
  const leaf = fr(op, { kind: "Leaf" }, leafV);
  if (!leaf.ok) return leaf;
  const index = intValue(op, { kind: "Index" }, indexV);
  if (!index.ok) return index;
  const given = array(op, { kind: "Siblings" }, siblingsV);
  if (!given.ok) return given;
  const asked = intValue(op, { kind: "Depth" }, depthV);
  if (!asked.ok) return asked;
  // decided by comparison and named by the integer's cached sign and magnitude's bit length (conformance.md section 8),
  // never measured again: the depth is charged as one element
  if (asked.value.value < 1n || asked.value.value > BigInt(MAX_DEPTH)) {
    const error = { kind: "Depth", negative: asked.value.value < 0n, depthBits: asked.value.magnitudeBits } as const;
    return bad(refusal(op, { kind: "PoseidonMerkle", error }, { kind: "Depth" }));
  }
  const depth = Number(asked.value.value);
  if (given.value.length !== depth) return bad(refusal(op, { kind: "PoseidonMerkle", error: { kind: "DepthMismatch", expected: depth, actual: BigInt(given.value.length) } }, { kind: "Siblings" }));
  // the index is charged as one element, whatever its size: decided by its cached bit length (a non-negative integer is
  // below 2^depth exactly when its bit length is at most depth), refused by its sign and cached magnitude's bit length,
  // never its digits
  if (index.value.value < 0n || index.value.bitLength > depth) {
    const error = { kind: "Position", negative: index.value.value < 0n, positionBits: index.value.magnitudeBits, depth } as const;
    return bad(refusal(op, { kind: "PoseidonMerkle", error }, { kind: "Index" }));
  }
  const siblings: poseidon.Fr[] = [];
  for (const [i, v] of given.value.entries()) {
    const x = fr(op, { kind: "Sibling", index: i }, v);
    if (!x.ok) return x;
    siblings.push(x.value);
  }
  const proof = poseidon.PoseidonMerkleProof.of(index.value.value, siblings);
  if (!proof.ok) {
    const error = proof.error;
    return bad(error.kind === "TypeMismatch" ? invalid(op, "PoseidonMerkle", error) : refusal(op, { kind: "PoseidonMerkle", error }, { kind: "Index" }));
  }
  const r = from(op, "PoseidonMerkle", poseidon.verifyInclusion(leaf.value, proof.value, root.value, depth));
  return r.ok ? good(bool(r.value)) : r;
};

/** SP1's Groth16 verifying key (circuit v6.1.0), decoded and checked once, as the Rust backend holds it. */
const SP1_KEY = zk.groth16.sp1.verifyingKey();

/**
 * `groth16_verify [vkey32, publicValues, proof]` (an SP1 Groth16 proof, zk.md section 2): a malformed key, framing or
 * proof is `Groth16`'s refusal; a proof that is rejected, invalid or fails the pairing is false.
 */
const groth16Verify: CryptoHandler = (args) => {
  const op = "groth16_verify";
  const [k, pv, pf] = args;
  if (args.length !== 3 || k === undefined || pv === undefined || pf === undefined) return arityError(op, 3, args);
  const vkey = sized(op, { kind: "Vkey" }, k, FIELD_BYTES);
  if (!vkey.ok) return vkey;
  const publicValues = raw(op, pv, { kind: "PublicValues" });
  if (!publicValues.ok) return publicValues;
  const proof = raw(op, pf, { kind: "Proof" });
  if (!proof.ok) return proof;
  if (!SP1_KEY.ok) return bad(fault(op, { kind: "Sp1Groth16Key", cause: SP1_KEY.error }));
  const r = zk.groth16.sp1.verifyWith(SP1_KEY.value, vkey.value, publicValues.value, proof.value);
  if (r.ok) return good(TRUE);
  return r.error.kind === "Malformed" || r.error.kind === "TypeMismatch" ? bad(refused(op, "Groth16", r.error)) : good(FALSE);
};

/** `ecvrf_verify [pk32, alpha, proof80]` (ECVRF-EDWARDS25519-SHA512-TAI): `{valid: true, beta}` or `{valid: false}`. */
const ecvrfVerify: CryptoHandler = (args) => {
  const op = "ecvrf_verify";
  const [pkV, alphaV, proofV] = args;
  if (args.length !== 3 || pkV === undefined || alphaV === undefined || proofV === undefined) return arityError(op, 3, args);
  const pk = sized(op, { kind: "PublicKey" }, pkV, VRF_KEY_BYTES);
  if (!pk.ok) return pk;
  const alpha = raw(op, alphaV, { kind: "Alpha" });
  if (!alpha.ok) return alpha;
  const proof = sized(op, { kind: "Proof" }, proofV, VRF_PROOF_BYTES);
  if (!proof.ok) return proof;
  const r = ecvrfTai.verifyBytes(pk.value, alpha.value, proof.value);
  // a malformed proof or key is an error; every other refusal is a well-formed proof that does not verify
  if (!r.ok && (r.error.kind === "Malformed" || r.error.kind === "TypeMismatch")) return bad(refused(op, "Vrf", r.error));
  const beta = r.ok ? BytesValue.of(r.value.bytes) : undefined;
  const entries: (readonly [string, Value])[] = beta?.ok === true ? [["valid", TRUE], ["beta", beta.value]] : [["valid", FALSE]];
  const m = MapValue.of(entries);
  return m.ok ? bounded(op, m.value) : bad(canonicalLimit(op, m.error));
};

/** `bn254_add [a64, b64]` (EIP-196): 64 bytes. */
const bn254Add: CryptoHandler = (args) => {
  const op = "bn254_add";
  const [aV, bV] = args;
  if (args.length !== 2 || aV === undefined || bV === undefined) return arityError(op, 2, args);
  const a = sized(op, { kind: "A" }, aV, G1_BYTES);
  if (!a.ok) return a;
  const b = sized(op, { kind: "B" }, bV, G1_BYTES);
  if (!b.ok) return b;
  const sum = from(op, "Zk", zk.add(a.value, b.value), { kind: "Sum" });
  return sum.ok ? bytesResult(op, sum.value) : sum;
};

/** `bn254_mul [point64, scalar32]` (EIP-196): any 256-bit scalar, reduced mod r; 64 bytes. */
const bn254Mul: CryptoHandler = (args) => {
  const op = "bn254_mul";
  const [pV, sV] = args;
  if (args.length !== 2 || pV === undefined || sV === undefined) return arityError(op, 2, args);
  const p = sized(op, { kind: "Point" }, pV, G1_BYTES);
  if (!p.ok) return p;
  const s = sized(op, { kind: "Scalar" }, sV, FIELD_BYTES);
  if (!s.ok) return s;
  const q = from(op, "Zk", zk.mul(p.value, s.value), { kind: "Point" });
  return q.ok ? bytesResult(op, q.value) : q;
};

/**
 * `bn254_pairing [[g1, g2], ..]` or `[[[g1, g2], ..]]` (EIP-197; no pairs is true): a single argument whose elements
 * are all arrays is the list of pairs (a pair holds bytes, never arrays), so a single empty array is no pairs.
 */
const bn254Pairing: CryptoHandler = (args) => {
  const op = "bn254_pairing";
  const [first] = args;
  const pairs = args.length === 1 && first?.kind === "array" && first.items.every((v) => v.kind === "array") ? first.items : args;
  if (pairs.length > MAX_PAIRS) return bad(crypto(op, { kind: "PairCount", max: MAX_PAIRS, actual: pairs.length }));
  const points: (readonly [Uint8Array, Uint8Array])[] = [];
  for (const [i, v] of pairs.entries()) {
    if (v.kind !== "array") return bad(expectedKind(op, KINDS.array, v, { kind: "Pair", index: i }));
    const [a, b] = v.items;
    if (v.items.length !== 2 || a === undefined || b === undefined) return bad(crypto(op, { kind: "PairWidth", index: i, actual: v.items.length }));
    const g1 = sized(op, { kind: "PairG1", index: i }, a, G1_BYTES);
    if (!g1.ok) return g1;
    const g2 = sized(op, { kind: "PairG2", index: i }, b, G2_BYTES);
    if (!g2.ok) return g2;
    points.push([g1.value, g2.value]);
  }
  const r = from(op, "Zk", zk.pairing(points), { kind: "Pairing" });
  return r.ok ? good(bool(r.value)) : r;
};

// ------------------------------------------------------------------ authenticated structures (merkle.md, trie.md)

const SHA256 = "SHA-256";
const TAGGED = merkle.TaggedMerkleHashing.of(SHA256);
const RFC6962 = merkle.Rfc6962MerkleHashing.of(SHA256);
const TRIE_HASHING = trie.TrieHashing.of(SHA256);

/** Claims (a leaf, a value, a listing's values) together at most `MAX_PROOF_WEIGHT`, from their weights: else the structure's `TooLarge`. */
function claims(values: readonly Value[]): boolean {
  let total = 0n;
  for (const v of values) total += v.weight;
  return total <= MAX_PROOF_WEIGHT;
}

const merkleTooLarge = (op: CryptoOp): JlvmError => refusal(op, { kind: "Merkle", error: { kind: "TooLarge", limit: Number(MAX_PROOF_WEIGHT) } });

const trieTooLarge = (op: CryptoOp): JlvmError => refusal(op, { kind: "Trie", error: { kind: "TooLarge", limit: Number(MAX_PROOF_WEIGHT) } });

/** A SHA-256 digest: bytes (`Type`) of 32 bytes (`Crypto`, caused by the hash family's `InvalidLength`). */
function digest(op: CryptoOp, role: Role, v: Value): Out<Uint8Array> {
  if (v.kind !== "bytes") return bad(expectedKind(op, KINDS.bytes, v, role));
  const b = bytesView(v);
  const d = digestFromBytes(SHA256, b);
  if (d.ok) return good(b);
  const error = d.error;
  return bad(error.kind === "TypeMismatch" ? invalid(op, "Hash", error) : refusal(op, { kind: "Hash", error }, role));
}

/** The entry at `key` of a map the machine holds. */
const entry = (m: MapValue, key: string): Value | undefined => m.get(key);

/** A trusted tree head `{root, size}`: anything else, or a size that is no tree size, is `Crypto` with no cause. */
function head(op: CryptoOp, which: TreeHead, v: Value): Out<merkle.MerkleHead> {
  if (v.kind !== "map" || v.size !== 2) return bad(crypto(op, { kind: "TreeHead", head: which }));
  const [rootV, sizeV] = [entry(v, "root"), entry(v, "size")];
  if (rootV === undefined || sizeV === undefined) return bad(crypto(op, { kind: "TreeHead", head: which }));
  const root = digest(op, { kind: "HeadRoot", head: which }, rootV);
  if (!root.ok) return root;
  return sizeV.kind === "int" && sizeV.value >= 0n && sizeV.value < 1n << 63n ? good({ root: root.value, size: sizeV.value }) : bad(crypto(op, { kind: "TreeSize", head: which }));
}

type Profile = "tagged" | "rfc6962";

/** The optional last argument: none, or `"rfc6962"`; anything else is `Domain`. */
function profile(op: CryptoOp, rest: readonly Value[]): Out<Profile> {
  const [p] = rest;
  if (rest.length === 0) return good("tagged");
  return rest.length === 1 && p?.kind === "text" && p.value === "rfc6962" ? good("rfc6962") : bad(domain(op, { kind: "MerkleProfile" }));
}

/** A Merkle verdict: the verifiers make `InvalidProof` and `RootMismatch` false; any other refusal is an error. */
function merkleVerdict(op: CryptoOp, r: { readonly ok: true; readonly value: boolean } | { readonly ok: false; readonly error: ErrorOf<"Merkle"> | TypeMismatch }): Out {
  return r.ok ? good(bool(r.value)) : bad(refused(op, "Merkle", r.error));
}

/**
 * `merkle_verify [head, leaf, proof]` or with `"rfc6962"`: the head, the profile, an RFC 6962 leaf's kind, the leaf's
 * weight, then the proof's decoding, in that order. A proof of another size than the trusted head's is false.
 */
const merkleVerify: CryptoHandler = (args) => {
  const op = "merkle_verify";
  const [h, leaf, proofV] = args;
  if (h === undefined || leaf === undefined || proofV === undefined) return bad(arity(op, between(3, 4), args.length));
  const hd = head(op, "head", h);
  if (!hd.ok) return hd;
  const p = profile(op, args.slice(3));
  if (!p.ok) return p;
  if (p.value === "rfc6962" && leaf.kind !== "bytes") return bad(expectedKind(op, KINDS.bytes, leaf, { kind: "Rfc6962Leaf" }));
  if (!claims([leaf])) return bad(merkleTooLarge(op));
  if (!TAGGED.ok) return bad(fault(op, { kind: "MerkleHashing", cause: TAGGED.error }));
  if (!RFC6962.ok) return bad(fault(op, { kind: "MerkleHashing", cause: RFC6962.error }));
  const hashing = p.value === "tagged" ? TAGGED.value : RFC6962.value;
  const proof = from(op, "Merkle", merkle.InclusionProof.decode(hashing, proofV));
  if (!proof.ok) return proof;
  // the size comes from the trusted head: a smaller tree's root can satisfy a proof claiming a larger size
  if (proof.value.size !== hd.value.size) return good(FALSE);
  const leafHash = leafHashOf(op, p.value, leaf);
  if (!leafHash.ok) return leafHash;
  return merkleVerdict(op, merkle.verifyInclusion(hashing, hd.value.root, leafHash.value, proof.value));
};

/** A leaf's hash: the tagged profile commits the value (`commit(v)`), RFC 6962 hashes its raw bytes. */
function leafHashOf(op: CryptoOp, p: Profile, leaf: Value): Out<Uint8Array> {
  if (!TAGGED.ok) return bad(fault(op, { kind: "MerkleHashing", cause: TAGGED.error }));
  if (!RFC6962.ok) return bad(fault(op, { kind: "MerkleHashing", cause: RFC6962.error }));
  if (p === "rfc6962") return leaf.kind === "bytes" ? from(op, "Merkle", RFC6962.value.leaf(bytesView(leaf))) : bad(expectedKind(op, KINDS.bytes, leaf, { kind: "Rfc6962Leaf" }));
  return from(op, "Merkle", TAGGED.value.leaf(leaf));
}

/** `merkle_consistency_verify [oldHead, newHead, proof]` or with `"rfc6962"`: sizes other than the heads' are false. */
const merkleConsistencyVerify: CryptoHandler = (args) => {
  const op = "merkle_consistency_verify";
  const [o, n, proofV] = args;
  if (o === undefined || n === undefined || proofV === undefined) return bad(arity(op, between(3, 4), args.length));
  const oldHead = head(op, "oldHead", o);
  if (!oldHead.ok) return oldHead;
  const newHead = head(op, "newHead", n);
  if (!newHead.ok) return newHead;
  const p = profile(op, args.slice(3));
  if (!p.ok) return p;
  if (!TAGGED.ok) return bad(fault(op, { kind: "MerkleHashing", cause: TAGGED.error }));
  if (!RFC6962.ok) return bad(fault(op, { kind: "MerkleHashing", cause: RFC6962.error }));
  const hashing = p.value === "tagged" ? TAGGED.value : RFC6962.value;
  const proof = from(op, "Merkle", merkle.ConsistencyProof.decode(hashing, proofV));
  if (!proof.ok) return proof;
  if (proof.value.oldSize !== oldHead.value.size || proof.value.newSize !== newHead.value.size) return good(FALSE);
  return merkleVerdict(op, merkle.verifyConsistency(hashing, oldHead.value.root, newHead.value.root, proof.value));
};

const INT32_MIN = -(2n ** 31n);
const INT32_MAX = 2n ** 31n - 1n;

/** `{"fixed": n}` or `{"variable": max}`: anything else, or a bound out of range, is `Domain`; not a map is `Type`. */
function mode(op: CryptoOp, v: Value): Out<trie.KeyMode> {
  if (v.kind !== "map") return bad(expectedKind(op, KINDS.map, v, { kind: "Mode" }));
  const [only] = v.size === 1 ? v.entries() : [];
  const n = only?.[1];
  if (only === undefined || n?.kind !== "int" || n.value < INT32_MIN || n.value > INT32_MAX) return bad(domain(op, { kind: "TrieModeShape" }));
  const made = only[0] === "fixed" ? trie.KeyMode.fixed(Number(n.value)) : only[0] === "variable" ? trie.KeyMode.variable(Number(n.value)) : undefined;
  if (made === undefined) return bad(domain(op, { kind: "TrieModeShape" }));
  if (made.ok) return made;
  // the trie refuses a width outside its range (InvalidKey's FixedWidth or VariableWidth); a number argument's
  // JavaScript type it never refuses, and would be an evaluator's fault
  return bad(made.error.kind === "InvalidKey" ? domain(op, { kind: "TrieMode", reason: made.error.reason }) : fault(op, { kind: "KeyMode", cause: made.error }));
}

/** A key: bytes (`Type`) of a length the mode admits (`Crypto`, caused by the trie's `InvalidKey`). */
function key(op: CryptoOp, m: trie.KeyMode, v: Value): Out<Uint8Array> {
  if (v.kind !== "bytes") return bad(expectedKind(op, KINDS.bytes, v, { kind: "Key" }));
  const b = bytesView(v);
  const checked = from(op, "Trie", m.checkKey(b));
  return checked.ok ? good(b) : checked;
}

/** A trie verdict: a proof of another root is false (the package's own mapping); any other refusal is an error. */
function trieVerdict(op: CryptoOp, r: { readonly ok: true; readonly value: boolean } | { readonly ok: false; readonly error: ErrorOf<"Trie"> | TypeMismatch }): Out {
  return r.ok ? good(bool(r.value)) : bad(refused(op, "Trie", r.error));
}

/** `trie_verify [mode, root, key, value, proof]`: the mode, the root, the key, the claim's weight, then the proof (cheap checks first). */
const trieVerify: CryptoHandler = (args) => {
  const op = "trie_verify";
  const [md, rootV, keyV, claimed, proofV] = args;
  if (args.length !== 5 || md === undefined || rootV === undefined || keyV === undefined || claimed === undefined || proofV === undefined) {
    return bad(arity(op, exactly(5), args.length));
  }
  const m = mode(op, md);
  if (!m.ok) return m;
  const root = digest(op, { kind: "Root" }, rootV);
  if (!root.ok) return root;
  const k = key(op, m.value, keyV);
  if (!k.ok) return k;
  const absent = claimed.kind === "null";
  if (!claims(absent ? [] : [claimed])) return bad(trieTooLarge(op));
  if (!TRIE_HASHING.ok) return bad(fault(op, { kind: "TrieHashing", cause: TRIE_HASHING.error }));
  return trieVerdict(op, trie.trieVerify(TRIE_HASHING.value, m.value, root.value, k.value, absent ? null : claimed, proofV));
};


/** Claimed entries: `[key, value]` pairs with a value, in order, each key valid for the mode; then their weight. */
function entries(op: CryptoOp, m: trie.KeyMode, v: Value): Out<readonly trie.ClaimedEntry[]> {
  if (v.kind !== "array") return bad(expectedKind(op, KINDS.array, v, { kind: "Entries" }));
  const read: (readonly [Uint8Array, Value])[] = [];
  for (const e of v.items) {
    const [k, x] = e.kind === "array" && e.items.length === 2 ? e.items : [];
    if (k === undefined || x === undefined || x.kind === "null") return bad(typeError(op, { kind: "Entry" }));
    const kb = key(op, m, k);
    if (!kb.ok) return kb;
    read.push([kb.value, x]);
  }
  return claims(read.map(([, x]) => x)) ? good(read) : bad(trieTooLarge(op));
}

/** Bytes named `what` for a query bound: another kind is `Type`. */
const query = (op: CryptoOp, role: Role, v: Value): Out<Uint8Array> => (v.kind === "bytes" ? good(bytesView(v)) : bad(expectedKind(op, KINDS.bytes, v, role)));

/** `trie_prefix_verify [mode, root, prefix, entries, proof]`: the mode, the root, the prefix, the entries, then the proof (cheap checks first). */
const triePrefixVerify: CryptoHandler = (args) => {
  const op = "trie_prefix_verify";
  const [md, rootV, prefixV, es, proofV] = args;
  if (args.length !== 5 || md === undefined || rootV === undefined || prefixV === undefined || es === undefined || proofV === undefined) {
    return bad(arity(op, exactly(5), args.length));
  }
  const m = mode(op, md);
  if (!m.ok) return m;
  const root = digest(op, { kind: "Root" }, rootV);
  if (!root.ok) return root;
  const prefix = query(op, { kind: "Prefix" }, prefixV);
  if (!prefix.ok) return prefix;
  const claimed = entries(op, m.value, es);
  if (!claimed.ok) return claimed;
  if (!TRIE_HASHING.ok) return bad(fault(op, { kind: "TrieHashing", cause: TRIE_HASHING.error }));
  return trieVerdict(op, trie.triePrefixVerify(TRIE_HASHING.value, m.value, root.value, prefix.value, claimed.value, proofV));
};

/** `trie_range_verify [mode, root, from, until, entries, proof]` (`until` null is unbounded): checked as `trie_prefix_verify`. */
const trieRangeVerify: CryptoHandler = (args) => {
  const op = "trie_range_verify";
  const [md, rootV, fromV, untilV, es, proofV] = args;
  if (args.length !== 6 || md === undefined || rootV === undefined || fromV === undefined || untilV === undefined || es === undefined || proofV === undefined) {
    return bad(arity(op, exactly(6), args.length));
  }
  const m = mode(op, md);
  if (!m.ok) return m;
  const root = digest(op, { kind: "Root" }, rootV);
  if (!root.ok) return root;
  const lo = query(op, { kind: "From" }, fromV);
  if (!lo.ok) return lo;
  // until takes null too (unbounded), so a refusal names both
  const hi: Out<Uint8Array | null> =
    untilV.kind === "null" ? good(null) : untilV.kind === "bytes" ? good(bytesView(untilV)) : bad(expectedKind(op, KINDS.bytesOrNull, untilV, { kind: "Until" }));
  if (!hi.ok) return hi;
  const claimed = entries(op, m.value, es);
  if (!claimed.ok) return claimed;
  if (!TRIE_HASHING.ok) return bad(fault(op, { kind: "TrieHashing", cause: TRIE_HASHING.error }));
  return trieVerdict(op, trie.trieRangeVerify(TRIE_HASHING.value, m.value, root.value, lo.value, hi.value, claimed.value, proofV));
};

// ------------------------------------------------------------------ the table

/** The cryptographic operations, one handler each. */
export const CRYPTO: Readonly<Record<CryptoOp, CryptoHandler>> = Object.freeze({
  ed25519_verify: signature("ed25519_verify", ed25519.verifyBytes),
  ed25519_verify_strict: signature("ed25519_verify_strict", ed25519.verifyStrictBytes),
  secp256k1_verify: signature("secp256k1_verify", secp256k1Ecdsa.verifyBytes),
  bip340_verify: signature("bip340_verify", bip340.verifyBytes),
  ecrecover: ecrecoverOp,
  bls_verify: signature("bls_verify", blsPop.verifyBytes),
  bls_aggregate_verify: blsAggregate,
  poseidon: poseidonOp,
  pmt_verify: pmtVerify,
  groth16_verify: groth16Verify,
  ecvrf_verify: ecvrfVerify,
  bn254_add: bn254Add,
  bn254_mul: bn254Mul,
  bn254_pairing: bn254Pairing,
  schnorr_verify: schnorrVerify,
  sigma_verify: sigmaVerify,
  merkle_verify: merkleVerify,
  merkle_consistency_verify: merkleConsistencyVerify,
  trie_verify: trieVerify,
  trie_prefix_verify: triePrefixVerify,
  trie_range_verify: trieRangeVerify,
});
