/**
 * ECVRF over edwards25519 with SHA-512 (`vrf.md`): RFC 9381 TAI and ELL2, and draft-03 Elligator2 as the Cardano fork
 * of libsodium implements it. The suites are distinct types, and none accepts another's proofs.
 */
import { err, ok, type models, type Result, type Thrown, type TypeMismatch } from "@kd5ujc/dilf4s-core";
import { argumentType, attempt, bytesLength, keepThrown, mint, ownCopy } from "@kd5ujc/dilf4s-core/internal";
import { ed25519_hasher } from "@noble/curves/ed25519.js";
import { utf8ToBytes } from "@noble/hashes/utils.js";

import type { VrfError } from "./errors.js";
import { SigningKey, signingKeyBytes, VerifyingKey, verifyingKeyBytes, type KeyPair } from "./keys.js";
import { messageOf } from "./internal/check.js";
import { bigToLE, concat, copy, equal, hex, leToBig, mod, powMod } from "./internal/bytes.js";
import {
  decodeDraft03,
  decodeStrict,
  expandSeed,
  hashToScalar,
  isSmallOrder,
  keepingFault,
  L,
  mulBase,
  mulPublic,
  mulSecret,
  P,
  Point,
  pointOf,
  sha512Parts,
  type EdDecodeFault,
  type EdPoint,
} from "./internal/edwards.js";
import { INTERNAL } from "./internal/token.js";

export type VrfSuiteName = "ECVRF-EDWARDS25519-SHA512-TAI" | "ECVRF-EDWARDS25519-SHA512-ELL2" | "ECVRF-ED25519-SHA512-Elligator2 (draft-03)";

/** A VRF refusal, or an argument of the wrong type. */
export type VrfRefusal = VrfError | TypeMismatch;

const PROOF = mint();
let proofBytesOf!: (x: unknown) => Uint8Array | undefined;

/** An 80-byte proof `Gamma (32) || c (16) || s (32)`; its fields are checked only by verification. */
export class VrfProof<S extends VrfSuiteName> {
  readonly #bytes: Uint8Array;
  constructor(
    token: typeof INTERNAL,
    readonly suite: S,
    bytes: Uint8Array,
  ) {
    // without the token, nothing of the caller's is read or kept
    if (token !== INTERNAL) this.suite = "" as S;
    this.#bytes = token === INTERNAL ? copy(bytes) : new Uint8Array(0);
    if (token === INTERNAL) PROOF.stamp(this);
    Object.freeze(this);
  }

  static {
    proofBytesOf = (x) => (PROOF.has(x) ? (x as VrfProof<VrfSuiteName>).#bytes : undefined);
  }

  get bytes(): Uint8Array {
    return copy(this.#bytes);
  }

  toString(): string {
    return `VrfProof(${this.suite}, ${hex(this.#bytes)})`;
  }
}
Object.freeze(VrfProof);
Object.freeze(VrfProof.prototype);

/** The 64-byte output `beta`: only ever produced by proving or by a successful verification. */
export class VrfOutput<S extends VrfSuiteName> {
  readonly #bytes: Uint8Array;
  constructor(
    token: typeof INTERNAL,
    readonly suite: S,
    bytes: Uint8Array,
  ) {
    // without the token, nothing of the caller's is read or kept
    if (token !== INTERNAL) this.suite = "" as S;
    this.#bytes = token === INTERNAL ? copy(bytes) : new Uint8Array(0);
    Object.freeze(this);
  }

  get bytes(): Uint8Array {
    return copy(this.#bytes);
  }

  toString(): string {
    return `VrfOutput(${this.suite}, ${hex(this.#bytes)})`;
  }
}
Object.freeze(VrfOutput);
Object.freeze(VrfOutput.prototype);

/** Proving and verification for one suite. */
export interface Vrf<S extends VrfSuiteName> {
  readonly name: S;
  /** 32 bytes (a seed) for the RFC 9381 suites; 64 bytes `seed || pk` for draft-03, whose `pk` must be the seed's. */
  readonly signingKey: (bytes: Uint8Array) => Result<SigningKey<S>, VrfRefusal>;
  /** A key that decodes under the suite's rule and is not of small order. */
  readonly verifyingKey: (bytes: Uint8Array) => Result<VerifyingKey<S>, VrfRefusal>;
  /** 80 bytes. */
  readonly proof: (bytes: Uint8Array) => Result<VrfProof<S>, VrfRefusal>;
  /** The verifying key of a signing key; one that is not this suite's `SigningKey` is a `TypeMismatch`. */
  readonly publicKey: (key: SigningKey<S>) => Result<VerifyingKey<S>, TypeMismatch>;
  /**
   * A key that is not this suite's, or an `alpha` that is not bytes (read once), is a `TypeMismatch`; a nonce of zero,
   * whose proof would give the secret scalar away, is `ZeroNonce` (no input is known to reach it).
   */
  readonly prove: (key: SigningKey<S>, alpha: Uint8Array) => Result<{ readonly proof: VrfProof<S>; readonly output: VrfOutput<S> }, VrfRefusal>;
  /** A key or proof that is not this suite's, or an `alpha` that is not bytes, is a `TypeMismatch`, never an output. */
  readonly verify: (key: VerifyingKey<S>, alpha: Uint8Array, proof: VrfProof<S>) => Result<VrfOutput<S>, VrfRefusal>;
  /**
   * Over raw encodings: a wrong length is `Malformed` (the proof's is checked first), anything else a typed rejection;
   * an argument that is not bytes is a `TypeMismatch`.
   */
  readonly verifyBytes: (key: Uint8Array, alpha: Uint8Array, proof: Uint8Array) => Result<VrfOutput<S>, VrfRefusal>;
  /** A key pair from a 32-byte seed (draft-03 keys become `seed || pk`). */
  readonly fromSeed: (seed: Uint8Array) => Result<KeyPair<S>, VrfRefusal>;
}

type VrfSubject = models.cryptoErrors.VrfSubject;
type VrfHashToCurveReason = models.cryptoErrors.VrfHashToCurveReason;

/**
 * The caller's bytes, measured by their internal length and copied once if it is `expected`; else `Malformed`. Every
 * call reading bytes through this takes them first: what is not bytes is a `TypeMismatch` of argument 0.
 */
function vrfSized(subject: VrfSubject, expected: number, bytes: unknown): Result<Uint8Array, VrfRefusal> {
  const own = ownCopy(bytes, expected);
  if (own === undefined) return err(argumentType("bytes", 0));
  const got = typeof own === "number" ? own : own.length;
  return typeof own !== "number" && got === expected ? ok(own) : err(malformed(subject, expected, got));
}

/** `Malformed`: `subject` is `actual` bytes where the suite's is `expected`. */
const malformed = (subject: VrfSubject, expected: number, actual: number): VrfError => ({ kind: "Malformed", subject, expected, actual: BigInt(actual) });

/**
 * Why a hash to the curve found no point: its candidates ran out (TAI's counters, or bytes no uniform representative
 * maps), or a foreign call threw (noble's hasher, or its decoder on Elligator 2's output), what it threw kept. Neither
 * throw is known to happen: Elligator 2 maps every representative to a point.
 */
export type NoPoint = { readonly kind: "Exhausted" } | EdDecodeFault | { readonly kind: "Threw"; readonly thrown: Thrown<"ed25519EncodeToCurve"> };

const EXHAUSTED: Result<never, NoPoint> = Object.freeze(err(Object.freeze({ kind: "Exhausted" as const })));
const NOT_UNIFORM = EXHAUSTED;

/** `HashToCurveFailed` for the suite's reason, keeping what a foreign call threw when one did. */
function noPointRefusal(reason: VrfHashToCurveReason, fault: NoPoint): VrfError {
  const refusal: VrfError = { kind: "HashToCurveFailed", reason };
  switch (fault.kind) {
    case "Exhausted":
      return refusal;
    case "NotAPoint":
    case "NonCanonical":
      return keepingFault(refusal, fault);
    case "Threw":
      return keepThrown(refusal, fault.thrown);
  }
}

// ------------------------------------------------------------------ field arithmetic for draft-03 Elligator 2 (public data only)

const J = 486662n;
const fmod = (a: bigint): bigint => mod(a, P);
/** `a^-1`, and `0` for `0` (RFC 9380 inv0). */
const inv0 = (a: bigint): bigint => powMod(a, P - 2n, P);

/**
 * libsodium's `ge25519_from_uniform` (Cardano draft-03): bit 255 selects the sign of `x`, the rest is the Elligator 2
 * representative; the point is mapped through `y = (u - 1)/(u + 1)` and the cofactor cleared.
 */
export function fromUniformDraft03(r32: Uint8Array): Result<EdPoint, NoPoint> {
  if (r32.length !== 32) return NOT_UNIFORM;
  const sign = ((r32[31] ?? 0) & 0x80) >> 7;
  const cleared = Uint8Array.from(r32);
  cleared[31] = (cleared[31] ?? 0) & 0x7f;
  const r = fmod(leToBig(cleared));
  const u0 = fmod(-J * inv0(1n + 2n * r * r));
  const w = (u: bigint): bigint => fmod(u * (u * u + J * u + 1n));
  const u = powMod(w(u0), (P - 1n) / 2n, P) === P - 1n ? fmod(-u0 - J) : u0;
  const y = fmod(u + 1n) === 0n || w(u) === 0n ? 1n : fmod((u - 1n) * inv0(u + 1n));
  const enc = bigToLE(y, 32);
  enc[31] = (enc[31] ?? 0) | (sign << 7);
  const pt = decodeDraft03(enc);
  return pt.ok ? ok(pt.value.clearCofactor()) : err(pt.error);
}

/** Cardano draft-03 hash-to-curve: `SHA-512(04 || 01 || PK || alpha)[0:32]` with bit 255 cleared. */
export function hashToCurveDraft03(pk: Uint8Array, alpha: Uint8Array): Result<EdPoint, NoPoint> {
  const r = sha512Parts(Uint8Array.of(0x04, 0x01), pk, alpha).slice(0, 32);
  r[31] = (r[31] ?? 0) & 0x7f;
  return fromUniformDraft03(r);
}

/** `encode_to_curve` of RFC 9380 suite `edwards25519_XMD:SHA-512_ELL2_NU_`, with noble's hasher. */
export function encodeToCurveEll2(msg: Uint8Array, dst: Uint8Array): Result<EdPoint, NoPoint> {
  const pt = attempt("ed25519EncodeToCurve", () => ed25519_hasher.encodeToCurve(msg, { DST: dst }));
  return pt.ok ? pt : err({ kind: "Threw", thrown: pt.error });
}

// ------------------------------------------------------------------ suite profiles

interface Profile<S extends VrfSuiteName> {
  readonly name: S;
  readonly suite: number;
  readonly skLength: number;
  readonly decode: (b: Uint8Array) => Result<EdPoint, EdDecodeFault>;
  readonly hashToCurve: (pk: Uint8Array, alpha: Uint8Array) => Result<EdPoint, NoPoint>;
  /** Why `hashToCurve` found no point: its counters, or Elligator 2. */
  readonly noPoint: VrfHashToCurveReason;
  readonly challenge: (pk: Uint8Array, h: Uint8Array, gamma: Uint8Array, u: Uint8Array, v: Uint8Array) => Uint8Array;
  /** `U = s B - c Y` and `V = s H - c Gamma`, as the suite's reference evaluates them (`p` is `Y` or `Gamma`). */
  readonly equation: (p: EdPoint, q: EdPoint, c: bigint, s: bigint) => EdPoint;
  readonly outputSuffix: Uint8Array;
}

/** RFC 9381: strict decoding, `Y` in the challenge, trailing zero octets, the literal `s B - c Y`. */
function rfc9381<S extends VrfSuiteName>(name: S, suite: number, hashToCurve: Profile<S>["hashToCurve"], noPoint: VrfHashToCurveReason): Profile<S> {
  return Object.freeze<Profile<S>>({
    name,
    suite,
    skLength: 32,
    decode: decodeStrict,
    hashToCurve,
    noPoint,
    challenge: (pk, h, gamma, u, v) => sha512Parts(Uint8Array.of(suite, 0x02), pk, h, gamma, u, v, Uint8Array.of(0)).slice(0, 16),
    equation: (p, q, c, s) => mulPublic(q, s).subtract(mulPublic(p, c)),
    outputSuffix: Uint8Array.of(0),
  });
}

const TAI = rfc9381("ECVRF-EDWARDS25519-SHA512-TAI", 0x03, (pk, alpha) => {
  // the first counter whose hash strictly decodes; that point times the cofactor
  // a candidate that is no point is the answer "try the next counter": what the decoder threw for it is not kept
  for (let ctr = 0; ctr < 256; ctr++) {
    const pt = pointOf(decodeStrict(sha512Parts(Uint8Array.of(0x03, 0x01), pk, alpha, Uint8Array.of(ctr, 0x00)).slice(0, 32)));
    if (pt !== undefined) return ok(pt.clearCofactor());
  }
  return EXHAUSTED;
}, "countersExhausted");

const ELL2_DST = concat(utf8ToBytes("ECVRF_edwards25519_XMD:SHA-512_ELL2_NU_"), Uint8Array.of(0x04));
const ELL2 = rfc9381("ECVRF-EDWARDS25519-SHA512-ELL2", 0x04, (pk, alpha) => encodeToCurveEll2(concat(pk, alpha), ELL2_DST), "elligator2NoPoint");

/**
 * draft-03 as libsodium: canonical-`y` decoding that admits negative zero, no `Y` in the challenge, no trailing
 * octets, and `U = (-c mod L) Y + s B` (the integer `L - c`, which differs from `s B - c Y` on mixed-order points).
 */
const DRAFT03 = Object.freeze<Profile<"ECVRF-ED25519-SHA512-Elligator2 (draft-03)">>({
  name: "ECVRF-ED25519-SHA512-Elligator2 (draft-03)",
  suite: 0x04,
  skLength: 64,
  decode: decodeDraft03,
  hashToCurve: hashToCurveDraft03,
  noPoint: "elligator2NoPoint",
  challenge: (_pk, h, gamma, u, v) => sha512Parts(Uint8Array.of(0x04, 0x02), h, gamma, u, v).slice(0, 16),
  equation: (p, q, c, s) => mulPublic(p, mod(L - c, L)).add(mulPublic(q, s)),
  outputSuffix: new Uint8Array(0),
});

/** Exposed for the intermediate-step tests (the libsodium helper corpus). */
export const draft03Equation = DRAFT03.equation;
export const draft03Challenge = DRAFT03.challenge;

const publicFromSeed = (seed: Uint8Array): Uint8Array => mulBase(expandSeed(seed).scalar).toBytes();

function vrf<S extends VrfSuiteName>(profile: Profile<S>): Vrf<S> {
  const { name } = profile;
  const seedOf = (sk: Uint8Array): Uint8Array => sk.subarray(0, 32);
  const output = (gamma: EdPoint): VrfOutput<S> =>
    new VrfOutput(INTERNAL, name, sha512Parts(Uint8Array.of(profile.suite, 0x03), gamma.clearCofactor().toBytes(), profile.outputSuffix));

  function decodeKey(bytes: Uint8Array): Result<EdPoint, VrfError> {
    if (bytes.length !== 32) return err(malformed("publicKey", 32, bytes.length));
    const pt = profile.decode(bytes);
    if (!pt.ok) return err(keepingFault<VrfError>({ kind: "InvalidPublicKey" }, pt.error));
    return isSmallOrder(pt.value) ? err({ kind: "SmallOrderPublicKey" }) : pt;
  }

  const signingKey = (given: Uint8Array): Result<SigningKey<S>, VrfRefusal> => {
    const b = vrfSized("signingKey", profile.skLength, given);
    if (!b.ok) return b;
    const bytes = b.value;
    // draft-03 keys are libsodium's `seed || pk`: the stored public key must be the seed's
    return bytes.length === 32 || equal(publicFromSeed(bytes.subarray(0, 32)), bytes.subarray(32))
      ? ok(new SigningKey(INTERNAL, name, bytes))
      : err({ kind: "KeyMismatch" });
  };

  const publicOf = (sk: Uint8Array): VerifyingKey<S> => new VerifyingKey(INTERNAL, name, publicFromSeed(seedOf(sk)));
  const publicKey = (key: SigningKey<S>): Result<VerifyingKey<S>, TypeMismatch> => {
    const k = signingKeyBytes(key, name, 0);
    return k.ok ? ok(publicOf(k.value)) : k;
  };

  /**
   * The check of owned key and proof bytes (this package's, or a caller's snapshot) and of the caller's `alpha`, whose
   * type its caller has checked: alpha, of any length, is copied once (one snapshot: a TAI verification hashes it once
   * per try-and-increment counter, and every try must read one message), and last, after every fixed-size check.
   */
  const verifyRaw = (key: Uint8Array, alpha: unknown, proof: Uint8Array): Result<VrfOutput<S>, VrfRefusal> => {
    if (proof.length !== 80) return err(malformed("proof", 80, proof.length));
    const y = decodeKey(key);
    if (!y.ok) return y;
    const gb = proof.subarray(0, 32);
    const decoded = profile.decode(gb);
    if (!decoded.ok) return err(keepingFault<VrfError>({ kind: "InvalidGamma" }, decoded.error));
    const gamma = decoded.value;
    const cb = proof.subarray(32, 48);
    const c = leToBig(cb);
    const s = leToBig(proof.subarray(48));
    if (s >= L) return err({ kind: "NonCanonicalScalar" });
    const a = messageOf(alpha);
    if (a === undefined) return err(argumentType("bytes", 1));
    const hashed = profile.hashToCurve(y.value.toBytes(), a);
    if (!hashed.ok) return err(noPointRefusal(profile.noPoint, hashed.error));
    const h = hashed.value;
    const u = profile.equation(y.value, Point.BASE, c, s);
    const v = profile.equation(gamma, h, c, s);
    return equal(profile.challenge(key, h.toBytes(), gb, u.toBytes(), v.toBytes()), cb) ? ok(output(gamma)) : err({ kind: "ChallengeMismatch" });
  };

  return Object.freeze({
    name,
    signingKey,
    verifyingKey: (bytes: Uint8Array): Result<VerifyingKey<S>, VrfRefusal> => {
      const b = vrfSized("publicKey", 32, bytes);
      if (!b.ok) return b;
      const k = decodeKey(b.value);
      return k.ok ? ok(new VerifyingKey(INTERNAL, name, b.value)) : k;
    },
    proof: (bytes: Uint8Array): Result<VrfProof<S>, VrfRefusal> => {
      const b = vrfSized("proof", 80, bytes);
      return b.ok ? ok(new VrfProof(INTERNAL, name, b.value)) : b;
    },
    publicKey,
    prove: (key: SigningKey<S>, given: Uint8Array): Result<{ readonly proof: VrfProof<S>; readonly output: VrfOutput<S> }, VrfRefusal> => {
      const secret = signingKeyBytes(key, name, 0);
      if (!secret.ok) return secret;
      // one snapshot of alpha, taken before anything is multiplied (a blinded multiplication may ask the host's
      // generator, caller code) and read by every try (TAI hashes it once per counter)
      const alpha = messageOf(given);
      if (alpha === undefined) return err(argumentType("bytes", 1));
      const { scalar: x, prefix } = expandSeed(seedOf(secret.value));
      const pk = mulBase(x).toBytes();
      const hashed = profile.hashToCurve(pk, alpha);
      if (!hashed.ok) return err(noPointRefusal(profile.noPoint, hashed.error));
      const h = hashed.value;
      const hb = h.toBytes();
      // a nonce of zero gives the secret scalar away (s = c x, c in the proof): refused before anything uses it
      const k = hashToScalar(prefix, hb);
      if (k === 0n) return err({ kind: "ZeroNonce" });
      const gamma = mulSecret(h, x);
      const gb = gamma.toBytes();
      const c = profile.challenge(pk, hb, gb, mulBase(k).toBytes(), mulSecret(h, k).toBytes());
      const s = mod(leToBig(c) * x + k, L);
      return ok({ proof: new VrfProof(INTERNAL, name, concat(gb, c, bigToLE(s, 32))), output: output(gamma) });
    },
    verify: (key: VerifyingKey<S>, alpha: Uint8Array, proof: VrfProof<S>): Result<VrfOutput<S>, VrfRefusal> => {
      const k = verifyingKeyBytes(key, name, 0);
      if (!k.ok) return k;
      const p = proofBytesOf(proof);
      if (p === undefined || (proof as VrfProof<VrfSuiteName>).suite !== name) return err(argumentType("vrfProof", 2));
      // alpha's type in O(1), unread: verifyRaw copies it once, after every fixed-size check
      return bytesLength(alpha) === undefined ? err(argumentType("bytes", 1)) : verifyRaw(k.value, alpha, p);
    },
    verifyBytes: (key: Uint8Array, alpha: Uint8Array, proof: Uint8Array): Result<VrfOutput<S>, VrfRefusal> => {
      // each copied once through core's boundary, the key and proof within their widths (a longer one refused
      // uncopied, as verifyRaw words it), alpha whole but last, in verifyRaw, once every fixed-size check has passed:
      // the key, the proof's Gamma and c, and alpha are each read more than once, and every read is of one snapshot
      const p = ownCopy(proof, 80);
      const k = ownCopy(key, 32);
      // `verifyBytes(key, alpha, proof)`: refused in the order read, as the lengths are checked below; alpha's type in
      // O(1), unread
      if (p === undefined) return err(argumentType("bytes", 2));
      if (k === undefined) return err(argumentType("bytes", 0));
      if (bytesLength(alpha) === undefined) return err(argumentType("bytes", 1));
      // the proof's length first, any length but 80 (shorter or past the bound), then the key's, as verifyRaw orders them
      if (typeof p === "number" || p.length !== 80) return err(malformed("proof", 80, typeof p === "number" ? p : p.length));
      if (typeof k === "number") return err(malformed("publicKey", 32, k));
      return verifyRaw(k, alpha, p);
    },
    fromSeed: (given: Uint8Array): Result<KeyPair<S>, VrfRefusal> => {
      const s = vrfSized("seed", 32, given);
      if (!s.ok) return s;
      const seed = s.value;
      const sk = signingKey(profile.skLength === 32 ? seed : concat(seed, publicFromSeed(seed)));
      if (!sk.ok) return sk;
      const k = signingKeyBytes(sk.value, name, 0);
      return k.ok ? ok({ signing: sk.value, verifying: publicOf(k.value) }) : k;
    },
  });
}

export const ecvrfTai: Vrf<"ECVRF-EDWARDS25519-SHA512-TAI"> = vrf(TAI);
export const ecvrfEll2: Vrf<"ECVRF-EDWARDS25519-SHA512-ELL2"> = vrf(ELL2);
export const ecvrfDraft03: Vrf<"ECVRF-ED25519-SHA512-Elligator2 (draft-03)"> = vrf(DRAFT03);
