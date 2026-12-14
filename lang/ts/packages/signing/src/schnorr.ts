/**
 * BIP-340 and dilf4s tagged Schnorr over secp256k1 (`signing.md` 1.4). BIP-340 here is dilf4s's profile, a message of
 * exactly 32 bytes (BIP-340 itself allows any length). The two schemes share key encodings, and the types keep them
 * apart. Tagged verification of `m` is exactly BIP-340 verification of `taggedHash(m)`, so BIP-340 accepts a tagged
 * signature of `m` as a signature of that digest (`signing_v3.json`: `tagged-signature-of-tagged-digest`; the other
 * cross-scheme rows, `tagged-signature`, `bip340-signature` and `bip340-signature-of-digest`, are refused).
 */
import { err, ok, type Err, type Result, type Thrown, type TypeMismatch } from "@kd5ujc/dilf4s-core";
import { argumentType, attempt, bytesLength, keepThrown, mint, ownCopy } from "@kd5ujc/dilf4s-core/internal";
import { schnorr, secp256k1 } from "@noble/curves/secp256k1.js";

import {
  invalidKey,
  lengthError,
  signatureSubject,
  signingKeySubject,
  verifyingKeySubject,
  type InvalidEncoding,
  type SignerFailure,
} from "./errors.js";
import { ownSigningKey, type Signature, type SigningKey } from "./keys.js";
import { beToBig, bigToBE, concat, copy } from "./internal/bytes.js";
import { freshBytes, messageOf, type RandomnessSource } from "./internal/check.js";
import { INTERNAL, type Internal } from "./internal/token.js";
import { literalTaggedHash, TAGS } from "./internal/tags.js";
import {
  checkedPublicKey,
  checkedVerify,
  encodingOf,
  encodingsOf,
  seedIsKey,
  signatureOf,
  signingKeyOf,
  sized,
  verifiedMessage,
  verifyBytesWith,
  verifyingKeyOf,
  type CryptoRefusal,
  type MessageReader,
  type RawMessages,
  type SchemeCodec,
  type SeedDerivation,
  type Verifier,
} from "./scheme.js";

const MESSAGE32 = mint();
let message32Of!: (x: unknown) => Uint8Array | undefined;

/**
 * Exactly 32 bytes: the message type of dilf4s's BIP-340 profile (BIP-340 itself allows any length), so no other length
 * is ever hashed or padded.
 */
export class Message32 {
  readonly #bytes: Uint8Array;
  private constructor(token: Internal, bytes: Uint8Array) {
    this.#bytes = token === INTERNAL ? bytes : new Uint8Array(0);
    if (token === INTERNAL) MESSAGE32.stamp(this);
    Object.freeze(this);
  }

  static {
    message32Of = (x) => (MESSAGE32.has(x) ? (x as Message32).#bytes : undefined);
  }

  /**
   * Exactly 32 bytes, measured by their internal length (`InvalidEncoding` otherwise) and copied from their own memory;
   * what is not a `Uint8Array` is a `TypeMismatch`.
   */
  static of(bytes: Uint8Array): Result<Message32, CryptoRefusal> {
    const b = sized({ kind: "Bip340Message" }, 32, bytes);
    return b.ok ? ok(new Message32(INTERNAL, b.value)) : b;
  }

  get bytes(): Uint8Array {
    return copy(this.#bytes);
  }
}
Object.freeze(Message32);
Object.freeze(Message32.prototype);

/** A message that is not a `Message32`: argument 1 of every call that reads one. */
const NOT_A_MESSAGE32 = argumentType("message32", 1);

/**
 * A `Message32` made by `Message32.of` (a private-brand check: an object with `bytes` is not one), read as its own
 * bytes, which no caller can change: nothing allocated, for a verification or a signature.
 */
const message32s: SignedMessages = Object.freeze({
  read: (m: unknown) => message32Of(m),
  is: (m: unknown) => message32Of(m) !== undefined,
  refusal: NOT_A_MESSAGE32,
});

/**
 * A raw BIP-340 message for `verifyBytes`: bytes, as any scheme's raw message is read, then exactly 32 of them, measured
 * between the key's width and the signature's (`conformance.md` section 5).
 */
const rawMessage32s: RawMessages = Object.freeze({
  ...verifiedMessage,
  encoding: encodingOf(Object.freeze({ kind: "Bip340Message" } as const), 32),
});

/**
 * How a signer reads its message: `is` checks its type in O(1), nothing read or copied, so the other arguments are
 * checked before `read` takes the one snapshot signing reads.
 */
interface SignedMessages extends MessageReader<Uint8Array> {
  readonly is: (m: unknown) => boolean;
}

/** A message to sign, copied once (see `messageOf`): the one snapshot signing reads. */
const signedMessages: SignedMessages = Object.freeze({ read: messageOf, is: (m: unknown) => bytesLength(m) !== undefined, refusal: argumentType("bytes", 1) });

type SchnorrName = "BIP-340" | "secp256k1-tagged-Schnorr";
const N = secp256k1.Point.Fn.ORDER;

function schnorrCodec<S extends SchnorrName>(name: S): SchemeCodec<S> {
  return {
    name,
    signingKey: (bytes) => {
      const b = sized(signingKeySubject(name), 32, bytes);
      if (!b.ok) return b;
      const d = beToBig(b.value);
      return d >= 1n && d < N ? ok(signingKeyOf(name, b.value)) : err(invalidKey({ kind: "ScalarRange", scheme: name }));
    },
    // a 32-byte x-only key that lifts to a curve point (even y); the decoder's throw is the refusal's kept cause
    verifyingKey: (bytes) => {
      const b = sized(verifyingKeySubject(name), 32, bytes);
      if (!b.ok) return b;
      const lifted = concat(Uint8Array.of(0x02), b.value);
      const point = attempt("secp256k1PointFromBytes", () => secp256k1.Point.fromBytes(lifted));
      return point.ok ? ok(verifyingKeyOf(name, b.value)) : err(keepThrown(invalidKey({ kind: "NotAPoint", scheme: name }), point.error));
    },
    signature: (bytes) => {
      const b = sized(signatureSubject(name), 64, bytes);
      return b.ok ? ok(signatureOf(name, b.value)) : b;
    },
    publicKey: checkedPublicKey(name, (sk) => schnorr.getPublicKey(sk)),
  };
}

/** Auxiliary randomness that is not bytes: argument 2 of `sign`. */
const NOT_AUX_BYTES: Err<TypeMismatch> = Object.freeze(err(argumentType("bytes", 2)));

/** Why a Schnorr signature was refused: an argument's type, the randomness's width, or the signer's own failure. */
export type SchnorrSignRefusal = TypeMismatch | InvalidEncoding | SignerFailure;

/**
 * The caller's 32 bytes of auxiliary randomness, measured by their internal length and copied from their own memory
 * (the copy itself, no wrapper around it), or the refusal: `TypeMismatch` for what is not bytes, `InvalidEncoding` for
 * another length.
 */
function auxOf(aux: unknown): Uint8Array | Err<TypeMismatch | InvalidEncoding> {
  const own = ownCopy(aux, 32);
  if (own === undefined) return NOT_AUX_BYTES;
  const got = typeof own === "number" ? own : own.length;
  return typeof own !== "number" && got === 32 ? own : err(lengthError({ kind: "Bip340AuxiliaryRandomness" }, 32, got));
}

/**
 * Fresh auxiliary randomness from the host: nothing of the caller's to check, and a host with none refused as the
 * auxiliary randomness `sign` takes (argument 2), what was thrown kept.
 */
const freshAux = (): Uint8Array | Err<TypeMismatch> => freshBytes(32, 2);

const verifyRaw = (key: Uint8Array, message32: Uint8Array, signature: Uint8Array): boolean =>
  signature.length === 64 && key.length === 32 && schnorr.verify(signature, message32, key);

/** The shared refusal of a key that is not the scheme's `SigningKey` (argument 0), frozen. */
const NOT_A_KEY: Err<TypeMismatch> = Object.freeze(err(argumentType("signingKey", 0)));

/**
 * A signature by `key` over the 32 bytes `digest` derives from the caller's message, with auxiliary randomness `aux`
 * reads from `auxIn`. Each argument is checked in turn: the key must be the scheme's (its own bytes read), the message
 * of its type (nothing read), then the caller's randomness, if `source` is it; only then is the message read by
 * `messages` and its 32 bytes derived, the signer's own (a hash, or a `Message32`'s own bytes), and only after that is
 * the host's generator asked, if `source` is it. Every function here is the module's own, made once: a passing check
 * allocates the message's copy and the randomness's (for a tagged message, a BIP-340 `Message32` is read in place),
 * and no wrapper or closure.
 */
function signWith<S extends SchnorrName, E>(
  name: S,
  key: unknown,
  message: unknown,
  messages: SignedMessages,
  digest: (m: Uint8Array) => Uint8Array,
  auxIn: unknown,
  aux: (x: unknown) => Uint8Array | Err<E>,
  source: RandomnessSource,
): Result<Signature<S>, TypeMismatch | SignerFailure | E> {
  const k = ownSigningKey(key, name);
  if (k === undefined) return NOT_A_KEY;
  if (!messages.is(message)) return err(messages.refusal);
  const given = source === "Given" ? aux(auxIn) : undefined;
  if (given !== undefined && !(given instanceof Uint8Array)) return given;
  const m = messages.read(message);
  if (m === undefined) return err(messages.refusal);
  const m32 = digest(m);
  const a = given ?? aux(auxIn);
  if (!(a instanceof Uint8Array)) return a;
  const signed = attempt("secp256k1SignSchnorr", () => schnorr.sign(m32, k, a));
  return signed.ok ? ok(signatureOf(name, signed.value)) : signRefusal(k, m32, a, signed.error);
}

/** BIP-340's `k' = int(hash/nonce(t || bytes(P) || m)) mod n` for a valid secret key. Exported for its tests. */
export function bip340Nonce(key: Uint8Array, message32: Uint8Array, aux: Uint8Array): bigint {
  const { Fn, BASE } = schnorr.Point;
  const d0 = Fn.fromBytes(key);
  const p = BASE.multiply(d0).toAffine();
  const d = p.y % 2n === 0n ? d0 : Fn.neg(d0);
  const t = bigToBE(d ^ beToBig(schnorr.utils.taggedHash("BIP0340/aux", aux)), 32);
  return Fn.create(beToBig(schnorr.utils.taggedHash("BIP0340/nonce", t, bigToBE(p.x, 32), message32)));
}

/**
 * Why noble's signer refused a checked key, message and randomness, `thrown` being what it threw, kept as the cause
 * either way (as the refusal's `cause`, and beside it for core's `thrownCause`): BIP-340's "fail if k' = 0" when `k'`
 * is confirmed zero (no input is known to reach it: probability about 2^-256); otherwise the signer's own failure (it
 * also refuses a signature it made whose `s` is 0, which BIP-340 accepts). The confirmation is itself attempted, and
 * only decides between the two: if it throws, `k'` is not confirmed zero and the signer's failure stands, its cause the
 * signer's throw and its `confirmation` what the confirmation threw. Exported for its tests.
 */
export function signRefusal(key: Uint8Array, message32: Uint8Array, aux: Uint8Array, thrown: Thrown<"secp256k1SignSchnorr">): Err<SignerFailure> {
  const nonce = attempt("secp256k1Bip340Nonce", () => bip340Nonce(key, message32, aux));
  const failure: SignerFailure = !nonce.ok
    ? { kind: "BackendFailure", operation: "secp256k1SignSchnorr", cause: thrown, confirmation: nonce.error }
    : nonce.value === 0n
      ? { kind: "InvalidKey", reason: { kind: "ZeroNonce" }, cause: thrown }
      : { kind: "BackendFailure", operation: "secp256k1SignSchnorr", cause: thrown };
  return err(keepThrown(failure, thrown));
}

export interface Bip340Scheme extends SchemeCodec<"BIP-340">, Verifier<"BIP-340", Message32>, SeedDerivation<"BIP-340"> {
  /** With caller-supplied 32-byte auxiliary randomness (known answers, external RNGs). */
  readonly sign: (key: SigningKey<"BIP-340">, message: Message32, aux: Uint8Array) => Result<Signature<"BIP-340">, SchnorrSignRefusal>;
  /** With fresh auxiliary randomness from the host (`@noble/hashes` `randomBytes`); a host with none is the `TypeMismatch` of the randomness `sign` takes (argument 2), what was thrown kept (core's `thrownCause`). */
  readonly signRandom: (key: SigningKey<"BIP-340">, message: Message32) => Result<Signature<"BIP-340">, TypeMismatch | SignerFailure>;
}

const bip340Codec = schnorrCodec("BIP-340");
const BIP340 = encodingsOf("BIP-340", 32, 64);
const own = (m: Uint8Array): Uint8Array => m;

export const bip340: Bip340Scheme = Object.freeze({
  ...bip340Codec,
  ...seedIsKey(bip340Codec),
  sign: (key: SigningKey<"BIP-340">, message: Message32, aux: Uint8Array) => signWith("BIP-340", key, message, message32s, own, aux, auxOf, "Given"),
  signRandom: (key: SigningKey<"BIP-340">, message: Message32) => signWith("BIP-340", key, message, message32s, own, undefined, freshAux, "Host"),
  encodings: BIP340,
  verify: checkedVerify("BIP-340", message32s, verifyRaw),
  verifyBytes: verifyBytesWith(bip340Codec, BIP340, rawMessage32s, verifyRaw),
});

/** The dilf4s scheme signs `taggedHash_SHA256("dilf4s/sig/bip340/v1", message)` with BIP-340. */
const digestOf = literalTaggedHash("SHA-256", TAGS.schnorr);

export interface TaggedSchnorrScheme
  extends SchemeCodec<"secp256k1-tagged-Schnorr">,
    Verifier<"secp256k1-tagged-Schnorr">,
    SeedDerivation<"secp256k1-tagged-Schnorr"> {
  /** With caller-supplied 32-byte auxiliary randomness; arguments of the wrong type are a `TypeMismatch`. */
  readonly sign: (key: SigningKey<"secp256k1-tagged-Schnorr">, message: Uint8Array, aux: Uint8Array) => Result<Signature<"secp256k1-tagged-Schnorr">, SchnorrSignRefusal>;
  /** With fresh auxiliary randomness from the host (`@noble/hashes` `randomBytes`); a host with none is the `TypeMismatch` of the randomness `sign` takes (argument 2), what was thrown kept (core's `thrownCause`). */
  readonly signRandom: (key: SigningKey<"secp256k1-tagged-Schnorr">, message: Uint8Array) => Result<Signature<"secp256k1-tagged-Schnorr">, TypeMismatch | SignerFailure>;
}

const taggedCodec = schnorrCodec("secp256k1-tagged-Schnorr");
const TAGGED = encodingsOf("secp256k1-tagged-Schnorr", 32, 64);
const taggedVerify = (key: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean => verifyRaw(key, digestOf(message), signature);

export const taggedSchnorr: TaggedSchnorrScheme = Object.freeze({
  ...taggedCodec,
  ...seedIsKey(taggedCodec),
  sign: (key: SigningKey<"secp256k1-tagged-Schnorr">, message: Uint8Array, aux: Uint8Array) =>
    signWith("secp256k1-tagged-Schnorr", key, message, signedMessages, digestOf, aux, auxOf, "Given"),
  signRandom: (key: SigningKey<"secp256k1-tagged-Schnorr">, message: Uint8Array) =>
    signWith("secp256k1-tagged-Schnorr", key, message, signedMessages, digestOf, undefined, freshAux, "Host"),
  encodings: TAGGED,
  verify: checkedVerify("secp256k1-tagged-Schnorr", verifiedMessage, taggedVerify),
  verifyBytes: verifyBytesWith(taggedCodec, TAGGED, verifiedMessage, taggedVerify),
});
