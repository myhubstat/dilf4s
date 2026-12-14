/**
 * Ethereum's signer recovery (`ecrecover`, yellow paper Appendix F) over secp256k1: the address whose key made an ECDSA
 * signature over a 32-byte digest (`jlvm.md` section 6). Verification only: every input is public.
 *
 * Stricter than the EVM precompile, as OpenZeppelin's `ECDSA.recover` is: a high-`s` signature (EIP-2) recovers nothing,
 * so a signature cannot be re-encoded into a second valid one. Written on noble's group arithmetic, as the Rust SDK's
 * `ecrecover.rs` is on k256's, so the rules here are this package's own and do not depend on a recovery routine's checks.
 */
import { err, ok, type Result, type Thrown } from "@kd5ujc/dilf4s-core";
import { argumentType, attempt, digestOf, isBytes, keepThrown } from "@kd5ujc/dilf4s-core/internal";
import { secp256k1 } from "@noble/curves/secp256k1.js";

import { invalidEncoding, type CryptoSubject, type EcrecoverError } from "./errors.js";
import { beToBig } from "./internal/bytes.js";
import { sized, type CryptoRefusal } from "./scheme.js";

/** A digest's width. */
export const ECRECOVER_DIGEST_BYTES = 32;
/** A signature's width: `r || s || v`. */
export const ECRECOVER_SIGNATURE_BYTES = 65;
/** An address's width. */
export const ECRECOVER_ADDRESS_BYTES = 20;

const Point = secp256k1.Point;
const Fn = Point.Fn;
const N = Fn.ORDER;
/** `s` above this is high (EIP-2). */
const HALF_N = N >> 1n;

/**
 * A well-formed signature that recovers no key: the answer, not a refusal, made fresh at each call and frozen. When the
 * reason is an `r` that is no point's x-coordinate, what noble's decoder threw is kept beside it (core's `thrownCause`,
 * under `secp256k1PointFromBytes`), so a caller that refuses it (the JLVM's `NoRecoveredKey`) keeps it too.
 */
export interface NoRecoveredKey {
  readonly kind: "NoRecoveredKey";
}

/**
 * The signer's address of `signature` (`r || s || v`, `v` in {27, 28} or {0, 1}) over `digest`.
 *
 * Wrong sizes or another `v` are malformed (`InvalidEncoding`), checked in that order: the digest, then the signature,
 * then `v`. A well-formed signature that recovers no key is {@link NoRecoveredKey}: `r` or `s` zero or not below the
 * order, a high `s`, an `r` that is no point's x-coordinate, or a recovered identity. What is not a `Uint8Array` is a
 * `TypeMismatch`.
 */
export function ecrecover(digest: Uint8Array, signature: Uint8Array): Result<Uint8Array | NoRecoveredKey, CryptoRefusal> {
  // every argument's type before any width (conformance.md section 5): a short digest with a signature that is no bytes
  // is the signature's TypeMismatch, as in every SDK
  if (!isBytes(digest)) return err(argumentType("bytes", 0));
  if (!isBytes(signature)) return err(argumentType("bytes", 1));
  const d = sized({ kind: "EcrecoverDigest" }, ECRECOVER_DIGEST_BYTES, digest);
  if (!d.ok) return err(widthRefusal(d.error, { kind: "EcrecoverDigest" }, (actual) => ({ kind: "DigestLength", actual })));
  const s = sized({ kind: "EcrecoverSignature" }, ECRECOVER_SIGNATURE_BYTES, signature, 1);
  if (!s.ok) return err(widthRefusal(s.error, { kind: "EcrecoverSignature" }, (actual) => ({ kind: "SignatureLength", actual })));
  const v = s.value[ECRECOVER_SIGNATURE_BYTES - 1] ?? 0xff;
  const parity = v === 0 || v === 27 ? 0 : v === 1 || v === 28 ? 1 : undefined;
  if (parity === undefined) return err(recovery({ kind: "EcrecoverSignature" }, { kind: "InvalidRecoveryId", actual: v }));
  const q = recovered(d.value, s.value.subarray(0, 32), s.value.subarray(32, 64), parity);
  if (q.ok) return ok(address(q.value));
  const none: NoRecoveredKey = Object.freeze({ kind: "NoRecoveredKey" });
  return ok(q.error === undefined ? none : keepThrown(none, q.error));
}

/** An ecrecover input refused: `InvalidEncoding` of `subject`, its reason the `EcrecoverError`. */
const recovery = (subject: CryptoSubject, error: EcrecoverError): CryptoRefusal => invalidEncoding(subject, { kind: "Recovery", error });

/**
 * A length refusal as ecrecover reports it: `sized`'s `Width` becomes the input's own length error; a `TypeMismatch`
 * (what is not bytes) is kept.
 */
function widthRefusal(e: CryptoRefusal, subject: CryptoSubject, length: (actual: bigint) => EcrecoverError): CryptoRefusal {
  return e.kind === "InvalidEncoding" && e.reason.kind === "Width" ? recovery(subject, length(e.reason.actual)) : e;
}

/**
 * `Q = r^-1 (s R - e G)`, where `R` has x-coordinate `r` and the given y parity; where no key is recovered, an error of
 * what noble threw when `r` is no x-coordinate, or of `undefined` when no throw led to it.
 */
function recovered(digest: Uint8Array, rBytes: Uint8Array, sBytes: Uint8Array, parity: number): Result<InstanceType<typeof Point>, Thrown<"secp256k1PointFromBytes"> | undefined> {
  const [r, s] = [beToBig(rBytes), beToBig(sBytes)];
  if (r === 0n || r >= N || s === 0n || s > HALF_N) return err(undefined);
  // r < n < p, so its bytes are a field element; it is an x-coordinate when x^3 + 7 is a square (noble throws
  // otherwise): an r that is none recovers no key, and what noble threw is kept beside that answer
  const prefixed = new Uint8Array(33);
  prefixed[0] = 0x02 + parity;
  prefixed.set(rBytes, 1);
  const lifted = attempt("secp256k1PointFromBytes", () => Point.fromBytes(prefixed));
  if (!lifted.ok) return lifted;
  const big = lifted.value;
  const e = Fn.create(beToBig(digest));
  const rInv = Fn.inv(r);
  // both scalars are reduced, so below n, as multiplyUnsafe requires; zero gives the identity
  const q = big.multiplyUnsafe(Fn.mul(s, rInv)).add(Point.BASE.multiplyUnsafe(Fn.neg(Fn.mul(e, rInv))));
  return q.is0() ? err(undefined) : ok(q);
}

/** An Ethereum address: the last 20 bytes of Keccak-256 over the uncompressed key's `x || y`. */
function address(key: InstanceType<typeof Point>): Uint8Array {
  const encoded = key.toBytes(false);
  return digestOf("Keccak-256", encoded.subarray(1)).slice(32 - ECRECOVER_ADDRESS_BYTES);
}
