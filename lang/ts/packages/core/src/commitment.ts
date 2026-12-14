/** The bytes a value commits to as a Merkle leaf or a trie value (docs/specs/merkle.md section 2). */
import { checkedLimit, tooLarge } from "./budget.js";
import { encodeWithin, Feeding, feedFitting, fitsWithin, MAX_ENCODED_BYTES, type Absorber, type EncodeError } from "./cbor.js";
import { argumentType, type TooLarge, type TypeMismatch } from "./error.js";
import { isAlgorithm, startHashOf, type HashAlgorithm } from "./hash.js";
import { isArrayGuarded, isReadableArray, readGuarded } from "./guard.js";
import { isArrayLength } from "./iterator.js";
import { err, ok, type Result } from "./result.js";
import { ownCopy, UNBOUNDED } from "./bytes.js";
import { bytesView, type Value } from "./value.js";

/** The commitment tag of a byte string. */
export const BYTES_TAG = 0x00;
/** The commitment tag of any other value. */
export const CBOR_TAG = 0x01;

const tagged = (tag: number, body: Uint8Array): Uint8Array => {
  const out = new Uint8Array(body.length + 1);
  out[0] = tag;
  out.set(body, 1);
  return out;
};

/**
 * `0x00 || b` for a byte string `b`, `0x01 || cbor(v)` for any other value. The tag keeps the mapping injective: the
 * bytes `0x6161` and the text `"a"` (whose CBOR is `0x6161`) commit apart.
 *
 * {@link valueCommitmentWithin} at `cbor.MAX_ENCODED_BYTES`, as `cbor.encode`: a commitment longer is `TooLarge`, and
 * what is not a canonical value a `TypeMismatch`. To hash a commitment, use `hashCommitment`, which streams it.
 */
export function valueCommitment(value: Value): Result<Uint8Array, EncodeError> {
  return valueCommitmentWithin(value, MAX_ENCODED_BYTES);
}

/**
 * {@link valueCommitment}, if it is at most `maxBytes` long (tag included; a fraction rounds down, `NaN` or a negative
 * limit is 0, and no limit is above `cbor.MAX_ENCODED_BYTES`), with the bounds of `cbor.encodeWithin`: O(min(weight, `maxBytes`)), refused at once when the weight is
 * over the limit (a commitment is longer than its value's weight), and never holding more than the limit. A value that
 * is not a canonical value, or a limit that is not a `number`, is a `TypeMismatch`, checked first, in O(1).
 */
export function valueCommitmentWithin(value: Value, maxBytes: number): Result<Uint8Array, EncodeError> {
  const checked = checkedLimit(value, maxBytes);
  if (!checked.ok) return checked;
  const limit = Math.min(checked.value, MAX_ENCODED_BYTES);
  if (value.kind === "bytes") return value.length < limit ? ok(tagged(BYTES_TAG, bytesView(value))) : err(tooLarge(limit));
  if (limit === 0) return err(tooLarge(limit));
  // the body is budgeted one byte short, for the tag; the refusal names the caller's limit
  const body = encodeWithin(value, limit - 1);
  return body.ok ? ok(tagged(CBOR_TAG, body.value)) : err(tooLarge(limit));
}

/**
 * `prefix`'s parts, each a fresh copy taken from its own slots (`takeBytes`: its own `length` is not believed, and it
 * cannot change between this check and its hashing), read by index, its length once and each part once; or the
 * refusal of the prefix (argument 1 of {@link hashCommitment}), or of its first part, that is not of its type. A
 * prefix is a few tags, so copying them costs nothing that matters.
 */
function prefixParts(prefix: unknown): Result<readonly Uint8Array[], TypeMismatch> {
  const length: unknown = isReadableArray(prefix) ? prefix.length : undefined;
  if (!isArrayLength(length) || !isArrayGuarded(prefix)) return err(argumentType("array", 1));
  const parts: Uint8Array[] = [];
  for (let i = 0; i < length; i++) {
    // guarded: an earlier part's read (a Proxy's trap) may have revoked the array
    // a prefix part is the caller's own bytes, hashed: it has no bound of its own
    const part = ownCopy(readGuarded(prefix, i), UNBOUNDED);
    if (part === undefined || typeof part === "number") return err(argumentType("bytes", 1, i));
    parts.push(part);
  }
  return ok(parts);
}

/**
 * `H(prefix[0] || prefix[1] || ... || commit(value))` with `algorithm`: the commitment streamed into a hash this
 * function creates, never built (memory as `STAGED_BYTES` states), with {@link valueCommitment}'s ceiling and refusal.
 * A tagged hash passes `[H(tag), H(tag)]` as the prefix. An algorithm that is not one of `HASH_ALGORITHMS`, a prefix
 * that is not an array of `Uint8Array`s, or a value that is not a canonical value, is a `TypeMismatch`, all checked
 * before anything is hashed, cheapest first: the algorithm, that the prefix is an array, the value, a commitment past
 * the ceiling from the value's weight alone (O(1)), and only then the prefix's parts, read and copied, and the
 * commitment's length, measured when the weight does not settle it.
 */
export function hashCommitment(algorithm: HashAlgorithm, prefix: readonly Uint8Array[], value: Value): Result<Uint8Array, EncodeError> {
  if (!isAlgorithm(algorithm)) return err(argumentType("hashAlgorithm", 0));
  // an array whose prototypes reach a revoked Proxy is no array a reader takes, even an empty one
  if (!isReadableArray(prefix)) return err(argumentType("array", 1));
  const checked = checkedLimit(value, MAX_ENCODED_BYTES, 2);
  if (!checked.ok) return checked;
  // no commitment is shorter than its tag and its value's weight (a byte string's length)
  const floor = value.kind === "bytes" ? BigInt(value.length) : value.weight;
  if (floor >= BigInt(MAX_ENCODED_BYTES)) return err(tooLarge(MAX_ENCODED_BYTES));
  const parts = prefixParts(prefix);
  if (!parts.ok) return parts;
  // the commitment's length settled before the prefix or the commitment is hashed
  const fits = commitmentFits(value, MAX_ENCODED_BYTES);
  if (!fits.ok) return fits;
  const h = startHashOf(algorithm);
  for (const p of parts.value) h.update(p);
  feedCommitment(h, value);
  return ok(h.digest());
}

/**
 * Streams {@link valueCommitment}'s bytes into `hash` without building them, with its budget and its refusals: memory
 * as `STAGED_BYTES` states. A refusal is settled before the hash absorbs a byte. The hash is only handed `Feeding`'s
 * staging array, never the value's own bytes.
 */
export function valueCommitmentInto(hash: Absorber, value: Value): Result<void, EncodeError> {
  return valueCommitmentIntoWithin(hash, value, MAX_ENCODED_BYTES);
}

/**
 * {@link valueCommitmentInto} within `maxBytes`, refusing exactly what {@link valueCommitmentWithin} refuses, a
 * `TypeMismatch` before anything is fed.
 */
export function valueCommitmentIntoWithin(hash: Absorber, value: Value, maxBytes: number): Result<void, EncodeError> {
  const checked = checkedLimit(value, maxBytes, 1, 2);
  if (!checked.ok) return checked;
  const fits = commitmentFits(value, Math.min(checked.value, MAX_ENCODED_BYTES));
  if (!fits.ok) return fits;
  feedCommitment(hash, value);
  return ok(undefined);
}

/**
 * Whether `value`'s commitment, its tag byte included, is at most `limit` bytes (a limit already applied), as
 * {@link valueCommitmentWithin} counts it: a byte string from its length, any other value as {@link fitsWithin}
 * settles it. The refusal names `limit`.
 */
/**
 * Whether `value`'s commitment is within the encoder's ceiling, settled as {@link hashCommitment} settles it (from the
 * value's weight when that decides it, else measured), with nothing hashed: for a caller that checks several
 * commitments before it hashes any. Unchecked; internal to the SDK.
 */
export function commitmentFitsOf(value: Value): Result<undefined, TooLarge> {
  const floor = value.kind === "bytes" ? BigInt(value.length) : value.weight;
  return floor >= BigInt(MAX_ENCODED_BYTES) ? err(tooLarge(MAX_ENCODED_BYTES)) : commitmentFits(value, MAX_ENCODED_BYTES);
}

function commitmentFits(value: Value, limit: number): Result<undefined, TooLarge> {
  if (value.kind === "bytes") return value.length < limit ? ok(undefined) : err(tooLarge(limit));
  return fitsWithin(value, 1, limit);
}

/** Streams `value`'s commitment into `hash`, its length already settled by {@link commitmentFits}. */
function feedCommitment(hash: Absorber, value: Value): void {
  const feeding = new Feeding(hash);
  if (value.kind === "bytes") {
    feeding.byte(BYTES_TAG);
    feeding.bytes(bytesView(value));
    feeding.flush();
  } else {
    feeding.byte(CBOR_TAG);
    feedFitting(feeding, value, MAX_ENCODED_BYTES - 1);
  }
}
