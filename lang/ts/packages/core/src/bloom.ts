/**
 * The dilf4s Bloom filter (docs/specs/bloom.md): `m` bits, a power of two from 64 to 2^24, and `k` hashes, from 1 to 32.
 * An item is hashed once, `d = taggedHash_SHA-256("dilf4s/bloom/v1", item)`; its indices are `(h1 + i * h2) mod m` for
 * `i` from 0 to `k - 1`, `h1` the first 8 bytes of `d` and `h2` the next 8 with the lowest bit set, both big-endian. A
 * typed value is hashed as its canonical encoding, streamed. Bits are numbered MSB-first, and a filter's canonical value
 * is `{"m": bits, "k": hashes, "b": the bits as m / 8 bytes}` (`shared/schemas/bloom.cddl`).
 *
 * Refusals are the generated `BloomError`, `TooLarge` for a value whose encoding is past `cbor.MAX_ENCODED_BYTES`, and
 * `TypeMismatch` for what a caller passes past the types, checked before anything else. A filter is immutable: adding
 * gives a new one.
 */
import { tooLarge } from "./budget.js";
import { copyBytes, isBytes, ownCopy, UNBOUNDED } from "./bytes.js";
import { Feeding, feedFitting, fitsWithin, MAX_ENCODED_BYTES } from "./cbor.js";
import { argumentType, receiverType, type CanonicalError, type TooLarge, type TypeMismatch } from "./error.js";
import type { BloomError } from "./generated/bloom_errors.js";
import { BLOOM_MAX_BITS, BLOOM_MAX_HASHES, BLOOM_MIN_BITS } from "./generated/limits.js";
import { isReadableArray, readGuarded } from "./guard.js";
import { digestOf, startHashOf, type RawHash } from "./hash.js";
import { isArrayLength } from "./iterator.js";
import { mint } from "./mint.js";
import { err, ok, type Result } from "./result.js";
import { encodeUtf8 } from "./utf8.js";
import { bytesOfValues, bytesView, IntValue, isValue, mapOfValues, type Value } from "./value.js";

/** Why filter parameters, a combination of filters or a filter's encoding is refused (`bloom-errors.cddl`). */
export type { BloomError };

/** The domain tag every item is hashed under. */
export const BLOOM_TAG = "dilf4s/bloom/v1";

/** `H(tag)`, which the tagged hash absorbs twice before the message. */
const TAG_HASH = digestOf("SHA-256", encodeUtf8(BLOOM_TAG));

/** A SHA-256 with `H(tag) || H(tag)` absorbed: core's `TaggedHash` of {@link BLOOM_TAG}, as its `start` begins it. */
function tagged(): RawHash {
  const h = startHashOf("SHA-256");
  h.update(TAG_HASH);
  h.update(TAG_HASH);
  return h;
}

/**
 * One snapshot of a caller's item, through core's boundary (`ownCopy`), or `undefined` if it is not bytes: an item has
 * no length bound of its own, and the hash reads only the copy, never the caller's memory.
 */
function itemOf(x: unknown): Uint8Array | undefined {
  const b = ownCopy(x, UNBOUNDED);
  return typeof b === "number" ? undefined : b;
}

/** The tagged hash of bytes this module owns: a snapshot ({@link itemOf}), or its own. */
function itemDigest(item: Uint8Array): Uint8Array {
  const h = tagged();
  h.update(item);
  return h.digest();
}

/** `TooLarge` if `value`'s encoding is past the ceiling: from its weight when that is over, else measured. */
function fits(value: Value): Result<undefined, TooLarge> {
  return fitsWithin(value, 0, MAX_ENCODED_BYTES);
}

/**
 * The tagged hash of a value's canonical encoding, streamed into the hash, never built. Its length is settled by
 * {@link fits} before the hash is started, so nothing is hashed for a value it refuses.
 */
function fittingDigest(value: Value): Uint8Array {
  const h = tagged();
  feedFitting(new Feeding(h), value, MAX_ENCODED_BYTES);
  return h.digest();
}

/** {@link fittingDigest} of a value {@link fits} accepts, or its `TooLarge`. */
function valueDigest(value: Value): Result<Uint8Array, TooLarge> {
  const f = fits(value);
  return f.ok ? ok(fittingDigest(value)) : f;
}

/**
 * The `hashes` indices of the digest `d` in `bits` bits. `bits` is a power of two of at most 2^24, so `(h1 + i * h2) mod
 * m` depends only on `h1` and `h2` modulo `m`, which their low 32 bits hold: every sum stays far below 2^53.
 */
function indicesOf(bits: number, hashes: number, d: Uint8Array): number[] {
  const view = new DataView(d.buffer, d.byteOffset, d.byteLength);
  const mask = bits - 1;
  const step = (view.getUint32(12) | 1) & mask;
  const out: number[] = [];
  for (let i = 0, next = view.getUint32(4) & mask; i < hashes; i++, next = (next + step) & mask) out.push(next);
  return out;
}

/** An integer saturated at the 32-bit signed range, as a refusal holds a caller's wider number (and `-0` as 0). */
const saturated = (n: number): number => (n <= -2147483648 ? -2147483648 : n >= 2147483647 ? 2147483647 : n | 0);

/** Whether `x` is a `number` with an integer value. */
const isWhole = (x: unknown): x is number => typeof x === "number" && Number.isInteger(x);

/** The refusal of parameters `bits` and `hashes`, both integers: the bits first. */
function paramsError(bits: number, hashes: number): BloomError | undefined {
  if (bits < BLOOM_MIN_BITS || bits > BLOOM_MAX_BITS || (bits & (bits - 1)) !== 0) {
    return { kind: "InvalidBits", actual: saturated(bits), minimum: BLOOM_MIN_BITS, maximum: BLOOM_MAX_BITS };
  }
  return hashes < 1 || hashes > BLOOM_MAX_HASHES ? { kind: "InvalidHashes", actual: saturated(hashes), maximum: BLOOM_MAX_HASHES } : undefined;
}

/**
 * The refusal of a caller's `bits` and `hashes`, the arguments at `at` and `at + 1`: what is not a `number` with an
 * integer value is a `TypeMismatch` (`wholeNumber`), both checked first; then the parameters' own refusal.
 */
function paramsArgError(bits: unknown, hashes: unknown, at: number): BloomError | TypeMismatch | undefined {
  if (!isWhole(bits)) return argumentType("wholeNumber", at);
  if (!isWhole(hashes)) return argumentType("wholeNumber", at + 1);
  return paramsError(bits, hashes);
}

/** Sets the bits of `indices` in `bytes`, MSB-first. */
function setAll(bytes: Uint8Array, indices: readonly number[]): void {
  for (const i of indices) bytes[i >> 3] = (bytes[i >> 3] ?? 0) | (0x80 >> (i & 7));
}

/** Whether every bit of `indices` is set in `bytes`. */
const allSet = (bytes: Uint8Array, indices: readonly number[]): boolean => indices.every((i) => ((bytes[i >> 3] ?? 0) & (0x80 >> (i & 7))) !== 0);

const FILTER = mint();
/** The key `BloomFilter`'s constructor takes, private to this module: without it, what a call builds is no filter. */
const KEY: unique symbol = Symbol("dilf4s bloom filter");
const notAFilter = receiverType("bloomFilter");
let bytesOf!: (f: BloomFilter) => Uint8Array;

/**
 * The digest of each of `items`, the argument at position 0: an array (read by index, its length once, each element
 * once) of `Uint8Array`s, every element's type checked before any is hashed. What is not an array, or an element that
 * is not bytes, is a `TypeMismatch`. Each element is copied as it is read, since a later element's read (a getter, a
 * Proxy's trap) is caller code that could change it (canonical-encoding.md section 1, "Caller bytes"); the copies are
 * hashed once every element is read.
 */
function itemDigests(items: readonly unknown[]): Result<readonly Uint8Array[], TypeMismatch> {
  const count: unknown = isReadableArray(items) ? items.length : undefined;
  if (!isArrayLength(count)) return err(argumentType("array", 0));
  const given: Uint8Array[] = [];
  for (let i = 0; i < count; i++) {
    // guarded: an earlier element's read (a Proxy's trap) may have revoked the array
    const item = itemOf(readGuarded(items, i));
    if (item === undefined) return err(argumentType("bytes", 0, i));
    given.push(item);
  }
  return ok(given.map(itemDigest));
}

/**
 * The digest of each of `values`, the argument at position 0: an array of canonical values, every element's type
 * checked, then every value's cached weight, then every value's encoded length, before any is hashed. What is not an
 * array, or an element that is not a value, is a `TypeMismatch`; a value whose encoding is past
 * `cbor.MAX_ENCODED_BYTES` is `TooLarge` (from its weight when that is over: no encoding is shorter than its value's
 * weight).
 */
function valueDigests(values: readonly unknown[]): Result<readonly Uint8Array[], TooLarge | TypeMismatch> {
  const count: unknown = isReadableArray(values) ? values.length : undefined;
  if (!isArrayLength(count)) return err(argumentType("array", 0));
  const own: Value[] = [];
  for (let i = 0; i < count; i++) {
    const v: unknown = readGuarded(values, i);
    if (!isValue(v)) return err(argumentType("value", 0, i));
    own.push(v);
  }
  if (own.some((v) => v.weight > BigInt(MAX_ENCODED_BYTES))) return err(tooLarge(MAX_ENCODED_BYTES));
  for (const v of own) {
    const f = fits(v);
    if (!f.ok) return f;
  }
  return ok(own.map(fittingDigest));
}

/** `self` and `other` combined byte by byte by `op`, or `Mismatch` for filters of different parameters. */
function combined(self: unknown, other: unknown, op: (a: number, b: number) => number): Result<BloomFilter, BloomError | TypeMismatch> {
  if (!FILTER.has(self)) return err(notAFilter);
  if (!FILTER.has(other)) return err(argumentType("bloomFilter", 0));
  const [left, right] = [self as BloomFilter, other as BloomFilter];
  if (left.bits !== right.bits || left.hashes !== right.hashes) {
    return err({ kind: "Mismatch", leftBits: left.bits, leftHashes: left.hashes, rightBits: right.bits, rightHashes: right.hashes });
  }
  const [a, b] = [bytesOf(left), bytesOf(right)];
  return ok(filterOf(left.bits, left.hashes, a.map((x, i) => op(x, b[i] ?? 0))));
}

let filterOf!: (bits: number, hashes: number, bytes: Uint8Array) => BloomFilter;

/**
 * A Bloom filter over byte strings and canonical values: `contains` never answers `false` for what was added, and
 * answers `true` for what was not at roughly `(1 - e^(-k n / m))^k` after `n` additions. Every method, the observers
 * included, refuses a receiver that is not a filter `BloomFilter` made (a Proxy of one, or an object built on its
 * prototype) as a `TypeMismatch`.
 */
export class BloomFilter {
  /** The size in bits, `m`. */
  readonly bits: number;
  /** The number of hashes, `k`. */
  readonly hashes: number;
  readonly #bytes: Uint8Array;
  private constructor(key: typeof KEY, bits: number, hashes: number, bytes: Uint8Array) {
    // a JavaScript caller can call a private constructor: without the key nothing of the caller's is kept
    const own = key === KEY;
    this.bits = own ? bits : 0;
    this.hashes = own ? hashes : 0;
    this.#bytes = own ? bytes : new Uint8Array(0);
    if (own) FILTER.stamp(this);
    Object.freeze(this);
  }

  static {
    bytesOf = (f) => f.#bytes;
    filterOf = (bits, hashes, bytes) => new BloomFilter(KEY, bits, hashes, bytes);
  }

  /**
   * The empty filter of `bits` bits and `hashes` hashes. What is not a `number` with an integer value is a
   * `TypeMismatch`, both checked first; then `InvalidBits` for a size that is not a power of two from 64 to 2^24, then
   * `InvalidHashes` for a count outside 1 to 32, each holding the number saturated at the 32-bit signed range.
   */
  static empty(bits: number, hashes: number): Result<BloomFilter, BloomError | TypeMismatch> {
    const refused = paramsArgError(bits, hashes, 0);
    return refused === undefined ? ok(filterOf(bits, hashes, new Uint8Array(bits / 8))) : err(refused);
  }

  /** The empty ledger filter, 2048 bits and 4 hashes: the default. */
  static ledger(): BloomFilter {
    return filterOf(2048, 4, new Uint8Array(256));
  }

  /** `taggedHash_SHA-256(BLOOM_TAG, item)`: the digest an item's indices come from. What is not bytes is a `TypeMismatch`. */
  static digest(item: Uint8Array): Result<Uint8Array, TypeMismatch> {
    const own = itemOf(item);
    return own === undefined ? err(argumentType("bytes", 0)) : ok(itemDigest(own));
  }

  /**
   * The indices of `item` in a filter of `bits` bits and `hashes` hashes, for `i` from 0 to `k - 1` in order, refused as
   * {@link empty} refuses the parameters (after `item`'s type: what is not bytes is a `TypeMismatch`). The item's bytes
   * are read only once its type and the parameters have passed.
   */
  static indices(bits: number, hashes: number, item: Uint8Array): Result<readonly number[], BloomError | TypeMismatch> {
    if (!isWhole(bits)) return err(argumentType("wholeNumber", 0));
    if (!isWhole(hashes)) return err(argumentType("wholeNumber", 1));
    if (!isBytes(item)) return err(argumentType("bytes", 2));
    const refused = paramsError(bits, hashes);
    if (refused !== undefined) return err(refused);
    const own = itemOf(item);
    return own === undefined ? err(argumentType("bytes", 2)) : ok(Object.freeze(indicesOf(bits, hashes, itemDigest(own))));
  }

  /**
   * A filter from its canonical value, refused in this order: `InvalidShape` for anything but a map of exactly `m`, `k`
   * and `b`; `InvalidFields` for an `m` or `k` that is not an integer within 32 bits, or a `b` that is not bytes; the
   * parameters' refusal, as {@link empty}'s; then `ByteLength` for a `b` that is not `m / 8` bytes. What is not a
   * canonical value is a `TypeMismatch`.
   */
  static decode(value: Value): Result<BloomFilter, BloomError | TypeMismatch> {
    if (!isValue(value)) return err(argumentType("value", 0));
    if (value.kind !== "map" || value.size !== 3) return err({ kind: "InvalidShape" });
    const [m, k, b] = [value.get("m"), value.get("k"), value.get("b")];
    if (m === undefined || k === undefined || b === undefined) return err({ kind: "InvalidShape" });
    const int32 = (x: Value): number | undefined => (x.kind === "int" && x.value >= -2147483648n && x.value <= 2147483647n ? Number(x.value) : undefined);
    const [bits, hashes] = [int32(m), int32(k)];
    if (bits === undefined || hashes === undefined || b.kind !== "bytes") return err({ kind: "InvalidFields" });
    const refused = paramsError(bits, hashes);
    if (refused !== undefined) return err(refused);
    const bytes = bytesView(b);
    if (bytes.length !== bits / 8) return err({ kind: "ByteLength", expected: bits / 8, actual: BigInt(bytes.length) });
    return ok(filterOf(bits, hashes, copyBytes(bytes)));
  }

  /** A copy of the filter's bits, MSB-first, as `m / 8` bytes. A receiver that is not a filter is a `TypeMismatch`. */
  bytes(): Result<Uint8Array, TypeMismatch> {
    return FILTER.has(this) ? ok(copyBytes(this.#bytes)) : err(notAFilter);
  }

  /** The number of bits set. A receiver that is not a filter is a `TypeMismatch`. */
  setBits(): Result<number, TypeMismatch> {
    if (!FILTER.has(this)) return err(notAFilter);
    let n = 0;
    for (let x of this.#bytes) {
      for (; x !== 0; x &= x - 1) n++;
    }
    return ok(n);
  }

  /** Whether no bit is set. A receiver that is not a filter is a `TypeMismatch`. */
  isEmpty(): Result<boolean, TypeMismatch> {
    return FILTER.has(this) ? ok(this.#bytes.every((x) => x === 0)) : err(notAFilter);
  }

  /** This filter with each of `items` added: an array of `Uint8Array`s, or a `TypeMismatch`. */
  add(items: readonly Uint8Array[]): Result<BloomFilter, TypeMismatch> {
    if (!FILTER.has(this)) return err(notAFilter);
    const digests = itemDigests(items);
    if (!digests.ok) return digests;
    const out = copyBytes(this.#bytes);
    for (const d of digests.value) setAll(out, indicesOf(this.bits, this.hashes, d));
    return ok(filterOf(this.bits, this.hashes, out));
  }

  /**
   * This filter with each of `values` added as a typed value, by its canonical encoding: an array of canonical values,
   * or a `TypeMismatch`; a value whose encoding is longer than `cbor.MAX_ENCODED_BYTES` is `TooLarge`, and nothing is added.
   */
  addValues(values: readonly Value[]): Result<BloomFilter, TooLarge | TypeMismatch> {
    if (!FILTER.has(this)) return err(notAFilter);
    const digests = valueDigests(values);
    if (!digests.ok) return digests;
    const out = copyBytes(this.#bytes);
    for (const d of digests.value) setAll(out, indicesOf(this.bits, this.hashes, d));
    return ok(filterOf(this.bits, this.hashes, out));
  }

  /** Whether the filter may hold `item`: `false` is definitely absent. What is not bytes is a `TypeMismatch`. */
  contains(item: Uint8Array): Result<boolean, TypeMismatch> {
    if (!FILTER.has(this)) return err(notAFilter);
    const own = itemOf(item);
    return own === undefined ? err(argumentType("bytes", 0)) : ok(allSet(this.#bytes, indicesOf(this.bits, this.hashes, itemDigest(own))));
  }

  /**
   * Whether the filter may hold a typed value: `false` is definitely absent. What is not a canonical value is a
   * `TypeMismatch`; a value whose encoding is longer than `cbor.MAX_ENCODED_BYTES` is `TooLarge`.
   */
  containsValue(value: Value): Result<boolean, TooLarge | TypeMismatch> {
    if (!FILTER.has(this)) return err(notAFilter);
    if (!isValue(value)) return err(argumentType("value", 0));
    const d = valueDigest(value);
    return d.ok ? ok(allSet(this.#bytes, indicesOf(this.bits, this.hashes, d.value))) : d;
  }

  /**
   * The filter of both filters' items (bitwise OR), or `Mismatch` for filters of different parameters. What is not a
   * filter `BloomFilter` made is a `TypeMismatch`.
   */
  union(other: BloomFilter): Result<BloomFilter, BloomError | TypeMismatch> {
    return combined(this, other, (a, b) => a | b);
  }

  /**
   * The bitwise AND, or `Mismatch` for filters of different parameters: it accepts every item both filters hold and only
   * what both accept, but may accept more than the filter built from the items both hold. What is not a filter
   * `BloomFilter` made is a `TypeMismatch`.
   */
  intersect(other: BloomFilter): Result<BloomFilter, BloomError | TypeMismatch> {
    return combined(this, other, (a, b) => a & b);
  }

  /** The filter's canonical value, `{"m": bits, "k": hashes, "b": bytes}`. */
  encode(): Result<Value, CanonicalError> {
    if (!FILTER.has(this)) return err(notAFilter);
    const [m, k] = [IntValue.of(BigInt(this.bits)), IntValue.of(BigInt(this.hashes))];
    if (!m.ok) return m;
    if (!k.ok) return k;
    return mapOfValues([
      ["m", m.value],
      ["k", k.value],
      ["b", bytesOfValues(this.#bytes)],
    ]);
  }
}
Object.freeze(BloomFilter);
Object.freeze(BloomFilter.prototype);
