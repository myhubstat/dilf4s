/**
 * Hash functions, domain tags and tagged hashing (docs/specs/canonical-encoding.md section 4).
 *
 * Every exported function checks what a caller passes past the types (from JavaScript, or a cast) once, in O(1), before
 * it reads it: an argument of the wrong type is a `TypeMismatch`, never a throw or an argument read as another type.
 * Caller bytes are read through a plain view of their own memory (`plainBytes`), so a subclass's `length`, accessors or
 * iterator are never believed. The `...Of` functions are the unchecked forms, for this SDK's own data
 * (`@kd5ujc/dilf4s-core/internal`).
 */
import { blake2b } from "@noble/hashes/blake2.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { keccak_256, sha3_256, sha3_512 } from "@noble/hashes/sha3.js";

import { isDigit, isLowerDigit } from "./ascii.js";
import { bytesLength, onePassView, ownCopy, UNBOUNDED } from "./bytes.js";

/**
 * Data to hash, through {@link onePassView}: it has no length bound of its own, so it is not copied whole; {@link absorb}
 * reads each of its bytes once, into a bounded private piece, and the hash reads only that piece.
 */
const dataOf = (x: unknown): Uint8Array | undefined => {
  const b = onePassView(x, UNBOUNDED);
  return typeof b === "number" ? undefined : b;
};

/**
 * The most of a caller's data copied at once before it is hashed: a multiple of SHA-2's and BLAKE2b's blocks (64 and 128
 * bytes); the sponges (rates of 72 and 136 bytes) keep a piece's last partial block in their own state.
 */
const ABSORB_PIECE = 1 << 16;

/**
 * Hashes `data` (a caller's, from {@link dataOf}, `total` bytes long when it was taken) into `h` a piece at a time, each
 * piece a private copy: each byte of the caller's memory is read once, by the copy, and the hash function reads only the
 * copies, however it reads its input (BLAKE2b reads a block's words again in each of its rounds, so a write between
 * them would change an in-place block mid-compression). One piece of at most {@link ABSORB_PIECE} bytes is reused, so
 * the memory used is bounded whatever the data's size: noble's hashes keep no reference to an input once `update`
 * returns (a partial block is copied into their own buffer or state).
 *
 * `update` is a method of noble's prototypes, which a caller can replace, so caller code may run between the time the
 * data was taken and its first piece (while a prefix is hashed) and between two pieces. Before each piece the data's
 * length is read again from its internal slot ({@link bytesLength}) and compared with `total`: data detached meanwhile
 * (its length now 0) gives `false`, and is never read past its end or hashed short. A write meanwhile changes what the
 * one pass reads, never a byte read twice. That caller code is handed the piece, and may detach it too: progress is
 * counted apart from it, and a piece no longer whole is replaced by a fresh one, never written to.
 */
function absorb(h: RawHash, data: Uint8Array, total: number): boolean {
  const size = Math.min(ABSORB_PIECE, total);
  let piece = new Uint8Array(size);
  for (let at = 0; at < total; ) {
    if (bytesLength(data) !== total) return false;
    if (bytesLength(piece) !== size) piece = new Uint8Array(size);
    const n = Math.min(size, total - at);
    piece.set(data.subarray(at, at + n));
    h.update(n === size ? piece : piece.subarray(0, n));
    at += n;
  }
  return true;
}
import { checkedLimit } from "./budget.js";
import { Feeding, feedFitting, fitsWithin, MAX_ENCODED_BYTES } from "./cbor.js";
import { argumentType, receiverType, type EncodeError, type TypeMismatch } from "./error.js";
import type { ExpansionRefusal, HashAlgorithm, HashError, HashErrorKind } from "./generated/hash_errors.js";
import { firstNonDigit, fromHex } from "./hex.js";
import { isReadableArray, readGuarded } from "./guard.js";
import { isArrayLength } from "./iterator.js";
import { mint } from "./mint.js";
import { Preview } from "./preview.js";
import { err, ok, type Err, type Result } from "./result.js";
import { encodeUtf8 } from "./utf8.js";
import type { Value } from "./value.js";

/**
 * A hash refusal, by kind (docs/specs/conformance.md section 6): generated from `shared/schemas/hash-errors.cddl`, as the
 * reference's and the Rust SDK's are. Caller text is held as a {@link Preview}, never as itself.
 */
export type { ExpansionRefusal, HashError, HashErrorKind };

/** The members of {@link HashError} of the kinds `K`: what a function that refuses only those returns. */
export type HashErrorOf<K extends HashErrorKind> = Extract<HashError, { readonly kind: K }>;

/**
 * Why an algorithm argument was refused: a name that is not one of {@link HASH_ALGORITHMS} (`UnknownAlgorithm`,
 * previewed), or, from a JavaScript caller or a cast, one that is not a string at all (`TypeMismatch`).
 */
export type AlgorithmError = HashErrorOf<"UnknownAlgorithm"> | TypeMismatch;

/** The hash functions the specs use, by the names the specs and vectors give them (generated: `hash-algorithm`). */
export type { HashAlgorithm };

/** Every {@link HashAlgorithm}, frozen: a caller cannot add a name to it. */
export const HASH_ALGORITHMS: readonly HashAlgorithm[] = Object.freeze(["SHA-256", "SHA-512", "SHA3-256", "SHA3-512", "Keccak-256", "BLAKE2b-256", "BLAKE2b-512"]);

/** Whether `x` is one of {@link HASH_ALGORITHMS}, in O(1): compared with each name, never converted. */
export function isAlgorithm(x: unknown): x is HashAlgorithm {
  switch (x) {
    case "SHA-256":
    case "SHA-512":
    case "SHA3-256":
    case "SHA3-512":
    case "Keccak-256":
    case "BLAKE2b-256":
    case "BLAKE2b-512":
      return true;
    default:
      return false;
  }
}

/**
 * The refusal of `x` as an algorithm, or `undefined` if it is one: a string that names none is `UnknownAlgorithm` with
 * the name previewed; anything else is a `TypeMismatch` of the argument at `position`, never read or converted.
 */
function refuseAlgorithm(x: unknown, position = 0): Err<AlgorithmError> | undefined {
  if (isAlgorithm(x)) return undefined;
  return typeof x === "string" ? err({ kind: "UnknownAlgorithm", name: Preview.of(x) }) : err(argumentType("hashAlgorithm", position));
}

/** Why `TaggedHash.of(algorithm, tag)` refuses, if it does: the algorithm, then the tag, nothing hashed. */
function taggedRefusal(algorithm: unknown, tag: unknown): Err<AlgorithmError> | undefined {
  return refuseAlgorithm(algorithm) ?? (isTag(tag) ? undefined : err(argumentType("domainTag", 1)));
}

/** An incremental hash of this package's own (noble's): it throws on input that is not bytes and on a second digest. */
export interface RawHash {
  /** Absorbs plain bytes (noble throws on anything else). */
  update(data: Uint8Array): unknown;
  /** Finishes the hash: a second call throws. */
  digest(): Uint8Array;
  /** An independent copy of the state so far. */
  clone(): RawHash;
}

/** A fresh incremental hash under `algorithm`, unchecked: for this SDK's own algorithm and bytes. */
export function startHashOf(algorithm: HashAlgorithm): RawHash {
  switch (algorithm) {
    case "SHA-256":
      return sha256.create();
    case "SHA-512":
      return sha512.create();
    case "SHA3-256":
      return sha3_256.create();
    case "SHA3-512":
      return sha3_512.create();
    case "Keccak-256":
      return keccak_256.create();
    // the output length is a BLAKE2b parameter, so BLAKE2b-256 is not a truncated BLAKE2b-512
    case "BLAKE2b-256":
      return blake2b.create({ dkLen: 32 });
    case "BLAKE2b-512":
      return blake2b.create({ dkLen: 64 });
  }
}

/** The hash of the concatenation of `parts`, unchecked: for this SDK's own algorithm and plain bytes. */
export function hashPartsOf(algorithm: HashAlgorithm, parts: readonly Uint8Array[]): Uint8Array {
  const h = startHashOf(algorithm);
  for (const p of parts) h.update(p);
  return h.digest();
}

/** The hash of `data`, unchecked: for this SDK's own algorithm and plain bytes. */
export function digestOf(algorithm: HashAlgorithm, data: Uint8Array): Uint8Array {
  const h = startHashOf(algorithm);
  h.update(data);
  return h.digest();
}

/** The output size of `algorithm` in bytes, unchecked. */
export const outputSizeOf = (algorithm: HashAlgorithm): number => (algorithm === "SHA-512" || algorithm === "SHA3-512" || algorithm === "BLAKE2b-512" ? 64 : 32);

/** The input block size of `algorithm` in bytes (a sponge's rate), unchecked. */
export function blockSizeOf(algorithm: HashAlgorithm): number {
  switch (algorithm) {
    case "SHA-256":
      return 64;
    case "SHA3-512":
      return 72;
    case "SHA3-256":
    case "Keccak-256":
      return 136;
    case "SHA-512":
    case "BLAKE2b-256":
    case "BLAKE2b-512":
      return 128;
  }
}

/** The longest digest of any of {@link HASH_ALGORITHMS}, in bytes: no root or digest a caller passes is longer. */
export const MAX_OUTPUT_SIZE: number = Math.max(...HASH_ALGORITHMS.map(outputSizeOf));

/** {@link expansionLimit}, unchecked. */
const expansionLimitOf = (algorithm: HashAlgorithm): number => Math.min(255 * outputSizeOf(algorithm), 65535);

/**
 * An incremental hash: absorb parts, then read the digest of what it has absorbed so far. Its methods check what a
 * caller passes, as every function here does.
 */
export interface Hashing {
  /**
   * Absorbs `data` (read through a plain view of its memory); what is not a `Uint8Array` is a `TypeMismatch`, unread, and
   * so is data detached while it is absorbed (by caller code a replaced method of the hash runs), which leaves what was
   * absorbed before it as it was. An update that such caller code makes on this stream while one of its updates runs
   * takes one snapshot of its data at once and is queued; each queued snapshot is absorbed whole, once, in the order
   * made, right after the update it overlaps (whether that one is absorbed or refused). When caller code throws out of
   * the hash, the exception propagates as thrown, and what is still queued stays queued, absorbed first by the
   * stream's next update or digest: none is lost, absorbed twice, or interleaved with another's pieces.
   */
  update(data: Uint8Array): Result<Hashing, TypeMismatch>;
  /**
   * The digest of everything absorbed so far, a queued snapshot (see {@link Hashing.update}) absorbed first unless one
   * of this stream's updates is running (it absorbs them itself, after its own data): it may be read again, and
   * absorbing may go on after it.
   */
  digest(): Uint8Array;
}

/** The snapshot of an update made on a stream while another of its updates ran, and the one made after it. */
interface Queued {
  readonly data: Uint8Array;
  next: Queued | undefined;
}

/** The key `CheckedHashing`'s constructor takes, private to this module, and the brand it stamps with it. */
const HASHING_KEY: unique symbol = Symbol("dilf4s hashing");
const HASHING = mint();

/**
 * {@link Hashing} over a hash of this package's: the hash itself never meets caller input it would throw on. A
 * JavaScript caller can reach the constructor (a stream's `constructor`); without the key it keeps nothing it is given
 * (its hash is a fresh SHA-256 of nothing), and every method refuses, or answers for, the unbranded receiver, as it does
 * a Proxy of a stream.
 */
class CheckedHashing implements Hashing {
  #hash: RawHash;
  /** Whether one of this stream's updates (or a digest's absorbing of what is queued) is running. */
  #running = false;
  /**
   * The first and last snapshots of the updates made while another ran, linked in the order made: only those not yet
   * absorbed (one absorbed is unlinked, and so released, at once). Plain objects of this class's own, never an array,
   * so no inherited index or array method is ever read for them. Both are `undefined` exactly when none is queued.
   */
  #first: Queued | undefined = undefined;
  #last: Queued | undefined = undefined;
  constructor(key: typeof HASHING_KEY, hash: RawHash) {
    const own = key === HASHING_KEY;
    this.#hash = own ? hash : startHashOf("SHA-256");
    if (own) HASHING.stamp(this);
    Object.freeze(this);
  }

  /** {@link Hashing.update}: the data checked and read through a plain view; a stream not made here is a `TypeMismatch`. */
  update(data: Uint8Array): Result<Hashing, TypeMismatch> {
    if (!HASHING.has(this)) return err(receiverType("hashing"));
    if (this.#running) {
      // made while an update of this stream runs (by caller code a replaced method of the hash runs): one snapshot of
      // its data, taken now, absorbed after that update's data, which would otherwise keep its own state over this one's
      const own = ownCopy(data, UNBOUNDED);
      if (own === undefined || typeof own === "number") return err(argumentType("bytes", 0));
      const queued: Queued = { data: own, next: undefined };
      if (this.#last === undefined) this.#first = queued;
      else this.#last.next = queued;
      this.#last = queued;
      return ok(this);
    }
    const view = dataOf(data);
    // its length taken with it, through the intrinsic getter, before any caller code runs: absorbing what is queued may
    // run some, which may detach it
    const total = view === undefined ? undefined : bytesLength(view);
    if (view === undefined || total === undefined) return err(argumentType("bytes", 0));
    this.#running = true;
    try {
      // what a throw left queued (through its last, read here and held by nothing once absorbed, so none of the updates
      // made meanwhile is kept by it), then this data, then the updates made meanwhile; a throw stops here and propagates
      if (this.#last !== undefined) this.#drain(this.#last);
      const absorbed = this.#absorb(view, total);
      this.#drain();
      return absorbed ? ok(this) : err(argumentType("bytes", 0));
    } finally {
      this.#running = false;
    }
  }

  /**
   * Absorbs the queued snapshots, first to last, through `through` (a queued one) or, without it, all of them, those
   * queued while this runs included (they come after). Each goes into a copy of the state, and the copy is kept and the
   * snapshot unlinked only once it is whole, so caller code that throws out of the hash leaves it first in the queue,
   * absorbed once, later, and none twice. A snapshot is the stream's own: only a replaced built-in (`subarray`) is
   * handed it, and one that detaches it leaves nothing of it to absorb.
   */
  #drain(through?: Queued): void {
    for (let first = this.#first; first !== undefined; first = this.#first) {
      const h = this.#hash.clone();
      if (absorb(h, first.data, bytesLength(first.data) ?? 0)) this.#hash = h;
      const next = first.next;
      this.#first = next;
      if (next === undefined) this.#last = undefined;
      // unlinked both ways, so a node absorbed reaches none after it, whatever still holds it
      first.next = undefined;
      if (first === through) return;
    }
  }

  /**
   * Absorbs `total` bytes of `view`: data of more than one piece into a copy of the state, kept only once it is whole,
   * so data detached between two pieces leaves what was absorbed before it as it was.
   */
  #absorb(view: Uint8Array, total: number): boolean {
    const h = total > ABSORB_PIECE ? this.#hash.clone() : this.#hash;
    if (!absorb(h, view, total)) return false;
    this.#hash = h;
    return true;
  }

  /** {@link Hashing.digest}: a stream not made here has absorbed nothing, and its digest is empty. */
  digest(): Uint8Array {
    if (!HASHING.has(this)) return new Uint8Array(0);
    if (!this.#running) {
      this.#running = true;
      try {
        this.#drain();
      } finally {
        this.#running = false;
      }
    }
    // a copy is finished, never the hash itself, so this may be called again and absorbing may go on
    return this.#hash.clone().digest();
  }
}
Object.freeze(CheckedHashing);
Object.freeze(CheckedHashing.prototype);

/**
 * A fresh incremental hash under `algorithm`. An algorithm that is not a string is a `TypeMismatch`; a string that is
 * not one of {@link HASH_ALGORITHMS} is `UnknownAlgorithm`.
 */
export function startHash(algorithm: HashAlgorithm): Result<Hashing, AlgorithmError> {
  return refuseAlgorithm(algorithm) ?? ok(new CheckedHashing(HASHING_KEY, startHashOf(algorithm)));
}

/** The output size of `algorithm` in bytes; refused as {@link startHash} refuses an algorithm. */
export function outputSize(algorithm: HashAlgorithm): Result<number, AlgorithmError> {
  return refuseAlgorithm(algorithm) ?? ok(outputSizeOf(algorithm));
}

/**
 * The input block size of `algorithm` in bytes (a sponge's rate): `expand_message_xmd`'s `s_in_bytes`. Refused as
 * {@link startHash} refuses an algorithm.
 */
export function blockSize(algorithm: HashAlgorithm): Result<number, AlgorithmError> {
  return refuseAlgorithm(algorithm) ?? ok(blockSizeOf(algorithm));
}

/**
 * The algorithm with this name, or `UnknownAlgorithm` with the name previewed. A JavaScript caller's name that is not a
 * string is a `TypeMismatch`, never converted.
 */
export function parseHashAlgorithm(name: string): Result<HashAlgorithm, AlgorithmError> {
  if (isAlgorithm(name)) return ok(name);
  return typeof (name as unknown) === "string" ? err({ kind: "UnknownAlgorithm", name: Preview.of(name) }) : err(argumentType("text", 0));
}

/**
 * A digest of `algorithm` from its bytes, which must be exactly its output size (a fresh copy of the array's own memory,
 * measured by its internal length: its own `length` is not believed). Refused as {@link startHash} refuses an algorithm; bytes that are not
 * a `Uint8Array` are a `TypeMismatch`.
 */
export function digestFromBytes(algorithm: HashAlgorithm, bytes: Uint8Array): Result<Uint8Array, HashErrorOf<"InvalidLength" | "UnknownAlgorithm"> | TypeMismatch> {
  const refused = refuseAlgorithm(algorithm);
  if (refused !== undefined) return refused;
  const expected = outputSizeOf(algorithm);
  // measured before it is copied: bytes longer are refused uncopied, and the digest returned is the caller's own copy
  const own = ownCopy(bytes, expected);
  if (own === undefined) return err(argumentType("bytes", 1));
  const actual = typeof own === "number" ? own : own.length;
  return typeof own !== "number" && actual === expected ? ok(own) : err({ kind: "InvalidLength", algorithm, expected, actual: BigInt(actual) });
}

/**
 * A digest of `algorithm` from its hex (docs/specs/canonical-encoding.md section 4): an optional `0x`, then exactly
 * twice the output size in ASCII hex digits, either case. `InvalidHex` at the first character that is not a hex digit
 * (or, for an odd number of digits, the text's length), `InvalidLength` for any other number of digits. Digits past the
 * width are refused reading at most one past it, before the text is decoded (conformance.md section 8). Refused as
 * {@link startHash} refuses an algorithm; text that is not a string is a `TypeMismatch`, unread.
 */
export function digestFromHex(algorithm: HashAlgorithm, text: string): Result<Uint8Array, HashErrorOf<"InvalidLength" | "InvalidHex" | "UnknownAlgorithm"> | TypeMismatch> {
  const refused = refuseAlgorithm(algorithm);
  if (refused !== undefined) return refused;
  if (typeof (text as unknown) !== "string") return err(argumentType("text", 1));
  const from = text.startsWith("0x") ? 2 : 0;
  const digits = text.length - from;
  const expected = outputSizeOf(algorithm);
  if (digits > 2 * expected) {
    const bad = firstNonDigit(text, from, from + 2 * expected + 1);
    return err(bad >= 0 ? { kind: "InvalidHex", offset: bad } : { kind: "InvalidLength", algorithm, expected, actual: BigInt(Math.ceil(digits / 2)) });
  }
  const bytes = fromHex(text.slice(from));
  if (!bytes.ok) return bytes.error.kind === "InvalidHex" ? err({ kind: "InvalidHex", offset: bytes.error.offset + from }) : bytes;
  return bytes.value.length === expected ? ok(bytes.value) : err({ kind: "InvalidLength", algorithm, expected, actual: BigInt(bytes.value.length) });
}

/** The most bytes {@link expandMessageXmd} expands to with `algorithm`: `min(255 * output size, 65535)`. */
export function expansionLimit(algorithm: HashAlgorithm): Result<number, AlgorithmError> {
  return refuseAlgorithm(algorithm) ?? ok(expansionLimitOf(algorithm));
}

const OVERSIZE_PREFIX = encodeUtf8("H2C-OVERSIZE-DST-");

/**
 * RFC 9380 section 5.3.1 `expand_message_xmd`: `length` uniform bytes from `message` under the domain separation tag
 * `dst`. A DST over 255 bytes is first reduced to `H("H2C-OVERSIZE-DST-" || DST)` (section 5.3.3).
 *
 * Every argument's type is checked first, in O(1): an algorithm as {@link startHash} checks it, then a message or DST
 * that is not a `Uint8Array`, or a length that is not a number, is a `TypeMismatch`. Then, before anything is hashed,
 * `InvalidExpansion` for an empty DST (`emptyDst`), then for a length that is not an integer in `1..`
 * {@link expansionLimit} (`outputLength`); all of these from the arrays' internal lengths, before either is read. Then
 * the DST is copied from its own memory, and the message read once, through a plain view of its memory. Neither array's
 * own `length` is believed.
 */
export function expandMessageXmd(
  algorithm: HashAlgorithm,
  message: Uint8Array,
  dst: Uint8Array,
  length: number,
): Result<Uint8Array, HashErrorOf<"InvalidExpansion" | "UnknownAlgorithm"> | TypeMismatch> {
  const refusedAlgorithm = refuseAlgorithm(algorithm);
  if (refusedAlgorithm !== undefined) return refusedAlgorithm;
  // every check in O(1), from internal lengths, before either array is read
  if (bytesLength(message) === undefined) return err(argumentType("bytes", 1));
  const dstLength = bytesLength(dst);
  if (dstLength === undefined) return err(argumentType("bytes", 2));
  if (typeof (length as unknown) !== "number") return err(argumentType("number", 3));
  const limit = expansionLimitOf(algorithm);
  const refused = (refusal: ExpansionRefusal) => err<HashErrorOf<"InvalidExpansion">>({ kind: "InvalidExpansion", refusal, algorithm, limit });
  if (dstLength === 0) return refused("emptyDst");
  if (!Number.isSafeInteger(length) || length < 1 || length > limit) return refused("outputLength");
  // a DST of any length: one past 255 bytes is hashed first (RFC 9380 section 5.3.3); no caller code has run since it
  // was measured, so its copy is of what was measured
  const own = ownCopy(dst, UNBOUNDED);
  if (own === undefined || typeof own === "number") return err(argumentType("bytes", 2));
  const msg = dataOf(message);
  if (msg === undefined) return err(argumentType("bytes", 1));
  // measured before the first block is hashed: a replaced method of the hash may detach the message meanwhile
  const total = msg.length;
  const tag = own.length > 255 ? hashPartsOf(algorithm, [OVERSIZE_PREFIX, own]) : own;
  const suffix = new Uint8Array(tag.length + 1);
  suffix.set(tag);
  suffix[tag.length] = tag.length;
  const first = startHashOf(algorithm);
  first.update(new Uint8Array(blockSizeOf(algorithm)));
  if (!absorb(first, msg, total)) return err(argumentType("bytes", 1));
  for (const p of [Uint8Array.of(length >> 8, length & 0xff), Uint8Array.of(0), suffix]) first.update(p);
  const b0 = first.digest();
  const size = outputSizeOf(algorithm);
  const ell = Math.ceil(length / size);
  const out = new Uint8Array(ell * size);
  let prev = hashPartsOf(algorithm, [b0, Uint8Array.of(1), suffix]);
  out.set(prev, 0);
  for (let i = 2; i <= ell; i++) {
    const last = prev;
    prev = hashPartsOf(algorithm, [b0.map((b, j) => b ^ (last[j] ?? 0)), Uint8Array.of(i), suffix]);
    out.set(prev, (i - 1) * size);
  }
  return ok(out.slice(0, length));
}

/**
 * The hash of the concatenation of `parts`. Refused as {@link startHash} refuses an algorithm; `parts` that is not an
 * array, or a part that is not a `Uint8Array`, is a `TypeMismatch`. The array is read by index (its length once, each
 * part once), and each part through a plain view of its memory, as it is absorbed.
 */
export function hashParts(algorithm: HashAlgorithm, parts: readonly Uint8Array[]): Result<Uint8Array, AlgorithmError> {
  const refused = refuseAlgorithm(algorithm);
  if (refused !== undefined) return refused;
  const count: unknown = isReadableArray(parts) ? parts.length : undefined;
  if (!isArrayLength(count)) return err(argumentType("array", 1));
  const h = startHashOf(algorithm);
  for (let i = 0; i < count; i++) {
    // guarded: an earlier part's read (a Proxy's trap) may have revoked the array
    const part = dataOf(readGuarded(parts, i));
    if (part === undefined || !absorb(h, part, part.length)) return err(argumentType("bytes", 1, i));
  }
  return ok(h.digest());
}

/**
 * The hash of `data`. Refused as {@link startHash} refuses an algorithm; data that is not a `Uint8Array` is a
 * `TypeMismatch`. It is read once, through a plain view of its memory.
 */
export function digest(algorithm: HashAlgorithm, data: Uint8Array): Result<Uint8Array, AlgorithmError> {
  const refused = refuseAlgorithm(algorithm);
  if (refused !== undefined) return refused;
  const view = dataOf(data);
  if (view === undefined) return err(argumentType("bytes", 1));
  const h = startHashOf(algorithm);
  return absorb(h, view, view.length) ? ok(h.digest()) : err(argumentType("bytes", 1));
}

/**
 * Whether `tag` is the DomainTag grammar of section 4, `[a-z0-9]+(/[a-z0-9][a-z0-9._-]*)*` then `/v[0-9]+`, whole. One
 * pass over its `/`-separated parts, as the Scala reference reads it: V8's backtracking engine stacks each repetition
 * of a group, so the regular expression threw `RangeError` on a tag of about 2.5 million segments (Node 22).
 */
function isDomainTagText(tag: string): boolean {
  const first = tag.indexOf("/");
  const last = tag.lastIndexOf("/");
  // the name and the version, at least
  if (first <= 0) return false;
  for (let i = 0; i < first; i++) if (!isLowerDigit(tag.charCodeAt(i))) return false;
  if (tag.length - last < 3 || tag.charCodeAt(last + 1) !== 0x76) return false;
  for (let i = last + 2; i < tag.length; i++) if (!isDigit(tag.charCodeAt(i))) return false;
  // each segment between them; `start` is the first index of the segment `i` is in
  let start = first + 1;
  for (let i = first + 1; i <= last; i++) {
    const c = tag.charCodeAt(i);
    if (c === 0x2f) {
      if (i === start) return false;
      start = i + 1;
    } else if (!isLowerDigit(c) && (i === start || (c !== 0x2e && c !== 0x5f && c !== 0x2d))) return false;
  }
  return true;
}

let isTag!: (x: unknown) => x is DomainTag;

/** The key `DomainTag`'s constructor takes, private to this module: without it, what a constructor call builds is no tag. */
const TAG_KEY: unique symbol = Symbol("dilf4s domain tag");
const TAG = mint();
const TAGGED_HASH = mint();
/**
 * {@link TaggedHash.hash} of a tagged hash `TaggedHash.of` made, of a message taken (through {@link dataOf}) when it was
 * `total` bytes long, the message being argument `position` of the call.
 */
let hashAt!: (t: TaggedHash, message: Uint8Array, total: number, position: number) => Result<Uint8Array, TypeMismatch>;
/** {@link TaggedHash.contentWithin} of one `TaggedHash.of` made, the value and limit arguments `at` of the call. */
let contentAt!: (tagged: () => TaggedHash, value: unknown, maxBytes: unknown, at: readonly [number, number]) => Result<Uint8Array, EncodeError>;
/** A `TaggedHash` of an algorithm and a tag already checked ({@link taggedRefusal}): building it hashes the tag. */
let taggedOf!: (algorithm: HashAlgorithm, tag: DomainTag) => TaggedHash;
/** The tag a `TaggedHash` built from outside reports: an unbranded tag, holding nothing of the caller's. */
let NO_TAG!: DomainTag;

/** A versioned domain-separation tag, such as `dilf4s/mpt/leaf/v1`. */
export class DomainTag {
  // #private state makes the class nominal: only DomainTag.of can produce one, so no unchecked tag reaches a hash
  readonly #value: string;
  private constructor(key: typeof TAG_KEY, value: string) {
    // without the key nothing of the caller's is kept
    this.#value = key === TAG_KEY ? value : "";
    // a JavaScript caller can call a private constructor; without the key it builds an object no check accepts
    if (key === TAG_KEY) TAG.stamp(this);
    Object.freeze(this);
  }

  static {
    isTag = (x): x is DomainTag => TAG.has(x);
    NO_TAG = new DomainTag(undefined as unknown as typeof TAG_KEY, "");
  }

  /** The tag text. */
  get value(): string {
    return this.#value;
  }

  /**
   * The tag, if it matches the grammar (`InvalidDomainTag`, previewed). A JavaScript caller's tag that is not a string is
   * a `TypeMismatch`, never converted (reading it as text would run its `toString`).
   */
  static of(tag: string): Result<DomainTag, HashErrorOf<"InvalidDomainTag"> | TypeMismatch> {
    if (typeof (tag as unknown) !== "string") return err(argumentType("text", 0));
    return isDomainTagText(tag) ? ok(new DomainTag(TAG_KEY, tag)) : err({ kind: "InvalidDomainTag", tag: Preview.of(tag) });
  }
}
Object.freeze(DomainTag);
Object.freeze(DomainTag.prototype);

/**
 * Whether `x` is a {@link DomainTag} made by `DomainTag.of`, in O(1): a private-brand check, which runs no Proxy trap
 * and which an object built on its prototype, or by calling the constructor from outside, fails.
 */
export const isDomainTag = (x: unknown): x is DomainTag => isTag(x);

/**
 * `taggedHash_H(tag, msg) = H(H(tag) || H(tag) || msg)`, the BIP-340 construction over any `H`. Building one hashes the
 * tag once. A domain tag is ASCII by its grammar.
 */
export class TaggedHash {
  readonly algorithm: HashAlgorithm;
  readonly tag: DomainTag;
  readonly #tagHash: Uint8Array;
  private constructor(key: typeof TAG_KEY, algorithm: HashAlgorithm, tag: DomainTag) {
    // a JavaScript caller can call a private constructor: without the key nothing of the caller's is read or kept (its
    // algorithm is never hashed with, its tag never read), and every method with room for a refusal refuses the instance
    const own = key === TAG_KEY;
    this.algorithm = own ? algorithm : "SHA-256";
    this.tag = own ? tag : NO_TAG;
    this.#tagHash = digestOf(this.algorithm, encodeUtf8(this.tag.value));
    if (own) TAGGED_HASH.stamp(this);
    Object.freeze(this);
  }

  /**
   * The tagged hash of `tag` under `algorithm`. Refused as {@link startHash} refuses an algorithm; a tag that is not a
   * `DomainTag` made by `DomainTag.of` (see {@link isDomainTag}) is a `TypeMismatch`.
   */
  static of(algorithm: HashAlgorithm, tag: DomainTag): Result<TaggedHash, AlgorithmError> {
    return taggedRefusal(algorithm, tag) ?? ok(new TaggedHash(TAG_KEY, algorithm, tag));
  }

  /**
   * An incremental hash with the prefix `H(tag) || H(tag)` absorbed: absorb a message, then digest, for its tagged hash.
   * An instance built by calling the constructor from outside (no `TaggedHash.of`) is a `TypeMismatch`: it starts no
   * hash, as its other methods hash nothing.
   */
  start(): Result<Hashing, TypeMismatch> {
    return TAGGED_HASH.has(this) ? ok(new CheckedHashing(HASHING_KEY, this.#start())) : err(receiverType("taggedHash"));
  }

  /** `start`, bound to this instance: borrowed onto another receiver, it fails at `#tagHash` before anything is hashed. */
  #start(): RawHash {
    const t = this.#tag();
    const h = startHashOf(this.algorithm);
    h.update(t);
    h.update(t);
    return h;
  }

  /** A copy of the tag hash: a hash, whose methods any caller can replace, is never handed this instance's own state. */
  #tag(): Uint8Array {
    return Uint8Array.from(this.#tagHash);
  }

  /** The tagged hash of `message`; what is not a `Uint8Array` is a `TypeMismatch`. Read once, through a plain view. */
  hash(message: Uint8Array): Result<Uint8Array, TypeMismatch> {
    if (!TAGGED_HASH.has(this)) return err(receiverType("taggedHash"));
    const view = dataOf(message);
    return view === undefined ? err(argumentType("bytes", 0)) : hashAt(this, view, view.length, 0);
  }

  static {
    taggedOf = (algorithm, tag) => new TaggedHash(TAG_KEY, algorithm, tag);
    hashAt = (t, message, total, position) => {
      // the prefix hashed after the message was taken: a replaced method of the hash may detach it meanwhile
      const h = t.#start();
      return absorb(h, message, total) ? ok(h.digest()) : err(argumentType("bytes", position));
    };
    contentAt = (tagged, value, maxBytes, [valueAt, limitAt]) => {
      const limit = checkedLimit(value, maxBytes, valueAt, limitAt);
      if (!limit.ok) return limit;
      const applied = Math.min(limit.value, MAX_ENCODED_BYTES);
      // settled before anything is hashed: the tag (a tagged hash not yet built), its prefix or a byte of the value
      const fits = fitsWithin(value as Value, 0, applied);
      if (!fits.ok) return fits;
      // the private factory, never the public `start`: a value's own bytes reach only a hash this package created
      const h = tagged().#start();
      const e = feedFitting(new Feeding(h), value as Value, applied);
      return e.ok ? ok(h.digest()) : e;
    };
  }

  /**
   * The content hash of a canonical value: the tagged hash of its canonical encoding. {@link contentWithin} at
   * `cbor.MAX_ENCODED_BYTES`, as `cbor.encode`: an encoding longer is `TooLarge`.
   */
  content(value: Value): Result<Uint8Array, EncodeError> {
    // the receiver checked before anything of it is read: a forged one, null or a revoked Proxy is a TypeMismatch
    if (!TAGGED_HASH.has(this)) return err(receiverType("taggedHash"));
    return contentAt(() => this, value, MAX_ENCODED_BYTES, [0, 1]);
  }

  /**
   * The content hash of a value whose canonical encoding is at most `maxBytes` long, with the bounds and refusals of
   * `cbor.encodeWithin` (a value that is not a canonical value, or a limit that is not a number, is a `TypeMismatch`,
   * before anything is hashed), the encoding streamed into the hash: memory as `STAGED_BYTES` states.
   */
  contentWithin(value: Value, maxBytes: number): Result<Uint8Array, EncodeError> {
    if (!TAGGED_HASH.has(this)) return err(receiverType("taggedHash"));
    return contentAt(() => this, value, maxBytes, [0, 1]);
  }
}
Object.freeze(TaggedHash);
Object.freeze(TaggedHash.prototype);

/** `taggedHash(tag, message)` with `algorithm`, refused as {@link TaggedHash.of} and {@link TaggedHash.hash} refuse. */
export function taggedHash(algorithm: HashAlgorithm, tag: DomainTag, message: Uint8Array): Result<Uint8Array, AlgorithmError> {
  // TaggedHash.of's refusals, then the message taken, all before the tag is hashed (a replaced method of the hash may
  // detach the message meanwhile)
  const refused = taggedRefusal(algorithm, tag);
  if (refused !== undefined) return refused;
  const view = dataOf(message);
  if (view === undefined) return err(argumentType("bytes", 2));
  const total = view.length;
  return hashAt(taggedOf(algorithm, tag), view, total, 2);
}

/**
 * The content hash of a canonical value with `algorithm`, as {@link TaggedHash.of} and {@link TaggedHash.content}: the
 * algorithm and the tag checked first, then the value settled, before the tag is hashed.
 */
export function contentHash(algorithm: HashAlgorithm, tag: DomainTag, value: Value): Result<Uint8Array, AlgorithmError | EncodeError> {
  return taggedRefusal(algorithm, tag) ?? contentAt(() => taggedOf(algorithm, tag), value, MAX_ENCODED_BYTES, [2, 3]);
}
