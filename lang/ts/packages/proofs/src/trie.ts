/**
 * The binary Patricia Merkle trie (docs/specs/trie.md): key modes, node hashing, partial-trie proofs decoded from their
 * flat pre-order records, verification against a root, and what a verified proof answers (lookups, prefix and range
 * listings). Also the JLVM's `trie_verify`, `trie_prefix_verify` and `trie_range_verify` (jlvm.md section 6), and the
 * root of a trie built from its entries.
 *
 * Every walk uses an explicit stack, never recursion: a proof's depth is bounded only by the mode (up to 524280 bits).
 *
 * Every exported function and method checks its arguments once before it reads them, in O(1) each (an array: once per
 * item): an argument of the wrong type is core's `TypeMismatch` (check.ts). A caller's key or bound is measured through
 * one plain view of its own memory, its own `length` never believed, and copied once (core's `ownCopy`): the check and
 * the walk read that one snapshot.
 */
import { BYTES_TAG, cbor, codec, err, isValue, models, ok, type Err, type HashAlgorithm, type Result, type TypeMismatch, type Value } from "@kd5ujc/dilf4s-core";
import { argumentType, bytesLength, MAX_OUTPUT_SIZE, mint, outputSizeOf, ownCopy, ownCopyPrefix, magnitudeBitsOf, readGuarded, receiverType, toHexOf, typeMismatch } from "@kd5ujc/dilf4s-core/internal";

import * as B from "./bits.js";
import * as L from "./listing.js";
import { bytesEqual, compareBytes, ConstantTag, copyBytes, concatBytes } from "./bytes.js";
import { invalidLength } from "./causes.js";
import { algorithmArg, bigintArg, bytesArg, isMeasuredBytes, isObject, isSized, measured, readArray, readIterable, readPair, valueArg, type Measured } from "./check.js";
import { decodeInput, MAX_PROOF_WEIGHT } from "./input.js";
import { TRIE, type TrieInternals } from "./trie-internal.js";

/**
 * The token this module's constructors take, private to it (no other module, shipped file or not, can reach it): a
 * constructor is private to TypeScript alone, so JavaScript can call one (`new`, `Reflect.construct`); without the
 * token it reads nothing it is given and stamps no brand (core's `mint`), so no check here accepts what it builds.
 */
const TOKEN: unique symbol = Symbol("dilf4s-proofs: trie");
type Token = typeof TOKEN;

/**
 * The trie's unchecked operations, filled as this module's classes load (from their private fields) and read here
 * alone; published to {@link TRIE}, whole and frozen, once the module has loaded (at its end).
 */
const internals = {} as TrieInternals;

/**
 * Why a trie operation failed: generated from `shared/schemas/proofs-errors.cddl` (`models.proofsErrors`), with the
 * reference's and the Rust SDK's kinds and fields. `NotCovered` is the JLVM's "not covered" (a proof that does not
 * reach the queried key, or reaches a stub inside the queried prefix or range), an error, never false. `MissingNode`
 * and `InvalidNode` are a store's, which this SDK does not have.
 */
export type TrieError = models.proofsErrors.TrieError;

/** A trie refusal, or an argument of the wrong type: what the exported functions here may refuse with. */
type Refusal = TrieError | TypeMismatch;

/** Claims together within `MAX_PROOF_WEIGHT`, from their weights, before any is hashed. */
const claimsWithin = (values: readonly Value[]): Result<undefined, TrieError> =>
  values.reduce((t, v) => t + v.weight, 0n) <= MAX_PROOF_WEIGHT ? ok(undefined) : err({ kind: "TooLarge", limit: Number(MAX_PROOF_WEIGHT) });

type EncodingReason = models.proofsErrors.TrieEncodingReason;
type DigestSubject = models.proofsErrors.TrieDigestSubject;

const encoding = (reason: EncodingReason): Result<never, TrieError> => err({ kind: "Encoding", reason });
const invalidProof = (reason: models.proofsErrors.TrieProofReason): Result<never, TrieError> => err({ kind: "InvalidProof", reason });
const invalidKey = (reason: models.proofsErrors.TrieKeyReason): Result<never, TrieError> => err({ kind: "InvalidKey", reason });
/** A proof or a model that does not decode or encode: `Encoding`, holding the codec's refusal. */
const valueRefusal = (e: codec.ModelError): TrieError => ({ kind: "Encoding", reason: { kind: "Value", cause: codec.refusalOfModel(e) } });
/** A digest of `actual` bytes, refused as `subject`. */
const invalidDigest = (h: TrieHashing, subject: DigestSubject, actual: number): Result<never, TrieError> =>
  encoding({ kind: "InvalidDigest", subject, error: invalidLength(h.algorithm, h.size, actual) });
const ROOT: DigestSubject = Object.freeze({ kind: "Root" });

// ------------------------------------------------------------------ key modes (section 1)

export const MAX_FIXED_BYTES = models.limits.TRIE_MAX_FIXED_KEY_BYTES;
export const MAX_VARIABLE_BYTES = models.limits.TRIE_MAX_VARIABLE_KEY_BYTES;

const MODE = mint();
const SEGMENT = mint();
const HASHING = mint();
const PROOF = mint();
const VERIFIED = mint();
/** The refusal of a `VerifiedTrieProof` method called on what `verify` did not make (a constructor called from outside). */
const notVerified = (): TypeMismatch => receiverType("verifiedTrieProof");

let isMode!: (x: unknown) => x is KeyMode;

/** `x`, the argument at `position`, if it is a {@link KeyMode} made here (a private-brand check: no Proxy trap or caller code runs). */
const modeArg = (x: unknown, position: number): Result<KeyMode, TypeMismatch> => (isMode(x) ? ok(x) : err(argumentType("keyMode", position)));

/** How keys are validated: `fixed(n)`, exactly `n` bytes, or `variable(max)`, at most `max` bytes. */
export class KeyMode {
  private constructor(
    token: Token,
    readonly kind: "fixed" | "variable",
    /** The key length (fixed) or the longest key (variable), in bytes. */
    readonly bytes: number,
  ) {
    // without the token none of the caller's arguments is kept: every field is a fixed default
    if (token !== TOKEN) [this.kind, this.bytes] = ["fixed", 0];
    if (token === TOKEN) MODE.stamp(this);
    Object.freeze(this);
  }

  static {
    isMode = (x): x is KeyMode => MODE.has(x);
    internals.defaultMode = new KeyMode(TOKEN, "fixed", 1);
  }

  /** Keys of exactly `bytes` bytes, `1..MAX_FIXED_BYTES` (`InvalidKey`); a length that is not a number is a `TypeMismatch`. */
  static fixed(bytes: number): Result<KeyMode, Refusal> {
    if (typeof (bytes as unknown) !== "number") return err(argumentType("number", 0));
    return Number.isInteger(bytes) && bytes >= 1 && bytes <= MAX_FIXED_BYTES
      ? ok(new KeyMode(TOKEN, "fixed", bytes))
      : invalidKey({ kind: "FixedWidth", maximum: MAX_FIXED_BYTES });
  }

  /** Keys of at most `maxBytes` bytes, `0..MAX_VARIABLE_BYTES` (`InvalidKey`); a limit that is not a number is a `TypeMismatch`. */
  static variable(maxBytes: number): Result<KeyMode, Refusal> {
    if (typeof (maxBytes as unknown) !== "number") return err(argumentType("number", 0));
    return Number.isInteger(maxBytes) && maxBytes >= 0 && maxBytes <= MAX_VARIABLE_BYTES
      ? ok(new KeyMode(TOKEN, "variable", maxBytes))
      : invalidKey({ kind: "VariableWidth", maximum: MAX_VARIABLE_BYTES });
  }

  /** The longest possible path, in bits. */
  get maxBits(): number {
    return this.bytes * 8;
  }

  get allowsBranchValues(): boolean {
    return this.kind === "variable";
  }

  /**
   * `undefined` if `key` is valid in this mode, else why not (`InvalidKey`), by the key's internal length; what is not a
   * `Uint8Array` is a `TypeMismatch`.
   */
  checkKey(key: Uint8Array): Result<undefined, Refusal> {
    if (!isMode(this)) return err(receiverType("keyMode"));
    const n = bytesLength(key);
    return n === undefined ? err(argumentType("bytes", 0)) : checkKeyLength(this, n);
  }

  toString(): string {
    return `${this.kind}(${this.bytes.toString()})`;
  }
}
Object.freeze(KeyMode);
Object.freeze(KeyMode.prototype);

const VALID: Result<undefined, never> = Object.freeze(ok(undefined));

/** {@link KeyMode.checkKey} of a key of `n` bytes (its internal length). */
function checkKeyLength(mode: KeyMode, n: number): Result<undefined, TrieError> {
  if (mode.kind === "fixed") return n === mode.bytes ? VALID : invalidKey({ kind: "FixedLength", bytes: mode.bytes, actual: BigInt(n) });
  return n <= mode.bytes ? VALID : invalidKey({ kind: "VariableLength", maxBytes: mode.bytes, actual: BigInt(n) });
}

/** {@link KeyMode.checkKey} of a plain key. */
const checkKey = (mode: KeyMode, key: Uint8Array): Result<undefined, TrieError> => checkKeyLength(mode, key.length);

// ------------------------------------------------------------------ segments and hashing (sections 2, 3)

let segmentBitsOf!: (s: Segment) => B.Bits;
let isSegment!: (x: unknown) => x is Segment;

/** A node's segment: `length` bits, MSB-first in `bytes`, padded with zero bits to a whole byte. */
export class Segment {
  readonly #bits: B.Bits;
  private constructor(token: Token, bits: B.Bits) {
    this.#bits = bits;
    if (token === TOKEN) SEGMENT.stamp(this);
    Object.freeze(this);
  }

  /**
   * The segment of the wire form `{n, b}`: `len(b) == ceil(n / 8)` (`SegmentLength`), then zero padding bits
   * (`SegmentPadding`), both `Encoding`. A count that is not a `bigint` of the wire form's range (0 to 2^63 - 1), or
   * bytes that are not a `Uint8Array`, are a `TypeMismatch`; the bytes are copied.
   */
  static of(n: bigint, b: Uint8Array): Result<Segment, Refusal> {
    const count = countArg(n, 0);
    if (!count.ok) return count;
    // the count first, then the bytes within the width it allows (bytes past it refused by their length, uncopied),
    // copied before their padding is checked: the bytes validated are the bytes the segment keeps
    const bytes = ownCopy(b, segmentWidth(count.value));
    if (bytes === undefined) return err(argumentType("bytes", 1));
    if (typeof bytes === "number") return segmentLength(count.value, bytes);
    const bits = segmentBits(count.value, bytes);
    return bits.ok ? ok(new Segment(TOKEN, bits.value)) : bits;
  }

  get length(): number {
    return this.#bits.length;
  }

  /** The padded bytes (a copy). */
  get bytes(): Uint8Array {
    return copyBytes(this.#bits.bytes);
  }

  static {
    segmentBitsOf = (s) => s.#bits;
    isSegment = (x): x is Segment => SEGMENT.has(x);
  }
}
Object.freeze(Segment);
Object.freeze(Segment.prototype);

/** The byte width a segment of `n` bits has, `ceil(n / 8)` (0 for a negative count, which is refused), as a number. */
const segmentWidth = (n: bigint): number => {
  const w = n >= 0n ? (n + 7n) / 8n : 0n;
  return w > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(w);
};

/** The largest count of bits a segment's wire form holds (`trie-segment`'s `n`). */
const MAX_COUNT = (1n << 63n) - 1n;

/**
 * `x`, the call's argument at `position`, if it is a `bigint` count of the wire form's range: a count outside it is no
 * segment's (`TypeMismatch` `IntegerRange`, the count by its sign and bit length and the range's ends).
 */
function countArg(x: unknown, position: number): Result<bigint, TypeMismatch> {
  const n = bigintArg(x, position);
  if (!n.ok || (n.value >= 0n && n.value <= MAX_COUNT)) return n;
  return err(typeMismatch({ kind: "IntegerRange", negative: n.value < 0n, bits: magnitudeBitsOf(n.value), lower: { kind: "Exact", value: 0n }, upper: { kind: "Exact", value: MAX_COUNT } }));
}

/** A segment of `n` bits in `bytes` bytes, other than `ceil(n / 8)`. */
const segmentLength = (n: bigint, bytes: number): Result<never, TrieError> => encoding({ kind: "SegmentLength", bits: n, bytes: BigInt(bytes) });

/** A segment's bits from a count of the wire form's range (0 to 2^63 - 1) and its measured bytes: length, then padding. */
function segmentBits(n: bigint, b: Measured): Result<B.Bits, TrieError> {
  const len = BigInt(b.length);
  // bytes past their bound (an Oversized) never pass the count, and are refused with it; bigint division truncates
  // toward zero, so a negative count would pass the byte count: one reaches here only past the package's API (every
  // count is checked to be of the wire form's range where it enters), and is refused all the same
  if (n < 0n || n > len * 8n || len !== (n + 7n) / 8n || !isMeasuredBytes(b)) return segmentLength(n, b.length);
  const bits = Number(n);
  const rem = bits % 8;
  const last = b[b.length - 1] ?? 0;
  if (rem !== 0 && (last & (0xff >> rem)) !== 0) return encoding({ kind: "SegmentPadding" });
  return ok({ bytes: copyBytes(b), length: bits });
}

export const VALUE_TAG = "dilf4s/trie/value/v1";
export const LEAF_TAG = "dilf4s/trie/leaf/v1";
export const BRANCH_TAG = "dilf4s/trie/branch/v1";
export const EMPTY_TAG = "dilf4s/trie/empty/v1";

// canonical CBOR of the node commitments: maps with fixed one-letter keys, written directly
function cborHead(major: number, n: number): Uint8Array {
  const m = major << 5;
  if (n < 24) return Uint8Array.of(m | n);
  if (n < 0x100) return Uint8Array.of(m | 24, n);
  if (n < 0x10000) return Uint8Array.of(m | 25, n >> 8, n & 0xff);
  if (n < 0x100000000) return Uint8Array.of(m | 26, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
  const hi = Math.floor(n / 0x100000000);
  return Uint8Array.of(m | 27, (hi >>> 24) & 0xff, (hi >>> 16) & 0xff, (hi >>> 8) & 0xff, hi & 0xff, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
}

const cborKey = (k: string): Uint8Array => Uint8Array.of(0x61, k.charCodeAt(0));
const cborBytes = (b: Uint8Array): Uint8Array => concatBytes([cborHead(2, b.length), b]);

/** `{"b": bytes, "n": bits}`: canonical key order is "b" then "n". */
function cborSegment(s: B.Bits): Uint8Array {
  return concatBytes([Uint8Array.of(0xa2), cborKey("b"), cborBytes(s.bytes.subarray(0, (s.length + 7) >> 3)), cborKey("n"), cborHead(0, s.length)]);
}

let isHashing!: (x: unknown) => x is TrieHashing;

/** `x`, the argument at `position`, if it is a {@link TrieHashing} made here (a private-brand check: no Proxy trap or caller code runs). */
const hashingArg = (x: unknown, position: number): Result<TrieHashing, TypeMismatch> => (isHashing(x) ? ok(x) : err(argumentType("trieHashing", position)));

/** The refusal of a `TrieHashing` method called on what `TrieHashing.of` did not make. */
const notAHashing = (): TypeMismatch => receiverType("trieHashing");

/** An optional digest, the argument at `position`: `undefined`, or a `Uint8Array` (through core's boundary), hashed as given. */
function optionalBytes(x: unknown, position: number): Result<Uint8Array | undefined, TypeMismatch> {
  return x === undefined ? ok(undefined) : bytesArg(x, position);
}

/** Hashing and node commitments over one hash algorithm (trie.md section 3). */
export class TrieHashing {
  /** The hash algorithm. */
  readonly algorithm: HashAlgorithm;
  /** The digest size in bytes. */
  readonly size: number;
  readonly #value: ConstantTag;
  readonly #leaf: ConstantTag;
  readonly #branch: ConstantTag;
  readonly #empty: Uint8Array;
  private constructor(token: Token, algorithm: HashAlgorithm) {
    // without the token, nothing of the caller's is read or kept: its algorithm is neither hashed with nor reported,
    // and every method refuses the unbranded receiver
    const a: HashAlgorithm = token === TOKEN ? algorithm : "SHA-256";
    this.algorithm = a;
    this.size = outputSizeOf(a);
    this.#value = new ConstantTag(a, VALUE_TAG);
    this.#leaf = new ConstantTag(a, LEAF_TAG);
    this.#branch = new ConstantTag(a, BRANCH_TAG);
    this.#empty = new ConstantTag(a, EMPTY_TAG).hash(new Uint8Array(0));
    if (token === TOKEN) HASHING.stamp(this);
    Object.freeze(this);
  }

  static {
    isHashing = (x): x is TrieHashing => HASHING.has(x);
    internals.valueHash = (h, value) => {
      const c = h.#value.commitment(value);
      if (c.ok) return c;
      // the value is checked first, so the commitment can only be too large, its limit this SDK's ceiling (a number)
      return err(c.error.kind === "TooLarge" ? { kind: "TooLarge", limit: c.error.limit } : valueRefusal({ kind: "Canonical", cause: c.error }));
    };
    internals.bytesHash = (h, b) => h.#value.hashParts([Uint8Array.of(BYTES_TAG), b]);
    internals.leafBits = (h, segment, valueHash) =>
      // {"s": segment, "v": valueHash}
      h.#leaf.hash(concatBytes([Uint8Array.of(0xa2), cborKey("s"), cborSegment(segment), cborKey("v"), cborBytes(valueHash)]));
    internals.branchBits = (h, segment, valueHash, left, right) => {
      // canonical key order: "l", "r", "s", "v"
      const parts: Uint8Array[] = [];
      if (left !== undefined) parts.push(cborKey("l"), cborBytes(left));
      if (right !== undefined) parts.push(cborKey("r"), cborBytes(right));
      parts.push(cborKey("s"), cborSegment(segment));
      if (valueHash !== undefined) parts.push(cborKey("v"), cborBytes(valueHash));
      const count = 1 + (left === undefined ? 0 : 1) + (right === undefined ? 0 : 1) + (valueHash === undefined ? 0 : 1);
      return h.#branch.hash(concatBytes([cborHead(5, count), ...parts]));
    };
    internals.checkKey = checkKey;
    internals.defaultHashing = new TrieHashing(TOKEN, "SHA-256");
  }

  /** The hashing over `algorithm`; one that is not a `HashAlgorithm` (from a JavaScript caller) is a `TypeMismatch`. */
  static of(algorithm: HashAlgorithm): Result<TrieHashing, TypeMismatch> {
    const a = algorithmArg(algorithm, 0);
    return a.ok ? ok(new TrieHashing(TOKEN, a.value)) : a;
  }

  /** The root of the empty trie (for a receiver not made here, the SHA-256 one its reported algorithm names). */
  get empty(): Uint8Array {
    return copyBytes(this.#empty);
  }

  /**
   * The hash a trie commits for a value: `valueHash(commit(v))`, as a JLVM program claims it. O(min(weight, the
   * ceiling)), as `valueCommitment`: a value whose commitment is over `cbor.MAX_ENCODED_BYTES` (2^31 - 9, the ceiling
   * in every SDK) is `TooLarge`, and what is not a canonical value is a `TypeMismatch`. The
   * commitment is streamed into the hash, never built.
   */
  valueHash(value: Value): Result<Uint8Array, Refusal> {
    if (!HASHING.has(this)) return err(notAHashing());
    const v = valueArg(value, 0);
    return v.ok ? internals.valueHash(this, v.value) : v;
  }

  /**
   * The hash a trie commits for a byte string, `valueHash(commit(b))`: linear in `b`, which the caller holds. What is
   * not a `Uint8Array` is a `TypeMismatch`; a byte string whose commitment (the tag byte, then its bytes) is over
   * `cbor.MAX_ENCODED_BYTES` is `TooLarge`, as {@link valueHash} refuses it, from its length, never read.
   */
  bytesHash(b: Uint8Array): Result<Uint8Array, Refusal> {
    if (!HASHING.has(this)) return err(notAHashing());
    // measured within the ceiling, then one snapshot (core's boundary): a longer one refused from its length, uncopied
    const own = ownCopy(b, cbor.MAX_ENCODED_BYTES - 1);
    if (own === undefined) return err(argumentType("bytes", 0));
    return typeof own === "number" ? err({ kind: "TooLarge", limit: cbor.MAX_ENCODED_BYTES }) : ok(internals.bytesHash(this, own));
  }

  /** A leaf's hash; a segment not made by `Segment.of`, or a digest that is not a `Uint8Array`, is a `TypeMismatch`. */
  leafHash(segment: Segment, valueHash: Uint8Array): Result<Uint8Array, TypeMismatch> {
    if (!HASHING.has(this)) return err(notAHashing());
    if (!isSegment(segment)) return err(argumentType("segment", 0));
    const v = bytesArg(valueHash, 1);
    return v.ok ? ok(internals.leafBits(this, segmentBitsOf(segment), v.value)) : v;
  }

  /** A branch's hash; absent fields are omitted. Arguments are checked as {@link leafHash} checks them. */
  branchHash(segment: Segment, valueHash: Uint8Array | undefined, left: Uint8Array | undefined, right: Uint8Array | undefined): Result<Uint8Array, TypeMismatch> {
    if (!HASHING.has(this)) return err(notAHashing());
    if (!isSegment(segment)) return err(argumentType("segment", 0));
    // every argument's type in O(1), in argument order, before any is copied
    for (const [x, position] of [[valueHash, 1], [left, 2], [right, 3]] as const) if (x !== undefined && bytesLength(x) === undefined) return err(argumentType("bytes", position));
    const v = optionalBytes(valueHash, 1);
    if (!v.ok) return v;
    const l = optionalBytes(left, 2);
    if (!l.ok) return l;
    const r = optionalBytes(right, 3);
    return r.ok ? ok(internals.branchBits(this, segmentBitsOf(segment), v.value, l.value, r.value)) : r;
  }
}
Object.freeze(TrieHashing);
Object.freeze(TrieHashing.prototype);

// ------------------------------------------------------------------ partial tries (section 4)

/** A node of a partial trie. */
type ProofNode =
  | { readonly kind: "stub"; readonly hash: Uint8Array }
  | { readonly kind: "leaf"; readonly segment: B.Bits; readonly value: Uint8Array }
  | { readonly kind: "branch"; readonly segment: B.Bits; readonly value: Uint8Array | undefined; readonly left: ProofNode | undefined; readonly right: ProofNode | undefined };

type Branch = Extract<ProofNode, { kind: "branch" }>;

const validBranch = (value: Uint8Array | undefined, children: number): boolean => children === 2 || (children === 1 && value !== undefined);

/** A branch record waiting for its children while decoding. */
interface Open {
  readonly segment: B.Bits;
  readonly value: Uint8Array | undefined;
  readonly wantLeft: boolean;
  readonly wantRight: boolean;
  readonly left: ProofNode | undefined;
}

let topOf!: (p: TrieProof) => ProofNode | undefined;
let isProof!: (x: unknown) => x is TrieProof;
let createProof!: (top: ProofNode | undefined) => TrieProof;


/** A decoded, well-formed partial trie (not yet checked against a root). An empty proof is the proof of the empty trie. */
export class TrieProof {
  readonly #top: ProofNode | undefined;
  private constructor(token: Token, top: ProofNode | undefined) {
    this.#top = token === TOKEN ? top : undefined;
    if (token === TOKEN) PROOF.stamp(this);
    Object.freeze(this);
  }

  /** Whether this is the proof of the empty trie. */
  get isEmpty(): boolean {
    return this.#top === undefined;
  }

  static {
    topOf = (p) => p.#top;
    isProof = (x): x is TrieProof => PROOF.has(x);
    createProof = (top) => new TrieProof(TOKEN, top);
  }

  /**
   * A proof from its canonical value: the flat pre-order array of `trie-proof` records (trie.md section 5). A value
   * heavier than `MAX_PROOF_WEIGHT` is `Encoding`, refused before it is decoded. What is not a `TrieHashing` or a
   * canonical value is a `TypeMismatch`.
   */
  static decode(hashing: TrieHashing, value: Value): Result<TrieProof, Refusal> {
    const h = hashingArg(hashing, 0);
    if (!h.ok) return h;
    const v = valueArg(value, 1);
    return v.ok ? decodeProof(h.value, v.value) : v;
  }

  /**
   * A proof from its typed records, rebuilt with an explicit stack: trailing records, missing children, a mask
   * inconsistent with the branch invariant, bad segments and digests of the wrong size are `Encoding` errors. The
   * records are the caller's: an array read by index, each record's fields read once (a field of the wrong type is a
   * `TypeMismatch`), its bytes read through plain views and copied as the proof keeps them (segment bytes past
   * `MAX_PROOF_WEIGHT`, which no proof within it holds, kept as their length). Records whose value would weigh over
   * `MAX_PROOF_WEIGHT` are `Encoding`, the refusal {@link TrieProof.decode} gives their value, counted
   * ({@link withinProofWeight}) once their types are read, before a record is checked or a node built.
   */
  static fromRecords(hashing: TrieHashing, records: models.trie.TrieProof): Result<TrieProof, Refusal> {
    const h = hashingArg(hashing, 0);
    if (!h.ok) return h;
    const rs = readArray(records, "array", 1, recordArg(h.value.size, 1));
    return rs.ok ? fromRecords(h.value, rs.value) : rs;
  }

  /** The canonical value: pre-order records, each branch followed by its present children, left first. */
  encode(): Result<Value, TrieError> {
    const out: models.trie.TrieRecord[] = [];
    const todo: ProofNode[] = this.#top === undefined ? [] : [this.#top];
    for (let n = todo.pop(); n !== undefined; n = todo.pop()) {
      switch (n.kind) {
        case "stub":
          out.push({ h: n.hash });
          break;
        case "leaf":
          out.push({ s: wireSegment(n.segment), v: n.value });
          break;
        case "branch": {
          const c = n.left !== undefined && n.right !== undefined ? "both" : n.left !== undefined ? "left" : "right";
          out.push(n.value === undefined ? { s: wireSegment(n.segment), c } : { s: wireSegment(n.segment), v: n.value, c });
          if (n.right !== undefined) todo.push(n.right);
          if (n.left !== undefined) todo.push(n.left);
        }
      }
    }
    // a proof every verifier would refuse is never emitted: refused by the encoder's budget before more is built
    const v = codec.encodeWithin(models.trie.TrieProof, out, MAX_PROOF_WEIGHT);
    if (v.ok) return v;
    return err(v.error.kind === "TooLarge" ? { kind: "TooLarge", limit: v.error.limit } : valueRefusal({ kind: "Canonical", cause: v.error }));
  }
}
Object.freeze(TrieProof);
Object.freeze(TrieProof.prototype);

function decodeProof(h: TrieHashing, value: Value): Result<TrieProof, TrieError> {
  const w = decodeInput(models.trie.TrieProof, value);
  return w.ok ? fromRecords(h, w.value) : err(valueRefusal({ kind: "Decode", failure: w.error }));
}

/**
 * Whether the value `records` encode (`trie-proof`, as a value's weight counts it) weighs at most `MAX_PROOF_WEIGHT`;
 * the count stops past it, and builds nothing. A map weighs 1 and each entry its one-letter key's 2 and its value's;
 * bytes weigh 1 and their length (an oversized field's measured length); a children code and a segment count weigh 1
 * (the schema bounds a count below `2^63`; a record with a larger one has no value, and its segment is refused when it
 * is checked). So a segment weighs `7 + |b|`, a stub `4 + |h|`, a leaf `6 + segment + |v|` and a branch
 * `6 + segment`, `3 + |v|` more with a value; the array weighs 1 more.
 */
function withinProofWeight(records: readonly MeasuredRecord[]): boolean {
  const limit = Number(MAX_PROOF_WEIGHT);
  let spent = 1;
  for (const r of records) {
    spent += recordWeight(r);
    if (spent > limit) return false;
  }
  return true;
}

const recordWeight = (r: MeasuredRecord): number => {
  if ("h" in r) return 4 + r.h.length;
  if (!("c" in r)) return 13 + r.s.b.length + r.v.length;
  return 13 + r.s.b.length + (r.v === undefined ? 0 : 3 + r.v.length);
};

/**
 * {@link TrieProof.fromRecords} of checked records: plain arrays, copied where the proof keeps them. Every entry point
 * (the static constructor, decoding, the versioned proofs' parts) comes through here, so records over
 * `MAX_PROOF_WEIGHT` are refused on each before a record is checked.
 */
function fromRecords(hashing: TrieHashing, records: readonly MeasuredRecord[]): Result<TrieProof, TrieError> {
  if (!withinProofWeight(records)) return err(valueRefusal({ kind: "Decode", failure: codec.overWeight(MAX_PROOF_WEIGHT) }));
  if (records.length === 0) return ok(createProof(undefined));
  const stack: Open[] = [];
  for (const [i, r] of records.entries()) {
    const rec = record(hashing, r, i);
    if (!rec.ok) return rec;
    if ("wantLeft" in rec.value) {
      stack.push(rec.value);
      continue;
    }
    // give the finished node to the innermost open branch, closing branches that become complete
    let node: ProofNode = rec.value;
    for (;;) {
      const o = stack.pop();
      if (o === undefined) return i === records.length - 1 ? ok(createProof(node)) : encoding({ kind: "TrailingRecords" });
      if (o.wantLeft && o.left === undefined) {
        if (o.wantRight) {
          stack.push({ ...o, left: node });
          break;
        }
        node = { kind: "branch", segment: o.segment, value: o.value, left: node, right: undefined };
      } else node = { kind: "branch", segment: o.segment, value: o.value, left: o.left, right: node };
    }
  }
  return encoding({ kind: "UnfinishedBranches" });
}

/**
 * A caller's trie record, its fields read once: a stub `{h}`, a leaf `{s, v}` or a branch `{s, v?, c}`. Each byte field
 * is copied as it is read, before the next getter runs: caller code a later read runs cannot change or detach it. A
 * digest longer than the hashing's `size`, or segment bytes longer than their count's width, is kept as its length
 * (never copied), which the records' checks refuse after every record's types, as they refuse any wrong size.
 */
const recordArg =
  (size: number, position: number) =>
  (r: unknown, i: number): Result<MeasuredRecord, TypeMismatch> => {
  const bad = err(argumentType("trieRecord", position, i));
  if (!isObject(r)) return bad;
  // each read guarded: a getter run by an earlier read may have revoked the record; no field's check takes REVOKED
  const h: unknown = readGuarded(r, "h");
  if (h !== undefined) {
    const hb = ownCopy(h, size);
    return hb === undefined ? bad : ok({ h: measured(hb) });
  }
  const s: unknown = readGuarded(r, "s");
  if (!isObject(s)) return bad;
  const n: unknown = readGuarded(s, "n");
  // kept: copied once, as the segment it becomes keeps it, within the byte width its count allows (bytes past it are
  // refused by their length as segmentBits words it, uncopied; one longer than a mode allows is refused when the proof
  // is checked, and one too heavy to encode when it is encoded)
  const b = ownCopy(readGuarded(s, "b"), typeof n === "bigint" ? Math.min(segmentWidth(n), Number(MAX_PROOF_WEIGHT)) : 0);
  // a count outside the wire form's range is no record's
  if (typeof n !== "bigint" || n < 0n || n > MAX_COUNT || b === undefined) return bad;
  const v: unknown = readGuarded(r, "v");
  const vb = v === undefined ? undefined : ownCopy(v, size);
  if (v !== undefined && vb === undefined) return bad;
  const c: unknown = readGuarded(r, "c");
  const seg = { n, b: measured(b) };
  if (c === undefined) return vb === undefined ? bad : ok({ s: seg, v: measured(vb) });
  if (c !== "left" && c !== "right" && c !== "both") return bad;
  return ok(vb === undefined ? { s: seg, c } : { s: seg, v: measured(vb), c });
};

const wireSegment = (s: B.Bits): models.trie.TrieSegment => ({ n: BigInt(s.length), b: s.bytes.slice(0, (s.length + 7) >> 3) });

/**
 * A digest of the hashing's size, copied, or `Encoding` naming it as `subject`: measured, so a length (one past its
 * bound, never copied) is refused here.
 */
function digestOf(hashing: TrieHashing, b: Measured, subject: DigestSubject): Result<Uint8Array, TrieError> {
  return isSized(b, hashing.size) ? ok(copyBytes(b)) : invalidDigest(hashing, subject, b.length);
}

/** A proof record's digest, by the record's pre-order index and its field. */
const recordDigest = (index: number, field: models.proofsErrors.TrieRecordField): DigestSubject => ({ kind: "Record", index, field });
/** A caller's value hash, by its entry's index. */
const valueHashAt = (index: number): DigestSubject => ({ kind: "ValueHash", index });

/** A trie record as a caller's object is read: each byte field copied, or the length of one past its bound. */
type MeasuredRecord =
  | { readonly h: Measured }
  | { readonly s: { readonly n: bigint; readonly b: Measured }; readonly v: Measured }
  | { readonly s: { readonly n: bigint; readonly b: Measured }; readonly v?: Measured; readonly c: "left" | "right" | "both" };

/** One typed record, the `index`th in pre-order: a finished node, or an open branch awaiting children. */
function record(hashing: TrieHashing, r: MeasuredRecord, index: number): Result<ProofNode | Open, TrieError> {
  if ("h" in r) {
    const h = digestOf(hashing, r.h, recordDigest(index, "stubHash"));
    return h.ok ? ok({ kind: "stub", hash: h.value }) : h;
  }
  const segment = segmentBits(r.s.n, r.s.b);
  if (!segment.ok) return segment;
  if (!("c" in r)) {
    const v = digestOf(hashing, r.v, recordDigest(index, "leafValue"));
    return v.ok ? ok({ kind: "leaf", segment: segment.value, value: v.value }) : v;
  }
  const value = r.v === undefined ? ok(undefined) : digestOf(hashing, r.v, recordDigest(index, "branchValue"));
  if (!value.ok) return value;
  const [wantLeft, wantRight] = r.c === "left" ? [true, false] : r.c === "right" ? [false, true] : [true, true];
  if (!validBranch(value.value, (wantLeft ? 1 : 0) + (wantRight ? 1 : 0))) return encoding({ kind: "BranchChildren" });
  return ok({ segment: segment.value, value: value.value, wantLeft, wantRight, left: undefined });
}

// ------------------------------------------------------------------ verification

/** A branch whose children are being hashed, and its left child's hash once that is known. */
interface Frame {
  readonly branch: Branch;
  readonly left: Uint8Array | undefined;
  /** Whether the child being hashed is the right one. */
  readonly inRight: boolean;
}

/** A key mode as a refusal names it. */
const modeOf = (mode: KeyMode): models.proofsErrors.TrieKeyMode => (mode.kind === "fixed" ? { kind: "Fixed", bytes: mode.bytes } : { kind: "Variable", maxBytes: mode.bytes });

/**
 * What the mode decides over the whole partial trie (section 4, check 2), before any node is hashed, as Rust checks it:
 * each node in pre-order, by where its segment ends (a branch's children, then its value, then its depth), with an
 * explicit stack of the nodes still to check, each with the bit it starts at. The first node refused is the first in
 * pre-order.
 */
function checkStructure(mode: KeyMode, top: ProofNode): Result<undefined, TrieError> {
  const todo: (readonly [node: ProofNode, depth: number])[] = [[top, 0]];
  for (let next = todo.pop(); next !== undefined; next = todo.pop()) {
    const [node, depth] = next;
    if (node.kind === "stub") continue;
    const end = depth + node.segment.length;
    if (node.kind === "leaf") {
      const keyLength = mode.kind === "fixed" ? end === mode.maxBits : end <= mode.maxBits && end % 8 === 0;
      if (!keyLength) return invalidProof({ kind: "LeafEnd", bit: BigInt(end), mode: modeOf(mode) });
      continue;
    }
    const children = (node.left === undefined ? 0 : 1) + (node.right === undefined ? 0 : 1);
    if (!validBranch(node.value, children)) return invalidProof({ kind: "BranchChildren" });
    if (node.value !== undefined && (!mode.allowsBranchValues || end % 8 !== 0 || end > mode.maxBits)) return invalidProof({ kind: "BranchValue", bit: BigInt(end), mode: modeOf(mode) });
    if (end + 1 > mode.maxBits) return invalidProof({ kind: "BranchDepth", bit: BigInt(end), mode: modeOf(mode) });
    // the right child below the left, so the left subtree is checked first
    if (node.right !== undefined) todo.push([node.right, end + 1]);
    if (node.left !== undefined) todo.push([node.left, end + 1]);
  }
  return ok(undefined);
}

/**
 * The hash of a partial trie {@link checkStructure} has passed (section 3): post-order, with an explicit stack of the
 * branches whose children are being hashed. The top's hash is the one known when that stack is empty.
 */
function hashProof(hashing: TrieHashing, top: ProofNode): Uint8Array {
  const open: Frame[] = [];
  let node = top;
  for (;;) {
    // a branch has a child once its structure has passed: it is descended into
    const child = node.kind === "branch" ? (node.left ?? node.right) : undefined;
    if (node.kind === "branch" && child !== undefined) {
      open.push({ branch: node, left: undefined, inRight: node.left === undefined });
      node = child;
      continue;
    }
    let hash =
      node.kind === "stub"
        ? node.hash
        : node.kind === "leaf"
          ? internals.leafBits(hashing, node.segment, node.value)
          : internals.branchBits(hashing, node.segment, node.value, undefined, undefined);
    // up to the next branch whose right child is still to be hashed, combining each finished branch on the way
    for (;;) {
      const f = open.pop();
      if (f === undefined) return hash;
      const right = f.branch.right;
      if (!f.inRight && right !== undefined) {
        open.push({ branch: f.branch, left: hash, inRight: true });
        node = right;
        break;
      }
      hash = internals.branchBits(hashing, f.branch.segment, f.branch.value, f.inRight ? f.left : hash, f.inRight ? hash : undefined);
    }
  }
}

/**
 * A trusted root not of the hashing's size: the root's `Encoding`, named by its length (one past the size is never
 * copied, so a root of any length is never hex-encoded whole), refused before the proof is decoded or hashed
 * (docs/specs/conformance.md sections 5 and 8).
 */
const rootWidth = (h: TrieHashing, length: number): Result<never, TrieError> => invalidDigest(h, ROOT, length);

/** A caller's root as {@link rootArg} measured it, narrowed to a digest of the hashing's size, or {@link rootWidth}. */
const rootDigest = (h: TrieHashing, root: Measured): Result<Uint8Array, TrieError> => (isSized(root, h.size) ? ok(root) : rootWidth(h, root.length));

/**
 * {@link verify} with a root mismatch as the error `RootMismatch` (as Scala's `TrieProofs.verify`), for composed checks.
 * What is not a `TrieHashing`, a `KeyMode`, a `Uint8Array` root or a `TrieProof` is a `TypeMismatch`; a root not of the
 * hashing's size is `Encoding`, before the proof is hashed (cheap checks first, conformance.md section 5).
 */
export function check(hashing: TrieHashing, mode: KeyMode, root: Uint8Array, proof: TrieProof): Result<VerifiedTrieProof, Refusal> {
  // each check allocates nothing but the root's snapshot; a refusal is a shared constant
  if (!isHashing(hashing)) return err(argumentType("trieHashing", 0));
  if (!isMode(mode)) return err(argumentType("keyMode", 1));
  // within the digest size: a longer root is measured, never copied, and refused by its width
  const r = ownCopy(root, hashing.size);
  if (r === undefined) return err(argumentType("bytes", 2));
  if (!isProof(proof)) return err(argumentType("trieProof", 3));
  return typeof r === "number" ? rootWidth(hashing, r) : checkOf(hashing, mode, r, proof);
}

/** A proof checked against owned root bytes: the root's width first, before the proof is hashed; then its root. */
function checkOf(hashing: TrieHashing, mode: KeyMode, root: Uint8Array, proof: TrieProof): Result<VerifiedTrieProof, TrieError> {
  if (root.length !== hashing.size) return rootWidth(hashing, root.length);
  const top = topOf(proof);
  // the whole structure first, then the hash: no node is hashed before a later one is refused
  const structure = top === undefined ? ok(undefined) : checkStructure(mode, top);
  if (!structure.ok) return structure;
  const computed = top === undefined ? hashing.empty : hashProof(hashing, top);
  return bytesEqual(computed, root) ? ok(createVerified(mode, top)) : err({ kind: "RootMismatch", expected: toHexOf(root), computed: toHexOf(computed) });
}

/**
 * Checks a proof against a trusted root (section 4): the verified proof; `null` when it is a well-formed proof of
 * another trie (a root mismatch, the JLVM's `false`); an error when it breaks the structure or the mode. Arguments are
 * checked as {@link check} checks them.
 */
export function verify(hashing: TrieHashing, mode: KeyMode, root: Uint8Array, proof: TrieProof): Result<VerifiedTrieProof | null, Refusal> {
  const r = check(hashing, mode, root, proof);
  return !r.ok && r.error.kind === "RootMismatch" ? ok(null) : r;
}

/** What a lookup proves: the key's value hash, its absence, or nothing (the proof does not reach it). */
export type Lookup = { readonly kind: "present"; readonly valueHash: Uint8Array } | { readonly kind: "absent" } | { readonly kind: "notCovered" };

/** An entry of a listing: a key and its value hash. */
export interface TrieEntry {
  readonly key: Uint8Array;
  readonly valueHash: Uint8Array;
}

/** A complete listing in key order, or nothing (a stub lies inside the query). */
export type Listing = { readonly kind: "listed"; readonly entries: readonly TrieEntry[] } | { readonly kind: "notCovered" };

// shared answers, frozen: one a caller changed would answer every later lookup
const ABSENT: Lookup = Object.freeze({ kind: "absent" });
const NOT_COVERED: Lookup & Listing = Object.freeze({ kind: "notCovered" });
const listed = (entries: readonly TrieEntry[]): Listing => ({ kind: "listed", entries });

let createVerified!: (mode: KeyMode, top: ProofNode | undefined) => VerifiedTrieProof;
/** A lookup of an owned `key` (through core's boundary), read by index only. */
let lookupOf!: (v: VerifiedTrieProof, key: Uint8Array) => Result<Lookup, TrieError>;
let verifiedTop!: (v: VerifiedTrieProof) => ProofNode | undefined;

/**
 * A query's prefix or bound, copied before its claim is read: caller code a claim's getter (or a Proxy's trap) runs
 * cannot change the query the claim is compared with. Every key of `mode` is at most `mode.bytes` long, so bytes past
 * the first `mode.bytes + 1` decide no comparison with one (a prefix that long matches none; a bound that long is
 * after every key it begins): only those are copied.
 */
function queryArg(mode: KeyMode, x: unknown, position: number): Result<Uint8Array, TypeMismatch> {
  const own = ownCopyPrefix(x, mode.bytes + 1);
  return own === undefined ? err(argumentType("bytes", position)) : ok(own);
}

/**
 * A trusted root, copied through core's boundary (caller code a later read runs cannot change it): one longer than the
 * hashing's digest is kept as its length (never copied). {@link rootDigest} refuses its width once every argument's
 * type is checked, before the key's, the claims' and the proof's checks (cheap checks first, conformance.md section 5).
 */
function rootArg(h: TrieHashing, root: unknown, position: number): Result<Measured, TypeMismatch> {
  const own = ownCopy(root, h.size);
  return own === undefined ? err(argumentType("bytes", position)) : ok(measured(own));
}

/** An optional query bound, `undefined` or copied as {@link queryArg} copies one. */
function optionalQueryArg(mode: KeyMode, x: unknown, position: number): Result<Uint8Array | undefined, TypeMismatch> {
  return x === undefined ? ok(undefined) : queryArg(mode, x, position);
}

/**
 * A caller's claimed listing: an array of `{key, valueHash}` objects, each field read once, copied as read. A claimed
 * key is compared with keys of at most `mode.bytes`, and a claimed digest with digests of at most `MAX_OUTPUT_SIZE`, so
 * only the bytes that decide those comparisons (one past each bound) are copied: a longer claim compares as it would.
 */
const claimedArg = (mode: KeyMode, claimed: unknown, position: number): Result<TrieEntry[], TypeMismatch> =>
  readArray(claimed, "array", position, (e, i) => {
    if (!isObject(e)) return err(argumentType("trieEntry", position, i));
    // copied as read: caller code run by a later read (a getter, a Proxy's trap) cannot change an earlier entry
    const key = ownCopyPrefix(readGuarded(e, "key"), mode.bytes + 1);
    const valueHash = ownCopyPrefix(readGuarded(e, "valueHash"), MAX_OUTPUT_SIZE + 1);
    return key === undefined || valueHash === undefined ? err(argumentType("trieEntry", position, i)) : ok({ key, valueHash });
  });

/** What a partial trie proves once its root has been checked: only {@link verify} makes one. */
export class VerifiedTrieProof {
  readonly #top: ProofNode | undefined;
  private constructor(
    token: Token,
    readonly mode: KeyMode,
    top: ProofNode | undefined,
  ) {
    // without the token the caller's tree is never kept, and no method answers for the instance
    this.#top = token === TOKEN ? top : undefined;
    if (token === TOKEN) VERIFIED.stamp(this);
    Object.freeze(this);
  }

  static {
    createVerified = (mode, top) => new VerifiedTrieProof(TOKEN, mode, top);
    verifiedTop = (v) => v.#top;
    lookupOf = (v, key) => {
      // the key is owned (core's boundary: one copy), so the walk, which reads a byte twice (a branch bit, then its
      // segment), reads one snapshot
      const valid = checkKeyLength(v.mode, key.length);
      return valid.ok ? ok(lookupPath(v.#top, { bytes: key, length: key.length * 8 })) : valid;
    };
    internals.lookup = (v, key) => lookupOf(v, key);
    internals.prefix = (v, prefix) => listingOf(L.listPrefix(v.#top, prefix));
    internals.range = (v, from, until) => listingOf(L.listRange(v.#top, from, until));
  }

  /**
   * The value hash at `key`, its absence, or not covered; a key invalid for the mode is `InvalidKey`, and what is not a
   * `Uint8Array` is a `TypeMismatch`. The key's internal length (never its `length` property) decides both its
   * validity and the walk, which reads it by index only: O(1) to check, and nothing allocated.
   */
  lookup(key: Uint8Array): Result<Lookup, Refusal> {
    if (!VERIFIED.has(this)) return err(notVerified());
    // through core's boundary within the mode's bound, with no wrapper allocated: the walk reads one snapshot
    const k = ownCopy(key, this.mode.bytes);
    if (k === undefined) return err(argumentType("bytes", 0));
    if (typeof k !== "number") return lookupOf(this, k);
    // longer than the mode allows: refused as the mode words it, uncopied (it never passes the check)
    const refused = checkKeyLength(this.mode, k);
    return refused.ok ? err(argumentType("bytes", 0)) : refused;
  }

  /** Every entry whose key starts with `prefix`, in key order, if the proof covers the whole subtree. */
  prefix(prefix: Uint8Array): Result<Listing, TypeMismatch> {
    if (!VERIFIED.has(this)) return err(notVerified());
    // copied: the walk reads the prefix's bytes more than once, and shared memory could change between the reads
    const p = queryArg(this.mode, prefix, 0);
    return p.ok ? ok(internals.prefix(this, p.value)) : p;
  }

  /**
   * Every entry with `from <= key < until` (bitwise order, a prefix first; no `until` is unbounded), if no stub meets
   * the range. A covered listing is complete, including an empty one. Bounds that are not `Uint8Array`s (an absent
   * `until` aside) are a `TypeMismatch`.
   */
  range(from: Uint8Array, until?: Uint8Array): Result<Listing, TypeMismatch> {
    if (!VERIFIED.has(this)) return err(notVerified());
    // copied, as a prefix is: the walk reads each bound's bytes more than once
    const f = queryArg(this.mode, from, 0);
    if (!f.ok) return f;
    const u = optionalQueryArg(this.mode, until, 1);
    return u.ok ? ok(internals.range(this, f.value, u.value)) : u;
  }

  /**
   * Whether `claimed`, in key order, is exactly the listing under `prefix`, compared entry by entry as the walk reaches
   * each key, without building the listing; `NotCovered` if a stub lies under the prefix. A claim that is not an array
   * of `TrieEntry` objects of `Uint8Array`s (each read once, by index) is a `TypeMismatch`.
   */
  listsPrefix(prefix: Uint8Array, claimed: readonly TrieEntry[]): Result<boolean, Refusal> {
    if (!VERIFIED.has(this)) return err(notVerified());
    // the prefix copied first: reading the claim may run caller code, which cannot then change the query
    const p = queryArg(this.mode, prefix, 0);
    if (!p.ok) return p;
    const c = claimedArg(this.mode, claimed, 1);
    return c.ok ? verdictOf("prefix", L.listsPrefix(this.#top, p.value, c.value)) : c;
  }

  /** Whether `claimed`, in key order, is exactly the listing of `[from, until)`, as {@link listsPrefix} compares it. */
  listsRange(from: Uint8Array, until: Uint8Array | undefined, claimed: readonly TrieEntry[]): Result<boolean, Refusal> {
    if (!VERIFIED.has(this)) return err(notVerified());
    // the bounds copied first: reading the claim may run caller code, which cannot then change the query
    const f = queryArg(this.mode, from, 0);
    if (!f.ok) return f;
    const u = optionalQueryArg(this.mode, until, 1);
    if (!u.ok) return u;
    const c = claimedArg(this.mode, claimed, 2);
    return c.ok ? verdictOf("range", L.listsRange(this.#top, f.value, u.value, c.value)) : c;
  }
}
Object.freeze(VerifiedTrieProof);
Object.freeze(VerifiedTrieProof.prototype);

/** The lookup of a plain path, already checked against the mode. */
function lookupPath(top: ProofNode | undefined, path: B.Bits): Lookup {
  let node = top;
  let at = 0;
  while (node !== undefined) {
    switch (node.kind) {
      case "stub":
        return NOT_COVERED;
      case "leaf":
        return node.segment.length === path.length - at && B.startsWithAt(path, at, node.segment) ? { kind: "present", valueHash: copyBytes(node.value) } : ABSENT;
      case "branch": {
        if (!B.startsWithAt(path, at, node.segment)) return ABSENT;
        at += node.segment.length;
        if (at === path.length) return node.value === undefined ? ABSENT : { kind: "present", valueHash: copyBytes(node.value) };
        const next: ProofNode | undefined = B.bit(path, at) ? node.right : node.left;
        if (next === undefined) return ABSENT;
        node = next;
        at += 1;
      }
    }
  }
  return ABSENT;
}

const listingOf = (entries: readonly TrieEntry[] | undefined): Listing => (entries === undefined ? NOT_COVERED : listed(entries));

/** A listing's verdict, or `NotCovered` naming the query asked (a prefix's or a range's listing). */
const verdictOf = (query: models.proofsErrors.TrieQuery, v: boolean | undefined): Result<boolean, TrieError> => (v === undefined ? err({ kind: "NotCovered", query }) : ok(v));

// ------------------------------------------------------------------ JLVM operations (jlvm.md section 6)

/** A claimed entry: a key and its value (never null), committed by `commit(v)`. */
export type ClaimedEntry = readonly [Uint8Array, Value];

/**
 * The refusal of the profile and proof every JLVM operation starts from (a hashing, a mode and a proof value), or
 * `undefined` when all three are of their types: nothing is allocated for a check that passes.
 */
/** The refusal of an operation's hashing (argument 0), mode (1) or proof (argument `proofAt`), or `undefined`. */
function refuseOp(hashing: unknown, mode: unknown, proof: unknown, proofAt: number): Err<TypeMismatch> | undefined {
  if (!isHashing(hashing)) return err(argumentType("trieHashing", 0));
  if (!isMode(mode)) return err(argumentType("keyMode", 1));
  return isValue(proof) ? undefined : err(argumentType("value", proofAt));
}

/** The proof decoded and checked against a root already of the hashing's size: a root mismatch is `null`. */
function verified(hashing: TrieHashing, mode: KeyMode, root: Uint8Array, proof: Value): Result<VerifiedTrieProof | null, TrieError> {
  const p = decodeProof(hashing, proof);
  if (!p.ok) return p;
  const v = checkOf(hashing, mode, root, p.value);
  return !v.ok && v.error.kind === "RootMismatch" ? ok(null) : v;
}

/** A claimed value, the argument at `position`: `null` (absence), or a canonical value; anything else is a `TypeMismatch`. */
const claimArg = (value: unknown, position: number): Result<Value | null, TypeMismatch> => (value === null ? ok(null) : valueArg(value, position));

const isAbsence = (v: Value | null): boolean => v === null || v.kind === "null";

/**
 * `trie_verify [mode, root, key, value, proof]`: whether `key` holds `value` (a null value claims absence). A
 * well-formed proof of another trie is `false`; malformed input, and a proof that does not reach the key, are errors.
 * Every argument's type is checked first: the key is read by its internal length, and a value that is neither `null`
 * nor a canonical value (an object posing as a null value included) is a `TypeMismatch`, never a claim of absence.
 * Then each argument's shape, in order (the root's width, the key's length, the claim's weight), before the proof is
 * decoded (cheap checks first, conformance.md section 5).
 */
export function trieVerify(hashing: TrieHashing, mode: KeyMode, root: Uint8Array, key: Uint8Array, value: Value | null, proof: Value): Result<boolean, Refusal> {
  const refused = refuseOp(hashing, mode, proof, 5);
  if (refused !== undefined) return refused;
  const h = hashing;
  const m = mode;
  const p = proof;
  const r = rootArg(h, root, 2);
  if (!r.ok) return r;
  // the key through core's boundary within the mode's bound (one copy, so the walk reads one snapshot; a longer one
  // kept as its length): its length checked after the claim's type, as before
  const own = ownCopy(key, m.bytes);
  if (own === undefined) return err(argumentType("bytes", 3));
  const k = measured(own);
  const claim = claimArg(value, 4);
  if (!claim.ok) return claim;
  const rd = rootDigest(h, r.value);
  if (!rd.ok) return rd;
  const valid = checkKeyLength(m, k.length);
  if (!valid.ok) return valid;
  // a key past the mode's bound never passes the length check above: this narrows it to bytes
  if (!isMeasuredBytes(k)) return err(argumentType("bytes", 3));
  const c = claimsWithin(claim.value === null || claim.value.kind === "null" ? [] : [claim.value]);
  if (!c.ok) return c;
  const v = verified(h, m, rd.value, p);
  if (!v.ok || v.value === null) return v.ok ? ok(false) : v;
  const l = lookupOf(v.value, k);
  if (!l.ok) return l;
  switch (l.value.kind) {
    case "present": {
      if (claim.value === null || isAbsence(claim.value)) return ok(false);
      const vh = internals.valueHash(h, claim.value);
      return vh.ok ? ok(bytesEqual(vh.value, l.value.valueHash)) : vh;
    }
    case "absent":
      return ok(isAbsence(claim.value));
    case "notCovered":
      return err({ kind: "NotCovered", query: "key" });
  }
}

/** A claimed entry as read: its key copied, or the length of one longer than the mode allows (never copied). */
type ClaimedRead = readonly [Measured, Value];

/**
 * A caller's claimed entries: an array of `[key, value]` arrays, read by index. Each key is copied within the mode's
 * bound: a longer one is kept as its length alone, never copied, and refused as `InvalidKey` where every key is
 * checked, in the order the refusals are pinned across SDKs (every entry's types first, then each entry's null value
 * before its key, refusals_v3.json).
 */
/** A caller's claimed entries, the argument at `position`: an array of `[key, value]` pairs, each read once, by index. */
const entriesArg = (mode: KeyMode, entries: unknown, position: number): Result<ClaimedRead[], TypeMismatch> =>
  readArray(entries, "array", position, (e, i) => {
    const pair = readPair(e);
    if (pair === undefined) return err(argumentType("keyValue", position, i));
    const key = ownCopy(readGuarded(pair, 0), mode.bytes);
    if (key === undefined) return err(argumentType("keyValue", position, i));
    const value: unknown = readGuarded(pair, 1);
    return isValue(value) ? ok([measured(key), value] as const) : err(argumentType("keyValue", position, i));
  });

/** Claimed entries checked: each null value, then each key's length, then their weight together. None is hashed here. */
function claimedEntries(mode: KeyMode, entries: readonly ClaimedRead[]): Result<readonly (readonly [Uint8Array, Value])[], Refusal> {
  const owned: (readonly [Uint8Array, Value])[] = [];
  for (const [key, value] of entries) {
    if (value.kind === "null") return encoding({ kind: "NullEntryValue" });
    const k = checkKeyLength(mode, key.length);
    if (!k.ok) return k;
    // a key past the mode's bound never passes the length check above
    if (isMeasuredBytes(key)) owned.push([key, value]);
  }
  const c = claimsWithin(owned.map(([, value]) => value));
  return c.ok ? ok(owned) : c;
}

/** Checked entries, each value committed: only once the proof has verified (cheap checks first). */
function hashedEntries(hashing: TrieHashing, owned: readonly (readonly [Uint8Array, Value])[]): Result<readonly TrieEntry[], Refusal> {
  const out: TrieEntry[] = [];
  for (const [key, value] of owned) {
    const h = internals.valueHash(hashing, value);
    if (!h.ok) return h;
    out.push({ key, valueHash: h.value });
  }
  return ok(out);
}

/**
 * `trie_prefix_verify [mode, root, prefix, entries, proof]`: whether `entries`, in key order, are exactly the trie's
 * under `prefix`. Every argument's type is checked first; the entries are read by index, once each. Then the root's
 * width, then the entries (each null value, then each key, then their weight), before the proof is decoded.
 */
export function triePrefixVerify(hashing: TrieHashing, mode: KeyMode, root: Uint8Array, prefix: Uint8Array, entries: readonly ClaimedEntry[], proof: Value): Result<boolean, Refusal> {
  const refused = refuseOp(hashing, mode, proof, 5);
  if (refused !== undefined) return refused;
  const h = hashing;
  const m = mode;
  const p = proof;
  // copied: caller code that later reads run (an entry's getter, a Proxy's trap) cannot change the trusted root
  const rr = rootArg(h, root, 2);
  if (!rr.ok) return rr;
  const r = rr.value;
  // the prefix copied before the entries are read: caller code reading them runs cannot then change the query
  const pre = queryArg(m, prefix, 3);
  if (!pre.ok) return pre;
  const given = entriesArg(m, entries, 4);
  if (!given.ok) return given;
  const rd = rootDigest(h, r);
  if (!rd.ok) return rd;
  const checked = claimedEntries(m, given.value);
  if (!checked.ok) return checked;
  const v = verified(h, m, rd.value, p);
  if (!v.ok || v.value === null) return v.ok ? ok(false) : v;
  const claimed = hashedEntries(h, checked.value);
  if (!claimed.ok) return claimed;
  return verdictOf("prefix", L.listsPrefix(verifiedTop(v.value), pre.value, claimed.value));
}

/** `trie_range_verify [mode, root, from, until, entries, proof]`: `until` null is unbounded. Checked as {@link triePrefixVerify}. */
export function trieRangeVerify(
  hashing: TrieHashing,
  mode: KeyMode,
  root: Uint8Array,
  from: Uint8Array,
  until: Uint8Array | null,
  entries: readonly ClaimedEntry[],
  proof: Value,
): Result<boolean, Refusal> {
  const refused = refuseOp(hashing, mode, proof, 6);
  if (refused !== undefined) return refused;
  const h = hashing;
  const m = mode;
  const p = proof;
  // copied: caller code that later reads run (an entry's getter, a Proxy's trap) cannot change the trusted root
  const rr = rootArg(h, root, 2);
  if (!rr.ok) return rr;
  const r = rr.value;
  // the bounds copied before the entries are read, as triePrefixVerify copies its prefix
  const f = queryArg(m, from, 3);
  if (!f.ok) return f;
  const u = until === null ? ok(undefined) : queryArg(m, until, 4);
  if (!u.ok) return u;
  const given = entriesArg(m, entries, 5);
  if (!given.ok) return given;
  const rd = rootDigest(h, r);
  if (!rd.ok) return rd;
  const checked = claimedEntries(m, given.value);
  if (!checked.ok) return checked;
  const v = verified(h, m, rd.value, p);
  if (!v.ok || v.value === null) return v.ok ? ok(false) : v;
  const claimed = hashedEntries(h, checked.value);
  if (!claimed.ok) return claimed;
  return verdictOf("range", L.listsRange(verifiedTop(v.value), f.value, u.value, claimed.value));
}

// ------------------------------------------------------------------ building

type BuildTask = { readonly lo: number; readonly hi: number; readonly offset: number } | { readonly segment: B.Bits; readonly value: Uint8Array | undefined; readonly left: boolean; readonly right: boolean };

/**
 * The root of the trie holding `entries` (later duplicates win): the same root as inserting them in any order, since
 * the shape is a function of the key set. Built bottom-up over the sorted keys with an explicit stack. `entries` is
 * read once, as `for...of` reads it (its iterator closed on a refusal); each entry must be a `[key, valueHash]` array of
 * `Uint8Array`s (read by index, each copied), and anything else is a `TypeMismatch`.
 */
export function trieRoot(hashing: TrieHashing, mode: KeyMode, entries: Iterable<readonly [Uint8Array, Uint8Array]>): Result<Uint8Array, Refusal> {
  const h = hashingArg(hashing, 0);
  if (!h.ok) return h;
  const m = modeArg(mode, 1);
  if (!m.ok) return m;
  const notEntry = (i: number): Err<TypeMismatch> => err(argumentType("keyValueHash", 2, i));
  // each entry checked in full as it is read, before the next is: a key invalid for the mode, or a digest not of the
  // hashing's size, is refused by its internal length (never copied) and the iterator closed, with nothing more read
  const given = readIterable<readonly [Uint8Array, Uint8Array], Refusal>(entries, 2, (e, i) => {
    const pair = readPair(e);
    if (pair === undefined) return notEntry(i);
    // copied as read (an iterator may hand out one buffer again with new contents), within the mode's bound
    const key = ownCopy(readGuarded(pair, 0), m.value.bytes);
    if (key === undefined) return notEntry(i);
    const valid = checkKeyLength(m.value, typeof key === "number" ? key : key.length);
    if (!valid.ok) return valid;
    const valueHash = ownCopy(readGuarded(pair, 1), h.value.size);
    if (valueHash === undefined || typeof key === "number") return notEntry(i);
    const vn = typeof valueHash === "number" ? valueHash : valueHash.length;
    if (typeof valueHash === "number" || vn !== h.value.size) return invalidDigest(h.value, valueHashAt(i), vn);
    return ok([key, valueHash] as const);
  });
  return given.ok ? trieRootOf(h.value, m.value, given.value) : given;
}

/** {@link trieRoot} of plain entries, their keys owned. */
function trieRootOf(hashing: TrieHashing, mode: KeyMode, entries: readonly (readonly [Uint8Array, Uint8Array])[]): Result<Uint8Array, TrieError> {
  const given: (readonly [Uint8Array, Uint8Array])[] = [];
  for (const [i, [key, valueHash]] of entries.entries()) {
    const k = checkKey(mode, key);
    if (!k.ok) return k;
    const v = digestOf(hashing, valueHash, valueHashAt(i));
    if (!v.ok) return v;
    given.push([key, v.value]);
  }
  // for byte strings, bitwise order with a prefix first is unsigned lexicographic byte order; the sort is stable, so
  // the last of a run of equal keys is the latest
  given.sort((a, b) => compareBytes(a[0], b[0]));
  const sorted = given.filter((e, i) => {
    const next = given[i + 1];
    return next === undefined || !bytesEqual(next[0], e[0]);
  });
  if (sorted.length === 0) return ok(hashing.empty);
  const keys = sorted.map(([k]) => B.bitsOf(k));
  const values = sorted.map(([, v]) => v);
  const tasks: BuildTask[] = [{ lo: 0, hi: sorted.length, offset: 0 }];
  const done: Uint8Array[] = [];
  const keyAt = (i: number): B.Bits => keys[i] ?? B.EMPTY_BITS;
  for (let t = tasks.pop(); t !== undefined; t = tasks.pop()) {
    if ("segment" in t) {
      const right = t.right ? done.pop() : undefined;
      const left = t.left ? done.pop() : undefined;
      done.push(internals.branchBits(hashing, t.segment, t.value, left, right));
      continue;
    }
    const first = keyAt(t.lo);
    if (t.hi - t.lo === 1) {
      done.push(internals.leafBits(hashing, B.drop(first, t.offset), values[t.lo] ?? new Uint8Array(0)));
      continue;
    }
    // sorted keys share what the first and last share; a key ending there sorts first, then bit 0, then bit 1
    const pos = t.offset + B.commonPrefixFrom(first, t.offset, keyAt(t.hi - 1), t.offset);
    const here = first.length === pos;
    const restStart = here ? t.lo + 1 : t.lo;
    let split = restStart;
    while (split < t.hi && !B.bit(keyAt(split), pos)) split++;
    const [left, right] = [split > restStart, t.hi > split];
    tasks.push({ segment: B.slice(first, t.offset, pos), value: here ? values[t.lo] : undefined, left, right });
    if (right) tasks.push({ lo: split, hi: t.hi, offset: pos + 1 });
    if (left) tasks.push({ lo: restStart, hi: split, offset: pos + 1 });
  }
  const root = done.pop();
  return root === undefined ? err({ kind: "InvalidNode", reason: "builderState" }) : ok(root);
}

// a caller importing trie-internal.js by its URL can call this: a node keeps copies of a record's bytes (segmentBits,
// digestOf), never the caller's arrays
internals.fromRecords = fromRecords;
internals.isProof = isProof;
internals.check = checkOf;
internals.trieRoot = trieRootOf;

// Published whole, then frozen, so no code (a module importing trie-internal.ts by its URL included) can replace an
// operation the replica and the versioned trie call. Each slot is defined, never assigned: one a module loaded earlier
// put there (an accessor, say) is replaced, or, if it cannot be, this module fails to load and nothing runs.
Object.freeze(Object.defineProperties(TRIE, Object.getOwnPropertyDescriptors(internals)));
