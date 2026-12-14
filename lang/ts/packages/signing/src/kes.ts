/**
 * Key-evolving signatures (`kes.md`): the dilf4s sum and product compositions over a hash `H`, and Cardano's SumKES.
 * Keys are immutable values: evolving returns a new key. Their bytes never print.
 */
import { err, models, ok, type Err, type HashAlgorithm, type Result, type TypeMismatch } from "@kd5ujc/dilf4s-core";
import { argumentType, isAlgorithm, isBytes, mint, outputSizeOf, ownCopy, receiverType } from "@kd5ujc/dilf4s-core/internal";
import { ed25519 as noble } from "@noble/curves/ed25519.js";
import { blake2b } from "@noble/hashes/blake2.js";

import { signSeed, verifyLibsodiumRule, verifyZip215 } from "./ed25519.js";
import type { KesError, ZeroNonce } from "./errors.js";
import { INSPECT } from "./keys.js";
import { INTERNAL, type Internal } from "./internal/token.js";
import { messageOf, movedTo, verdict } from "./internal/check.js";
import { concat, copy, equal, isZero } from "./internal/bytes.js";
import { literalTaggedHash, TAGS } from "./internal/tags.js";

/** The greatest height: of a sum tree, or of a product's super and sub heights together. */
const MAX_HEIGHT = models.limits.KES_MAX_HEIGHT;
/** The greatest Cardano `SumKES` depth: `Sum7KES`. */
const CARDANO_MAX_DEPTH = models.limits.CARDANO_KES_MAX_DEPTH;

const ZERO32 = new Uint8Array(32);
const leafVk = (seed: Uint8Array): Uint8Array => noble.getPublicKey(seed);
// Ed25519's own signer, which refuses a nonce of zero (ZeroNonce): a leaf's signature with it gives the leaf key away
const leafSign = (seed: Uint8Array, message: Uint8Array): Uint8Array | Err<ZeroNonce> => signSeed(seed, message);

type KesMalformedReason = models.cryptoErrors.KesMalformedReason;
type KesInconsistency = models.cryptoErrors.KesInconsistency;
type KesSubject = models.cryptoErrors.KesSubject;
type KesTree = models.cryptoErrors.KesTree;

const malformed = (reason: KesMalformedReason): KesError => ({ kind: "Malformed", reason });
const inconsistent = (reason: KesInconsistency): KesError => ({ kind: "InconsistentKey", reason });
const sizeError = (subject: KesSubject, expected: number, actual: number): KesError => malformed({ kind: "Width", subject, expected: BigInt(expected), actual: BigInt(actual) });
/** A period outside `[first, total)`: `first` is 0, or a key's own period when it is evolved forward. */
const outOfRange = (period: number, first: number, total: number): KesError => ({ kind: "PeriodOutOfRange", period: BigInt(period), first, total });
const inRange = (period: number, total: number): boolean => period >= 0 && period < total;
const erasedLeaf = (tree: KesTree): KesError => inconsistent({ kind: "ErasedLeaf", tree });

/**
 * The refusal of a caller's period, height or depth, the argument at `position`, or `undefined` for a safe integer: one
 * that is no `number`, or a number but not a safe integer (the schema's refusals hold integers), is not a number with an
 * integer value (`wholeNumber`), as core and the JLVM refuse an integer `number` argument.
 */
const integerError = (x: unknown, position: number): TypeMismatch | undefined => (typeof x === "number" && Number.isSafeInteger(x) ? undefined : argumentType("wholeNumber", position));

/** A KES refusal, an argument of the wrong type, or a leaf's Ed25519 nonce of zero, which no input is known to reach. */
export type KesRefusal = KesError | TypeMismatch | ZeroNonce;

/**
 * The caller's bytes, measured by their internal length and copied once if it is `expected` (the copy itself, no
 * wrapper around it); else the refusal: `TypeMismatch` for what is not a `Uint8Array` (the argument at `position`),
 * `Malformed` for another size.
 */
function sized(subject: KesSubject, expected: number, bytes: unknown, position: number): Uint8Array | Err<KesRefusal> {
  const own = ownCopy(bytes, expected);
  if (own === undefined) return err(argumentType("bytes", position));
  const got = typeof own === "number" ? own : own.length;
  return typeof own !== "number" && got === expected ? own : err(sizeError(subject, expected, got));
}

/** A scheme's verification of checked arguments: a key and a signature of their lengths (copies), a period in range, a message's snapshot. */
type KesCheck<S> = (scheme: S, vk: Uint8Array, period: number, message: Uint8Array, signature: Uint8Array) => boolean;

/**
 * A KES verification: every argument's type, in argument order (the key, the period, the message and the signature),
 * each in O(1) and none read, before any width (conformance.md section 5); then the key's and the signature's lengths
 * (each measured, then copied) and the period's range, in that order (kes.md), then the message copied once, last, and
 * `check`'s verdict, shared and frozen. A passing check allocates the three copies, nothing else.
 */
function verifyChecked<S>(scheme: S, vkLength: number, sigLength: number, total: number, check: KesCheck<S>, vk: unknown, period: unknown, message: unknown, signature: unknown): Result<boolean, KesRefusal> {
  // `verify(vk, period, message, signature)`: the arguments at 0 to 3
  if (!isBytes(vk)) return err(argumentType("bytes", 0));
  const notInteger = integerError(period, 1);
  if (notInteger !== undefined) return err(notInteger);
  // its type alone: the message is copied once, last, after every cheaper check
  if (!isBytes(message)) return err(argumentType("bytes", 2));
  if (!isBytes(signature)) return err(argumentType("bytes", 3));
  const p = period as number;
  const k = sized("verifyingKey", vkLength, vk, 0);
  if (!(k instanceof Uint8Array)) return k;
  const s = sized("signature", sigLength, signature, 3);
  if (!(s instanceof Uint8Array)) return s;
  if (!inRange(p, total)) return err(outOfRange(p, 0, total));
  const m = messageOf(message);
  return m === undefined ? err(argumentType("bytes", 2)) : verdict(check(scheme, k, p, m, s));
}

const SUM_KEY = mint();
const SUM = mint();
const PRODUCT = mint();
const CARDANO = mint();
/** The refusal of a scheme method called on a scheme built by calling its constructor from outside. */
const NOT_SUM = receiverType("kesSum");
const NOT_PRODUCT = receiverType("kesProduct");
const NOT_CARDANO = receiverType("cardanoSumKes");
/** The refusal of a key method called on a key built from outside: a key is one of its scheme's construction. */
const NOT_KEY = receiverType("kesKey");
/** The refusal of a scheme-level form's key (argument 0) that is not a key of the scheme's construction. */
const NOT_KEY_ARG = argumentType("kesKey", 0);
const PRODUCT_KEY = mint();
const CARDANO_KEY = mint();
/** Whether `x` is a key of the class named, made by this package (one private-brand check). */
const isSumKey = (x: unknown): x is KesSumKey => SUM_KEY.has(x);
const isProductKey = (x: unknown): x is KesProductKey => PRODUCT_KEY.has(x);
const isCardanoKey = (x: unknown): x is CardanoSumKesKey => CARDANO_KEY.has(x);
let verifySum!: KesCheck<KesSum>;
let verifyProduct!: KesCheck<KesProduct>;
const verifyCardano: KesCheck<CardanoSumKes> = (scheme, k, p, m, s) => cardanoVerify(k, scheme.depth, p, m, s);

/** A secret KES key at a known period; `bytes` is its canonical encoding (a copy). */
abstract class KesKey {
  readonly #bytes: Uint8Array;
  protected constructor(
    bytes: Uint8Array,
    readonly period: number,
  ) {
    this.#bytes = copy(bytes);
  }

  get bytes(): Uint8Array {
    return copy(this.#bytes);
  }

  abstract toString(): string;

  toJSON(): string {
    return this.toString();
  }

  [INSPECT](): string {
    return this.toString();
  }
}
Object.freeze(KesKey);
Object.freeze(KesKey.prototype);

// ------------------------------------------------------------------ the MMM sum tree over H

/** A sum-tree key: a leaf (its seed absent once erased), or a node with its active subtree, pending right seed and both roots. */
type Tree =
  | { readonly leaf: true; readonly seed: Uint8Array | undefined; readonly vk: Uint8Array }
  | { readonly leaf: false; readonly active: Tree; readonly rightSeed: Uint8Array | undefined; readonly left: Uint8Array; readonly right: Uint8Array };

const eraseActiveLeaf = (t: Tree): Tree =>
  t.leaf ? { leaf: true, seed: undefined, vk: t.vk } : { leaf: false, active: eraseActiveLeaf(t.active), rightSeed: t.rightSeed, left: t.left, right: t.right };

class MerkleKesOps {
  readonly n: number;
  readonly #seedHash: (m: Uint8Array) => Uint8Array;
  readonly #leafHash: (m: Uint8Array) => Uint8Array;
  readonly #nodeHash: (m: Uint8Array) => Uint8Array;
  readonly #productHash: (m: Uint8Array) => Uint8Array;

  constructor(hash: HashAlgorithm) {
    this.n = outputSizeOf(hash);
    this.#seedHash = literalTaggedHash(hash, TAGS.kesSeed);
    this.#leafHash = literalTaggedHash(hash, TAGS.kesLeaf);
    this.#nodeHash = literalTaggedHash(hash, TAGS.kesNode);
    this.#productHash = literalTaggedHash(hash, TAGS.kesProduct);
  }

  /** The first 32 bytes of the tagged digests of `00 || seed` and `01 || seed`. */
  expand(seed: Uint8Array): readonly [Uint8Array, Uint8Array] {
    return [this.#seedHash(concat(Uint8Array.of(0), seed)).slice(0, 32), this.#seedHash(concat(Uint8Array.of(1), seed)).slice(0, 32)];
  }

  leafRoot(vk: Uint8Array): Uint8Array {
    return this.#leafHash(vk);
  }

  node(l: Uint8Array, r: Uint8Array): Uint8Array {
    return this.#nodeHash(concat(l, r));
  }

  /** The message a super tree signs to certify a sub-tree root. */
  productMessage(subRoot: Uint8Array): Uint8Array {
    return this.#productHash(subRoot);
  }

  root(t: Tree): Uint8Array {
    return t.leaf ? this.leafRoot(t.vk) : this.node(t.left, t.right);
  }

  gen(seed: Uint8Array, d: number): Tree {
    if (d === 0) return { leaf: true, seed, vk: leafVk(seed) };
    const [r0, r1] = this.expand(seed);
    const sub = this.gen(r0, d - 1);
    return { leaf: false, active: sub, rightSeed: r1, left: this.root(sub), right: this.root(this.gen(r1, d - 1)) };
  }

  /** `vk || sig || witnesses (bottom-up)`; undefined once the active leaf is erased, or the leaf's refusal. */
  sign(t: Tree, d: number, period: number, message: Uint8Array): Uint8Array | undefined | Err<ZeroNonce> {
    if (t.leaf) {
      if (t.seed === undefined) return undefined;
      const leaf = leafSign(t.seed, message);
      return leaf instanceof Uint8Array ? concat(t.vk, leaf) : leaf;
    }
    const half = 2 ** (d - 1);
    const inner = this.sign(t.active, d - 1, period % half, message);
    return inner instanceof Uint8Array ? concat(inner, period < half ? t.right : t.left) : inner;
  }

  /** The tree for `period + 1`; activating a right half regenerates it from its seed and checks its stored root. */
  evolve(t: Tree, d: number, period: number): Result<Tree, KesError> {
    if (t.leaf) return err({ kind: "Exhausted", period });
    const half = 2 ** (d - 1);
    if (period + 1 < half) {
      const a = this.evolve(t.active, d - 1, period);
      return a.ok ? ok({ ...t, active: a.value }) : a;
    }
    if (period + 1 === half) {
      const sub = t.rightSeed === undefined ? undefined : this.gen(t.rightSeed, d - 1);
      return sub !== undefined && equal(this.root(sub), t.right)
        ? ok({ leaf: false, active: sub, rightSeed: undefined, left: t.left, right: t.right })
        : err(inconsistent({ kind: "RightSeed", height: d }));
    }
    const a = this.evolve(t.active, d - 1, period - half);
    return a.ok ? ok({ ...t, active: a.value, rightSeed: undefined }) : a;
  }

  signatureLength(d: number): number {
    return 96 + this.n * d;
  }

  verify(rootDigest: Uint8Array, d: number, period: number, message: Uint8Array, sig: Uint8Array): boolean {
    if (sig.length !== this.signatureLength(d) || !inRange(period, 2 ** d)) return false;
    const vk = sig.subarray(0, 32);
    let acc = this.leafRoot(vk);
    for (let level = 0; level < d; level++) {
      const w = sig.subarray(96 + this.n * level, 96 + this.n * (level + 1));
      acc = Math.floor(period / 2 ** level) % 2 === 0 ? this.node(acc, w) : this.node(w, acc);
    }
    return equal(acc, rootDigest) && verifyZip215(vk, message, sig.subarray(32, 96));
  }

  /** Leaf: `seed (zeros once erased) || vk`; node: `active || rightSeed (zeros once used) || left || right`. */
  encode(t: Tree): Uint8Array {
    return t.leaf ? concat(t.seed ?? ZERO32, t.vk) : concat(this.encode(t.active), t.rightSeed ?? ZERO32, t.left, t.right);
  }

  encodedLength(d: number): number {
    return 64 + (32 + 2 * this.n) * d;
  }

  /**
   * A tree of height `d` at `period`: right seeds are zero exactly when used, and every active root is checked. `erased`
   * is the tree whose active leaf must be erased, if it must.
   */
  decode(b: Uint8Array, d: number, period: number, erased: KesTree | undefined): Result<Tree, KesError> {
    if (d === 0) {
      const seed = b.slice(0, 32);
      const vk = b.slice(32, 64);
      const zero = isZero(seed);
      if (erased !== undefined) return zero ? ok({ leaf: true, seed: undefined, vk }) : err(inconsistent({ kind: "LeafNotErased", tree: erased }));
      // an active leaf is checked against its key, never by its bytes: an all-zero seed is a valid Ed25519 seed
      return equal(leafVk(seed), vk) ? ok({ leaf: true, seed, vk }) : err(inconsistent({ kind: "LeafKey" }));
    }
    const half = 2 ** (d - 1);
    const at = this.encodedLength(d - 1);
    const seed = b.slice(at, at + 32);
    const left = b.slice(at + 32, at + 32 + this.n);
    const right = b.slice(at + 32 + this.n, at + 32 + 2 * this.n);
    const active = this.decode(b.subarray(0, at), d - 1, period % half, erased);
    if (!active.ok) return active;
    if ((period < half) !== !isZero(seed)) return err(inconsistent({ kind: "RightSeedState", period, height: d }));
    if (!equal(this.root(active.value), period < half ? left : right)) return err(inconsistent({ kind: "ActiveSubtree", height: d }));
    return ok({ leaf: false, active: active.value, rightSeed: period < half ? seed : undefined, left, right });
  }
}
Object.freeze(MerkleKesOps);
Object.freeze(MerkleKesOps.prototype);

/** A hash of at least 32 bytes of output; one that is not a `HashAlgorithm` (from a JavaScript caller) is a `TypeMismatch`. */
function hashCheck(hash: HashAlgorithm): Result<HashAlgorithm, KesRefusal> {
  if (!isAlgorithm(hash)) return err(argumentType("hashAlgorithm", 0));
  return outputSizeOf(hash) >= 32 ? ok(hash) : err(malformed({ kind: "HashOutput", outputSize: outputSizeOf(hash), minimum: 32 }));
}

function evolveTo<K extends KesKey>(key: K, target: unknown, total: number, evolve: (k: K) => Result<K, KesRefusal>): Result<K, KesRefusal> {
  // the key's own method takes the target first; the scheme's form moves it to its argument 1
  const notInteger = integerError(target, 0);
  if (notInteger !== undefined) return err(notInteger);
  const t = target as number;
  if (t < key.period || t >= total) return err(outOfRange(t, key.period, total));
  let k = key;
  while (k.period < t) {
    const next = evolve(k);
    if (!next.ok) return next;
    k = next.value;
  }
  return ok(k);
}

/** A `KesSum` signing key at a known period. */
export class KesSumKey extends KesKey {
  readonly #ops: MerkleKesOps;
  readonly #tree: Tree;
  constructor(
    token: Internal,
    readonly scheme: KesSum,
    ops: MerkleKesOps,
    tree: Tree,
    period: number,
  ) {
    super(token === INTERNAL ? ops.encode(tree) : new Uint8Array(0), token === INTERNAL ? period : 0);
    this.#ops = ops;
    this.#tree = tree;
    if (token === INTERNAL) SUM_KEY.stamp(this);
    Object.freeze(this);
  }

  /** The root: fixed for the key's lifetime. */
  get verifyingKey(): Uint8Array {
    // a key built from outside holds the caller's state, which is never computed with: it has no verifying key
    return SUM_KEY.has(this) ? this.#ops.root(this.#tree) : new Uint8Array(0);
  }

  /** A signature at this key's period; a message that is not a `Uint8Array` is a `TypeMismatch`. */
  sign(message: Uint8Array): Result<Uint8Array, KesRefusal> {
    if (!SUM_KEY.has(this)) return err(NOT_KEY);
    const m = messageOf(message);
    if (m === undefined) return err(argumentType("bytes", 0));
    const s = this.#ops.sign(this.#tree, this.scheme.height, this.period, m);
    if (s === undefined) return err(erasedLeaf("sum"));
    return s instanceof Uint8Array ? ok(s) : s;
  }

  /** The key for the next period. */
  evolve(): Result<KesSumKey, KesRefusal> {
    // a key built by calling the constructor from outside holds the caller's state: it never mints a key of this package
    if (!SUM_KEY.has(this)) return err(NOT_KEY);
    const t = this.#ops.evolve(this.#tree, this.scheme.height, this.period);
    if (!t.ok) return t.error.kind === "Exhausted" ? err({ kind: "Exhausted", period: this.period }) : t;
    return ok(new KesSumKey(INTERNAL, this.scheme, this.#ops, t.value, this.period + 1));
  }

  /** The key at `target` (at or after this key's period), evolving one period at a time; a non-number is a `TypeMismatch`. */
  evolveTo(target: number): Result<KesSumKey, KesRefusal> {
    if (!SUM_KEY.has(this)) return err(NOT_KEY);
    return evolveTo<KesSumKey>(this, target, this.scheme.totalPeriods, (k) => k.evolve());
  }

  toString(): string {
    if (!SUM_KEY.has(this)) return "KesSumKey(<not a key of this package>)";
    return `KesSumKey(${this.scheme.hash}, height=${String(this.scheme.height)}, period=${String(this.period)}, <redacted>)`;
  }
}
Object.freeze(KesSumKey);
Object.freeze(KesSumKey.prototype);


/** The dilf4s sum composition over `H`: `2^height` periods, signatures `vk || Ed25519 sig || Merkle path`. */
export class KesSum {
  readonly #ops: MerkleKesOps;
  readonly totalPeriods: number;
  readonly signatureLength: number;
  readonly keyLength: number;

  private constructor(
    token: Internal,
    readonly hash: HashAlgorithm,
    readonly height: number,
  ) {
    // without the token nothing of the caller's is computed with or kept, and no method of the scheme answers
    if (token !== INTERNAL) [this.hash, this.height] = ["SHA-256", 0];
    this.#ops = new MerkleKesOps(token === INTERNAL ? hash : "SHA-256");
    const h = token === INTERNAL ? height : 0;
    this.totalPeriods = 2 ** h;
    this.signatureLength = this.#ops.signatureLength(h);
    this.keyLength = this.#ops.encodedLength(h);
    if (token === INTERNAL) SUM.stamp(this);
    Object.freeze(this);
  }

  /** A hash with at least 32 bytes of output, and a height of 0 to 30; arguments of the wrong type are a `TypeMismatch`. */
  static of(hash: HashAlgorithm, height: number): Result<KesSum, KesRefusal> {
    const h = hashCheck(hash);
    if (!h.ok) return h;
    const notInteger = integerError(height, 1);
    if (notInteger !== undefined) return err(notInteger);
    return height >= 0 && height <= MAX_HEIGHT ? ok(new KesSum(INTERNAL, hash, height)) : err(malformed({ kind: "Height", actual: BigInt(height), max: MAX_HEIGHT }));
  }

  /** The period-0 key of a 32-byte seed; what is not a `Uint8Array` is a `TypeMismatch`. */
  generate(seed: Uint8Array): Result<KesSumKey, KesRefusal> {
    if (!SUM.has(this)) return err(NOT_SUM);
    const s = sized("seed", 32, seed, 0);
    return s instanceof Uint8Array ? ok(new KesSumKey(INTERNAL, this, this.#ops, this.#ops.gen(s, this.height), 0)) : s;
  }

  /**
   * Loads an encoded key at the period the caller knows it to be at. Input that is not a `Uint8Array`, or a period
   * that is not a number, is a `TypeMismatch`.
   */
  load(input: Uint8Array, period: number): Result<KesSumKey, KesRefusal> {
    if (!SUM.has(this)) return err(NOT_SUM);
    // decoding retains slices of the input: it is measured by its internal length, then copied once, so a wrong-sized
    // input is refused without copying it, and the bytes decoded are the bytes measured
    // both arguments' types before the input's width (conformance.md section 5)
    if (!isBytes(input)) return err(argumentType("bytes", 0));
    const notInteger = integerError(period, 1);
    if (notInteger !== undefined) return err(notInteger);
    const raw = sized("signingKey", this.keyLength, input, 0);
    if (!(raw instanceof Uint8Array)) return raw;
    if (!inRange(period, this.totalPeriods)) return err(outOfRange(period, 0, this.totalPeriods));
    const t = this.#ops.decode(raw, this.height, period, undefined);
    return t.ok ? ok(new KesSumKey(INTERNAL, this, this.#ops, t.value, period)) : t;
  }

  /**
   * The scheme-level forms (as Scala and the Rust SDK); each delegates to the key, which carries its own scheme. A key
   * not made by this package is a `TypeMismatch`.
   */
  verifyingKey(key: KesSumKey): Result<Uint8Array, TypeMismatch> {
    if (!SUM.has(this)) return err(NOT_SUM);
    return isSumKey(key) ? ok(key.verifyingKey) : err(NOT_KEY_ARG);
  }

  /** {@link KesSumKey.sign} of `key`; a key not made by this package is a `TypeMismatch`. */
  sign(key: KesSumKey, message: Uint8Array): Result<Uint8Array, KesRefusal> {
    if (!SUM.has(this)) return err(NOT_SUM);
    return isSumKey(key) ? movedTo(key.sign(message), 1) : err(NOT_KEY_ARG);
  }

  /** {@link KesSumKey.evolve} of `key`; a key not made by this package is a `TypeMismatch`. */
  evolve(key: KesSumKey): Result<KesSumKey, KesRefusal> {
    if (!SUM.has(this)) return err(NOT_SUM);
    return isSumKey(key) ? key.evolve() : err(NOT_KEY_ARG);
  }

  /** {@link KesSumKey.evolveTo} of `key`; a key not made by this package is a `TypeMismatch`. */
  evolveTo(key: KesSumKey, target: number): Result<KesSumKey, KesRefusal> {
    if (!SUM.has(this)) return err(NOT_SUM);
    return isSumKey(key) ? movedTo(key.evolveTo(target), 1) : err(NOT_KEY_ARG);
  }

  /**
   * Malformed sizes and out-of-range periods are errors; a well-formed signature verifies or not. Arguments of the
   * wrong type are a `TypeMismatch`, never a verdict.
   */
  verify(vk: Uint8Array, period: number, message: Uint8Array, signature: Uint8Array): Result<boolean, KesRefusal> {
    if (!SUM.has(this)) return err(NOT_SUM);
    return verifyChecked(this, this.#ops.n, this.signatureLength, this.totalPeriods, verifySum, vk, period, message, signature);
  }

  static {
    verifySum = (scheme, k, p, m, s) => scheme.#ops.verify(k, scheme.height, p, m, s);
  }
}
Object.freeze(KesSum);
Object.freeze(KesSum.prototype);

// ------------------------------------------------------------------ product composition

interface ProductParts {
  readonly superTree: Tree;
  readonly subTree: Tree;
  readonly nextSeed: Uint8Array;
  readonly superSig: Uint8Array;
}

/** Certifies a fresh sub tree from a chain seed with the super tree at `superPeriod`, then erases the super leaf. */
function certify(scheme: KesProduct, ops: MerkleKesOps, superTree: Tree, superPeriod: number, chainSeed: Uint8Array, period: number): Result<KesProductKey, KesError | ZeroNonce> {
  const [subSeed, nextSeed] = ops.expand(chainSeed);
  const subTree = ops.gen(subSeed, scheme.subHeight);
  const superSig = ops.sign(superTree, scheme.superHeight, superPeriod, ops.productMessage(ops.root(subTree)));
  if (superSig === undefined) return err(erasedLeaf("super"));
  return superSig instanceof Uint8Array ? ok(new KesProductKey(INTERNAL, scheme, ops, { superTree: eraseActiveLeaf(superTree), subTree, nextSeed, superSig }, period)) : superSig;
}

/** A `KesProduct` signing key: super tree (active leaf erased), sub tree, next chain seed, and the super signature. */
export class KesProductKey extends KesKey {
  readonly #ops: MerkleKesOps;
  readonly #parts: ProductParts;
  constructor(
    token: Internal,
    readonly scheme: KesProduct,
    ops: MerkleKesOps,
    parts: ProductParts,
    period: number,
  ) {
    super(token === INTERNAL ? concat(ops.encode(parts.superTree), ops.encode(parts.subTree), parts.nextSeed, parts.superSig) : new Uint8Array(0), token === INTERNAL ? period : 0);
    this.#ops = ops;
    this.#parts = parts;
    if (token === INTERNAL) PRODUCT_KEY.stamp(this);
    Object.freeze(this);
  }

  /** The super tree's root: fixed for the key's lifetime. */
  get verifyingKey(): Uint8Array {
    return PRODUCT_KEY.has(this) ? this.#ops.root(this.#parts.superTree) : new Uint8Array(0);
  }

  /** `superSig || subRoot || subSig`; a message that is not a `Uint8Array` is a `TypeMismatch`. */
  sign(message: Uint8Array): Result<Uint8Array, KesRefusal> {
    if (!PRODUCT_KEY.has(this)) return err(NOT_KEY);
    const m = messageOf(message);
    if (m === undefined) return err(argumentType("bytes", 0));
    const { subTree, superSig } = this.#parts;
    const sub = this.#ops.sign(subTree, this.scheme.subHeight, this.period % 2 ** this.scheme.subHeight, m);
    if (sub === undefined) return err(erasedLeaf("sub"));
    return sub instanceof Uint8Array ? ok(concat(superSig, this.#ops.root(subTree), sub)) : sub;
  }

  /** Within a sub tree, evolve it; at its end, evolve the super tree and certify the next sub tree. */
  evolve(): Result<KesProductKey, KesRefusal> {
    // a key built by calling the constructor from outside holds the caller's state: it never mints a key of this package
    if (!PRODUCT_KEY.has(this)) return err(NOT_KEY);
    const { superTree, subTree } = this.#parts;
    const subPeriods = 2 ** this.scheme.subHeight;
    const tSup = Math.floor(this.period / subPeriods);
    const tSub = this.period % subPeriods;
    if (tSub + 1 < subPeriods) {
      const s = this.#ops.evolve(subTree, this.scheme.subHeight, tSub);
      return s.ok ? ok(new KesProductKey(INTERNAL, this.scheme, this.#ops, { ...this.#parts, subTree: s.value }, this.period + 1)) : s;
    }
    const sup = this.#ops.evolve(superTree, this.scheme.superHeight, tSup);
    if (!sup.ok) return sup.error.kind === "Exhausted" ? err({ kind: "Exhausted", period: this.period }) : sup;
    return certify(this.scheme, this.#ops, sup.value, tSup + 1, this.#parts.nextSeed, this.period + 1);
  }

  /** The key at `target`; a non-number is a `TypeMismatch`. */
  evolveTo(target: number): Result<KesProductKey, KesRefusal> {
    if (!PRODUCT_KEY.has(this)) return err(NOT_KEY);
    return evolveTo<KesProductKey>(this, target, this.scheme.totalPeriods, (k) => k.evolve());
  }

  toString(): string {
    if (!PRODUCT_KEY.has(this)) return "KesProductKey(<not a key of this package>)";
    const { hash, superHeight, subHeight } = this.scheme;
    return `KesProductKey(${hash}, heights=(${String(superHeight)},${String(subHeight)}), period=${String(this.period)}, <redacted>)`;
  }
}
Object.freeze(KesProductKey);
Object.freeze(KesProductKey.prototype);


/** The dilf4s product composition: a super sum tree certifies `2^superHeight` successive sub sum trees. */
export class KesProduct {
  readonly #ops: MerkleKesOps;
  readonly totalPeriods: number;
  readonly signatureLength: number;
  readonly keyLength: number;

  private constructor(
    token: Internal,
    readonly hash: HashAlgorithm,
    readonly superHeight: number,
    readonly subHeight: number,
  ) {
    // without the token nothing of the caller's is computed with or kept, and no method of the scheme answers
    if (token !== INTERNAL) [this.hash, this.superHeight, this.subHeight] = ["SHA-256", 0, 0];
    this.#ops = new MerkleKesOps(token === INTERNAL ? hash : "SHA-256");
    const [sup, sub] = token === INTERNAL ? [superHeight, subHeight] : [0, 0];
    this.totalPeriods = 2 ** (sup + sub);
    this.signatureLength = this.#ops.signatureLength(sup) + this.#ops.n + this.#ops.signatureLength(sub);
    this.keyLength = this.#ops.encodedLength(sup) + this.#ops.encodedLength(sub) + 32 + this.#ops.signatureLength(sup);
    if (token === INTERNAL) PRODUCT.stamp(this);
    Object.freeze(this);
  }

  /** Non-negative heights summing to at most 30; arguments of the wrong type are a `TypeMismatch`. */
  static of(hash: HashAlgorithm, superHeight: number, subHeight: number): Result<KesProduct, KesRefusal> {
    const h = hashCheck(hash);
    if (!h.ok) return h;
    const notInteger = integerError(superHeight, 1) ?? integerError(subHeight, 2);
    if (notInteger !== undefined) return err(notInteger);
    const valid = superHeight >= 0 && subHeight >= 0 && superHeight + subHeight <= MAX_HEIGHT;
    return valid ? ok(new KesProduct(INTERNAL, hash, superHeight, subHeight)) : err(malformed({ kind: "Heights", superHeight: BigInt(superHeight), subHeight: BigInt(subHeight), max: MAX_HEIGHT }));
  }

  /** The period-0 key of a 32-byte seed; what is not a `Uint8Array` is a `TypeMismatch`. */
  generate(seed: Uint8Array): Result<KesProductKey, KesRefusal> {
    if (!PRODUCT.has(this)) return err(NOT_PRODUCT);
    const s = sized("seed", 32, seed, 0);
    if (!(s instanceof Uint8Array)) return s;
    const [superSeed, chainSeed] = this.#ops.expand(s);
    return certify(this, this.#ops, this.#ops.gen(superSeed, this.superHeight), 0, chainSeed, 0);
  }

  /**
   * Loads an encoded key at `period`, checking both trees and that the super signature certifies the sub tree. Input
   * that is not a `Uint8Array`, or a period that is not a number, is a `TypeMismatch`.
   */
  load(input: Uint8Array, period: number): Result<KesProductKey, KesRefusal> {
    if (!PRODUCT.has(this)) return err(NOT_PRODUCT);
    // both arguments' types before the input's width (conformance.md section 5)
    if (!isBytes(input)) return err(argumentType("bytes", 0));
    const notInteger = integerError(period, 1);
    if (notInteger !== undefined) return err(notInteger);
    const raw = sized("signingKey", this.keyLength, input, 0);
    if (!(raw instanceof Uint8Array)) return raw;
    if (!inRange(period, this.totalPeriods)) return err(outOfRange(period, 0, this.totalPeriods));
    const ops = this.#ops;
    const subPeriods = 2 ** this.subHeight;
    const supLen = ops.encodedLength(this.superHeight);
    const subLen = ops.encodedLength(this.subHeight);
    const tSup = Math.floor(period / subPeriods);
    const sup = ops.decode(raw.subarray(0, supLen), this.superHeight, tSup, "super");
    if (!sup.ok) return sup;
    const sub = ops.decode(raw.subarray(supLen, supLen + subLen), this.subHeight, period % subPeriods, undefined);
    if (!sub.ok) return sub;
    const nextSeed = raw.slice(supLen + subLen, supLen + subLen + 32);
    const superSig = raw.slice(supLen + subLen + 32);
    return ops.verify(ops.root(sup.value), this.superHeight, tSup, ops.productMessage(ops.root(sub.value)), superSig)
      ? ok(new KesProductKey(INTERNAL, this, ops, { superTree: sup.value, subTree: sub.value, nextSeed, superSig }, period))
      : err(inconsistent({ kind: "UncertifiedSubtree" }));
  }

  /** The scheme-level forms; each delegates to the key. A key not made by this package is a `TypeMismatch`. */
  verifyingKey(key: KesProductKey): Result<Uint8Array, TypeMismatch> {
    if (!PRODUCT.has(this)) return err(NOT_PRODUCT);
    return isProductKey(key) ? ok(key.verifyingKey) : err(NOT_KEY_ARG);
  }

  /** {@link KesProductKey.sign} of `key`; a key not made by this package is a `TypeMismatch`. */
  sign(key: KesProductKey, message: Uint8Array): Result<Uint8Array, KesRefusal> {
    if (!PRODUCT.has(this)) return err(NOT_PRODUCT);
    return isProductKey(key) ? movedTo(key.sign(message), 1) : err(NOT_KEY_ARG);
  }

  /** {@link KesProductKey.evolve} of `key`; a key not made by this package is a `TypeMismatch`. */
  evolve(key: KesProductKey): Result<KesProductKey, KesRefusal> {
    if (!PRODUCT.has(this)) return err(NOT_PRODUCT);
    return isProductKey(key) ? key.evolve() : err(NOT_KEY_ARG);
  }

  /** {@link KesProductKey.evolveTo} of `key`; a key not made by this package is a `TypeMismatch`. */
  evolveTo(key: KesProductKey, target: number): Result<KesProductKey, KesRefusal> {
    if (!PRODUCT.has(this)) return err(NOT_PRODUCT);
    return isProductKey(key) ? movedTo(key.evolveTo(target), 1) : err(NOT_KEY_ARG);
  }

  /**
   * `superSig` over `productHash(subRoot)` at `t_sup` under `vk`, then `subSig` over the message at `t_sub` under
   * `subRoot`. Arguments of the wrong type are a `TypeMismatch`, never a verdict.
   */
  verify(vk: Uint8Array, period: number, message: Uint8Array, signature: Uint8Array): Result<boolean, KesRefusal> {
    if (!PRODUCT.has(this)) return err(NOT_PRODUCT);
    return verifyChecked(this, this.#ops.n, this.signatureLength, this.totalPeriods, verifyProduct, vk, period, message, signature);
  }

  static {
    verifyProduct = (scheme, k, p, m, s) => {
      const ops = scheme.#ops;
      const subPeriods = 2 ** scheme.subHeight;
      const supLen = ops.signatureLength(scheme.superHeight);
      const subRoot = s.subarray(supLen, supLen + ops.n);
      return (
        ops.verify(k, scheme.superHeight, Math.floor(p / subPeriods), ops.productMessage(subRoot), s.subarray(0, supLen)) &&
        ops.verify(subRoot, scheme.subHeight, p % subPeriods, m, s.subarray(supLen + ops.n))
      );
    };
  }
}
Object.freeze(KesProduct);
Object.freeze(KesProduct.prototype);

// ------------------------------------------------------------------ Cardano SumKES (Blake2b-256 over Ed25519, depths 0..7)

const blake256 = (b: Uint8Array): Uint8Array => blake2b(b, { dkLen: 32 });
const skLen = (d: number): number => 32 + 96 * d;

function cardanoVk(sk: Uint8Array, d: number): Uint8Array {
  return d === 0 ? leafVk(sk) : blake256(sk.subarray(skLen(d - 1) + 32, skLen(d)));
}

function cardanoGen(seed: Uint8Array, d: number): Uint8Array {
  if (d === 0) return seed;
  const r0 = blake256(concat(Uint8Array.of(1), seed));
  const r1 = blake256(concat(Uint8Array.of(2), seed));
  const sk0 = cardanoGen(r0, d - 1);
  return concat(sk0, r1, cardanoVk(sk0, d - 1), cardanoVk(cardanoGen(r1, d - 1), d - 1));
}

function cardanoSign(sk: Uint8Array, d: number, t: number, message: Uint8Array): Uint8Array | Err<ZeroNonce> {
  if (d === 0) return leafSign(sk, message);
  const half = 2 ** (d - 1);
  const inner = cardanoSign(sk.subarray(0, skLen(d - 1)), d - 1, t < half ? t : t - half, message);
  return inner instanceof Uint8Array ? concat(inner, sk.subarray(skLen(d - 1) + 32, skLen(d))) : inner;
}

/** `updateKES`: undefined once the last period is reached; an error if the key is inconsistent. */
function cardanoUpdate(sk: Uint8Array, d: number, t: number): Result<Uint8Array | undefined, KesError> {
  if (d === 0) return ok(undefined);
  const half = 2 ** (d - 1);
  const r1 = sk.subarray(skLen(d - 1), skLen(d - 1) + 32);
  const vks = sk.subarray(skLen(d - 1) + 32, skLen(d));
  if (t + 1 === half) {
    // activating the right half regenerates it from r1, checked against the stored vk1, and zeroes r1
    const right = cardanoGen(r1, d - 1);
    return equal(cardanoVk(right, d - 1), vks.subarray(32)) ? ok(concat(right, ZERO32, vks)) : err(inconsistent({ kind: "RightSeed", height: d }));
  }
  const next = cardanoUpdate(sk.subarray(0, skLen(d - 1)), d - 1, t + 1 < half ? t : t - half);
  if (!next.ok || next.value === undefined) return next;
  return ok(concat(next.value, r1, vks));
}

/** Load-time consistency at period `t`: `r1` is zero exactly once used, and each active subtree's vk is the stored one. */
function cardanoCheck(sk: Uint8Array, d: number, t: number): Result<true, KesError> {
  if (d === 0) return ok(true);
  const half = 2 ** (d - 1);
  const inner = sk.subarray(0, skLen(d - 1));
  const r1 = sk.subarray(skLen(d - 1), skLen(d - 1) + 32);
  const vk0 = sk.subarray(skLen(d - 1) + 32, skLen(d - 1) + 64);
  const vk1 = sk.subarray(skLen(d - 1) + 64, skLen(d));
  if ((t >= half) !== isZero(r1)) return err(inconsistent({ kind: "RightSeedState", period: t, height: d }));
  if (!equal(cardanoVk(inner, d - 1), t < half ? vk0 : vk1)) return err(inconsistent({ kind: "ActiveSubtree", height: d }));
  return cardanoCheck(inner, d - 1, t % half);
}

function cardanoVerify(vk: Uint8Array, d: number, t: number, message: Uint8Array, sig: Uint8Array): boolean {
  if (d === 0) return verifyLibsodiumRule(vk, message, sig);
  const inner = sig.subarray(0, sig.length - 64);
  const vk0 = sig.subarray(sig.length - 64, sig.length - 32);
  const vk1 = sig.subarray(sig.length - 32);
  const half = 2 ** (d - 1);
  return equal(blake256(concat(vk0, vk1)), vk) && (t < half ? cardanoVerify(vk0, d - 1, t, message, inner) : cardanoVerify(vk1, d - 1, t - half, message, inner));
}

/** A `CardanoSumKes` signing key: cardano-base's raw layout `sk || r1 || vk0 || vk1`, recursively. */
export class CardanoSumKesKey extends KesKey {
  constructor(
    token: Internal,
    readonly scheme: CardanoSumKes,
    tree: Uint8Array,
    period: number,
  ) {
    super(token === INTERNAL ? tree : new Uint8Array(0), token === INTERNAL ? period : 0);
    if (token === INTERNAL) CARDANO_KEY.stamp(this);
    Object.freeze(this);
  }

  get verifyingKey(): Uint8Array {
    return CARDANO_KEY.has(this) ? cardanoVk(this.bytes, this.scheme.depth) : new Uint8Array(0);
  }

  /** A signature at this key's period; a message that is not a `Uint8Array` is a `TypeMismatch`, a leaf's zero nonce a {@link ZeroNonce}. */
  sign(message: Uint8Array): Result<Uint8Array, TypeMismatch | ZeroNonce> {
    if (!CARDANO_KEY.has(this)) return err(NOT_KEY);
    const m = messageOf(message);
    if (m === undefined) return err(argumentType("bytes", 0));
    const s = cardanoSign(this.bytes, this.scheme.depth, this.period, m);
    return s instanceof Uint8Array ? ok(s) : s;
  }

  /** The key for the next period (`updateKES`); the last period cannot evolve. */
  evolve(): Result<CardanoSumKesKey, KesRefusal> {
    // a key built by calling the constructor from outside holds the caller's state: it never mints a key of this package
    if (!CARDANO_KEY.has(this)) return err(NOT_KEY);
    const next = cardanoUpdate(this.bytes, this.scheme.depth, this.period);
    if (!next.ok) return next;
    return next.value === undefined ? err({ kind: "Exhausted", period: this.period }) : ok(new CardanoSumKesKey(INTERNAL, this.scheme, next.value, this.period + 1));
  }

  /** The key at `target`; a non-number is a `TypeMismatch`. */
  evolveTo(target: number): Result<CardanoSumKesKey, KesRefusal> {
    if (!CARDANO_KEY.has(this)) return err(NOT_KEY);
    return evolveTo<CardanoSumKesKey>(this, target, this.scheme.totalPeriods, (k) => k.evolve());
  }

  toString(): string {
    if (!CARDANO_KEY.has(this)) return "CardanoSumKesKey(<not a key of this package>)";
    return `CardanoSumKesKey(depth=${String(this.scheme.depth)}, period=${String(this.period)}, <redacted>)`;
  }
}
Object.freeze(CardanoSumKesKey);
Object.freeze(CardanoSumKesKey.prototype);


/**
 * cardano-base `Cardano.Crypto.KES.Sum`, `SumKES Blake2b_256` over `SingleKES Ed25519DSIGN`, depths 0 to 7, byte for
 * byte; `CardanoSumKes.sum6` is the Praos hot key. Leaves verify under libsodium's Ed25519 rule, as cardano-node does.
 */
export class CardanoSumKes {
  readonly totalPeriods: number;
  readonly signingKeyLength: number;
  readonly signatureLength: number;

  private constructor(
    token: Internal,
    readonly depth: number,
  ) {
    // without the token nothing of the caller's is computed with or kept, and no method of the scheme answers
    if (token !== INTERNAL) this.depth = 0;
    const d = token === INTERNAL ? depth : 0;
    this.totalPeriods = 2 ** d;
    this.signingKeyLength = skLen(d);
    this.signatureLength = 64 + 64 * d;
    if (token === INTERNAL) CARDANO.stamp(this);
    Object.freeze(this);
  }

  /** `SumKES` of depth 0 to 7 (`Sum0KES` to `Sum7KES`); a depth that is not a number is a `TypeMismatch`. */
  static of(depth: number): Result<CardanoSumKes, KesRefusal> {
    const notInteger = integerError(depth, 0);
    if (notInteger !== undefined) return err(notInteger);
    return depth >= 0 && depth <= CARDANO_MAX_DEPTH ? ok(new CardanoSumKes(INTERNAL, depth)) : err(malformed({ kind: "Depth", actual: BigInt(depth), max: CARDANO_MAX_DEPTH }));
  }

  /** `Sum6KES`: 64 periods, 448-byte signatures, 608-byte keys. */
  static readonly sum6: CardanoSumKes = new CardanoSumKes(INTERNAL, 6);

  /** The period-0 key for a 32-byte seed (`genKeyKES`); what is not a `Uint8Array` is a `TypeMismatch`. */
  generate(seed: Uint8Array): Result<CardanoSumKesKey, KesRefusal> {
    if (!CARDANO.has(this)) return err(NOT_CARDANO);
    const s = sized("seed", 32, seed, 0);
    return s instanceof Uint8Array ? ok(new CardanoSumKesKey(INTERNAL, this, cardanoGen(s, this.depth), 0)) : s;
  }

  /**
   * Loads cardano's raw signing key (the `kes.skey` payload) at the period the caller knows it to be at. Input that is
   * not a `Uint8Array`, or a period that is not a number, is a `TypeMismatch`.
   */
  load(input: Uint8Array, period: number): Result<CardanoSumKesKey, KesRefusal> {
    if (!CARDANO.has(this)) return err(NOT_CARDANO);
    // the key keeps the encoding itself, so it must own it: measured, then copied once
    // both arguments' types before the input's width (conformance.md section 5)
    if (!isBytes(input)) return err(argumentType("bytes", 0));
    const notInteger = integerError(period, 1);
    if (notInteger !== undefined) return err(notInteger);
    const raw = sized("signingKey", this.signingKeyLength, input, 0);
    if (!(raw instanceof Uint8Array)) return raw;
    if (!inRange(period, this.totalPeriods)) return err(outOfRange(period, 0, this.totalPeriods));
    const c = cardanoCheck(raw, this.depth, period);
    return c.ok ? ok(new CardanoSumKesKey(INTERNAL, this, raw, period)) : c;
  }

  /** The scheme-level forms; each delegates to the key. A key not made by this package is a `TypeMismatch`. */
  verifyingKey(key: CardanoSumKesKey): Result<Uint8Array, TypeMismatch> {
    if (!CARDANO.has(this)) return err(NOT_CARDANO);
    return isCardanoKey(key) ? ok(key.verifyingKey) : err(NOT_KEY_ARG);
  }

  /** {@link CardanoSumKesKey.sign} of `key`; a key not made by this package is a `TypeMismatch`. */
  sign(key: CardanoSumKesKey, message: Uint8Array): Result<Uint8Array, TypeMismatch | ZeroNonce> {
    if (!CARDANO.has(this)) return err(NOT_CARDANO);
    return isCardanoKey(key) ? movedTo(key.sign(message), 1) : err(NOT_KEY_ARG);
  }

  /** {@link CardanoSumKesKey.evolve} of `key`; a key not made by this package is a `TypeMismatch`. */
  evolve(key: CardanoSumKesKey): Result<CardanoSumKesKey, KesRefusal> {
    if (!CARDANO.has(this)) return err(NOT_CARDANO);
    return isCardanoKey(key) ? key.evolve() : err(NOT_KEY_ARG);
  }

  /** {@link CardanoSumKesKey.evolveTo} of `key`; a key not made by this package is a `TypeMismatch`. */
  evolveTo(key: CardanoSumKesKey, target: number): Result<CardanoSumKesKey, KesRefusal> {
    if (!CARDANO.has(this)) return err(NOT_CARDANO);
    return isCardanoKey(key) ? movedTo(key.evolveTo(target), 1) : err(NOT_KEY_ARG);
  }

  /** `verifyKES` of `signature` under root key `vk` at relative `period`; arguments of the wrong type are a `TypeMismatch`. */
  verify(vk: Uint8Array, period: number, message: Uint8Array, signature: Uint8Array): Result<boolean, KesRefusal> {
    if (!CARDANO.has(this)) return err(NOT_CARDANO);
    return verifyChecked(this, 32, this.signatureLength, this.totalPeriods, verifyCardano, vk, period, message, signature);
  }
}
Object.freeze(CardanoSumKes);
Object.freeze(CardanoSumKes.prototype);
