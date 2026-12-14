/**
 * The dilf4s Merkle tree (docs/specs/merkle.md): RFC 9162 inclusion and consistency verification over the tagged
 * profile (any core hash algorithm) or the RFC 6962 profile, proof decoding from canonical values, and the JLVM's
 * `merkle_verify` / `merkle_consistency_verify` over a trusted head `{root, size}` (jlvm.md section 6).
 *
 * Every exported function checks its arguments once, in O(1) each (an array of digests: once per digest), before it
 * reads them: an argument of the wrong type is core's `TypeMismatch` (check.ts). Caller bytes are read through a plain
 * view of their own memory, and what a proof keeps is copied; the walks run on that plain, owned data.
 */
import { codec, err, models, ok, type CanonicalError, type HashAlgorithm, type Result, type TooLarge, type TypeMismatch, type Value } from "@kd5ujc/dilf4s-core";
import { argumentType, bytesLength, digestOf, hashPartsOf, mint, outputSizeOf, ownCopy, readGuarded, receiverType, toHexOf, UNBOUNDED } from "@kd5ujc/dilf4s-core/internal";

import { bytesEqual, ConstantTag, copyBytes } from "./bytes.js";
import { invalidLength } from "./causes.js";
import { algorithmArg, bytesArg, int64Arg, isObject, isSized, measured, readArray, valueArg, type Measured } from "./check.js";
import { bitsOf, decodeInput, MAX_PROOF_WEIGHT } from "./input.js";

/**
 * The token this module's constructors take, private to it (no other module, shipped file or not, can reach it): a
 * constructor is private to TypeScript alone, so JavaScript can call one (`new`, `Reflect.construct`); without the
 * token it reads nothing it is given and stamps no brand (core's `mint`), so no check here accepts what it builds.
 */
const TOKEN: unique symbol = Symbol("dilf4s-proofs: merkle");
type Token = typeof TOKEN;

/**
 * Why a Merkle proof could not be checked: generated from `shared/schemas/proofs-errors.cddl` (`models.proofsErrors`),
 * with the reference's and the Rust SDK's kinds and fields. An index or size is held exactly: a caller's is a signed
 * 64-bit `bigint`, as the reference's `Long`, and a wider one is refused at its argument (docs/specs/conformance.md
 * section 8); a claimed leaf over `MAX_PROOF_WEIGHT`, or this SDK's commitment ceiling, is `TooLarge`.
 */
export type MerkleError = models.proofsErrors.MerkleError;

/** A Merkle refusal, or an argument of the wrong type: what every exported function here may refuse with. */
type Refusal = MerkleError | TypeMismatch;

/** The largest tree size or index: the schema's `tree-index`. */
export const MAX_TREE_INDEX = models.limits.MERKLE_MAX_TREE_INDEX;

export const LEAF_TAG = "dilf4s/merkle/leaf/v1";
export const NODE_TAG = "dilf4s/merkle/node/v1";
export const EMPTY_TAG = "dilf4s/merkle/empty/v1";

/**
 * The hash functions of a Merkle profile (merkle.md section 2). `L` is what a leaf is given as: a canonical value for the
 * tagged profile (committed by `commit(v)`), raw bytes for RFC 6962. The tagged profile has no raw-bytes leaf, so a
 * proof of the bytes `0x6161` never verifies the text `"a"`; an already-computed leaf hash is the low-level input. The
 * two profiles are this module's classes, and every function here takes only them: another object is a
 * `TypeMismatch`, so no caller code computes a node or a size a proof is checked with.
 */
export interface MerkleHashing<L> {
  readonly profile: "tagged" | "rfc6962";
  readonly algorithm: HashAlgorithm;
  /** The digest size in bytes. */
  readonly size: number;
  /** The root of the empty tree (a copy). */
  readonly empty: Uint8Array;
  /** A leaf's hash; a tagged leaf whose commitment is over `cbor.MAX_ENCODED_BYTES` is `TooLarge`. */
  leaf(input: L): Result<Uint8Array, Refusal>;
  /** A leaf's weight as a claim (a value's weight; raw bytes weigh one more than their length). */
  leafWeight(input: L): Result<bigint, TypeMismatch>;
  /** The hash of a node over two digests. */
  node(left: Uint8Array, right: Uint8Array): Result<Uint8Array, TypeMismatch>;
}

/** One of this module's profiles: the only hashing a function here computes with. */
type Profile = TaggedMerkleHashing | Rfc6962MerkleHashing;

const TAGGED = mint();
const RFC = mint();
const INCLUSION = mint();
const CONSISTENCY = mint();

let isTagged!: (x: unknown) => x is TaggedMerkleHashing;
let taggedNode!: (h: TaggedMerkleHashing, left: Uint8Array, right: Uint8Array) => Uint8Array;
let taggedLeaf!: (h: TaggedMerkleHashing, value: Value) => Result<Uint8Array, Refusal>;
let taggedEmpty!: (h: TaggedMerkleHashing) => Uint8Array;
let isRfc!: (x: unknown) => x is Rfc6962MerkleHashing;

/**
 * `x`, the argument at `position`, if it is one of this module's profiles: a private-brand check, so no Proxy trap or
 * caller code runs.
 */
const profileArg = (x: unknown, position: number): Result<Profile, TypeMismatch> => (isTagged(x) || isRfc(x) ? ok(x) : err(argumentType("merkleHashing", position)));

/** The refusal of a profile's method called on a receiver that is not one this module made. */
const notAProfile = (): TypeMismatch => receiverType("merkleHashing");

/** A node's hash under a profile, unchecked. */
const nodeOf = (h: Profile, left: Uint8Array, right: Uint8Array): Uint8Array =>
  h.profile === "tagged" ? taggedNode(h, left, right) : hashPartsOf(h.algorithm, [Uint8Array.of(1), left, right]);

/** The empty tree's root under a profile, owned by the caller of this function. */
const emptyOf = (h: Profile): Uint8Array => (h.profile === "tagged" ? taggedEmpty(h) : digestOf(h.algorithm, new Uint8Array(0)));

/** A leaf as its profile takes it: a canonical value (tagged), or raw bytes measured but not yet read, and its weight. */
interface Leaf {
  readonly input: unknown;
  readonly weight: bigint;
}

/** The longest raw leaf a verification takes: its weight (its length plus one) at most `MAX_PROOF_WEIGHT`. */
const MAX_RAW_LEAF = Number(MAX_PROOF_WEIGHT) - 1;

/** A leaf, the argument at `position`, as its profile takes it. */
function leafArg(h: Profile, input: unknown, position: number): Result<Leaf, TypeMismatch> {
  if (h.profile === "tagged") {
    const v = valueArg(input, position);
    return v.ok ? ok({ input: v.value, weight: v.value.weight }) : v;
  }
  // measured only, from its internal length: it is copied once the head, its weight and the proof have passed
  const n = bytesLength(input);
  return n === undefined ? err(argumentType("bytes", position)) : ok({ input, weight: BigInt(n) + 1n });
}

/** A checked leaf's hash, a raw leaf (the argument at `position`) copied now, within the weight bound. */
function leafOf(h: Profile, leaf: Leaf, position: number): Result<Uint8Array, Refusal> {
  if (h.profile === "tagged") return taggedLeaf(h, leaf.input as Value);
  const raw = ownCopy(leaf.input, MAX_RAW_LEAF);
  if (raw === undefined) return err(argumentType("bytes", position));
  // past the weight check, which a leaf past its bound never passes: one grown since it was measured (a growable shared
  // buffer), its length alone, is refused as that check refuses it
  return typeof raw === "number" ? err({ kind: "TooLarge", limit: Number(MAX_PROOF_WEIGHT) }) : ok(hashPartsOf(h.algorithm, [Uint8Array.of(0), raw]));
}

/** Two digests, a node method's arguments 0 and 1, checked as bytes, and hashed as a node. */
function checkedNode(h: Profile, left: unknown, right: unknown): Result<Uint8Array, TypeMismatch> {
  // a node hashes the two digests it is given, of any length, as it always has: both types in O(1) before either is
  // copied
  if (bytesLength(left) === undefined) return err(argumentType("bytes", 0));
  if (bytesLength(right) === undefined) return err(argumentType("bytes", 1));
  const l = bytesArg(left, 0);
  if (!l.ok) return l;
  const r = bytesArg(right, 1);
  return r.ok ? ok(nodeOf(h, l.value, r.value)) : r;
}

/** The dilf4s profile: tagged hashes per role, leaves committed by `commit(v)`. */
export class TaggedMerkleHashing implements MerkleHashing<Value> {
  readonly profile = "tagged";
  readonly algorithm: HashAlgorithm;
  readonly size: number;
  readonly #leaf: ConstantTag;
  readonly #node: ConstantTag;
  readonly #empty: Uint8Array;
  private constructor(token: Token, algorithm: HashAlgorithm) {
    // without the token, nothing of the caller's is read or kept: its algorithm is neither hashed with nor reported,
    // and every method refuses the unbranded receiver
    const a: HashAlgorithm = token === TOKEN ? algorithm : "SHA-256";
    this.algorithm = a;
    this.size = outputSizeOf(a);
    this.#leaf = new ConstantTag(a, LEAF_TAG);
    this.#node = new ConstantTag(a, NODE_TAG);
    this.#empty = new ConstantTag(a, EMPTY_TAG).hash(new Uint8Array(0));
    if (token === TOKEN) TAGGED.stamp(this);
    Object.freeze(this);
  }

  static {
    isTagged = (x): x is TaggedMerkleHashing => TAGGED.has(x);
    taggedNode = (h, left, right) => h.#node.hashParts([left, right]);
    taggedLeaf = (h, value) => {
      const c = h.#leaf.commitment(value);
      if (c.ok) return c;
      // the value is checked first, so the commitment can only be too large, its limit this SDK's ceiling (a number)
      return err(c.error.kind === "TooLarge" ? { kind: "TooLarge", limit: c.error.limit } : valueRefusal({ kind: "Canonical", cause: c.error }));
    };
    taggedEmpty = (h) => copyBytes(h.#empty);
  }

  /** The profile over `algorithm`; one that is not a `HashAlgorithm` (from a JavaScript caller) is a `TypeMismatch`. */
  static of(algorithm: HashAlgorithm): Result<TaggedMerkleHashing, TypeMismatch> {
    const a = algorithmArg(algorithm, 0);
    return a.ok ? ok(new TaggedMerkleHashing(TOKEN, a.value)) : a;
  }

  get empty(): Uint8Array {
    return copyBytes(this.#empty);
  }

  /**
   * A value leaf's hash: the leaf hash of `commit(value)` (`MerkleTree.leaf`). O(min(weight, the ceiling)), as
   * `valueCommitment`: a commitment over `cbor.MAX_ENCODED_BYTES` (2^31 - 9, this SDK's ceiling; Scala and Rust hash
   * without one) is `TooLarge`, and what is not a canonical value is a `TypeMismatch`. The commitment is streamed into
   * the hash, never built.
   */
  leaf(value: Value): Result<Uint8Array, Refusal> {
    if (!isTagged(this)) return err(notAProfile());
    const v = valueArg(value, 0);
    return v.ok ? taggedLeaf(this, v.value) : v;
  }

  /** A value's weight; what is not a canonical value is a `TypeMismatch`. */
  leafWeight(value: Value): Result<bigint, TypeMismatch> {
    if (!isTagged(this)) return err(notAProfile());
    const v = valueArg(value, 0);
    return v.ok ? ok(v.value.weight) : v;
  }

  /** A node's hash; digests that are not `Uint8Array`s are a `TypeMismatch`. */
  node(left: Uint8Array, right: Uint8Array): Result<Uint8Array, TypeMismatch> {
    return isTagged(this) ? checkedNode(this, left, right) : err(notAProfile());
  }
}
Object.freeze(TaggedMerkleHashing);
Object.freeze(TaggedMerkleHashing.prototype);

/** RFC 6962's one-byte prefixes, for external logs: leaves are raw bytes. */
export class Rfc6962MerkleHashing implements MerkleHashing<Uint8Array> {
  readonly profile = "rfc6962";
  readonly algorithm: HashAlgorithm;
  readonly size: number;
  private constructor(token: Token, algorithm: HashAlgorithm) {
    // without the token, nothing of the caller's is kept: its algorithm is neither hashed with nor reported, and every
    // method refuses the unbranded receiver
    const a: HashAlgorithm = token === TOKEN ? algorithm : "SHA-256";
    this.algorithm = a;
    this.size = outputSizeOf(a);
    if (token === TOKEN) RFC.stamp(this);
    Object.freeze(this);
  }

  static {
    isRfc = (x): x is Rfc6962MerkleHashing => RFC.has(x);
  }

  /** The profile over `algorithm`; one that is not a `HashAlgorithm` (from a JavaScript caller) is a `TypeMismatch`. */
  static of(algorithm: HashAlgorithm): Result<Rfc6962MerkleHashing, TypeMismatch> {
    const a = algorithmArg(algorithm, 0);
    return a.ok ? ok(new Rfc6962MerkleHashing(TOKEN, a.value)) : a;
  }

  get empty(): Uint8Array {
    return digestOf(this.algorithm, new Uint8Array(0));
  }

  /** A raw leaf's hash, `H(0x00 || data)`; what is not a `Uint8Array` is a `TypeMismatch`. */
  leaf(data: Uint8Array): Result<Uint8Array, Refusal> {
    if (!isRfc(this)) return err(notAProfile());
    // a raw leaf of any length is hashed
    const b = bytesArg(data, 0);
    return b.ok ? ok(hashPartsOf(this.algorithm, [Uint8Array.of(0), b.value])) : b;
  }

  /** Raw bytes weigh one more than their length (their own, never their `length` property's). */
  leafWeight(data: Uint8Array): Result<bigint, TypeMismatch> {
    if (!isRfc(this)) return err(notAProfile());
    // measured only, by its internal length: nothing of it is read
    const n = bytesLength(data);
    return n === undefined ? err(argumentType("bytes", 0)) : ok(BigInt(n) + 1n);
  }

  /** A node's hash, `H(0x01 || left || right)`; digests that are not `Uint8Array`s are a `TypeMismatch`. */
  node(left: Uint8Array, right: Uint8Array): Result<Uint8Array, TypeMismatch> {
    return isRfc(this) ? checkedNode(this, left, right) : err(notAProfile());
  }
}
Object.freeze(Rfc6962MerkleHashing);
Object.freeze(Rfc6962MerkleHashing.prototype);

const withinIndex = (n: bigint): boolean => n >= 0n && n <= MAX_TREE_INDEX;

/**
 * A caller's path, the argument at `position`: an array of `Uint8Array`s, read by index, each copied from its own memory
 * (a proof keeps the path it is given, of any digests, and sizes them when it is checked).
 */
const pathArg = (path: unknown, position: number): Result<Uint8Array[], TypeMismatch> =>
  readArray(path, "array", position, (d, i) => {
    const own = ownCopy(d, UNBOUNDED);
    return own === undefined || typeof own === "number" ? err(argumentType("bytes", position, i)) : ok(own);
  });

/**
 * A caller's digests, read by index, each measured against the profile's `width`: copied if they fit, else kept as their
 * length (never copied), which `digests` refuses with every other size, after the whole array's types.
 */
const digestsArg = (path: unknown, width: number, position: number): Result<Measured[], TypeMismatch> =>
  readArray(path, "array", position, (d, i) => {
    const own = ownCopy(d, width);
    return own === undefined ? err(argumentType("bytes", position, i)) : ok(measured(own));
  });

let isInclusion!: (x: unknown) => x is InclusionProof;
let createInclusion!: (index: bigint, size: bigint, path: readonly Uint8Array[]) => InclusionProof;
let inclusionPath!: (p: InclusionProof) => readonly Uint8Array[];

/** An audit path for leaf `index` of a tree of `size` leaves, `0 <= index < size`. */
export class InclusionProof {
  readonly #path: readonly Uint8Array[];
  private constructor(
    token: Token,
    readonly index: bigint,
    readonly size: bigint,
    path: readonly Uint8Array[],
  ) {
    // without the token none of the caller's arguments is kept: every field is a fixed default
    if (token !== TOKEN) [this.index, this.size] = [0n, 0n];
    this.#path = token === TOKEN ? Object.freeze(path) : [];
    if (token === TOKEN) INCLUSION.stamp(this);
    Object.freeze(this);
  }

  static {
    isInclusion = (x): x is InclusionProof => INCLUSION.has(x);
    createInclusion = (index, size, path) => new InclusionProof(TOKEN, index, size, path);
    inclusionPath = (p) => p.#path;
  }

  /** The path's digests, leaf side first (copies). */
  get path(): readonly Uint8Array[] {
    return this.#path.map(copyBytes);
  }

  /**
   * The proof of leaf `index` in a tree of `size`; indices out of order or range are `IndexOutOfRange`. An index or size
   * that is not a `bigint` in the signed 64-bit range (`int64`), or a path that is not an array of `Uint8Array`s, is a
   * `TypeMismatch`; the path's digests are copied from their own memory, and sized when the proof is checked.
   */
  static of(index: bigint, size: bigint, path: readonly Uint8Array[]): Result<InclusionProof, Refusal> {
    const i = int64Arg(index, 0);
    if (!i.ok) return i;
    const s = int64Arg(size, 1);
    if (!s.ok) return s;
    const p = pathArg(path, 2);
    return p.ok ? inclusionOf(i.value, s.value, p.value) : p;
  }

  /**
   * A proof from its canonical value (`merkle-inclusion`), its digests sized for `hashing`. A value heavier than
   * `MAX_PROOF_WEIGHT` is `Encoding`, refused before it is decoded; what is not a profile or a value is a `TypeMismatch`.
   */
  static decode(hashing: MerkleHashing<unknown>, value: Value): Result<InclusionProof, Refusal> {
    const h = profileArg(hashing, 0);
    if (!h.ok) return h;
    const v = valueArg(value, 1);
    return v.ok ? decodeInclusion(h.value, v.value) : v;
  }

  /** The canonical value (`merkle-inclusion`). */
  encode(): Result<Value, MerkleError> {
    const v = models.merkle.MerkleInclusion.encode({ index: this.index, size: this.size, path: this.#path });
    return v.ok ? v : err(unencoded(v.error));
  }
}
Object.freeze(InclusionProof);
Object.freeze(InclusionProof.prototype);

/** {@link InclusionProof.of} over checked arguments, the path owned (kept as it is). */
const inclusionOf = (index: bigint, size: bigint, path: readonly Uint8Array[]): Result<InclusionProof, MerkleError> =>
  index >= 0n && index < size && withinIndex(size)
    ? ok(createInclusion(index, size, path))
    : err({ kind: "IndexOutOfRange", index, size });

function decodeInclusion(h: Profile, value: Value): Result<InclusionProof, MerkleError> {
  const w = decodeInput(models.merkle.MerkleInclusion, value);
  if (!w.ok) return err(valueRefusal({ kind: "Decode", failure: w.error }));
  const sized = digests(h, w.value.path, pathElement);
  return sized ?? inclusionOf(w.value.index, w.value.size, w.value.path.map(copyBytes));
}

let isConsistency!: (x: unknown) => x is ConsistencyProof;
let createConsistency!: (oldSize: bigint, newSize: bigint, path: readonly Uint8Array[]) => ConsistencyProof;
let consistencyPath!: (p: ConsistencyProof) => readonly Uint8Array[];

/** A consistency path between tree sizes `0 <= oldSize <= newSize`. */
export class ConsistencyProof {
  readonly #path: readonly Uint8Array[];
  private constructor(
    token: Token,
    readonly oldSize: bigint,
    readonly newSize: bigint,
    path: readonly Uint8Array[],
  ) {
    // without the token none of the caller's arguments is kept: every field is a fixed default
    if (token !== TOKEN) [this.oldSize, this.newSize] = [0n, 0n];
    this.#path = token === TOKEN ? Object.freeze(path) : [];
    if (token === TOKEN) CONSISTENCY.stamp(this);
    Object.freeze(this);
  }

  static {
    isConsistency = (x): x is ConsistencyProof => CONSISTENCY.has(x);
    createConsistency = (oldSize, newSize, path) => new ConsistencyProof(TOKEN, oldSize, newSize, path);
    consistencyPath = (p) => p.#path;
  }

  get path(): readonly Uint8Array[] {
    return this.#path.map(copyBytes);
  }

  /**
   * Sizes out of order, or outside the tree-index range, are `InvalidSizes`, as in Scala and the verifier. Sizes that
   * are not `bigint`s in the signed 64-bit range (`int64`), or a path that is not an array of `Uint8Array`s, are a
   * `TypeMismatch`; the path is copied.
   */
  static of(oldSize: bigint, newSize: bigint, path: readonly Uint8Array[]): Result<ConsistencyProof, Refusal> {
    const o = int64Arg(oldSize, 0);
    if (!o.ok) return o;
    const n = int64Arg(newSize, 1);
    if (!n.ok) return n;
    const p = pathArg(path, 2);
    return p.ok ? consistencyOf(o.value, n.value, p.value) : p;
  }

  /**
   * A proof from its canonical value (`merkle-consistency`), its digests sized for `hashing`. A value heavier than
   * `MAX_PROOF_WEIGHT` is `Encoding`, refused before it is decoded; what is not a profile or a value is a `TypeMismatch`.
   */
  static decode(hashing: MerkleHashing<unknown>, value: Value): Result<ConsistencyProof, Refusal> {
    const h = profileArg(hashing, 0);
    if (!h.ok) return h;
    const v = valueArg(value, 1);
    return v.ok ? decodeConsistency(h.value, v.value) : v;
  }

  encode(): Result<Value, MerkleError> {
    const v = models.merkle.MerkleConsistency.encode({ old: this.oldSize, new: this.newSize, path: this.#path });
    return v.ok ? v : err(unencoded(v.error));
  }
}
Object.freeze(ConsistencyProof);
Object.freeze(ConsistencyProof.prototype);

/** {@link ConsistencyProof.of} over checked arguments, the path owned (kept as it is). */
const consistencyOf = (oldSize: bigint, newSize: bigint, path: readonly Uint8Array[]): Result<ConsistencyProof, MerkleError> =>
  oldSize >= 0n && oldSize <= newSize && withinIndex(newSize)
    ? ok(createConsistency(oldSize, newSize, path))
    : err({ kind: "InvalidSizes", oldSize, newSize });

function decodeConsistency(h: Profile, value: Value): Result<ConsistencyProof, MerkleError> {
  const w = decodeInput(models.merkle.MerkleConsistency, value);
  if (!w.ok) return err(valueRefusal({ kind: "Decode", failure: w.error }));
  const sized = digests(h, w.value.path, pathElement);
  return sized ?? consistencyOf(w.value.old, w.value.new, w.value.path.map(copyBytes));
}

/** A proof or a model that does not decode or encode: `Encoding`, holding the codec's refusal. */
const valueRefusal = (e: codec.ModelError): MerkleError => ({ kind: "Encoding", reason: { kind: "Value", cause: codec.refusalOfModel(e) } });

type DigestSubject = models.proofsErrors.MerkleDigestSubject;
const ROOT: DigestSubject = Object.freeze({ kind: "Root" });
const LEAF_HASH: DigestSubject = Object.freeze({ kind: "LeafHash" });
const OLD_ROOT: DigestSubject = Object.freeze({ kind: "OldRoot" });
const NEW_ROOT: DigestSubject = Object.freeze({ kind: "NewRoot" });
const pathElement = (index: number): DigestSubject => ({ kind: "Path", index });
const leafHashAt = (index: number): DigestSubject => ({ kind: "LeafHashes", index });

/** The refusal of a digest not of the profile's size (an oversized one by its length, never copied). */
const unsized = (h: Profile, subject: DigestSubject, d: Measured): Result<never, MerkleError> =>
  err({ kind: "Encoding", reason: { kind: "InvalidDigest", subject, error: invalidLength(h.algorithm, h.size, d.length) } });

/** The first digest of `path` not of the profile's size, refused as `subject` of its index; `undefined` when every one is. */
function digests(h: Profile, path: readonly Measured[], subject: (index: number) => DigestSubject): Result<never, MerkleError> | undefined {
  for (const [i, d] of path.entries()) if (!isSized(d, h.size)) return unsized(h, subject(i), d);
  return undefined;
}

const invalid = (reason: models.proofsErrors.MerkleProofReason): Result<never, MerkleError> => err({ kind: "InvalidProof", reason });
const tooLong = (proof: models.proofsErrors.MerkleProofForm): Result<never, MerkleError> => invalid({ kind: "PathTooLong", proof });
const tooShort = (proof: models.proofsErrors.MerkleProofForm): Result<never, MerkleError> => invalid({ kind: "PathTooShort", proof });
const mismatch = (expected: Uint8Array, computed: Uint8Array): Result<never, MerkleError> => err({ kind: "RootMismatch", expected: toHexOf(expected), computed: toHexOf(computed) });

/** Right-shifts both until `fn` is odd or zero. */
function shiftUntilOddOrZero(fn: bigint, sn: bigint): readonly [bigint, bigint] {
  let [f, s] = [fn, sn];
  while ((f & 1n) === 0n && f !== 0n) [f, s] = [f >> 1n, s >> 1n];
  return [f, s];
}

/**
 * RFC 9162 section 2.1.3.2: whether `leafHash` is leaf `proof.index` of the tree of `proof.size` leaves with `root`. A
 * well-formed proof that fails is `InvalidProof` or `RootMismatch`; digests of the wrong size are `Encoding`. What is
 * not a profile, a `Uint8Array` or an `InclusionProof` is a `TypeMismatch`.
 */
export function checkInclusion(hashing: MerkleHashing<unknown>, root: Uint8Array, leafHash: Uint8Array, proof: InclusionProof): Result<undefined, Refusal> {
  // each check allocates nothing but the two digests' snapshots; a refusal is a shared constant
  if (!isTagged(hashing) && !isRfc(hashing)) return err(argumentType("merkleHashing", 0));
  // measured within the profile's digest size: a longer root or leaf hash is kept as its length (never copied), which
  // the size checks below refuse, after the proof's type, as before
  const r = ownCopy(root, hashing.size);
  const l = ownCopy(leafHash, hashing.size);
  if (r === undefined) return err(argumentType("bytes", 1));
  if (l === undefined) return err(argumentType("bytes", 2));
  return isInclusion(proof) ? inclusionCheck(hashing, measured(r), measured(l), proof) : err(argumentType("inclusionProof", 3));
}

function inclusionCheck(h: Profile, root: Measured, leafHash: Measured, proof: InclusionProof): Result<undefined, MerkleError> {
  if (!isSized(root, h.size)) return unsized(h, ROOT, root);
  if (!isSized(leafHash, h.size)) return unsized(h, LEAF_HASH, leafHash);
  const path = inclusionPath(proof);
  const lengths = digests(h, path, pathElement);
  if (lengths !== undefined) return lengths;
  if (proof.index < 0n || proof.index >= proof.size) return err({ kind: "IndexOutOfRange", index: proof.index, size: proof.size });
  let fn = proof.index;
  let sn = proof.size - 1n;
  let r = leafHash;
  for (const p of path) {
    if (sn === 0n) return tooLong("inclusion");
    if ((fn & 1n) === 1n || fn === sn) {
      [fn, sn] = (fn & 1n) === 0n ? shiftUntilOddOrZero(fn, sn) : [fn, sn];
      r = nodeOf(h, p, r);
    } else r = nodeOf(h, r, p);
    [fn, sn] = [fn >> 1n, sn >> 1n];
  }
  if (sn !== 0n) return tooShort("inclusion");
  return bytesEqual(r, root) ? ok(undefined) : mismatch(root, r);
}

/**
 * RFC 9162 section 2.1.4.2: whether the tree of `oldRoot` is a prefix of the tree of `newRoot`. What is not a profile,
 * a `Uint8Array` or a `ConsistencyProof` is a `TypeMismatch`.
 */
export function checkConsistency(hashing: MerkleHashing<unknown>, oldRoot: Uint8Array, newRoot: Uint8Array, proof: ConsistencyProof): Result<undefined, Refusal> {
  if (!isTagged(hashing) && !isRfc(hashing)) return err(argumentType("merkleHashing", 0));
  // measured as checkInclusion measures its digests: a longer one refused by the size checks, after the proof's type
  const o = ownCopy(oldRoot, hashing.size);
  const n = ownCopy(newRoot, hashing.size);
  if (o === undefined) return err(argumentType("bytes", 1));
  if (n === undefined) return err(argumentType("bytes", 2));
  return isConsistency(proof) ? consistencyCheck(hashing, measured(o), measured(n), proof) : err(argumentType("consistencyProof", 3));
}

function consistencyCheck(h: Profile, oldRoot: Measured, newRoot: Measured, proof: ConsistencyProof): Result<undefined, MerkleError> {
  if (!isSized(oldRoot, h.size)) return unsized(h, OLD_ROOT, oldRoot);
  if (!isSized(newRoot, h.size)) return unsized(h, NEW_ROOT, newRoot);
  const given = consistencyPath(proof);
  const lengths = digests(h, given, pathElement);
  if (lengths !== undefined) return lengths;
  const [m, n] = [proof.oldSize, proof.newSize];
  if (m < 0n || m > n) return err({ kind: "InvalidSizes", oldSize: m, newSize: n });
  if (m === 0n) return given.length === 0 && bytesEqual(oldRoot, emptyOf(h)) ? ok(undefined) : invalid({ kind: "EmptyOldTree" });
  if (m === n) return given.length === 0 && bytesEqual(oldRoot, newRoot) ? ok(undefined) : invalid({ kind: "EqualSizes" });
  const path = (m & (m - 1n)) === 0n ? [oldRoot, ...given] : given;
  const [first, ...rest] = path;
  if (first === undefined) return invalid({ kind: "EmptyPath" });
  let [fn, sn] = [m - 1n, n - 1n];
  while ((fn & 1n) === 1n) [fn, sn] = [fn >> 1n, sn >> 1n];
  let fr = first;
  let sr = first;
  for (const c of rest) {
    if (sn === 0n) return tooLong("consistency");
    if ((fn & 1n) === 1n || fn === sn) {
      [fn, sn] = (fn & 1n) === 0n ? shiftUntilOddOrZero(fn, sn) : [fn, sn];
      fr = nodeOf(h, c, fr);
      sr = nodeOf(h, c, sr);
    } else sr = nodeOf(h, sr, c);
    [fn, sn] = [fn >> 1n, sn >> 1n];
  }
  if (sn !== 0n) return tooShort("consistency");
  if (!bytesEqual(fr, oldRoot)) return mismatch(oldRoot, fr);
  return bytesEqual(sr, newRoot) ? ok(undefined) : mismatch(newRoot, sr);
}

/** A failed check that is a well-formed proof of something else is `false`; the other failures are errors. */
function outcome(r: Result<undefined, Refusal>): Result<boolean, Refusal> {
  if (r.ok) return ok(true);
  return r.error.kind === "InvalidProof" || r.error.kind === "RootMismatch" ? ok(false) : r;
}

/** {@link checkInclusion} as a verdict: `InvalidProof` and `RootMismatch` are `false`. */
export function verifyInclusion(hashing: MerkleHashing<unknown>, root: Uint8Array, leafHash: Uint8Array, proof: InclusionProof): Result<boolean, Refusal> {
  return outcome(checkInclusion(hashing, root, leafHash, proof));
}

/** {@link checkConsistency} as a verdict: `InvalidProof` and `RootMismatch` are `false`. */
export function verifyConsistency(hashing: MerkleHashing<unknown>, oldRoot: Uint8Array, newRoot: Uint8Array, proof: ConsistencyProof): Result<boolean, Refusal> {
  return outcome(checkConsistency(hashing, oldRoot, newRoot, proof));
}

/** A trusted tree head: a root and the size of the tree it is the root of, taken together. */
export interface MerkleHead {
  readonly root: Uint8Array;
  readonly size: bigint;
}

/** A caller's head as read: its root copied, or the length of one longer than the profile's digest (never copied). */
interface HeadArg {
  readonly root: Measured;
  readonly size: bigint;
}

/** Which head of a call: `merkle_verify`'s, or `merkle_consistency_verify`'s old or new one. */
type Head = models.proofsErrors.MerkleHead;

/** The trusted root a head holds, as a refusal names it. */
const HEAD_ROOT: Readonly<Record<Head, DigestSubject>> = Object.freeze({ head: ROOT, oldHead: OLD_ROOT, newHead: NEW_ROOT });

/**
 * A caller's head, the argument at `position`, its fields read once each: an object whose `root` is a `Uint8Array`
 * (copied) and whose `size` is a `bigint`; anything else, or a part not of its type, is a `TypeMismatch` of the head.
 */
function headArg(h: Profile, head: unknown, position: number): Result<HeadArg, TypeMismatch> {
  if (!isObject(head)) return err(argumentType("merkleHead", position));
  // copied as read: the size's getter, or the other head's, may run caller code that changes or detaches it; one
  // longer than the profile's digest is kept as its length, which checkHead refuses after every argument's type
  const own = ownCopy(Reflect.get(head, "root"), h.size);
  if (own === undefined) return err(argumentType("merkleHead", position));
  const root = measured(own);
  // guarded: the root's getter may have revoked the head; REVOKED is no bigint
  const size: unknown = readGuarded(head, "size");
  return typeof size === "bigint" ? ok({ root, size }) : err(argumentType("merkleHead", position));
}

/**
 * A caller's head checked: a root of the profile's size, narrowed to bytes, then a tree size; or `Encoding` (root first),
 * a size outside the tree-index range named by its sign and its magnitude's bit length.
 */
function checkHead(h: Profile, what: Head, head: HeadArg): Result<MerkleHead, MerkleError> {
  const root = head.root;
  if (!isSized(root, h.size)) return unsized(h, HEAD_ROOT[what], root);
  if (withinIndex(head.size)) return ok({ root, size: head.size });
  const negative = head.size < 0n;
  return err({ kind: "Encoding", reason: { kind: "HeadSize", head: what, negative, bits: bitsOf(negative ? -head.size : head.size) } });
}

/**
 * The JLVM's `merkle_verify [head, leaf, proof]`: whether `leaf` is in the tree of the trusted `head`, with the proof as
 * its canonical value. The leaf is a value for the tagged profile and raw bytes for RFC 6962. A proof whose size is not
 * the head's is `false`: a smaller tree's root can satisfy a proof that claims a larger size (merkle.md section 3).
 * Every argument's type is checked first (the head's fields read once each), then the head (its root's width, then its
 * size), then the leaf's weight, all before the proof is decoded (cheap checks first, conformance.md section 5); a raw
 * leaf is measured until then, and copied only once the proof's size is the head's.
 */
export function merkleVerify<L>(hashing: MerkleHashing<L>, head: MerkleHead, leaf: L, proof: Value): Result<boolean, Refusal> {
  const h = profileArg(hashing, 0);
  if (!h.ok) return h;
  const hd = headArg(h.value, head, 1);
  if (!hd.ok) return hd;
  const l = leafArg(h.value, leaf, 2);
  if (!l.ok) return l;
  const v = valueArg(proof, 3);
  if (!v.ok) return v;
  const c = checkHead(h.value, "head", hd.value);
  if (!c.ok) return c;
  // the leaf is a claim: bounded by weight before it is hashed and before the proof is decoded
  if (l.value.weight > MAX_PROOF_WEIGHT) return err({ kind: "TooLarge", limit: Number(MAX_PROOF_WEIGHT) });
  const p = decodeInclusion(h.value, v.value);
  if (!p.ok) return p;
  if (p.value.size !== hd.value.size) return ok(false);
  const lh = leafOf(h.value, l.value, 2);
  return lh.ok ? outcome(inclusionCheck(h.value, c.value.root, lh.value, p.value)) : lh;
}

/**
 * The JLVM's `merkle_consistency_verify [oldHead, newHead, proof]`: sizes that differ from the heads' are `false`.
 * Every argument's type is checked first, each head's fields read once.
 */
export function merkleConsistencyVerify(hashing: MerkleHashing<unknown>, oldHead: MerkleHead, newHead: MerkleHead, proof: Value): Result<boolean, Refusal> {
  const h = profileArg(hashing, 0);
  if (!h.ok) return h;
  const oh = headArg(h.value, oldHead, 1);
  if (!oh.ok) return oh;
  const nh = headArg(h.value, newHead, 2);
  if (!nh.ok) return nh;
  const v = valueArg(proof, 3);
  if (!v.ok) return v;
  const o = checkHead(h.value, "oldHead", oh.value);
  if (!o.ok) return o;
  const n = checkHead(h.value, "newHead", nh.value);
  if (!n.ok) return n;
  const p = decodeConsistency(h.value, v.value);
  if (!p.ok) return p;
  if (p.value.oldSize !== oh.value.size || p.value.newSize !== nh.value.size) return ok(false);
  return outcome(consistencyCheck(h.value, o.value.root, n.value.root, p.value));
}

/**
 * The root of the tree over `leafHashes` (merkle.md section 1): pair level by level, promoting an unpaired last node.
 * What is not a profile, or not an array of `Uint8Array`s (read by index, each copied), is a `TypeMismatch`.
 */
export function merkleRoot(hashing: MerkleHashing<unknown>, leafHashes: readonly Uint8Array[]): Result<Uint8Array, Refusal> {
  const h = profileArg(hashing, 0);
  if (!h.ok) return h;
  // each leaf hash copied if it has at most the digest's size, else kept as its length (never copied); every size is
  // checked after the whole array's types, as before
  const given = digestsArg(leafHashes, h.value.size, 1);
  if (!given.ok) return given;
  // each narrowed to bytes as its size is checked, the first of another size refused by its index
  const sized: Uint8Array[] = [];
  for (const [i, d] of given.value.entries()) {
    if (!isSized(d, h.value.size)) return unsized(h.value, leafHashAt(i), d);
    sized.push(d);
  }
  let level: readonly Uint8Array[] = sized;
  if (level.length === 0) return ok(emptyOf(h.value));
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const [l, r] = [level[i], level[i + 1]];
      if (l !== undefined) next.push(r === undefined ? l : nodeOf(h.value, l, r));
    }
    level = next;
  }
  return ok(level[0] ?? emptyOf(h.value));
}

/** An encoder's refusal: past its weight budget is `TooLarge`, its limit the budget as applied; outside the schema is `Encoding`. */
const unencoded = (e: CanonicalError | TooLarge): MerkleError => (e.kind === "TooLarge" ? { kind: "TooLarge", limit: e.limit } : valueRefusal({ kind: "Canonical", cause: e }));
