/**
 * Sigma protocols over secp256k1, byte-compatible with Ergo (`docs/specs/sigma.md`): propositions, the verifier and the
 * prover, as Rust's `dilf4s_signing::sigma` (the Scala reference, `xyz.kd5ujc.crypto.sigma`, settles any difference).
 *
 * A {@link Proposition} is a tree of `and`, `or` and `threshold` over `dlog` and `dhtuple` statements. It is decoded
 * only from its canonical form ({@link Proposition.fromValue}), so every proposition meets section 3: statement points
 * on the curve and not the identity, 1 to 255 children per connective, `1 <= k <= n`, at most 64 levels and 4096
 * leaves. It is held flat, in pre-order, so decoding, the proof walk and the transcript are loops: nothing recurses on
 * the shape of the input. The prover also keeps it as a tree, built by the decoder, and recurses on that, at most 64
 * calls deep.
 *
 * - {@link verify} checks a proof of a decoded proposition for a message: the JLVM's `sigma_verify`, once its
 *   proposition is decoded (Rust's `sigma_proposition`, then `sigma_verify`).
 * - {@link verifyValue} decodes the proposition from its canonical form first.
 * - {@link verifyDlogBytes} checks a single-key proof (Ergo's P2PK signature): the JLVM's `schnorr_verify`.
 * - {@link prove} proves a decoded proposition from secrets for a message (section 7), under a seed drawn from the
 *   caller's cryptographic generator; {@link proveWithSeed} under a seed the caller gives (deterministic: the vectors'
 *   form); {@link proveValue} and {@link proveValueWithSeed} decode the proposition from its canonical form first.
 *
 * Malformed input is a `SigmaError`; a well-formed proof that fails is `false`. The prover refuses with a
 * `SigmaProverError`: a proposition that does not decode, or secrets that do not satisfy it. An argument of the wrong
 * type (from JavaScript, or a cast) is core's `TypeMismatch`, checked for every argument, in order, before anything is
 * decoded.
 */
import { err, isValue, models, ok, type MapValue, type Result, type TypeMismatch, type Value } from "@kd5ujc/dilf4s-core";
import { argumentType, attempt, bytesLength, hashPartsOf, isArrayGuarded, isBytes, isRevokedProxy, keepThrown, mint, ownCopy, UNBOUNDED } from "@kd5ujc/dilf4s-core/internal";
import { ScalarMultiplier } from "@noble/curves/abstract/curve.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";

import type { SigmaError, SigmaProverError } from "./errors.js";
import { beToBig, bigToBE, equal, isZero, mod, u32be } from "./internal/bytes.js";
import { messageOf, readEach, verdict } from "./internal/check.js";
import { evaluate, fromBytes as element192, interpolate, toBytes, type Gf2_192 } from "./internal/gf2_192.js";
import { INTERNAL, type Internal } from "./internal/token.js";

/** A sigma refusal, or an argument of the wrong type. */
export type SigmaRefusal = SigmaError | TypeMismatch;

/** Bytes of a challenge: 192-bit soundness. */
export const CHALLENGE_LENGTH = 24;

/** Bytes of an encoded group element: SEC1 compressed, or 33 zero bytes for the identity. */
export const ELEMENT_LENGTH = 33;

/** Bytes of a response `z`: a big-endian scalar below the group order. */
export const SCALAR_LENGTH = 32;

/** The deepest a proposition nests (a leaf alone is depth 1). */
export const MAX_DEPTH: number = models.limits.SIGMA_MAX_DEPTH;

/** The most leaves a proposition has. */
export const MAX_LEAVES: number = models.limits.SIGMA_MAX_LEAVES;

/** The most children of one connective: a threshold's evaluation points are the bytes `1..=n`. */
export const MAX_CHILDREN: number = models.limits.SIGMA_MAX_CHILDREN;

/**
 * The weight of the heaviest valid proposition in its canonical form (section 3): 4096 `dhtuple` leaves (158 each) at
 * depth 64, under `1 + 255 + 61·4096` one-`k` thresholds (29 each, plus their children). A heavier value is refused
 * before any of it is decoded. A `bigint`, as a value's `weight` is.
 */
export const MAX_WEIGHT = BigInt(models.limits.SIGMA_MAX_WEIGHT);

const Point = secp256k1.Point;
type CurvePoint = typeof Point.BASE;

/** The field modulus `p` and the group order `q`. */
const P: bigint = Point.Fp.ORDER;
const Q: bigint = Point.Fn.ORDER;

/**
 * A leaf statement is Ergo's `ErgoTree` for `SigmaPropConstant(leaf)`, constants segregated: this header (version 0,
 * segregated, one constant of type `SigmaProp`), the leaf's opcode and points, then {@link TREE_BODY}.
 */
const TREE_HEADER: readonly number[] = Object.freeze([0x10, 0x01, 0x08]);

/** The body of a leaf statement: `ConstantPlaceholder(0)`. */
const TREE_BODY: readonly number[] = Object.freeze([0x73, 0x00]);

/** `ProveDlog`. */
const DLOG_OPCODE = 0xcd;

/** `ProveDHTuple`. */
const DH_TUPLE_OPCODE = 0xce;

/** The bytes of a leaf statement of `points` points: 39 for a `dlog`, 138 for a `dhtuple`. */
const statementLength = (points: number): number => TREE_HEADER.length + 1 + points * ELEMENT_LENGTH + TREE_BODY.length;

/** A leaf's transcript bytes (section 4), `01 ‖ len(s) ‖ s ‖ len(c) ‖ c`, its commitment `c` of `commitments` elements. */
const leafBytes = (points: number, commitments: number): number => 1 + 2 + statementLength(points) + 2 + commitments * ELEMENT_LENGTH;
const DLOG_LEAF_BYTES = leafBytes(1, 1);
const DH_TUPLE_LEAF_BYTES = leafBytes(4, 2);

/** Every proof of `dlog(pk)`: its root challenge and its response. */
const DLOG_PROOF_LENGTH = CHALLENGE_LENGTH + SCALAR_LENGTH;

// ------------------------------------------------------------------ refusals

/** A proposition's canonical form that is not a canonical value: argument 0 of every call taking one. */
const NOT_A_VALUE = argumentType("value", 0);
/** A proposition that is not one this package made: argument 0 of `verify`. */
const NOT_A_PROPOSITION = argumentType("sigmaProposition", 0);
/** `verify`'s and `verifyValue`'s proof (argument 1) and message (argument 2) that are not bytes. */
const PROOF_NOT_BYTES = argumentType("bytes", 1);
const MESSAGE_NOT_BYTES = argumentType("bytes", 2);

type SigmaPropositionReason = models.cryptoErrors.SigmaPropositionReason;
type SigmaPointRole = models.cryptoErrors.SigmaPointRole;
type SigmaPropositionType = models.cryptoErrors.SigmaPropositionType;
type GroupDecodeReason = models.cryptoErrors.GroupDecodeReason;

const invalid = (reason: SigmaPropositionReason): SigmaError => ({ kind: "InvalidProposition", reason });
const invalidPoint = (role: SigmaPointRole, reason: GroupDecodeReason): SigmaError => ({ kind: "InvalidPoint", role, reason });
const tooWide = (): SigmaError => invalid({ kind: "Children", max: MAX_CHILDREN });
const tooManyLeaves = (): SigmaError => invalid({ kind: "Leaves", max: MAX_LEAVES });
const wrongLength = (role: SigmaPointRole, got: number): SigmaError => invalidPoint(role, { kind: "Width", expected: ELEMENT_LENGTH, actual: BigInt(got) });
/** A proof of `actual` bytes where the proposition fixes `expected`. */
const proofLength = (expected: number, actual: number): SigmaError => ({ kind: "ProofLength", expected, actual: BigInt(actual) });
const RESPONSE_OUT_OF_RANGE: SigmaError = Object.freeze({ kind: "ResponseOutOfRange" });

// ------------------------------------------------------------------ group elements

/** A statement point: on the curve, never the identity, with its canonical encoding. */
interface Element {
  readonly bytes: Uint8Array;
  readonly point: CurvePoint;
}

/** 33 bytes: SEC1 compressed, or 33 zero bytes for the identity (Ergo's encoding, not SEC1's single zero byte). */
const encode = (p: CurvePoint): Uint8Array => (p.is0() ? new Uint8Array(ELEMENT_LENGTH) : p.toBytes(true));

/**
 * A group element from its canonical encoding (section 1); `undefined` is the identity. Only canonical encodings
 * decode: 33 bytes, prefix `02` or `03` with `x` below the field modulus and on the curve, or 33 zero bytes. Each of
 * these is checked before noble sees the bytes; its decompression is the one call that may throw, and what it throws is
 * the `NotOnCurve` refusal's kept cause.
 */
function decodeElement(role: SigmaPointRole, bytes: Uint8Array): Result<Element | undefined, SigmaError> {
  if (bytes.length !== ELEMENT_LENGTH) return err(wrongLength(role, bytes.length));
  if (isZero(bytes)) return ok(undefined);
  const prefix = bytes[0] ?? 0;
  if (prefix !== 0x02 && prefix !== 0x03) return err(invalidPoint(role, { kind: "InvalidPrefix", actual: prefix }));
  if (beToBig(bytes.subarray(1)) >= P) return err(invalidPoint(role, { kind: "CoordinateRange" }));
  const point = attempt("secp256k1PointFromBytes", () => Point.fromBytes(bytes));
  if (!point.ok) return err(keepThrown(invalidPoint(role, { kind: "NotOnCurve" }), point.error));
  return equal(encode(point.value), bytes) ? ok({ bytes, point: point.value }) : err(invalidPoint(role, { kind: "NonCanonicalEncoding" }));
}

/**
 * A statement point is never the identity: `dlog(O)` holds for `w = 0`, so anyone could prove it, and likewise a
 * tuple with `u` or `v` the identity; an identity base proves nothing.
 */
function statementPoint(role: SigmaPointRole, decoded: Element | undefined): Result<Element, SigmaError> {
  return decoded === undefined ? err(invalid({ kind: "Identity", role })) : ok(decoded);
}

// ------------------------------------------------------------------ propositions

/** One node of a proposition, in pre-order: a connective is followed by its `n` children's subtrees. */
type Node =
  | { readonly kind: "dlog"; readonly pk: Element }
  | { readonly kind: "dhtuple"; readonly points: readonly [Element, Element, Element, Element] }
  | { readonly kind: "and"; readonly n: number }
  | { readonly kind: "or"; readonly n: number }
  | { readonly kind: "threshold"; readonly k: number; readonly n: number };

type Leaf = Extract<Node, { readonly kind: "dlog" | "dhtuple" }>;

/** A connective's own transcript header (section 4): its kind, `k` for a threshold, and its number of children. */
type Header = Exclude<Node, Leaf>;

/**
 * The proposition as a tree, which the prover walks: a leaf, or a connective with its children's subtrees. Built by the
 * decoder alongside the pre-order nodes, so it has the shape {@link MAX_DEPTH} bounds.
 */
type Tree =
  | Leaf
  | { readonly kind: "and" | "or"; readonly n: number; readonly children: readonly Tree[] }
  | { readonly kind: "threshold"; readonly k: number; readonly n: number; readonly children: readonly Tree[] };

type Branch = Exclude<Tree, Leaf>;

/** The tree of a proposition not made by this package: never proved, as nothing takes such a proposition. */
const NO_TREE: Tree = Object.freeze({ kind: "and", n: 0, children: Object.freeze([]) });

/** A connective before its children are checked; a threshold's `k` as given. */
type Connective = { readonly kind: "and" } | { readonly kind: "or" } | { readonly kind: "threshold"; readonly k: number };

/**
 * Section 3's checks on a connective with `n` children, in the reference's order (`SigmaProp.threshold` then
 * `SigmaProp.conjecture`): its header and its depth.
 */
function close(kind: Connective, n: number, childDepth: number, leaves: number): Result<{ readonly header: Node; readonly depth: number }, SigmaError> {
  if (kind.kind === "threshold" && !(kind.k >= 1 && kind.k <= n)) return err(invalid({ kind: "Threshold", k: BigInt(kind.k), children: n }));
  if (n === 0) return err(invalid({ kind: "EmptyChildren" }));
  if (n > MAX_CHILDREN) return err(tooWide());
  const depth = childDepth + 1;
  if (depth > MAX_DEPTH) return err(invalid({ kind: "Depth", max: MAX_DEPTH }));
  if (leaves > MAX_LEAVES) return err(tooManyLeaves());
  return ok({ header: kind.kind === "threshold" ? { kind: "threshold", k: kind.k, n } : { kind: kind.kind, n }, depth });
}

/**
 * The exact length of every proof of `nodes` (section 5), `24 + Σ leaves 32 + Σ or-nodes 24·(n−1) + Σ threshold-nodes
 * 24·(n−k)`, and of their transcript (section 4).
 */
function lengths(nodes: readonly Node[]): readonly [number, number] {
  let [proof, transcript] = [CHALLENGE_LENGTH, 0];
  for (const node of nodes) {
    switch (node.kind) {
      case "dlog":
        [proof, transcript] = [proof + SCALAR_LENGTH, transcript + DLOG_LEAF_BYTES];
        break;
      case "dhtuple":
        [proof, transcript] = [proof + SCALAR_LENGTH, transcript + DH_TUPLE_LEAF_BYTES];
        break;
      case "and":
        transcript += 4;
        break;
      case "or":
        [proof, transcript] = [proof + CHALLENGE_LENGTH * (node.n - 1), transcript + 4];
        break;
      case "threshold":
        [proof, transcript] = [proof + CHALLENGE_LENGTH * (node.n - node.k), transcript + 5];
        break;
    }
  }
  return [proof, transcript];
}

const PROPOSITION = mint();
let build!: (nodes: Node[], depth: number, leaves: number, tree: Tree) => Proposition;
let nodesOf!: (p: Proposition) => readonly Node[];
let treeOf!: (p: Proposition) => Tree;
let transcriptLengthOf!: (p: Proposition) => number;

/** A sigma proposition (`docs/specs/sigma.md` section 3), valid by construction: only {@link fromValue} makes one. */
export class Proposition {
  /** Pre-order, frozen. */
  readonly #nodes: readonly Node[];
  readonly #tree: Tree;
  readonly #depth: number;
  readonly #leaves: number;
  readonly #proofLength: number;
  readonly #transcriptLength: number;

  private constructor(token: Internal, nodes: Node[], depth: number, leaves: number, tree: Tree) {
    // without the token, nothing of the caller's is read or kept
    const minted = token === INTERNAL;
    this.#nodes = Object.freeze(minted ? nodes : []);
    this.#tree = minted ? tree : NO_TREE;
    this.#depth = minted ? depth : 0;
    this.#leaves = minted ? leaves : 0;
    [this.#proofLength, this.#transcriptLength] = lengths(this.#nodes);
    if (minted) PROPOSITION.stamp(this);
    Object.freeze(this);
  }

  static {
    build = (nodes, depth, leaves, tree) => new Proposition(INTERNAL, nodes, depth, leaves, tree);
    nodesOf = (p) => p.#nodes;
    treeOf = (p) => p.#tree;
    transcriptLengthOf = (p) => p.#transcriptLength;
  }

  /**
   * The canonical form (section 3), as the JLVM passes it: `{"type": "dlog", "pk": bytes}`, `{"type": "dhtuple", "g",
   * "h", "u", "v": bytes}`, `{"type": "and" | "or", "children": [...]}` or `{"type": "threshold", "k": int,
   * "children": [...]}`, with no other field. Decoded with an explicit stack, in the reference's order
   * (`SigmaProp.decode`, section 3): a value heavier than {@link MAX_WEIGHT} first, before anything is decoded; then,
   * in pre-order, each node's own fields, the leaf bound before a leaf's points and the width before a connective's
   * children; and each connective's remaining checks once its children are decoded.
   *
   * The work is bounded however much `value` shares: its weight is cached, so the first check is O(1), and what passes
   * it is at most {@link MAX_WEIGHT} of logical size, of which at most {@link MAX_LEAVES} leaves are decoded. A point's
   * bytes are measured before they are copied. What is not a canonical value is a `TypeMismatch`.
   */
  static fromValue(value: Value): Result<Proposition, SigmaRefusal> {
    return isValue(value) ? decode(value) : err(NOT_A_VALUE);
  }

  /** The nesting depth: 1 for a leaf. */
  get depth(): number {
    return this.#depth;
  }

  /** The number of leaves. */
  get leaves(): number {
    return this.#leaves;
  }

  /**
   * The exact length of every proof of this proposition (section 5):
   * `24 + Σ leaves 32 + Σ or-nodes 24·(n−1) + Σ threshold-nodes 24·(n−k)`.
   */
  get proofLength(): number {
    return this.#proofLength;
  }
}
Object.freeze(Proposition);
Object.freeze(Proposition.prototype);

/** A connective of {@link decode} whose children are being decoded. */
interface Open {
  readonly kind: Connective;
  readonly items: readonly Value[];
  /** The next child to decode. */
  readonly next: number;
  /** The index of its header in the nodes. */
  readonly header: number;
  /** The deepest child so far. */
  readonly depth: number;
  readonly leaves: number;
  /** The subtrees of its children decoded so far. */
  readonly trees: Tree[];
}

type Step = { readonly kind: "decode"; readonly value: Value } | { readonly kind: "completed"; readonly depth: number; readonly leaves: number; readonly tree: Tree };

type Decoded = { readonly kind: "leaf"; readonly node: Leaf } | { readonly kind: "connective"; readonly connective: Connective; readonly items: readonly Value[] };

/** A placeholder header, replaced once its connective's children are decoded and it is checked. */
const PENDING: Node = Object.freeze({ kind: "and", n: 0 });

/** {@link Proposition.fromValue} of a value. */
function decode(value: Value): Result<Proposition, SigmaError> {
  if (value.weight > MAX_WEIGHT) return err(invalid({ kind: "Weight", max: Number(MAX_WEIGHT) }));
  const nodes: Node[] = [];
  const stack: Open[] = [];
  // every leaf decoded so far, in the whole proposition
  let leaves = 0;
  let step: Step = { kind: "decode", value };
  for (;;) {
    let next: Result<Step, SigmaError>;
    if (step.kind === "decode") {
      const d = decodeNode(step.value, leaves);
      if (!d.ok) return d;
      if (d.value.kind === "leaf") {
        nodes.push(d.value.node);
        leaves += 1;
        next = ok({ kind: "completed", depth: 1, leaves: 1, tree: d.value.node });
      } else {
        const header = nodes.length;
        nodes.push(PENDING);
        next = advance({ kind: d.value.connective, items: d.value.items, next: 0, header, depth: 0, leaves: 0, trees: [] }, stack, nodes);
      }
    } else {
      const parent = stack.pop();
      if (parent === undefined) return ok(build(nodes, step.depth, step.leaves, step.tree));
      parent.trees.push(step.tree);
      next = advance({ ...parent, depth: Math.max(parent.depth, step.depth), leaves: parent.leaves + step.leaves }, stack, nodes);
    }
    if (!next.ok) return next;
    step = next.value;
  }
}

/** The next child of `open` to decode, or, when there is none, `open` checked and closed. */
function advance(open: Open, stack: Open[], nodes: Node[]): Result<Step, SigmaError> {
  const child = open.items[open.next];
  if (child !== undefined) {
    stack.push({ ...open, next: open.next + 1 });
    return ok({ kind: "decode", value: child });
  }
  const closed = close(open.kind, open.items.length, open.depth, open.leaves);
  if (!closed.ok) return closed;
  nodes[open.header] = closed.value.header;
  const n = open.trees.length;
  const tree: Tree = open.kind.kind === "threshold" ? { kind: "threshold", k: open.kind.k, n, children: open.trees } : { kind: open.kind.kind, n, children: open.trees };
  return ok({ kind: "completed", depth: closed.value.depth, leaves: open.leaves, tree });
}

const DLOG_FIELDS: readonly string[] = Object.freeze(["pk"]);
const DH_TUPLE_FIELDS: readonly string[] = Object.freeze(["g", "h", "u", "v"]);
const CONNECTIVE_FIELDS: readonly string[] = Object.freeze(["children"]);
const THRESHOLD_FIELDS: readonly string[] = Object.freeze(["k", "children"]);

/** `k` fits 32 bits, as the reference's `Int`. */
const INT_MIN = -(2n ** 31n);
const INT_MAX = 2n ** 31n - 1n;

/**
 * One node of the canonical form, `leaves` leaves into the proposition: a checked leaf, or a connective, within
 * {@link MAX_CHILDREN}, with its children still to decode.
 */
function decodeNode(value: Value, leaves: number): Result<Decoded, SigmaError> {
  if (value.kind !== "map") return err(invalid({ kind: "ExpectedObject" }));
  const m = value;
  const t = m.get("type");
  const ty = t?.kind === "text" ? t.value : "";
  switch (ty) {
    case "dlog": {
      const f = fields(m, ty, DLOG_FIELDS);
      if (!f.ok) return f;
      if (leaves >= MAX_LEAVES) return err(tooManyLeaves());
      const pk = point(m, "pk");
      if (!pk.ok) return pk;
      const s = statementPoint("pk", pk.value);
      return s.ok ? ok({ kind: "leaf", node: { kind: "dlog", pk: s.value } }) : s;
    }
    case "dhtuple": {
      const f = fields(m, ty, DH_TUPLE_FIELDS);
      if (!f.ok) return f;
      if (leaves >= MAX_LEAVES) return err(tooManyLeaves());
      // all four points decoded, in this order, before any is checked against the identity, as the reference does
      const g = point(m, "g");
      if (!g.ok) return g;
      const h = point(m, "h");
      if (!h.ok) return h;
      const u = point(m, "u");
      if (!u.ok) return u;
      const v = point(m, "v");
      return v.ok ? dhTuple(g.value, h.value, u.value, v.value) : v;
    }
    case "and":
    case "or": {
      const f = fields(m, ty, CONNECTIVE_FIELDS);
      if (!f.ok) return f;
      const items = children(m);
      return items.ok ? ok({ kind: "connective", connective: { kind: ty }, items: items.value }) : items;
    }
    case "threshold": {
      const f = fields(m, ty, THRESHOLD_FIELDS);
      if (!f.ok) return f;
      const k = m.get("k");
      if (k?.kind !== "int" || k.value < INT_MIN || k.value > INT_MAX) return err(invalid({ kind: "ThresholdInteger" }));
      const items = children(m);
      return items.ok ? ok({ kind: "connective", connective: { kind: "threshold", k: Number(k.value) }, items: items.value }) : items;
    }
    default:
      return err(invalid({ kind: "UnknownType" }));
  }
}

/** A `dhtuple` leaf of four decoded points, each checked against the identity in turn. */
function dhTuple(g: Element | undefined, h: Element | undefined, u: Element | undefined, v: Element | undefined): Result<Decoded, SigmaError> {
  const sg = statementPoint("g", g);
  if (!sg.ok) return sg;
  const sh = statementPoint("h", h);
  if (!sh.ok) return sh;
  const su = statementPoint("u", u);
  if (!su.ok) return su;
  const sv = statementPoint("v", v);
  return sv.ok ? ok({ kind: "leaf", node: { kind: "dhtuple", points: [sg.value, sh.value, su.value, sv.value] } }) : sv;
}

/** The point at `key`: bytes, measured before they are copied (a 7.9 MB key is refused by its length, uncopied). */
function point(m: MapValue, role: SigmaPointRole): Result<Element | undefined, SigmaError> {
  const b = m.get(role);
  if (b?.kind !== "bytes") return err(invalid(b === undefined ? { kind: "PointBytes", role } : { kind: "PointBytes", role, actual: b.kind }));
  return b.length === ELEMENT_LENGTH ? decodeElement(role, b.bytes) : err(wrongLength(role, b.length));
}

/** `children`: an array of at most {@link MAX_CHILDREN} values, refused by its length before any is decoded. */
function children(m: MapValue): Result<readonly Value[], SigmaError> {
  const c = m.get("children");
  if (c?.kind !== "array") return err(invalid({ kind: "ChildrenArray" }));
  return c.length > MAX_CHILDREN ? err(tooWide()) : ok(c.items);
}

/** Exactly `type` and `keys`: a field outside its type's row is an error, so the encoding is canonical. */
function fields(m: MapValue, ty: SigmaPropositionType, keys: readonly string[]): Result<undefined, SigmaError> {
  const exact = m.size === keys.length + 1 && keys.every((k) => m.get(k) !== undefined);
  return exact ? ok(undefined) : err(invalid({ kind: "Fields", proposition: ty, count: m.size }));
}

// ------------------------------------------------------------------ the verifier

/** An open connective of the proof walk: how it hands challenges to its remaining children. */
interface Split {
  readonly rule: Rule;
  /** Children not yet given a challenge. */
  readonly remaining: number;
  /** The number of children given a challenge (a threshold child's evaluation point). */
  readonly given: number;
}

type Rule =
  /** Each child's challenge is the node's. */
  | { readonly kind: "and"; readonly e: Uint8Array }
  /** Each child but the last reads its own; the last is the XOR of the node's and its siblings'. */
  | { readonly kind: "or"; readonly node: Uint8Array; readonly siblings: Uint8Array }
  /** Child `i` gets `Q(i)`; `Q`'s coefficient 0 is the node's challenge. */
  | { readonly kind: "threshold"; readonly q: readonly Gf2_192[] };

/** The proof, read front to back. Its length is checked before it is read, so this never runs out. */
interface Reader {
  readonly take: (n: number) => Uint8Array | undefined;
}

function reader(proof: Uint8Array): Reader {
  let at = 0;
  return {
    take: (n) => {
      if (at + n > proof.length) return undefined;
      const out = proof.subarray(at, at + n);
      at += n;
      return out;
    },
  };
}

/** The bytewise XOR of two challenges. */
function xor(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(CHALLENGE_LENGTH);
  for (let i = 0; i < CHALLENGE_LENGTH; i++) out[i] = (a[i] ?? 0) ^ (b[i] ?? 0);
  return out;
}

/** The next child's challenge from `split`, and `split` with that child given it. */
function nextChallenge(split: Split, read: Reader, short: () => SigmaError): Result<readonly [Uint8Array, Split], SigmaError> {
  const remaining = split.remaining - 1;
  const given = split.given + 1;
  const rule = split.rule;
  switch (rule.kind) {
    case "and":
      return ok([rule.e, { rule, remaining, given }]);
    case "or": {
      if (remaining === 0) return ok([xor(rule.node, rule.siblings), { rule, remaining, given }]);
      const e = read.take(CHALLENGE_LENGTH);
      return e === undefined ? err(short()) : ok([e, { rule: { ...rule, siblings: xor(rule.siblings, e) }, remaining, given }]);
    }
    case "threshold":
      return ok([toBytes(evaluate(rule.q, given)), { rule, remaining, given }]);
  }
}

/** The transcript (section 4), written front to back into its exact length. */
interface Transcript {
  readonly put: (bytes: Uint8Array | readonly number[]) => void;
  /** `len(x)` as two big-endian bytes; every length here is below 256. */
  readonly length: (n: number) => void;
  readonly bytes: Uint8Array;
}

function transcript(size: number): Transcript {
  const bytes = new Uint8Array(size);
  let at = 0;
  return {
    put: (b) => {
      bytes.set(b, at);
      at += b.length;
    },
    length: (n) => {
      bytes[at] = (n >>> 8) & 0xff;
      bytes[at + 1] = n & 0xff;
      at += 2;
    },
    bytes,
  };
}

/**
 * A leaf's commitment, recomputed from its challenge `e` and response `z` (section 2): `a = z·G − e·pk`, or
 * `a = z·g − e·u` and `b = z·h − e·v`. The verifier's, and the prover's at a simulated leaf.
 *
 * Each commitment is one double-scalar multiplication, `z·base + e·(−statement)`, by noble's `mulAddUnsafe`
 * (Strauss–Shamir, one doubling chain for both): the same point as Rust's two multiplications and a subtraction, and
 * here about 1.5 times as fast for a tuple's (a `dlog`'s takes as long either way). Rust keeps two because k256's
 * `lincomb` costs more cycles in the SP1 guest (issue #33), which does not apply here. Negating the point, not the
 * scalar, keeps both scalars in noble's range: `z < q` is checked and `e < 2^192`, zero included. Both are public, so
 * the variable-time form is the right one.
 */
function commitmentsOf(node: Leaf, e: Uint8Array, z: bigint): readonly Uint8Array[] {
  const c = beToBig(e);
  const commit = (base: CurvePoint, statement: CurvePoint): Uint8Array => encode(base.mulAddUnsafe(z, statement.negate(), c));
  return node.kind === "dlog" ? [commit(Point.BASE, node.pk.point)] : [commit(node.points[0].point, node.points[2].point), commit(node.points[1].point, node.points[3].point)];
}

/**
 * A leaf's transcript bytes (section 4): `01 ‖ len(s) ‖ s ‖ len(c) ‖ c`, with `s` the leaf's statement and `c` its
 * commitment, here `commitments` (none in the prover's statement, section 7).
 */
function putLeaf(out: Transcript, node: Leaf, commitments: readonly Uint8Array[]): void {
  const [opcode, points] = node.kind === "dlog" ? ([DLOG_OPCODE, [node.pk]] as const) : ([DH_TUPLE_OPCODE, node.points] as const);
  out.put([0x01]);
  out.length(statementLength(points.length));
  out.put(TREE_HEADER);
  out.put([opcode]);
  for (const p of points) out.put(p.bytes);
  out.put(TREE_BODY);
  out.length(commitments.length * ELEMENT_LENGTH);
  for (const a of commitments) out.put(a);
}

/** A connective's transcript bytes (section 4): `00 00 ‖ n`, `00 01 ‖ n` or `00 02 ‖ k ‖ n`. */
function putHeader(out: Transcript, header: Header | Branch): void {
  switch (header.kind) {
    case "and":
      out.put([0x00, 0x00]);
      break;
    case "or":
      out.put([0x00, 0x01]);
      break;
    case "threshold":
      out.put([0x00, 0x02, header.k]);
      break;
  }
  out.length(header.n);
}

/**
 * Verifier steps 2 to 4 in one pre-order pass: each node's challenge read or computed, each leaf's response read and
 * its commitment recomputed, and the Fiat-Shamir transcript (section 4) written. The root challenge and the
 * transcript.
 */
function walk(p: Proposition, proof: Uint8Array): Result<{ readonly root: Uint8Array; readonly transcript: Uint8Array }, SigmaError> {
  const short = (): SigmaError => proofLength(p.proofLength, proof.length);
  const read = reader(proof);
  const root = read.take(CHALLENGE_LENGTH);
  if (root === undefined) return err(short());
  const out = transcript(transcriptLengthOf(p));
  // the open connectives, at most MAX_DEPTH
  const stack: Split[] = [];
  for (const node of nodesOf(p)) {
    const parent = stack.pop();
    let e = root;
    if (parent !== undefined) {
      const next = nextChallenge(parent, read, short);
      if (!next.ok) return next;
      [e] = next.value;
      stack.push(next.value[1]);
    }
    switch (node.kind) {
      case "dlog":
      case "dhtuple": {
        const zb = read.take(SCALAR_LENGTH);
        if (zb === undefined) return err(short());
        const z = beToBig(zb);
        if (z >= Q) return err(RESPONSE_OUT_OF_RANGE);
        putLeaf(out, node, commitmentsOf(node, e, z));
        // the connectives this leaf completes
        for (let top = stack.at(-1); top?.remaining === 0; top = stack.at(-1)) stack.pop();
        break;
      }
      case "and":
        putHeader(out, node);
        stack.push({ rule: { kind: "and", e }, remaining: node.n, given: 0 });
        break;
      case "or":
        putHeader(out, node);
        stack.push({ rule: { kind: "or", node: e, siblings: new Uint8Array(CHALLENGE_LENGTH) }, remaining: node.n, given: 0 });
        break;
      case "threshold": {
        putHeader(out, node);
        const q: Gf2_192[] = [element192(e)];
        for (let i = node.k; i < node.n; i++) {
          const c = read.take(CHALLENGE_LENGTH);
          if (c === undefined) return err(short());
          q.push(element192(c));
        }
        stack.push({ rule: { kind: "threshold", q }, remaining: node.n, given: 0 });
        break;
      }
    }
  }
  return ok({ root, transcript: out.bytes });
}

/** The challenge of a transcript and message: `Blake2b-256(transcript ‖ message)`, its first 24 bytes. */
const challenge = (transcript: Uint8Array, message: Uint8Array): Uint8Array => hashPartsOf("BLAKE2b-256", [transcript, message]).subarray(0, CHALLENGE_LENGTH);

/**
 * Section 6 over owned bytes: the proof's length (`proof` is that length, a number, when longer than `p` allows), then
 * each response in pre-order, then the caller's message, copied once (`notMessage` should it no longer be bytes), and
 * the challenge over that copy.
 */
function check(p: Proposition, proof: Uint8Array | number, message: unknown, notMessage: TypeMismatch): Result<boolean, SigmaRefusal> {
  const actual = typeof proof === "number" ? proof : proof.length;
  if (typeof proof === "number" || actual !== p.proofLength) return err(proofLength(p.proofLength, actual));
  const w = walk(p, proof);
  if (!w.ok) return w;
  // the message, of any length, copied once and last, every cheaper check passed (its type was checked in O(1))
  const m = messageOf(message);
  return m === undefined ? err(notMessage) : verdict(equal(challenge(w.value.transcript, m), w.value.root));
}

/**
 * Whether `proof` proves `proposition` for `message` (section 6). The message must bind what the proof authorises, or
 * the proof can be replayed.
 *
 * A proof of the wrong length or with a response `z >= q` is malformed (Ergo ignores trailing bytes and reduces `z`);
 * a well-formed proof whose recomputed challenge differs from its root challenge is `false`. The proof is measured
 * before it is read, so a longer one is refused uncopied; the proof and the message are each copied once (core's byte
 * boundary), and the check reads those snapshots.
 * A `proposition` that is not a {@link Proposition}, or bytes that are not a `Uint8Array`, are a `TypeMismatch`.
 */
export function verify(proposition: Proposition, proof: Uint8Array, message: Uint8Array): Result<boolean, SigmaRefusal> {
  if (!PROPOSITION.has(proposition)) return err(NOT_A_PROPOSITION);
  const pf = ownCopy(proof, proposition.proofLength);
  if (pf === undefined) return err(PROOF_NOT_BYTES);
  return bytesLength(message) === undefined ? err(MESSAGE_NOT_BYTES) : check(proposition, pf, message, MESSAGE_NOT_BYTES);
}

/**
 * {@link verify} of a proposition in its canonical form ({@link Proposition.fromValue}): the JLVM's
 * `sigma_verify(proposition, proof, message)`. Each argument's type is checked first, then the proposition is decoded,
 * then the proof checked.
 */
export function verifyValue(proposition: Value, proof: Uint8Array, message: Uint8Array): Result<boolean, SigmaRefusal> {
  if (!isValue(proposition)) return err(NOT_A_VALUE);
  if (bytesLength(proof) === undefined) return err(PROOF_NOT_BYTES);
  if (bytesLength(message) === undefined) return err(MESSAGE_NOT_BYTES);
  const p = decode(proposition);
  if (!p.ok) return p;
  // measured by its own length when the proposition fixed it; no caller code ran since the check above
  const pf = ownCopy(proof, p.value.proofLength);
  return pf === undefined ? err(PROOF_NOT_BYTES) : check(p.value, pf, message, MESSAGE_NOT_BYTES);
}

/**
 * {@link verify} of `dlog(key)`, Ergo's P2PK signature: the JLVM's `schnorr_verify(key, message, proof)` (note the
 * order). The key is a 33-byte canonical, non-identity group element and the proof 56 bytes; each is measured before
 * it is read.
 */
export function verifyDlogBytes(key: Uint8Array, message: Uint8Array, proof: Uint8Array): Result<boolean, SigmaRefusal> {
  const k = ownCopy(key, ELEMENT_LENGTH);
  // the message's type in O(1), unread: it is copied last, once every cheaper check has passed
  const messageIsBytes = bytesLength(message) !== undefined;
  const pf = ownCopy(proof, DLOG_PROOF_LENGTH);
  // `verifyDlogBytes(key, message, proof)`: each read, then the first not of its type refused
  if (k === undefined) return err(argumentType("bytes", 0));
  if (!messageIsBytes) return err(argumentType("bytes", 1));
  if (pf === undefined) return err(argumentType("bytes", 2));
  if (typeof k === "number") return err(wrongLength("pk", k));
  const pk = decodeElement("pk", k);
  if (!pk.ok) return pk;
  const s = statementPoint("pk", pk.value);
  if (!s.ok) return s;
  const leaf: Leaf = { kind: "dlog", pk: s.value };
  return check(build([leaf], 1, 1, leaf), pf, message, argumentType("bytes", 1));
}

// ------------------------------------------------------------------ the prover

/** The bytes of a seed {@link prove} draws: 32, from the caller's cryptographic generator. */
export const SEED_LENGTH = 32;

/** Why the prover refused (section 7), or an argument of the wrong type. */
export type SigmaProverRefusal = SigmaProverError | TypeMismatch;

/** Secrets (argument 1) that are no array. */
const SECRETS_NOT_ARRAY = argumentType("array", 1);
/** `proveWithSeed`'s seed (argument 3) that is not bytes. */
const SEED_NOT_BYTES = argumentType("bytes", 3);
/** `prove`'s source of randomness (argument 3) that is no function, or what it gives that is not 32 bytes. */
const NOT_RANDOMNESS = argumentType("randomness", 3);
const UNSATISFIED: SigmaProverError = Object.freeze({ kind: "UnsatisfiedProposition" });

/** `D`, the 22 ASCII bytes that open the randomness key's input (section 7). */
const KEY_DOMAIN = Uint8Array.from("dilf4s/sigma/prover/v2", (c) => c.charCodeAt(0));

/** What a value is drawn for (section 7): its byte in each block's input. */
const Purpose = { nonce: 0x00, response: 0x01, challenge: 0x02, coefficient: 0x03 } as const;
type Purpose = (typeof Purpose)[keyof typeof Purpose];

/** A usable secret (in `[1, q)`): the scalar, and its 32 big-endian bytes, which enter the key. */
interface Usable {
  readonly w: bigint;
  readonly bytes: Uint8Array;
}

/**
 * The prover's own copies of secret bytes (the secrets, the seed, the key), zeroed when the call ends, however it ends
 * (a caller's getter or source of randomness may throw). Best effort: a `bigint` cannot be cleared, and the engine may
 * have copied memory.
 */
type Owned = Uint8Array[];

/** `f` given an empty {@link Owned}, which is zeroed once `f` returns or throws: a `finally` that only releases. */
function holding<T>(f: (owned: Owned) => T): T {
  const owned: Owned = [];
  try {
    return f(owned);
  } finally {
    for (const b of owned) b.fill(0);
  }
}

/**
 * A copy of caller bytes the prover owns, or `undefined` if they are not bytes: a secret (an integer of any length,
 * leading zeros allowed), the seed (any length, hashed as given) and the message, none of which has a bound. The
 * message is copied, never read in place: the prover hashes it twice (into the key and into the root challenge), and
 * even this realm's own unshared `ArrayBuffer` can be written between the two reads (Node's asynchronous
 * `crypto.randomFill` or `fs.read` writes into it from another thread), which would give one nonce two challenges.
 */
function ownedCopy(x: unknown): Uint8Array | undefined {
  const b = ownCopy(x, UNBOUNDED);
  return typeof b === "number" ? undefined : b;
}

/** A secret's value if it lies in `[1, q)`, as 32 big-endian bytes the prover owns; any other witnesses nothing. */
function usableOf(b: Uint8Array): Usable | undefined {
  let at = 0;
  while (at < b.length && b[at] === 0) at++;
  const digits = b.subarray(at);
  if (digits.length === 0 || digits.length > SCALAR_LENGTH) return undefined;
  const w = beToBig(digits);
  if (w >= Q) return undefined;
  const bytes = new Uint8Array(SCALAR_LENGTH);
  bytes.set(digits, SCALAR_LENGTH - digits.length);
  return { w, bytes };
}

/**
 * The cheap checks, before anything is copied: in argument order, the secrets an array (O(1)), the message bytes and
 * `last`, the last argument's own refusal (the seed not bytes, or no source of randomness), if any; then `early`, a
 * refusal of the call known in O(1) once every argument is of its type (a canonical form over the weight bound). When
 * any of these refuses, the secrets' items are first checked by type alone (each read once, by index, nothing copied
 * or kept), so a secret that is not bytes, an earlier argument, still comes first; and an `early` refusal waits for
 * `recheck` (the source, which a secret's getter may have revoked), since every type refusal precedes it.
 */
function preflight(
  secrets: unknown,
  message: unknown,
  last: TypeMismatch | undefined,
  early: SigmaProverError | undefined,
  recheck: () => TypeMismatch | undefined,
): Result<undefined, SigmaProverRefusal> {
  if (!isArrayGuarded(secrets)) return err(SECRETS_NOT_ARRAY);
  const typed = isBytes(message) ? last : MESSAGE_NOT_BYTES;
  if (typed === undefined && early === undefined) return SHAPED;
  const items = readEach(secrets, "array", 1, (x, i) => (isBytes(x) ? undefined : argumentType("bytes", 1, i)));
  if (!items.ok) return items;
  if (typed !== undefined) return err(typed);
  const again = recheck();
  if (again !== undefined) return err(again);
  return early === undefined ? SHAPED : err(early);
}

const SHAPED: Result<undefined, never> = Object.freeze({ ok: true, value: undefined });

/** Nothing to check again: a seed's type cannot change once checked. */
const NOTHING_AGAIN = (): undefined => undefined;

/** The source of randomness checked again (argument 3). */
const sourceAgain =
  (random: unknown): (() => TypeMismatch | undefined) =>
  () =>
    isSource(random) ? undefined : NOT_RANDOMNESS;

/**
 * The refusal of a canonical form over the weight bound, known in O(1) from its cached weight: the decoder's first
 * check (section 3), held whole as the prover's `InvalidProposition`.
 */
function overweight(value: Value): SigmaProverError | undefined {
  if (value.weight <= MAX_WEIGHT) return undefined;
  const p = decodeToProve(value);
  return p.ok ? undefined : p.error;
}

/**
 * The secrets (argument 1): an array read by index, each element bytes, copied as it is read (a later element's getter
 * cannot change an earlier one), reduced to its usable value and the copy zeroed. The usable ones, in order; the
 * others are left out. Each kept copy is in `owned`.
 */
function secretsArg(x: unknown, owned: Owned): Result<readonly Usable[], TypeMismatch> {
  const usable: Usable[] = [];
  const read = readEach(x, "array", 1, (s, i): TypeMismatch | undefined => {
    const b = ownedCopy(s);
    if (b === undefined) return argumentType("bytes", 1, i);
    const u = usableOf(b);
    b.fill(0);
    if (u !== undefined) {
      owned.push(u.bytes);
      usable.push(u);
    }
    return undefined;
  });
  return read.ok ? ok(usable) : read;
}

/** Whether `x` can be called as a source of randomness: a function, not a revoked Proxy. */
const isSource = (x: unknown): x is (n: number) => Uint8Array => typeof x === "function" && !isRevokedProxy(x);

/**
 * The seed `random` gives when asked for {@link SEED_LENGTH} bytes, copied into `owned`; `undefined` if it gives
 * anything but 32 bytes (the source is then not one). What it throws is the caller's and propagates.
 */
function drawSeed(random: (n: number) => Uint8Array, owned: Owned): Uint8Array | undefined {
  const given: unknown = random(SEED_LENGTH);
  const seed = ownCopy(given, SEED_LENGTH);
  if (seed === undefined || typeof seed === "number") return undefined;
  owned.push(seed);
  return seed.length === SEED_LENGTH ? seed : undefined;
}

/** `n` as 8 big-endian bytes (`n < 2^53`). */
function u64be(n: number): Uint8Array {
  const out = new Uint8Array(8);
  out.set(u32be(Math.floor(n / 2 ** 32)), 0);
  out.set(u32be(n >>> 0), 4);
  return out;
}

/** The statement (section 7): the transcript (section 4) with every commitment empty, so each leaf ends `00 00`. */
function statementOf(p: Proposition): Uint8Array {
  const nodes = nodesOf(p);
  let size = 0;
  for (const node of nodes) {
    switch (node.kind) {
      case "dlog":
        size += leafBytes(1, 0);
        break;
      case "dhtuple":
        size += leafBytes(4, 0);
        break;
      case "and":
      case "or":
        size += 4;
        break;
      case "threshold":
        size += 5;
        break;
    }
  }
  const out = transcript(size);
  for (const node of nodes) {
    if (node.kind === "dlog" || node.kind === "dhtuple") putLeaf(out, node, []);
    else putHeader(out, node);
  }
  return out.bytes;
}

/**
 * The randomness key (section 7), `K = Blake2b-256(D ‖ len(seed) ‖ seed ‖ count ‖ secrets ‖ len(statement) ‖
 * statement ‖ len(message) ‖ message)`: each length and the count 8 bytes big-endian, each usable secret 32 bytes.
 */
function keyOf(seed: Uint8Array, secrets: readonly Usable[], statement: Uint8Array, message: Uint8Array): Uint8Array {
  const parts: Uint8Array[] = [KEY_DOMAIN, u64be(seed.length), seed, u64be(secrets.length)];
  for (const s of secrets) parts.push(s.bytes);
  parts.push(u64be(statement.length), statement, u64be(message.length), message);
  return hashPartsOf("BLAKE2b-256", parts);
}

/** Block `b` of a node and purpose: `Blake2b-256(K ‖ purpose ‖ b ‖ path)`, each child index 4 bytes big-endian. */
function block(key: Uint8Array, purpose: Purpose, b: number, path: readonly number[]): Uint8Array {
  const at = new Uint8Array(4 * path.length);
  path.forEach((i, j) => {
    at.set(u32be(i), 4 * j);
  });
  return hashPartsOf("BLAKE2b-256", [key, Uint8Array.of(purpose, b), at]);
}

/** A scalar in `[1, q)`: blocks 0 and 1 as one 64-byte big-endian integer, modulo `q − 1`, plus 1. */
function scalarAt(key: Uint8Array, purpose: Purpose, path: readonly number[]): bigint {
  const [b0, b1] = [block(key, purpose, 0, path), block(key, purpose, 1, path)];
  const wide = new Uint8Array(2 * b0.length);
  wide.set(b0, 0);
  wide.set(b1, b0.length);
  const n = (beToBig(wide) % (Q - 1n)) + 1n;
  for (const b of [b0, b1, wide]) b.fill(0);
  return n;
}

/** A challenge: the first 24 bytes of block 0. */
const challengeAt = (key: Uint8Array, purpose: Purpose, path: readonly number[]): Uint8Array => block(key, purpose, 0, path).slice(0, CHALLENGE_LENGTH);

/** The prover's multiplier, made by its first multiplication: loading this module (the verifier) makes none. */
let secretMultiplier: ScalarMultiplier<typeof Point> | undefined;

/**
 * Constant-time multiplication by a secret scalar in `[1, q)` (a witness or a nonce): noble's `mulCT`, without the
 * blinding `Point.multiply` adds, which draws from the platform's generator on every call and throws when that is
 * unavailable, as a deterministic prover never may. Its tables are this module's own, built on first use.
 */
const secretTimes = (p: CurvePoint, k: bigint): CurvePoint => (secretMultiplier ??= new ScalarMultiplier(Point)).mulCT(p, k).p;

/** The witness of a leaf among the usable secrets, if any. */
type Finder = (leaf: Leaf) => bigint | undefined;

/**
 * Leaves' witnesses: `dlog(pk)` by `w·G = pk`, each usable secret's key computed once (and only if a `dlog` leaf
 * needs it); `dhtuple(g, h, u, v)` by the first usable secret with `w·g = u` and `w·h = v`. Secret scalars multiply by
 * noble's constant-time `mulCT` ({@link secretTimes}).
 */
function finder(p: Proposition, secrets: readonly Usable[]): Finder {
  const keys = new Map<bigint, bigint>();
  if (nodesOf(p).some((n) => n.kind === "dlog")) {
    for (const s of secrets) {
      const pk = beToBig(encode(secretTimes(Point.BASE, s.w)));
      if (!keys.has(pk)) keys.set(pk, s.w);
    }
  }
  return (leaf) => {
    if (leaf.kind === "dlog") return keys.get(beToBig(leaf.pk.bytes));
    const [g, h, u, v] = leaf.points;
    return secrets.find((s) => secretTimes(g.point, s.w).equals(u.point) && secretTimes(h.point, s.w).equals(v.point))?.w;
  };
}

/** A child of a real threshold: simulated, or real. */
type Choice = { readonly real: false; readonly tree: Tree } | { readonly real: true; readonly plan: Real };

/**
 * A subtree the secrets prove (section 7, step 1): its real nodes, each simulated subtree under them kept as a
 * {@link Tree}. A real `and`'s children are all real; a real `or` has one real child, the first that can be, between
 * the simulated ones; a real threshold the first `k` that can be.
 */
type Real =
  | { readonly kind: "leaf"; readonly leaf: Leaf; readonly w: bigint }
  | { readonly kind: "and"; readonly node: Branch; readonly children: readonly Real[] }
  | { readonly kind: "or"; readonly node: Branch; readonly before: readonly Tree[]; readonly chosen: Real; readonly after: readonly Tree[] }
  | { readonly kind: "threshold"; readonly node: Branch; readonly k: number; readonly children: readonly Choice[] };

/**
 * Step 1: the real nodes of `t`, or `undefined` if the secrets do not satisfy it. Children are searched in order and no
 * further than the marking needs: an `and` stops at its first unsatisfied child, an `or` at its first satisfied one, a
 * threshold once `k` are. Recursive, at most {@link MAX_DEPTH} calls deep (the decoder bounds the depth).
 */
function realize(t: Tree, find: Finder): Real | undefined {
  switch (t.kind) {
    case "dlog":
    case "dhtuple": {
      const w = find(t);
      return w === undefined ? undefined : { kind: "leaf", leaf: t, w };
    }
    case "and": {
      const children: Real[] = [];
      for (const c of t.children) {
        const r = realize(c, find);
        if (r === undefined) return undefined;
        children.push(r);
      }
      return { kind: "and", node: t, children };
    }
    case "or":
      for (const [i, c] of t.children.entries()) {
        const r = realize(c, find);
        if (r !== undefined) return { kind: "or", node: t, before: t.children.slice(0, i), chosen: r, after: t.children.slice(i + 1) };
      }
      return undefined;
    case "threshold": {
      const children: Choice[] = [];
      let real = 0;
      for (const c of t.children) {
        const r = real < t.k ? realize(c, find) : undefined;
        if (r === undefined) children.push({ real: false, tree: c });
        else {
          children.push({ real: true, plan: r });
          real += 1;
        }
      }
      return real === t.k ? { kind: "threshold", node: t, k: t.k, children } : undefined;
    }
  }
}

/** The walk of steps 2 and 3: the key, the current node's path (pushed and popped around each child) and the transcript. */
interface Walk {
  readonly key: Uint8Array;
  readonly path: number[];
  readonly out: Transcript;
}

/** `f` run at child `i` of the current node. */
function at<T>(w: Walk, i: number, f: () => T): T {
  w.path.push(i);
  const r = f();
  w.path.pop();
  return r;
}

/** A simulated subtree, its commitments written: its challenge, and its proof's bytes after that challenge, in order. */
interface Simulated {
  readonly e: Uint8Array;
  readonly proof: readonly Uint8Array[];
}

/** A real subtree, its commitments written, waiting for its challenge (step 4) to answer. */
type Committed =
  | { readonly kind: "leaf"; readonly w: bigint; readonly r: bigint }
  | { readonly kind: "and"; readonly children: readonly Committed[] }
  | { readonly kind: "or"; readonly before: readonly Simulated[]; readonly chosen: Committed; readonly after: readonly Simulated[] }
  | { readonly kind: "threshold"; readonly k: number; readonly children: readonly Slot[] };

type Slot = { readonly real: false; readonly simulated: Simulated } | { readonly real: true; readonly committed: Committed };

/**
 * Step 2 inside a simulated subtree whose challenge is `e`: challenges split as the verifier splits them (each child of
 * an `and` gets `e`; each child of an `or` but the last draws its own, the last gets the XOR; a threshold draws `Q`'s
 * coefficients 1 to `n − k` at its path followed by the degree), each leaf a drawn response `z` and the commitment it
 * implies. The transcript is written and the proof's bytes collected in pre-order. At most {@link MAX_DEPTH} deep.
 */
function simulate(t: Tree, e: Uint8Array, w: Walk, proof: Uint8Array[]): void {
  switch (t.kind) {
    case "dlog":
    case "dhtuple": {
      const z = scalarAt(w.key, Purpose.response, w.path);
      putLeaf(w.out, t, commitmentsOf(t, e, z));
      proof.push(bigToBE(z, SCALAR_LENGTH));
      return;
    }
    case "and":
      putHeader(w.out, t);
      t.children.forEach((c, i) => {
        at(w, i, () => {
          simulate(c, e, w, proof);
        });
      });
      return;
    case "or": {
      putHeader(w.out, t);
      const last = t.children.length - 1;
      let rest = e;
      t.children.forEach((c, i) => {
        at(w, i, () => {
          const ei = i === last ? rest : challengeAt(w.key, Purpose.challenge, w.path);
          if (i !== last) {
            rest = xor(rest, ei);
            proof.push(ei);
          }
          simulate(c, ei, w, proof);
        });
      });
      return;
    }
    case "threshold": {
      putHeader(w.out, t);
      const q: Gf2_192[] = [element192(e)];
      for (let d = 1; d <= t.children.length - t.k; d++) {
        const c = at(w, d, () => challengeAt(w.key, Purpose.coefficient, w.path));
        q.push(element192(c));
        proof.push(c);
      }
      t.children.forEach((c, i) => {
        at(w, i, () => {
          simulate(c, toBytes(evaluate(q, i + 1)), w, proof);
        });
      });
      return;
    }
  }
}

/** A simulated child of a real node, at the current path: its challenge drawn there, then simulated. */
function simulatedChild(t: Tree, w: Walk): Simulated {
  const e = challengeAt(w.key, Purpose.challenge, w.path);
  const proof: Uint8Array[] = [];
  simulate(t, e, w, proof);
  return { e, proof };
}

/**
 * Step 2 over the real nodes, in pre-order: each real leaf draws its nonce `r` and commits to `r·G`, or `(r·g, r·h)`,
 * by noble's constant-time `mulCT` ({@link secretTimes}); each simulated child is simulated under its drawn challenge. At most
 * {@link MAX_DEPTH} deep.
 */
function commit(plan: Real, w: Walk): Committed {
  switch (plan.kind) {
    case "leaf": {
      const r = scalarAt(w.key, Purpose.nonce, w.path);
      const leaf = plan.leaf;
      const commitments = leaf.kind === "dlog" ? [encode(secretTimes(Point.BASE, r))] : [encode(secretTimes(leaf.points[0].point, r)), encode(secretTimes(leaf.points[1].point, r))];
      putLeaf(w.out, leaf, commitments);
      return { kind: "leaf", w: plan.w, r };
    }
    case "and":
      putHeader(w.out, plan.node);
      return { kind: "and", children: plan.children.map((c, i) => at(w, i, () => commit(c, w))) };
    case "or": {
      putHeader(w.out, plan.node);
      const chosenAt = plan.before.length;
      const before = plan.before.map((t, i) => at(w, i, () => simulatedChild(t, w)));
      const chosen = at(w, chosenAt, () => commit(plan.chosen, w));
      const after = plan.after.map((t, j) => at(w, chosenAt + 1 + j, () => simulatedChild(t, w)));
      return { kind: "or", before, chosen, after };
    }
    case "threshold":
      putHeader(w.out, plan.node);
      return {
        kind: "threshold",
        k: plan.k,
        children: plan.children.map((c, i) =>
          at(w, i, (): Slot => (c.real ? { real: true, committed: commit(c.plan, w) } : { real: false, simulated: simulatedChild(c.tree, w) })),
        ),
      };
  }
}

/** `parts` appended to `out`, one by one (a spread would pass them all as arguments). */
function append(out: Uint8Array[], parts: readonly Uint8Array[]): void {
  for (const p of parts) out.push(p);
}

const ANSWERED: Result<undefined, never> = Object.freeze({ ok: true, value: undefined });

/**
 * Steps 4 and 5 on a real subtree whose challenge is `e`: the challenge pushed down (an `or`'s real child gets the XOR
 * of `e` and its simulated siblings'; a threshold's real children get `Q(i)`, `Q` interpolated through `e` at 0 and its
 * simulated children's challenges), each real leaf answering `z = r + e·w mod q`; the proof's bytes collected in
 * pre-order (section 5). `path` is the subtree's. At most {@link MAX_DEPTH} deep.
 */
function respond(c: Committed, e: Uint8Array, path: number[], out: Uint8Array[]): Result<undefined, SigmaProverError> {
  const child = (i: number, next: Committed, ei: Uint8Array): Result<undefined, SigmaProverError> => {
    path.push(i);
    const r = respond(next, ei, path, out);
    path.pop();
    return r;
  };
  switch (c.kind) {
    case "leaf":
      out.push(bigToBE(mod(c.r + beToBig(e) * c.w, Q), SCALAR_LENGTH));
      return ANSWERED;
    case "and":
      for (const [i, next] of c.children.entries()) {
        const r = child(i, next, e);
        if (!r.ok) return r;
      }
      return ANSWERED;
    case "or": {
      const mine = [...c.before, ...c.after].reduce((acc, s) => xor(acc, s.e), e);
      for (const s of c.before) {
        out.push(s.e);
        append(out, s.proof);
      }
      // the real child's challenge is written unless it is the last, which the verifier computes
      if (c.after.length > 0) out.push(mine);
      const r = child(c.before.length, c.chosen, mine);
      if (!r.ok) return r;
      c.after.forEach((s, j) => {
        if (j < c.after.length - 1) out.push(s.e);
        append(out, s.proof);
      });
      return ANSWERED;
    }
    case "threshold": {
      const real = c.children.filter((s) => s.real).length;
      if (real !== c.k) return err({ kind: "InvalidRealChildCount", path: [...path], expected: c.k, actual: real });
      const xs = [0];
      const ys = [element192(e)];
      c.children.forEach((s, i) => {
        if (!s.real) {
          xs.push(i + 1);
          ys.push(element192(s.simulated.e));
        }
      });
      // n − k + 1 points: Q's degree is n − k, and its coefficients 1 to n − k are written
      const q = interpolate(xs, ys);
      for (const coefficient of q.slice(1)) out.push(toBytes(coefficient));
      for (const [i, s] of c.children.entries()) {
        if (!s.real) {
          append(out, s.simulated.proof);
          continue;
        }
        const r = child(i, s.committed, toBytes(evaluate(q, i + 1)));
        if (!r.ok) return r;
      }
      return ANSWERED;
    }
  }
}

/** The bytes of `parts`, in order, in one array. */
function joined(parts: readonly Uint8Array[]): Uint8Array {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** Step 1 (section 7): the real nodes the usable secrets prove, or `UnsatisfiedProposition` if the root is not real. */
function planOf(p: Proposition, secrets: readonly Usable[]): Result<Real, SigmaProverError> {
  const plan = realize(treeOf(p), finder(p, secrets));
  return plan === undefined ? err(UNSATISFIED) : ok(plan);
}

/**
 * Section 7 past step 1, over owned input: the key, steps 2 and 3 in one pre-order walk, the root challenge, then steps
 * 4 and 5 in another. The key joins `owned`.
 */
function proofOf(p: Proposition, plan: Real, secrets: readonly Usable[], message: Uint8Array, seed: Uint8Array, owned: Owned): Result<Uint8Array, SigmaProverError> {
  const key = keyOf(seed, secrets, statementOf(p), message);
  owned.push(key);
  const out = transcript(transcriptLengthOf(p));
  const committed = commit(plan, { key, path: [], out });
  const root = challenge(out.bytes, message);
  const proof: Uint8Array[] = [root];
  const answered = respond(committed, root, [], proof);
  return answered.ok ? ok(joined(proof)) : answered;
}

/** A canonical form decoded, its refusal held whole as the prover's `InvalidProposition`. */
function decodeToProve(value: Value): Result<Proposition, SigmaProverError> {
  const p = decode(value);
  return p.ok ? p : err({ kind: "InvalidProposition", error: p.error });
}

/**
 * The fixed-seed forms once the secrets are read (no caller code runs from here on): step 1, and only then the message
 * and the seed copied, so a call the secrets do not satisfy copies neither. (Their types were checked first and cannot
 * have changed: the refusals here are unreachable.)
 */
function withSeed(p: Proposition, secrets: readonly Usable[], message: unknown, seed: unknown, owned: Owned): Result<Uint8Array, SigmaProverRefusal> {
  const plan = planOf(p, secrets);
  if (!plan.ok) return plan;
  const m = ownedCopy(message);
  if (m === undefined) return err(MESSAGE_NOT_BYTES);
  const s = ownedCopy(seed);
  if (s === undefined) return err(SEED_NOT_BYTES);
  owned.push(s);
  return proofOf(p, plan.value, secrets, m, s, owned);
}

/**
 * The drawing forms once the secrets are read, the source checked again and the form decoded: the message copied, then
 * the seed drawn (the source is caller code, so whatever it does, the prover's copy stands), then step 1, as Rust's
 * `prove` draws before it plans.
 */
function drawn(p: Proposition, secrets: readonly Usable[], message: unknown, random: (n: number) => Uint8Array, owned: Owned): Result<Uint8Array, SigmaProverRefusal> {
  const m = ownedCopy(message);
  if (m === undefined) return err(MESSAGE_NOT_BYTES);
  const s = drawSeed(random, owned);
  if (s === undefined) return err(NOT_RANDOMNESS);
  const plan = planOf(p, secrets);
  return plan.ok ? proofOf(p, plan.value, secrets, m, s, owned) : plan;
}

/**
 * A proof of `proposition` for `message` from `secrets` under `seed` (section 7): the same seed, usable secrets (in
 * order), proposition and message give the same proof, which is how `sigma_dilf4s_v2.json` pins every prover. For
 * tests and known answers; otherwise pass 32 fresh bytes from a cryptographic generator for every proof, or use
 * {@link prove}.
 *
 * A secret is a big-endian unsigned integer of any length (leading zeros allowed); one outside `[1, q)` witnesses no
 * leaf and is left out of the randomness. The secrets must satisfy the proposition, or it is
 * `UnsatisfiedProposition`. Each argument's type is checked first, in argument order and before anything is copied:
 * a proposition this package decoded, an array of bytes, the message and the seed bytes (a seed of any length is hashed
 * as given); what is not is a `TypeMismatch`. Then the secrets are copied, each as it is read, and the message and
 * the seed only once the secrets satisfy the proposition: the prover reads only its own copies. Those of the secrets
 * and the seed, and the key, are zeroed when it returns. Not side-channel hardened (see the package's notes): nonces multiply by noble's constant-time `mulCT`,
 * but scalar arithmetic is `bigint`.
 */
export function proveWithSeed(proposition: Proposition, secrets: readonly Uint8Array[], message: Uint8Array, seed: Uint8Array): Result<Uint8Array, SigmaProverRefusal> {
  if (!PROPOSITION.has(proposition)) return err(NOT_A_PROPOSITION);
  const shaped = preflight(secrets, message, isBytes(seed) ? undefined : SEED_NOT_BYTES, undefined, NOTHING_AGAIN);
  if (!shaped.ok) return shaped;
  return holding((owned) => {
    const ws = secretsArg(secrets, owned);
    return ws.ok ? withSeed(proposition, ws.value, message, seed, owned) : ws;
  });
}

/**
 * {@link proveWithSeed} of a proposition in its canonical form ({@link Proposition.fromValue}). Each argument's type is
 * checked first, then the form is decoded: one that does not decode is `InvalidProposition`, holding the decoder's
 * `SigmaError` whole. A form over the weight bound is refused from its cached weight before anything is copied.
 */
export function proveValueWithSeed(proposition: Value, secrets: readonly Uint8Array[], message: Uint8Array, seed: Uint8Array): Result<Uint8Array, SigmaProverRefusal> {
  if (!isValue(proposition)) return err(NOT_A_VALUE);
  const shaped = preflight(secrets, message, isBytes(seed) ? undefined : SEED_NOT_BYTES, overweight(proposition), NOTHING_AGAIN);
  if (!shaped.ok) return shaped;
  return holding((owned) => {
    const ws = secretsArg(secrets, owned);
    if (!ws.ok) return ws;
    const p = decodeToProve(proposition);
    return p.ok ? withSeed(p.value, ws.value, message, seed, owned) : p;
  });
}

/**
 * A proof of `proposition` for `message` from `secrets` (section 7), under a seed of {@link SEED_LENGTH} bytes drawn
 * from `random`, the caller's cryptographic generator (`@noble/hashes`' `randomBytes`, or `crypto.getRandomValues`
 * into a fresh array): the SDK has no source of its own. `random` is called once, with 32, after every argument is
 * checked and the message and secrets are copied into the prover's own memory, so nothing it does changes them; the
 * secrets' satisfying the proposition is checked after the draw, as in Rust.
 *
 * Refusals as {@link proveWithSeed}'s. A `random` that is not a function (checked with the other arguments' types,
 * before anything is copied, and again after the secrets' getters have run), or that gives anything but a `Uint8Array`
 * of exactly 32 bytes, is a `TypeMismatch` of host type `randomness` at argument 3: the source is not one. What `random`
 * throws is the caller's own and propagates (canonical-encoding.md section 1, "Caller code"), the prover's copies
 * zeroed first.
 */
export function prove(proposition: Proposition, secrets: readonly Uint8Array[], message: Uint8Array, random: (n: number) => Uint8Array): Result<Uint8Array, SigmaProverRefusal> {
  if (!PROPOSITION.has(proposition)) return err(NOT_A_PROPOSITION);
  const shaped = preflight(secrets, message, isSource(random) ? undefined : NOT_RANDOMNESS, undefined, NOTHING_AGAIN);
  if (!shaped.ok) return shaped;
  return holding((owned) => {
    const ws = secretsArg(secrets, owned);
    if (!ws.ok) return ws;
    // checked again: a secret's getter (caller code) may have revoked a Proxy source; none runs between here and the call
    if (!isSource(random)) return err(NOT_RANDOMNESS);
    return drawn(proposition, ws.value, message, random, owned);
  });
}

/**
 * {@link prove} of a proposition in its canonical form: each argument's type is checked, then the form is decoded (one
 * that does not decode is `InvalidProposition` and draws nothing; one over the weight bound is refused from its cached
 * weight before anything is copied), then the seed is drawn.
 */
export function proveValue(proposition: Value, secrets: readonly Uint8Array[], message: Uint8Array, random: (n: number) => Uint8Array): Result<Uint8Array, SigmaProverRefusal> {
  if (!isValue(proposition)) return err(NOT_A_VALUE);
  const shaped = preflight(secrets, message, isSource(random) ? undefined : NOT_RANDOMNESS, overweight(proposition), sourceAgain(random));
  if (!shaped.ok) return shaped;
  return holding((owned) => {
    const ws = secretsArg(secrets, owned);
    if (!ws.ok) return ws;
    if (!isSource(random)) return err(NOT_RANDOMNESS);
    const p = decodeToProve(proposition);
    return p.ok ? drawn(p.value, ws.value, message, random, owned) : p;
  });
}
