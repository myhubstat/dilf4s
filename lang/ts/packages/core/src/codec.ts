/**
 * Both directions between typed data and the canonical data model, with the same shape checks: an encoder refuses
 * every value its decoder would reject, so a schema-described type never encodes to bytes outside its schema. This is
 * the runtime of the models generated from `shared/schemas` (`./generated`).
 *
 * A codec is a description ({@link CodecShape}): a leaf, which reads or writes one value whole, or a vector, text map,
 * record, union, error family or deferred reference. One encoder and one decoder walk any codec iteratively, with an explicit stack
 * of the containers open (at most {@link MAX_DEPTH}), so no codec recurses on the native stack, however its schema nests
 * or refers to itself.
 */
import { isDigit, isLowerDigit } from "./ascii.js";
import { bitLengthOf, magnitudeBitsOf } from "./bigint.js";
import { plainBytes } from "./bytes.js";
import { byteLimit, tooLarge } from "./budget.js";
import { decode as decodeCbor, encode as encodeCbor, encodeWithin as encodeCborWithin, MAX_ENCODED_BYTES } from "./cbor.js";
import { MAX_PROOF_WEIGHT } from "./generated/limits.js";
import {
  argumentType,
  decodeFailure as failure,
  indexSegment,
  keySegment,
  misused,
  placed,
  readReasonGiven,
  readSchemaReason,
  readSegments,
  rebased,
  refusalOf,
  retainedCause,
  snapshotEncodeRefusal,
  typeMismatch as mismatch,
  valueType,
  withCause,
  type CanonicalError,
  type CodecMisuse,
  type DecodeFailure,
  type DecodeReason,
  type DecodeRefusal,
  type HostType,
  type IntegerBound,
  type PathSegment,
  type SchemaReason,
  type TooLarge,
  type ValueKind,
} from "./error.js";
import { isReadableArray, isRevokedProxy, ownKeysGuarded, readGuarded, REVOKED } from "./guard.js";
import { close as closeIterator, isArrayLength, isResult, open, readStep, type Reader } from "./iterator.js";
import { parse as parseJson } from "./json.js";
import { decodedPreview, isPreview, MAX_DECODED_PREVIEW_LENGTH, Preview, previewRefusal } from "./preview.js";
import { search } from "./keyset.js";
import { err, ok, type Err, type Result } from "./result.js";
import { compareCodePoints, encodeUtf8, utf8LengthOf } from "./utf8.js";
import { arrayOfValues, BoolValue, BytesValue, canonicalKeyOrder, entriesView, IntValue, isValue, mapOfValues, MAX_DEPTH, type MapValue, MAX_WEIGHT, TextValue, type Entry, type Value } from "./value.js";

export type { Value } from "./value.js";
export { ok } from "./result.js";
export { givenRefusal } from "./error.js";

/**
 * Encodes `T` to a canonical value and decodes it back. `depth` is the nesting level of the value being encoded (0 at
 * the root, which is the default): containers refuse to go past {@link MAX_DEPTH} before descending, so a deeply nested
 * model is a typed `DepthExceeded`, never a stack overflow. A depth that is not a safe integer from 0 (negative, a
 * fraction, `NaN`, infinite, past 2^53 - 1) is a `TypeMismatch`, before anything is read: the walk adds one level a
 * container and compares with the limit, which needs a whole number it can count exactly (a negative or `NaN` depth
 * would never reach the limit, and past 2^53 - 1 adding one is not exact).
 * A hand-made codec composing others passes on the depth it was given, plus one for each container it writes.
 *
 * Decoding walks the value as the schema reads it, so a value built with shared parts costs up to its weight, and every
 * byte string read is copied each time it occurs: decode a caller's value with {@link decodeWithin}. Neither direction
 * recurses: both walk the codec's description (its plan, of which {@link shape} is a copy) with an explicit stack. A
 * codec made otherwise than by this module's combinators is called through its own `encode` and `decode` wherever it is
 * composed, and recurses as it does.
 *
 * `encode` and `decode` are methods, so TypeScript compares a codec's type parameter bivariantly: a `Codec<"x">` is
 * accepted where a `Codec<string>` is expected. An explicit type argument to a combinator that is wider than its codec's
 * type (`required<string>(key, literalText("x"))`, `vector<string>(literalText("x"), ...)`) is therefore unchecked and
 * acts as a cast; a narrower one is refused, as `decode`'s result is still checked. Let inference pick it: the record
 * and union combinators then check each part against its property's type.
 *
 * A codec this module's combinators make is immutable at run time, as its `readonly` types say. Each combinator copies
 * the arrays and objects it is given (field lists, alternatives, key names, texts, enumeration cases), so changing them
 * afterwards changes nothing. The walks read that copy, the codec's plan, which this module holds alone; the codec and
 * its `shape`, a second copy of the plan with every array and object in it frozen, are frozen when the combinator
 * returns. Core's classes and prototypes, which the codecs call, are frozen too. Schema arguments of the wrong type
 * make a codec that refuses every value. No caller, before or after a module that builds codecs finishes loading, can
 * change what such a codec accepts or produces. Freezing happens once, when the codec is built: encoding and decoding
 * do no work for it. A deferred reference resolves once, for good ({@link defer}). What a combinator is given as code
 * stays the caller's (a hand-made {@link leaf}'s functions, a codec made otherwise, called through its own methods),
 * checked each time it is called: one revoked since is refused, never called. A codec of core's combinators alone, as
 * every generated one is, does no such check.
 */
export interface Codec<T> {
  /**
   * `value` in the canonical data model, within {@link DEFAULT_ENCODING_WEIGHT} ({@link encodeWithin} takes another
   * budget): a value heavier than the budget is `TooLarge`, its limit the budget, before more than the budget is built.
   */
  encode(value: T, depth?: number): Result<Value, CanonicalError | TooLarge>;
  decode(value: Value): Result<T, DecodeFailure>;
  /** How the codec is built: a frozen copy of what this module's encoder and decoder walk, which no caller can reach. */
  readonly shape: CodecShape;
}

/**
 * What a codec is, for the one encoder and the one decoder: a leaf reads or writes a value whole, never another codec;
 * the others are walked by them. Built only by this module's combinators, which keep each part's type, and frozen when
 * built, with every array and object it holds (see {@link Codec}).
 */
export type CodecShape =
  | {
      readonly kind: "leaf";
      /**
       * Writes `value` at nesting level `depth`: a leaf that writes a map (a preview) refuses past the limit, as a
       * record does. A leaf that copies its value (a byte string, a text) asks `room` first whether the weight it would
       * build fits the budget left, and refuses it `TooLarge` before copying it; whatever it writes is then charged.
       */
      encode(value: unknown, depth: number, room: Room): Result<Value, CanonicalError | TooLarge>;
      decode(value: Value): Result<unknown, DecodeFailure>;
    }
  | { readonly kind: "defer"; resolve(): Codec<unknown> }
  | { readonly kind: "vector"; readonly element: Codec<unknown>; readonly min: number; readonly max: number | null }
  | { readonly kind: "textMap"; readonly value: Codec<unknown> }
  | { readonly kind: "record"; readonly fields: readonly RecordField[]; readonly allowed: readonly string[] }
  | {
      readonly kind: "union";
      readonly name: string;
      readonly alternatives: readonly Alternative<unknown>[];
      /** Every field name of every alternative, which encoding reads to tell them apart. */
      readonly known: readonly string[];
      /** Each alternative's required and allowed wire keys, which decoding reads to tell them apart. */
      readonly keys: readonly (readonly [readonly string[], readonly string[]])[];
      readonly texts: readonly string[];
    }
  | {
      readonly kind: "family";
      readonly name: string;
      /** Each kind with its record codec, in the order the family lists them. */
      readonly cases: readonly (readonly [string, Codec<unknown>])[];
    };

/** One field of a record: its property, its wire key, its codec, and whether it may be absent. */
interface RecordField {
  readonly prop: string;
  readonly key: string;
  readonly codec: Codec<unknown>;
  readonly optional: boolean;
}

/**
 * The codecs this module's combinators made, each with its plan: what the walks read, the same as its `shape` but held
 * here alone, so no caller can reach it. Its arrays are plain, as V8 runs `find`, `every` and `filter` over a frozen
 * array many times slower; `shape` is a frozen copy. Any other object with a codec's methods (one spread from a codec,
 * its methods replaced, say) is called through its methods, so composing it keeps its checks.
 */
const plans = new WeakMap<Codec<unknown>, CodecShape>();

/**
 * The misuse a codec of this module's was built with itself (size bounds outside conformance.md section 6, functions
 * that are not functions), never a part's: what a codec reaches, its parts' and its references', is {@link misuseOf}'s,
 * so a codec built from a misused part is misused as it is and no empty array, absent field or unchosen alternative
 * hides it, and which misuse it refuses first follows the order of its parts alone. Every entry point refuses it
 * before it reads any value or input.
 */
const misuses = new WeakMap<Codec<unknown>, CodecMisuse>();

/**
 * A codec's misuse as it is used: its own, or that of any codec it reaches, a reference followed (resolved, as a use
 * resolves it, once construction is over), so a codec built before its reference was resolved still refuses what that
 * reference reaches. Found once per codec and kept, in one pass over what it reaches, depth first in the order its
 * parts were given (each codec once, so a cycle ends): the first misuse that order meets, whichever codecs were used
 * before. Nothing a codec reaches changes once its references are resolved, and every codec a pass that finds nothing
 * visits reaches nothing either, so later passes skip it and no codec that reaches nothing is walked twice. (A codec
 * that does reach a misuse is not skipped: what it would refuse first depends on where a pass starts.) A part that is
 * not a codec of this module's (a hand-made codec, or no codec at all, refused where it is used) carries none.
 */
const reached = new WeakMap<Codec<unknown>, CodecMisuse | null>();

function misuseOf(codec: Codec<unknown>): CodecMisuse | undefined {
  const known = reached.get(codec);
  if (known !== undefined) return known ?? undefined;
  if (!plans.has(codec)) return misuses.get(codec);
  const seen = new Set<Codec<unknown>>();
  const pending: Codec<unknown>[] = [codec];
  let found: CodecMisuse | undefined;
  while (found === undefined && pending.length > 0) {
    const c = pending.pop() ?? codec;
    if (seen.has(c) || reached.get(c) === null) continue;
    seen.add(c);
    found = misuses.get(c);
    const plan = plans.get(c);
    if (found === undefined && plan !== undefined) {
      // pushed last first, one at a time (a record or family may have more parts than a call takes arguments), so the
      // first part is walked first
      const parts = plan.kind === "defer" ? [plan.resolve()] : partsOf(plan);
      for (let i = parts.length - 1; i >= 0; i--) pending.push(parts[i] ?? codec);
    }
  }
  if (found !== undefined) {
    reached.set(codec, found);
    return found;
  }
  for (const c of seen) if (plans.has(c)) reached.set(c, null);
  return undefined;
}

/** The codecs a plan holds as parts, whose misuse is its own. */
function partsOf(plan: CodecShape): readonly Codec<unknown>[] {
  switch (plan.kind) {
    case "leaf":
    case "defer":
      return [];
    case "vector":
      return [plan.element];
    case "textMap":
      return [plan.value];
    case "record":
      return plan.fields.map((f) => f.codec);
    case "union":
      return plan.alternatives.map((a) => a.codec);
    case "family":
      return plan.cases.map(([, c]) => c);
  }
}

/**
 * Whether a leaf's value of `weight` fits the budget left: `undefined` when it does, else the refusal (`TooLarge`, its
 * limit the budget as applied). It charges nothing: the walk charges what the leaf writes.
 */
export type Room = (weight: bigint) => TooLarge | undefined;

/**
 * The weight budget of a typed encode when the caller gives none: the proof weight, 2^24 (`max-proof-weight`,
 * docs/specs/canonical-encoding.md section 2), the same in every SDK.
 */
export const DEFAULT_ENCODING_WEIGHT = BigInt(MAX_PROOF_WEIGHT);

/**
 * One encode's count against its budget: the weight its value keeps, charged as each node is built, and the weight of
 * the null members (with their keys) its maps and records drop, charged apart against an allowance of the budget or
 * {@link DEFAULT_ENCODING_WEIGHT}, whichever is larger.
 */
interface Tally {
  readonly budget: bigint;
  kept: bigint;
  dropped: bigint;
}

const tallyOf = (budget: bigint): Tally => ({ budget, kept: 0n, dropped: 0n });

/** A budget or an allowance as a refusal names it: as applied, at most the encoding ceiling. */
const appliedLimit = (budget: bigint): number => Number(budget < BigInt(MAX_ENCODED_BYTES) ? budget : BigInt(MAX_ENCODED_BYTES));

/** Whether `n` more of weight fit the budget, charging nothing. */
const hasRoom = (t: Tally, n: bigint): boolean => n <= t.budget && t.kept <= t.budget - n;

const roomIn =
  (t: Tally): Room =>
  (weight) =>
    hasRoom(t, weight) ? undefined : tooLarge(appliedLimit(t.budget));

/** Counts `w` more of the value's weight, or refuses it past the budget. */
function charge(t: Tally, w: bigint): Err<TooLarge> | undefined {
  if (!hasRoom(t, w)) return err(tooLarge(appliedLimit(t.budget)));
  t.kept += w;
  return undefined;
}

/** Counts `w` more of the weight the maps drop (their null members and keys), or refuses it past the allowance. */
function drop(t: Tally, w: bigint): Err<TooLarge> | undefined {
  const allowance = t.budget > DEFAULT_ENCODING_WEIGHT ? t.budget : DEFAULT_ENCODING_WEIGHT;
  if (w > allowance || t.dropped > allowance - w) return err(tooLarge(appliedLimit(allowance)));
  t.dropped += w;
  return undefined;
}

/** A text's or byte string's weight: one node and its length in bytes. */
const sizedWeight = (n: number): bigint => 1n + BigInt(n);

/** What the allowance for dropped nulls has left: the budget or the default, whichever is larger, less what is dropped. */
const allowanceLeft = (t: Tally): bigint => (t.budget > DEFAULT_ENCODING_WEIGHT ? t.budget : DEFAULT_ENCODING_WEIGHT) - t.dropped;

/**
 * A text's weight (a map key's, a union's text), measured only when its UTF-16 length, which is no more than its UTF-8
 * length, fits `left`: past it, the weight of that length, which is refused as the measured one would be, so a text
 * past the budget is never scanned here. A map key has been scanned once already, as its map took the encoded keys'
 * order ({@link readEntries}), before the first value.
 */
function textWeight(s: string, left: bigint): bigint {
  const lower = sizedWeight(s.length);
  return lower > left ? lower : sizedWeight(utf8LengthOf(s));
}

/**
 * Whether an array of `n` elements can be encoded within {@link MAX_ENCODED_BYTES}: its shortest head (five bytes from
 * 2^16 elements, past which every array this checks is) and a byte for each element, at least.
 */
const arrayFits = (n: number): boolean => n <= MAX_ENCODED_BYTES - (n < 24 ? 1 : n < 0x100 ? 2 : n < 0x10000 ? 3 : 5);

/**
 * The UTF-8 length of `s`, if a text of it fits `room`, or the refusal: its UTF-16 length, which is no more, is asked
 * first, so a text past the budget by that is refused in O(1), never measured.
 */
function measuredText(room: Room, s: string): number | TooLarge {
  const short = room(sizedWeight(s.length));
  if (short !== undefined) return short;
  const n = utf8LengthOf(s);
  return room(sizedWeight(n)) ?? n;
}

/** A leaf's outcome, its value charged (a null is charged by its container, which keeps it or drops it). */
function charged(t: Tally, r: Result<Value, CanonicalError | TooLarge>): Result<Value, CanonicalError | TooLarge> {
  if (!r.ok || !isValue(r.value) || r.value.kind === "null") return r;
  return charge(t, r.value.weight) ?? r;
}

/**
 * A caller's weight budget as applied: below 0 is 0, and past {@link MAX_ENCODED_BYTES} is that ceiling, as no value is
 * heavier than its encoding is long, so none heavier encodes.
 */
const encodeBudget = (maxWeight: bigint): bigint => (maxWeight < 0n ? 0n : maxWeight > BigInt(MAX_ENCODED_BYTES) ? BigInt(MAX_ENCODED_BYTES) : maxWeight);

/** A codec of `plan`, which the combinator built from copies and gives to no one: its `shape` is a frozen copy. */
function codecOf<T>(plan: CodecShape): Codec<T> {
  const codec: Codec<T> = Object.freeze({
    shape: snapshot(plan),
    encode: (value: T, depth = 0) => {
      const m = misuseOf(codec);
      if (m !== undefined) return encodeMisuse(m);
      return Number.isSafeInteger(depth) && depth >= 0 ? encodeWith(codec, value, depth, tallyOf(DEFAULT_ENCODING_WEIGHT)) : err(argumentType("safeSize", 1));
    },
    // the combinators that built `plan` keep its parts' types, so what it decodes is a `T`
    decode: (value: Value) => {
      const m = misuseOf(codec);
      if (m !== undefined) return misuse(m);
      return isValue(value) ? (decodeWith(codec, value) as Result<T, DecodeFailure>) : notAValue();
    },
  });
  plans.set(codec, plan);
  return codec;
}

/** `plan` as a codec's `shape` shows it: copied, with every array and object in it frozen. */
function snapshot(plan: CodecShape): CodecShape {
  switch (plan.kind) {
    case "record":
      return Object.freeze({ kind: "record", fields: Object.freeze(plan.fields.map((f) => Object.freeze({ ...f }))), allowed: Object.freeze([...plan.allowed]) });
    case "union":
      return Object.freeze({
        kind: "union",
        name: plan.name,
        alternatives: Object.freeze(plan.alternatives.map((a) => Object.freeze({ codec: a.codec, required: Object.freeze([...a.required]), allowed: Object.freeze([...a.allowed]), keys: frozenPair(a.keys) }))),
        known: Object.freeze([...plan.known]),
        keys: Object.freeze(plan.keys.map(frozenPair)),
        texts: Object.freeze([...plan.texts]),
      });
    case "family":
      return Object.freeze({ kind: "family", name: plan.name, cases: Object.freeze(plan.cases.map(([k, c]) => Object.freeze([k, c] as const))) });
    // no arrays: the plan itself, frozen
    case "leaf":
    case "defer":
    case "vector":
    case "textMap":
      return Object.freeze(plan);
  }
}

const frozenPair = (p: readonly [readonly string[], readonly string[]]): readonly [readonly string[], readonly string[]] =>
  Object.freeze([Object.freeze([...p[0]]), Object.freeze([...p[1]])] as const);

/**
 * A codec that reads and writes a value whole, calling no other codec. Functions that are not functions (from a
 * JavaScript caller, or a cast) make a codec that refuses every value, as for {@link intRange}. The functions are the
 * caller's, so each is checked each time it is called, as canonical-encoding.md section 1 has every caller function
 * checked: one revoked since (a Proxy's) is refused, never called.
 */
export function leaf<T>(encode: (value: T) => Result<Value, CanonicalError | TooLarge>, decode: (value: Value) => Result<T, DecodeFailure>): Codec<T> {
  if (!isFunction(encode) || !isFunction(decode)) return refusing("schemaFunctions");
  // each result checked as a Result before the walk reads it: the functions are the caller's, and may give anything
  return leafOf<T>(
    (v) => (isRevokedProxy(encode) ? encodeMisuse("revokedFunction") : encodedBy(encode(v))),
    (v) => (isRevokedProxy(decode) ? misuse("revokedFunction") : (decodedBy(decode(v)) as Result<T, DecodeFailure>)),
  );
}

/** A leaf of functions this module made, which no caller can revoke: called directly. */
function leafOf<T>(encode: (value: T, depth: number, room: Room) => Result<Value, CanonicalError | TooLarge>, decode: (value: Value) => Result<T, DecodeFailure>): Codec<T> {
  return codecOf({ kind: "leaf", encode, decode });
}

/** Whether `f` is a function a codec can call: a revoked Proxy of one is not. */
const isFunction = (f: unknown): boolean => typeof f === "function" && !isRevokedProxy(f);

/**
 * Why bytes or text are not a model: not canonical (`cause`), or not the model's shape (`failure`, with its whole path
 * and any retained cause). {@link refusalOfModel} gives it as the wire holds it (`decode-refusal`).
 */
export type ModelError = { readonly kind: "Canonical"; readonly cause: CanonicalError } | { readonly kind: "Decode"; readonly failure: DecodeFailure };

/**
 * `e` as the wire holds it (`decode-refusal` of `shared/schemas/codec-errors.cddl`, the same in every SDK): a canonical
 * refusal as its cause, or a decode failure's reason, the first 16 steps of its path and the whole path's length.
 */
export const refusalOfModel = (e: ModelError): DecodeRefusal => (e.kind === "Canonical" ? { kind: "Canonical", cause: e.cause } : refusalOf(e.failure));

/** A caller's weight budget as the decoder applies it: below 0 is 0, past {@link MAX_WEIGHT} is that ceiling. */
const weightBudget = (maxWeight: bigint): bigint => (maxWeight < 0n ? 0n : maxWeight > MAX_WEIGHT ? MAX_WEIGHT : maxWeight);

/**
 * `codec.decode(value)`, if `value` weighs at most `maxWeight`: a heavier value is refused in O(1), from its cached
 * weight, before any of it is read or copied. Decode a caller's value with this, never with `decode` alone. The budget
 * is first brought into the weight range `0..MAX_WEIGHT` (weights are at least 1 and saturate at `MAX_WEIGHT`, so no
 * outcome changes), so a refusal names a 64-bit budget, never a caller's integer of any size.
 */
export function decodeWithin<T>(codec: Codec<T>, value: Value, maxWeight: bigint): Result<T, DecodeFailure> {
  const m = misuseOf(codec);
  if (m !== undefined) return misuse(m);
  if (!isValue(value)) return notAValue();
  if (!isBigint(maxWeight)) return misuse("weightBudget");
  const budget = weightBudget(maxWeight);
  return value.weight > budget ? err(overWeight(budget)) : decodeAny(codec, value);
}

/**
 * {@link decodeWithin}'s refusal of a value heavier than `maxWeight`: a constructor that takes a model's typed parts, and
 * bounds them by the weight of the value they encode, refuses them with the same failure. The budget is applied as
 * {@link decodeWithin} applies it, so the refusal names the limit in force; a budget that is no bigint is the codec's
 * misuse, as there.
 */
export const overWeight = (maxWeight: bigint): DecodeFailure =>
  isBigint(maxWeight) ? failure({ kind: "OverWeight", limit: weightBudget(maxWeight) }) : failure({ kind: "Misuse", misuse: "weightBudget" });

// The entry points walk `codec` themselves, never through its own methods: one of this module's is walked as its
// `encode` and `decode` walk it (the value and depth already checked), at no extra cost, and a codec made otherwise is
// called as a part of one is, its result checked ({@link encodedBy}), so it cannot make them throw.
// A codec's misuse is refused first, before any value or input is read.
const encodeAny = <T>(codec: Codec<T>, value: T, budget: bigint): Result<Value, CanonicalError | TooLarge> => {
  const m = misuseOf(codec);
  return m === undefined ? encodeWith(codec, value, 0, tallyOf(budget)) : encodeMisuse(m);
};

/**
 * `codec.encode(value)`, within a weight budget of `maxWeight` instead of {@link DEFAULT_ENCODING_WEIGHT}: every node
 * the value keeps is charged as it is built, so a value heavier than the budget is `TooLarge`, its limit the budget as
 * applied, before more than the budget is built. The budget is brought into `0..MAX_ENCODED_BYTES` first: no value
 * heavier than its encoding is long, so none heavier encodes. The codec's misuse first, then a budget that is no bigint
 * (the codec's misuse `weightBudget`, as decoding's).
 */
export function encodeWithin<T>(codec: Codec<T>, value: T, maxWeight: bigint): Result<Value, CanonicalError | TooLarge> {
  const m = misuseOf(codec);
  if (m !== undefined) return encodeMisuse(m);
  return isBigint(maxWeight) ? encodeWith(codec, value, 0, tallyOf(encodeBudget(maxWeight))) : encodeMisuse("weightBudget");
}
// the combinators that built `codec` keep its parts' types, so what it decodes is a `T`, as its own `decode` says
const decodeAny = <T>(codec: Codec<T>, value: Value): Result<T, DecodeFailure> => {
  const m = misuseOf(codec);
  return m === undefined ? (decodeWith(codec, value) as Result<T, DecodeFailure>) : misuse(m);
};

/** A codec's misuse as a model's refusal, before any input is read. */
const modelMisuse = (codec: Codec<unknown>): Err<ModelError> | undefined => {
  const m = misuseOf(codec);
  return m === undefined ? undefined : err({ kind: "Decode", failure: misuse(m).error });
};

/**
 * The canonical CBOR of `value`, as `cbor.encode`: a model holding caller values (`any`) may share parts. The value is
 * encoded within {@link DEFAULT_ENCODING_WEIGHT}, as `encode` encodes it.
 */
export function toCbor<T>(codec: Codec<T>, value: T): Result<Uint8Array, CanonicalError | TooLarge> {
  const v = encodeAny(codec, value, DEFAULT_ENCODING_WEIGHT);
  return v.ok ? encodeCbor(v.value) : v;
}

/**
 * The canonical CBOR of `value`, if it is at most `maxBytes` long (`cbor.encodeWithin`'s bounds): the codec's misuse
 * first, then a limit that is no number (`TypeMismatch` of argument 2), then the value encoded within a weight budget of
 * the limit, as no encoding is shorter than its value's weight, so a model sharing its parts is refused as `TooLarge`
 * before more than the limit is built. A limit of 0 is refused first.
 */
export function toCborWithin<T>(codec: Codec<T>, value: T, maxBytes: number): Result<Uint8Array, CanonicalError | TooLarge> {
  const m = misuseOf(codec);
  if (m !== undefined) return encodeMisuse(m);
  if (typeof (maxBytes as unknown) !== "number") return err(argumentType("number", 2));
  const limit = Math.min(byteLimit(maxBytes), MAX_ENCODED_BYTES);
  if (limit === 0) return err(tooLarge(0));
  const v = encodeWith(codec, value, 0, tallyOf(BigInt(limit)));
  return v.ok ? encodeCborWithin(v.value, limit) : v;
}

/** The typed value of canonical CBOR. */
export function fromCbor<T>(codec: Codec<T>, bytes: Uint8Array): Result<T, ModelError> {
  const refused = modelMisuse(codec);
  if (refused !== undefined) return refused;
  // cbor.decode refuses what is not bytes, and reads them through their own slots (plainBytes): its argument is this
  // call's argument 1, so a refusal of it names that
  const v = decodeCbor(bytes);
  if (!v.ok) return err({ kind: "Canonical", cause: rebased(v.error, 1) });
  const d = decodeAny(codec, v.value);
  return d.ok ? d : err({ kind: "Decode", failure: d.error });
}

/** The typed value of JSON text (canonical-encoding.md section 3). */
export function fromJson<T>(codec: Codec<T>, text: string): Result<T, ModelError> {
  const refused = modelMisuse(codec);
  if (refused !== undefined) return refused;
  // json.parse's text is this call's argument 1 (its scale bound, the default, is never refused)
  const v = parseJson(text);
  if (!v.ok) return err({ kind: "Canonical", cause: rebased(v.error, 1) });
  const d = decodeAny(codec, v.value);
  return d.ok ? d : err({ kind: "Decode", failure: d.error });
}

/**
 * A failed encoding: a value outside its schema, and why (`TypeMismatch`), for a hand-made codec's encoder. `reason` is
 * the caller's: its declared fields are read once, each of its type, into a copy (core's schema-reason reader), which
 * alone is frozen and kept; no other property of it is read. A reason that is no schema reason is the refusal the walk
 * gives such a codec's refusal (`encodedBy`): the misused codec's `TypeMismatch` (`notAResult`).
 */
export function typeMismatch(reason: SchemaReason): Err<CanonicalError> {
  const copy = readSchemaReason(reason);
  return copy === undefined ? encodeMisuse("notAResult") : err(mismatch(copy));
}

/** A failed encoding of this module's, for a reason it built: frozen and kept as it is, never copied. */
const refuse = (reason: SchemaReason): Err<CanonicalError> => err(mismatch(reason));

/** The encode side of a codec used against its contract (`Misuse`). */
const encodeMisuse = (how: CodecMisuse): Err<CanonicalError> => err(misused(how));

/** A part of the value being encoded that is not `what`, the host type its codec takes. */
const notA = (what: HostType): Err<CanonicalError> => err(valueType(what));

/** A failed decoding at the value itself. */
export function decodeFailure(reason: DecodeReason): Err<DecodeFailure> {
  return err(failure(reason));
}

/** A value of another kind than `what`. */
const expected = (what: ValueKind | readonly ValueKind[], v: Value): Err<DecodeFailure> =>
  decodeFailure({ kind: "ExpectedType", expected: typeof what === "string" ? [what] : what, actual: v.kind });

/** A codec used against its contract: the decode side of a TypeScript caller's schema or argument of the wrong type. */
const misuse = (how: CodecMisuse): Err<DecodeFailure> => decodeFailure({ kind: "Misuse", misuse: how });

/**
 * An end of a range as a refusal holds it: exactly from -2^128 to 2^128 - 1, one past that by its sign and its
 * magnitude's bit length.
 */
const boundOf = (end: bigint): IntegerBound =>
  bitLengthOf(end) <= 128 ? { kind: "Exact", value: end } : { kind: "Wide", negative: end < 0n, bits: magnitudeBitsOf(end) };

type IntegerRange = Extract<DecodeReason & SchemaReason, { readonly kind: "IntegerRange" }>;

/** An integer outside `lo..hi` by its sign and bit length, either end absent when unbounded. */
const rangeWith = (negative: boolean, bits: number, lo: bigint | null, hi: bigint | null): IntegerRange => ({
  kind: "IntegerRange",
  negative,
  bits,
  ...(lo === null ? {} : { lower: boundOf(lo) }),
  ...(hi === null ? {} : { upper: boundOf(hi) }),
});

/** A caller's `n` outside `lo..hi`, as an encoder refuses it: measured once, here. */
const rangeOf = (n: bigint, lo: bigint | null, hi: bigint | null): IntegerRange => rangeWith(n < 0n, magnitudeBitsOf(n), lo, hi);

/** A decoded integer outside `lo..hi` as a decode failure, named by its cached magnitude's bit length. */
const outside = (v: IntValue, lo: bigint | null, hi: bigint | null): Err<DecodeFailure> => decodeFailure(rangeWith(v.value < 0n, v.magnitudeBits, lo, hi));

/** An optional upper size, absent when unbounded. */
const upper = (hi: number | null): { readonly upper?: number } => (hi === null ? {} : { upper: hi });

// What a caller can pass past the types (a JavaScript caller, a cast, a missing field) is checked in O(1) before it is
// read, so it is refused as TypeMismatch rather than thrown on. These take `unknown`: the static type says it holds.
const isBigint = (x: unknown): x is bigint => typeof x === "bigint";
const isString = (x: unknown): x is string => typeof x === "string";
const notAValue = (): Err<DecodeFailure> => misuse("notAValue");

/** Any canonical value, unchanged (CDDL `any`). */
export const any: Codec<Value> = leafOf(
  (v) => (isValue(v) ? ok(v) : notA("value")),
  (v) => ok(v),
);

export const bool: Codec<boolean> = leafOf(
  // checked here, as every leaf checks its part: BoolValue.of would name its own argument
  (b) => (typeof (b as unknown) === "boolean" ? BoolValue.of(b) : notA("boolean")),
  (v) => (v.kind === "bool" ? ok(v.value) : expected("bool", v)),
);

/** A codec that refuses everything, both ways, as `how` misuses it, for a schema built from parts of the wrong type. */
const refusing = <T>(how: CodecMisuse): Codec<T> => {
  const c = leafOf<T>(() => encodeMisuse(how), () => misuse(how));
  misuses.set(c, how);
  return c;
};

/**
 * Whether `lo` and `hi` are size bounds (docs/specs/conformance.md section 6): whole numbers with
 * `0 <= lo <= hi <= MAX_ENCODED_BYTES`, `hi` `null` when unbounded. No size past the encoding ceiling is held, so a
 * bound past it is the schema's misuse, as are `NaN`, a fraction and `lo > hi`.
 */
const sizeBounds = (lo: unknown, hi: unknown): boolean =>
  typeof lo === "number" &&
  Number.isInteger(lo) &&
  lo >= 0 &&
  lo <= MAX_ENCODED_BYTES &&
  (hi === null || (typeof hi === "number" && Number.isInteger(hi) && hi >= lo && hi <= MAX_ENCODED_BYTES));

/**
 * An integer in `lo..hi`, either side unbounded when `null`. Bounds that are not `bigint`s or `null` (from a JavaScript
 * caller, or a cast) make a codec that refuses every value, both ways, as `TypeMismatch` and a decode failure.
 */
export function intRange(lo: bigint | null, hi: bigint | null): Codec<bigint> {
  const bound = (b: unknown): boolean => b === null || typeof b === "bigint";
  if (!bound(lo) || !bound(hi)) return refusing("schemaIntegerBounds");
  const within = (n: bigint): boolean => (lo === null || n >= lo) && (hi === null || n <= hi);
  return leafOf(
    (n) => {
      if (!isBigint(n)) return notA("integer");
      return within(n) ? IntValue.of(n) : refuse(rangeOf(n, lo, hi));
    },
    (v) => {
      if (v.kind !== "int") return expected("int", v);
      return within(v.value) ? ok(v.value) : outside(v, lo, hi);
    },
  );
}

// CDDL integers follow RFC 8610: major type 0 (`uint`), major type 1 (`nint`), or either (`int`). A wider integer must
// be an explicit range in the schema.
/** CDDL `int`: -2^64..2^64-1. */
export const int: Codec<bigint> = intRange(-(2n ** 64n), 2n ** 64n - 1n);
/** CDDL `uint`: 0..2^64-1. */
export const uint: Codec<bigint> = intRange(0n, 2n ** 64n - 1n);
/** CDDL `nint`: -2^64..-1. */
export const nint: Codec<bigint> = intRange(-(2n ** 64n), -1n);

/**
 * A byte string of `lo` to `hi` bytes (`hi` unbounded when `null`). Bounds that are not numbers make a codec that
 * refuses every value, as for {@link intRange}.
 */
export function sizedBytes(lo: number, hi: number | null): Codec<Uint8Array> {
  if (!sizeBounds(lo, hi)) return refusing("schemaSizeBounds");
  const fits = (n: number): boolean => n >= lo && (hi === null || n <= hi);
  return leafOf(
    (b, _depth, room) => {
      // the array's own length, never a subclass's `length`
      const view = plainBytes(b);
      if (view === undefined) return notA("bytes");
      if (!fits(view.length)) return refuse({ kind: "ByteLength", actual: BigInt(view.length), lower: lo, ...upper(hi) });
      // its size, then the budget, before it is copied
      const over = room(sizedWeight(view.length));
      return over === undefined ? BytesValue.of(view) : err(over);
    },
    (v) => {
      if (v.kind !== "bytes") return expected("bytes", v);
      return fits(v.length) ? ok(v.bytes) : decodeFailure({ kind: "ByteLength", actual: BigInt(v.length), lower: lo, ...upper(hi) });
    },
  );
}

export const bytes: Codec<Uint8Array> = sizedBytes(0, null);

/**
 * Text whose UTF-8 encoding is `lo` to `hi` bytes long (RFC 8610 `.size` on a text string counts bytes). Bounds that
 * are not numbers make a codec that refuses every value, as for {@link intRange}.
 */
export function sizedText(lo: number, hi: number | null): Codec<string> {
  if (!sizeBounds(lo, hi)) return refusing("schemaSizeBounds");
  const fits = (n: number): boolean => n >= lo && (hi === null || n <= hi);
  return leafOf(
    (s, _depth, room) => {
      if (!isString(s)) return notA("text");
      // the budget, by its length, before the text is checked or copied
      const n = measuredText(room, s);
      return typeof n === "number" ? sizedTextValue(s, n, lo, hi) : err(n);
    },
    (v) => {
      if (v.kind !== "text") return expected("text", v);
      const n = utf8LengthOf(v.value);
      return fits(n) ? ok(v.value) : decodeFailure({ kind: "TextLength", actual: n, lower: lo, ...upper(hi) });
    },
  );
}

export const text: Codec<string> = sizedText(0, null);

/** The text value of `s`, `n` UTF-8 bytes long, if that is `lo` to `hi`: a text checked against the budget already. */
function sizedTextValue(s: string, n: number, lo: number, hi: number | null): Result<Value, CanonicalError> {
  const t = TextValue.of(s);
  if (!t.ok) return t;
  return n >= lo && (hi === null || n <= hi) ? t : refuse({ kind: "TextLength", actual: n, lower: lo, ...upper(hi) });
}

/** The text value of `s`, if it matches `pattern`: a text checked against the budget already. */
const matchedText = (pattern: TextPattern, s: string): Result<Value, CanonicalError> =>
  matches(pattern, s) ? TextValue.of(s) : refuse({ kind: "PatternMismatch", pattern, actual: Preview.of(s) });

/**
 * The `.regexp` patterns the schemas use. The generator accepts only these, so every SDK checks them identically
 * without a regular-expression engine.
 */
export type TextPattern = "([0-9a-f]{2})*" | "0x([0-9a-f]{2})*" | "0|[1-9][0-9]*" | "[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*";

const PATTERNS: readonly unknown[] = Object.freeze(["([0-9a-f]{2})*", "0x([0-9a-f]{2})*", "0|[1-9][0-9]*", "[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*"] satisfies TextPattern[]);

/** Whether `s` from `from` is lowercase hex of whole bytes. */
function lowerHex(s: string, from: number): boolean {
  if ((s.length - from) % 2 !== 0) return false;
  for (let i = from; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (!isDigit(c) && !(c >= 0x61 && c <= 0x66)) return false;
  }
  return true;
}

/** Whether `s` is `0|[1-9][0-9]*`. */
function decimal(s: string): boolean {
  if (s === "0") return true;
  if (s.length === 0 || s.charCodeAt(0) === 0x30) return false;
  for (let i = 0; i < s.length; i++) if (!isDigit(s.charCodeAt(i))) return false;
  return true;
}

/**
 * Whether `s` is a state key's grammar (versioned-trie.md section 2), without the length limits the domain checks:
 * every `/`-separated segment non-empty, `[a-z0-9]` then `[a-z0-9._-]`. One pass, as every SDK reads it: V8's
 * backtracking engine stacks each repetition of a group, so the regular expression threw `RangeError` on a key of about
 * 2.4 million segments (Node 22).
 */
function stateKey(s: string): boolean {
  // the first index of the segment `i` is in
  let start = 0;
  for (let i = 0; i <= s.length; i++) {
    if (i === s.length || s.charCodeAt(i) === 0x2f) {
      if (i === start) return false;
      start = i + 1;
      continue;
    }
    const c = s.charCodeAt(i);
    if (!isLowerDigit(c) && (i === start || (c !== 0x2e && c !== 0x5f && c !== 0x2d))) return false;
  }
  return true;
}

/**
 * Whether the whole of `text` matches `pattern`: one pass over it, never a regular expression. A JavaScript caller's
 * text that is not a string, or a pattern the profile has not, matches nothing, and neither is read.
 */
export function matches(pattern: TextPattern, text: string): boolean {
  if (!isString(text) || !PATTERNS.includes(pattern)) return false;
  switch (pattern) {
    case "([0-9a-f]{2})*":
      return lowerHex(text, 0);
    case "0x([0-9a-f]{2})*":
      return text.startsWith("0x") && lowerHex(text, 2);
    case "0|[1-9][0-9]*":
      return decimal(text);
    case "[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*":
      return stateKey(text);
  }
}

/** Text matching a {@link TextPattern} (CDDL `text .regexp`). */
export function matching(pattern: TextPattern): Codec<string> {
  if (!PATTERNS.includes(pattern)) return refusing("schemaPattern");
  return leafOf(
    (s, _depth, room) => {
      if (!isString(s)) return notA("text");
      // the budget, by its length, before the pattern reads it
      const n = measuredText(room, s);
      return typeof n === "number" ? matchedText(pattern, s) : err(n);
    },
    (v) => {
      if (v.kind !== "text") return expected("text", v);
      return matches(pattern, v.value) ? ok(v.value) : decodeFailure({ kind: "PatternMismatch", pattern, actual: Preview.of(v.value) });
    },
  );
}

/**
 * Text of `lo` to `hi` UTF-8 bytes matching `pattern` (`(text .size (lo..hi)) .regexp "pattern"`): the size first, so
 * a text past it is refused by its length before the pattern reads it.
 */
export function sizedMatching(pattern: TextPattern, lo: number, hi: number | null): Codec<string> {
  const sized = sizedText(lo, hi);
  const matched = matching(pattern);
  // a new leaf has no parts to walk: either part's misuse is its own
  const m = misuseOf(sized) ?? misuseOf(matched);
  if (m !== undefined) return refusing(m);
  return leafOf(
    (s, _depth, room) => {
      if (!isString(s)) return notA("text");
      // the budget once, by its length, then the size, then the pattern
      const n = measuredText(room, s);
      if (typeof n !== "number") return err(n);
      const t = sizedTextValue(s, n, lo, hi);
      return t.ok ? matchedText(pattern, s) : t;
    },
    (v) => {
      const d = sized.decode(v);
      return d.ok ? matched.decode(v) : d;
    },
  );
}

/** Exactly the text `literal`, as its literal type: any other value is refused, as decoding refuses it. */
export function literalText<S extends string>(literal: S): Codec<S> {
  if (!isString(literal)) return refusing("schemaTextLiteral");
  // measured and built once, with the codec: each value it encodes is charged the text's weight before anything else
  // (as a union's text is), then given in a result of its own, a refusal of the text built afresh
  const weight = sizedWeight(utf8LengthOf(literal));
  const built = TextValue.of(literal);
  return leafOf(
    (s, _depth, room) => {
      if ((s as unknown) === literal) {
        const over = room(weight);
        if (over !== undefined) return err(over);
        return built.ok ? ok(built.value) : TextValue.of(literal);
      }
      return isString(s) ? refuse({ kind: "TextLiteral", expected: Preview.of(literal), actual: Preview.of(s) }) : notA("text");
    },
    (v) => {
      if (v.kind !== "text") return expected("text", v);
      return v.value === literal ? ok(literal) : decodeFailure({ kind: "TextLiteral", expected: Preview.of(literal), actual: Preview.of(v.value) });
    },
  );
}

/** Exactly the integer `literal`, as its literal type: any other value is refused, as decoding refuses it. */
export function literalInt<N extends bigint>(literal: N): Codec<N> {
  if (!isBigint(literal)) return refusing("schemaIntegerLiteral");
  return leafOf(
    (n) => {
      if ((n as unknown) === literal) return IntValue.of(literal);
      return isBigint(n) ? refuse({ kind: "IntegerLiteral", expected: boundOf(literal), negative: n < 0n, actualBits: magnitudeBitsOf(n) }) : notA("integer");
    },
    (v) => {
      if (v.kind !== "int") return expected("int", v);
      // the literal held as a range's end is: exactly within 128 bits, a wider one by its sign and bit length
      return v.value === literal ? ok(literal) : decodeFailure({ kind: "IntegerLiteral", expected: boundOf(literal), negative: v.value < 0n, actualBits: v.magnitudeBits });
    },
  );
}

/** The largest integer a `number` holds exactly, and every smaller one: 2^53 - 1. */
const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);

/**
 * An integer in `lo..hi` held as a `number`, as an error's sizes, offsets and limits are: its range is clamped to
 * ±(2^53 - 1), the integers a `number` holds exactly, so a larger one is refused as `IntegerRange` with the clamped
 * ends (this SDK builds no larger size; another SDK's is refused). Encoding takes a safe integer within the range.
 * Bounds that are not `bigint`s make a codec that refuses every value, as for {@link intRange}.
 */
export function safeInteger(lo: bigint, hi: bigint): Codec<number> {
  if (!isBigint(lo) || !isBigint(hi)) return refusing("schemaIntegerBounds");
  const low = lo < -MAX_SAFE ? -MAX_SAFE : lo;
  const high = hi > MAX_SAFE ? MAX_SAFE : hi;
  return leafOf(
    (n) => {
      // a safe integer is within the ceiling, so only the schema's range is left to check
      if (typeof n !== "number" || !Number.isSafeInteger(n)) return notA("wholeNumber");
      const b = BigInt(n);
      return b >= lo && b <= hi ? IntValue.of(b) : refuse(rangeOf(b, lo, hi));
    },
    (v) => {
      if (v.kind !== "int") return expected("int", v);
      // the schema's range first, with its own ends, as every SDK refuses it; then this SDK's ceiling
      if (v.value < lo || v.value > hi) return outside(v, lo, hi);
      return v.value >= low && v.value <= high ? ok(Number(v.value)) : outside(v, low, high);
    },
  );
}

/** A preview's length as its codec reads it: 0 to 2^53 - 1, the most a decoded preview may describe. */
const previewLength = safeInteger(0n, BigInt(MAX_DECODED_PREVIEW_LENGTH));

/**
 * A preview by its normative fields, `{"head": text, "length": uint}` (docs/specs/conformance.md section 8), read as a
 * record of those two keys is, then decoded only as {@link Preview.of} could have built it: otherwise `InvalidPreview`,
 * with the first check it fails. Encoding writes a map, so past {@link MAX_DEPTH} it is `DepthExceeded` as a record's
 * is; then it takes a {@link Preview} whose fields the decoder would accept, and refuses any other
 * ({@link Preview.notText}'s, whose length is below its head) as a `TypeMismatch`, never writing it.
 */
export const preview: Codec<Preview> = leafOf(
  (p, depth) => {
    if (depth >= MAX_DEPTH) return depthExceeded();
    if (!isPreview(p)) return notA("preview");
    const refused = previewRefusal(p.head, p.length);
    if (refused !== undefined) return refuse({ kind: "InvalidPreview", refusal: refused });
    if (p.length > MAX_DECODED_PREVIEW_LENGTH) return refuse(rangeOf(BigInt(p.length), 0n, BigInt(MAX_DECODED_PREVIEW_LENGTH)));
    const head = TextValue.of(p.head);
    if (!head.ok) return head;
    const length = IntValue.of(BigInt(p.length));
    if (!length.ok) return length;
    return mapOfValues([
      ["head", head.value],
      ["length", length.value],
    ]);
  },
  (v) => {
    const m = fieldsOf(v, ["head", "length"]);
    if (!m.ok) return m;
    const head = m.value.get("head");
    if (head === undefined) return decodeFailure({ kind: "MissingKey", key: Preview.of("head") });
    if (head.kind !== "text") return err(failure({ kind: "ExpectedType", expected: ["text"], actual: head.kind }, [keySegment("head")]));
    const length = m.value.get("length");
    if (length === undefined) return decodeFailure({ kind: "MissingKey", key: Preview.of("length") });
    const n = previewLength.decode(length);
    if (!n.ok) return err(failure(n.error.reason, [keySegment("length")]));
    const p = decodedPreview(head.value, n.value);
    return isPreview(p) ? ok(p) : decodeFailure({ kind: "InvalidPreview", refusal: p });
  },
);

/**
 * One of `texts`, for the text alternatives of a choice. The alternatives are read by index, each once and through the
 * guard, never through a method of the array: `texts` that is not an array (or one whose prototypes reach a revoked
 * Proxy, or one an alternative's read revokes) is a `TypeMismatch` of argument 1.
 */
export function oneOfText(t: string, texts: readonly string[]): Result<Value, CanonicalError> {
  if (!isString(t)) return notA("text");
  const length: unknown = isReadableArray(texts) ? texts.length : undefined;
  if (!isArrayLength(length)) return err(argumentType("array", 1));
  for (let i = 0; i < length; i++) {
    // guarded: an earlier alternative's read (a Proxy's trap) may have revoked the array, which is then no array at all
    const alternative = readGuarded(texts, i);
    if (alternative === REVOKED) return err(argumentType("array", 1));
    if (alternative === t) return TextValue.of(t);
  }
  return refuse({ kind: "UnknownTextAlternative", actual: Preview.of(t) });
}

/** A labelled integer enumeration: each label is written as its integer. */
export function intEnum<L extends string>(name: string, cases: readonly (readonly [L, bigint])[]): Codec<L> {
  if (!isString(name)) return refusing("schemaName");
  // a copy, which only the codec's functions can reach: the caller's array is read once, here, so changing it later
  // changes nothing
  const copied = enumCases(cases);
  // the labels are the caller's, as given: the type says they are `L`s
  if (copied === undefined) return refusing("schemaCases");
  // an enumeration of no cases is no schema's: it refuses every value, before reading it, as cases of the wrong type do
  return copied.length === 0 ? refusing("schemaCases") : enumOf(name, copied as readonly (readonly [L, bigint])[]);
}

/** `x` as a copy of `[label, integer]` pairs, read by index as {@link stringList} reads, or `undefined`. */
function enumCases(x: unknown): readonly (readonly [string, bigint])[] | undefined {
  const length: unknown = isReadableArray(x) ? (x as readonly unknown[]).length : undefined;
  if (!isArrayLength(length)) return undefined;
  const out: (readonly [string, bigint])[] = [];
  for (let i = 0; i < length; i++) {
    const pair: unknown = readGuarded(x as readonly unknown[], i);
    const label: unknown = isReadableArray(pair) ? readGuarded(pair, 0) : undefined;
    const wire: unknown = isReadableArray(pair) ? readGuarded(pair, 1) : undefined;
    if (!isString(label) || !isBigint(wire)) return undefined;
    out.push([label, wire]);
  }
  return out;
}

/** {@link intEnum} of a name and cases this module holds alone. */
function enumOf<L extends string>(name: string, cases: readonly (readonly [L, bigint])[]): Codec<L> {
  return leafOf(
    (label) => {
      if (!isString(label)) return notA("text");
      const c = cases.find(([l]) => l === label);
      return c === undefined ? refuse({ kind: "UnknownEnumCase", enumName: Preview.of(name) }) : IntValue.of(c[1]);
    },
    (v) => {
      if (v.kind !== "int") return expected("int", v);
      const c = cases.find(([, w]) => w === v.value);
      return c === undefined ? decodeFailure({ kind: "UnknownEnumInteger", enumName: Preview.of(name), negative: v.value < 0n, actualBits: v.magnitudeBits }) : ok(c[0]);
    },
  );
}

// ------------------------------------------------------------------------------------------------ containers

/**
 * A codec referenced by name and resolved on first use, so rules may refer to each other in any order, recursively. An
 * explicit wider `T` is unchecked and acts as a cast (see {@link Codec}): let inference pick it.
 *
 * `codec` is called once, when the reference is first followed (checked then, as {@link leaf} checks its functions: a
 * revoked one resolves to a codec refusing everything), and what it gives is the reference's for good, so no later
 * change to what `codec` would give changes it. A call that throws (a constant not yet initialized) resolves nothing.
 */
export function defer<T>(codec: () => Codec<T>): Codec<T> {
  if (!isFunction(codec)) return refusing("schemaFunctions");
  // written once, by the first resolution that returns (whatever it returns, a JavaScript caller's `undefined` included,
  // which is then refused as not a codec): a reference's target is fixed from then on. A resolution that uses the
  // reference itself, before it returns, settles it first: the outer one then keeps that answer, never its own
  let resolved: Codec<unknown> | typeof UNRESOLVED = UNRESOLVED;
  const settle = (answer: Codec<unknown>): Codec<unknown> => {
    if (resolved === UNRESOLVED) resolved = answer;
    return resolved;
  };
  const resolve = (): Codec<unknown> => (resolved === UNRESOLVED ? settle(isRevokedProxy(codec) ? refusing("revokedFunction") : codec()) : resolved);
  return codecOf({ kind: "defer", resolve });
}

/** A reference not yet resolved: a symbol of this module's own, which no resolution returns. */
const UNRESOLVED: unique symbol = Symbol("dilf4s: an unresolved reference");

/**
 * A homogeneous array of `min` to `max` elements (`max` unbounded when `null`). An explicit wider `T` is unchecked and acts
 * as a cast (see {@link Codec}): let inference pick it. Bounds that are not numbers make a codec that refuses every
 * value, as for {@link intRange}.
 */
export function vector<T>(element: Codec<T>, min: number, max: number | null): Codec<readonly T[]> {
  if (!sizeBounds(min, max)) return refusing("schemaSizeBounds");
  return codecOf({ kind: "vector", element, min, max });
}

/**
 * A map with arbitrary text keys and values of one type (CDDL `{ * text => T }`), encoded and decoded in canonical key
 * order (`canonical-encoding.md` section 2): a caller's map is read whole, then its values taken in that order, whatever
 * order it gives them in. A map of more entries than the budget and allowance left could hold, at 2 an entry, is refused
 * by that count as its entries are read, as every SDK refuses it. An explicit wider `T` is unchecked and acts as a cast
 * (see {@link Codec}): let inference pick it.
 */
export function textMap<T>(value: Codec<T>): Codec<ReadonlyMap<string, T>> {
  return codecOf({ kind: "textMap", value });
}

/**
 * A decoded text-keyed map: its entries in canonical key order, found by binary search. Its keys are the encoder's, so
 * they are compared, never hashed (a `Map` would hash them: see keyset.ts).
 */
class TextMap<T> implements ReadonlyMap<string, T> {
  readonly #entries: readonly (readonly [string, Uint8Array, T])[];
  constructor(entries: readonly (readonly [string, Uint8Array, T])[]) {
    this.#entries = entries;
    Object.freeze(this);
  }
  get size(): number {
    return this.#entries.length;
  }
  get(key: string): T | undefined {
    return this.#entries[this.#find(key)]?.[2];
  }
  has(key: string): boolean {
    return this.#find(key) >= 0;
  }
  forEach(f: (value: T, key: string, map: ReadonlyMap<string, T>) => void, thisArg?: unknown): void {
    for (const [k, , v] of this.#entries) f.call(thisArg, v, k, this);
  }
  entries(): MapIterator<[string, T]> {
    return this.#entries.map(([k, , v]): [string, T] => [k, v]).values();
  }
  keys(): MapIterator<string> {
    return this.#entries.map(([k]) => k).values();
  }
  values(): MapIterator<T> {
    return this.#entries.map(([, , v]) => v).values();
  }
  [Symbol.iterator](): MapIterator<[string, T]> {
    return this.entries();
  }
  #find(key: string): number {
    return search(this.#entries, (e) => e[1], encodeUtf8(key), canonicalKeyOrder);
  }
}
Object.freeze(TextMap);
Object.freeze(TextMap.prototype);

// ------------------------------------------------------------------------------------------------ records and unions

/**
 * A field present in every value of its record, written as `key`. The type is the field's exactly, in both
 * directions (`of`, never set, makes it invariant), so a record's fields are checked against its type. `V` is the
 * codec's own type when inferred: an explicit wider `V` (`required<string>(key, literalText("x"))`) is accepted, as
 * `Codec`'s methods are bivariant, and works as a cast does.
 */
export interface RequiredField<V> {
  readonly key: string;
  readonly codec: Codec<V>;
  readonly optional: false;
  readonly of?: (v: V) => V;
}

/** A field that may be absent: `undefined` is left out when encoding, never written as null. */
export interface OptionalField<V> {
  readonly key: string;
  readonly codec: Codec<V>;
  readonly optional: true;
  readonly of?: (v: V) => V;
}

/**
 * A field of a record that every value has. Let inference pick `V`, the codec's own type, which {@link record} then
 * checks against the property's type exactly. An explicit wider `V` is unchecked and acts as a cast:
 * `required<string>(key, literalText("x"))` compiles, and the literal codec then refuses any other value when encoding.
 */
export function required<V>(key: string, codec: Codec<V>): RequiredField<V> {
  return Object.freeze({ key, codec, optional: false });
}

/** An optional field of a record. As with {@link required}, an explicit wider `V` is unchecked and acts as a cast. */
export function optional<V>(key: string, codec: Codec<V>): OptionalField<V> {
  return Object.freeze({ key, codec, optional: true });
}

/** Every property of `T`, each with the field that reads and writes it: an optional property has an optional field. */
export type RecordFields<T> = { readonly [K in keyof Required<T>]: undefined extends T[K] ? OptionalField<Exclude<T[K], undefined>> : RequiredField<T[K]> };

/**
 * A map with the keys of `fields` and no others, read and written in the order `fields` lists them (an object's own
 * keys keep their order unless they are array indices, which no generated field name is): when encoding, the first
 * field refused is the refusal, and no field after it is read; when decoding, unknown keys are refused first, then the
 * first field missing or refused, under its key.
 */
export function record<T>(fields: RecordFields<T>): Codec<T> {
  // a copy: the caller's object and fields are read once, here, so changing them later changes nothing
  const list = fieldList(fields);
  return list === undefined ? refusing("schemaFields") : codecOf({ kind: "record", fields: list, allowed: list.map((f) => f.key) });
}

/**
 * `x`'s own enumerable properties, in their order, copied as record fields (each read once: its key a string, its
 * `optional` a boolean), or `undefined` if `x` is not an object of such fields.
 */
function fieldList(x: unknown): readonly RecordField[] | undefined {
  if (typeof x !== "object" || x === null) return undefined;
  // guarded: the keys' trap may revoke the object before its descriptors are asked
  const props = ownKeysGuarded(x);
  if (props === REVOKED) return undefined;
  const out: RecordField[] = [];
  for (const prop of props) {
    // guarded: an earlier field's read (a getter, a Proxy's trap) may have revoked the object
    const f: unknown = readGuarded(x, prop);
    if (typeof f !== "object" || f === null || isRevokedProxy(f)) return undefined;
    const key: unknown = readGuarded(f, "key");
    const codec: unknown = readGuarded(f, "codec");
    const optional: unknown = readGuarded(f, "optional");
    if (!isString(key) || codec === REVOKED || typeof optional !== "boolean") return undefined;
    // the field's codec is the caller's, as given: the type says it is one
    out.push({ prop, key, codec: codec as Codec<unknown>, optional });
  }
  return out;
}

/**
 * The keys of a map that may be read as a record allowing `allowed`, which must hold all of them. `allowed` that is not
 * an array of strings (read by index, its length once) is a decode failure, before the map is read.
 */
export function fields(v: Value, allowed: readonly string[]): Result<MapValue, DecodeFailure> {
  if (!isValue(v)) return notAValue();
  const names = stringList(allowed);
  return names === undefined ? misuse("schemaNames") : fieldsOf(v, names);
}

/** {@link fields} of a value and names this package holds (a decode walk's, a schema's), unchecked. */
function fieldsOf(v: Value, allowed: readonly string[]): Result<MapValue, DecodeFailure> {
  if (v.kind !== "map") return expected("map", v);
  // the keys come in canonical order: the refusal counts the unknown ones and previews the first, never lists them
  const unknown = v.keys().filter((k) => !allowed.includes(k));
  const first = unknown[0];
  if (first !== undefined) return decodeFailure({ kind: "UnknownKeys", count: unknown.length, first: Preview.of(first) });
  return ok(v);
}

/**
 * `x` as an array of strings, copied: read by index, its length once and each item once (never through its iterator
 * or its own methods), or `undefined` if it is not an array of strings.
 */
function stringList(x: unknown): readonly string[] | undefined {
  const length: unknown = isReadableArray(x) ? (x as readonly unknown[]).length : undefined;
  if (!isArrayLength(length)) return undefined;
  const out: string[] = [];
  for (let i = 0; i < length; i++) {
    // guarded: an earlier item's read (a Proxy's trap) may have revoked the array; REVOKED is no string
    const s: unknown = readGuarded(x as readonly unknown[], i);
    if (typeof s !== "string") return undefined;
    out.push(s);
  }
  return out;
}

/** `x` as an array of `[required, allowed]` pairs of string arrays, copied as {@link stringList} copies, or `undefined`. */
function recordList(x: unknown): readonly (readonly [readonly string[], readonly string[]])[] | undefined {
  const length: unknown = isReadableArray(x) ? (x as readonly unknown[]).length : undefined;
  if (!isArrayLength(length)) return undefined;
  const out: (readonly [readonly string[], readonly string[]])[] = [];
  for (let i = 0; i < length; i++) {
    const pair: unknown = readGuarded(x as readonly unknown[], i);
    const required = isReadableArray(pair) ? stringList(readGuarded(pair, 0)) : undefined;
    const allowed = isReadableArray(pair) ? stringList(readGuarded(pair, 1)) : undefined;
    if (required === undefined || allowed === undefined) return undefined;
    out.push([required, allowed]);
  }
  return out;
}

/** A record alternative of a union, `codec`, told apart by its field names when encoding and its wire keys when decoding. */
export interface Alternative<A> {
  readonly codec: Codec<A>;
  readonly required: readonly string[];
  readonly allowed: readonly string[];
  readonly keys: readonly [readonly string[], readonly string[]];
}

/**
 * The alternative `codec`, with its required and allowed field names, then its required and allowed wire keys. An
 * explicit wider `A` is unchecked and acts as a cast (see {@link Codec}); {@link union} checks that `A` is one of its members.
 */
export function alternative<A>(codec: Codec<A>, names: readonly [readonly string[], readonly string[]], keys: readonly [readonly string[], readonly string[]]): Alternative<A> {
  // copies, frozen; names or keys that are not arrays of strings are left absent (past the types), for union to refuse
  const named = stringPair(names);
  const keyed = stringPair(keys);
  const absent = undefined as never;
  return Object.freeze({
    codec,
    required: named === undefined ? absent : Object.freeze(named[0]),
    allowed: named === undefined ? absent : Object.freeze(named[1]),
    keys: keyed === undefined ? absent : frozenPair(keyed),
  });
}

/** `x` as a `[required, allowed]` pair of copied string arrays, or `undefined`. */
function stringPair(x: unknown): readonly [readonly string[], readonly string[]] | undefined {
  if (!isReadableArray(x)) return undefined;
  const required = stringList(readGuarded(x, 0));
  const allowed = stringList(readGuarded(x, 1));
  return required === undefined || allowed === undefined ? undefined : [required, allowed];
}

/**
 * `x` as a copy of union alternatives, each read once and copied as {@link alternative} copies (whether or not it made
 * them), or `undefined` if `x` is not an array of alternatives with string arrays for names.
 */
function alternativeList(x: unknown): readonly Alternative<unknown>[] | undefined {
  const length: unknown = isReadableArray(x) ? (x as readonly unknown[]).length : undefined;
  if (!isArrayLength(length)) return undefined;
  const out: Alternative<unknown>[] = [];
  for (let i = 0; i < length; i++) {
    const a: unknown = readGuarded(x as readonly unknown[], i);
    if (typeof a !== "object" || a === null || isRevokedProxy(a)) return undefined;
    const codec: unknown = readGuarded(a, "codec");
    const required = stringList(readGuarded(a, "required"));
    const allowed = stringList(readGuarded(a, "allowed"));
    const keys = stringPair(readGuarded(a, "keys"));
    if (codec === REVOKED || required === undefined || allowed === undefined || keys === undefined) return undefined;
    // the alternative's codec is the caller's, as given: the type says it is one
    out.push({ codec: codec as Codec<unknown>, required, allowed, keys });
  }
  return out;
}

/**
 * A choice of record alternatives and text alternatives (`texts`). Encoding takes a text as a text alternative, and an
 * object as the first record alternative it fits ({@link hasFields}); decoding takes the alternative
 * {@link selectAlternative} picks. The generator only accepts unions where at most one alternative fits. `U` is the
 * union's type, given explicitly by the generated models; each alternative's codec must decode to a member of it.
 */
export function union<U>(name: string, alternatives: readonly Alternative<U>[], texts: readonly Extract<U, string>[]): Codec<U> {
  if (!isString(name)) return refusing("schemaName");
  // copies: the caller's arrays and alternatives are read once, here, so changing them later changes nothing
  const alts = alternativeList(alternatives);
  const own = stringList(texts);
  if (alts === undefined || own === undefined) return refusing("schemaNames");
  // read in UTF-16 order, once each: a getter may observe the order the fields are read in
  const names = alts.flatMap((a) => a.allowed);
  const known = names.filter((k, i) => names.indexOf(k) === i).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return codecOf({ kind: "union", name, alternatives: alts, known, keys: alts.map((a) => a.keys), texts: own });
}

/** For each kind of a family, the record codec of that kind's members: a codec for every kind, so none is left out. */
export type FamilyCases<F extends { readonly kind: string }> = { readonly [K in F["kind"]]: Codec<Extract<F, { readonly kind: K }>> };

/**
 * An error family (`shared/schemas/*-errors.cddl`): a map of its `"kind"` and that kind's fields, each kind's codec a
 * record that holds `kind` as its literal. Encoding reads a value's `kind` once and takes the case of that kind (none
 * fits: `TypeMismatch`); decoding checks, cheapest first, that the value is a map, that it has `"kind"`, that it is a
 * text, and that it is one of the kinds (each refusal under `kind` but the first two), then reads the value with that
 * kind's record, which refuses unknown keys, then each field. The cases are copied, in their order, when the family is
 * built: a caller's kind is compared with them, never used to look one up.
 */
export function family<F extends { readonly kind: string }>(name: string, cases: FamilyCases<F>): Codec<F> {
  if (!isString(name)) return refusing("schemaName");
  const list = caseList(cases);
  if (list === undefined) return refusing("schemaCases");
  // a family of no kinds is no schema's: it refuses every value, before reading it, as one of cases of the wrong type
  return list.length === 0 ? refusing("schemaCases") : codecOf({ kind: "family", name, cases: list });
}

/** `x`'s own enumerable properties, in their order, each read once as a kind and its codec, or `undefined`. */
function caseList(x: unknown): readonly (readonly [string, Codec<unknown>])[] | undefined {
  if (typeof x !== "object" || x === null) return undefined;
  // guarded: the keys' trap may revoke the object before its descriptors are asked
  const kinds = ownKeysGuarded(x);
  if (kinds === REVOKED) return undefined;
  const out: (readonly [string, Codec<unknown>])[] = [];
  for (const kind of kinds) {
    const codec: unknown = readGuarded(x, kind);
    if (codec === REVOKED || typeof codec !== "object" || codec === null) return undefined;
    // the kind's codec is the caller's, as given: the type says it is one
    out.push([kind, codec as Codec<unknown>]);
  }
  return out;
}

/**
 * Whether a record value `a` of a union has the fields of an alternative, by which of the union's field names
 * (`known`) it has a value for: every required field present and none outside the allowed ones. Fields are read as the
 * record encoder reads them, so getters count and unrelated properties do not.
 */
export function hasFields(a: object, required: readonly string[], allowed: readonly string[], known: readonly string[]): boolean {
  // the schema's names, as arrays of strings read by index: anything else fits nothing
  const [r, al, k] = [stringList(required), stringList(allowed), stringList(known)];
  return r !== undefined && al !== undefined && k !== undefined && hasFieldsOf(a, r, al, k);
}

/** {@link hasFields} with a schema this package holds, unchecked. */
function hasFieldsOf(a: object, required: readonly string[], allowed: readonly string[], known: readonly string[]): boolean {
  const x: unknown = a;
  if (((typeof x !== "object" || x === null) && typeof x !== "function") || isRevokedProxy(x)) return false;
  const present = known.filter((k) => readGuarded(a, k) !== undefined);
  // a record a getter revoked while its fields were read has no fields to fit
  return !isRevokedProxy(a) && required.every((k) => present.includes(k)) && present.every((k) => allowed.includes(k));
}

/**
 * The index of the alternative of a choice that `v` fits: the first record (given as its required and allowed wire
 * keys) that fits a map, then the text alternatives, numbered after the records. A map with records fitting none is
 * `NoMapAlternative`, a text with texts that is none `UnknownTextAlternative`; any other value (a map with no records, a
 * text with no texts) is `ExpectedType` with the kinds the choice takes: a map if it has records, a text if it has texts.
 */
export function selectAlternative(v: Value, records: readonly (readonly [readonly string[], readonly string[]])[], texts: readonly string[]): Result<number, DecodeFailure> {
  if (!isValue(v)) return notAValue();
  const alternatives = recordList(records);
  const names = stringList(texts);
  return alternatives === undefined || names === undefined ? misuse("schemaNames") : selectAlternativeOf(v, alternatives, names);
}

/** {@link selectAlternative} of a value and schema this package holds, unchecked. */
function selectAlternativeOf(v: Value, alternatives: readonly (readonly [readonly string[], readonly string[]])[], names: readonly string[]): Result<number, DecodeFailure> {
  // a choice of no alternatives at all is no schema's: refused before anything of the value is read
  if (alternatives.length === 0 && names.length === 0) return misuse("schemaNames");
  if (v.kind === "map" && alternatives.length > 0) {
    const keys = v.keys();
    const i = alternatives.findIndex(([required, allowed]) => required.every((k) => keys.includes(k)) && keys.every((k) => allowed.includes(k)));
    return i >= 0 ? ok(i) : decodeFailure({ kind: "NoMapAlternative", keys: keys.length });
  }
  if (v.kind === "text" && names.length > 0) {
    const i = names.indexOf(v.value);
    return i >= 0 ? ok(alternatives.length + i) : decodeFailure({ kind: "UnknownTextAlternative", actual: Preview.of(v.value) });
  }
  // the kinds the choice takes: a map when it has records, a text when it has texts, as every SDK names them
  const kinds: ValueKind[] = [...(alternatives.length > 0 ? (["map"] as const) : []), ...(names.length > 0 ? (["text"] as const) : [])];
  return expected(kinds, v);
}

/** The nesting limit was reached before encoding a container. */
export function depthExceeded(): Err<CanonicalError> {
  return err({ kind: "DepthExceeded", limit: MAX_DEPTH });
}

// ------------------------------------------------------------------------------------------------ the walks

/** A leaf, or a container: what references, unions and families stand for. */
type Reading = Exclude<CodecShape, { readonly kind: "defer" | "union" | "family" }>;

/** A reference, a union or a family. */
type Choosing = Extract<CodecShape, { readonly kind: "defer" | "union" | "family" }>;

/**
 * What `codec` stands for, for `value`: references and unions followed (`choose` takes one step, to a codec, or to an
 * outcome) until a leaf, a container, or a codec this module did not make (`foreign`, called through its methods). A
 * step back to a shape already passed reads nothing new and would never end, so it is refused as `circular`. Each step
 * reads only the value's kind and keys, so this is O(the schema's chain).
 */
function follow<V, D>(
  codec: Codec<unknown>,
  value: V,
  choose: (s: Choosing, v: V) => { readonly to: Codec<unknown> } | { readonly done: D },
  circular: D,
): { readonly reading: Reading } | { readonly foreign: Codec<unknown> } | { readonly done: D } {
  // by identity, in O(1) a step: the plans are the schema's, never caller data
  let passed: Set<CodecShape> | undefined;
  for (let c = codec; ; ) {
    const s = plans.get(c);
    if (s === undefined) return { foreign: c };
    if (s.kind !== "defer" && s.kind !== "union" && s.kind !== "family") return { reading: s };
    passed ??= new Set();
    if (passed.has(s)) return { done: circular };
    passed.add(s);
    const next = choose(s, value);
    if ("done" in next) return next;
    c = next.to;
  }
}

/**
 * `c.encode(value, depth)` for a codec this module did not make, its method read once; one that is not an object with
 * that method (a schema argument past the types, a revoked Proxy) is refused, never called.
 */
function encodeForeign(c: unknown, value: unknown, depth: number): Result<Value, CanonicalError | TooLarge> {
  const f: unknown = isObject(c) ? readGuarded(c, "encode") : undefined;
  // Reflect.apply, never the method's own (replaceable) `call`
  return isFunction(f) ? encodedBy(Reflect.apply(f as (v: unknown, d: number) => unknown, c, [value, depth])) : encodeMisuse("notACodec");
}

/** `c.decode(value)` for a codec this module did not make, as {@link encodeForeign} calls its `encode`. */
function decodeForeign(c: unknown, value: Value): Result<unknown, DecodeFailure> {
  const f: unknown = isObject(c) ? readGuarded(c, "decode") : undefined;
  return isFunction(f) ? decodedBy(Reflect.apply(f as (v: Value) => unknown, c, [value])) : misuse("notACodec");
}

/**
 * What a hand-made part (a {@link leaf}'s function, a codec made otherwise) gave from `encode`, as a result of this
 * module's own: an object (not a revoked Proxy) whose `ok`, read once, is `true` or `false`, then its `value` or
 * `error`, read once. A refusal must be a canonical refusal: its kind one of the family's and each of that kind's
 * fields of its type, read once into a frozen snapshot (a `TypeMismatch`'s reason a schema reason, never text), which
 * the walk passes on, the refusal as given kept beside it ({@link givenRefusal}), as a decode failure keeps its cause.
 * Anything else (`undefined`, a number, `{ ok: "yes" }`, an unknown kind, a field not of its type), which the walk
 * would throw on or pass on untyped, is a `TypeMismatch` of the misused codec (`notAResult`). O(1) but for the
 * refusal's copy; the value is checked where it is placed, as every part's is.
 */
function encodedBy(r: unknown): Result<Value, CanonicalError | TooLarge> {
  const read = readResult(r);
  if (read === undefined) return encodeMisuse("notAResult");
  if (read.ok) return read as Result<Value, CanonicalError>;
  // a typed encoder's refusal: canonical, or past a budget (one it was given passed on)
  const snapshot = snapshotEncodeRefusal(read.error);
  return snapshot === undefined ? encodeMisuse("notAResult") : err(snapshot);
}

/**
 * {@link encodedBy} for `decode`. A refusal must be a decode failure too, as the walk places it under the containers
 * open: its `reason` a decode reason and its `path` an array of previews, read as `describeFailure` reads one (the
 * length once, each segment once, by index; the reason as `readReason` reads it) into a copy, so what the walk reads is
 * what was checked. Anything else is a decode failure of its own, `Misuse` `notAResult`. A `Canonical` reason's cause as
 * the codec gave it is kept beside the snapshot, as the failure's `cause`: the cause this package retained when the
 * failure is one it built (a codec passing one on), else the reason's own, read once with it.
 */
function decodedBy(r: unknown): Result<unknown, DecodeFailure> {
  const read = readResult(r);
  if (read === undefined) return misuse("notAResult");
  if (read.ok) return read;
  const e = read.error;
  if (!isObject(e) || isRevokedProxy(e)) return misuse("notAResult");
  // guarded, as each segment's read: a getter run by an earlier read may have revoked what is read next
  const path: unknown = readGuarded(e, "path");
  const given = readReasonGiven(readGuarded(e, "reason"));
  const segments = readSegments(path);
  if (segments === undefined || given === undefined) return misuse("notAResult");
  if (given.reason.kind !== "Canonical") return err({ path: segments, reason: given.reason });
  // a failure this package built carries its retained cause forward, found by its identity; any other's is the reason's
  // cause as given, read once with it. No `cause` property of the failure is ever read.
  const kept = retainedCause(e);
  return err(withCause(segments, given.reason, kept === undefined ? given.cause : kept.cause));
}

/** `r`'s `ok`, then its `value` or `error`, each read once, in a fresh result; `undefined` when `r` is no result. */
function readResult(r: unknown): Result<unknown, unknown> | undefined {
  // a revoked Proxy is no object to read, and a getter the first read runs may revoke it before the second
  if (!isResult(r)) return undefined;
  const tag: unknown = readGuarded(r, "ok");
  if (tag !== true && tag !== false) return undefined;
  const x: unknown = readGuarded(r, tag ? "value" : "error");
  if (x === REVOKED) return undefined;
  return tag ? ok(x) : err(x);
}

const isObject = (x: unknown): x is object => (typeof x === "object" && x !== null) || typeof x === "function";

/** A part still to encode, at `depth`, or the outcome of the part just encoded. */
type EncodeStep =
  | { readonly codec: Codec<unknown>; readonly value: unknown; readonly depth: number; readonly done?: undefined }
  | { readonly done: Result<Value, CanonicalError | TooLarge> };

/**
 * A container being encoded: its parts, the depth of its parts, and what they encoded to. A vector's items are read by
 * index (`at`, the next one; its length read once, when it is opened), as `ArrayValue.of` reads them; a map's entries
 * from its own iterator, every one read when it is opened, as a `for...of` reads them, then taken by index (`at`, the
 * next one) in the canonical order of their encoded keys ({@link readEntries}); a record's fields by index (`at`, the
 * one being encoded).
 */
type Encoding =
  | { readonly kind: "vector"; readonly items: readonly unknown[]; readonly length: number; at: number; readonly element: Codec<unknown>; readonly depth: number; readonly out: Value[] }
  | { readonly kind: "textMap"; readonly entries: readonly MapEntry[]; at: number; key: string; readonly value: Codec<unknown>; readonly depth: number; readonly out: (readonly [string, Value])[] }
  | {
      readonly kind: "record";
      readonly fields: readonly RecordField[];
      readonly of: object;
      /** A family's case: the kind the family chose, written as the record's `kind` instead of reading it again. */
      readonly chosen: string | undefined;
      readonly depth: number;
      at: number;
      readonly out: (readonly [string, Value])[];
    };

/**
 * The encoder: one loop, an explicit stack of the containers open, and nothing recursive. No iterator is open while a
 * part is encoded: a map's is read to its end when the map is opened ({@link readEntries}), so a refusal, or caller code
 * (a getter, a hand-made codec) throwing, leaves none to close.
 */
function encodeWith(root: Codec<unknown>, value: unknown, depth: number, tally: Tally): Result<Value, CanonicalError | TooLarge> {
  const stack: Encoding[] = [];
  for (let step = openEncoding(root, value, depth, stack, tally); ; ) {
    if (step.done === undefined) {
      step = openEncoding(step.codec, step.value, step.depth, stack, tally);
      continue;
    }
    const top = stack.at(-1);
    if (!step.done.ok) return step.done;
    // a hand-made codec is caller code, and may give what is not a value: refused here, where its place is known, so
    // every part a container is built from is a value, and the containers are built without checking them again
    if (!isValue(step.done.value)) return encodeMisuse("encodedNotAValue");
    // a leaf leaves a null to its container: the root has none, so a null there is charged here
    if (top === undefined) return step.done.value.kind === "null" ? (charge(tally, 1n) ?? step.done) : step.done;
    step = nextEncoding(top, step.done.value, stack, tally);
  }
}

/** Starts encoding `value` with `codec`: a leaf's outcome, or a container now open and its first part. */
function openEncoding(codec: Codec<unknown>, value: unknown, depth: number, stack: Encoding[], tally: Tally): EncodeStep {
  // the kind a family chose for `value`, which its case's record writes from here, never reading the value's again
  let chosen: string | undefined;
  const followed = follow(
    codec,
    value,
    (s, v): { readonly to: Codec<unknown> } | { readonly done: Result<Value, CanonicalError | TooLarge> } => {
      if (s.kind === "defer") {
        // a reference's target is checked when it is followed: a misused one is refused before it reads the value
        const to = s.resolve();
        const m = misuseOf(to);
        return m === undefined ? { to } : { done: encodeMisuse(m) };
      }
      if (s.kind === "family") {
        // a family writes a map: at the limit it is refused as a record is, before any of the value is read
        if (depth >= MAX_DEPTH) return { done: depthExceeded() };
        // the kind read once, and the case chosen by it: its record writes this kind, never the value's again
        const kind: unknown = typeof v === "object" && v !== null && !isRevokedProxy(v) ? readGuarded(v, "kind") : undefined;
        const fit = s.cases.find(([k]) => k === kind);
        // a text kind that is none of the family's is refused as its decoder refuses it; anything else fits no case
        if (fit === undefined) return { done: refuse(isString(kind) ? { kind: "UnknownTextAlternative", actual: Preview.of(kind) } : { kind: "NoAlternative", choiceName: Preview.of(s.name) }) };
        chosen = fit[0];
        return { to: fit[1] };
      }
      if (typeof v === "string" && s.texts.length > 0) {
        // one of the union's own texts, which costs no more to measure than the codec does, charged before it is built
        if (!s.texts.includes(v)) return { done: oneOfText(v, s.texts) };
        const over = charge(tally, textWeight(v, tally.budget - tally.kept));
        return { done: over ?? TextValue.of(v) };
      }
      const fit = typeof v === "object" && v !== null ? s.alternatives.find((a) => hasFieldsOf(v, a.required, a.allowed, s.known)) : undefined;
      return fit === undefined ? { done: refuse({ kind: "NoAlternative", choiceName: Preview.of(s.name) }) } : { to: fit.codec };
    },
    encodeMisuse("circularCodec"),
  );
  if ("done" in followed) return followed;
  // a leaf's value, or a codec's made otherwise, is charged once it is built: the leaves that copy their value ask
  // their room first
  if ("foreign" in followed) return { done: charged(tally, encodeForeign(followed.foreign, value, depth)) };
  const s = followed.reading;
  switch (s.kind) {
    case "leaf":
      return { done: charged(tally, s.encode(value, depth, roomIn(tally))) };
    case "vector": {
      if (depth >= MAX_DEPTH) return { done: depthExceeded() };
      // read as ArrayValue.of reads one: the length once (a Proxy's need not be a number), then each item by index,
      // never through the array's iterator, so the size checked is the size written
      const length: unknown = isReadableArray(value) ? (value as readonly unknown[]).length : undefined;
      if (!isArrayLength(length)) return { done: notA("array") };
      if (length < s.min || (s.max !== null && length > s.max)) return { done: refuse({ kind: "ArrayLength", actual: BigInt(length), lower: s.min, ...upper(s.max) }) };
      // the array's own node; each element weighs at least 1, so an array longer than the budget left is refused before
      // any element is built
      const own = charge(tally, 1n);
      if (own !== undefined) return { done: own };
      if (!hasRoom(tally, BigInt(length))) return { done: err(tooLarge(appliedLimit(tally.budget))) };
      // one the ceiling holds by weight but no encoding within it can (its head, then a byte for each element at
      // least) is refused by the ceiling, before any element is encoded
      if (!arrayFits(length)) return { done: err(tooLarge(MAX_ENCODED_BYTES)) };
      return opened({ kind: "vector", items: value as readonly unknown[], length, at: 0, element: s.element, depth: depth + 1, out: [] }, stack, tally);
    }
    case "textMap": {
      if (depth >= MAX_DEPTH) return { done: depthExceeded() };
      // its iterator method is read once, by open (an `in` check first would run a Proxy's has trap and read it twice)
      if (typeof value !== "object" || value === null || isRevokedProxy(value)) return { done: notA("map") };
      // the map's own node, before its iterator is opened; each key is charged once its value is encoded
      const own = charge(tally, 1n);
      if (own !== undefined) return { done: own };
      const reader = open<unknown>(value);
      if (reader === undefined) return { done: notA("iterable") };
      // every entry, before any value is taken: the values are taken in the encoded keys' order, which only every key
      // decides (canonical-encoding.md section 2). Each entry weighs at least 2, a kept one against the budget (its
      // value and key) and a dropped one against the allowance (its key and null), so one entry past what both have
      // left at 2 an entry is refused as it is read, the count every SDK refuses as the map opens: no iterable, however
      // long, is read further
      const most = (tally.budget - tally.kept) / 2n + allowanceLeft(tally) / 2n;
      const entries = readEntries(reader, Number(most), tally.budget);
      if (!entries.ok) return { done: entries };
      return opened({ kind: "textMap", entries: entries.value, at: 0, key: "", value: s.value, depth: depth + 1, out: [] }, stack, tally);
    }
    case "record": {
      if (depth >= MAX_DEPTH) return { done: depthExceeded() };
      if (typeof value !== "object" || value === null || isRevokedProxy(value)) return { done: notA("record") };
      return opened({ kind: "record", fields: s.fields, of: value, chosen, depth: depth + 1, at: 0, out: [] }, stack, tally);
    }
  }
}

/** A container just opened: its first part, or its outcome when it has none. */
function opened(frame: Encoding, stack: Encoding[], tally: Tally): EncodeStep {
  stack.push(frame);
  return frame.kind === "record" ? nextField(frame, stack, tally) : nextPart(frame, stack);
}

/** Keeps the part just encoded, then gives the next one, or the container's outcome. */
function nextEncoding(top: Encoding, v: Value, stack: Encoding[], tally: Tally): EncodeStep {
  switch (top.kind) {
    case "vector": {
      // a null, which a leaf leaves to its container, is kept here
      const kept = v.kind === "null" ? charge(tally, 1n) : undefined;
      if (kept !== undefined) return { done: kept };
      top.out.push(v);
      break;
    }
    case "textMap": {
      // its key, kept with its value or dropped with a null
      const counted = v.kind === "null" ? drop(tally, textWeight(top.key, allowanceLeft(tally) - 1n) + 1n) : charge(tally, textWeight(top.key, tally.budget - tally.kept));
      if (counted !== undefined) return { done: counted };
      top.out.push([top.key, v]);
      break;
    }
    case "record":
      top.out.push([top.fields[top.at]?.key ?? "", v]);
      top.at++;
      return nextField(top, stack, tally);
  }
  return nextPart(top, stack);
}

/** The next element of an open vector, read by index, or the next entry of an open map, in its entries' order. */
function nextPart(top: Encoding & { readonly kind: "vector" | "textMap" }, stack: Encoding[]): EncodeStep {
  if (top.kind === "vector") {
    if (top.at >= top.length) {
      stack.pop();
      return { done: arrayOfValues(top.out) };
    }
    // guarded: encoding an earlier element (a getter, a Proxy's trap) may have revoked the array
    const value: unknown = readGuarded(top.items, top.at++);
    return value === REVOKED ? { done: notA("array") } : { codec: top.element, value, depth: top.depth };
  }
  const entry = top.entries[top.at++];
  if (entry === undefined) {
    stack.pop();
    return { done: mapOfValues(top.out) };
  }
  top.key = entry.key;
  return { codec: top.value, value: entry.value, depth: top.depth };
}

/** A map's entry as read, its key's length as encoded measured once: its UTF-8 length, an unpaired surrogate three bytes. */
interface MapEntry {
  readonly key: string;
  readonly value: unknown;
  readonly length: number;
}

/** The canonical order of encoded keys: the shorter UTF-8 first, then code-point order, an unpaired surrogate its own code point. */
const encodedKeyOrder = (a: MapEntry, b: MapEntry): number => a.length - b.length || compareCodePoints(a.key, b.key);

/**
 * Every entry of a map's iterator, read as `for...of` reads them, in the canonical order of their encoded keys
 * (`canonical-encoding.md` section 2): each result's `done` (any truthy one ends it), then its `value`, an entry read
 * by index, never destructured, its key then its value. Then each key is measured once and the entries sorted, a
 * stable sort, so a key given twice (by an iterable that is no `Map`) keeps the order it was read in, and its
 * `DuplicateKey` stays the map's own, once its values are encoded. An entry that is not an array, which destructuring
 * throws a `TypeError` for, or a key that is not text, is refused and the iterator closed, as that `TypeError` would
 * close it; a result that is no object, which `for...of` throws a `TypeError` for without closing the iterator, is
 * refused and the iterator left open. An entry past the `most` the map could encode is refused, `TooLarge` with the
 * `budget` as applied, before its key and value are read (its result's `value` is read, as `for...of` reads it before
 * the loop's body), and the iterator closed, as leaving `for...of` early closes it. Caller code that throws as an entry
 * is read propagates, the iterator closed first; one that throws from `next()` or a result's getters propagates with
 * it open, as `for...of` leaves it.
 *
 * Unlike `for...of`, a `return` that throws as the iterator is closed for a caller's error replaces that error, where
 * `for...of` keeps the first and drops the rest. Keeping the first would need a catch clause, which this SDK does not
 * use.
 */
function readEntries(reader: Reader<unknown>, most: number, budget: bigint): Result<readonly MapEntry[], CanonicalError | TooLarge> {
  const read: MapEntry[] = [];
  // set while an entry is read, the one time for...of closes the iterator for a throw, and as the map is left early
  let reading = false;
  try {
    for (;;) {
      const r = readStep(reader.next());
      if (r === undefined) return notA("iteratorResult");
      if (r.done) break;
      if (read.length >= most) {
        reading = true;
        return err(tooLarge(appliedLimit(budget)));
      }
      const pair: unknown = r.value;
      reading = true;
      if (!isReadableArray(pair)) return notA("mapEntry");
      // guarded: the key's read (a Proxy's trap) may have revoked the entry
      const key: unknown = readGuarded(pair, 0);
      const value: unknown = readGuarded(pair, 1);
      if (!isString(key)) return notA("text");
      if (value === REVOKED) return notA("mapEntry");
      reading = false;
      read.push({ key, value, length: utf8LengthOf(key) });
    }
  } finally {
    if (reading) closeIterator(reader);
  }
  return ok(read.sort(encodedKeyOrder));
}

/** The next field of an open record with a value (an absent optional field is left out), or the record's map. */
function nextField(top: Encoding & { readonly kind: "record" }, stack: Encoding[], tally: Tally): EncodeStep {
  for (let f = top.fields[top.at]; f !== undefined; f = top.fields[++top.at]) {
    // a family's case writes the kind the family chose, read once there; guarded: an earlier field's read (a getter,
    // a Proxy's trap) may have revoked the record
    const x: unknown = top.chosen !== undefined && f.prop === "kind" ? top.chosen : readGuarded(top.of, f.prop);
    if (x === REVOKED) return { done: notA("record") };
    if (x !== undefined || !f.optional) return { codec: f.codec, value: x, depth: top.depth };
  }
  stack.pop();
  // its own node and the keys it keeps, once its fields are built; a null field dropped with its key, charged apart
  let own = 1n;
  let dropped = 0n;
  for (const [key, v] of top.out) {
    const w = sizedWeight(utf8LengthOf(key));
    if (v.kind === "null") dropped += w + 1n;
    else own += w;
  }
  const counted = charge(tally, own) ?? (dropped > 0n ? drop(tally, dropped) : undefined);
  return { done: counted ?? mapOfValues(top.out) };
}

/** A part still to decode, or the outcome of the part just decoded. */
type DecodeStep = { readonly codec: Codec<unknown>; readonly value: Value; readonly done?: undefined } | { readonly done: Result<unknown, DecodeFailure> };

/** A container being decoded: its parts, the one being decoded (`at`), and what they decoded to. */
type Decoding =
  | { readonly kind: "vector"; readonly items: readonly Value[]; readonly element: Codec<unknown>; at: number; readonly out: unknown[] }
  | { readonly kind: "textMap"; readonly entries: readonly Entry[]; readonly value: Codec<unknown>; at: number; readonly out: (readonly [string, Uint8Array, unknown])[] }
  | { readonly kind: "record"; readonly fields: readonly RecordField[]; readonly map: MapValue; at: number; readonly out: (readonly [string, unknown])[] };

/** The decoder: one loop, an explicit stack of the containers open, and nothing recursive. */
function decodeWith(root: Codec<unknown>, value: Value): Result<unknown, DecodeFailure> {
  const stack: Decoding[] = [];
  for (let step = openDecoding(root, value, stack); ; ) {
    if (step.done === undefined) {
      step = openDecoding(step.codec, step.value, stack);
      continue;
    }
    const top = stack.at(-1);
    if (top === undefined) return step.done;
    // a refusal is placed under the parts open, outermost first: its path is built once
    if (!step.done.ok) return err(placed(step.done.error, [...stack.map(segment), ...step.done.error.path]));
    step = nextDecoding(top, step.done.value, stack);
  }
}

/** Where the part being decoded sits in its container: an index, or a key. */
function segment(d: Decoding): PathSegment {
  switch (d.kind) {
    case "vector":
      return indexSegment(d.at);
    case "textMap":
      return keySegment(d.entries[d.at]?.key ?? "");
    case "record":
      return keySegment(d.fields[d.at]?.key ?? "");
  }
}

/** Starts decoding `value` with `codec`: a leaf's outcome, or a container now open and its first part. */
function openDecoding(codec: Codec<unknown>, value: Value, stack: Decoding[]): DecodeStep {
  const followed = follow(
    codec,
    value,
    (s, v): { readonly to: Codec<unknown> } | { readonly done: Result<unknown, DecodeFailure> } => {
      if (s.kind === "defer") {
        const to = s.resolve();
        const m = misuseOf(to);
        return m === undefined ? { to } : { done: misuse(m) };
      }
      if (s.kind === "family") return familyCase(s, v);
      const i = selectAlternativeOf(v, s.keys, s.texts);
      if (!i.ok) return { done: i };
      const alt = s.alternatives[i.value];
      return alt === undefined ? { done: ok(s.texts[i.value - s.alternatives.length]) } : { to: alt.codec };
    },
    misuse("circularCodec"),
  );
  if ("done" in followed) return followed;
  if ("foreign" in followed) return { done: decodeForeign(followed.foreign, value) };
  const s = followed.reading;
  switch (s.kind) {
    case "leaf":
      return { done: s.decode(value) };
    case "vector": {
      if (value.kind !== "array") return { done: expected("array", value) };
      const n = value.items.length;
      if (n < s.min || (s.max !== null && n > s.max)) return { done: decodeFailure({ kind: "ArrayLength", actual: n, lower: s.min, ...upper(s.max) }) };
      const frame: Decoding & { readonly kind: "vector" } = { kind: "vector", items: value.items, element: s.element, at: 0, out: [] };
      stack.push(frame);
      return nextItem(frame, stack);
    }
    case "textMap": {
      if (value.kind !== "map") return { done: expected("map", value) };
      const frame: Decoding & { readonly kind: "textMap" } = { kind: "textMap", entries: entriesView(value), value: s.value, at: 0, out: [] };
      stack.push(frame);
      return nextItem(frame, stack);
    }
    case "record": {
      const m = fieldsOf(value, s.allowed);
      if (!m.ok) return { done: m };
      const frame: Decoding & { readonly kind: "record" } = { kind: "record", fields: s.fields, map: m.value, at: 0, out: [] };
      stack.push(frame);
      return nextMember(frame, stack);
    }
  }
}

/**
 * The case of family `s` that `v` is, by its `"kind"`, checked cheapest first: a map, the key present, a text, one of the
 * kinds. The refusals of the kind's own value are under `kind`.
 */
function familyCase(s: CodecShape & { readonly kind: "family" }, v: Value): { readonly to: Codec<unknown> } | { readonly done: Result<unknown, DecodeFailure> } {
  if (v.kind !== "map") return { done: expected("map", v) };
  const k = v.get("kind");
  if (k === undefined) return { done: decodeFailure({ kind: "MissingKey", key: Preview.of("kind") }) };
  if (k.kind !== "text") return { done: err(failure({ kind: "ExpectedType", expected: ["text"], actual: k.kind }, [keySegment("kind")])) };
  const fit = s.cases.find(([kind]) => kind === k.value);
  return fit === undefined ? { done: err(failure({ kind: "UnknownTextAlternative", actual: Preview.of(k.value) }, [keySegment("kind")])) } : { to: fit[1] };
}

/** Keeps the part just decoded, then gives the next one, or the container's outcome. */
function nextDecoding(top: Decoding, v: unknown, stack: Decoding[]): DecodeStep {
  switch (top.kind) {
    case "vector":
      top.out.push(v);
      break;
    case "textMap": {
      const e = top.entries[top.at];
      if (e !== undefined) top.out.push([e.key, e.utf8, v]);
      break;
    }
    case "record":
      top.out.push([top.fields[top.at]?.prop ?? "", v]);
      top.at++;
      return nextMember(top, stack);
  }
  top.at++;
  return nextItem(top, stack);
}

/** The next element or entry of an open vector or map, or its outcome. */
function nextItem(top: Decoding & { readonly kind: "vector" | "textMap" }, stack: Decoding[]): DecodeStep {
  if (top.kind === "vector") {
    const item = top.items[top.at];
    if (item !== undefined) return { codec: top.element, value: item };
    stack.pop();
    return { done: ok(top.out) };
  }
  const e = top.entries[top.at];
  if (e !== undefined) return { codec: top.value, value: e.value };
  stack.pop();
  return { done: ok(new TextMap(top.out)) };
}

/**
 * The next field of an open record that is present, or its outcome: an absent optional field is read as `undefined`,
 * a missing required one is refused (at the record, under no key of its own), and the last gives the record.
 */
function nextMember(top: Decoding & { readonly kind: "record" }, stack: Decoding[]): DecodeStep {
  for (let f = top.fields[top.at]; f !== undefined; f = top.fields[++top.at]) {
    const x = top.map.get(f.key);
    if (x !== undefined) return { codec: f.codec, value: x };
    if (!f.optional) {
      stack.pop();
      return { done: decodeFailure({ kind: "MissingKey", key: Preview.of(f.key) }) };
    }
    top.out.push([f.prop, undefined]);
  }
  stack.pop();
  // fromEntries defines each property as data, so no field name (not even `__proto__`) reaches the prototype
  return { done: ok(Object.fromEntries(top.out)) };
}
