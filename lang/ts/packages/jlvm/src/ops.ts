/**
 * Operations on already-evaluated values (`PureOps.scala`, `lang/rust/jlvm/src/ops.rs`). Typing is strict: a value of
 * the wrong kind is a `Type` error, never coerced; the one exception is metakit's handling of an absent value (null)
 * in `in`, `intersect`, `startsWith`, `endsWith`, `keys`, `values`, `entries`, `cat` and `join`.
 *
 * Each operation checks its arguments in the reference's order (its `tupled`/`traverse` are fail-fast, left to
 * right), so the first error is the same. {@link STRICT} has exactly one handler per strict operation: its type is a
 * record over every {@link StrictOp}, so a missing or extra one does not compile.
 */
import { cbor, IntValue, json, MapValue, models, type HashAlgorithm, type Value } from "@kd5ujc/dilf4s-core";
import { bitLengthOf, codePointKeys, codePointValues, digestOf, toHexOf, utf8LengthOf } from "@kd5ujc/dilf4s-core/internal";

import { arithmetic, arity, atLeast, between as range, canonicalLimit, domain, exactly, expectedKind, KINDS, limit, typeError, type Expected, type JlvmError } from "./error.js";
import type { StrictOp } from "./op.js";
import * as ratio from "./ratio.js";
import {
  array,
  asciiCase,
  bad,
  bool,
  bounded,
  bytes,
  codePointOffset,
  compareNumbers,
  codePoints,
  comparable,
  compare,
  containsBytes,
  containsText,
  count,
  dedupBounded,
  distinct,
  equal,
  FALSE,
  good,
  hexBytes,
  integer,
  isNumber,
  kindName,
  mapResult,
  MAX_NUMBER_BITS,
  MAX_RESULT_WEIGHT,
  NULL,
  num,
  numeric,
  overWeight,
  parts,
  subset,
  text,
  tooLarge,
  trim,
  truthy,
  type Num,
  type Out,
} from "./values.js";

/** The largest exponent magnitude `pow` accepts. */
export const MAX_EXPONENT = models.limits.JLVM_MAX_EXPONENT;

/** The largest `int_to_bytes` width. */
export const MAX_INT_BYTES = models.limits.JLVM_MAX_INT_BYTES;

/** A strict operation's handler: its evaluated arguments. */
export type Handler = (args: readonly Value[]) => Out;

// ---- argument shapes

function unary(op: StrictOp, args: readonly Value[], f: (a: Value) => Out): Out {
  const [a] = args;
  return args.length === 1 && a !== undefined ? f(a) : bad(arity(op, exactly(1), args.length));
}

function binary(op: StrictOp, args: readonly Value[], f: (a: Value, b: Value) => Out): Out {
  const [a, b] = args;
  return args.length === 2 && a !== undefined && b !== undefined ? f(a, b) : bad(arity(op, exactly(2), args.length));
}

const numUnary = (op: StrictOp, args: readonly Value[], f: (x: Num) => Out<Num>): Out =>
  unary(op, args, (v) => {
    const x = numeric(op, v);
    if (!x.ok) return x;
    const r = f(x.value);
    return r.ok ? num(op, r.value) : r;
  });

const numBinary = (op: StrictOp, args: readonly Value[], f: (x: Num, y: Num) => Out<Num>): Out =>
  binary(op, args, (a, b) => {
    const x = numeric(op, a);
    if (!x.ok) return x;
    const y = numeric(op, b);
    if (!y.ok) return y;
    const r = f(x.value, y.value);
    return r.ok ? num(op, r.value) : r;
  });

const integerOf = (op: StrictOp, n: bigint): Out<Num> => {
  const r = IntValue.of(n);
  return r.ok ? good(r.value) : bad(canonicalLimit(op, r.error));
};

const expected = (op: StrictOp, what: Expected, v: Value): Out<never> => bad(expectedKind(op, what, v));

function str(op: StrictOp, v: Value): Out<string> {
  return v.kind === "text" ? good(v.value) : expected(op, KINDS.text, v);
}

function arr(op: StrictOp, v: Value): Out<readonly Value[]> {
  return v.kind === "array" ? good(v.items) : expected(op, KINDS.array, v);
}

function obj(op: StrictOp, v: Value): Out<MapValue> {
  return v.kind === "map" ? good(v) : expected(op, KINDS.map, v);
}

function textKey(op: StrictOp, v: Value): Out<string> {
  return v.kind === "text" ? good(v.value) : expected(op, KINDS.text, v);
}

function rawBytes(op: StrictOp, v: Value): Out<Uint8Array> {
  return v.kind === "bytes" ? good(v.bytes) : expected(op, KINDS.bytes, v);
}

/** An integer index; any integer, since every use clamps it to a collection's size. */
function index(op: StrictOp, v: Value): Out<bigint> {
  return v.kind === "int" ? good(v.value) : expected(op, KINDS.int, v);
}

/**
 * The array of `vs` with arrays' elements spread and other values appended, in order: its weight is found from the
 * arguments' cached weights first, so one past the bound is a `Limit` before any element is copied (a spread of
 * shared arrays could otherwise ask for more elements than memory holds).
 */
function spreading(op: StrictOp, vs: readonly Value[]): Out {
  const weight = vs.reduce((w, v) => w + (v.kind === "array" ? v.weight - 1n : v.weight), 1n);
  return weight > MAX_RESULT_WEIGHT ? bad(overWeight(op)) : array(op, spreadAll(vs));
}

/** Arrays' elements spread, and other values appended, in order. */
function spreadAll(vs: readonly Value[]): Value[] {
  const out: Value[] = [];
  for (const v of vs) {
    if (v.kind === "array") for (const x of v.items) out.push(x);
    else out.push(v);
  }
  return out;
}

/** JavaScript `slice` bounds: a negative index counts from the end; the result is clamped to `[0, n]`. */
function bound(i: bigint, n: number): number {
  const len = BigInt(n);
  const at = i < 0n ? (len + i < 0n ? 0n : len + i) : i < len ? i : len;
  return Number(at);
}

// ---- comparison and arithmetic

/** `<` and `<=` also take three arguments, meaning "between". */
function ordering(op: StrictOp, args: readonly Value[], holds: (c: number) => boolean, between: boolean): Out {
  const [a, b, c] = args;
  if (args.length === 2 && a !== undefined && b !== undefined) {
    const x = compare(op, a, b);
    return x.ok ? good(bool(holds(x.value))) : x;
  }
  if (between && args.length === 3 && a !== undefined && b !== undefined && c !== undefined) {
    // cheap checks first: both pairs' kinds and widths before either comparison
    const refused = comparable(op, a, b) ?? comparable(op, b, c);
    if (refused !== undefined) return bad(refused);
    const x = compare(op, a, b);
    if (!x.ok) return x;
    const y = compare(op, b, c);
    return y.ok ? good(bool(holds(x.value) && holds(y.value))) : y;
  }
  return bad(arity(op, between ? range(2, 3) : exactly(2), args.length));
}

/** Every argument as a number within the bound, in order. */
export function operands(op: StrictOp, args: readonly Value[]): Out<readonly Num[]> {
  const out: Num[] = [];
  for (const v of args) {
    const x = numeric(op, v);
    if (!x.ok) return x;
    out.push(x.value);
  }
  return good(out);
}

/**
 * `min` or `max`: the argument `keep` chooses, returned as it is. It is already a canonical number, so it is not
 * rebuilt (which would reduce a rational again, through a gcd).
 */
function fold(op: StrictOp, args: readonly Value[], keep: (c: number) => boolean): Out {
  const rs = operands(op, args);
  if (!rs.ok) return rs;
  const [first, ...rest] = rs.value;
  if (first === undefined) return bad(arity(op, atLeast(1), 0));
  return good(rest.reduce((a, b) => (keep(compareNumbers(a, b)) ? a : b), first));
}

/** `+` or `*` of no operands. */
export function identity(op: "+" | "*"): Out<Num> {
  return integerOf(op, op === "*" ? 1n : 0n);
}

/** One step of `+` or `*`: every intermediate is checked, so a fold never builds a number past the bound. */
export function combine(op: "+" | "*", acc: Num, x: Num): Out<Num> {
  const r = op === "*" ? ratio.multiply(op, acc, x) : ratio.add(op, acc, x);
  return r.ok ? num(op, r.value) : r;
}

/** `+` and `*` uncharged, from their identities (the machine folds them in charged steps instead). */
function total(op: "+" | "*", args: readonly Value[]): Out {
  const rs = operands(op, args);
  if (!rs.ok) return rs;
  let acc = identity(op);
  for (const x of rs.value) {
    if (!acc.ok) return acc;
    acc = combine(op, acc.value, x);
  }
  return acc;
}

function subtract(op: StrictOp, args: readonly Value[]): Out {
  const rs = operands(op, args);
  if (!rs.ok) return rs;
  const [a, b] = rs.value;
  const r = rs.value.length === 1 && a !== undefined ? ratio.negate(op, a) : rs.value.length === 2 && a !== undefined && b !== undefined ? ratio.subtract(op, a, b) : undefined;
  if (r === undefined) return bad(arity(op, range(1, 2), rs.value.length));
  return r.ok ? num(op, r.value) : r;
}

/** An integer exponent in `-999..999`; the result's size is checked before it is computed. */
function power(op: StrictOp, base: Num, exponent: Num): Out<Num> {
  const e = exponent.kind === "int" && exponent.value >= -BigInt(MAX_EXPONENT) && exponent.value <= BigInt(MAX_EXPONENT) ? Number(exponent.value) : undefined;
  if (e === undefined) return bad(arithmetic(op, { kind: "ExponentRange", limit: MAX_EXPONENT }));
  const [n, d] = parts(base);
  const bits = Math.max(bitLengthOf(n), bitLengthOf(d)) * Math.abs(e);
  if (bits > MAX_NUMBER_BITS) return bad(limit({ kind: "NumberBits", op, max: MAX_NUMBER_BITS }));
  return ratio.power(op, base, e);
}

// ---- text

/**
 * A piece's kind and, when it is a number, its bound: checked for every piece of `cat` or `join` before any is rendered
 * (cheap checks first, conformance.md section 5), so a later piece's kind or size is refused before an earlier number's
 * decimal is written.
 */
function renderable(op: "cat" | "join", v: Value): JlvmError | undefined {
  switch (v.kind) {
    case "text":
    case "null":
    case "bool":
      return undefined;
    case "int": {
      const i = integer(op, v);
      return i.ok ? undefined : i.error;
    }
    case "rational": {
      const r = numeric(op, v);
      return r.ok ? undefined : r.error;
    }
    case "bytes":
    case "array":
    case "map":
      return typeError(op, { kind: "TextRendering", actual: v.kind });
  }
}

/** Every piece of `cat` or `join` {@link renderable}, then each rendered. */
function pieces(op: "cat" | "join", vs: readonly Value[]): Out<string[]> {
  for (const v of vs) {
    const refused = renderable(op, v);
    if (refused !== undefined) return bad(refused);
  }
  const out: string[] = [];
  for (const v of vs) {
    const p = piece(op, v);
    if (!p.ok) return p;
    out.push(p.value);
  }
  return good(out);
}

/** A piece of `cat` or `join`: a string, a number (exact decimal, paid for by the rendering charge) or a boolean; null is empty. */
function piece(op: "cat" | "join", v: Value): Out<string> {
  switch (v.kind) {
    case "text":
      return good(v.value);
    case "null":
      return good("");
    case "bool":
      return good(v.value ? "true" : "false");
    case "int": {
      const i = integer(op, v);
      return i.ok ? good(i.value.value.toString()) : i;
    }
    case "rational": {
      const r = numeric(op, v);
      if (!r.ok) return r;
      // the exact decimal text, when it terminates (and is within JSON's bounds, which a JLVM number always is)
      const s = json.decimal(v);
      return s.ok
        ? s
        : bad(
            arithmetic(op, {
              kind: "NonTerminatingDecimal",
              // by sign and magnitude's bit length (conformance.md section 8), each cached; the denominator is positive
              negative: v.numerator < 0n,
              numeratorBits: v.numeratorMagnitudeBits,
              denominatorBits: v.denominatorBitLength,
              cause: s.error,
            }),
          );
    }
    case "bytes":
    case "array":
    case "map":
      return bad(typeError(op, { kind: "TextRendering", actual: v.kind }));
  }
}

/** The weight of the text `pieces` make with `separators` more bytes. */
const projected = (pieces: readonly string[], separators: number): bigint => pieces.reduce((n, p) => n + BigInt(utf8LengthOf(p)), 1n) + BigInt(separators);

/** A text result's weight, checked before the text is built. */
function fitting(op: "cat" | "join", weight: bigint): JlvmError | undefined {
  return weight <= MAX_RESULT_WEIGHT ? undefined : overWeight(op);
}

const allOf = (args: readonly Value[], kind: Value["kind"]): boolean => args.length > 0 && args.every((v) => v.kind === kind);

/** The values `cat` or `join` renders as decimal text: their numbers, priced before rendering. */
export function rendered(op: "cat" | "join", args: readonly Value[]): readonly Value[] {
  if (op === "cat") return allOf(args, "array") || allOf(args, "bytes") ? [] : args.filter(isNumber);
  const [a] = args;
  return args.length === 2 && a?.kind === "array" ? a.items.filter(isNumber) : [];
}

/** Concatenates text; when every argument is an array, or every one is bytes, concatenates those instead. */
export function cat(args: readonly Value[]): Out {
  const op = "cat";
  if (allOf(args, "array")) return spreading(op, args);
  if (allOf(args, "bytes")) {
    // the size charge paid for every byte; the weight is checked before the copy
    const length = args.reduce((n, v) => n + (v.kind === "bytes" ? v.length : 0), 0);
    if (BigInt(length) + 1n > MAX_RESULT_WEIGHT) return bad(overWeight(op));
    const out = new Uint8Array(length);
    let at = 0;
    for (const v of args) {
      if (v.kind !== "bytes") continue;
      out.set(v.bytes, at);
      at += v.length;
    }
    return bytes(op, out);
  }
  const ps = pieces(op, args);
  if (!ps.ok) return ps;
  const over = fitting(op, projected(ps.value, 0));
  return over === undefined ? text(op, ps.value.join("")) : bad(over);
}

/** `[text, start]` or `[text, start, length]`, counted in code points; a negative length drops from the end. */
function substr(args: readonly Value[]): Out {
  const op = "substr";
  const [s, start, len] = args;
  if (args.length < 2 || args.length > 3 || s === undefined || start === undefined) return bad(arity(op, range(2, 3), args.length));
  const t = str(op, s);
  if (!t.ok) return t;
  const i = index(op, start);
  if (!i.ok) return i;
  const l = len === undefined ? undefined : index(op, len);
  if (l !== undefined && !l.ok) return l;
  const n = codePoints(t.value);
  const from = bound(i.value, n);
  const to = l === undefined ? n : l.value < 0n ? bound(l.value, n) : from + Number(l.value < BigInt(n - from) ? l.value : BigInt(n - from));
  const taken = Math.max(to, from) - from;
  const a = codePointOffset(t.value, from);
  return text(op, t.value.slice(a, codePointOffset(t.value, from + taken)));
}

/** Null on either side means "not present" and gives `false`. */
function affix(op: "startsWith" | "endsWith", args: readonly Value[]): Out {
  const [s, p] = args;
  if (args.length !== 2 || s === undefined || p === undefined) return bad(arity(op, exactly(2), args.length));
  if (s.kind === "null" || (s.kind === "text" && p.kind === "null")) return good(FALSE);
  const a = str(op, s);
  if (!a.ok) return a;
  const b = str(op, p);
  if (!b.ok) return b;
  return good(bool(op === "startsWith" ? a.value.startsWith(b.value) : a.value.endsWith(b.value)));
}

/** A `join` whose pieces are rendered and whose result fits: what remains is to pay for the separators and build it. */
export interface Joining {
  readonly pieces: readonly string[];
  readonly separator: string;
}

/** The separator bytes the result will copy. */
export function separatorBytes(j: Joining): number {
  const n = j.pieces.length;
  return n === 0 ? 0 : Math.min(utf8LengthOf(j.separator) * (n - 1), Number.MAX_SAFE_INTEGER);
}

/** Validates and renders a `join`'s pieces, and rejects a result past the weight bound, without building it. */
export function joining(args: readonly Value[]): Out<Joining> {
  const op = "join";
  const [a, sep] = args;
  if (args.length !== 2 || a === undefined || sep === undefined) return bad(arity(op, exactly(2), args.length));
  const vs = arr(op, a);
  if (!vs.ok) return vs;
  const separator = str(op, sep);
  if (!separator.ok) return separator;
  const ps = pieces(op, vs.value);
  if (!ps.ok) return ps;
  const j = { pieces: ps.value, separator: separator.value };
  const over = fitting(op, projected(ps.value, separatorBytes(j)));
  return over === undefined ? good(j) : bad(over);
}

/** Builds a checked `join`. */
export function joined(j: Joining): Out {
  return text("join", j.pieces.join(j.separator));
}

function split(args: readonly Value[]): Out {
  const op = "split";
  return binary(op, args, (a, b) => {
    const t = str(op, a);
    if (!t.ok) return t;
    const s = str(op, b);
    if (!s.ok) return s;
    if (s.value.length === 0) return bad(domain(op, { kind: "EmptySeparator" }));
    const pieces: Value[] = [];
    for (const p of t.value.split(s.value)) {
      const x = text(op, p);
      if (!x.ok) return x;
      pieces.push(x.value);
    }
    return array(op, pieces);
  });
}

/** Code points of a string, elements of an array, bytes of a byte string, entries of an object. */
function length(v: Value): Out {
  const op = "length";
  switch (v.kind) {
    case "text":
      return count(op, codePoints(v.value));
    case "array":
      return count(op, v.length);
    case "bytes":
      return count(op, v.length);
    case "map":
      return count(op, v.size);
    case "null":
    case "bool":
    case "int":
    case "rational":
      return bad(typeError(op, { kind: "Length", actual: v.kind }));
  }
}

// ---- collections

/**
 * Objects merge left to right (last wins); otherwise arrays are concatenated and other values appended. Merging maps
 * sets each entry of the later maps over the first, one O(log n) update each (as gas charges them: levels times the
 * entries merged in), sharing the rest of the first map, however large: never a pass over all of its entries.
 */
function merge(args: readonly Value[]): Out {
  const op = "merge";
  const maps = args.filter((v): v is MapValue => v.kind === "map");
  if (maps.length !== args.length) return spreading(op, args);
  const [first, ...rest] = maps;
  if (first === undefined) return good(MapValue.empty);
  if (rest.length === 0) return bounded(op, first);
  let acc = first;
  for (const m of rest) {
    // in the later map's own order: each of its keys is set once, so the order changes nothing
    for (const [k, x] of m.entries()) {
      const next = acc.set(k, x);
      if (!next.ok) return mapResult(op, next);
      acc = next.value;
    }
  }
  return bounded(op, acc);
}

/** Substring, byte substring, or array membership; a null needle is never present. */
function contains(n: Value, h: Value): Out {
  if (n.kind === "null") return good(FALSE);
  if (n.kind === "text" && h.kind === "text") return good(bool(containsText(h.value, n.value)));
  if (n.kind === "bytes" && h.kind === "bytes") return good(bool(containsBytes(h.bytes, n.bytes)));
  if (h.kind === "array") return good(bool(h.items.some((x) => equal(x, n))));
  return bad(typeError("in", { kind: "Membership", needle: n.kind, haystack: h.kind }));
}

/** Whether every element of the first array is in the second; null is the empty set. */
function intersect(a: Value, b: Value): Out {
  const op = "intersect";
  if (a.kind === "null") return good(bool(true));
  if (a.kind === "array" && b.kind === "null") return good(FALSE);
  const xs = arr(op, a);
  if (!xs.ok) return xs;
  const ys = arr(op, b);
  if (!ys.ok) return ys;
  const xn = dedupBounded(op, xs.value);
  if (!xn.ok) return xn;
  const yn = dedupBounded(op, ys.value);
  if (!yn.ok) return yn;
  const r = subset(op, xs.value, ys.value);
  return r.ok ? good(bool(r.value)) : r;
}

/** `[array, start]` or `[array, start, end]`, with JavaScript bounds. */
function slice(args: readonly Value[]): Out {
  const op = "slice";
  const [a = NULL, s = NULL, e] = args;
  if (args.length < 2 || args.length > 3) return bad(arity(op, range(2, 3), args.length));
  const vs = arr(op, a);
  if (!vs.ok) return vs;
  const from = index(op, s);
  if (!from.ok) return from;
  const to = e === undefined ? undefined : index(op, e);
  if (to !== undefined && !to.ok) return to;
  const n = vs.value.length;
  const i = bound(from.value, n);
  const j = Math.max(to === undefined ? n : bound(to.value, n), i);
  return array(op, vs.value.slice(i, j));
}

// ---- objects

/**
 * Keys, values or `[key, value]` pairs in code-point key order; null gives null. The map's code-point view puts its
 * entries in that order (the order of their UTF-8 bytes) in time linear in its weight, which the size charge pays
 * for (a map built from entries, a host map's or a literal's, keeps it). Its keys come as text values sharing their UTF-8,
 * so none is checked or encoded again; each is still bounded, as every text a listing builds is.
 */
function listing(op: "keys" | "values" | "entries", args: readonly Value[]): Out {
  return unary(op, args, (v) => {
    if (v.kind === "null") return good(NULL);
    const m = obj(op, v);
    if (!m.ok) return m;
    const values = codePointValues(m.value);
    if (op === "values") return array(op, values);
    const keys = codePointKeys(m.value);
    const out: Value[] = [];
    for (const [i, k] of keys.entries()) {
      const key = bounded(op, k);
      if (!key.ok) return key;
      if (op === "keys") out.push(key.value);
      else {
        const pair = array(op, [key.value, values[i] ?? NULL]);
        if (!pair.ok) return pair;
        out.push(pair.value);
      }
    }
    return array(op, out);
  });
}

function get(args: readonly Value[]): Out {
  const op = "get";
  const [m, k, d] = args;
  if (args.length < 2 || args.length > 3 || m === undefined || k === undefined) return bad(arity(op, range(2, 3), args.length));
  const o = obj(op, m);
  if (!o.ok) return o;
  const key = str(op, k);
  if (!key.ok) return key;
  return good(o.value.get(key.value) ?? d ?? NULL);
}

/** Setting a key to null removes it: canonical maps never hold nulls. */
function set(args: readonly Value[]): Out {
  const op = "set";
  const [m, k, v] = args;
  if (args.length !== 3 || m === undefined || k === undefined || v === undefined) return bad(arity(op, exactly(3), args.length));
  const o = obj(op, m);
  if (!o.ok) return o;
  const key = textKey(op, k);
  if (!key.ok) return key;
  // O(log n), sharing every untouched subtree; a null value removes the key. The key is text, so well-formed, and the
  // value one the machine holds: its depth is the one refusal left
  return mapResult(op, o.value.set(key.value, v));
}

// ---- bytes

/** Bytes, or text of the form `0x` + lowercase hex. */
function hexInput(op: StrictOp, v: Value): Out<Uint8Array> {
  if (v.kind === "bytes") return good(v.bytes);
  if (v.kind === "text") {
    const b = hexBytes(v.value);
    return b === undefined ? bad(domain(op, { kind: "InvalidHex" })) : good(b);
  }
  return expected(op, KINDS.bytesOrText, v);
}

/** Hashes bytes, or the UTF-8 encoding of a string. */
function hashed(op: StrictOp, algorithm: HashAlgorithm, args: readonly Value[]): Out {
  return unary(op, args, (v) => {
    // the bytes are a value's own copy, and the algorithm one of core's: hashed as they are
    if (v.kind === "bytes") return bytes(op, digestOf(algorithm, v.bytes));
    if (v.kind === "text") return bytes(op, digestOf(algorithm, v.utf8()));
    return expected(op, KINDS.bytesOrText, v);
  });
}

/** A big-endian unsigned integer, within the number bound: its significant bytes are counted before it is built. */
function unsignedInt(op: StrictOp, b: Uint8Array): Out {
  let first = 0;
  for (; first < b.length && b[first] === 0; first++);
  if ((b.length - first) * 8 > MAX_NUMBER_BITS) return bad(tooLarge(op));
  const n = first === b.length ? 0n : BigInt(`0x${toHexOf(b.subarray(first))}`);
  const r = integerOf(op, n);
  return r.ok ? num(op, r.value) : r;
}

/** Big-endian and unsigned: minimal (`0` is empty), or left-padded to a fixed width. */
function intToBytes(args: readonly Value[]): Out {
  const op = "int_to_bytes";
  // core's minimal big-endian bytes (empty for 0), which refuse only a negative integer, reading its sign first
  const magnitude = (n: bigint): Out<Uint8Array> => {
    const m = cbor.magnitudeBytes(n);
    return m.ok ? good(m.value) : bad(domain(op, { kind: "NegativeInteger", cause: m.error }));
  };
  const [i, w] = args;
  if (args.length === 1 && i !== undefined) {
    const x = integer(op, i);
    if (!x.ok) return x;
    const raw = magnitude(x.value.value);
    return raw.ok ? bytes(op, raw.value) : raw;
  }
  if (args.length !== 2 || i === undefined || w === undefined) return bad(arity(op, range(1, 2), args.length));
  // cheap checks first: the integer's kind and sign, the width's kind and range, and the fit (from the bit length)
  // before the integer is converted
  const x = integer(op, i);
  if (!x.ok) return x;
  const negative = x.value.value < 0n ? magnitude(x.value.value) : undefined;
  if (negative !== undefined && !negative.ok) return negative;
  const n = integer(op, w);
  if (!n.ok) return n;
  if (n.value.value < 0n || n.value.value > BigInt(MAX_INT_BYTES)) return bad(domain(op, { kind: "IntegerWidth", max: MAX_INT_BYTES }));
  const width = Number(n.value.value);
  if (Math.ceil(x.value.bitLength / 8) > width) return bad(domain(op, { kind: "IntegerDoesNotFit", width }));
  const raw = magnitude(x.value.value);
  if (!raw.ok) return raw;
  const out = new Uint8Array(width);
  out.set(raw.value, width - raw.value.length);
  return bytes(op, out);
}

/**
 * The strict operations, one handler each (`ops.rs` `apply`): for `+`, `*`, `cat` and `join`, whose charged steps the
 * machine runs itself, the uncharged reference.
 */
export const STRICT: Readonly<Record<StrictOp, Handler>> = Object.freeze({
  "!": (args) => unary("!", args, (v) => good(bool(!truthy(v)))),
  "!!": (args) => unary("!!", args, (v) => good(bool(truthy(v)))),
  "==": (args) => binary("==", args, (a, b) => good(bool(equal(a, b)))),
  "===": (args) => binary("===", args, (a, b) => good(bool(equal(a, b)))),
  "!=": (args) => binary("!=", args, (a, b) => good(bool(!equal(a, b)))),
  "!==": (args) => binary("!==", args, (a, b) => good(bool(!equal(a, b)))),
  "<": (args) => ordering("<", args, (c) => c < 0, true),
  "<=": (args) => ordering("<=", args, (c) => c <= 0, true),
  ">": (args) => ordering(">", args, (c) => c > 0, false),
  ">=": (args) => ordering(">=", args, (c) => c >= 0, false),
  "+": (args) => total("+", args),
  "*": (args) => total("*", args),
  min: (args) => fold("min", args, (c) => c <= 0),
  max: (args) => fold("max", args, (c) => c >= 0),
  "-": (args) => subtract("-", args),
  "/": (args) => numBinary("/", args, (a, b) => ratio.divide("/", a, b)),
  "%": (args) => numBinary("%", args, (a, b) => ratio.remainder("%", a, b)),
  pow: (args) => numBinary("pow", args, (a, b) => power("pow", a, b)),
  abs: (args) => numUnary("abs", args, (x) => ratio.absolute("abs", x)),
  round: (args) => numUnary("round", args, (x) => integerOf("round", ratio.roundHalfEven(x))),
  round_half_up: (args) => numUnary("round_half_up", args, (x) => integerOf("round_half_up", ratio.roundHalfUp(x))),
  floor: (args) => numUnary("floor", args, (x) => integerOf("floor", ratio.floor(x))),
  ceil: (args) => numUnary("ceil", args, (x) => integerOf("ceil", ratio.ceil(x))),
  cat: (args) => cat(args),
  substr: (args) => substr(args),
  lower: (args) =>
    unary("lower", args, (v) => {
      const s = str("lower", v);
      return s.ok ? text("lower", asciiCase(s.value, false)) : s;
    }),
  upper: (args) =>
    unary("upper", args, (v) => {
      const s = str("upper", v);
      return s.ok ? text("upper", asciiCase(s.value, true)) : s;
    }),
  trim: (args) =>
    unary("trim", args, (v) => {
      const s = str("trim", v);
      return s.ok ? text("trim", trim(s.value)) : s;
    }),
  startsWith: (args) => affix("startsWith", args),
  endsWith: (args) => affix("endsWith", args),
  join: (args) => {
    const j = joining(args);
    return j.ok ? joined(j.value) : j;
  },
  split: (args) => split(args),
  length: (args) => unary("length", args, length),
  merge: (args) => merge(args),
  in: (args) => binary("in", args, (n, h) => contains(n, h)),
  intersect: (args) => binary("intersect", args, (a, b) => intersect(a, b)),
  unique: (args) =>
    unary("unique", args, (v) => {
      const vs = arr("unique", v);
      if (!vs.ok) return vs;
      const n = dedupBounded("unique", vs.value);
      if (!n.ok) return n;
      const d = distinct("unique", vs.value);
      return d.ok ? array("unique", d.value) : d;
    }),
  reverse: (args) =>
    unary("reverse", args, (v) => {
      const vs = arr("reverse", v);
      return vs.ok ? array("reverse", [...vs.value].reverse()) : vs;
    }),
  flatten: (args) =>
    unary("flatten", args, (v) => {
      const vs = arr("flatten", v);
      return vs.ok ? spreading("flatten", vs.value) : vs;
    }),
  slice: (args) => slice(args),
  count: (args) =>
    unary("count", args, (v) => {
      const vs = arr("count", v);
      return vs.ok ? count("count", vs.value.length) : vs;
    }),
  keys: (args) => listing("keys", args),
  values: (args) => listing("values", args),
  entries: (args) => listing("entries", args),
  get: (args) => get(args),
  has: (args) =>
    binary("has", args, (m, k) => {
      const o = obj("has", m);
      if (!o.ok) return o;
      const key = str("has", k);
      return key.ok ? good(bool(o.value.has(key.value))) : key;
    }),
  set: (args) => set(args),
  unset: (args) =>
    binary("unset", args, (m, k) => {
      const o = obj("unset", m);
      if (!o.ok) return o;
      const key = textKey("unset", k);
      // the map it builds is a result, bounded as set's is (jlvm.md section 2): removing a key from a host map heavier
      // than the bound leaves a map that may be heavier still
      return key.ok ? bounded("unset", o.value.delete(key.value)) : key;
    }),
  exists: (args) => good(bool(!args.some((v) => v.kind === "null"))),
  typeof: (args) => unary("typeof", args, (v) => text("typeof", kindName(v))),
  hex: (args) =>
    unary("hex", args, (v) => {
      if (v.kind !== "bytes") return expected("hex", KINDS.bytes, v);
      // the text is twice as long as the bytes, so its weight is checked before it is built
      if (BigInt(2 * v.length + 3) > MAX_RESULT_WEIGHT) return bad(overWeight("hex"));
      return text("hex", `0x${toHexOf(v.bytes)}`);
    }),
  unhex: (args) =>
    unary("unhex", args, (v) => {
      const b = hexInput("unhex", v);
      return b.ok ? bytes("unhex", b.value) : b;
    }),
  hex_to_int: (args) =>
    unary("hex_to_int", args, (v) => {
      const b = hexInput("hex_to_int", v);
      return b.ok ? unsignedInt("hex_to_int", b.value) : b;
    }),
  bytes_to_int: (args) =>
    unary("bytes_to_int", args, (v) => {
      const b = rawBytes("bytes_to_int", v);
      return b.ok ? unsignedInt("bytes_to_int", b.value) : b;
    }),
  int_to_bytes: (args) => intToBytes(args),
  sha256: (args) => hashed("sha256", "SHA-256", args),
  sha3_256: (args) => hashed("sha3_256", "SHA3-256", args),
  keccak256: (args) => hashed("keccak256", "Keccak-256", args),
  blake2b256: (args) => hashed("blake2b256", "BLAKE2b-256", args),
});
