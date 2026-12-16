/**
 * Each value's `nodes`: its weight with every payload term removed (one per node, two for a rational, one per map
 * key), cached beside the weight in the walks that build values (construction, and so CBOR decoding and JSON parsing)
 * and saturating at `MAX_WEIGHT` as the weight does. The JLVM's `Nodes` size unit and its result charge read it.
 *
 * Checked against a reference count by the definition, recursive (test values nest at most `MAX_DEPTH`) and memoised by
 * identity so a shared part is counted every time it occurs without being expanded: over seeded generated values and
 * every value in the shared vector files; the payload, by its own definition, is `weight - nodes`; and values
 * decoded, parsed and updated in place agree with the same values built afresh.
 */
import { describe, expect, it } from "vitest";

import { ArrayValue, type CanonicalError, cbor, fromHex, json, MapValue, MAX_DEPTH, MAX_WEIGHT, models, Preview, Value, type Value as V } from "../src/index.js";
import { decodeMetered, MapShape, parseMetered, UNLIMITED } from "../src/internal.js";
import { arrayOfValues } from "../src/value.js";
import { bytesValue, expectOk, int, loadVectors, readVectors, vectorFiles, hexOf } from "./vectors.js";

// The exact corpus each test checks: a change to the vectors or the generator moves these, never a lower bound.
const GENERATED_PARTS = 4290;
const GENERATED_RENDERED = 245;
const GENERATED_KINDS = { array: 206, bool: 83, bytes: 80, int: 168, map: 245, null: 76, rational: 66, text: 76 };
const VECTOR_FILES: readonly string[] = [
  "bloom_v1.json",
  "canonical_encoding_v3.json",
  "diagnostics_v1.json",
  "jlvm_v4.json",
  "kes_v2.json",
  "merkle_v3.json",
  "poseidon_v1.json",
  "refusals_v3.json",
  "sigma_dilf4s_v2.json",
  "sigma_refusals_v3.json",
  "sigma_v1.json",
  "signing_v3.json",
  "trie_v3.json",
  "versioned_trie_v3.json",
  "vrf_v2.json",
  "zk_jlvm_v4.json",
  "zk_v2.json",
];
const VECTOR_MODEL_ROWS = 11;
const VECTOR_PARTS = 88746;
const JLVM_VALUES = 9480;
const JLVM_REFUSED: readonly (readonly [string, CanonicalError])[] = [
  ["metakit ParityWave2Suite: string coercion accepts |scale| == 10000 (both bound edges) #2: data json", { kind: "JsonSyntax", offset: 0, reason: "expectedValue" }],
  ["metakit ParityWave2Suite: string coercion rejects |scale| == 10001 (one past the bound) #2: data json", { kind: "JsonSyntax", offset: 0, reason: "expectedValue" }],
  ["dilf4s input charges: a rational's charge is taken before its lowest terms are checked: at its charge, RationalNotReduced: data cbor", { kind: "NonCanonical", offset: 0n, reason: "rationalNotReduced" }],
  ["dilf4s input charges: a rational's charge is taken before its lowest terms are checked: one short, OutOfGas: data cbor", { kind: "NonCanonical", offset: 0n, reason: "rationalNotReduced" }],
  ["dilf4s input charges: a rational's shape is checked before its charge: RationalDenominator at the byte charges: data cbor", { kind: "NonCanonical", offset: 0n, reason: "rationalDenominator" }],
  ["dilf4s input charges: a rational, then a reserved byte: at the rational's charge, the reserved byte: data cbor", { item: { info: 28, kind: "ReservedInfo" }, kind: "Unsupported", offset: 6n }],
  ["dilf4s input charges: a rational, then a reserved byte: one short of the rational's charge, OutOfGas: data cbor", { item: { info: 28, kind: "ReservedInfo" }, kind: "Unsupported", offset: 6n }],
  ["dilf4s input charges: a literal too wide for a value is refused after its exponent's charge: 9e9999: program json", { kind: "IntegerTooWide", limit: 33219 }],
  ["dilf4s input charges: a scale past the bound is refused before any exponent charge: 1e10001: program json", { bound: { kind: "Scale", limit: 10000, scale: -10001 }, kind: "InvalidNumber", length: 7, offset: 0 }],
  ["dilf4s input charges: an exponent's charge in data is taken before the number is converted: at its charge, IntegerTooWide: data json", { kind: "IntegerTooWide", limit: 33219 }],
  ["dilf4s input charges: an exponent's charge in data is taken before the number is converted: one short, OutOfGas: data json", { kind: "IntegerTooWide", limit: 33219 }],
  ["dilf4s input charges: an exponent in data, then a syntax fault: at the exponent's charge, the fault: data json", { kind: "JsonSyntax", offset: 7, reason: "expectedValue" }],
  ["dilf4s input charges: an exponent in data, then a syntax fault: one short, OutOfGas: data json", { kind: "JsonSyntax", offset: 7, reason: "expectedValue" }],
  ["dilf4s input charges: a limit of 0 runs out before an encoding cut short is read: program cbor", { kind: "UnexpectedEnd", offset: 35n }],
  ["dilf4s input charges: an encoding cut short is charged its bytes before it is read: at the byte charges, Malformed: program cbor", { kind: "UnexpectedEnd", offset: 35n }],
  ["dilf4s input charges: an encoding cut short is charged its bytes before it is read: one short, OutOfGas: program cbor", { kind: "UnexpectedEnd", offset: 35n }],
  ["dilf4s input charges: a program's text that is not JSON, at the byte charges, is Malformed: program json", { kind: "JsonSyntax", offset: 10, reason: "expectedCommaOrBrace" }],
  ["dilf4s input charges: data's text that is not JSON is charged its bytes before it is read: at the byte charges, Malformed: data json", { kind: "JsonSyntax", offset: 1, reason: "expectedMemberName" }],
  ["dilf4s input charges: data's text that is not JSON is charged its bytes before it is read: one short, OutOfGas: data json", { kind: "JsonSyntax", offset: 1, reason: "expectedMemberName" }],
  ["dilf4s input charges: the program is read before the data: both not JSON, the program's refusal: program json", { kind: "JsonSyntax", offset: 10, reason: "expectedCommaOrBrace" }],
  ["dilf4s input charges: the program is read before the data: both not JSON, the program's refusal: data json", { kind: "JsonSyntax", offset: 1, reason: "expectedMemberName" }],
  ["dilf4s input charges: the data is read before the program compiles: data not JSON, a program that binds a name twice: data json", { kind: "JsonSyntax", offset: 1, reason: "expectedMemberName" }],
  ["dilf4s surface: a repeated member name is refused: program json", { key: Preview.of("a"), kind: "DuplicateKey" }],
  ["dilf4s surface: a repeated member name is refused when its first value is null: program json", { key: Preview.of("a"), kind: "DuplicateKey" }],
  ["dilf4s surface: a repeated member name inside a literal is refused: program json", { key: Preview.of("a"), kind: "DuplicateKey" }],
  ["dilf4s surface: a repeated operation name is refused: program json", { key: Preview.of("+"), kind: "DuplicateKey" }],
  ["dilf4s surface: a repeated member name in an object expression is refused: program json", { key: Preview.of("k"), kind: "DuplicateKey" }],
  ["dilf4s surface: a member name with an unpaired surrogate is refused: program json", { kind: "UnpairedSurrogate" }],
  ["dilf4s surface: trailing content is refused: program json", { kind: "JsonSyntax", offset: 14, reason: "trailingContent" }],
  ["dilf4s surface: a literal of 10,001 significant digits is refused: program json", { bound: { digits: 10001, kind: "Digits", limit: 10000 }, kind: "InvalidNumber", length: 10001, offset: 22 }],
  ["dilf4s surface: a path of 10,001 digits is refused: program json", { bound: { digits: 10001, kind: "Digits", limit: 10000 }, kind: "InvalidNumber", length: 10001, offset: 8 }],
  ["dilf4s surface: a literal with a 10,001-digit exponent is refused: program json", { bound: { digits: 10001, kind: "Digits", limit: 10000 }, kind: "InvalidNumber", length: 10003, offset: 22 }],
  ["dilf4s surface: a literal 9e9999, of 33220 bits, is refused: program json", { kind: "IntegerTooWide", limit: 33219 }],
  ["dilf4s surface: a literal -9e9999, of 33220 bits, is refused: program json", { kind: "IntegerTooWide", limit: 33219 }],
  ["dilf4s surface: a literal 1e10000 is refused: program json", { kind: "IntegerTooWide", limit: 33219 }],
  ["dilf4s surface: a literal of 10,000 nines, of 33220 bits, is refused: program json", { kind: "IntegerTooWide", limit: 33219 }],
  ["dilf4s surface: a literal of 10,000 digits times 10^10000 is refused: program json", { kind: "IntegerTooWide", limit: 33219 }],
  ["dilf4s surface: a path written 9e9999 is refused: program json", { kind: "IntegerTooWide", limit: 33219 }],
  ["dilf4s surface: text nested 257 levels deep is Limit: program json", { kind: "DepthExceeded", limit: 256 }],
  ["dilf4s gas limit: 2^53 is Limit before the program is read: an encoding cut short: program cbor", { kind: "UnexpectedEnd", offset: 35n }],
  ["dilf4s JSON exponent budget: a program past it is refused: program json", { bound: { exponents: 16778322, kind: "Exponents", limit: 16777216 }, kind: "InvalidNumber", length: 6, offset: 11740 }],
];
const JLVM_PARTS = 58450;
const JLVM_RENDERED = 72;

const text = (s: string): V => expectOk(Value.text(s), "text");
const arr = (vs: readonly V[]): V => expectOk(ArrayValue.of(vs), "an array");
const mapOf = (es: readonly (readonly [string, V])[]): MapValue => expectOk(MapValue.of(es), "a map");
const bytesOf = (hex: string): Uint8Array => expectOk(fromHex(hex), "hex");

/** Java's `bitLength`, counted independently of core's: the binary digits of `n`, or of `-1 - n` when negative. */
const javaBits = (n: bigint): bigint => {
  const m = n < 0n ? -1n - n : n;
  return m === 0n ? 0n : BigInt(m.toString(2).length);
};
/** A number part's whole 64-bit limbs: its payload. */
const limbs = (n: bigint): bigint => javaBits(n) / 64n;
const utf8Length = (s: string): bigint => BigInt(new TextEncoder().encode(s).length);

/** A value's node count and payload by their definitions, exact (unsaturated). */
interface Measure {
  readonly nodes: bigint;
  readonly payload: bigint;
}

/**
 * The reference: `nodes` from jlvm.md section 2's weight table with every payload term removed, and `payload` from the
 * payload terms alone. Memoised by identity, so a part shared `2^k` times is measured once and counted every time.
 */
function measure(v: V, memo: Map<V, Measure>): Measure {
  const known = memo.get(v);
  if (known !== undefined) return known;
  let m: Measure;
  switch (v.kind) {
    case "null":
    case "bool":
      m = { nodes: 1n, payload: 0n };
      break;
    case "int":
      m = { nodes: 1n, payload: limbs(v.value) };
      break;
    case "rational":
      m = { nodes: 2n, payload: limbs(v.numerator) + limbs(v.denominator) };
      break;
    case "text":
      m = { nodes: 1n, payload: utf8Length(v.value) };
      break;
    case "bytes":
      m = { nodes: 1n, payload: BigInt(v.length) };
      break;
    case "array":
      m = v.items.reduce<Measure>((acc, x) => {
        const p = measure(x, memo);
        return { nodes: acc.nodes + p.nodes, payload: acc.payload + p.payload };
      }, { nodes: 1n, payload: 0n });
      break;
    case "map":
      m = v.entries().reduce<Measure>((acc, [k, x]) => {
        const p = measure(x, memo);
        return { nodes: acc.nodes + 1n + p.nodes, payload: acc.payload + utf8Length(k) + p.payload };
      }, { nodes: 1n, payload: 0n });
      break;
  }
  memo.set(v, m);
  return m;
}

const saturate = (w: bigint): bigint => (w > MAX_WEIGHT ? MAX_WEIGHT : w);

/** What {@link check} requires of each part. */
type Condition = "nodes is the reference" | "nodes is at most the weight" | "weight is the reference" | "weight - nodes is the payload";

/** A value whose cached count, or weight, disagrees with the reference: which conditions failed, and the numbers. */
interface Mismatch {
  readonly at: string;
  readonly kind: V["kind"];
  readonly failed: readonly Condition[];
  readonly nodes: bigint;
  readonly reference: bigint;
  readonly weight: bigint;
  readonly payload: bigint;
}

/** What {@link check} found over every distinct part of some values: how many it checked, and which disagreed. */
interface Checked {
  readonly parts: number;
  readonly atCeiling: number;
  readonly mismatches: readonly Mismatch[];
}

/**
 * Every distinct part of `roots` (by identity) checked against the reference: its node count is the saturated reference
 * count, at most its weight, and when the weight has not saturated, the weight less the count is the payload exactly.
 */
function check(roots: readonly (readonly [string, V])[]): Checked {
  const memo = new Map<V, Measure>();
  const seen = new Set<V>();
  const mismatches: Mismatch[] = [];
  let atCeiling = 0;
  const visit = (v: V, at: string): void => {
    if (seen.has(v)) return;
    seen.add(v);
    const { nodes, payload } = measure(v, memo);
    const weightExact = v.weight < MAX_WEIGHT;
    if (!weightExact) atCeiling++;
    const held: (readonly [Condition, boolean])[] = [
      ["nodes is the reference", v.nodes === saturate(nodes)],
      ["nodes is at most the weight", v.nodes <= v.weight],
      ["weight is the reference", v.weight === saturate(nodes + payload)],
      ["weight - nodes is the payload", !weightExact || v.weight - v.nodes === payload],
    ];
    const failed = held.flatMap(([c, ok]) => (ok ? [] : [c]));
    if (failed.length > 0) mismatches.push({ at, kind: v.kind, failed, nodes: v.nodes, reference: nodes, weight: v.weight, payload });
    if (v.kind === "array") v.items.forEach((x, i) => {
      visit(x, `${at}[${i.toString()}]`);
    });
    if (v.kind === "map") for (const [k, x] of v.entries()) visit(x, `${at}.${k}`);
  };
  for (const [name, v] of roots) visit(v, name);
  return { parts: seen.size, atCeiling, mismatches };
}

// ------------------------------------------------------------------------------------------------ generated values

/** A seeded generator (a 32-bit linear congruential one): the same sequence every run. */
function generator(seed: number): (n: number) => number {
  let s = seed >>> 0;
  return (n) => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s % n;
  };
}

/** Keys and text pieces whose UTF-8 and UTF-16 lengths differ, and one empty. */
const PIECES: readonly string[] = ["", "a", "zz", "é", "ࠀ", "\u{1F600}", "key", "\u{10FFFF}x"];

/** A seeded random value of at most `depth` levels: every kind, numbers of up to 4 limbs a part, null map values. */
function generated(next: (n: number) => number, depth: number): V {
  const wide = (): bigint => {
    const n = BigInt.asUintN(300, BigInt(next(1 << 30)) << BigInt(next(300)));
    return next(2) === 0 ? n : -n - BigInt(next(2));
  };
  const piece = (): string => Array.from({ length: next(4) }, () => PIECES[next(PIECES.length)] ?? "").join("");
  const kind = next(depth > 0 ? 13 : 7);
  switch (kind) {
    case 0:
      return Value.null;
    case 1:
      return expectOk(Value.bool(next(2) === 0), "bool");
    case 2:
      return int(wide());
    case 3:
      // reduced, or an integer when the denominator divides out
      return expectOk(Value.number(wide(), 2n + (BigInt.asUintN(260, wide()) >> BigInt(next(260)))), "a number");
    case 4:
      return text(piece());
    case 5:
      return bytesValue(Uint8Array.from({ length: next(90) }, (_, i) => i & 0xff));
    case 6:
      return int(BigInt(next(1000)) - 500n);
    case 7:
    case 8:
    case 9:
      return arr(Array.from({ length: next(6) }, () => generated(next, depth - 1)));
    default:
      // a key drawn twice is kept once
      return mapOf(
        Array.from({ length: next(6) }, () => [piece(), generated(next, depth - 1)] as const).filter(([k], i, es) => es.findIndex(([j]) => j === k) === i),
      );
  }
}

/** `[x, x]` nested `k` deep around `leaf`: `k` arrays, `2^k` leaves. */
const doubled = (leaf: V, k: number): V => Array.from({ length: k }).reduce<V>((v) => arr([v, v]), leaf);

describe("nodes", { timeout: 120_000 }, () => {
  it("is the reference count, by the definition, on every part of seeded generated values", () => {
    const roots = [1, 2, 3, 4].flatMap((seed) => {
      const next = generator(seed);
      return Array.from({ length: 250 }, (_, i) => [`seed ${seed.toString()} #${i.toString()}`, generated(next, 6)] as const);
    });
    const kinds = new Map<V["kind"], number>();
    for (const [, v] of roots) kinds.set(v.kind, (kinds.get(v.kind) ?? 0) + 1);
    const c = check(roots);
    expect(c.mismatches, "parts whose count or payload disagrees with the reference").toEqual([]);
    expect(roots, "roots").toHaveLength(1000);
    expect(c.parts, "distinct parts checked").toBe(GENERATED_PARTS);
    expect(c.atCeiling, "none of them weighs MAX_WEIGHT").toBe(0);
    expect(Object.fromEntries([...kinds].sort()), "the roots of each kind").toEqual(GENERATED_KINDS);
  });

  it("is the reference count on every part of every shared vector file, read whole, and of the canonical-encoding rows", () => {
    const files = vectorFiles();
    expect(files, "the vector files read").toEqual(VECTOR_FILES);
    const vectors = loadVectors("canonical_encoding_v3.json", models.canonicalVectors.CanonicalVectors);
    const rows = vectors.json.flatMap((c) => ("cbor" in c ? [c] : []));
    const roots: (readonly [string, V])[] = [
      ...files.map((f) => [f, expectOk(json.parse(readVectors(f)), `${f} parses`)] as const),
      ...rows.flatMap((c) => [
        [`json ${c.json.slice(0, 40)}`, expectOk(json.parse(c.json), "parses")] as const,
        [`cbor ${c.cbor.slice(0, 40)}`, expectOk(cbor.decode(bytesOf(c.cbor)), "decodes")] as const,
      ]),
      ...vectors.model.map((c) => [`model ${c.cbor.slice(0, 40)}`, expectOk(cbor.decode(bytesOf(c.cbor)), "decodes")] as const),
      ...vectors.renderRejections.map((c) => [`render ${c.cbor.slice(0, 40)}`, expectOk(cbor.decode(bytesOf(c.cbor)), "decodes")] as const),
    ];
    const c = check(roots);
    expect(c.mismatches, "parts whose count or payload disagrees with the reference").toEqual([]);
    expect([rows.length, vectors.model.length, vectors.renderRejections.length], "accepted JSON rows, model rows, render refusals").toEqual([71, VECTOR_MODEL_ROWS, 3]);
    expect(c.parts, "distinct parts checked").toBe(VECTOR_PARTS);
    expect(c.atCeiling, "none of them weighs MAX_WEIGHT").toBe(0);

    // each row's JSON and CBOR, and each file's value, read every way: the same count and weight as the value parsed
    const readings = (v: V, text: string, bytes: Uint8Array): readonly V[] => [
      expectOk(json.parse(text), "parses"),
      expectOk(parseMetered(text, UNLIMITED), "parses metered"),
      expectOk(cbor.decode(bytes), "decodes"),
      expectOk(decodeMetered(bytes, UNLIMITED), "decodes metered"),
      v,
    ];
    const disagreements = [
      ...rows.map((c) => [`row ${c.json.slice(0, 40)}`, readings(expectOk(json.parse(c.json), "parses"), c.json, bytesOf(c.cbor))] as const),
      ...files.map((f) => {
        const v = expectOk(json.parse(readVectors(f)), `${f} parses`);
        return [f, readings(v, readVectors(f), expectOk(cbor.encode(v), `${f} encodes`))] as const;
      }),
    ].flatMap(([name, rs]) => (rs.every((r) => r.nodes === rs[0]?.nodes && r.weight === rs[0].weight) ? [] : [name]));
    expect(disagreements, "rows and files whose readings differ in count or weight").toEqual([]);
  });

  it("is the reference count on every JLVM case's program, data and result, read as JSON and as CBOR alike", () => {
    const cases = loadVectors("jlvm_v4.json", models.jlvmVectors.JlvmVectors).cases;
    const roots: (readonly [string, V])[] = [];
    const refused: (readonly [string, CanonicalError])[] = [];
    const disagreements: string[] = [];
    const encodedPrograms: string[] = [];
    // a result holding bytes renders them as text, so its JSON is another value than its CBOR
    let rendered = 0;
    const read = (name: string, text: string | undefined, hex: string | undefined): void => {
      const parsed = text === undefined ? undefined : json.parse(text);
      const decoded = hex === undefined ? undefined : cbor.decode(bytesOf(hex));
      if (parsed !== undefined && !parsed.ok) refused.push([`${name} json`, parsed.error]);
      if (decoded !== undefined && !decoded.ok) refused.push([`${name} cbor`, decoded.error]);
      const values = [parsed, decoded].flatMap((r) => (r?.ok === true ? [r.value] : []));
      values.forEach((v, i) => roots.push([`${name} ${i.toString()}`, v]));
      const [a, b] = values;
      if (a === undefined || b === undefined) return;
      if (!Value.equals(a, b)) rendered++;
      else if (a.nodes !== b.nodes || a.weight !== b.weight) disagreements.push(name);
    };
    for (const c of cases) {
      // a program given as its canonical form runs those bytes, and its text only shows it, so the bytes are read
      if (c.programCbor === undefined) read(`${c.name}: program`, c.program, undefined);
      else {
        read(`${c.name}: program`, undefined, c.programCbor);
        if (cbor.decode(bytesOf(c.programCbor)).ok) encodedPrograms.push(c.name);
      }
      read(`${c.name}: data`, c.data, c.dataCbor);
      if ("cbor" in c.outcome) read(`${c.name}: result`, c.outcome.json, c.outcome.cbor);
    }
    const c = check(roots);
    expect(c.mismatches, "parts whose count or payload disagrees with the reference").toEqual([]);
    expect(disagreements, "values whose JSON and CBOR readings differ in count or weight").toEqual([]);
    expect(refused, "the readings refused, each with its typed cause").toStrictEqual(JLVM_REFUSED);
    expect(encodedPrograms, "the programs given as encodings that decode, counted from their bytes").toEqual([
      "contract erc721: mint with too little gas",
      "dilf4s input charges: a program given as its canonical form is charged per byte of it",
      "dilf4s input charges: a program and data both given as encodings",
      "dilf4s input charges: a rational literal in a program's canonical form pays its rational charge",
    ]);
    expect(
      [cases.length, cases.filter((c) => c.programCbor !== undefined).length, roots.length, rendered],
      "cases, programs given as encodings, values read, JSON and CBOR of other values",
    ).toEqual([3563, 8, JLVM_VALUES, JLVM_RENDERED]);
    expect(c.parts, "distinct parts checked").toBe(JLVM_PARTS);
  });

  it("counts one per node, two per rational and one per key, whatever the payload", () => {
    const pow = (e: bigint): bigint => 2n ** e;
    const rows: (readonly [string, V, bigint, bigint])[] = [
      ["null", Value.null, 1n, 1n],
      ["true", expectOk(Value.bool(true), "bool"), 1n, 1n],
      ["0", int(0n), 1n, 1n],
      ["2^64", int(pow(64n)), 1n, 2n],
      ["-2^128", int(-pow(128n)), 1n, 3n],
      ["1/3", expectOk(Value.number(1n, 3n), "1/3"), 2n, 2n],
      ["1/2^64", expectOk(Value.number(1n, pow(64n)), "1/2^64"), 2n, 3n],
      ["2^200/3", expectOk(Value.number(pow(200n), 3n), "2^200/3"), 2n, 5n],
      ["empty text", text(""), 1n, 1n],
      ["é😀", text("é😀"), 1n, 7n],
      ["5 bytes", bytesValue(new Uint8Array(5)), 1n, 6n],
      ["[]", arr([]), 1n, 1n],
      ["{}", MapValue.empty, 1n, 1n],
      ["[1, [2, 3]]", arr([int(1n), arr([int(2n), int(3n)])]), 5n, 5n],
      ["8000 small ints", arr(Array.from({ length: 8000 }, (_, i) => int(BigInt(i)))), 8001n, 8001n],
      ["a 64,000-byte text", text("x".repeat(64_000)), 1n, 64_001n],
      ['{"é": 1, "n": null}', mapOf([["é", int(1n)], ["n", Value.null]]), 3n, 5n],
      ['{"key": [1/3]}', mapOf([["key", arr([expectOk(Value.number(1n, 3n), "1/3")])]]), 5n, 8n],
    ];
    for (const [name, v, nodes, weight] of rows) expect([v.nodes, v.weight], name).toStrictEqual([nodes, weight]);
  });

  it("saturates at MAX_WEIGHT as the weight does, and stays exact while only the weight saturates", () => {
    // 2^63 leaves of one node in 2^63 - 1 arrays: both past MAX_WEIGHT
    const both = doubled(int(1n), 63);
    expect([both.nodes, both.weight], "both saturate").toStrictEqual([MAX_WEIGHT, MAX_WEIGHT]);
    // 2^43 texts of 2^20 bytes: the weight passes 2^63, the count is 2^44 - 1
    const heavy = doubled(text("y".repeat(1 << 20)), 43);
    expect([heavy.nodes, heavy.weight], "only the weight saturates").toStrictEqual([2n ** 44n - 1n, MAX_WEIGHT]);
    const c = check([
      ["both", both],
      ["heavy", heavy],
    ]);
    expect(c.mismatches, "every part agrees with the reference").toEqual([]);
    expect([c.parts, c.atCeiling], "parts checked, of which weigh MAX_WEIGHT").toEqual([108, 3]);

    // a map holding the saturated value: saturated, and exact again once it is removed
    let m = expectOk(MapValue.empty.set("small", int(1n)), "small");
    expect(m.nodes).toBe(3n);
    m = expectOk(m.set("huge", both), "huge");
    expect([m.nodes, m.weight], "a map of a saturated value").toStrictEqual([MAX_WEIGHT, MAX_WEIGHT]);
    m = expectOk(m.set("heavy", heavy), "heavy");
    m = m.delete("huge");
    expect([m.nodes, m.weight], "the count is exact again; the weight still saturates").toStrictEqual([3n + 1n + 2n ** 44n - 1n, MAX_WEIGHT]);
    m = m.delete("heavy");
    expect([m.nodes, m.weight], "both exact once the heavy entries are gone").toStrictEqual([3n, 8n]);
  });

  it("agrees between values built afresh and the same values decoded, parsed and decoded or parsed by the metered readers", () => {
    const next = generator(7);
    let rendered = 0;
    const disagreements: string[] = [];
    for (let i = 0; i < 400; i++) {
      const v = generated(next, 6);
      const encoded = expectOk(cbor.encode(v), "encodes");
      const decoded = expectOk(cbor.decode(encoded), "decodes");
      const metered = decodeMetered(encoded, UNLIMITED);
      const readings: (readonly [string, V])[] = [
        ["decoded", decoded],
        ["metered", expectOk(metered, "decodes")],
      ];
      const rendering = json.renderWithin(v, json.MAX_RENDER_BYTES);
      if (rendering.ok) {
        rendered++;
        readings.push(["parsed", expectOk(json.parse(rendering.value), "parses")], ["parsed metered", expectOk(parseMetered(rendering.value, UNLIMITED), "parses")]);
      }
      for (const [how, r] of readings) {
        if (r.nodes !== v.nodes || r.weight !== v.weight || !Value.equals(r, v)) disagreements.push(`#${i.toString()} ${how}: ${hexOf(encoded).slice(0, 40)}`);
      }
    }
    expect(disagreements, "readings whose count or weight differs from the value built").toEqual([]);
    expect(rendered, "values with a JSON form, read back as text too").toBe(GENERATED_RENDERED);
  });

  it("is kept exact by a map's updates, its shapes and the decoders' own array builder", () => {
    const next = generator(11);
    let m = MapValue.empty;
    const model = new Map<string, V>();
    const disagreements: string[] = [];
    for (let step = 0; step < 1500; step++) {
      const key = PIECES[next(PIECES.length)] ?? "";
      if (next(3) === 0) {
        m = m.delete(key);
        model.delete(key);
      } else {
        const v = generated(next, 3);
        m = expectOk(m.set(key, v), `set ${JSON.stringify(key)}`);
        if (v.kind === "null") model.delete(key);
        else model.set(key, v);
      }
      const fresh = mapOf([...model]);
      if (m.nodes !== fresh.nodes || m.weight !== fresh.weight) disagreements.push(`step ${step.toString()}`);
    }
    expect(disagreements, "steps where the updated map's count differs from one built afresh").toEqual([]);
    expect(check([["updated", m]]).mismatches, "the last map agrees with the reference").toEqual([]);

    const keys = ["b", "a", "é", "longer key"];
    const shape = expectOk(MapShape.of(keys), "a shape");
    const values = [int(2n ** 70n), text("é"), Value.null, arr([int(1n)])];
    const shaped = expectOk(shape.map(values), "shaped");
    const built = mapOf(keys.map((k, i) => [k, values[i] ?? Value.null] as const));
    expect([shaped.nodes, shaped.weight], "a shape's map, as one built from entries").toStrictEqual([built.nodes, built.weight]);
    expect(shaped.nodes, "1 + (1 + 1) + (1 + 1) + (1 + 2)").toBe(8n);

    const items = [int(1n), text("abc"), MapValue.empty];
    const own = expectOk(arrayOfValues(items), "built");
    expect([own.nodes, own.weight], "the decoders' builder, as ArrayValue.of").toStrictEqual([arr(items).nodes, arr(items).weight]);
  });

  it("counts a value nested to the depth limit", () => {
    const deepest = Array.from({ length: MAX_DEPTH }).reduce<V>((x) => arr([x]), int(1n));
    expect([deepest.depth, deepest.nodes, deepest.weight]).toStrictEqual([MAX_DEPTH, BigInt(MAX_DEPTH) + 1n, BigInt(MAX_DEPTH) + 1n]);
  });
});
