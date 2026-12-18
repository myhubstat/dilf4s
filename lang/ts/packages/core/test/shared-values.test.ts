import { createHash } from "node:crypto";
import { inspect as nodeInspect } from "node:util";

import { describe, expect, it } from "vitest";

import { cbor, type NotJson, type RenderError, DEBUG_BUDGET, DEBUG_DEPTH, DomainTag, equals, fromHex, hashCommitment, inspect, json, MAX_DEPTH, MAX_INTEGER_BITS, MAX_WEIGHT, models, TaggedHash, Value, valueCommitment, valueCommitmentWithin } from "../src/index.js";
import { boolValue, bytesValue, expectOk, int, loadVectors, readVectors, hexOf } from "./vectors.js";

const bytes = (hex: string): Uint8Array => expectOk(fromHex(hex), "hex");
const text = (s: string): Value => expectOk(Value.text(s), "text");
const array = (items: readonly Value[]): Value => expectOk(Value.array(items), "array");
const map = (entries: readonly (readonly [string, Value])[]): Value => expectOk(Value.map(entries), "map");

/** `[x, x]` nested `k` deep around `leaf`: `k` arrays, `2^k` leaves. */
const doubled = (leaf: Value, k: number): Value => Array.from({ length: k }).reduce<Value>((v) => array([v, v]), leaf);

const utf8Bytes = (s: string): number => new TextEncoder().encode(s).length;

/** Java's `bitLength`, counted independently of core's: the binary digits of `n`, or of `-1 - n` when negative. */
const javaBits = (n: bigint): number => {
  const m = n < 0n ? -1n - n : n;
  return m === 0n ? 0 : m.toString(2).length;
};

/** The weight by its definition, recounted by a full (recursive: test values are shallow) walk. */
function recount(v: Value): bigint {
  const limbs = (n: bigint): bigint => BigInt(Math.floor(javaBits(n) / 64));
  switch (v.kind) {
    case "null":
    case "bool":
      return 1n;
    case "int":
      return 1n + limbs(v.value);
    case "rational":
      return 2n + limbs(v.numerator) + limbs(v.denominator);
    case "text":
      return 1n + BigInt(utf8Bytes(v.value));
    case "bytes":
      return 1n + BigInt(v.length);
    case "array":
      return v.items.reduce((w, x) => w + recount(x), 1n);
    case "map":
      return v.entries().reduce((w, [k, x]) => w + 1n + BigInt(utf8Bytes(k)) + recount(x), 1n);
  }
}

const saturate = (w: bigint): bigint => (w > MAX_WEIGHT ? MAX_WEIGHT : w);

/** Every sub-value of `v`, `v` first. */
function walk(v: Value): Value[] {
  const parts = v.kind === "array" ? v.items : v.kind === "map" ? v.entries().map(([, x]) => x) : [];
  return [v, ...parts.flatMap(walk)];
}

/** How many values {@link vectorValues} gives: exact, so a vector change that adds or drops values updates it. */
const VECTOR_VALUES = 3236;

/** Every value in the canonical-encoding vectors (accepted JSON, model CBOR, the file itself), and every part of each. */
function vectorValues(): Value[] {
  const vectors = loadVectors("canonical_encoding_v3.json", models.canonicalVectors.CanonicalVectors);
  const roots = [
    expectOk(json.parse(readVectors("canonical_encoding_v3.json")), "the vector file"),
    ...vectors.json.flatMap((c) => ("cbor" in c ? [expectOk(cbor.decode(bytes(c.cbor)), "decodes")] : [])),
    ...vectors.model.map((c) => expectOk(cbor.decode(bytes(c.cbor)), "decodes")),
    ...vectors.renderRejections.map((c) => expectOk(cbor.decode(bytes(c.cbor)), "decodes")),
  ];
  return roots.flatMap(walk);
}

const elapsed = (f: () => void): number => {
  const start = performance.now();
  f();
  return performance.now() - start;
};

/** Expanding any of these values would never finish (2^60 leaves), so a generous limit still tells it apart, under load too. */
const HANG = 20_000;

describe("weight", { timeout: 60_000 }, () => {
  it("is cached as Scala defines it, on every value in the vectors", () => {
    const values = vectorValues();
    for (const v of values) expect(v.weight, inspect(v)).toBe(saturate(recount(v)));
    expect(values.length, "the values checked").toBe(VECTOR_VALUES);
  });

  it("counts whole limbs of Java's bitLength, and UTF-8 bytes", () => {
    const pow = (e: bigint): bigint => 2n ** e;
    const cases: (readonly [bigint, bigint])[] = [
      [0n, 1n],
      [-1n, 1n],
      [pow(63n) - 1n, 1n],
      [pow(63n), 2n],
      [-pow(63n), 1n],
      [-pow(63n) - 1n, 2n],
      [pow(64n), 2n],
      [-pow(64n), 2n],
      [-pow(127n), 2n],
      [-pow(128n), 3n],
    ];
    for (const [n, w] of cases) {
      expect(int(n).weight, `weight of an integer of ${javaBits(n).toString()} bits`).toBe(w);
      expect(int(n).bitLength, "bitLength").toBe(javaBits(n));
    }
    // a negative power-of-two numerator: Java counts 63 bits, so no whole limb
    expect(expectOk(Value.number(-pow(63n), 3n), "-2^63/3").weight, "-2^63/3").toBe(2n);
    expect(expectOk(Value.number(1n, pow(64n)), "1/2^64").weight, "1/2^64").toBe(3n);
    expect(text("é😀").weight, "text weighs its UTF-8 bytes").toBe(7n);
    expect(bytesValue(new Uint8Array(5)).weight).toBe(6n);
    expect(map([["é", int(1n)], ["n", Value.null]]).weight, "1 + (1 + 2 + 1); the null entry is dropped").toBe(5n);
  });

  it("caches the magnitude's bit length a refusal names, beside Java's bitLength", () => {
    const pow = (e: bigint): bigint => 2n ** e;
    // [n, Java's bitLength, the magnitude's bit length]
    const cases: (readonly [bigint, number, number])[] = [
      [-1n, 0, 1],
      [0n, 0, 0],
      [1n, 1, 1],
      [-2n, 1, 2],
      [-3n, 2, 2],
      [pow(63n), 64, 64],
      [-pow(63n), 63, 64],
      [-pow(63n) + 1n, 63, 63],
      [pow(128n), 129, 129],
      [-pow(128n), 128, 129],
      [-pow(1000n), 1000, 1001],
    ];
    for (const [n, java, magnitude] of cases) {
      expect([int(n).bitLength, int(n).magnitudeBits], n.toString()).toStrictEqual([java, magnitude]);
    }
    const rationals: (readonly [bigint, number, number])[] = [
      [-1n, 0, 1],
      [1n, 1, 1],
      [-4n, 2, 3],
      [-5n, 3, 3],
      [-pow(64n), 64, 65],
    ];
    for (const [n, java, magnitude] of rationals) {
      const r = expectOk(Value.number(n, 3n), `${n.toString()}/3`);
      const parts = r.kind === "rational" ? [r.numeratorBitLength, r.numeratorMagnitudeBits, r.denominatorBitLength] : r.kind;
      expect(parts, `${n.toString()}/3`).toStrictEqual([java, magnitude, 2]);
    }
  });

  it("of a doubling value is its logical size, and saturates", () => {
    // text "a" weighs 2; [x, x] weighs 1 + 2w, so after k doublings 3·2^k - 1, past 2^63 - 1 from k = 62
    let v = text("a");
    for (let k = 1; k <= MAX_DEPTH; k++) {
      v = array([v, v]);
      expect(v.weight, `weight after ${k.toString()} doublings`).toBe(k <= 61 ? 3n * (1n << BigInt(k)) - 1n : MAX_WEIGHT);
      expect(v.depth).toBe(k);
    }
    expect(Value.array([v, v]).ok, "one doubling too many").toBe(false);
    // maps add one per entry and the key's bytes: {a: x, b: x} weighs 1 + 2(2 + w)
    let m: Value = Value.null;
    let expected = 1n;
    for (let k = 1; k <= MAX_DEPTH; k++) {
      m = map([
        ["a", m],
        ["b", m],
      ]);
      expected = k === 1 ? 1n : saturate(2n * expected + 5n);
      expect(m.weight, `map weight after ${k.toString()} doublings`).toBe(expected);
    }
    expect(m.weight).toBe(MAX_WEIGHT);
  });
});

describe("budgeted encoding", { timeout: 60_000 }, () => {
  it("agrees with the encoder on every vector value, and no encoding is shorter than its weight", () => {
    for (const v of vectorValues()) {
      const full = expectOk(cbor.encode(v), "encodes");
      const n = full.length;
      expect(BigInt(n) >= v.weight, `${hexOf(full)}: ${n.toString()} bytes under weight ${v.weight.toString()}`).toBe(true);
      const within = expectOk(cbor.encodeWithin(v, n), "at the exact length");
      expect(hexOf(within)).toBe(hexOf(full));
      expect(within.buffer.byteLength, "no more than the limit is held").toBeLessThanOrEqual(n);
      expect(expectOk(cbor.encodedLengthWithin(v, n), "length")).toBe(n);
      const over = cbor.encodeWithin(v, n - 1);
      expect(over.ok, "one byte short").toBe(false);
      if (!over.ok) {
        expect(over.error, "the limit, and nothing measured").toEqual({ kind: "TooLarge", limit: n - 1 });
      }
      expect(cbor.encodedLengthWithin(v, n - 1).ok).toBe(false);
    }
  });

  it("refuses a shared expansion without expanding it", () => {
    const ms = elapsed(() => {
      // 2^60 leaves in 60 arrays: refused by weight alone
      const dag = doubled(text("a"), 60);
      expect(cbor.encodeWithin(dag, 1 << 20)).toEqual({ ok: false, error: { kind: "TooLarge", limit: 1 << 20 } });
      expect(cbor.encodedLengthWithin(dag, 1 << 20).ok).toBe(false);
      // within the weight bound but over in bytes (each 2^64 - 1 weighs 2 and takes 9 bytes): refused by the byte count
      const ints = doubled(int(2n ** 64n - 1n), 17);
      expect(ints.weight < 1n << 20n, "passes the weight check").toBe(true);
      const e = cbor.encodeWithin(ints, 1 << 20);
      expect(e, "refused at the limit").toEqual({ ok: false, error: { kind: "TooLarge", limit: 1 << 20 } });
      expect(expectOk(cbor.encodedLengthWithin(ints, 1 << 21), "counted")).toBe(expectOk(cbor.encode(ints), "encodes").length);
    });
    expect(ms).toBeLessThan(HANG);
  });

  it("refuses a saturated weight with the limit alone", () => {
    const saturated = doubled(text("a"), MAX_DEPTH);
    expect(saturated.weight).toBe(MAX_WEIGHT);
    // a limit past the ceiling is the ceiling: an encoding is built in one array
    expect(cbor.encodeWithin(saturated, Number.MAX_SAFE_INTEGER)).toEqual({ ok: false, error: { kind: "TooLarge", limit: cbor.MAX_ENCODED_BYTES } });
    expect(cbor.encodedLengthWithin(saturated, Infinity)).toEqual({ ok: false, error: { kind: "TooLarge", limit: cbor.MAX_ENCODED_BYTES } });
    expect(valueCommitmentWithin(saturated, 2 ** 40)).toEqual({ ok: false, error: { kind: "TooLarge", limit: cbor.MAX_ENCODED_BYTES } });
    expect(cbor.MAX_ENCODED_BYTES).toBe(2 ** 31 - 9);
    // and so is a content hash's, streamed or not: refused from the weight before anything is hashed
    const tag = expectOk(DomainTag.of("dilf4s/test/v1"), "tag");
    expect(expectOk(TaggedHash.of("SHA-256", tag), "tagged").contentWithin(saturated, Infinity)).toEqual({ ok: false, error: { kind: "TooLarge", limit: cbor.MAX_ENCODED_BYTES } });
    expect(valueCommitmentWithin(saturated, 100)).toEqual({ ok: false, error: { kind: "TooLarge", limit: 100 } });
  });

  it("the unbudgeted forms are budgeted at the ceiling: a typed refusal, never a thrown allocation failure", () => {
    const tag = expectOk(DomainTag.of("dilf4s/test/v1"), "tag");
    const refused = { ok: false, error: { kind: "TooLarge", limit: cbor.MAX_ENCODED_BYTES } };
    // 2^40 leaves: a weight over the ceiling, refused before anything is allocated
    const dag = doubled(text("a"), 40);
    const ms = elapsed(() => {
      expect(cbor.encode(dag)).toEqual(refused);
      expect(valueCommitment(dag)).toEqual(refused);
      expect(expectOk(TaggedHash.of("SHA-256", tag), "a tagged hash").content(dag)).toEqual(refused);
    });
    expect(ms).toBeLessThan(HANG);
    // and a small value encodes as before
    expect(hexOf(expectOk(cbor.encode(text("a")), "encodes"))).toBe("6161");
  });

  it("reads an odd limit as a whole number of bytes, never as unbounded", () => {
    const v = text("abc");
    expect(expectOk(cbor.encodeWithin(v, 4.9), "4 bytes").length).toBe(4);
    for (const limit of [Number.NaN, -1, -Infinity, 3.99]) {
      const r = cbor.encodeWithin(v, limit);
      expect(r.ok, `limit ${limit.toString()}`).toBe(false);
      expect(r.ok ? undefined : r.error, `limit ${limit.toString()}`).toEqual({ kind: "TooLarge", limit: limit === 3.99 ? 3 : 0 });
    }
    expect(expectOk(cbor.encodeWithin(v, Infinity), "Infinity is the largest limit").length).toBe(4);
  });

  it("streams integers: every power of two and its neighbours as the reference encodes them", () => {
    /** Materialised bytes, as the original encoder built them. */
    const reference = (n: bigint): string => {
      const negative = n < 0n;
      const m = negative ? -1n - n : n;
      const major = negative ? 1 : 0;
      if (m < 2n ** 64n) {
        const hexArg = (len: number): string => m.toString(16).padStart(2 * len, "0");
        const head = m < 24n ? (major * 32 + Number(m)).toString(16).padStart(2, "0") : "";
        if (head !== "") return head;
        const [info, len] = m < 0x100n ? [24, 1] : m < 0x10000n ? [25, 2] : m < 0x100000000n ? [26, 4] : [27, 8];
        return (major * 32 + info).toString(16).padStart(2, "0") + hexArg(len);
      }
      const hex = m.toString(16);
      const body = hex.length % 2 === 0 ? hex : `0${hex}`;
      const length = expectOk(cbor.encodeWithin(bytesValue(bytes(body)), Number.MAX_SAFE_INTEGER), "bytes");
      return (negative ? "c3" : "c2") + hexOf(length);
    };
    for (let e = 0n; e <= 4096n; e += e < 80n ? 1n : 61n) {
      for (const n of [2n ** e - 1n, 2n ** e, 2n ** e + 1n, -(2n ** e) + 1n, -(2n ** e), -(2n ** e) - 1n]) {
        const v = int(n);
        const encoded = hexOf(expectOk(cbor.encode(v), "encodes"));
        expect(encoded, `±2^${e.toString()}`).toBe(reference(n));
        expect(hexOf(expectOk(cbor.encodeWithin(v, encoded.length / 2), "budgeted"))).toBe(encoded);
        const back = expectOk(cbor.decode(expectOk(cbor.encode(v), "encodes")), "decodes");
        expect(back.kind === "int" && back.value === n, "round trip").toBe(true);
      }
    }
  });

  // a wider bignum is refused from its length, before it is built (integer-width.test.ts)
  it("encodes and decodes the widest integer", () => {
    const n = -(1n << BigInt(MAX_INTEGER_BITS)) + 12345n;
    const encoded = expectOk(cbor.encode(int(n)), "encodes");
    expect(encoded.length).toBe(4157);
    const back = expectOk(cbor.decode(encoded), "decodes");
    expect(back.kind === "int" && back.value === n).toBe(true);
  });
});

describe("rendering and commitments", { timeout: 60_000 }, () => {
  it("renderWithin agrees with render on every vector value, and no JSON is shorter (in UTF-8) than its weight", () => {
    let rendered = 0;
    // each value with no JSON form: its bounded preview, the SHA-256 of its canonical encoding (its exact identity) and
    // its refusal
    const unrendered: [string, string, RenderError][] = [];
    for (const v of vectorValues()) {
      const r = json.renderWithin(v, json.MAX_RENDER_BYTES);
      if (!r.ok) {
        expect(json.renderWithin(v, Number.MAX_SAFE_INTEGER)).toEqual(r);
        unrendered.push([inspect(v), createHash("sha256").update(expectOk(cbor.encode(v), "encodes")).digest("hex"), r.error]);
        continue;
      }
      const n = utf8Bytes(r.value);
      expect(BigInt(n) >= v.weight, `${r.value}: ${n.toString()} bytes under weight ${v.weight.toString()}`).toBe(true);
      expect(json.renderWithin(v, n)).toEqual(r);
      const over = json.renderWithin(v, n - 1);
      expect(over, r.value).toEqual({ ok: false, error: { kind: "TooLarge", limit: n - 1 } });
      rendered++;
    }
    // every other value renders; these, in the order read (one value twice: two cases of the file hold it)
    const unrenderable = (what: NotJson): RenderError => ({ kind: "Canonical", cause: { kind: "NotJsonRepresentable", what } });
    expect(unrendered, "the values with no JSON form").toStrictEqual([
      ["h''", "c3641f8544d7c02f3580b07c0f9887f0c6a27ff5ab1d4a3e29caf197cfc299ae", unrenderable("bytes")],
      ["h'01020304'", "6e13c579b2d74a80a017dc7ec52c23fa8be41b88b7d4322c4cdcaa65658acac1", unrenderable("bytes")],
      ["1/3", "60d29de8575b065c025652de31cb1b86797011fdefe311ef8acf1dbe7f31c3a8", unrenderable("non-terminating rational")],
      ["-1180591620717411303424/3", "747f4c8b3ea62fcaf9e21ea96c506921d1b6b988012f143b35e0f48dee9f68fd", unrenderable("non-terminating rational")],
      ["<rational of 33219/2 bits>", "40cdc0b8aac4f65b8b3d26ffcf3ffcbec930725ba45d057efaad461a557f6382", unrenderable("over-long number")],
      ["<rational of 33219/2 bits>", "5e976f25871c8a7fa2d70e3ef5db1a939855f606751c8db96bcf70dff8734d3e", unrenderable("non-terminating rational")],
      ["<rational of 2/33219 bits>", "9eb0db55b20f4bf7470fb4b515288375d1897b789364d400ae471ceead00375e", unrenderable("non-terminating rational")],
      ["<rational of 33219/33218 bits>", "2618e04d41cd97354bbb18f9e0d84ec31c521adac7c3451e1d5c9dd878be1408", unrenderable("non-terminating rational")],
      ["<rational of 1/10002 bits>", "a5473fdfb0c92f1281ffcccc7c89fbb4edea5b1ab4c5494f47d1563879202458", unrenderable("over-long number")],
      ["<rational of 33219/2 bits>", "40cdc0b8aac4f65b8b3d26ffcf3ffcbec930725ba45d057efaad461a557f6382", unrenderable("over-long number")],
      ["<rational of 1/33218 bits>", "1f452343f6980962e21a5c2178580c0ced91954c9cb91ffa7bd016e5186de212", unrenderable("over-long number")],
    ]);
    expect(rendered, "the values rendered").toBe(VECTOR_VALUES - unrendered.length);
  });

  it("refuses to render, commit to or hash a shared expansion without expanding it", () => {
    const dag = doubled(text("a"), 60);
    const tag = expectOk(DomainTag.of("dilf4s/test/v1"), "tag");
    const ms = elapsed(() => {
      expect(json.renderWithin(dag, 1 << 20)).toEqual({ ok: false, error: { kind: "TooLarge", limit: 1 << 20 } });
      const r = json.renderWithin(dag, json.MAX_RENDER_BYTES);
      expect(!r.ok && r.error.kind, "the default limit holds too").toBe("TooLarge");
      expect(valueCommitmentWithin(dag, 1 << 20)).toEqual({ ok: false, error: { kind: "TooLarge", limit: 1 << 20 } });
      expect(expectOk(TaggedHash.of("SHA-256", tag), "a tagged hash").contentWithin(dag, 1 << 20).ok).toBe(false);
      // a commitment over the ceiling by its weight alone is refused before any part of the prefix is read
      const unread = new Proxy([Uint8Array.of(1)], { get: (t, name) => (name === "0" ? expect.unreachable("a prefix part read") : (Reflect.get(t, name) as unknown)) });
      expect(hashCommitment("SHA-256", unread, dag)).toEqual({ ok: false, error: { kind: "TooLarge", limit: cbor.MAX_ENCODED_BYTES } });
      // a doubling under the weight bound but over in JSON (each 2^64 - 1 weighs 2 and takes 20 digits)
      const ints = doubled(int(2n ** 64n - 1n), 16);
      expect(ints.weight < 1n << 20n, "passes the weight check").toBe(true);
      const e = json.renderWithin(ints, 1 << 20);
      expect(e).toEqual({ ok: false, error: { kind: "TooLarge", limit: 1 << 20 } });
    });
    expect(ms).toBeLessThan(HANG);
  });

  it("never takes a limit past what a string can hold", () => {
    // 2^10 MiB of text in 10 arrays and one 1 MiB text: past the string ceiling, so refused at once, never thrown
    const big = doubled(text("x".repeat(1 << 20)), 10);
    for (const limit of [Infinity, 2 ** 31, Number.MAX_SAFE_INTEGER]) {
      expect(json.renderWithin(big, limit)).toEqual({ ok: false, error: { kind: "TooLarge", limit: json.MAX_RENDER_BYTES } });
    }
  });

  it("counts escaped text and keys before escaping them", () => {
    // every escape form, quotes, and one, two, three and four UTF-8 bytes
    const all = `${Array.from({ length: 0x20 }, (_, c) => String.fromCharCode(c)).join("")}"\\/aé€😀\u007f`;
    for (const v of [text(all), map([[all, text(all)]]), array([text(all), map([["\n", int(1n)]])])]) {
      const r = expectOk(json.renderWithin(v, json.MAX_RENDER_BYTES), "renders");
      const n = utf8Bytes(r);
      expect(json.renderWithin(v, n), "at the exact length").toEqual({ ok: true, value: r });
      expect(json.renderWithin(v, n - 1).ok, "one byte short").toBe(false);
    }
    // NUL escapes to six bytes: refused by the escaped length, counted rather than built
    const nuls = text("\u0000".repeat(200_000));
    expect(json.renderWithin(nuls, 200_001)).toEqual({ ok: false, error: { kind: "TooLarge", limit: 200_001 } });
    const key = map([["\u0000".repeat(200_000), int(1n)]]);
    expect(json.renderWithin(key, 200_010)).toEqual({ ok: false, error: { kind: "TooLarge", limit: 200_010 } });
  });

  it("a budgeted commitment is the commitment, within its limit, tag included", () => {
    const tag = expectOk(DomainTag.of("dilf4s/test/v1"), "tag");
    const h = expectOk(TaggedHash.of("SHA-256", tag), "a tagged hash");
    for (const v of [text("a"), bytesValue(Uint8Array.of(1, 2, 3)), array([int(1n), Value.null]), bytesValue(new Uint8Array(0))]) {
      const c = expectOk(valueCommitment(v), "encodes");
      expect(hexOf(expectOk(valueCommitmentWithin(v, c.length), "fits"))).toBe(hexOf(c));
      const over = valueCommitmentWithin(v, c.length - 1);
      expect(over, "the caller's limit, tag included").toEqual({ ok: false, error: { kind: "TooLarge", limit: c.length - 1 } });
      const n = expectOk(cbor.encode(v), "encodes").length;
      expect(hexOf(expectOk(h.contentWithin(v, n), "content"))).toBe(hexOf(expectOk(h.content(v), "encodes")));
      expect(h.contentWithin(v, n - 1).ok).toBe(false);
    }
  });
});

describe("equality", { timeout: 60_000 }, () => {
  it("is content equality, on every vector value and its decoded copy", () => {
    const values = vectorValues();
    for (const v of values) expect(equals(v, expectOk(cbor.decode(expectOk(cbor.encode(v), "encodes")), "copy")), inspect(v)).toBe(true);
    for (const [i, a] of values.entries()) {
      const b = values[(i * 7919 + 13) % values.length] ?? a;
      expect(equals(a, b), `${inspect(a)} = ${inspect(b)}`).toBe(hexOf(expectOk(cbor.encode(a), "encodes")) === hexOf(expectOk(cbor.encode(b), "encodes")));
    }
    expect(Value.equals(array([text("x"), int(1n)]), array([text("x"), int(1n)]))).toBe(true);
    expect(equals(array([text("x"), int(1n)]), array([text("x"), int(2n)]))).toBe(false);
    expect(equals(map([["k", int(1n)]]), map([["l", int(1n)]])), "keys differ").toBe(false);
    expect(equals(int(1n), boolValue(true)), "kinds differ, same weight").toBe(false);
  });

  it("of shared values never expands them", () => {
    const ms = elapsed(() => {
      // separately built, so no part is shared between them: 2^60 leaves each
      const a = doubled(text("a"), 60);
      const b = doubled(text("a"), 60);
      expect(equals(a, b), "content-equal DAGs").toBe(true);
      // one leaf differs, at the bottom of the second half: the first half is proven equal once, then skipped
      const c = array([doubled(text("a"), 59), doubled(array([text("a"), text("b")]), 58)]);
      expect(c.weight, "same weight, so no early refusal").toBe(a.weight);
      expect(c.depth).toBe(a.depth);
      expect(equals(a, c), "one differing leaf").toBe(false);
      expect(equals(c, a), "either way round").toBe(false);
      const mapDag = (leaf: Value): Value =>
        Array.from({ length: 60 }).reduce<Value>(
          (v) =>
            map([
              ["k", v],
              ["l", v],
            ]),
          leaf,
        );
      expect(equals(mapDag(int(1n)), mapDag(int(1n))), "equal map DAGs").toBe(true);
      expect(equals(mapDag(int(1n)), mapDag(int(2n))), "unequal map DAGs").toBe(false);
    });
    expect(ms).toBeLessThan(HANG);
  });

  it("compares each pair of large payloads once", () => {
    const n = 10_000;
    const mib = 1 << 20;
    // separately built (outside the timing), equal: without the memo, n arrays cost n full comparisons of 1 MiB
    const kinds: (readonly [string, () => Value])[] = [
      ["texts", () => text("x".repeat(mib))],
      ["byte strings", () => bytesValue(new Uint8Array(mib).fill(7))],
      ["integers", () => int((1n << BigInt(MAX_INTEGER_BITS)) - 1n)],
    ];
    for (const [what, make] of kinds) {
      const [a, b] = [make(), make()];
      const [single, other] = [array([a]), array([b])];
      const [many, others] = [array(new Array<Value>(n).fill(a)), array(new Array<Value>(n).fill(b))];
      const one = elapsed(() => {
        expect(equals(single, other), what).toBe(true);
      });
      const all = elapsed(() => {
        expect(equals(many, others), what).toBe(true);
      });
      // a ratio, so load slows both sides alike: unmemoised it would be about n
      expect(all, `${what}: ${all.toFixed(1)} ms for ${n.toString()} against ${one.toFixed(1)} ms for one`).toBeLessThan((n / 10) * Math.max(one, 1));
    }
    const other = array(new Array<Value>(n).fill(text(`y${"x".repeat(mib - 1)}`)));
    expect(equals(array(new Array<Value>(n).fill(text("x".repeat(mib)))), other), "a differing text").toBe(false);
  });
});

describe("inspect", { timeout: 60_000 }, () => {
  it("shows a small value in full, through toString and util.inspect too", () => {
    const small = map([
      ["a", array([int(1n), text("x")])],
      ["b", bytesValue(Uint8Array.of(0, 255))],
      ["c", expectOk(Value.number(1n, 3n), "1/3")],
    ]);
    expect(inspect(small)).toBe(`{"a": [1, "x"], "b": h'00ff', "c": 1/3}`);
    expect(String(small)).toBe(inspect(small));
    expect(nodeInspect(small)).toBe(inspect(small));
    expect(inspect(int(1n << 300n))).toBe("<int of 301 bits>");
  });

  it("is bounded however often a part repeats, and however large or deep a value is", () => {
    const ms = elapsed(() => {
      const shown = inspect(doubled(text("a"), 60));
      expect(shown.length).toBeLessThan(64 * DEBUG_BUDGET);
      expect(shown).toContain("…");
      const big = inspect(array([text("x".repeat(1 << 20))]));
      expect(big).toBe("[…]");
      const deep = Array.from({ length: MAX_DEPTH }).reduce<Value>((v) => array([v]), Value.null);
      const nested = inspect(deep);
      expect(nested).toBe(`${"[".repeat(DEBUG_DEPTH)}…${"]".repeat(DEBUG_DEPTH)}`);
    });
    expect(ms).toBeLessThan(HANG);
  });
});

describe("stack safety", { timeout: 60_000 }, () => {
  it("every walk takes the deepest value without recursion", () => {
    const deepArray = Array.from({ length: MAX_DEPTH }).reduce<Value>((v) => array([v, int(1n)]), Value.null);
    const deepMap = Array.from({ length: MAX_DEPTH }).reduce<Value>((v) => map([["k", v]]), int(1n));
    for (const v of [deepArray, deepMap]) {
      const encoded = expectOk(cbor.encode(v), "encodes");
      expect(equals(v, expectOk(cbor.decode(encoded), "decodes"))).toBe(true);
      expect(json.renderWithin(v, json.MAX_RENDER_BYTES).ok).toBe(true);
      expect(expectOk(json.parse(expectOk(json.renderWithin(v, json.MAX_RENDER_BYTES), "renders")), "parses").weight).toBe(v.weight);
    }
  });
});
