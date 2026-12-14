import { describe, expect, it } from "vitest";

import { BLOOM_TAG, BloomFilter, cbor, DomainTag, fromHex, models, ok, taggedHash, Value, type BloomError, type Result, type TypeMismatch } from "../src/index.js";
import { argumentType, receiverType } from "../src/internal.js";
import { expectOk, hexOf, loadVectors } from "./vectors.js";

/** shared/vectors/bloom_v1.json (docs/specs/bloom.md): every section, each row's outcome compared whole. */
const vectors = loadVectors("bloom_v1.json", models.bloomVectors.BloomVectors);

const bytes = (hex: string): Uint8Array => expectOk(fromHex(hex), hex);
const valueOf = (hex: string): Value => expectOk(cbor.decode(bytes(hex)), hex);
const encoded = (f: BloomFilter): string => hexOf(cbor.encode(expectOk(f.encode(), "encode")));
const decoded = (hex: string): BloomFilter => expectOk(BloomFilter.decode(valueOf(hex)), hex);
const outcome = <T>(r: Result<T, BloomError | TypeMismatch>): "accepted" | { readonly error: BloomError | TypeMismatch } => (r.ok ? "accepted" : { error: r.error });

/** `x` as a `T`, past the types, as a JavaScript caller passes it. */
const bad = (x: unknown): never => x as never;

describe("bloom_v1.json", () => {
  it("indices are the double hashes of the tagged digest", () => {
    expect(vectors.indices).toHaveLength(6);
    for (const row of vectors.indices) {
      const item = bytes(row.item);
      expect(hexOf(BloomFilter.digest(item)), row.item).toBe(row.digest);
      expect(expectOk(BloomFilter.indices(Number(row.m), Number(row.k), item), row.item), `${row.item} in ${row.m.toString()} bits`).toEqual(row.indices.map(Number));
    }
  });

  it("the digest is core's tagged hash under the tag", () => {
    const tag = expectOk(DomainTag.of(BLOOM_TAG), "the tag");
    for (const item of [new Uint8Array(0), Uint8Array.of(0x61, 0x62, 0x63), new Uint8Array(100).fill(0xff)]) {
      expect(BloomFilter.digest(item)).toStrictEqual(taggedHash("SHA-256", tag, item));
    }
  });

  it("filters encode, count and answer their queries", () => {
    expect(vectors.filters.map((r) => r.name)).toEqual([
      "an empty ledger filter",
      "a ledger filter of three items",
      "the least filter, 64 bits and one hash, of 40 items: false positives",
      "a ledger filter of typed values",
      "4096 bits and 32 hashes, of one item",
    ]);
    for (const row of vectors.filters) {
      const empty = expectOk(BloomFilter.empty(Number(row.m), Number(row.k)), row.name);
      expect(empty.isEmpty(), row.name).toStrictEqual(ok(true));
      const withItems = expectOk(empty.add(row.items.map(bytes)), row.name);
      const f = expectOk(withItems.addValues(row.values.map(valueOf)), row.name);
      expect(encoded(f), row.name).toBe(row.cbor);
      expect(f.setBits(), row.name).toStrictEqual(ok(Number(row.setBits)));
      expect(f.isEmpty(), row.name).toStrictEqual(ok(row.setBits === 0n));
      expect(empty.setBits(), `${row.name}: adding left the empty filter as it was`).toStrictEqual(ok(0));
      for (const q of row.itemQueries) expect(f.contains(bytes(q.item)), `${row.name}: item ${q.item}`).toStrictEqual({ ok: true, value: q.contains });
      for (const q of row.valueQueries) expect(f.containsValue(valueOf(q.value)), `${row.name}: value ${q.value}`).toStrictEqual({ ok: true, value: q.contains });
    }
  });

  it("combinations are the union and the intersection, or both one Mismatch", () => {
    expect(vectors.combinations.map((r) => r.name)).toEqual([
      "two ledger filters sharing an item",
      "an empty ledger filter and one of an item",
      "filters of 2048 and 1024 bits: refused",
      "filters of 4 and 3 hashes: refused",
    ]);
    for (const row of vectors.combinations) {
      const [left, right] = [decoded(row.left), decoded(row.right)];
      const [union, intersect] = [left.union(right), left.intersect(right)];
      if (union.ok && intersect.ok) {
        expect({ union: encoded(union.value), intersect: encoded(intersect.value) }, row.name).toStrictEqual(row.outcome);
      } else {
        expect(union, `${row.name}: the union`).toStrictEqual({ ok: false, error: "error" in row.outcome ? row.outcome.error : undefined });
        expect(intersect, `${row.name}: the intersection`).toStrictEqual(union);
      }
    }
  });

  it("params are accepted, or refused whole, the bits first", () => {
    expect(vectors.params).toHaveLength(16);
    for (const row of vectors.params) {
      const f = BloomFilter.empty(Number(row.m), Number(row.k));
      expect(outcome(f), `m ${row.m.toString()} k ${row.k.toString()}`).toStrictEqual(row.outcome);
      if (f.ok) expect([f.value.bits, f.value.hashes, expectOk(f.value.bytes(), "bytes").length]).toEqual([Number(row.m), Number(row.k), Number(row.m) / 8]);
    }
  });

  it("decodings refuse the shape, the fields, the bits, the hashes, then the length", () => {
    expect(vectors.decodings.map((r) => r.name)).toEqual([
      "a ledger filter of two items",
      "the least filter, empty",
      "an array: not a map",
      "null: not a map",
      "a map without b",
      "a map with a fourth key",
      "a map of m, k and c",
      "precedence: a map without b, whose m is text: the shape first",
      "an m that is text",
      "a k that is bytes",
      "a b that is text",
      "an m of 2^31, past 32 bits",
      "a k of -2^31 - 1, past 32 bits",
      "an m of -2^31, within 32 bits",
      "precedence: an m of 100, and a b that is text: the fields first",
      "an m of 100, not a power of two",
      "an m of 2^25, over the most bits",
      "precedence: an m of 100, and a k of 0: the bits first",
      "a k of 0",
      "a k of 33",
      "precedence: a k of 0, and an empty b: the hashes first",
      "a b one byte short",
      "a b one byte long",
      "an empty b for 2048 bits",
    ]);
    for (const row of vectors.decodings) {
      const f = BloomFilter.decode(valueOf(row.cbor));
      expect(outcome(f), row.name).toStrictEqual(row.outcome);
      if (f.ok) expect(encoded(f.value), `${row.name}: re-encodes to the same bytes`).toBe(row.cbor);
    }
  });
});

describe("the coverage gate of conformance.md §6", () => {
  /** Every kind of the family, keyed by the kind union: a kind added to the schema does not compile until listed. */
  const KINDS: Record<BloomError["kind"], true> = { InvalidBits: true, InvalidHashes: true, Mismatch: true, ByteLength: true, InvalidFields: true, InvalidShape: true };

  it("every BloomError kind has a row", () => {
    const outcomes = [...vectors.params.map((r) => r.outcome), ...vectors.decodings.map((r) => r.outcome), ...vectors.combinations.map((r) => r.outcome)];
    const refused = new Set(outcomes.flatMap((o) => (o !== "accepted" && "error" in o ? [o.error.kind] : [])));
    expect(Object.keys(KINDS).filter((k) => !refused.has(k as BloomError["kind"]))).toEqual([]);
  });
});

describe("what a caller passes past the types is refused, never thrown on or misread", () => {
  const ledger = BloomFilter.ledger();
  const notAFilter = { ok: false, error: receiverType("bloomFilter") };

  it("parameters that are not numbers with integer values, the bits checked first", () => {
    expect(BloomFilter.empty(bad("2048"), 4)).toStrictEqual({ ok: false, error: argumentType("wholeNumber", 0) });
    expect(BloomFilter.empty(2048, bad(4.5))).toStrictEqual({ ok: false, error: argumentType("wholeNumber", 1) });
    expect(BloomFilter.empty(bad(Number.NaN), bad(4n))).toStrictEqual({ ok: false, error: argumentType("wholeNumber", 0) });
    expect(BloomFilter.indices(2048, 4, bad("abc"))).toStrictEqual({ ok: false, error: argumentType("bytes", 2) });
    expect(BloomFilter.indices(32, bad(null), new Uint8Array(0))).toStrictEqual({ ok: false, error: argumentType("wholeNumber", 1) });
    expect(BloomFilter.digest(bad([1, 2]))).toStrictEqual({ ok: false, error: argumentType("bytes", 0) });
    expect(BloomFilter.decode(bad({ kind: "map" }))).toStrictEqual({ ok: false, error: argumentType("value", 0) });
  });

  it("a parameter past the 32-bit range is held saturated, and -0 as 0", () => {
    const bits = (actual: number): unknown => ({ ok: false, error: { kind: "InvalidBits", actual, minimum: 64, maximum: 16777216 } });
    expect(BloomFilter.empty(2 ** 40, 4)).toStrictEqual(bits(2147483647));
    expect(BloomFilter.empty(-(2 ** 40), 4)).toStrictEqual(bits(-2147483648));
    expect(BloomFilter.empty(-0, 4)).toStrictEqual(bits(0));
    expect(BloomFilter.empty(2048, 2 ** 53)).toStrictEqual({ ok: false, error: { kind: "InvalidHashes", actual: 2147483647, maximum: 32 } });
  });

  it("items and values that are not arrays of their type", () => {
    expect(ledger.add(bad(new Uint8Array(1)))).toStrictEqual({ ok: false, error: argumentType("array", 0) });
    expect(ledger.add(bad([new Uint8Array(1), "x"]))).toStrictEqual({ ok: false, error: argumentType("bytes", 0, 1) });
    expect(ledger.addValues(bad([Value.null, { kind: "null" }]))).toStrictEqual({ ok: false, error: argumentType("value", 0, 1) });
    expect(ledger.contains(bad("abc"))).toStrictEqual({ ok: false, error: argumentType("bytes", 0) });
    expect(ledger.containsValue(bad(null))).toStrictEqual({ ok: false, error: argumentType("value", 0) });
  });

  it("an argument that is not a filter BloomFilter made, a Proxy of one included", () => {
    const refused = { ok: false, error: argumentType("bloomFilter", 0) };
    for (const other of [null, {}, Object.create(BloomFilter.prototype) as unknown, new Proxy(ledger, {}), { bits: 2048, hashes: 4, bytes: new Uint8Array(256) }]) {
      expect(ledger.union(bad(other))).toStrictEqual(refused);
      expect(ledger.intersect(bad(other))).toStrictEqual(refused);
    }
  });

  it("a receiver that is not a filter: every method refuses it", () => {
    const forged = Object.create(BloomFilter.prototype) as BloomFilter;
    const built = Reflect.construct(BloomFilter, [Symbol("not the key"), 2048, 4, new Uint8Array(256).fill(0xff)]) as BloomFilter;
    for (const r of [forged, built, new Proxy(ledger, {})]) {
      expect(r.add([])).toStrictEqual(notAFilter);
      expect(r.addValues([])).toStrictEqual(notAFilter);
      expect(r.contains(new Uint8Array(0))).toStrictEqual(notAFilter);
      expect(r.containsValue(Value.null)).toStrictEqual(notAFilter);
      expect(r.union(ledger)).toStrictEqual(notAFilter);
      expect(r.intersect(ledger)).toStrictEqual(notAFilter);
      expect(r.encode()).toStrictEqual(notAFilter);
      expect(r.setBits()).toStrictEqual(notAFilter);
      expect(r.isEmpty()).toStrictEqual(notAFilter);
      expect(r.bytes()).toStrictEqual(notAFilter);
    }
    expect([built.bits, built.hashes], "built without the key, nothing of the caller's is kept").toEqual([0, 0]);
  });

  it("the bytes handed out are a copy, and a caller's item is read once, when it is added", () => {
    const item = Uint8Array.of(1, 2, 3);
    const f = expectOk(ledger.add([item]), "add");
    const copy = expectOk(f.bytes(), "bytes");
    copy.fill(0);
    item.fill(0);
    expect(f.setBits()).toStrictEqual(ok(4));
    expect(f.contains(Uint8Array.of(1, 2, 3))).toStrictEqual({ ok: true, value: true });
    expect(ledger.isEmpty(), "the ledger filter added to is as it was").toStrictEqual(ok(true));
  });

  it("an item is copied when its slot is read: a later element's getter that changes it changes nothing", () => {
    const first = Uint8Array.of(1, 2, 3);
    const items: Uint8Array[] = [first];
    Object.defineProperty(items, 1, {
      get: () => {
        first.fill(9);
        return Uint8Array.of(4);
      },
      enumerable: true,
    });
    const added = expectOk(ledger.add(items), "add");
    const expected = expectOk(ledger.add([Uint8Array.of(1, 2, 3), Uint8Array.of(4)]), "add the items as they were read");
    expect(expectOk(added.bytes(), "bytes")).toEqual(expectOk(expected.bytes(), "bytes"));
  });

  it("the class and its prototype are frozen, as is every filter", () => {
    expect([Object.isFrozen(BloomFilter), Object.isFrozen(BloomFilter.prototype), Object.isFrozen(BloomFilter.ledger())]).toEqual([true, true, true]);
  });
});
