import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { cbor, codec, describeFailure, json, MapValue, MAX_DEPTH, Preview, Value, type HostType, type Result, type SchemaReason } from "../src/index.js";
import type { Codec } from "../src/codec.js";
import { boolValue, expectOk, int } from "./vectors.js";

const { defer, leaf, optional, record, required, textMap, uint, union, alternative, vector } = codec;

/** The native stack's depth here: every frame, with the trace limit lifted for these tests. */
/** A refused encoding, and why. */
const mismatched = (reason: SchemaReason): unknown => ({ ok: false, error: { kind: "TypeMismatch", reason } });
/** A part of the value encoded that is not `expected`, the host type its codec takes. */
const notA = (expected: HostType): unknown => mismatched({ kind: "ValueType", expected });
/** `uint`'s refusal of -1. */
const belowZero = mismatched({ kind: "IntegerRange", negative: true, bits: 1, lower: { kind: "Exact", value: 0n }, upper: { kind: "Exact", value: (1n << 64n) - 1n } });

const stackDepth = (): number => (new Error().stack ?? "").split("\n").length;

/** A leaf that writes and reads an integer, noting the native stack's depth each time it runs. */
function probe(seen: number[]): Codec<bigint> {
  return leaf(
    (n) => {
      seen.push(stackDepth());
      return Value.int(n);
    },
    (v) => {
      seen.push(stackDepth());
      return v.kind === "int" ? codec.ok(v.value) : codec.decodeFailure({ kind: "ExpectedType", expected: ["int"], actual: v.kind });
    },
  );
}

/** `n` arrays around `x`: the codec nests a vector per level, `n` deep. */
type Nested = bigint | readonly Nested[];

function nestedVectors(n: number, inner: Codec<bigint>): Codec<Nested> {
  return Array.from({ length: n }).reduce<Codec<Nested>>((c) => vector(c, 1, 1), inner);
}

const nestedValue = (n: number, x: bigint): Nested => Array.from({ length: n }).reduce<Nested>((v) => [v], x);

/** A recursive schema through a record, a vector, a text map and references. */
interface Node {
  readonly items?: readonly Node[];
  readonly fields?: ReadonlyMap<string, Node>;
  readonly leaf?: bigint;
}

function nodeCodec(inner: Codec<bigint>): Codec<Node> {
  const node: Codec<Node> = record<Node>({
    items: optional("i", vector(defer(() => node), 0, null)),
    fields: optional("f", textMap(defer(() => node))),
    leaf: optional("l", inner),
  });
  return node;
}

/** `n` nodes, alternately through an array and a map, ending in a leaf: depth 2n - 1. */
const chain = (n: number): Node =>
  Array.from({ length: n - 1 }, (_, i) => i).reduce<Node>((inner, i) => (i % 2 === 0 ? { items: [inner] } : { fields: new Map([["k", inner]]) }), { leaf: 7n });

describe("codecs walk iteratively", { timeout: 60_000 }, () => {
  const limit = Error.stackTraceLimit;
  beforeAll(() => {
    Error.stackTraceLimit = Infinity;
  });
  afterAll(() => {
    Error.stackTraceLimit = limit;
  });

  it("a leaf runs at the same native depth under one vector or under 256 (the depth bound)", () => {
    const shallow: number[] = [];
    const deep: number[] = [];
    const one = nestedVectors(1, probe(shallow));
    const bound = nestedVectors(MAX_DEPTH, probe(deep));
    const encoded = expectOk(bound.encode(nestedValue(MAX_DEPTH, 5n)), "256 arrays encode");
    expect(encoded.depth).toBe(MAX_DEPTH);
    expect(expectOk(bound.decode(encoded), "and decode")).toEqual(nestedValue(MAX_DEPTH, 5n));
    expect(expectOk(one.decode(expectOk(one.encode(nestedValue(1, 5n)), "one array")), "decodes")).toEqual([5n]);
    expect(deep).toHaveLength(2);
    expect(deep, "encode, then decode, at the depth of one level").toEqual(shallow);
    // one level more is refused before it is written
    expect(nestedVectors(MAX_DEPTH + 1, uint).encode(nestedValue(MAX_DEPTH + 1, 5n))).toEqual({ ok: false, error: { kind: "DepthExceeded", limit: MAX_DEPTH } });
  });

  it("a recursive schema through records, vectors, text maps and references runs at one native depth", () => {
    const shallow: number[] = [];
    const deep: number[] = [];
    const n = MAX_DEPTH / 2; // 128 nodes: depth 255, the deepest a node chain reaches
    const node = nodeCodec(probe(deep));
    const value = expectOk(node.encode(chain(n)), "128 nodes encode");
    expect(value.depth).toBe(2 * n - 1);
    // decoded maps are the codec's own ReadonlyMap: compared by what they encode to
    const again = expectOk(nodeCodec(uint).encode(expectOk(node.decode(value), "and decode")), "re-encodes");
    expect(Value.equals(again, value)).toBe(true);
    const one = nodeCodec(probe(shallow));
    expect(expectOk(one.decode(expectOk(one.encode(chain(1)), "one node")), "decodes")).toEqual(chain(1));
    expect(deep).toHaveLength(2);
    expect(deep).toEqual(shallow);
  });

  it("a vector and a text map of 100,000 parts encode and decode", () => {
    const n = 100_000;
    const xs = Array.from({ length: n }, (_, i) => BigInt(i));
    const many = vector(uint, 0, null);
    const v = expectOk(many.encode(xs), "a long array");
    expect(v.kind === "array" && v.items.length).toBe(n);
    expect(expectOk(many.decode(v), "decodes")).toEqual(xs);
    const keyed = textMap(uint);
    const m = new Map(xs.map((x) => [`k${x.toString()}`, x] as const));
    const back = expectOk(keyed.decode(expectOk(keyed.encode(m), "a wide map")), "decodes");
    expect(back.size).toBe(n);
    expect(back.get("k99999")).toBe(99999n);
    expect([...back.keys()].slice(0, 3)).toEqual(["k0", "k1", "k2"]);
  });
});

describe("what the walks read and refuse", () => {
  interface Inner {
    readonly x: bigint;
    readonly y?: bigint;
  }
  const Inner: Codec<Inner> = record<Inner>({ x: required("x", uint), y: optional("why", uint) });
  interface Outer {
    readonly list: readonly Inner[];
    readonly byName: ReadonlyMap<string, Inner>;
  }
  const Outer: Codec<Outer> = record<Outer>({ list: required("list", vector(Inner, 0, 2)), byName: required("by-name", textMap(Inner)) });

  const decoded = (r: Result<unknown, Parameters<typeof describeFailure>[0]>): string => (r.ok ? "decoded" : describeFailure(r.error));
  const map = (entries: readonly (readonly [string, Value])[]): Value => expectOk(Value.map(entries), "map");
  const array = (items: readonly Value[]): Value => expectOk(Value.array(items), "array");
  const inner = (x: Value): Value => map([["x", x]]);

  it("a refusal names the path to it, outermost first", () => {
    const bad = map([
      ["list", array([inner(int(1n)), inner(boolValue(true))])],
      ["by-name", map([])],
    ]);
    expect(decoded(Outer.decode(bad))).toBe("list.[1].x: expected int, got bool");
    const badKey = map([
      ["list", array([])],
      ["by-name", map([["n", map([["x", int(1n)], ["why", int(-1n)]])]])],
    ]);
    expect(decoded(Outer.decode(badKey))).toBe("by-name.n.why: a negative integer of 1 bits outside 0..18446744073709551615");
  });

  it("a record refuses unknown keys first, then a missing field, at itself", () => {
    expect(decoded(Inner.decode(map([["z", int(1n)]])))).toBe('<root>: 1 unknown key, the first "z" (UTF-8 length 1)');
    expect(decoded(Inner.decode(map([["why", int(1n)]])))).toBe('<root>: missing required key "x"');
    const nested = map([
      ["list", array([map([])])],
      ["by-name", map([])],
    ]);
    expect(decoded(Outer.decode(nested))).toBe('list.[0]: missing required key "x"');
  });

  it("an absent optional field reads as undefined and is not written", () => {
    const r = expectOk(Inner.decode(inner(int(3n))), "decodes");
    expect(r).toEqual({ x: 3n, y: undefined });
    expect(Object.keys(r)).toEqual(["x", "y"]);
    const back = expectOk(Inner.encode(r), "encodes");
    expect(back.kind === "map" && back.keys()).toEqual(["x"]);
  });

  it("encoding refuses the first field in schema order, and a vector's size before its parts", () => {
    const uintEnds = { lower: { kind: "Exact", value: 0n }, upper: { kind: "Exact", value: (1n << 64n) - 1n } } as const;
    // x before y: -1 by its sign and magnitude's bit length, 1, and -2 by 2
    expect(Inner.encode({ x: -1n, y: -2n })).toStrictEqual(mismatched({ kind: "IntegerRange", negative: true, bits: 1, ...uintEnds }));
    expect(Inner.encode({ x: 1n, y: -2n })).toStrictEqual(mismatched({ kind: "IntegerRange", negative: true, bits: 2, ...uintEnds }));
    // the vector's size, before its third element is read
    expect(Outer.encode({ list: [{ x: 1n }, { x: 2n }, { x: -1n }], byName: new Map() })).toStrictEqual(mismatched({ kind: "ArrayLength", actual: 3n, lower: 0, upper: 2 }));
    expect(record<{ readonly l: readonly bigint[] }>({ l: required("l", vector(uint, 2, null)) }).encode({ l: [1n] })).toStrictEqual(mismatched({ kind: "ArrayLength", actual: 1n, lower: 2 }));
  });

  it("a union tells its alternatives apart, and refuses what fits none without throwing", () => {
    interface A {
      readonly a: bigint;
    }
    interface B {
      readonly b: bigint;
    }
    type U = A | B | "none";
    const A: Codec<A> = record<A>({ a: required("a", uint) });
    const B: Codec<B> = record<B>({ b: required("b", uint) });
    const U: Codec<U> = union<U>("U", [alternative(defer(() => A), [["a"], ["a"]], [["a"], ["a"]]), alternative(defer(() => B), [["b"], ["b"]], [["b"], ["b"]])], ["none"]);
    const NoText: Codec<A | B> = union<A | B>("NoText", [alternative(A, [["a"], ["a"]], [["a"], ["a"]]), alternative(B, [["b"], ["b"]], [["b"], ["b"]])], []);
    expect(expectOk(U.decode(expectOk(U.encode({ b: 2n }), "b")), "decodes")).toEqual({ b: 2n });
    expect(expectOk(U.decode(expectOk(U.encode("none"), "text")), "decodes")).toBe("none");
    expect(U.encode({ a: 1n, b: 2n })).toStrictEqual(mismatched({ kind: "NoAlternative", choiceName: Preview.of("U") }));
    // a text that is none of the texts
    expect(U.encode("some" as U)).toStrictEqual(mismatched({ kind: "UnknownTextAlternative", actual: Preview.of("some") }));
    // a text where no text alternative exists (outside the type): a refusal, never a TypeError
    expect(NoText.encode("a" as unknown as A)).toStrictEqual(mismatched({ kind: "NoAlternative", choiceName: Preview.of("NoText") }));
    expect(U.decode(boolValue(true))).toEqual({ ok: false, error: { path: [], reason: { kind: "ExpectedType", expected: ["map", "text"], actual: "bool" } } });
    expect(decoded(U.decode(boolValue(true)))).toBe("<root>: expected map or text, got bool");
  });

  it("a union reads the fields of every alternative in UTF-16 order, once per alternative it tries", () => {
    interface Z {
      readonly z: bigint;
    }
    interface A {
      readonly a?: bigint;
      readonly b: bigint;
    }
    const Z: Codec<Z> = record<Z>({ z: required("z", uint) });
    const A: Codec<A> = record<A>({ a: optional("a", uint), b: required("b", uint) });
    const U: Codec<Z | A> = union<Z | A>("U", [alternative(Z, [["z"], ["z"]], [["z"], ["z"]]), alternative(A, [["b"], ["a", "b"]], [["b"], ["a", "b"]])], []);
    const read: string[] = [];
    const value = {
      get z(): undefined {
        read.push("z");
        return undefined;
      },
      get b(): bigint {
        read.push("b");
        return 2n;
      },
      get a(): undefined {
        read.push("a");
        return undefined;
      },
    } as unknown as A;
    expect(expectOk(U.encode(value), "encodes").kind).toBe("map");
    // a probe in sorted order for each alternative tried (Z, then A); then the record reads its fields in schema order
    expect(read).toEqual(["a", "b", "z", "a", "b", "z", "a", "b"]);
  });

  it("a map's entries are read from its iterator, each entry's key and value as it is read, all before any value", () => {
    const shared: [string, bigint] = ["", 0n];
    const reused: ReadonlyMap<string, bigint> = {
      *[Symbol.iterator]() {
        for (const [k, v] of [["a", 1n], ["b", 2n]] as const) {
          shared[0] = k;
          shared[1] = v;
          yield shared;
        }
      },
    } as unknown as ReadonlyMap<string, bigint>;
    const v = expectOk(textMap(uint).encode(reused), "an iterator that reuses its entry");
    expect(v.kind === "map" && v.entries()).toEqual([
      ["a", int(1n)],
      ["b", int(2n)],
    ]);
    // the values are taken in the encoded keys' order, which only every key decides: a refused value stops the
    // encoding, never the reading, which has ended
    let after = false;
    const read: ReadonlyMap<string, bigint> = {
      *[Symbol.iterator]() {
        yield ["a", -1n];
        after = true;
        yield ["b", 1n];
      },
    } as unknown as ReadonlyMap<string, bigint>;
    expect(textMap(uint).encode(read)).toStrictEqual(belowZero);
    expect(after).toBe(true);
    // an entry refused as it is read comes before any value: the reading, then the values
    const late: ReadonlyMap<string, bigint> = {
      *[Symbol.iterator]() {
        yield ["a", -1n];
        yield [1, 1n];
      },
    } as unknown as ReadonlyMap<string, bigint>;
    expect(textMap(uint).encode(late)).toStrictEqual(notA("text"));
  });

  it("a map's values are taken in the canonical order of the encoded keys, whatever order its iterator gives them in", () => {
    const zeros = textMap(codec.intRange(0n, 0n));
    const outside = (bits: number): unknown => mismatched({ kind: "IntegerRange", negative: false, bits, lower: { kind: "Exact", value: 0n }, upper: { kind: "Exact", value: 0n } });
    // "z"'s encoding is shorter than "aa"'s, so it is written first, and its value taken first, in either order given
    const both: readonly (readonly [string, bigint])[] = [
      ["aa", 1n],
      ["z", 5n],
    ];
    expect(zeros.encode(new Map(both)), "the shorter key's first").toStrictEqual(outside(3));
    expect(zeros.encode(new Map([...both].reverse())), "given the other way").toStrictEqual(outside(3));
    // the map's own node (1), then "z"'s value (1) and key (2), before "aa"'s value is taken
    const first = new Map([
      ["aa", 1n],
      ["z", 0n],
    ]);
    expect(codec.encodeWithin(zeros, first, 1n), "at the shorter key's value").toStrictEqual({ ok: false, error: { kind: "TooLarge", limit: 1 } });
    expect(codec.encodeWithin(zeros, first, 3n), "at the shorter key").toStrictEqual({ ok: false, error: { kind: "TooLarge", limit: 3 } });
    expect(codec.encodeWithin(zeros, first, 4n), "then the longer key's value").toStrictEqual(outside(1));
    expect(
      codec.encodeWithin(
        zeros,
        new Map([
          ["aa", 0n],
          ["z", 5n],
        ]),
        3n,
      ),
      "a refused value at the shorter key before the longer passes the budget",
    ).toStrictEqual(outside(3));
    // one UTF-8 length in code-point order; the UTF-8 length, never the UTF-16 one; code-point order, never UTF-16
    // order, where a supplementary code point meets one in U+E000..U+FFFF; and an unpaired surrogate as its own code
    // point, three bytes long, refused once every value is encoded
    const pairs: readonly (readonly [readonly (readonly [string, bigint])[], unknown])[] = [
      [
        [
          ["b", 1n],
          ["a", 5n],
        ],
        outside(3),
      ],
      [
        [
          ["\u{1F600}", 5n],
          ["abc", 1n],
        ],
        outside(1),
      ],
      [
        [
          ["\u{10000}", 5n],
          ["\uE000a", 1n],
        ],
        outside(1),
      ],
      [
        [
          ["abcd", 1n],
          ["\uD800", 5n],
          ["ab", 0n],
        ],
        outside(3),
      ],
      [
        [
          ["\uE000", 1n],
          ["\uD800", 5n],
        ],
        outside(3),
      ],
      [
        [
          ["\uD800", 0n],
          ["a", 0n],
        ],
        { ok: false, error: { kind: "UnpairedSurrogate" } },
      ],
    ];
    for (const [entries, refused] of pairs) expect(zeros.encode(new Map(entries)), JSON.stringify(entries.map(([k]) => k))).toStrictEqual(refused);
    // every value within it: the encoding, its keys in that order, at its weight and one under
    const fits = new Map([
      ["aa", 0n],
      ["z", 0n],
    ]);
    const written = expectOk(MapValue.of([["z", int(0n)], ["aa", int(0n)]]), "the map");
    expect(cbor.encode(expectOk(codec.encodeWithin(zeros, fits, 8n), "at its weight")), "its encoding").toStrictEqual(cbor.encode(written));
    expect(codec.encodeWithin(zeros, fits, 7n), "the longer key past it").toStrictEqual({ ok: false, error: { kind: "TooLarge", limit: 7 } });
  });

  it("a map's refusal at its close is the first in the encoded keys' order: a repeated key, or an unpaired surrogate", () => {
    const zeros = textMap(codec.intRange(0n, 0n));
    const given = (entries: readonly (readonly [string, bigint])[]): ReadonlyMap<string, bigint> =>
      ({ [Symbol.iterator]: () => entries[Symbol.iterator]() }) as unknown as ReadonlyMap<string, bigint>;
    const repeated = { ok: false, error: { kind: "DuplicateKey", key: Preview.of("a") } };
    // "bb" repeats first as given, "a" first in the encoded keys' order
    const twice: readonly (readonly [string, bigint])[] = [
      ["bb", 0n],
      ["a", 0n],
      ["bb", 0n],
      ["a", 0n],
    ];
    expect(zeros.encode(given(twice)), "two repeated keys").toStrictEqual(repeated);
    // the unpaired surrogate's key, three bytes, comes after "a" and its repeat
    const lone: readonly (readonly [string, bigint])[] = [
      ["\ud800", 0n],
      ["a", 0n],
      ["a", 0n],
    ];
    expect(zeros.encode(given(lone)), "a repeated key and an unpaired surrogate").toStrictEqual(repeated);
  });

  it("a map's iterable is read no further than the entries the map could encode, every SDK's count: an endless one is refused, and closed", () => {
    const nested = textMap(textMap(codec.any));
    // "a"'s map drops a null under a key of 2^24 - 12 bytes, which leaves the allowance 10: room for 5 dropped entries
    // at 2 each. Within a budget of 20, "b"'s map opens with 15 left: room for 7 kept ones. So 12 entries in all
    const spent = new Map([["k".repeat(Number(codec.DEFAULT_ENCODING_WEIGHT) - 12), Value.null]]);
    const log: string[] = [];
    const counted = (entry: (i: number) => readonly [string, unknown] | undefined): ReadonlyMap<string, Value> =>
      ({
        [Symbol.iterator]: () => {
          let i = 0;
          return {
            next: () => {
              log.push("next");
              const e = entry(i++);
              return e === undefined ? { done: true, value: undefined } : { done: false, value: e };
            },
            return: () => {
              log.push("return");
              return { done: true, value: undefined };
            },
          };
        },
      }) as unknown as ReadonlyMap<string, Value>;
    const within = (b: ReadonlyMap<string, Value>): unknown =>
      codec.encodeWithin(
        nested,
        new Map([
          ["a", spent],
          ["b", b],
        ]),
        20n,
      );
    const reads = (n: number): readonly string[] => Array.from({ length: n }, () => "next");
    const tooLarge = { ok: false, error: { kind: "TooLarge", limit: 20 } };
    // 12 entries are read whole: the first in the encoded keys' order ("k10", given last) is refused, not the count
    const keyed = (count: number) => (i: number): readonly [string, unknown] | undefined =>
      i < count ? [`k${String(9 + count - i)}`, i === count - 1 ? "not a value" : int(0n)] : undefined;
    expect(within(counted(keyed(12))), "12 entries, the most it could encode").toStrictEqual(notA("value"));
    expect(log, "read to their end").toStrictEqual(reads(13));
    log.length = 0;
    expect(within(counted(keyed(13))), "13 entries").toStrictEqual(tooLarge);
    expect(log, "the 13th refused before its key and value are read, and the iterator closed").toStrictEqual([...reads(13), "return"]);
    log.length = 0;
    expect(within(counted(() => ["k", int(0n)])), "an endless iterable").toStrictEqual(tooLarge);
    expect(log, "read as far as the 13th").toStrictEqual([...reads(13), "return"]);
  });

  it("a codec made by hand keeps its own checks wherever it is composed", () => {
    // a codec spread from uint, its methods replaced to refuse zero: its shape is still uint's
    const nonZero: Codec<bigint> = {
      ...uint,
      encode: (n, depth) => (n === 0n ? codec.typeMismatch({ kind: "IntegerRange", negative: false, bits: 0, lower: { kind: "Exact", value: 1n } }) : uint.encode(n, depth)),
      decode: (v) => (v.kind === "int" && v.value === 0n ? codec.decodeFailure({ kind: "IntegerRange", negative: false, bits: 0, lower: { kind: "Exact", value: 1n } }) : uint.decode(v)),
    };
    const many = vector(nonZero, 0, null);
    const zero = mismatched({ kind: "IntegerRange", negative: false, bits: 0, lower: { kind: "Exact", value: 1n } });
    expect(many.encode([1n, 0n])).toStrictEqual(zero);
    expect(decoded(many.decode(array([int(1n), int(0n)])))).toBe("[1]: an integer of 0 bits outside 1..");
    const inRecord = record<{ readonly n: bigint }>({ n: required("n", nonZero) });
    expect(inRecord.encode({ n: 0n })).toStrictEqual(zero);
    expect(decoded(defer(() => nonZero).decode(int(0n)))).toBe("<root>: an integer of 0 bits outside 1..");
  });

  it("an iterator's next is read once, when the container is opened", () => {
    const producer = new Map([
      ["a", 1n],
      ["b", 2n],
    ])[Symbol.iterator]();
    let reads = 0;
    const iterator = {
      get next() {
        reads++;
        return reads === 1 ? producer.next.bind(producer) : () => ({ done: true, value: undefined });
      },
    };
    const m = { [Symbol.iterator]: () => iterator } as unknown as ReadonlyMap<string, bigint>;
    const v = expectOk(textMap(uint).encode(m), "encodes");
    expect(v.kind === "map" && v.keys()).toEqual(["a", "b"]);
    expect(reads).toBe(1);
  });

  it("a refused value leaves no iterator to close: each map's is read to its end, the outer before the inner", () => {
    const closed: string[] = [];
    function* entries(name: string, items: readonly (readonly [string, unknown])[]): Generator<readonly [string, unknown]> {
      try {
        yield* items;
      } finally {
        closed.push(name);
      }
    }
    const inner = { [Symbol.iterator]: () => entries("inner", [["x", -1n]]) } as unknown as ReadonlyMap<string, bigint>;
    const outer = { [Symbol.iterator]: () => entries("outer", [["m", inner]]) } as unknown as ReadonlyMap<string, ReadonlyMap<string, bigint>>;
    expect(textMap(textMap(uint)).encode(outer)).toStrictEqual(belowZero);
    expect(closed).toEqual(["outer", "inner"]);
  });

  it("a chain of 10,000 references resolves each reference once, for good, whichever way it is first walked", () => {
    let resolved = 0;
    const chain = Array.from({ length: 10_000 }).reduce<Codec<bigint>>(
      (inner) =>
        defer(() => {
          resolved++;
          return inner;
        }),
      uint,
    );
    const v = expectOk(chain.encode(5n), "encodes");
    expect(resolved).toBe(10_000);
    expect(expectOk(chain.decode(v), "decodes")).toBe(5n);
    expect(resolved, "a reference resolved once is not resolved again").toBe(10_000);
  });

  it("a reference to itself, through no container, is refused instead of looping", () => {
    const loop: Codec<bigint> = defer(() => loop);
    expect(loop.encode(1n)).toStrictEqual(mismatched({ kind: "Misuse", misuse: "circularCodec" }));
    expect(loop.decode(int(1n))).toStrictEqual({ ok: false, error: { path: [], reason: { kind: "Misuse", misuse: "circularCodec" } } });
    expect(decoded(loop.decode(int(1n)))).toBe("<root>: the codec refers to itself without reading or writing a container");
  });

  it("the compiler checks a record's fields against its type", () => {
    // @ts-expect-error a field's codec reads its property's type
    record<{ readonly a: string }>({ a: required("a", uint) });
    // @ts-expect-error every property has a field
    record<{ readonly a: string; readonly b: string }>({ a: required("a", codec.text) });
    // @ts-expect-error an optional property has an optional field
    record<{ readonly a?: string }>({ a: required("a", codec.text) });
    // @ts-expect-error a field's type is exactly its property's: a narrower codec does not write a wider type
    record<{ readonly a: string }>({ a: required("a", codec.literalText("x")) });
    expect(true).toBe(true);
  });

  it("an explicit wider type argument is unchecked and acts as a cast (Codec is bivariant, deliberately)", () => {
    // this compiles: if Codec's variance changes, this line fails to typecheck, and the change is a deliberate one
    const cast = record<{ readonly a: string }>({ a: required<string>("a", codec.literalText("x")) });
    // at run time the literal codec still refuses any value but its literal, as its decoder does
    expect(cast.encode({ a: "y" })).toStrictEqual(mismatched({ kind: "TextLiteral", expected: Preview.of("x"), actual: Preview.of("y") }));
    const v = expectOk(cast.encode({ a: "x" }), "its literal");
    expect(expectOk(json.renderWithin(v, json.MAX_RENDER_BYTES), "renders")).toBe('{"a":"x"}');
  });

  it("a value that does not match its static type is refused, never thrown on (a JavaScript caller, a cast)", () => {
    const bad = (x: unknown): never => x as never;
    // leaves: a part of the value not of the host type the codec takes, at the root or nested: never an argument
    expect(codec.bool.encode(bad(1))).toStrictEqual(notA("boolean"));
    expect(codec.vector(codec.bool, 0, null).encode(bad([true, "yes"]))).toStrictEqual(notA("boolean"));
    expect(codec.record<{ readonly b: boolean }>({ b: codec.required("b", codec.bool) }).encode(bad({ b: null }))).toStrictEqual(notA("boolean"));
    expect(uint.encode(bad(5))).toStrictEqual(notA("integer"));
    expect(codec.bytes.encode(bad("00ff"))).toStrictEqual(notA("bytes"));
    expect(codec.text.encode(bad(7))).toStrictEqual(notA("text"));
    expect(codec.matching("0|[1-9][0-9]*").encode(bad(7))).toStrictEqual(notA("text"));
    expect(codec.literalText("x").encode(bad(7))).toStrictEqual(notA("text"));
    expect(codec.literalInt(7n).encode(bad(7))).toStrictEqual(notA("integer"));
    // a value of the host type, other than the literal: the literal and the integer's bit length
    expect(codec.literalInt(7n).encode(bad(8n))).toStrictEqual(mismatched({ kind: "IntegerLiteral", expected: { kind: "Exact", value: 7n }, negative: false, actualBits: 4 }));
    expect(codec.intEnum("E", [["a", 1n]] as const).encode(bad(1))).toStrictEqual(notA("text"));
    expect(codec.intEnum("E", [["a", 1n]] as const).encode(bad("b"))).toStrictEqual(mismatched({ kind: "UnknownEnumCase", enumName: Preview.of("E") }));
    expect(codec.any.encode(bad({ kind: "int" }))).toStrictEqual(notA("value"));
    expect(codec.oneOfText(bad(1), ["a"])).toStrictEqual(notA("text"));
    expect(codec.safeInteger(0n, 10n).encode(bad(1.5))).toStrictEqual(notA("wholeNumber"));
    expect(codec.safeInteger(0n, 10n).encode(11)).toStrictEqual(mismatched({ kind: "IntegerRange", negative: false, bits: 4, lower: { kind: "Exact", value: 0n }, upper: { kind: "Exact", value: 10n } }));
    expect(codec.preview.encode(bad("a"))).toStrictEqual(notA("preview"));
    expect(codec.sizedBytes(2, 3).encode(Uint8Array.of(1))).toStrictEqual(mismatched({ kind: "ByteLength", actual: 1n, lower: 2, upper: 3 }));
    expect(codec.sizedText(0, 1).encode("é")).toStrictEqual(mismatched({ kind: "TextLength", actual: 2, lower: 0, upper: 1 }));
    expect(codec.matching("0|[1-9][0-9]*").encode("01")).toStrictEqual(mismatched({ kind: "PatternMismatch", pattern: "0|[1-9][0-9]*", actual: Preview.of("01") }));
    // the encoder's payload is the decoder's for the same text, the text previewed
    const decodedPattern = codec.matching("0|[1-9][0-9]*").decode(expectOk(Value.text("01"), "text"));
    expect(decodedPattern.ok ? undefined : decodedPattern.error.reason).toStrictEqual({ kind: "PatternMismatch", pattern: "0|[1-9][0-9]*", actual: Preview.of("01") });
    // containers and records
    expect(vector(uint, 0, null).encode(bad("ab"))).toStrictEqual(notA("array"));
    expect(textMap(uint).encode(bad(5))).toStrictEqual(notA("map"));
    expect(textMap(uint).encode(bad(new Map([[1, 1n]])))).toStrictEqual(notA("text"));
    const r = record<{ readonly a: bigint }>({ a: required("a", uint) });
    for (const x of [null, undefined, 5, "a"]) expect(r.encode(bad(x)), String(x)).toStrictEqual(notA("record"));
    expect(r.encode(bad({}))).toStrictEqual(notA("integer"));
    expect(codec.hasFields(bad(null), [], [], ["a"])).toBe(false);
    // decoding something that is not a canonical value
    for (const x of [null, undefined, 5, { kind: "map" }]) {
      expect(r.decode(bad(x)), typeof x).toEqual({ ok: false, error: { path: [], reason: { kind: "Misuse", misuse: "notAValue" } } });
      expect(codec.decodeWithin(r, bad(x), 10n).ok).toBe(false);
      expect(codec.fields(bad(x), ["a"]).ok).toBe(false);
      expect(codec.selectAlternative(bad(x), [], []).ok).toBe(false);
    }
    expect(codec.decodeWithin(r, Value.null, bad(10))).toEqual({ ok: false, error: { path: [], reason: { kind: "Misuse", misuse: "weightBudget" } } });
    // rendering
    expect(json.renderWithin(bad(null), 100)).toStrictEqual({ ok: false, error: { kind: "Canonical", cause: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "value", position: 0 } } } });
    expect(json.renderWithin(Value.null, bad("100"))).toStrictEqual({ ok: false, error: { kind: "Canonical", cause: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "number", position: 1 } } } });
  });

  it("a map key that is not text is refused, and the map's iterator is closed, as for...of closes it for a throw", () => {
    const log: string[] = [];
    const m = { [Symbol.iterator]: () => logged("keys", [[1, 1n]], log) } as unknown as ReadonlyMap<string, bigint>;
    expect(textMap(uint).encode(m)).toStrictEqual(notA("text"));
    expect(log).toEqual(["return-keys"]);
  });

  it("when caller code throws as a value is encoded, the error propagates, and no iterator is open: each was read to its end", () => {
    const closed: string[] = [];
    function* items(name: string, xs: readonly unknown[]): Generator {
      try {
        yield* xs;
      } finally {
        closed.push(name);
      }
    }
    // a hand-made codec that throws on its second element, inside a map inside a map
    const boom: Codec<bigint> = {
      ...uint,
      encode: (n, depth) => {
        if (n === 2n) throw new Error("caller code threw");
        return uint.encode(n, depth);
      },
    };
    const inner = { [Symbol.iterator]: () => items("inner", [["a", 1n], ["b", 2n], ["c", 3n]]) } as unknown as ReadonlyMap<string, bigint>;
    // a map read through its own iterator, which notes when it is closed
    const outer = { [Symbol.iterator]: () => items("outer", [["x", inner], ["y", inner]]) } as unknown as ReadonlyMap<string, ReadonlyMap<string, bigint>>;
    const nested = textMap(textMap(boom));
    expect(() => nested.encode(outer)).toThrow("caller code threw");
    expect(closed).toEqual(["outer", "inner"]);
  });
});

/** A hand-written iterator over `xs` that logs `return` calls, and can throw from `next` or `return`. */
function logged(name: string, xs: readonly unknown[], log: string[], opts: { readonly nextThrowsAt?: number; readonly returnThrows?: string; readonly done?: unknown } = {}): Iterator<unknown> {
  let i = 0;
  return {
    next() {
      if (opts.nextThrowsAt === i) throw new Error(`next-${name}`);
      const v = xs[i];
      i++;
      return i <= xs.length ? { done: false, value: v } : ({ done: opts.done ?? true, value: undefined } as IteratorResult<unknown>);
    },
    return() {
      log.push(`return-${name}`);
      if (opts.returnThrows !== undefined) throw new Error(opts.returnThrows);
      return { done: true, value: undefined };
    },
  };
}

/** `uint`, made by hand, throwing on 2. */
const throwsOnTwo: Codec<bigint> = {
  ...codec.uint,
  encode: (n, depth) => {
    if (n === 2n) throw new Error("E1");
    return codec.uint.encode(n, depth);
  },
};

describe("closing iterators as for...of does", () => {
  // maps are read through their iterators; vectors by index (see "a vector is read by index")
  const nested = (element: Codec<bigint>): Codec<ReadonlyMap<string, ReadonlyMap<string, bigint>>> => textMap(textMap(element));
  /** A map read through the iterator `it` makes. */
  const iterable = <T>(it: () => Iterator<unknown>): ReadonlyMap<string, T> => ({ [Symbol.iterator]: it }) as unknown as ReadonlyMap<string, T>;

  it("an iterator read to its end is never closed: not on completion, nor for a value refused or thrown after", () => {
    const log: string[] = [];
    const a = iterable<bigint>(() => logged("a", [["k", 1n]], log));
    const b = iterable<bigint>(() => logged("b", [["k", 1n], ["l", 3n]], log));
    expect(nested(uint).encode(iterable(() => logged("outer", [["a", a], ["b", b]], log))).ok).toBe(true);
    expect(log).toEqual([]);
    const thrown: string[] = [];
    const a2 = iterable<bigint>(() => logged("a", [["k", 1n]], thrown));
    const b2 = iterable<bigint>(() => logged("b", [["k", 1n], ["l", 2n]], thrown));
    expect(() => nested(throwsOnTwo).encode(iterable(() => logged("outer", [["a", a2], ["b", b2]], thrown)))).toThrow("E1");
    expect(thrown).toEqual([]);
    const refused: string[] = [];
    const a3 = iterable<bigint>(() => logged("a", [["k", 1n]], refused));
    const b3 = iterable<bigint>(() => logged("b", [["k", 1n], ["l", -1n]], refused));
    expect(nested(uint).encode(iterable(() => logged("outer", [["a", a3], ["b", b3]], refused)))).toStrictEqual(belowZero);
    expect(refused).toEqual([]);
  });

  it("an entry refused as it is read closes its iterator, and a return() that throws surfaces its error, the outer read already", () => {
    const log: string[] = [];
    const inner = iterable<bigint>(() => logged("inner", [["k", 1n], [1, 2n]], log, { returnThrows: "E2" }));
    expect(() => nested(uint).encode(iterable(() => logged("outer", [["i", inner]], log)))).toThrow("E2");
    expect(log).toEqual(["return-inner"]);
    // a value the reading never reaches: the return() before it
    const both: string[] = [];
    const inner2 = iterable<bigint>(() => logged("inner", [["k", -1n], [1, 2n]], both, { returnThrows: "E2" }));
    expect(() => nested(uint).encode(iterable(() => logged("outer", [["i", inner2]], both, { returnThrows: "E3" })))).toThrow("E2");
    expect(both).toEqual(["return-inner"]);
  });

  it("an iterator whose next() threw is not closed, and none around it is open", () => {
    const log: string[] = [];
    const inner = iterable<bigint>(() => logged("inner", [["k", 1n], ["l", 3n]], log, { nextThrowsAt: 1 }));
    expect(() => nested(uint).encode(iterable(() => logged("outer", [["i", inner]], log)))).toThrow("next-inner");
    expect(log).toEqual([]);
  });

  it("a map entry that is not an array is refused, never destructured, and closes its iterator", () => {
    for (const [i, entry] of [5, null, "ab", new Set(["a", 1n])].entries()) {
      const log: string[] = [];
      const m = iterable<bigint>(() => logged("map", [entry], log));
      expect(textMap(uint).encode(m), `entry ${i.toString()}`).toStrictEqual(notA("mapEntry"));
      expect(log, `entry ${i.toString()}`).toEqual(["return-map"]);
    }
  });

  it("an iterable whose iterator for...of could not open is refused before anything is read, its method read once", () => {
    const broken = [{}, { [Symbol.iterator]: 5 }, { [Symbol.iterator]: () => 5 }, { [Symbol.iterator]: () => ({ next: 5 }) }];
    for (const m of broken) expect(textMap(uint).encode(m as unknown as ReadonlyMap<string, bigint>)).toStrictEqual(notA("iterable"));
    const traps: string[] = [];
    const watched = new Proxy(new Map([["a", 1n]]), {
      has: (t, name) => {
        traps.push(`has ${String(name)}`);
        return Reflect.has(t, name);
      },
      get: (t, name) => {
        traps.push(`get ${String(name)}`);
        const v: unknown = Reflect.get(t, name, t);
        return typeof v === "function" ? (v as (...args: unknown[]) => unknown).bind(t) : v;
      },
    });
    expect(expectOk(textMap(uint).encode(watched), "a Proxy of a Map").kind).toBe("map");
    expect(traps, "Symbol.iterator read once, and no has trap").toEqual(["get Symbol(Symbol.iterator)"]);
  });

  it("a return that is not a function is skipped, as an absent one is", () => {
    const it = { next: () => ({ done: false, value: [1, 1n] }), return: 5 };
    expect(textMap(uint).encode(iterable(() => it as unknown as Iterator<unknown>))).toStrictEqual(notA("text"));
  });

  it("any truthy done ends the walk", () => {
    const log: string[] = [];
    const v = expectOk(textMap(uint).encode(iterable(() => logged("a", [["k", 1n], ["l", 3n]], log, { done: "yes" }))), "encodes");
    expect(v.kind === "map" && v.size).toBe(2);
    expect(log).toEqual([]);
  });

  it("a depth that is not a safe integer from 0 is refused before anything is read, never a RangeError", () => {
    type R = readonly R[];
    const R: Codec<R> = vector(defer(() => R), 0, null);
    const deep = Array.from({ length: 200_000 }).reduce<R>((v) => [v], []);
    for (const depth of [-200_010, -1, 0.5, Number.NaN, Number.NEGATIVE_INFINITY, Number.POSITIVE_INFINITY, 2 ** 53]) {
      // the depth is encode's second argument
      expect(R.encode(deep, depth), String(depth)).toStrictEqual(mismatched({ kind: "ArgumentType", expected: "safeSize", position: 1 }));
    }
    expect(R.encode(deep)).toEqual({ ok: false, error: { kind: "DepthExceeded", limit: MAX_DEPTH } });
    expect(R.encode(deep, MAX_DEPTH)).toEqual({ ok: false, error: { kind: "DepthExceeded", limit: MAX_DEPTH } });
    // nothing of the value is touched: not a map's iterator, an array's length, nor a record's getters
    const touched: string[] = [];
    const watchedMap = iterable<bigint>(() => {
      touched.push("iterator");
      return logged("watched", [], touched);
    });
    const watchedArray = new Proxy([1n], {
      get: (t, name) => {
        touched.push(`array ${String(name)}`);
        return Reflect.get(t, name) as unknown;
      },
    });
    const record1 = record<{ readonly a: bigint }>({ a: required("a", uint) });
    const getter = {
      get a(): bigint {
        touched.push("getter");
        return 1n;
      },
    };
    for (const depth of [-1, Number.NaN]) {
      expect(textMap(uint).encode(watchedMap, depth).ok).toBe(false);
      expect(vector(uint, 0, null).encode(watchedArray, depth).ok).toBe(false);
      expect(record1.encode(getter, depth).ok).toBe(false);
    }
    expect(touched).toEqual([]);
  });

  it("a value's getter that throws on a result is not followed by return(), as for...of does not close for it", () => {
    const log: string[] = [];
    const it: Iterator<unknown> = {
      next: () =>
        ({
          done: false,
          get value(): unknown {
            throw new Error("value getter");
          },
        }) as IteratorResult<unknown>,
      return: () => {
        log.push("return");
        return { done: true, value: undefined };
      },
    };
    expect(() => textMap(uint).encode(iterable(() => it))).toThrow("value getter");
    expect(log).toEqual([]);
  });

  it("an iterator result that is not an object is refused, that iterator left open and none around it open", () => {
    for (const result of [7, null, undefined, "x"]) {
      const log: string[] = [];
      const bad: Iterator<unknown> = {
        next: () => result as unknown as IteratorResult<unknown>,
        return: () => {
          log.push("return-bad");
          return { done: true, value: undefined };
        },
      };
      const inner = iterable<bigint>(() => bad);
      expect(nested(uint).encode(iterable(() => logged("outer", [["i", inner]], log))), String(result)).toStrictEqual(notA("iteratorResult"));
      expect(log).toEqual([]);
    }
  });
});

describe("a vector is read by index", () => {
  it("its length is read once and each item once, never through its iterator, so the size checked is the size written", () => {
    const one = Object.assign([1n], { [Symbol.iterator]: () => [1n, 2n, 3n][Symbol.iterator]() });
    const v = expectOk(vector(uint, 0, 1).encode(one), "one element, whatever its iterator yields");
    expect(v.kind === "array" && v.items.length).toBe(1);
    const reads: string[] = [];
    const watched = new Proxy([1n, 2n], {
      get: (t, name) => {
        reads.push(String(name));
        return Reflect.get(t, name) as unknown;
      },
    });
    expect(vector(uint, 0, null).encode(watched).ok).toBe(true);
    expect(reads).toEqual(["length", "0", "1"]);
  });

  it("a length that is not a number is refused without being converted", () => {
    const converted: string[] = [];
    for (const length of ["1", { valueOf: () => converted.push("valueOf") }, Symbol("length")]) {
      const proxy = new Proxy([1n], { get: (t, name) => (name === "length" ? length : (Reflect.get(t, name) as unknown)) });
      expect(vector(uint, 0, null).encode(proxy)).toStrictEqual(notA("array"));
    }
    expect(converted).toEqual([]);
  });

  it("a hand-made codec that gives a non-value is refused wherever it is placed, the root too, as a misused codec", () => {
    const five: Codec<bigint> = { ...uint, encode: () => ({ ok: true, value: 5 as unknown as Value }) };
    expect(five.encode(1n).ok, "the codec itself").toBe(true);
    const refused = mismatched({ kind: "Misuse", misuse: "encodedNotAValue" });
    expect(record<{ readonly a: bigint }>({ a: required("a", five) }).encode({ a: 1n }), "a record's field").toStrictEqual(refused);
    expect(vector(five, 0, null).encode([1n]), "an array's element").toStrictEqual(refused);
    expect(textMap(five).encode(new Map([["k", 1n]])), "a text map's value").toStrictEqual(refused);
    expect(vector(defer(() => five), 0, null).encode([1n]), "behind a reference").toStrictEqual(refused);
    expect(defer(() => five).encode(1n), "at the root").toStrictEqual(refused);
  });
});
