import { once } from "node:events";
import { runInNewContext } from "node:vm";
import { Worker } from "node:worker_threads";

import { describe, expect, it } from "vitest";

import {
  bitLength,
  BoolValue,
  BytesValue,
  cbor,
  codec,
  decodeUtf8,
  describeFailure,
  equals,
  hashCommitment,
  inspect,
  IntValue,
  json,
  MapValue,
  Preview,
  RationalValue,
  TextValue,
  utf8Length,
  Value,
  valueCommitment,
  valueCommitmentWithin,
  type CodecMisuse,
  type HostType,
  type PathSegment,
  type SchemaReason,
} from "../src/index.js";
import type { Codec } from "../src/codec.js";
import { bytesView, gcdSteps, NOT_A_VALUE } from "../src/value.js";
import { expectOk, int } from "./vectors.js";

/** What a JavaScript caller, or a cast, can pass past the types. */
const bad = (x: unknown): never => x as never;
const mismatch = (reason: SchemaReason): unknown => ({ ok: false, error: { kind: "TypeMismatch", reason } });
/** The refusal of the argument at `position` (and its `element`) that is not `expected`. */
const argument = (expected: HostType, position: number, element?: number): unknown =>
  mismatch(element === undefined ? { kind: "ArgumentType", expected, position } : { kind: "ArgumentType", expected, position, element });
/** The refusal of a part of a typed value an encoder walks that is not `expected`. */
const valueType = (expected: HostType): unknown => mismatch({ kind: "ValueType", expected });
/** A codec's misuse, the encode side. */
const encodeMisused = (misuse: CodecMisuse): unknown => mismatch({ kind: "Misuse", misuse });
/** A path step to the map key `key`. */
const key = (k: string): PathSegment => ({ kind: "Key", key: Preview.of(k) });
/** A codec's misuse, the decode side of a schema or argument of the wrong type. */
const misused = (misuse: string): unknown => ({ ok: false, error: { path: [], reason: { kind: "Misuse", misuse } } });
/** A decode reason, valid wherever a failure's other parts are under test. */
const R = { kind: "OverWeight", limit: 1n } as const;
/** A test label for anything a caller may pass: an object is not read, so a Proxy's traps do not run for it. */
const label = (x: unknown): string => (typeof x === "object" && x !== null ? `object ${Array.isArray(x) ? "array" : "non-array"}` : typeof x === "symbol" ? x.toString() : `${typeof x} ${String(x)}`);

describe("what a caller passes past the types is refused, never thrown on or misread", () => {
  it("bytes from another realm, and a Buffer, are bytes; an object claiming to be one is not", () => {
    const foreign = runInNewContext("new Uint8Array([1, 2])") as Uint8Array;
    expect(foreign instanceof Uint8Array, "another realm's array is no instance of this realm's").toBe(false);
    const v = expectOk(codec.bytes.encode(foreign), "another realm's Uint8Array");
    expect(v.kind === "bytes" && [...v.bytes]).toEqual([1, 2]);
    expect(expectOk(codec.bytes.encode(Buffer.from([3])), "a Buffer").kind).toBe("bytes");
    const claims = { [Symbol.toStringTag]: "Uint8Array", length: 2, 0: 1, 1: 2 };
    expect(codec.bytes.encode(bad(claims))).toStrictEqual(valueType("bytes"));
    expect(codec.bytes.encode(bad(new DataView(new ArrayBuffer(2))))).toStrictEqual(valueType("bytes"));
    expect(codec.bytes.encode(bad(new Uint16Array(2)))).toStrictEqual(valueType("bytes"));
    const record = codec.record<{ readonly a: bigint }>({ a: codec.required("a", codec.uint) });
    const cbor = expectOk(codec.toCbor(record, { a: 1n }), "encodes");
    const foreignCbor = runInNewContext(`new Uint8Array([${cbor.join(",")}])`) as Uint8Array;
    expect(expectOk(codec.fromCbor(record, foreignCbor), "another realm's CBOR")).toEqual({ a: 1n });
    for (const x of [null, "a1", [161, 97, 97, 1]]) {
      // the bytes are fromCbor's argument 1, as the refusal names them, never cbor.decode's argument 0
      expect(codec.fromCbor(record, bad(x)), JSON.stringify(x)).toStrictEqual({ ok: false, error: { kind: "Canonical", cause: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "bytes", position: 1 } } } });
    }
  });

  it("an object borrowing a value's prototype, or a Proxy of a value, is not a value, and no trap runs", () => {
    const borrowed: unknown = Object.create(IntValue.prototype);
    expect(codec.any.encode(bad(borrowed))).toStrictEqual(valueType("value"));
    expect(json.renderWithin(bad(borrowed), 100)).toStrictEqual({ ok: false, error: { kind: "Canonical", cause: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "value", position: 0 } } } });
    const traps: string[] = [];
    const logAll = new Proxy(
      {},
      {
        get: (_t, name) => () => {
          traps.push(String(name));
          return undefined;
        },
      },
    );
    const proxy: unknown = new Proxy(int(5n), logAll);
    expect(codec.any.encode(bad(proxy))).toStrictEqual(valueType("value"));
    expect(codec.uint.decode(bad(proxy))).toEqual(misused("notAValue"));
    expect(traps).toEqual([]);
    // a real value still is one
    const real = expectOk(codec.any.encode(int(5n)), "a value");
    expect(real.kind === "int" && real.value).toBe(5n);
  });

  it("a rational made from parts that are not bigints is refused: never thrown on, converted or looped on", { timeout: 5_000 }, () => {
    const valueOf = { valueOf: () => 3n };
    for (const [n, d] of [
      [1, 2],
      ["1", "3"],
      [true, 2n],
      [2 ** 53 + 1, 1n],
      [1.5, 2n],
      [1n, 0],
      [valueOf, 2n],
      [1n, valueOf],
    ] as const) {
      // the numerator first, then the denominator, each by its position
      const refused = argument("integer", typeof n === "bigint" ? 1 : 0);
      expect(Value.number(bad(n), bad(d)), `${String(n)}/${String(d)}`).toStrictEqual(refused);
      expect(RationalValue.number(bad(n), bad(d)), `${String(n)}/${String(d)}`).toStrictEqual(refused);
    }
    expect(Value.number(1n, 0n)).toEqual({ ok: false, error: { kind: "DivisionByZero" } });
    expect(RationalValue.of(bad(1), bad(2))).toBeUndefined();
    expect(RationalValue.of(1n, bad(2))).toBeUndefined();
    // gcdSteps alone reads its operands as bigints, so no input can loop
    expect(gcdSteps(bad(6), bad(4))[0]).toBe(2n);
    expect(() => gcdSteps(bad(1.5), 2n)).toThrow(RangeError);
  });

  it("a decimal far past the width is refused from its scale, before any power of five is built", { timeout: 5_000 }, () => {
    expect(RationalValue.decimal(1n, Number.MAX_SAFE_INTEGER)).toEqual({ ok: false, error: { kind: "RationalTooWide", limit: 33219 } });
    expect(RationalValue.decimal(1n, 33219 + 2)).toEqual({ ok: false, error: { kind: "RationalTooWide", limit: 33219 } });
    // within reach of the check, the walk decides: 2^33218 / 10^33219 is 1 / (2 5^33219), too wide by its fives
    expect(RationalValue.decimal(1n << 33218n, 33219).ok).toBe(false);
    expect(expectOk(RationalValue.decimal(5n, 1), "0.5").kind).toBe("rational");
  });

  it("a decimal's scale with no integer value, or a part of the wrong type, is refused, a negative scale multiplies, and nothing throws", { timeout: 5_000 }, () => {
    const intTooWide = { ok: false, error: { kind: "IntegerTooWide", limit: 33219 } };
    for (const scale of [Number.NaN, 0.5, -0.5, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 1n, "1", null]) {
      expect(RationalValue.decimal(5n, bad(scale)), String(scale)).toStrictEqual(argument("wholeNumber", 1));
    }
    for (const unscaled of [5, "5", null, 5.5]) expect(RationalValue.decimal(bad(unscaled), 1), String(unscaled)).toStrictEqual(argument("integer", 0));
    const fifty = expectOk(RationalValue.decimal(5n, -1), "5 * 10");
    expect(fifty.kind === "int" && fifty.value).toBe(50n);
    expect(RationalValue.decimal(5n, -10_000)).toEqual(intTooWide);
    expect(RationalValue.decimal(5n, -Number.MAX_SAFE_INTEGER)).toEqual(intTooWide);
    const zero = expectOk(RationalValue.decimal(0n, -1), "0");
    expect(zero.kind === "int" && zero.value).toBe(0n);
  });

  it("a value built by calling a constructor from outside is not a value", () => {
    const fakeInt: unknown = Reflect.construct(IntValue as unknown as new (...args: unknown[]) => object, [Symbol("canonical value"), 5, 3]);
    const fakeMap: unknown = Reflect.construct(MapValue as unknown as new (...args: unknown[]) => object, [Symbol("canonical value"), [], 1, 1n]);
    for (const fake of [fakeInt, fakeMap]) {
      expect(codec.any.encode(bad(fake))).toStrictEqual(valueType("value"));
      expect(codec.uint.decode(bad(fake))).toEqual(misused("notAValue"));
      expect(json.renderWithin(bad(fake), 100)).toStrictEqual({ ok: false, error: { kind: "Canonical", cause: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "value", position: 0 } } } });
    }
  });

  it("text and JSON entry points refuse what is not text, and a scale bound that is not an integer from 0 to the spec's", { timeout: 5_000 }, () => {
    expect(Value.text(bad(5))).toStrictEqual(argument("text", 0));
    for (const x of [null, 5, undefined]) expect(json.parse(bad(x)), String(x)).toStrictEqual(argument("text", 0));
    // a scale bound with no integer value is not of its host type; an integer outside the range is ScaleBound, saturated
    for (const scale of [Number.NaN, 1.5, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, "1", 1n, null]) {
      expect(json.parse("1.5", bad(scale)), String(scale)).toStrictEqual(argument("wholeNumber", 1));
    }
    const maximum = json.DEFAULT_MAX_SCALE;
    for (const [scale, actual] of [
      [-1, -1],
      [maximum + 1, maximum + 1],
      [-(2 ** 40), -2147483648],
      [Number.MAX_SAFE_INTEGER, 2147483647],
    ] as const) {
      expect(json.parse("1.5", scale), String(scale)).toStrictEqual(mismatch({ kind: "ScaleBound", actual, maximum }));
    }
    expect(expectOk(json.parse("1.5", 1), "within the bound").kind).toBe("rational");
    expect(json.parse("1.5", json.DEFAULT_MAX_SCALE).ok, "the spec's bound itself is a bound").toBe(true);
    const record = codec.record<{ readonly a: bigint }>({ a: codec.required("a", codec.uint) });
    // the text is fromJson's argument 1, as the refusal names it, never json.parse's argument 0
    expect(codec.fromJson(record, bad(5))).toStrictEqual({ ok: false, error: { kind: "Canonical", cause: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "text", position: 1 } } } });
  });
});

describe("the constructors refuse a value of the wrong type, never reading it as another type", () => {
  it("an integer is a bigint: a number, however integral, is refused, not kept as a number", () => {
    for (const x of [5, 5.5, 2 ** 53, "5", true, null, undefined, {}, { valueOf: () => 5n }]) {
      expect(Value.int(bad(x)), label(x)).toStrictEqual(argument("integer", 0));
      expect(IntValue.of(bad(x)), label(x)).toStrictEqual(argument("integer", 0));
    }
    const five = expectOk(Value.int(5n), "5n");
    expect(typeof five.value).toBe("bigint");
  });

  it("a boolean is a boolean: a truthy or falsy value is refused, not read as a condition", () => {
    for (const x of [1, 0, "true", "", null, undefined, {}, new Boolean(true)]) {
      expect(Value.bool(bad(x)), label(x)).toStrictEqual(argument("boolean", 0));
      expect(BoolValue.of(bad(x)), label(x)).toStrictEqual(argument("boolean", 0));
    }
    expect(expectOk(Value.bool(false), "false")).toBe(BoolValue.false);
    expect(expectOk(BoolValue.of(true), "true")).toBe(BoolValue.true);
  });

  it("bytes are a Uint8Array, from any realm: a string, a number or an array-like is refused, not copied as zeros or nothing", () => {
    const claims = { [Symbol.toStringTag]: "Uint8Array", length: 2, 0: 1, 1: 2 };
    for (const x of ["ab", 5, [1, 2], { length: 2 }, claims, null, undefined, new Uint16Array(2), new DataView(new ArrayBuffer(2)), new ArrayBuffer(2)]) {
      expect(Value.bytes(bad(x)), label(x)).toStrictEqual(argument("bytes", 0));
      expect(BytesValue.of(bad(x)), label(x)).toStrictEqual(argument("bytes", 0));
    }
    const foreign = runInNewContext("new Uint8Array([1, 2])") as Uint8Array;
    expect([...expectOk(Value.bytes(foreign), "another realm's Uint8Array").bytes]).toEqual([1, 2]);
    expect([...expectOk(BytesValue.of(Buffer.from([3])), "a Buffer").bytes]).toEqual([3]);
  });

  it("text is a string, through TextValue.of as through Value.text", () => {
    for (const x of [5, null, undefined, {}, ["a"], Symbol("a")]) {
      expect(Value.text(bad(x)), label(x)).toStrictEqual(argument("text", 0));
      expect(TextValue.of(bad(x)), label(x)).toStrictEqual(argument("text", 0));
    }
    expect(TextValue.of("\uD800")).toEqual({ ok: false, error: { kind: "UnpairedSurrogate" } });
  });
});

describe("a Proxy of an array reporting a length no array has is refused, never looped over", () => {
  it("Value.array, a codec's vector, describeFailure and hashCommitment's prefix", { timeout: 5_000 }, () => {
    const one = int(1n);
    for (const length of [Number.POSITIVE_INFINITY, 2 ** 53, 1.5, -1]) {
      const proxy = (item: unknown): never =>
        bad(new Proxy([], { get: (t, name) => (name === "length" ? length : typeof name === "string" && /^[0-9]+$/.test(name) ? item : (Reflect.get(t, name) as unknown)) }));
      expect(Value.array(proxy(one)), String(length)).toStrictEqual(argument("array", 0));
      expect(codec.vector(codec.uint, 0, null).encode(proxy(1n)), String(length)).toStrictEqual(valueType("array"));
      expect(describeFailure(bad({ path: proxy(key("a")), reason: R })), String(length)).toBe("<not a decode failure>");
      expect(hashCommitment("SHA-256", proxy(Uint8Array.of(1)), one), String(length)).toStrictEqual(argument("array", 1));
      // a Proxy of an array walks as an array: its length is read each step, and refused when no array has it
      const entries = new Proxy([["a", one]], { get: (t, name) => (name === "length" ? length : (Reflect.get(t, name) as unknown)) });
      expect(Value.map(bad(entries)), String(length)).toStrictEqual(argument("iterable", 0));
    }
  });

  it("hashCommitment's prefix is told from its refusal by the Result's tag, never by a property an array may inherit", () => {
    const one = int(1n);
    const expected = expectOk(hashCommitment("SHA-256", [], one), "an empty prefix");
    const proto = Array.prototype as unknown as { kind?: unknown };
    proto.kind = "TypeMismatch";
    try {
      expect(hashCommitment("SHA-256", [], one), "an empty prefix, Array.prototype.kind set").toStrictEqual({ ok: true, value: expected });
      expect(hashCommitment("SHA-256", [Uint8Array.of(1)], one).ok, "a prefix of one part").toBe(true);
      expect(hashCommitment("SHA-256", [Uint8Array.of(1), bad("x")], one), "a part that is no bytes").toStrictEqual(argument("bytes", 1, 1));
    } finally {
      delete proto.kind;
    }
    expect("kind" in [], "restored").toBe(false);
  });
});

describe("an array's items and a map's entries are checked in the pass that reads them", () => {
  const one = int(1n);

  it("an array is an array, and each item a value, found at its index", () => {
    for (const x of ["ab", 5, null, undefined, { length: 1, 0: one }, new Set([one])]) expect(Value.array(bad(x)), label(x)).toStrictEqual(argument("array", 0));
    expect(Value.array(bad([one, 5]))).toStrictEqual(argument("value", 0, 1));
    const holey: unknown[] = [one];
    holey[2] = one;
    expect(Value.array(bad(holey))).toStrictEqual(argument("value", 0, 1));
    expect(Value.array(bad([Object.create(IntValue.prototype)]))).toStrictEqual(argument("value", 0, 0));
    const traps: string[] = [];
    const proxy: unknown = new Proxy(one, { get: (_t, name) => traps.push(String(name)) });
    expect(Value.array(bad([one, proxy]))).toStrictEqual(argument("value", 0, 1));
    expect(traps, "a Proxy of a value is not one, and none of its traps runs").toEqual([]);
    const ok = expectOk(Value.array([one, one]), "two values");
    expect(ok.items).toEqual([one, one]);
  });

  it("an array is read by index, its length once and each item once, never through its iterator, up to the first refused item", () => {
    const reads: string[] = [];
    const items = [one, one, 5, one];
    const watched = new Proxy(items, {
      get: (t, name, receiver) => {
        reads.push(String(name));
        return Reflect.get(t, name, receiver) as unknown;
      },
    });
    expect(Value.array(bad(watched))).toStrictEqual(argument("value", 0, 2));
    expect(reads).toEqual(["length", "0", "1", "2"]);
    reads.length = 0;
    items[2] = one;
    expect(expectOk(Value.array(bad(watched)), "four values").length).toBe(4);
    expect(reads, "n + 1 reads for n items").toEqual(["length", "0", "1", "2", "3"]);
    const notALength = new Proxy([one], { get: (t, name) => (name === "length" ? Symbol("length") : (Reflect.get(t, name) as unknown)) });
    expect(Value.array(bad(notALength))).toStrictEqual(argument("array", 0));
  });

  it("a map's entries are an iterable of [string, value] arrays, each checked as it is read", () => {
    for (const x of [5, "ab", null, undefined]) expect(Value.map(bad(x)), label(x)).toStrictEqual(argument("iterable", 0));
    // an array is read through its own iterator when it has one, as for...of reads it
    const own = Object.assign([["a", one]], { [Symbol.iterator]: () => [["b", one]][Symbol.iterator]() });
    expect(expectOk(Value.map(bad(own)), "an array with its own iterator").keys()).toEqual(["b"]);
    // a function with an iterator is iterable, as for...of and Iterable<T> accept it
    const fn = Object.assign(() => undefined, { [Symbol.iterator]: () => [["a", one]][Symbol.iterator]() });
    expect(expectOk(Value.map(bad(fn)), "an iterable function").keys()).toEqual(["a"]);
    for (const x of [{}, { [Symbol.iterator]: 5 }, { [Symbol.iterator]: () => 5 }, { [Symbol.iterator]: () => ({ next: 5 }) }]) {
      expect(Value.map(bad(x))).toStrictEqual(argument("iterable", 0));
    }
    const notAResult = { [Symbol.iterator]: () => ({ next: () => 7 }) };
    expect(Value.map(bad(notAResult))).toStrictEqual(argument("iteratorResult", 0));
    expect(Value.map(bad([["a", one], 5]))).toStrictEqual(argument("mapEntry", 0, 1));
    expect(Value.map(bad([["a", one], new Set(["b", one])]))).toStrictEqual(argument("mapEntry", 0, 1));
    expect(Value.map(bad([[1, one]]))).toStrictEqual(argument("text", 0, 0));
    expect(Value.map(bad([["a", 1n]]))).toStrictEqual(argument("value", 0, 0));
    expect(Value.map(bad([["a", undefined]]))).toStrictEqual(argument("value", 0, 0));
    const m = expectOk(Value.map(new Map<string, Value>([["a", one], ["b", Value.null]])), "a Map");
    expect(m.keys(), "a null value is dropped").toEqual(["a"]);
  });

  it("when caller code throws reading an entry and return() throws too, return's error surfaces, unlike for...of", () => {
    const closed: string[] = [];
    const it = {
      next: () => ({
        done: false,
        value: Object.defineProperty([], 0, {
          get: () => {
            throw new Error("caller code threw");
          },
        }),
      }),
      return: () => {
        closed.push("return");
        throw new Error("return threw");
      },
    };
    expect(() => Value.map(bad({ [Symbol.iterator]: () => it }))).toThrow("return threw");
    expect(closed).toEqual(["return"]);
  });

  it("a map's iterator is closed when an entry is refused or caller code throws reading one", () => {
    const log: string[] = [];
    function* entries(xs: readonly unknown[]): Generator {
      try {
        yield* xs;
      } finally {
        log.push("closed");
      }
    }
    expect(Value.map(bad(entries([["a", one], ["b", 5]])))).toStrictEqual(argument("value", 0, 1));
    expect(log, "refused entry").toEqual(["closed"]);
    log.length = 0;
    expect(Value.map(bad(entries([["a", one], ["a", one]])))).toEqual({ ok: false, error: { kind: "DuplicateKey", key: expect.anything() as unknown } });
    expect(log, "duplicate key").toEqual(["closed"]);
    log.length = 0;
    const throwing = Object.defineProperty([], 0, {
      get: () => {
        throw new Error("caller code threw");
      },
    });
    expect(() => Value.map(bad(entries([throwing])))).toThrow("caller code threw");
    expect(log, "caller code throwing while an entry is read").toEqual(["closed"]);
    log.length = 0;
    expect(expectOk(Value.map(bad(entries([["a", one]]))), "ends").size).toBe(1);
    expect(log, "ended normally: the generator's own finally").toEqual(["closed"]);
    // next() throwing, or a result that is not an object, does not close (for...of does not)
    const closes: string[] = [];
    const throwingNext = { [Symbol.iterator]: () => ({ next: () => { throw new Error("next threw"); }, return: () => closes.push("return") }) };
    expect(() => Value.map(bad(throwingNext))).toThrow("next threw");
    const sevens = { [Symbol.iterator]: () => ({ next: () => 7, return: () => closes.push("return") }) };
    expect(Value.map(bad(sevens))).toStrictEqual(argument("iteratorResult", 0));
    expect(closes).toEqual([]);
  });
});

describe("bytes are read through the array's own slots, never its overridable properties", () => {
  /** A subclass and an instance whose `length` lies, as any caller can make one. */
  class Liar extends Uint8Array {}
  Object.defineProperty(Liar.prototype, "length", { get: () => 32 });
  const liars = (xs: readonly number[]): readonly Uint8Array[] => [new Liar(xs), Object.defineProperty(Uint8Array.from(xs), "length", { get: () => 32 })];

  it("a lying length is not believed by the constructors, the codecs or the decoder", () => {
    for (const [i, liar] of liars([1, 2]).entries()) {
      expect(liar.length, `liar ${i.toString()}`).toBe(32);
      const v = expectOk(Value.bytes(liar), "a lying length");
      expect([...v.bytes], `liar ${i.toString()}`).toEqual([1, 2]);
      expect(v.length).toBe(2);
      expect(codec.sizedBytes(32, 32).encode(liar), `liar ${i.toString()}`).toStrictEqual(mismatch({ kind: "ByteLength", actual: 2n, lower: 32, upper: 32 }));
    }
    const record = codec.record<{ readonly a: Uint8Array }>({ a: codec.required("a", codec.sizedBytes(1, 1)) });
    for (const [i, liar] of liars([0x41, 0x07]).entries()) {
      const d = expectOk(cbor.decode(liar), `liar ${i.toString()}`);
      expect(d.kind === "bytes" && [...d.bytes]).toEqual([7]);
    }
    // {"a": h'07'}: read to its true end, never past it, and nothing after it believed
    for (const [i, liar] of liars([0xa1, 0x61, 0x61, 0x41, 0x07]).entries()) {
      expect([...expectOk(codec.fromCbor(record, liar), `liar ${i.toString()}`).a]).toEqual([7]);
    }
  });

  it("a detached array is read as empty, never thrown on", () => {
    const buffer = new ArrayBuffer(2);
    const detached = new Uint8Array(buffer);
    structuredClone(buffer, { transfer: [buffer] });
    expect(expectOk(Value.bytes(detached), "detached").length).toBe(0);
    expect(cbor.decode(detached)).toEqual({ ok: false, error: { kind: "UnexpectedEnd", offset: 0n } });
  });

  it("cbor.decode refuses what is not bytes, and a depth limit that is not a number", () => {
    for (const x of ["ab", null, undefined, [0x01], { length: 1, 0: 1 }]) expect(cbor.decode(bad(x)), label(x)).toStrictEqual(argument("bytes", 0));
    for (const depth of ["1", Number.NaN, 1n, null]) expect(cbor.decode(Uint8Array.of(0x80), bad(depth)), label(depth)).toStrictEqual(argument("number", 1));
    expect(expectOk(cbor.decode(Uint8Array.of(0x80), Number.POSITIVE_INFINITY), "an unbounded limit is the largest").kind).toBe("array");
  });

  it("cbor.decode takes a depth limit as a whole number from 0: a fractional one is rounded down, a negative one is 0", () => {
    const nested = Uint8Array.of(0x81, 0x81, 0x00);
    const exceeded = (limit: number): unknown => ({ ok: false, error: { kind: "DepthExceeded", limit } });
    for (const depth of [-1, -0.5, -1e300, Number.NEGATIVE_INFINITY, Number.MIN_SAFE_INTEGER]) {
      expect(cbor.decode(Uint8Array.of(0x80), depth), label(depth)).toEqual(exceeded(0));
      expect(cbor.decode(Uint8Array.of(0xa0), depth), label(depth)).toEqual(exceeded(0));
      expect(expectOk(cbor.decode(Uint8Array.of(0x00), depth), "a scalar needs no depth").kind).toBe("int");
    }
    for (const depth of [0, 0.5, 0.999]) expect(cbor.decode(nested, depth), label(depth)).toEqual(exceeded(0));
    for (const depth of [1, 1.5, 1.999]) expect(cbor.decode(nested, depth), label(depth)).toEqual(exceeded(1));
    for (const depth of [2, 2.5]) expect(expectOk(cbor.decode(nested, depth), label(depth)).kind).toBe("array");
  });
});

describe("a decimal is of a rational this package made", () => {
  it("json.decimal refuses what is not a RationalValue, never reading a numerator and denominator from it", () => {
    const quarter = expectOk(Value.number(1n, 4n), "1/4");
    expect(json.decimal(bad(quarter))).toEqual({ ok: true, value: "0.25" });
    const third = expectOk(Value.number(1n, 3n), "1/3");
    expect(json.decimal(bad(third))).toEqual({ ok: false, error: { kind: "NotJsonRepresentable", what: "non-terminating rational" } });
    const lookalike = { kind: "rational", numerator: 1n, denominator: 4n };
    for (const x of [5, null, undefined, "0.25", lookalike, Object.create(RationalValue.prototype), int(1n)]) {
      expect(json.decimal(bad(x)), label(x)).toStrictEqual(argument("rational", 0));
    }
  });
});

describe("the encoding and commitment entry points refuse what is not a value, or a limit that is not a number", () => {
  const v = int(5n);
  const b = expectOk(Value.bytes(Uint8Array.of(1, 2)), "bytes");
  const notAValue = argument("value", 0);
  const notALimit = argument("number", 1);

  it("a value that is not one is refused before it is read, by every entry point that encodes", () => {
    const traps: string[] = [];
    const proxy: unknown = new Proxy(v, { get: (_t, name) => traps.push(String(name)) });
    const fake: unknown = Reflect.construct(IntValue as unknown as new (...args: unknown[]) => object, [Symbol("canonical value"), 5, 3]);
    for (const x of [5, 5n, null, undefined, "a", { kind: "int", value: 5n, weight: 1n, depth: 0 }, Object.create(IntValue.prototype), proxy, fake]) {
      expect(cbor.encode(bad(x)), label(x)).toStrictEqual(notAValue);
      expect(cbor.encodeWithin(bad(x), 100), label(x)).toStrictEqual(notAValue);
      expect(cbor.encodedLengthWithin(bad(x), 100), label(x)).toStrictEqual(notAValue);
      expect(valueCommitment(bad(x)), label(x)).toStrictEqual(notAValue);
      expect(valueCommitmentWithin(bad(x), 100), label(x)).toStrictEqual(notAValue);
      // the value is hashCommitment's third argument
      expect(hashCommitment("SHA-256", [], bad(x)), label(x)).toStrictEqual(argument("value", 2));
    }
    expect(traps, "a Proxy of a value is not one, and none of its traps runs").toEqual([]);
  });

  it("a byte limit that is not a number is refused, for a byte string's commitment too; an odd number is still a limit", () => {
    for (const limit of ["100", 100n, null, undefined, {}, [100]]) {
      expect(cbor.encodeWithin(v, bad(limit)), label(limit)).toStrictEqual(notALimit);
      expect(cbor.encodedLengthWithin(v, bad(limit)), label(limit)).toStrictEqual(notALimit);
      expect(valueCommitmentWithin(v, bad(limit)), label(limit)).toStrictEqual(notALimit);
      expect(valueCommitmentWithin(b, bad(limit)), label(limit)).toStrictEqual(notALimit);
    }
    expect(cbor.encodeWithin(v, Number.NaN)).toEqual({ ok: false, error: { kind: "TooLarge", limit: 0 } });
    expect(expectOk(cbor.encodedLengthWithin(v, Number.POSITIVE_INFINITY), "the largest limit")).toBe(1);
  });

  it("hashCommitment refuses an algorithm or a prefix of the wrong type before hashing, and reads prefix parts by their own length", () => {
    for (const algorithm of ["MD5", "sha-256", undefined, null, 5]) {
      expect(hashCommitment(bad(algorithm), [], v), label(algorithm)).toStrictEqual(argument("hashAlgorithm", 0));
    }
    // the prefix that is not an array, or the first of its parts that is not bytes
    for (const [prefix, element] of [
      [null, undefined],
      [undefined, undefined],
      ["ab", undefined],
      [Uint8Array.of(1), undefined],
      [[5], 0],
      [[Uint8Array.of(1), "ab"], 1],
      [[new Uint16Array(1)], 0],
      [new Set([Uint8Array.of(1)]), undefined],
    ] as const) {
      expect(hashCommitment("SHA-256", bad(prefix), v), label(prefix)).toStrictEqual(element === undefined ? argument("array", 1) : argument("bytes", 1, element));
    }
    const liar = Object.defineProperty(Uint8Array.of(1, 2), "length", { get: () => 32 });
    const honest = expectOk(hashCommitment("SHA-256", [Uint8Array.of(1, 2)], v), "honest prefix");
    expect(expectOk(hashCommitment("SHA-256", [liar], v), "a lying prefix part")).toEqual(honest);
    const foreign = runInNewContext("[new Uint8Array([1, 2])]") as Uint8Array[];
    expect(expectOk(hashCommitment("SHA-256", foreign, v), "another realm's array and bytes")).toEqual(honest);
  });
});

describe("the public byte helpers check what they are given", () => {
  it("decodeUtf8 reads a Uint8Array by its own length, and is undefined for anything else", () => {
    for (const x of [5, "ab", null, [0x61], { length: 1, 0: 0x61 }]) expect(decodeUtf8(bad(x)), label(x)).toBeUndefined();
    const longer = Object.defineProperty(Uint8Array.of(0x61, 0x62), "length", { get: () => 32 });
    const shorter = Object.defineProperty(Uint8Array.of(0x61, 0x62), "length", { get: () => 1 });
    expect(decodeUtf8(longer)).toBe("ab");
    expect(decodeUtf8(shorter)).toBe("ab");
  });

  it("magnitudeBytes refuses what is not a non-negative bigint, never reading a negative one as zero", () => {
    for (const x of [5, "5", null, -1n, -(2n ** 70n)]) expect(cbor.magnitudeBytes(bad(x)), label(x)).toStrictEqual(argument("natural", 0));
    expect([...expectOk(cbor.magnitudeBytes(0n), "zero")]).toEqual([]);
    expect([...expectOk(cbor.magnitudeBytes(256n), "256")]).toEqual([1, 0]);
  });
});

describe("equality and inspection of what is not a value", () => {
  const traps: string[] = [];
  const proxy: unknown = new Proxy(int(5n), { get: (_t, name) => traps.push(String(name)) });
  const notValues: readonly unknown[] = [5, 5n, null, undefined, "a", { kind: "int", value: 5n, weight: 1n, depth: 0 }, Object.create(IntValue.prototype), proxy];

  it("a non-value equals nothing, itself included, and nothing of it is read", () => {
    for (const x of notValues) {
      expect(Value.equals(bad(x), int(5n)), label(x)).toBe(false);
      expect(Value.equals(int(5n), bad(x)), label(x)).toBe(false);
      expect(equals(bad(x), bad(x)), `${label(x)} with itself`).toBe(false);
    }
    expect(traps).toEqual([]);
    expect(equals(int(5n), int(5n))).toBe(true);
  });

  it("a non-value is inspected as a fixed placeholder, never read or stringified", () => {
    const loud = { toString: () => traps.push("toString"), [Symbol.toPrimitive]: () => traps.push("toPrimitive") };
    for (const x of [...notValues, loud]) expect(inspect(bad(x)), label(x)).toBe(NOT_A_VALUE);
    expect(NOT_A_VALUE).toBe("<not a canonical value>");
    expect(traps).toEqual([]);
    expect(inspect(int(5n))).toBe("5");
  });
});

describe("cbor.decode reads one snapshot of its input, copied once whatever memory holds it", () => {
  const encoded = [0x82, 0x42, 0x01, 0x02, 0x61, 0x61]; // [h'0102', "a"]

  it("a decoded byte string holds no view of the input", () => {
    const input = Uint8Array.from(encoded);
    const v = expectOk(cbor.decode(input), "decodes");
    input.fill(0);
    const first = v.kind === "array" ? v.items[0] : undefined;
    expect(first?.kind === "bytes" && [...first.bytes]).toEqual([1, 2]);
  });

  it("a SharedArrayBuffer's or another realm's bytes decode as the same value", () => {
    const shared = new Uint8Array(new SharedArrayBuffer(encoded.length));
    shared.set(encoded);
    const foreign = runInNewContext(`new Uint8Array([${encoded.join(",")}])`) as Uint8Array;
    const expected = expectOk(cbor.decode(Uint8Array.from(encoded)), "local");
    expect(Value.equals(expectOk(cbor.decode(shared), "shared"), expected)).toBe(true);
    expect(Value.equals(expectOk(cbor.decode(foreign), "another realm"), expected)).toBe(true);
    // a view into a larger buffer is read from its own offset and length
    const larger = new Uint8Array(16).fill(0xff);
    larger.set(encoded, 5);
    expect(Value.equals(expectOk(cbor.decode(larger.subarray(5, 5 + encoded.length)), "a view"), expected)).toBe(true);
  });
});

describe("the remaining exports check what they are given", () => {
  it("a map lookup by a key that is not text finds nothing, and reads nothing", () => {
    const m = expectOk(Value.map([["5", int(5n)]]), "a map");
    const read: string[] = [];
    const iterable = { [Symbol.iterator]: () => read.push("iterator"), toString: () => read.push("toString") };
    for (const k of [5, null, undefined, iterable, ["5"]]) expect(m.get(bad(k)), label(k)).toBeUndefined();
    expect(read).toEqual([]);
    expect(m.get("5")).toBe(m.entries()[0]?.[1]);
  });

  it("bitLength and utf8Length refuse what is not a bigint or a string, never converting it", () => {
    const converted: string[] = [];
    const valueOf = { valueOf: () => converted.push("valueOf") };
    for (const x of [5, 5.5, "5", null, valueOf]) expect(bitLength(bad(x)), label(x)).toStrictEqual(argument("integer", 0));
    for (const x of [5, null, ["a"], { [Symbol.iterator]: () => converted.push("iterator") }]) expect(utf8Length(bad(x)), label(x)).toStrictEqual(argument("text", 0));
    expect(converted).toEqual([]);
    expect(bitLength(255n)).toEqual({ ok: true, value: 8 });
    expect(utf8Length("é")).toEqual({ ok: true, value: 2 });
  });

  it("codec.matches is false for a text that is not a string, or a pattern the profile has not, and reads neither", () => {
    const read: string[] = [];
    // a string's shape, as each validator could read it: two units of `a`, `0x` ahead of them, and its own rendering
    const stringLike = {
      length: 2,
      charCodeAt: () => {
        read.push("charCodeAt");
        return 0x61;
      },
      startsWith: () => {
        read.push("startsWith");
        return true;
      },
      toString: () => {
        read.push("toString");
        return "aa";
      },
    };
    const patterns = [
      ["([0-9a-f]{2})*", "ab"],
      ["0x([0-9a-f]{2})*", "0xab"],
      ["0|[1-9][0-9]*", "10"],
      ["[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*", "a/b"],
    ] as const satisfies readonly (readonly [codec.TextPattern, string])[];
    for (const [pattern, matched] of patterns) {
      for (const x of [{}, 42, true, null, undefined, stringLike]) expect(codec.matches(pattern, bad(x)), `${pattern} ${label(x)}`).toBe(false);
      expect(codec.matches(pattern, matched), `${pattern} ${matched}`).toBe(true);
    }
    for (const pattern of ["[a-z]+", "", null, stringLike]) expect(codec.matches(bad(pattern), "a"), label(pattern)).toBe(false);
    expect(read).toEqual([]);
  });

  it("describeFailure gives a fixed text for what is not a decode failure, reading its path by index", () => {
    const r = { kind: "OverWeight", limit: 1n } as const;
    const failures = [
      5,
      null,
      "f",
      {},
      { path: "a", reason: r },
      { path: [], reason: 5 },
      { path: [], reason: "r" },
      { path: [], reason: { kind: "Nope" } },
      { path: [], reason: { kind: "OverWeight", limit: "1" } },
      { path: ["a"], reason: r },
      { path: [{ short: () => "x" }], reason: r },
      // a preview is no path step: a step is a typed key or index
      { path: [Preview.of("a")], reason: r },
      { path: [{ kind: "Key", key: "a" }], reason: r },
      { path: [{ kind: "Index", index: -1 }], reason: r },
      { path: [{ kind: "Index", index: 1.5 }], reason: r },
      { path: [{ kind: "Index" }], reason: r },
      { path: [{ kind: "Nope", index: 0 }], reason: r },
      // a canonical cause's TypeMismatch reason must be a schema reason, never text
      { path: [], reason: { kind: "Canonical", cause: { kind: "TypeMismatch", reason: "expected a Uint8Array" } } },
      { path: [], reason: { kind: "Canonical", cause: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "nope", position: 0 } } } },
      { path: [], reason: { kind: "Canonical", cause: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "bytes", position: -1 } } } },
    ];
    for (const x of failures) {
      expect(describeFailure(bad(x)), label(x)).toBe("<not a decode failure>");
    }
    expect(describeFailure({ path: [], reason: r })).toBe("<root>: the value weighs over 1");
    expect(describeFailure({ path: [key("a"), key("b")], reason: r })).toBe("a.b: the value weighs over 1");
    expect(describeFailure({ path: [key("a"), { kind: "Index", index: 3 }], reason: r })).toBe("a.[3]: the value weighs over 1");
    expect(
      describeFailure({ path: [], reason: { kind: "Canonical", cause: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "bytes", position: 1, element: 2 } } } }),
      "a schema reason, rendered",
    ).toBe("<root>: not canonical: TypeMismatch (argument 1, element 2, is not a Uint8Array)");
  });

  it("Preview.of gives a fixed preview for what is not text, never reading it", () => {
    const read: string[] = [];
    for (const x of [5, null, undefined, { length: 3, codePointAt: () => read.push("codePointAt") }]) {
      const p = Preview.of(bad(x));
      expect([p.head, p.length, p.truncated], label(x)).toEqual(["<not text>", 0, false]);
    }
    expect(read).toEqual([]);
    expect(Preview.of("<not text>").length, "the text itself has a length").toBe(10);
  });

  it("json.renderInto refuses a sink that is not a function before writing", () => {
    for (const sink of [null, 5, {}, "f"]) {
      expect(json.renderInto(int(1n), 100, [], bad(sink)), label(sink)).toStrictEqual({ ok: false, error: { kind: "Canonical", cause: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "function", position: 3 } } } });
    }
    expect(json.renderInto(int(1n), bad("100"), [], (a: string[], p: string) => [...a, p])).toStrictEqual({
      ok: false,
      error: { kind: "Canonical", cause: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "number", position: 1 } } },
    });
  });

  it("a hashCommitment prefix part is copied when it is checked, so a later change cannot reach the hash", () => {
    const [first, second] = [Uint8Array.of(1, 2), Uint8Array.of(3, 4)];
    const reads: string[] = [];
    // reading the second part changes the first, after the first was checked
    const watched = new Proxy([first, second], {
      get: (t, name) => {
        if (name === "0" || name === "1") reads.push(name);
        if (name === "1") first.fill(9);
        return Reflect.get(t, name) as unknown;
      },
    });
    const honest = expectOk(hashCommitment("SHA-256", [Uint8Array.of(1, 2), Uint8Array.of(3, 4)], int(1n)), "the bytes as checked");
    const changed = expectOk(hashCommitment("SHA-256", [Uint8Array.of(9, 9), Uint8Array.of(3, 4)], int(1n)), "the bytes as changed");
    expect(expectOk(hashCommitment("SHA-256", watched, int(1n)), "watched"), "the first part as it was when checked").toEqual(honest);
    expect(honest).not.toEqual(changed);
    expect([...first], "the caller's array did change").toEqual([9, 9]);
    expect(reads, "each part read once").toEqual(["0", "1"]);
  });
});

describe("the Value.map fast path observes what for...of observes", () => {
  const one = int(1n);

  it("a Proxy of an entry array sees the same traps as for...of: the iterator method, then length and each index", () => {
    const traps = (log: string[]): (readonly [string, Value])[] =>
      new Proxy(
        [
          ["a", one] as const,
          ["b", one] as const,
        ],
        {
          get: (t, name, receiver) => {
            log.push(String(name));
            return Reflect.get(t, name, receiver) as unknown;
          },
        },
      );
    const byForOf: string[] = [];
    for (const entry of traps(byForOf)) expect(entry).toBeDefined();
    const byMap: string[] = [];
    expect(expectOk(Value.map(traps(byMap)), "a Proxy of entries").size).toBe(2);
    expect(byMap).toEqual(["Symbol(Symbol.iterator)", "length", "0", "length", "1", "length"]);
    expect(byMap).toEqual(byForOf);
  });

  it("falls back to the iterator when the array iterators' next has been replaced", () => {
    const arrayIterator = Object.getPrototypeOf([][Symbol.iterator]()) as { next: (this: Iterator<unknown>) => IteratorResult<unknown> };
    const original = arrayIterator.next;
    const steps: string[] = [];
    const entry = ["a", one] as const;
    // other arrays are iterated too (inside Uint8Array.from, say): only a step that yields this entry is noted
    arrayIterator.next = function (this: Iterator<unknown>) {
      const r = original.call(this);
      if (r.value === entry) steps.push("entry");
      return r;
    };
    const entries: (readonly [string, Value])[] = [entry];
    const run = (): unknown => {
      steps.length = 0;
      try {
        return Value.map(entries);
      } finally {
        arrayIterator.next = original;
      }
    };
    const patched = run();
    const patchedSteps = [...steps];
    const restored = run();
    expect(patched).toEqual(restored);
    expect(patchedSteps, "the patched next walked the entries").toEqual(["entry"]);
    expect(steps, "restored, the fast path reads by index").toEqual([]);
  });
});

describe("a byte string decoded from shared memory shares none of it", () => {
  it("writing the SharedArrayBuffer after decoding changes nothing in the value", () => {
    const encoded = [0x43, 0x01, 0x02, 0x03]; // h'010203'
    const shared = new Uint8Array(new SharedArrayBuffer(encoded.length));
    shared.set(encoded);
    const v = expectOk(cbor.decode(shared), "decodes");
    shared.fill(0xff);
    expect(v.kind === "bytes" && [...v.bytes]).toEqual([1, 2, 3]);
    const view = v.kind === "bytes" ? bytesView(v) : new Uint8Array(0);
    expect(Object.getPrototypeOf(view.buffer), "its own ArrayBuffer").toBe(ArrayBuffer.prototype);
  });
});

describe("forged previews and schema arguments of the wrong type", () => {
  it("a Preview built by calling the constructor from outside is not one, so describeFailure never reads its head", () => {
    const read: string[] = [];
    const head = { [Symbol.iterator]: () => read.push("iterator"), toString: () => read.push("toString") };
    for (const args of [[head, 0, 0], [Symbol("preview"), head, 0, 0], [Symbol("preview"), "x".repeat(1 << 20), 0, 0]]) {
      const forged: unknown = Reflect.construct(Preview as unknown as new (...a: unknown[]) => object, args);
      expect(describeFailure(bad({ path: [{ kind: "Key", key: forged }], reason: { kind: "OverWeight", limit: 1n } }))).toBe("<not a decode failure>");
    }
    expect(read).toEqual([]);
    expect(describeFailure({ path: [key("a")], reason: { kind: "OverWeight", limit: 1n } })).toBe("a: the value weighs over 1");
  });

  it("fields, selectAlternative and hasFields refuse schema names that are not arrays of strings", () => {
    const m = expectOk(Value.map([["a", int(1n)]]), "a map");
    const names = misused("schemaNames");
    for (const x of [5, null, "a", [5], { length: 1, 0: "a" }]) {
      expect(codec.fields(m, bad(x)), label(x)).toEqual(names);
      expect(codec.selectAlternative(m, bad(x), []), label(x)).toEqual(names);
      expect(codec.selectAlternative(m, [], bad(x)), label(x)).toEqual(names);
      expect(codec.selectAlternative(m, bad([[x, ["a"]]]), []), label(x)).toEqual(names);
      expect(codec.hasFields({ a: 1 }, bad(x), ["a"], ["a"]), label(x)).toBe(false);
    }
    expect(expectOk(codec.fields(m, ["a"]), "allowed")).toBe(m);
    expect(codec.selectAlternative(m, [[["a"], ["a"]]], [])).toEqual({ ok: true, value: 0 });
    expect(codec.hasFields({ a: 1 }, ["a"], ["a"], ["a"])).toBe(true);
  });

  it("a codec built from bounds of the wrong type refuses every value, both ways", () => {
    const sizes = encodeMisused("schemaSizeBounds");
    // not numbers, not whole, negative, past the encoding ceiling (2^31 - 9; conformance.md section 6), or an upper
    // bound below the lower one
    const ceiling = cbor.MAX_ENCODED_BYTES;
    const wrong = [
      ["1", null], [Number.NaN, null], [0, "5"], [0, Number.NaN], [0n, null], [0.5, null], [0, 2.5], [-1, null], [0, -1], [-2, -1], [2, 1],
      [0, Number.POSITIVE_INFINITY], [2 ** 53, null], [ceiling + 1, null], [0, ceiling + 1], [ceiling + 1, ceiling],
    ] as const;
    for (const [lo, hi] of wrong) {
      const at = `${String(lo)}..${String(hi)}`;
      const v = codec.vector(codec.uint, bad(lo), bad(hi));
      expect(v.encode([1n]), at).toStrictEqual(sizes);
      expect(v.decode(expectOk(Value.array([int(1n)]), "array")), at).toEqual(misused("schemaSizeBounds"));
      expect(codec.sizedBytes(bad(lo), bad(hi)).encode(Uint8Array.of(1)), at).toStrictEqual(sizes);
      expect(codec.sizedBytes(bad(lo), bad(hi)).decode(expectOk(Value.bytes(Uint8Array.of(1)), "bytes")), at).toEqual(misused("schemaSizeBounds"));
      expect(codec.sizedText(bad(lo), bad(hi)).encode("a"), at).toStrictEqual(sizes);
      expect(codec.sizedText(bad(lo), bad(hi)).decode(expectOk(Value.text("a"), "text")), at).toEqual(misused("schemaSizeBounds"));
      expect(codec.sizedMatching("([0-9a-f]{2})*", bad(lo), bad(hi)).encode("ab"), at).toStrictEqual(sizes);
      expect(codec.sizedMatching("([0-9a-f]{2})*", bad(lo), bad(hi)).decode(expectOk(Value.text("ab"), "text")), at).toEqual(misused("schemaSizeBounds"));
    }
    // refused before any input or value is read, by every entry point, and by every codec built from one, before an
    // empty array or an unchosen alternative could hide it
    const misusedBytes = codec.sizedBytes(0, ceiling + 1);
    const refused = { path: [], reason: { kind: "Misuse", misuse: "schemaSizeBounds" } };
    expect(codec.fromCbor(misusedBytes, new Uint8Array()), "empty input").toEqual({ ok: false, error: { kind: "Decode", failure: refused } });
    expect(codec.fromJson(misusedBytes, "{"), "malformed JSON").toEqual({ ok: false, error: { kind: "Decode", failure: refused } });
    expect(codec.decodeWithin(misusedBytes, Value.null, 0n), "a zero weight budget").toEqual(misused("schemaSizeBounds"));
    expect(codec.toCbor(misusedBytes, bad(5)), "a value of the wrong type").toStrictEqual(sizes);
    const vectorOf = codec.vector(misusedBytes, 0, null);
    expect(vectorOf.encode([]), "an empty array of it").toStrictEqual(sizes);
    expect(vectorOf.decode(expectOk(Value.array([]), "array")), "an empty array of it").toEqual(misused("schemaSizeBounds"));
    expect(codec.fromCbor(vectorOf, Uint8Array.of(0x80)), "an empty array's CBOR").toEqual({ ok: false, error: { kind: "Decode", failure: refused } });
    const absent = codec.record<{ a?: Uint8Array }>({ a: codec.optional("a", misusedBytes) });
    expect(absent.encode({}), "an absent field of it").toStrictEqual(sizes);
    // a sized pattern is a codec of its own, built from a sized text: misused as it is
    const misusedPattern = codec.vector(codec.sizedMatching("([0-9a-f]{2})*", bad(-1), 4), 0, null);
    expect(misusedPattern.encode([]), "an empty array of a sized pattern").toStrictEqual(sizes);
    expect(codec.fromCbor(misusedPattern, new Uint8Array()), "a sized pattern's empty input").toEqual({ ok: false, error: { kind: "Decode", failure: refused } });
    expect(codec.decodeWithin(misusedPattern, Value.null, 0n), "a sized pattern's zero weight budget").toEqual(misused("schemaSizeBounds"));
    // a reference is known once followed: refused there, before it reads the value
    const deferred = codec.defer(() => misusedBytes);
    expect(deferred.encode(Uint8Array.of(1)), "a reference to it").toStrictEqual(sizes);
    expect(deferred.decode(expectOk(Value.bytes(Uint8Array.of(1)), "bytes")), "a reference to it").toEqual(misused("schemaSizeBounds"));
    // and by every entry point and enclosing codec once it is used, built before the reference was followed or after
    const early = codec.vector(codec.defer(() => misusedBytes), 0, null);
    const reference = codec.defer(() => codec.sizedBytes(2, 1));
    expect(codec.fromCbor(reference, new Uint8Array()), "a reference's empty input").toEqual({ ok: false, error: { kind: "Decode", failure: refused } });
    expect(codec.decodeWithin(reference, Value.null, 0n), "a reference's zero weight budget").toEqual(misused("schemaSizeBounds"));
    expect(codec.vector(reference, 0, null).encode([]), "an empty array of a reference, built after it was followed").toStrictEqual(sizes);
    expect(early.encode([]), "an empty array of a reference, built before it was followed").toStrictEqual(sizes);
    expect(early.decode(expectOk(Value.array([]), "array")), "an empty array of a reference").toEqual(misused("schemaSizeBounds"));
    // two records that reach each other and a misuse each: each refuses the first its own parts meet, in either order
    interface RingA {
      readonly next?: RingB;
      readonly own?: Uint8Array;
    }
    interface RingB {
      readonly next?: RingA;
      readonly own?: never;
    }
    const ring = (): readonly [Codec<RingA>, Codec<RingB>] => {
      const a: Codec<RingA> = codec.record<RingA>({ next: codec.optional("next", codec.defer(() => b)), own: codec.optional("own", codec.defer(() => codec.sizedBytes(2, 1))) });
      const b: Codec<RingB> = codec.record<RingB>({ next: codec.optional("next", codec.defer(() => a)), own: codec.optional("own", codec.defer(() => codec.family<never>("F", {}))) });
      return [a, b];
    };
    const cases = encodeMisused("schemaCases");
    // a record's first field reaches its misuse through a reference, its second holds one directly: the first is refused
    const firstField = codec.record<{ readonly a?: never; readonly b?: Uint8Array }>({
      a: codec.optional("a", codec.defer(() => codec.family<never>("F", {}))),
      b: codec.optional("b", codec.sizedBytes(2, 1)),
    });
    expect(firstField.encode({}), "the first field's misuse, though only the second's is held directly").toStrictEqual(cases);
    expect(firstField.decode(expectOk(Value.map([]), "map")), "the first field's misuse, decoding").toEqual(misused("schemaCases"));
    const [aFirst, bSecond] = ring();
    expect(aFirst.encode({}), "a, used first, meets b's misuse through its first field").toStrictEqual(cases);
    expect(bSecond.encode({}), "b, used second, meets a's").toStrictEqual(sizes);
    const [aSecond, bFirst] = ring();
    expect(bFirst.encode({}), "b, used first").toStrictEqual(sizes);
    expect(aSecond.encode({}), "a, used second, as when used first").toStrictEqual(cases);
    // 0 and the ceiling are bounds, reported exactly
    expect(codec.sizedBytes(0, 0).decode(expectOk(Value.bytes(new Uint8Array()), "bytes"))).toEqual({ ok: true, value: new Uint8Array() });
    expect(codec.sizedBytes(ceiling, ceiling).decode(expectOk(Value.bytes(Uint8Array.of(1)), "bytes"))).toEqual({
      ok: false,
      error: { path: [], reason: { kind: "ByteLength", actual: 1n, lower: ceiling, upper: ceiling } },
    });
    expect(codec.sizedText(ceiling, null).encode("a")).toStrictEqual({ ok: false, error: { kind: "TypeMismatch", reason: { kind: "TextLength", actual: 1, lower: ceiling } } });
    // a range of sizes: equal ends, and none above
    expect(codec.vector(codec.uint, 1, 1).decode(expectOk(Value.array([int(1n)]), "array"))).toEqual({ ok: true, value: [1n] });
    expect(codec.sizedBytes(0, null).decode(expectOk(Value.bytes(Uint8Array.of(1)), "bytes")).ok).toBe(true);
    const ints = encodeMisused("schemaIntegerBounds");
    for (const [lo, hi] of [[0, 5n], [0n, 5], ["0", null]] as const) {
      expect(codec.intRange(bad(lo), bad(hi)).encode(1n)).toStrictEqual(ints);
      expect(codec.intRange(bad(lo), bad(hi)).decode(int(1n))).toEqual(misused("schemaIntegerBounds"));
      expect(codec.safeInteger(bad(lo), bad(hi)).encode(1)).toStrictEqual(ints);
      expect(codec.safeInteger(bad(lo), bad(hi)).decode(int(1n))).toEqual(misused("schemaIntegerBounds"));
    }
    expect(expectOk(codec.intRange(0n, null).encode(1n), "valid bounds").kind).toBe("int");
  });
});

describe("a revoked Proxy is refused as a TypeMismatch, never thrown on", () => {
  /** An array Proxy, revoked: every question the engine is asked about it throws, Array.isArray included. */
  const revoked = (): never => {
    const { proxy, revoke } = Proxy.revocable([], {});
    revoke();
    return bad(proxy);
  };

  it("at the array entry points, and where an object is read", () => {
    expect(hashCommitment("SHA-256", revoked(), int(1n))).toStrictEqual(argument("array", 1));
    expect(Value.array(revoked())).toStrictEqual(argument("array", 0));
    expect(Value.map(revoked())).toStrictEqual(argument("iterable", 0));
    expect(Value.map(bad([revoked()]))).toStrictEqual(argument("mapEntry", 0, 0));
    expect(codec.vector(codec.uint, 0, null).encode(revoked())).toStrictEqual(valueType("array"));
    expect(describeFailure(revoked())).toBe("<not a decode failure>");
    expect(describeFailure(bad({ path: revoked(), reason: R }))).toBe("<not a decode failure>");
    const record = codec.record<{ readonly a: bigint }>({ a: codec.required("a", codec.uint) });
    expect(record.encode(revoked())).toStrictEqual(valueType("record"));
  });
});

/** A Proxy of `target` that revokes itself as its first read returns: every later read of it would throw. */
function revokingAfterFirstRead<T extends object>(target: T): T {
  const { proxy, revoke } = Proxy.revocable(target, {
    get: (t, name) => {
      const v: unknown = Reflect.get(t, name);
      revoke();
      return v;
    },
  });
  return proxy;
}

describe("an object or array a getter revokes while it is read is refused as a TypeMismatch, never thrown on", () => {
  const notAResult = argument("iteratorResult", 0);
  const resultRevoking = (value: unknown): never => bad({ [Symbol.iterator]: () => ({ next: () => revokingAfterFirstRead({ done: false, value }) }) });

  it("arrays, maps and their entries, and an iterator's result revoked by its own done getter", () => {
    expect(hashCommitment("SHA-256", bad(revokingAfterFirstRead([Uint8Array.of(1), Uint8Array.of(2)])), int(1n))).toStrictEqual(argument("array", 1));
    expect(Value.array(revokingAfterFirstRead([int(1n), int(2n)]))).toStrictEqual(argument("value", 0, 0));
    expect(Value.map(bad(revokingAfterFirstRead([["a", int(1n)]])))).toStrictEqual(argument("iterable", 0));
    expect(Value.map(bad([revokingAfterFirstRead(["a", int(1n)])]))).toStrictEqual(argument("value", 0, 0));
    expect(Value.map(resultRevoking(["a", int(1n)]))).toStrictEqual(notAResult);
  });

  it("the encoder's arrays, records, map entries and iterator results; failures and schema names", () => {
    expect(codec.vector(codec.uint, 0, null).encode(revokingAfterFirstRead([1n, 2n]))).toStrictEqual(valueType("array"));
    const record = codec.record<{ readonly a: bigint; readonly b: bigint }>({ a: codec.required("a", codec.uint), b: codec.required("b", codec.uint) });
    expect(record.encode(revokingAfterFirstRead({ a: 1n, b: 2n }))).toStrictEqual(valueType("record"));
    const map = codec.textMap(codec.uint);
    expect(map.encode(bad([revokingAfterFirstRead(["a", 1n])]))).toStrictEqual(valueType("mapEntry"));
    expect(map.encode(resultRevoking(["a", 1n]))).toStrictEqual(valueType("iteratorResult"));
    expect(codec.hasFields(revokingAfterFirstRead({ a: 1n, b: 2n }), ["a", "b"], ["a", "b"], ["a", "b"])).toBe(false);
    expect(describeFailure(bad(revokingAfterFirstRead({ path: [], reason: R })))).toBe("<not a decode failure>");
    expect(describeFailure(bad({ path: revokingAfterFirstRead([key("a"), key("b")]), reason: R }))).toBe("<not a decode failure>");
    expect(describeFailure(bad({ path: [], reason: revokingAfterFirstRead({ kind: "OverWeight", limit: 1n }) }))).toBe("<not a decode failure>");
    const names = codec.selectAlternative(int(1n), bad(revokingAfterFirstRead([[["a"], ["a"]]])), []);
    expect(names).toEqual(misused("schemaNames"));
  });
});

describe("decodeUtf8 validates and decodes one snapshot of shared memory", () => {
  it("a worker alternating four shared bytes between a valid and an invalid sequence never makes it throw", { timeout: 30_000 }, async () => {
    const shared = new SharedArrayBuffer(4);
    const worker = new Worker(
      "const a = new Uint8Array(require('node:worker_threads').workerData); for (;;) { a[0] = 0xf4; a[1] = 0x8f; a[2] = 0xbf; a[3] = 0xbf; a.fill(0xff); }",
      { eval: true, workerData: shared },
    );
    await once(worker, "online");
    const bytes = new Uint8Array(shared);
    let wrong = 0;
    for (let i = 0; i < 50_000; i++) {
      const text = decodeUtf8(bytes);
      // a valid snapshot decodes to U+10FFFF (or, before the worker's first write, four NULs); every other is refused,
      // never a code point out of range
      if (text !== undefined && text !== "\u{10ffff}" && text !== "\0\0\0\0") wrong += 1;
    }
    await worker.terminate();
    expect(wrong, "only U+10FFFF or a refusal").toBe(0);
  });
});
