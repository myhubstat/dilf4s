// The typed encoders' weight budget (docs/specs/canonical-encoding.md section 2): every node a model's value keeps is
// charged as it is built, so a value heavier than the budget is refused as `TooLarge`, its limit the budget as applied,
// before more than the budget is built. The default is the proof weight, 2^24; a caller gives its own. Every refusal is
// compared whole.
import { describe, expect, it } from "vitest";
import { ArrayValue, BytesValue, cbor, codec, MapValue, MAX_WEIGHT, models, NullValue, type Value } from "../src/index.js";
import { expectOk } from "./vectors.js";

const tooLarge = (limit: number) => ({ ok: false, error: { kind: "TooLarge", limit } });
const DEFAULT = Number(codec.DEFAULT_ENCODING_WEIGHT);

describe("the encoding budget", () => {
  it("defaults to the proof weight, and a value at it encodes", () => {
    expect(codec.DEFAULT_ENCODING_WEIGHT).toBe(BigInt(models.limits.MAX_PROOF_WEIGHT));
    expect(codec.DEFAULT_ENCODING_WEIGHT).toBe(2n ** 24n);
    // a byte string weighs its length and one
    const at = expectOk(codec.bytes.encode(new Uint8Array(DEFAULT - 1)), "at the budget");
    expect(at.weight).toBe(codec.DEFAULT_ENCODING_WEIGHT);
    expect(codec.bytes.encode(new Uint8Array(DEFAULT)), "one past it").toStrictEqual(tooLarge(DEFAULT));
    expect(expectOk(codec.encodeWithin(codec.bytes, new Uint8Array(DEFAULT), codec.DEFAULT_ENCODING_WEIGHT + 1n), "a larger budget").weight).toBe(codec.DEFAULT_ENCODING_WEIGHT + 1n);
    // the default given as a budget is the default; a budget of 0 is 0, which no value fits, never the default
    expect(expectOk(codec.encodeWithin(codec.bytes, new Uint8Array(DEFAULT - 1), codec.DEFAULT_ENCODING_WEIGHT), "the default given").weight).toBe(codec.DEFAULT_ENCODING_WEIGHT);
    expect(codec.encodeWithin(codec.bytes, new Uint8Array(0), 0n), "an empty byte string within 0").toStrictEqual(tooLarge(0));
  });

  it("charges a caller's budget the value's weight exactly", () => {
    const M = models.merkle.MerkleInclusion;
    const model = { index: 3n, size: 9n, path: [1, 2, 3, 4].map(() => new Uint8Array(32).fill(7)) };
    const value = expectOk(M.encode(model), "the model");
    const w = value.weight;
    expect(cbor.encode(expectOk(codec.encodeWithin(M, model, w), "within its weight")), "within its weight").toStrictEqual(cbor.encode(value));
    expect(codec.encodeWithin(M, model, w - 1n), "within one less").toStrictEqual(tooLarge(Number(w - 1n)));
    expect(codec.encodeWithin(M, model, 0n), "within 0").toStrictEqual(tooLarge(0));
    expect(codec.encodeWithin(M, model, -5n), "a negative budget is 0").toStrictEqual(tooLarge(0));
    // no encoding is shorter than its weight, so its length is a budget it fits
    const bytes = expectOk(codec.toCbor(M, model), "its encoding");
    const n = bytes.length;
    expect(n).toBeGreaterThanOrEqual(Number(w));
    expect(expectOk(codec.toCborWithin(M, model, n), "within its length")).toStrictEqual(bytes);
    expect(codec.toCborWithin(M, model, n - 1), "one short").toStrictEqual(tooLarge(n - 1));
    expect(codec.toCborWithin(M, model, 0), "a limit of 0").toStrictEqual(tooLarge(0));
  });

  it("refuses a budget or a limit not of its type as the codec's misuse or the argument's type, before the value", () => {
    expect(codec.encodeWithin(codec.bytes, new Uint8Array(1), 5 as unknown as bigint)).toStrictEqual({
      ok: false,
      error: { kind: "TypeMismatch", reason: { kind: "Misuse", misuse: "weightBudget" } },
    });
    expect(codec.toCborWithin(codec.bytes, new Uint8Array(1), 5n as unknown as number)).toStrictEqual({
      ok: false,
      error: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "number", position: 2 } },
    });
  });

  it("applies a budget past the ceiling as the ceiling, refusing an array longer than it before any element", () => {
    const unbounded = codec.vector(codec.literalText("x"), 0, null);
    // a sparse array holds no elements: refused from its length, none read
    const past = new Array<"x">(cbor.MAX_ENCODED_BYTES + 10);
    expect(codec.encodeWithin(unbounded, past, BigInt(cbor.MAX_ENCODED_BYTES) + 10n), "the ceiling").toStrictEqual(tooLarge(cbor.MAX_ENCODED_BYTES));
    expect(unbounded.encode(past), "the default").toStrictEqual(tooLarge(DEFAULT));
  });

  it("charges a map's dropped nulls to an allowance of the budget or the default, whichever is larger", () => {
    const map = codec.textMap(codec.any);
    const empty = expectOk(MapValue.of([]), "the empty map");
    const one = new Map([["k", NullValue.instance]]);
    expect(cbor.encode(expectOk(codec.encodeWithin(map, one, 1n), "a budget of 1")), "a budget of 1").toStrictEqual(cbor.encode(empty));
    const long = new Map([["k".repeat(DEFAULT), NullValue.instance]]);
    // the key's length, its node and the null's: 2^24 + 2, past an allowance of 2^24
    expect(codec.encodeWithin(map, long, 1n), "the default allowance").toStrictEqual(tooLarge(DEFAULT));
    expect(cbor.encode(expectOk(codec.encodeWithin(map, long, 2n ** 25n), "a larger budget's")), "a larger budget's").toStrictEqual(cbor.encode(empty));
    // a kept key is charged against the budget: by its UTF-16 length past it, else by its UTF-8 length
    const kept = new Map([["éé", true]]);
    const bools = codec.textMap(codec.bool);
    expect(codec.encodeWithin(bools, new Map([["x".repeat(10), true]]), 5n), "a key past it by its units").toStrictEqual(tooLarge(5));
    expect(codec.encodeWithin(bools, kept, 6n), "a key past it by its bytes").toStrictEqual(tooLarge(6));
    expect(expectOk(codec.encodeWithin(bools, kept, 7n), "within it").weight).toBe(7n);
  });

  it("charges a text once before its content, and a byte string after its size", () => {
    const hex = codec.sizedMatching("([0-9a-f]{2})*", 0, null);
    expect(expectOk(codec.encodeWithin(hex, "ab", 3n), "a sized pattern's text, charged once").weight).toBe(3n);
    expect(codec.encodeWithin(hex, "ab", 2n), "past it").toStrictEqual(tooLarge(2));
    expect(codec.encodeWithin(codec.matching("([0-9a-f]{2})*"), "zz", 2n), "before the pattern").toStrictEqual(tooLarge(2));
    expect(codec.encodeWithin(codec.sizedText(0, 1), "zz", 2n), "before the length").toStrictEqual(tooLarge(2));
    expect(codec.encodeWithin(codec.sizedBytes(0, 1), new Uint8Array(5), 2n), "the size before the budget").toStrictEqual({
      ok: false,
      error: { kind: "TypeMismatch", reason: { kind: "ByteLength", actual: 5n, lower: 0, upper: 1 } },
    });
    expect(codec.encodeWithin(codec.sizedBytes(0, null), new Uint8Array(5), 5n), "then the budget").toStrictEqual(tooLarge(5));
  });

  it("passes on a budget refusal a hand-made codec gives, as a TooLarge of its limit", () => {
    const passing = codec.leaf<string>(
      () => ({ ok: false, error: { kind: "TooLarge", limit: 7 } }),
      (v) => codec.text.decode(v),
    );
    expect(codec.vector(passing, 0, null).encode(["a"])).toStrictEqual(tooLarge(7));
    const notAResult = { ok: false, error: { kind: "TypeMismatch", reason: { kind: "Misuse", misuse: "notAResult" } } };
    for (const limit of [-1, cbor.MAX_ENCODED_BYTES + 1, 0.5]) {
      const odd = codec.leaf<string>(
        () => ({ ok: false, error: { kind: "TooLarge", limit } }),
        (v) => codec.text.decode(v),
      );
      expect(odd.encode("a"), `a limit of ${String(limit)}`).toStrictEqual(notAResult);
    }
    const atCeiling = codec.leaf<string>(
      () => ({ ok: false, error: { kind: "TooLarge", limit: cbor.MAX_ENCODED_BYTES } }),
      (v) => codec.text.decode(v),
    );
    expect(atCeiling.encode("a"), "a limit of the ceiling").toStrictEqual(tooLarge(cbor.MAX_ENCODED_BYTES));
  });

  it("charges a union's text before it is built, at the root and in a container", () => {
    const types = models.codecErrors.HostType;
    expect(codec.encodeWithin(types, "boolean", 7n), "at the root, past it").toStrictEqual(tooLarge(7));
    expect(expectOk(codec.encodeWithin(types, "boolean", 8n), "at the root, within it").weight).toBe(8n);
    const listed = codec.vector(types, 0, null);
    expect(codec.encodeWithin(listed, ["text"], 5n), "in an array, past it").toStrictEqual(tooLarge(5));
    expect(expectOk(codec.encodeWithin(listed, ["text"], 6n), "in an array, within it").weight).toBe(6n);
  });

  it("charges a literal text before it is given, built once with the codec", () => {
    const abc = codec.literalText("abc");
    expect(codec.encodeWithin(abc, "abc", 3n)).toStrictEqual(tooLarge(3));
    expect(expectOk(codec.encodeWithin(abc, "abc", 4n), "within its weight").weight).toBe(4n);
    // each result its own: changing one changes neither the codec nor the next
    const first = codec.encodeWithin(abc, "abc", 4n) as { ok: boolean; value: unknown };
    first.value = null;
    expect(expectOk(codec.encodeWithin(abc, "abc", 4n), "after a caller changed one").weight).toBe(4n);
    // a text with an unpaired surrogate (three bytes, as a union's) is charged before it is refused, as a union's is
    const lone = "\ud800";
    const surrogate = codec.literalText(lone);
    const union = codec.union<string>("Lone", [], [lone]);
    for (const [name, c] of [["the literal", surrogate], ["the union", union]] as const) {
      expect(codec.encodeWithin(c, lone, 3n), `${name}, past its weight`).toStrictEqual(tooLarge(3));
      const refused = codec.encodeWithin(c, lone, 4n);
      expect(refused, `${name}, within it`).toStrictEqual({ ok: false, error: { kind: "UnpairedSurrogate" } });
      (refused as { ok: boolean; error: { kind: string } }).error.kind = "changed";
      expect(codec.encodeWithin(c, lone, 4n), `${name}, after a caller changed one`).toStrictEqual({ ok: false, error: { kind: "UnpairedSurrogate" } });
    }
  });

  it("charges a null at the root, which no container charges", () => {
    expect(codec.encodeWithin(codec.any, NullValue.instance, 0n), "within 0").toStrictEqual(tooLarge(0));
    expect(expectOk(codec.encodeWithin(codec.any, NullValue.instance, 1n), "within its weight").kind).toBe("null");
  });

  it("refuses a value heavier than the ceiling under any budget, alone or in an array", () => {
    // 64 levels of pairs over one byte string weigh past 2^63 - 1, saturating there
    let shared: Value = expectOk(BytesValue.of(new Uint8Array(1)), "a byte");
    for (let i = 0; i < 64; i++) shared = expectOk(ArrayValue.of([shared, shared]), "a pair");
    expect(shared.weight).toBe(MAX_WEIGHT);
    const all = 2n ** 64n;
    expect(codec.encodeWithin(codec.any, shared, all), "alone").toStrictEqual(tooLarge(cbor.MAX_ENCODED_BYTES));
    expect(codec.encodeWithin(codec.vector(codec.any, 0, null), [shared], all), "in an array").toStrictEqual(tooLarge(cbor.MAX_ENCODED_BYTES));
  });

  it("refuses an array the ceiling holds by weight but no encoding within it does, before any element", () => {
    const unbounded = codec.vector(codec.literalText("x"), 0, null);
    const all = 2n ** 64n;
    // an array of 2^16 or more elements has a 5-byte head: ceiling - 5 elements of a byte each are the most it holds
    const oneMore = new Array<"x">(cbor.MAX_ENCODED_BYTES - 4);
    expect(codec.encodeWithin(unbounded, oneMore, all), "one more than it holds").toStrictEqual(tooLarge(cbor.MAX_ENCODED_BYTES));
    const most = new Array<"x">(cbor.MAX_ENCODED_BYTES - 5);
    // a sparse array's first element is undefined, which the element refuses: the array was not refused first
    expect(codec.encodeWithin(unbounded, most, all), "the most it holds").toStrictEqual({
      ok: false,
      error: { kind: "TypeMismatch", reason: { kind: "ValueType", expected: "text" } },
    });
  });

  it("refuses a text past the budget by its UTF-16 length or, failing that, its UTF-8 length", () => {
    expect(codec.encodeWithin(codec.text, "x".repeat(10), 5n), "by its UTF-16 length").toStrictEqual(tooLarge(5));
    // two units, four bytes: within the budget by the units, past it by the bytes
    expect(codec.encodeWithin(codec.text, "éé", 4n), "by its UTF-8 length").toStrictEqual(tooLarge(4));
    expect(expectOk(codec.encodeWithin(codec.text, "éé", 5n), "within it").weight).toBe(5n);
    expect(codec.encodeWithin(codec.sizedText(0, 3), "éé", 5n), "then its size, by the length measured").toStrictEqual({
      ok: false,
      error: { kind: "TypeMismatch", reason: { kind: "TextLength", actual: 4, lower: 0, upper: 3 } },
    });
  });
});
