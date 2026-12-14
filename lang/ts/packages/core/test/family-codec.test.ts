import { describe, expect, it } from "vitest";

import { cbor, codec, describeFailure, json, MapValue, MAX_DEPTH, models, Preview, refusalOf, Value, type DecodeFailure, type Result, type SchemaReason } from "../src/index.js";
import type { Codec } from "../src/codec.js";
import { boolValue, expectOk, int } from "./vectors.js";

const { CanonicalError, DecodeReason, DecodeRefusal, IntegerBound } = models.codecErrors;

/** `x` through canonical CBOR and back, and through canonical JSON and back: each the same value. */
function roundTrips<T>(c: Codec<T>, x: T): void {
  const v = expectOk(c.encode(x), "encodes");
  expect(expectOk(codec.fromCbor(c, expectOk(codec.toCbor(c, x), "CBOR")), "from CBOR"), "CBOR").toEqual(x);
  expect(expectOk(codec.fromJson(c, expectOk(json.renderWithin(v, 1 << 20), "JSON")), "from JSON"), "JSON").toEqual(x);
}

const text = (s: string): Value => expectOk(Value.text(s), "text");
const map = (entries: readonly (readonly [string, Value])[]): Value => expectOk(MapValue.of(entries), "a map");
/** A decode refusal at `path`: a string a map key, a number an array index. */
const refusal = (path: readonly (string | number)[], reason: unknown): unknown => ({
  ok: false,
  error: { path: path.map((p) => (typeof p === "number" ? { kind: "Index", index: p } : { kind: "Key", key: Preview.of(p) })), reason },
});
/** A refused encoding, and why. */
const mismatched = (reason: SchemaReason): unknown => ({ ok: false, error: { kind: "TypeMismatch", reason } });
const shown = <T>(r: Result<T, DecodeFailure>): string => (r.ok ? "accepted" : describeFailure(r.error));

describe("an error family's codec is a map of its kind and that kind's fields", () => {
  it("round trips a family's kinds: a preview, a nested family, optional fields absent and present", () => {
    roundTrips(CanonicalError, { kind: "DuplicateKey", key: Preview.of("k".repeat(40)) });
    roundTrips(CanonicalError, { kind: "UnpairedSurrogate" });
    roundTrips(CanonicalError, { kind: "InvalidNumber", length: 5, offset: 2, bound: { kind: "Digits", digits: 50, limit: 40 } });
    roundTrips(CanonicalError, { kind: "InvalidNumber" });
    roundTrips(IntegerBound, { kind: "Exact", value: -(1n << 128n) });
    roundTrips(IntegerBound, { kind: "Wide", negative: true, bits: 200 });
    roundTrips(DecodeReason, { kind: "ExpectedType", expected: ["map", "text"], actual: "bool" });
    roundTrips(DecodeRefusal, {
      kind: "Decode",
      reason: { kind: "IntegerRange", negative: false, bits: 70, upper: { kind: "Exact", value: (1n << 64n) - 1n } },
      path: [
        { kind: "Key", key: Preview.of("list") },
        { kind: "Index", index: 3 },
      ],
      depth: 2,
    });
  });

  it("writes the kind under \"kind\" and leaves an absent optional field out", () => {
    const v = expectOk(CanonicalError.encode({ kind: "InvalidNumber", length: 5 }), "encodes");
    expect(v).toEqual(map([["kind", text("InvalidNumber")], ["length", int(5n)]]));
    expect(expectOk(IntegerBound.encode({ kind: "Wide", negative: false, bits: 129 }), "encodes")).toEqual(
      map([["kind", text("Wide")], ["negative", boolValue(false)], ["bits", int(129n)]]),
    );
  });

  it("decodes cheapest first: a map, a kind, a text, one of the kinds, then the kind's keys and fields", () => {
    expect(IntegerBound.decode(int(1n)), "not a map").toEqual(refusal([], { kind: "ExpectedType", expected: ["map"], actual: "int" }));
    expect(IntegerBound.decode(map([["value", int(1n)]])), "no kind").toEqual(refusal([], { kind: "MissingKey", key: Preview.of("kind") }));
    expect(IntegerBound.decode(map([["kind", int(1n)]])), "a kind that is not text").toEqual(refusal(["kind"], { kind: "ExpectedType", expected: ["text"], actual: "int" }));
    expect(IntegerBound.decode(map([["kind", text("Huge")]])), "no such kind").toEqual(refusal(["kind"], { kind: "UnknownTextAlternative", actual: Preview.of("Huge") }));
    expect(IntegerBound.decode(map([["kind", text("Huge")], ["zzz", int(1n)]])), "no such kind, and a key no kind allows").toEqual(
      refusal(["kind"], { kind: "UnknownTextAlternative", actual: Preview.of("Huge") }),
    );
    expect(IntegerBound.decode(map([["kind", text("Exact")], ["bits", int(1n)], ["zzz", int(1n)]])), "keys outside the kind").toEqual(
      refusal([], { kind: "UnknownKeys", count: 2, first: Preview.of("zzz") }),
    );
    expect(IntegerBound.decode(map([["kind", text("Wide")], ["bits", int(1n)]])), "a missing field").toEqual(refusal([], { kind: "MissingKey", key: Preview.of("negative") }));
    expect(IntegerBound.decode(map([["kind", text("Wide")], ["negative", int(1n)], ["bits", int(1n)]])), "a field of the wrong type").toEqual(
      refusal(["negative"], { kind: "ExpectedType", expected: ["bool"], actual: "int" }),
    );
    expect(shown(IntegerBound.decode(map([["kind", text("Huge")]]))), "its presentation").toBe('kind: "Huge" (UTF-8 length 4) is not an alternative');
  });

  it("a wide bound is wider than 128 bits on the wire, its bit length at most 2^53 - 1: 128 is refused at bits, 129 accepted", () => {
    const wide = (bits: bigint): Value => map([["kind", text("Wide")], ["negative", boolValue(false)], ["bits", int(bits)]]);
    expect(IntegerBound.decode(wide(128n))).toEqual(
      refusal(["bits"], { kind: "IntegerRange", negative: false, bits: 8, lower: { kind: "Exact", value: 129n }, upper: { kind: "Exact", value: 9007199254740991n } }),
    );
    expect(IntegerBound.decode(wide(129n))).toEqual({ ok: true, value: { kind: "Wide", negative: false, bits: 129 } });
    expect(IntegerBound.encode({ kind: "Wide", negative: false, bits: 128 })).toStrictEqual(
      mismatched({ kind: "IntegerRange", negative: false, bits: 8, lower: { kind: "Exact", value: 129n }, upper: { kind: "Exact", value: 9007199254740991n } }),
    );
    expect(IntegerBound.decode(map([["kind", text("Exact")], ["value", int(1n << 128n)]])), "an exact end past 128 bits").toEqual(
      refusal(["value"], { kind: "IntegerRange", negative: false, bits: 129, lower: { kind: "Exact", value: -(1n << 128n) }, upper: { kind: "Exact", value: (1n << 128n) - 1n } }),
    );
  });

  it("a nested family's refusal is placed under its key", () => {
    const nested = map([["kind", text("InvalidNumber")], ["bound", map([["kind", text("Digits")], ["digits", int(1n)]])]]);
    expect(CanonicalError.decode(nested)).toEqual(refusal(["bound"], { kind: "MissingKey", key: Preview.of("limit") }));
  });

  it("encoding takes the case of a value's kind, and refuses a value of no kind", () => {
    const bad = (x: unknown): models.codecErrors.IntegerBound => x as models.codecErrors.IntegerBound;
    const none = mismatched({ kind: "NoAlternative", choiceName: Preview.of("IntegerBound") });
    // a text kind that is no kind of the family is refused as the decoder refuses it, the kind previewed
    expect(IntegerBound.encode(bad({ kind: "Huge" }))).toStrictEqual(mismatched({ kind: "UnknownTextAlternative", actual: Preview.of("Huge") }));
    const decodedKind = IntegerBound.decode(map([["kind", text("Huge")]]));
    expect(decodedKind.ok ? undefined : decodedKind.error.reason, "the decoder's reason").toStrictEqual({ kind: "UnknownTextAlternative", actual: Preview.of("Huge") });
    // a kind that is no text, or a value with no kind, fits no case
    expect(IntegerBound.encode(bad({ kind: 1 }))).toStrictEqual(none);
    expect(IntegerBound.encode(bad({}))).toStrictEqual(none);
    expect(IntegerBound.encode(bad(null))).toStrictEqual(none);
    expect(IntegerBound.encode(bad("Exact"))).toStrictEqual(none);
    expect(IntegerBound.encode(bad({ kind: "Exact", value: 1 })), "a field of the wrong type").toStrictEqual(mismatched({ kind: "ValueType", expected: "integer" }));
    let reads = 0;
    const counted = {
      get kind(): string {
        reads++;
        return "Exact";
      },
      value: 1n,
    };
    expect(expectOk(IntegerBound.encode(bad(counted)), "encodes")).toEqual(map([["kind", text("Exact")], ["value", int(1n)]]));
    expect(reads, "the kind read once, to choose the case, which writes it").toBe(1);
    // a kind that changes its answer is the first answer's case, written as that kind
    let asked = 0;
    const fickle = {
      get kind(): string {
        asked++;
        return asked === 1 ? "Exact" : "Wide";
      },
      value: 1n,
      negative: false,
      bits: 200,
    };
    expect(expectOk(IntegerBound.encode(bad(fickle)), "encodes")).toEqual(map([["kind", text("Exact")], ["value", int(1n)]]));
    expect(asked, "read once").toBe(1);
    const nested = expectOk(codec.vector(IntegerBound, 0, null).encode([bad({ ...fickle, get kind(): string {
      asked++;
      return "Exact";
    } })]), "nested");
    expect(nested, "in a container too").toEqual(expectOk(Value.array([map([["kind", text("Exact")], ["value", int(1n)]])]), "an array"));
  });

  it("a family at the depth limit is refused as a record is, before its value is read", () => {
    const depth = { ok: false, error: { kind: "DepthExceeded", limit: MAX_DEPTH } };
    let reads = 0;
    const counted = {
      get kind(): string {
        reads++;
        return "Exact";
      },
      value: 1n,
    } as unknown as models.codecErrors.IntegerBound;
    expect(IntegerBound.encode(counted, MAX_DEPTH), "at the limit").toEqual(depth);
    expect(codec.vector(IntegerBound, 0, null).encode([counted], MAX_DEPTH - 1), "nested at the limit").toEqual(depth);
    expect(reads, "no getter read").toBe(0);
    expect(expectOk(IntegerBound.encode(counted, MAX_DEPTH - 1), "one below the limit")).toEqual(map([["kind", text("Exact")], ["value", int(1n)]]));
  });

  it("a family's cases that are not an object of codecs make a codec refusing everything", () => {
    const broken = codec.family<{ readonly kind: "A" }>("F", null as unknown as codec.FamilyCases<{ readonly kind: "A" }>);
    expect(broken.encode({ kind: "A" })).toStrictEqual(mismatched({ kind: "Misuse", misuse: "schemaCases" }));
    expect(broken.decode(map([["kind", text("A")]]))).toEqual(refusal([], { kind: "Misuse", misuse: "schemaCases" }));
    const unnamed = codec.family<{ readonly kind: "A" }>(5 as unknown as string, { A: codec.record({ kind: codec.required("kind", codec.literalText("A")) }) });
    expect(unnamed.decode(map([["kind", text("A")]]))).toEqual(refusal([], { kind: "Misuse", misuse: "schemaName" }));
  });
});

describe("an error's integer is a number, decoded only as far as 2^53 - 1", () => {
  const n = codec.safeInteger(0n, 9223372036854775807n);
  const top = BigInt(Number.MAX_SAFE_INTEGER);

  it("decodes up to 2^53 - 1, refusing the schema's range first, with its own ends, then the ceiling, with clamped ends", () => {
    const schema = { lower: { kind: "Exact", value: 0n }, upper: { kind: "Exact", value: 9223372036854775807n } };
    expect(n.decode(int(top))).toEqual({ ok: true, value: Number.MAX_SAFE_INTEGER });
    // outside the schema's range: the same refusal every SDK gives
    expect(n.decode(int(-3n)), "below the schema").toEqual(refusal([], { kind: "IntegerRange", negative: true, bits: 2, ...schema }));
    expect(n.decode(int(-1n)), "below the schema").toEqual(refusal([], { kind: "IntegerRange", negative: true, bits: 1, ...schema }));
    expect(n.decode(int(-4n)), "below the schema").toEqual(refusal([], { kind: "IntegerRange", negative: true, bits: 3, ...schema }));
    expect(n.decode(int(1n << 63n)), "above the schema").toEqual(refusal([], { kind: "IntegerRange", negative: false, bits: 64, ...schema }));
    // within the schema's range, past what a number holds: the ceiling, this SDK's own
    expect(n.decode(int(top + 1n)), "past the ceiling").toEqual(
      refusal([], { kind: "IntegerRange", negative: false, bits: 54, lower: { kind: "Exact", value: 0n }, upper: { kind: "Exact", value: top } }),
    );
    const signed = codec.safeInteger(-(1n << 63n), (1n << 63n) - 1n);
    expect(signed.decode(int(-(top + 1n))), "past the negative ceiling").toEqual(
      refusal([], { kind: "IntegerRange", negative: true, bits: 54, lower: { kind: "Exact", value: -top }, upper: { kind: "Exact", value: top } }),
    );
    expect(signed.decode(int(-(1n << 64n))), "below the signed schema").toEqual(
      refusal([], { kind: "IntegerRange", negative: true, bits: 65, lower: { kind: "Exact", value: -(1n << 63n) }, upper: { kind: "Exact", value: (1n << 63n) - 1n } }),
    );
    expect(codec.safeInteger(-5n, 5n).decode(int(-5n))).toEqual({ ok: true, value: -5 });
    expect(codec.safeInteger(-5n, 5n).decode(int(6n)), "a narrow schema's own ends").toEqual(
      refusal([], { kind: "IntegerRange", negative: false, bits: 3, lower: { kind: "Exact", value: -5n }, upper: { kind: "Exact", value: 5n } }),
    );
    expect(n.decode(text("1"))).toEqual(refusal([], { kind: "ExpectedType", expected: ["int"], actual: "text" }));
  });

  it("encodes a safe integer within the range, and nothing else", () => {
    expect(n.encode(Number.MAX_SAFE_INTEGER)).toEqual({ ok: true, value: int(top) });
    expect(n.encode(1.5)).toStrictEqual(mismatched({ kind: "ValueType", expected: "wholeNumber" }));
    expect(n.encode(2 ** 53)).toStrictEqual(mismatched({ kind: "ValueType", expected: "wholeNumber" }));
    expect(n.encode(-1)).toStrictEqual(mismatched({ kind: "IntegerRange", negative: true, bits: 1, lower: { kind: "Exact", value: 0n }, upper: { kind: "Exact", value: 9223372036854775807n } }));
  });
});

describe("a preview is decoded only as Preview.of could have built it", () => {
  const fields = (head: string, length: bigint): Value => map([["head", text(head)], ["length", int(length)]]);
  const invalid = (refusal: string): unknown => ({ ok: false, error: { path: [], reason: { kind: "InvalidPreview", refusal } } });
  const a32 = "a".repeat(32);

  it("accepts a whole short text, a cut head of 32 code points, and round trips Preview.of", () => {
    expect(codec.preview.decode(fields("abc", 3n))).toEqual({ ok: true, value: Preview.of("abc") });
    expect(codec.preview.decode(fields(a32, 33n))).toEqual({ ok: true, value: Preview.of("a".repeat(33)) });
    expect(codec.preview.decode(fields(a32, 32n))).toEqual({ ok: true, value: Preview.of(a32) });
    expect(codec.preview.decode(fields("", 0n))).toEqual({ ok: true, value: Preview.of("") });
    const emoji = "\u{1f600}".repeat(32);
    expect(codec.preview.decode(fields(emoji, 1000n))).toEqual({ ok: true, value: Preview.of("\u{1f600}".repeat(250)) });
    for (const s of ["", "abc", "\ud800x", "é".repeat(40), "x".repeat(1 << 20)]) {
      const p = Preview.of(s);
      expect(expectOk(codec.preview.decode(expectOk(codec.preview.encode(p), "encodes")), "decodes"), JSON.stringify(s.slice(0, 8))).toEqual(p);
    }
  });

  it("refuses a head of more than 32 code points first, then a length below the head, then a head not full", () => {
    expect(codec.preview.decode(fields("a".repeat(33), 1n)), "too long, and a short length").toEqual(invalid("headTooLong"));
    expect(codec.preview.decode(fields("\u{1f600}".repeat(33), 200n))).toEqual(invalid("headTooLong"));
    expect(codec.preview.decode(fields("abc", 2n))).toEqual(invalid("lengthBelowHead"));
    expect(codec.preview.decode(fields(a32, 31n))).toEqual(invalid("lengthBelowHead"));
    expect(codec.preview.decode(fields("abc", 4n))).toEqual(invalid("headNotFull"));
    expect(shown(codec.preview.decode(fields("abc", 4n))), "its presentation").toBe("<root>: not a preview: headNotFull");
  });

  it("encodes as a record does at the depth limit, and refuses a preview its decoder would refuse", () => {
    const depth = { ok: false, error: { kind: "DepthExceeded", limit: MAX_DEPTH } };
    const record = codec.record<{ readonly a: bigint }>({ a: codec.required("a", codec.uint) });
    expect(record.encode({ a: 1n }, MAX_DEPTH), "a record at the limit").toEqual(depth);
    expect(codec.preview.encode(Preview.of("a"), MAX_DEPTH), "a preview at the limit").toEqual(depth);
    expect(codec.preview.encode("a" as unknown as Preview, MAX_DEPTH), "the depth first, as a record's").toEqual(depth);
    expect(expectOk(codec.preview.encode(Preview.of("a"), MAX_DEPTH - 1), "one below the limit")).toEqual(fields("a", 1n));
    // nested: a vector at the level below the limit holds the preview at the limit
    expect(codec.vector(codec.preview, 0, null).encode([Preview.of("a")], MAX_DEPTH - 1), "nested at the limit").toEqual(depth);
    expect(codec.preview.encode(Preview.notText), "Preview.notText: its length is below its head").toStrictEqual(mismatched({ kind: "InvalidPreview", refusal: "lengthBelowHead" }));
    expect(codec.preview.decode(fields("<not text>", 0n)), "as its decoder refuses it").toEqual(invalid("lengthBelowHead"));
  });

  it("reads its fields as a record does, its length at most 2^53 - 1", () => {
    expect(codec.preview.decode(map([["head", text("a")]]))).toEqual(refusal([], { kind: "MissingKey", key: Preview.of("length") }));
    expect(codec.preview.decode(map([["length", int(1n)]]))).toEqual(refusal([], { kind: "MissingKey", key: Preview.of("head") }));
    expect(codec.preview.decode(map([["head", int(1n)], ["length", int(1n)]]))).toEqual(refusal(["head"], { kind: "ExpectedType", expected: ["text"], actual: "int" }));
    expect(codec.preview.decode(map([["head", text("a")], ["length", int(1n)], ["x", int(1n)]]))).toEqual(refusal([], { kind: "UnknownKeys", count: 1, first: Preview.of("x") }));
    const top = BigInt(Number.MAX_SAFE_INTEGER);
    expect(codec.preview.decode(fields(a32, top + 1n))).toEqual(
      refusal(["length"], { kind: "IntegerRange", negative: false, bits: 54, lower: { kind: "Exact", value: 0n }, upper: { kind: "Exact", value: top } }),
    );
    expect(codec.preview.decode(int(1n))).toEqual(refusal([], { kind: "ExpectedType", expected: ["map"], actual: "int" }));
    expect(codec.preview.encode("abc" as unknown as Preview)).toStrictEqual(mismatched({ kind: "ValueType", expected: "preview" }));
  });
});

describe("decode failures carry typed reasons", () => {
  it("an integer literal is held as a range's end is, past 2^53 - 1 exactly", () => {
    const literal = (1n << 60n) + 1n;
    const refused = codec.literalInt(literal).decode(int(1n));
    const reason = { kind: "IntegerLiteral", expected: { kind: "Exact", value: literal }, negative: false, actualBits: 1 } as const;
    expect(refused).toEqual(refusal([], reason));
    roundTrips(DecodeReason, reason);
    expect(shown(refused), "its presentation").toBe("<root>: expected 1152921504606846977, got an integer of 1 bits");
    expect(codec.literalInt(1n << 200n).decode(int(1n))).toEqual(refusal([], { kind: "IntegerLiteral", expected: { kind: "Wide", negative: false, bits: 201 }, negative: false, actualBits: 1 }));
  });

  it("a choice's wrong kind names the kinds it takes: a map if it has records, a text if it has texts", () => {
    const { PreviewRefusal } = models.codecErrors;
    expect(PreviewRefusal.decode(boolValue(true)), "a text-only choice given a bool").toEqual(refusal([], { kind: "ExpectedType", expected: ["text"], actual: "bool" }));
    expect(PreviewRefusal.decode(map([])), "a text-only choice given a map").toEqual(refusal([], { kind: "ExpectedType", expected: ["text"], actual: "map" }));
    expect(PreviewRefusal.decode(text("x")), "a text that is none").toEqual(refusal([], { kind: "UnknownTextAlternative", actual: Preview.of("x") }));
    type R = { readonly a: bigint } | { readonly b: bigint };
    const A = codec.record<{ readonly a: bigint }>({ a: codec.required("a", codec.uint) });
    const B = codec.record<{ readonly b: bigint }>({ b: codec.required("b", codec.uint) });
    const records = codec.union<R>("R", [codec.alternative(A, [["a"], ["a"]], [["a"], ["a"]]), codec.alternative(B, [["b"], ["b"]], [["b"], ["b"]])], []);
    expect(records.decode(text("a")), "a record-only choice given a text").toEqual(refusal([], { kind: "ExpectedType", expected: ["map"], actual: "text" }));
    expect(records.decode(map([["c", int(1n)]])), "a map that fits none").toEqual(refusal([], { kind: "NoMapAlternative", keys: 1 }));
    expect(codec.selectAlternative(int(1n), [], []), "a choice of nothing").toEqual(refusal([], { kind: "Misuse", misuse: "schemaNames" }));
    expect(DecodeReason.decode(map([["kind", text("InvalidPreview")], ["refusal", boolValue(true)]])), "a family's field").toEqual(
      refusal(["refusal"], { kind: "ExpectedType", expected: ["text"], actual: "bool" }),
    );
  });

  it("a generated enumeration names itself and the integer's bit length, however wide the integer", () => {
    const unknown = (actualBits: number, negative = false): unknown => refusal([], { kind: "UnknownEnumInteger", enumName: Preview.of("TrieChildren"), negative, actualBits });
    expect(models.trie.TrieChildren.decode(int(99n))).toEqual(unknown(7));
    expect(models.trie.TrieChildren.decode(int(7n)), "a narrow non-case").toEqual(unknown(3));
    expect(models.trie.TrieChildren.decode(int(1n << 64n)), "past 64 bits").toEqual(unknown(65));
    expect(models.trie.TrieChildren.decode(int(-3n)), "a negative, by its sign and magnitude's bit length").toEqual(unknown(2, true));
    expect(models.trie.TrieChildren.decode(int(-4n)), "-2^2").toEqual(unknown(3, true));
    expect(models.trie.TrieChildren.decode(int(-1n)), "-1").toEqual(unknown(1, true));
    expect(models.trie.TrieChildren.decode(int(0n))).toEqual(unknown(0));
    expect(models.trie.TrieChildren.decode(int(3n)), "3 is a case").toEqual({ ok: true, value: "both" });
  });

  it("a hand-made codec's reason is checked whole, into a copy: a Canonical cause by its kind's fields, an integer bound by its width", () => {
    const giving = (reason: unknown): Codec<string> =>
      codec.leaf<string>(
        (s) => codec.text.encode(s),
        () => ({ ok: false, error: { path: [], reason } }) as unknown as Result<string, DecodeFailure>,
      );
    const misused = refusal([], { kind: "Misuse", misuse: "notAResult" });
    const malformed: readonly (readonly [string, unknown])[] = [
      ["DuplicateKey without its key", { kind: "Canonical", cause: { kind: "DuplicateKey" } }],
      ["DuplicateKey with a string key", { kind: "Canonical", cause: { kind: "DuplicateKey", key: "k" } }],
      ["JsonSyntax with a reason outside its list", { kind: "Canonical", cause: { kind: "JsonSyntax", offset: 1, reason: "expectedSomething" } }],
      ["InvalidNumber with a bound of no kind", { kind: "Canonical", cause: { kind: "InvalidNumber", bound: { kind: "Huge", limit: 1 } } }],
      ["InvalidNumber with a negative length", { kind: "Canonical", cause: { kind: "InvalidNumber", length: -1 } }],
      ["Unsupported with a tag that is a number", { kind: "Canonical", cause: { kind: "Unsupported", offset: 0n, item: { kind: "Tag", tag: 5 } } }],
      ["Unsupported with information past 255", { kind: "Canonical", cause: { kind: "Unsupported", offset: 0n, item: { kind: "FloatOrSimple", info: 256 } } }],
      ["Unsupported with an offset that is a number (a 64-bit size is a bigint)", { kind: "Canonical", cause: { kind: "Unsupported", offset: 0, item: { kind: "NonTextKey" } } }],
      ["UnexpectedEnd with an offset past 2^63 - 1", { kind: "Canonical", cause: { kind: "UnexpectedEnd", offset: 1n << 63n } }],
      ["NotJsonRepresentable with a text outside its list", { kind: "Canonical", cause: { kind: "NotJsonRepresentable", what: "a date" } }],
      ["IntegerRange with an exact end of 201 bits", { kind: "IntegerRange", negative: false, bits: 1, lower: { kind: "Exact", value: 1n << 200n } }],
      ["IntegerRange with a wide end of 5 bits", { kind: "IntegerRange", negative: false, bits: 1, upper: { kind: "Wide", negative: false, bits: 5 } }],
      ["IntegerLiteral with a number", { kind: "IntegerLiteral", expected: 7, actualBits: 1 }],
    ];
    for (const [what, reason] of malformed) expect(giving(reason).decode(text("a")), what).toEqual(misused);
    const valid: readonly unknown[] = [
      { kind: "DuplicateKey", key: Preview.of("k") },
      { kind: "InvalidNumber", length: 3, bound: { kind: "Scale", scale: -5, limit: 6176 } },
      { kind: "Unsupported", offset: 0n, item: { kind: "Tag", tag: (1n << 64n) - 1n } },
      { kind: "NonCanonical", offset: 2n, reason: "keyOrder" },
      { kind: "UnexpectedEnd", offset: (1n << 63n) - 1n },
      { kind: "NotJsonRepresentable", what: "non-terminating rational" },
    ];
    for (const cause of valid) {
      const given = giving({ kind: "Canonical", cause }).decode(text("a"));
      // the snapshot is the reason's; the cause as given is kept beside it
      expect(given, JSON.stringify(cause, (_, v: unknown) => (typeof v === "bigint" ? v.toString() : v))).toEqual({ ok: false, error: { path: [], reason: { kind: "Canonical", cause }, cause } });
      const copy = given.ok ? undefined : given.error.reason.kind === "Canonical" ? given.error.reason.cause : undefined;
      expect(copy, "an equal snapshot").toEqual(cause);
      expect(copy, "not the caller's object").not.toBe(cause);
    }
    const wide = { kind: "IntegerRange", negative: false, bits: 300, lower: { kind: "Wide", negative: true, bits: 201 }, upper: { kind: "Exact", value: -(1n << 128n) } };
    expect(giving(wide).decode(text("a")), "a wide end past 128 bits, an exact one of 128").toEqual(refusal([], wide));
  });

  it("a hand-made codec's reason is read once, into a snapshot: rendering and encoding never read the caller's object again", () => {
    const giving = (reason: unknown): Codec<string> =>
      codec.leaf<string>(
        (s) => codec.text.encode(s),
        () => ({ ok: false, error: { path: [], reason } }) as unknown as Result<string, DecodeFailure>,
      );
    // a cause whose kind getter revokes its own Proxy once it has answered
    const cell: { revoke?: () => void } = {};
    const revoking = Proxy.revocable({ kind: "UnpairedSurrogate" }, {
      get: (t, k) => {
        const v: unknown = Reflect.get(t, k);
        if (k === "kind") cell.revoke?.();
        return v;
      },
    });
    cell.revoke = revoking.revoke;
    const first = giving({ kind: "Canonical", cause: revoking.proxy }).decode(text("a"));
    // the failure keeps the revoked Proxy as its cause: its parts are compared one by one, so no matcher reads the Proxy
    expect(first.ok ? undefined : first.error.path).toEqual([]);
    expect(first.ok ? undefined : first.error.reason).toEqual({ kind: "Canonical", cause: { kind: "UnpairedSurrogate" } });
    expect(first.ok ? false : first.error.cause === (revoking.proxy as unknown), "the cause as given, kept").toBe(true);
    const snapshot = first.ok ? undefined : first.error.reason;
    // compared by identity alone: the revoked Proxy is never handed to a matcher, which would ask it questions
    const same = (snapshot?.kind === "Canonical" ? (snapshot.cause as unknown) : undefined) === (revoking.proxy as unknown);
    expect(same, "a snapshot, not the caller's object").toBe(false);
    expect(shown(first), "rendered from the snapshot").toBe("<root>: not canonical: UnpairedSurrogate");
    if (snapshot !== undefined) expect(expectOk(DecodeReason.encode(snapshot), "encoded from the snapshot")).toEqual(map([["kind", text("Canonical")], ["cause", map([["kind", text("UnpairedSurrogate")]])]]));
    // a cause whose kind changes its answer: the first is the snapshot's, and nothing asks again
    let asked = 0;
    const fickle = {
      get kind(): string {
        asked++;
        return asked === 1 ? "DepthExceeded" : "UnpairedSurrogate";
      },
      limit: 256,
    };
    const second = giving({ kind: "Canonical", cause: fickle }).decode(text("a"));
    expect(second.ok ? undefined : second.error.reason).toEqual({ kind: "Canonical", cause: { kind: "DepthExceeded", limit: 256 } });
    expect(second.ok ? undefined : second.error.cause, "the cause as given, kept, not read").toBe(fickle);
    expect(shown(second)).toBe("<root>: not canonical: DepthExceeded");
    const again = second.ok ? undefined : second.error.reason;
    if (again !== undefined) expect(expectOk(DecodeReason.encode(again), "encodes")).toEqual(map([["kind", text("Canonical")], ["cause", map([["kind", text("DepthExceeded")], ["limit", int(256n)]])]]));
    expect(asked, "the caller's kind read once").toBe(1);
  });

  it("a hand-made codec's Canonical cause as given is kept beside the snapshot, wherever the failure is placed", () => {
    class Refused extends Error {
      readonly kind = "UnpairedSurrogate";
    }
    const err = new Refused("from the codec");
    const L = codec.leaf<string>(
      (s) => codec.text.encode(s),
      () => ({ ok: false, error: { path: [], reason: { kind: "Canonical", cause: err } } }) as unknown as Result<string, DecodeFailure>,
    );
    const nested = codec.vector(L, 0, null).decode(expectOk(Value.array([text("a")]), "an array"));
    expect(nested.ok).toBe(false);
    if (nested.ok) return;
    const failure = nested.error;
    expect(failure.path, "placed under its element").toStrictEqual([{ kind: "Index", index: 0 }]);
    expect(failure.cause, "the Error as given: its identity, stack and chain").toBe(err);
    expect(failure.reason, "the snapshot").toEqual({ kind: "Canonical", cause: { kind: "UnpairedSurrogate" } });
    expect(failure.reason.kind === "Canonical" ? failure.reason.cause : undefined, "not the Error").not.toBe(err);
    expect(describeFailure(failure), "rendered from the snapshot").toBe("[0]: not canonical: UnpairedSurrogate");
    expect(expectOk(DecodeReason.encode(failure.reason), "encoded from the snapshot")).toEqual(map([["kind", text("Canonical")], ["cause", map([["kind", text("UnpairedSurrogate")]])]]));
    // through a reference, a record, and the entry points
    const inRecord = codec.record<{ readonly x: string }>({ x: codec.required("x", codec.defer(() => L)) }).decode(map([["x", text("a")]]));
    expect(inRecord.ok ? undefined : inRecord.error.cause, "under a record's field").toBe(err);
    const top = codec.fromJson(L, '"a"');
    expect(top.ok ? undefined : top.error.kind === "Decode" ? top.error.failure.cause : undefined, "fromJson").toBe(err);
    // a hand-made codec passing on a failure that holds a cause keeps it
    const passing = codec.leaf<string>(
      (s) => codec.text.encode(s),
      (v) => L.decode(v),
    );
    const passed = codec.vector(passing, 0, null).decode(expectOk(Value.array([text("a")]), "an array"));
    expect(passed.ok ? undefined : passed.error.cause, "passed on").toBe(err);
    // a foreign failure's own `cause` property is never read: a getter there neither runs nor overrides the reason's
    let outer = 0;
    const foreign = codec.leaf<string>(
      (s) => codec.text.encode(s),
      () =>
        ({
          ok: false,
          error: {
            path: [],
            reason: { kind: "Canonical", cause: err },
            get cause(): unknown {
              outer++;
              throw new Error("the outer cause is read");
            },
          },
        }) as unknown as Result<string, DecodeFailure>,
    );
    const guarded = codec.vector(foreign, 0, null).decode(expectOk(Value.array([text("a")]), "an array"));
    expect(guarded.ok ? undefined : guarded.error.cause, "the reason's cause, as given").toBe(err);
    expect(guarded.ok ? undefined : guarded.error.reason).toEqual({ kind: "Canonical", cause: { kind: "UnpairedSurrogate" } });
    expect(outer, "the outer getter never read").toBe(0);
    // only a Canonical reason keeps a cause
    const other = codec.leaf<string>(
      (s) => codec.text.encode(s),
      () => ({ ok: false, error: { path: [], reason: { kind: "NoMapAlternative", keys: 1 }, cause: err } }) as unknown as Result<string, DecodeFailure>,
    ).decode(text("a"));
    expect(other).toEqual(refusal([], { kind: "NoMapAlternative", keys: 1 }));
    expect(other.ok ? true : "cause" in other.error, "no cause beside another reason").toBe(false);
  });

  it("a cause's fields are read in the schema's order, refused at the first not of its type before the next is read", () => {
    const giving = (reason: unknown): Codec<string> =>
      codec.leaf<string>(
        (s) => codec.text.encode(s),
        () => ({ ok: false, error: { path: [], reason } }) as unknown as Result<string, DecodeFailure>,
      );
    const misused = refusal([], { kind: "Misuse", misuse: "notAResult" });
    let reads = 0;
    const unsupported = {
      kind: "Unsupported",
      offset: -1,
      get item(): unknown {
        reads++;
        return { kind: "NonTextKey" };
      },
    };
    expect(giving({ kind: "Canonical", cause: unsupported }).decode(text("a")), "an Unsupported with a negative offset").toEqual(misused);
    expect(reads, "its item never read").toBe(0);
    const syntax = {
      kind: "JsonSyntax",
      offset: "3",
      get reason(): unknown {
        reads++;
        return "expectedValue";
      },
    };
    expect(giving({ kind: "Canonical", cause: syntax }).decode(text("a")), "a JsonSyntax with an offset that is text").toEqual(misused);
    expect(reads, "its reason never read").toBe(0);
    const length = {
      kind: "ByteLength",
      actual: 1.5,
      get lower(): unknown {
        reads++;
        return 0;
      },
    };
    expect(giving(length).decode(text("a")), "a reason's own fields too").toEqual(misused);
    expect(reads, "its lower never read").toBe(0);
  });

  it("an empty family or enumeration refuses every value before reading it; an empty choice names no schema", () => {
    const cases = refusal([], { kind: "Misuse", misuse: "schemaCases" });
    const family = codec.family<never>("F", {});
    const enumeration = codec.intEnum<never>("E", []);
    for (const v of [Value.null, boolValue(true), map([["kind", text("A")]])]) {
      expect(family.decode(v), "a family of no cases").toEqual(cases);
      expect(enumeration.decode(v), "an enumeration of no cases").toEqual(cases);
    }
    expect(family.encode(undefined as never)).toStrictEqual(mismatched({ kind: "Misuse", misuse: "schemaCases" }));
    expect(enumeration.encode(undefined as never)).toStrictEqual(mismatched({ kind: "Misuse", misuse: "schemaCases" }));
    expect(codec.union<never>("U", [], []).decode(int(1n)), "a choice of nothing").toEqual(refusal([], { kind: "Misuse", misuse: "schemaNames" }));
    // refused before the value's kind is read: the same for a map, a text and anything else
    for (const v of [map([["a", int(1n)]]), text("a"), int(1n), Value.null]) {
      expect(codec.selectAlternative(v, [], []), "a choice of nothing").toEqual(refusal([], { kind: "Misuse", misuse: "schemaNames" }));
    }
  });

  it("a hand-made codec's preview must be one a codec writes: Preview.notText is none", () => {
    const giving = (reason: unknown): Codec<string> =>
      codec.leaf<string>(
        (s) => codec.text.encode(s),
        () => ({ ok: false, error: { path: [], reason } }) as unknown as Result<string, DecodeFailure>,
      );
    const misused = refusal([], { kind: "Misuse", misuse: "notAResult" });
    expect(giving({ kind: "Canonical", cause: { kind: "DuplicateKey", key: Preview.notText } }).decode(text("a")), "DuplicateKey").toEqual(misused);
    expect(giving({ kind: "MissingKey", key: Preview.notText }).decode(text("a")), "MissingKey").toEqual(misused);
    expect(giving({ kind: "UnknownTextAlternative", actual: Preview.notText }).decode(text("a")), "UnknownTextAlternative").toEqual(misused);
    expect(giving({ kind: "MissingKey", key: Preview.of("k") }).decode(text("a")), "a preview Preview.of built").toEqual(refusal([], { kind: "MissingKey", key: Preview.of("k") }));
  });

  it("a hand-made codec's Canonical reason must name one of CanonicalError's kinds", () => {
    const giving = (reason: unknown): Codec<string> =>
      codec.leaf<string>(
        (s) => codec.text.encode(s),
        () => ({ ok: false, error: { path: [], reason } }) as unknown as Result<string, DecodeFailure>,
      );
    expect(giving({ kind: "Canonical", cause: { kind: "MadeUp" } }).decode(text("a")), "a made-up kind").toEqual(refusal([], { kind: "Misuse", misuse: "notAResult" }));
    expect(giving({ kind: "Canonical", cause: { kind: 5 } }).decode(text("a")), "a kind that is not text").toEqual(refusal([], { kind: "Misuse", misuse: "notAResult" }));
    expect(giving({ kind: "Canonical", cause: null }).decode(text("a")), "no cause").toEqual(refusal([], { kind: "Misuse", misuse: "notAResult" }));
    const cause = { kind: "DepthExceeded", limit: 256 };
    const given = giving({ kind: "Canonical", cause }).decode(text("a"));
    expect(given).toEqual({ ok: false, error: { path: [], reason: { kind: "Canonical", cause }, cause } });
    expect(given.ok ? undefined : given.error.reason.kind === "Canonical" ? given.error.reason.cause : undefined, "a copy, not the cause given").not.toBe(cause);
  });

  it("a hand-made codec's TypeMismatch cause must carry a schema reason, never text", () => {
    const giving = (reason: unknown, path: unknown = []): Codec<string> =>
      codec.leaf<string>(
        (s) => codec.text.encode(s),
        () => ({ ok: false, error: { path, reason } }) as unknown as Result<string, DecodeFailure>,
      );
    const misused = refusal([], { kind: "Misuse", misuse: "notAResult" });
    const mismatch = (reason: unknown): unknown => ({ kind: "Canonical", cause: { kind: "TypeMismatch", reason } });
    for (const [why, reason] of [
      ["text", "expected a Uint8Array"],
      ["no reason", undefined],
      ["a kind outside the family", { kind: "Nope" }],
      ["a host type outside the list", { kind: "ArgumentType", expected: "uint8array", position: 0 }],
      ["a position that is no size", { kind: "ArgumentType", expected: "bytes", position: -1 }],
      ["an element that is no size", { kind: "ArgumentType", expected: "bytes", position: 0, element: "0" }],
      ["a range end that is not a bound", { kind: "IntegerRange", negative: false, bits: 3, lower: 0n }],
      ["a pattern outside the profile", { kind: "PatternMismatch", pattern: ".*", actual: Preview.of("a") }],
      ["a pattern mismatch without its text", { kind: "PatternMismatch", pattern: "0|[1-9][0-9]*" }],
      ["a pattern mismatch whose text is no preview", { kind: "PatternMismatch", pattern: "0|[1-9][0-9]*", actual: "01" }],
      ["a misuse outside the list", { kind: "Misuse", misuse: "nope" }],
      ["a scale bound past 32 bits", { kind: "ScaleBound", actual: 2 ** 31, maximum: 10000 }],
      ["a byte length that is a number (a 64-bit size is a bigint)", { kind: "ByteLength", actual: 1, lower: 2 }],
      ["a byte length's bound that is a bigint (a size bound is a number)", { kind: "ByteLength", actual: 1n, lower: 2n }],
      ["a text length's bound past the encoding ceiling", { kind: "TextLength", actual: 1, lower: 2 ** 31 - 8 }],
      ["a text length that is a bigint (a size is a number)", { kind: "TextLength", actual: 1n, lower: 2 }],
      ["a JSON decoder path of 17 steps", { kind: "JsonDecoderRefusal", reason: { kind: "MissingField" }, path: { kind: "Path", segments: Array.from({ length: 17 }, (_, i) => ({ kind: "Index", index: i })), depth: 17 } }],
    ] as const) {
      expect(giving(mismatch(reason)).decode(text("a")), why).toStrictEqual(misused);
    }
    // a schema reason is copied, field by field, into the snapshot
    for (const reason of [
      { kind: "ArgumentType", expected: "bytes", position: 1, element: 2 },
      { kind: "ReceiverType", expected: "taggedHash" },
      { kind: "ValueType", expected: "integer" },
      { kind: "IntegerRange", negative: false, bits: 300, lower: { kind: "Wide", negative: true, bits: 200 }, upper: { kind: "Exact", value: 5n } },
      { kind: "ByteLength", actual: 1n, lower: 2 },
      { kind: "TextLength", actual: 1, lower: 2, upper: 2 ** 31 - 9 },
      { kind: "PatternMismatch", pattern: "0|[1-9][0-9]*", actual: Preview.of("01") },
      { kind: "TextLiteral", expected: Preview.of("x"), actual: Preview.of("y") },
      { kind: "NoAlternative", choiceName: Preview.of("U") },
      { kind: "UnknownEnumCase", enumName: Preview.of("E") },
      { kind: "Misuse", misuse: "encodedNotAValue" },
      { kind: "ScaleBound", actual: -1, maximum: 10000 },
      { kind: "JsonDecoderRefusal", reason: { kind: "WrongType", expected: Preview.of("Int"), actual: "string" }, path: { kind: "Path", segments: [{ kind: "Key", key: Preview.of("a") }], depth: 3 } },
    ] as const) {
      const given = mismatch(reason);
      const decoded = giving(given).decode(text("a"));
      expect(decoded, reason.kind).toStrictEqual({ ok: false, error: { path: [], reason: given, cause: { kind: "TypeMismatch", reason } } });
      expect(decoded.ok || decoded.error.reason.kind !== "Canonical" ? undefined : decoded.error.reason.cause, "a copy").not.toBe((given as { cause: unknown }).cause);
    }
    const shownReason = shown(giving(mismatch({ kind: "ReceiverType", expected: "taggedHash" })).decode(text("a")));
    expect(shownReason, "rendered").toBe("<root>: not canonical: TypeMismatch (the receiver is not a TaggedHash)");
    // a path is typed steps: a preview, or a step of no kind, is no step
    expect(giving({ kind: "OverWeight", limit: 1n }, [Preview.of("a")]).decode(text("a")), "a preview").toStrictEqual(misused);
    expect(giving({ kind: "OverWeight", limit: 1n }, [{ kind: "Index", index: 0.5 }]).decode(text("a")), "an index that is no size").toStrictEqual(misused);
    expect(giving({ kind: "OverWeight", limit: 1n }, [{ kind: "Key", key: "a" }]).decode(text("a")), "a key that is no preview").toStrictEqual(misused);
    expect(codec.vector(giving({ kind: "OverWeight", limit: 1n }, [{ kind: "Key", key: Preview.of("a") }, { kind: "Index", index: 2 }]), 0, null).decode(expectOk(Value.array([text("a")]), "an array"))).toStrictEqual(
      refusal([0, "a", 2], { kind: "OverWeight", limit: 1n }),
    );
  });

  it("a hand-made codec's refusal with a string reason is a misused codec", () => {
    const strung = codec.leaf<string>(
      (s) => codec.text.encode(s),
      () => ({ ok: false, error: { path: [], reason: "a string reason" } }) as unknown as Result<string, DecodeFailure>,
    );
    expect(strung.decode(text("a"))).toEqual(refusal([], { kind: "Misuse", misuse: "notAResult" }));
    expect(codec.vector(strung, 0, null).decode(expectOk(Value.array([text("a")]), "an array"))).toStrictEqual(refusal([0], { kind: "Misuse", misuse: "notAResult" }));
  });

  it("a weight past the budget is OverWeight with the budget", () => {
    expect(codec.decodeWithin(codec.any, expectOk(Value.array([int(1n)]), "an array"), 1n)).toEqual(refusal([], { kind: "OverWeight", limit: 1n }));
  });

  it("each schema check names its typed reason", () => {
    const r = codec.record<{ readonly a: bigint }>({ a: codec.required("a", codec.uint) });
    expect(r.decode(map([]))).toEqual(refusal([], { kind: "MissingKey", key: Preview.of("a") }));
    expect(codec.sizedBytes(2, 3).decode(expectOk(Value.bytes(Uint8Array.of(1)), "bytes"))).toEqual(refusal([], { kind: "ByteLength", actual: 1n, lower: 2, upper: 3 }));
    expect(codec.sizedText(2, null).decode(text("é")), "two UTF-8 bytes").toEqual({ ok: true, value: "é" });
    expect(codec.sizedText(3, null).decode(text("é"))).toEqual(refusal([], { kind: "TextLength", actual: 2, lower: 3 }));
    expect(codec.vector(codec.uint, 2, 2).decode(expectOk(Value.array([]), "an array"))).toEqual(refusal([], { kind: "ArrayLength", actual: 0, lower: 2, upper: 2 }));
    expect(codec.matching("0|[1-9][0-9]*").decode(text("01"))).toEqual(refusal([], { kind: "PatternMismatch", pattern: "0|[1-9][0-9]*", actual: Preview.of("01") }));
    expect(codec.literalText("x").decode(text("y"))).toEqual(refusal([], { kind: "TextLiteral", expected: Preview.of("x"), actual: Preview.of("y") }));
    expect(codec.selectAlternative(map([["a", int(1n)]]), [[["b"], ["b"]]], [])).toEqual(refusal([], { kind: "NoMapAlternative", keys: 1 }));
    expect(codec.selectAlternative(text("c"), [], ["a"])).toEqual(refusal([], { kind: "UnknownTextAlternative", actual: Preview.of("c") }));
  });
});

describe("a model's refusal as the wire holds it (decode-refusal)", () => {
  /** `uint` inside `levels` nested vectors, and a text inside as many arrays. */
  const nested = (levels: number): readonly [Codec<unknown>, Value] => {
    let c: Codec<unknown> = codec.uint;
    let v: Value = text("x");
    for (let i = 0; i < levels; i++) {
      c = codec.vector(c, 0, null);
      v = expectOk(Value.array([v]), "an array");
    }
    return [c, v];
  };
  const notAnInt = { kind: "ExpectedType", expected: ["int"], actual: "text" } as const;
  const index0 = { kind: "Index", index: 0 } as const;

  it("a decode failure keeps its whole path; its refusal the first 16 steps and the whole depth", () => {
    const [c, v] = nested(20);
    const r = codec.fromCbor(c, expectOk(cbor.encode(v), "CBOR"));
    expect(r).toStrictEqual({ ok: false, error: { kind: "Decode", failure: { path: Array.from({ length: 20 }, () => index0), reason: notAnInt } } });
    if (r.ok) return;
    const refusal = codec.refusalOfModel(r.error);
    expect(refusal).toStrictEqual({ kind: "Decode", reason: notAnInt, path: Array.from({ length: 16 }, () => index0), depth: 20 });
    // the wire form round trips through the generated family's codec
    roundTrips(DecodeRefusal, refusal);
  });

  it("a path of at most 16 steps is kept whole, and a refusal of 16 steps exactly has a depth of 16", () => {
    for (const levels of [0, 1, 16]) {
      const [c, v] = nested(levels);
      const d = c.decode(v);
      expect(d.ok, `${levels.toString()} levels`).toBe(false);
      if (d.ok) continue;
      const path = Array.from({ length: levels }, () => index0);
      expect(refusalOf(d.error), `${levels.toString()} levels`).toStrictEqual({ kind: "Decode", reason: notAnInt, path, depth: levels });
      expect(codec.refusalOfModel({ kind: "Decode", failure: d.error })).toStrictEqual(refusalOf(d.error));
    }
    // a key and an index are kept apart in the wire form too
    const keyed = codec.textMap(codec.vector(codec.uint, 0, null)).decode(map([["[0]", expectOk(Value.array([text("x")]), "an array")]]));
    expect(keyed.ok ? undefined : refusalOf(keyed.error)).toStrictEqual({ kind: "Decode", reason: notAnInt, path: [{ kind: "Key", key: Preview.of("[0]") }, index0], depth: 2 });
  });

  it("a canonical refusal is its cause, as given", () => {
    const fromCbor = codec.fromCbor(codec.uint, Uint8Array.of(0x18, 0x01));
    expect(fromCbor).toStrictEqual({ ok: false, error: { kind: "Canonical", cause: { kind: "NonCanonical", offset: 0n, reason: "nonShortestArgument" } } });
    if (!fromCbor.ok) expect(codec.refusalOfModel(fromCbor.error)).toStrictEqual({ kind: "Canonical", cause: { kind: "NonCanonical", offset: 0n, reason: "nonShortestArgument" } });
    const notText = codec.fromJson(codec.uint, 5 as never);
    // the text is fromJson's argument 1
    const cause = { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "text", position: 1 } } as const;
    expect(notText.ok ? undefined : codec.refusalOfModel(notText.error)).toStrictEqual({ kind: "Canonical", cause });
    roundTrips(DecodeRefusal, { kind: "Canonical", cause });
  });
});

describe("a sized pattern (sizedMatching): `(text .size (lo..hi)) .regexp pattern`", () => {
  const hex = codec.sizedMatching("([0-9a-f]{2})*", 0, 4);
  const misuse = (m: models.codecErrors.CodecMisuse): unknown => refusal([], { kind: "Misuse", misuse: m });

  it("accepts a text that fits both, either way", () => {
    expect(hex.decode(text("abcd"))).toEqual({ ok: true, value: "abcd" });
    expect(hex.decode(text(""))).toEqual({ ok: true, value: "" });
    expect(hex.encode("abcd")).toEqual({ ok: true, value: text("abcd") });
    roundTrips(hex, "0a1b");
  });

  it("decoding refuses the size before the pattern reads the text: TextLength, with both bounds", () => {
    // six bytes, none of them hex: the size is refused, never the pattern
    expect(hex.decode(text("XYZXYZ"))).toEqual(refusal([], { kind: "TextLength", actual: 6, lower: 0, upper: 4 }));
    expect(codec.sizedMatching("([0-9a-f]{2})*", 2, 4).decode(text(""))).toEqual(refusal([], { kind: "TextLength", actual: 0, lower: 2, upper: 4 }));
    expect(codec.sizedMatching("0|[1-9][0-9]*", 3, null).decode(text("x"))).toEqual(refusal([], { kind: "TextLength", actual: 1, lower: 3 }));
    // the size in UTF-8 bytes: "éé" is four
    expect(codec.sizedMatching("([0-9a-f]{2})*", 0, 3).decode(text("éé"))).toEqual(refusal([], { kind: "TextLength", actual: 4, lower: 0, upper: 3 }));
  });

  it("decoding a text of the size the pattern refuses is PatternMismatch", () => {
    expect(hex.decode(text("abc"))).toEqual(refusal([], { kind: "PatternMismatch", pattern: "([0-9a-f]{2})*", actual: Preview.of("abc") }));
    expect(hex.decode(text("AB"))).toEqual(refusal([], { kind: "PatternMismatch", pattern: "([0-9a-f]{2})*", actual: Preview.of("AB") }));
    expect(hex.decode(int(1n))).toEqual(refusal([], { kind: "ExpectedType", expected: ["text"], actual: "int" }));
  });

  it("encoding refuses the size before the pattern too", () => {
    expect(hex.encode("XYZXYZ")).toStrictEqual({ ok: false, error: { kind: "TypeMismatch", reason: { kind: "TextLength", actual: 6, lower: 0, upper: 4 } } });
    expect(hex.encode("abc")).toStrictEqual({ ok: false, error: { kind: "TypeMismatch", reason: { kind: "PatternMismatch", pattern: "([0-9a-f]{2})*", actual: Preview.of("abc") } } });
    expect(hex.encode(7 as unknown as string)).toStrictEqual({ ok: false, error: { kind: "TypeMismatch", reason: { kind: "ValueType", expected: "text" } } });
  });

  it("the generated digest-hex holds at most 128 characters of pairs of lowercase hex digits", () => {
    const digestHex = models.hashErrors.DigestHex;
    expect(digestHex.decode(text("ab".repeat(64)))).toEqual({ ok: true, value: "ab".repeat(64) });
    expect(digestHex.decode(text("ab".repeat(65)))).toEqual(refusal([], { kind: "TextLength", actual: 130, lower: 0, upper: 128 }));
    expect(digestHex.decode(text("A".repeat(129)))).toEqual(refusal([], { kind: "TextLength", actual: 129, lower: 0, upper: 128 }));
    expect(digestHex.decode(text("0x"))).toEqual(refusal([], { kind: "PatternMismatch", pattern: "([0-9a-f]{2})*", actual: Preview.of("0x") }));
  });

  it("a schema's bounds or pattern that are not of their types refuse every value, the bounds first", () => {
    const bad = (x: unknown): never => x as never;
    expect(codec.sizedMatching("([0-9a-f]{2})*", bad(-1), 4).decode(text("ab"))).toEqual(misuse("schemaSizeBounds"));
    expect(codec.sizedMatching(bad("[a-z]+"), 0, 4).decode(text("ab"))).toEqual(misuse("schemaPattern"));
    expect(codec.sizedMatching(bad("[a-z]+"), bad(5), bad(4)).decode(text("ab"))).toEqual(misuse("schemaSizeBounds"));
    // the encoder refuses as the decoder does, the bounds first: the misused codec's TypeMismatch
    expect(codec.sizedMatching(bad("[a-z]+"), bad(-1), 4).encode("ab")).toStrictEqual({ ok: false, error: { kind: "TypeMismatch", reason: { kind: "Misuse", misuse: "schemaSizeBounds" } } });
    expect(codec.sizedMatching(bad("[a-z]+"), 0, 4).encode("ab")).toStrictEqual({ ok: false, error: { kind: "TypeMismatch", reason: { kind: "Misuse", misuse: "schemaPattern" } } });
  });
});
describe("the public overWeight", () => {
  it("names the limit in force, as decodeWithin applies a budget, so its refusal is always one the wire holds", () => {
    const below = codec.overWeight(-1n);
    expect(below).toEqual({ path: [], reason: { kind: "OverWeight", limit: 0n } });
    roundTrips(DecodeReason, below.reason);
    expect(codec.overWeight(2n ** 70n).reason).toEqual({ kind: "OverWeight", limit: 2n ** 63n - 1n });
    expect(codec.overWeight(5n)).toEqual({ path: [], reason: { kind: "OverWeight", limit: 5n } });
    expect(codec.overWeight(1 as unknown as bigint)).toEqual({ path: [], reason: { kind: "Misuse", misuse: "weightBudget" } });
    expect(describeFailure(below)).toBe("<root>: the value weighs over 0");
  });
});

describe("the integer rule (conformance.md section 6): a 64-bit field is a bigint, every other size at most 2^53 - 1", () => {
  const P = 2n ** 53n;
  const { BuildError, EncodeError, RenderError, SchemaReason } = models.codecErrors;
  const c = models.cryptoErrors;
  const p = models.proofsErrors;
  const s = models.storeErrors;
  // one row per family holding a field a caller's 64-bit value can reach, each at 2^53, the first integer past
  // Number.MAX_SAFE_INTEGER: a number holds 2^53 itself, but 2^53 + 1 rounds to it, so past the safe range a number no
  // longer names one whole value; such a field is a bigint
  const rows: readonly (readonly [string, () => void])[] = [
    ["BuildError", () => { roundTrips(BuildError, { kind: "TooManyCopies", copies: P, limit: P }); }],
    ["CanonicalError", () => { roundTrips(CanonicalError, { kind: "UnexpectedEnd", offset: P }); }],
    ["DecodeReason", () => { roundTrips(DecodeReason, { kind: "ByteLength", actual: P, lower: 0, upper: cbor.MAX_ENCODED_BYTES }); }],
    ["SchemaReason", () => { roundTrips(SchemaReason, { kind: "ArrayLength", actual: P, lower: 0, upper: cbor.MAX_ENCODED_BYTES }); }],
    ["HashError", () => { roundTrips(models.hashErrors.HashError, { kind: "InvalidLength", algorithm: "SHA-256", expected: 32, actual: P }); }],
    ["BloomError", () => { roundTrips(models.bloomErrors.BloomError, { kind: "ByteLength", expected: 16, actual: P }); }],
    ["CryptoEncodingReason", () => { roundTrips(c.CryptoEncodingReason, { kind: "Width", expected: P, actual: P + 1n }); }],
    ["CryptoKeyReason", () => { roundTrips(c.CryptoKeyReason, { kind: "Eip2333SeedLength", actual: P }); }],
    ["DerivationReason", () => { roundTrips(c.DerivationReason, { kind: "SeedLength", actual: P }); }],
    ["EcrecoverError", () => { roundTrips(c.EcrecoverError, { kind: "DigestLength", actual: P }); }],
    ["EcrecoverKeyFault", () => { roundTrips(c.EcrecoverKeyFault, { kind: "Length", actual: P }); }],
    ["Groth16MalformedReason", () => { roundTrips(c.Groth16MalformedReason, { kind: "Width", subject: "proof", expected: P, actual: P }); }],
    ["GroupDecodeReason", () => { roundTrips(c.GroupDecodeReason, { kind: "Width", expected: 33, actual: P }); }],
    ["KesError", () => { roundTrips(c.KesError, { kind: "PeriodOutOfRange", period: P, first: 0, total: 64 }); }],
    ["KesMalformedReason", () => { roundTrips(c.KesMalformedReason, { kind: "Width", subject: "signature", expected: P, actual: P }); }],
    ["KeyError", () => { roundTrips(c.KeyError, { kind: "InvalidEntropy", actual: P }); }],
    ["SigmaError", () => { roundTrips(c.SigmaError, { kind: "ProofLength", expected: 56, actual: P }); }],
    ["SigmaPropositionReason", () => { roundTrips(c.SigmaPropositionReason, { kind: "Threshold", k: P, children: 2 }); }],
    ["SigmaProverError", () => { roundTrips(c.SigmaProverError, { kind: "InvalidChallengeLength", expected: 24, actual: P }); }],
    ["VrfError", () => { roundTrips(c.VrfError, { kind: "Malformed", subject: "proof", expected: 80, actual: P }); }],
    ["ZkMalformedReason", () => { roundTrips(c.ZkMalformedReason, { kind: "PairingInputWidth", actual: P }); }],
    ["ZkPointReason", () => { roundTrips(c.ZkPointReason, { kind: "Backend", operation: "pairing", status: -1, inputWidth: P }); }],
    ["MerkleError", () => { roundTrips(p.MerkleError, { kind: "IndexOutOfRange", index: P, size: P }); }],
    ["PoseidonMerkleError", () => { roundTrips(p.PoseidonMerkleError, { kind: "DepthMismatch", expected: 4, actual: P }); }],
    ["TrieEncodingReason", () => { roundTrips(p.TrieEncodingReason, { kind: "SegmentLength", bits: P, bytes: P }); }],
    ["TrieKeyReason", () => { roundTrips(p.TrieKeyReason, { kind: "FixedLength", bytes: 2, actual: P }); }],
    ["VersionRefusal", () => { roundTrips(p.VersionRefusal, { kind: "EncodedWidth", expected: 8, actual: P }); }],
    ["StoreConfigReason", () => { roundTrips(s.StoreConfigReason, { kind: "BlockCacheBytes", actual: P, minimum: P }); }],
    ["StoreCorruptionReason", () => { roundTrips(s.StoreCorruptionReason, { kind: "MissingPerfectNode", level: 1, index: P }); }],
    ["StoreEncodingReason", () => { roundTrips(s.StoreEncodingReason, { kind: "FixedWidth", expected: P, actual: P }); }],
    ["StoreError", () => { roundTrips(s.StoreError, { kind: "NotFound", keyBytes: P, prefix: Preview.of("00") }); }],
    ["JlvmCryptoReason", () => { roundTrips(models.jlvmErrors.JlvmCryptoReason, { kind: "ByteWidth", role: { kind: "Argument" }, expected: 32, actual: P }); }],
  ];

  it("a 64-bit field holds 2^53 exactly, through CBOR and JSON, in each family that has one", () => {
    expect(rows.length, "families with a 64-bit field").toBe(32);
    for (const [family, check] of rows) expect(check, family).not.toThrow();
  });

  it("a 64-bit field holds 2^63 - 1 and refuses 2^63, typed, never wrapped", () => {
    roundTrips(CanonicalError, { kind: "UnexpectedEnd", offset: 2n ** 63n - 1n });
    const upper = { kind: "Exact", value: 2n ** 63n - 1n } as const;
    expect(CanonicalError.decode(map([["kind", text("UnexpectedEnd")], ["offset", int(2n ** 63n)]]))).toEqual(
      refusal(["offset"], { kind: "IntegerRange", negative: false, bits: 64, lower: { kind: "Exact", value: 0n }, upper }),
    );
    expect(CanonicalError.encode({ kind: "UnexpectedEnd", offset: 2n ** 63n })).toStrictEqual(
      mismatched({ kind: "IntegerRange", negative: false, bits: 64, lower: { kind: "Exact", value: 0n }, upper }),
    );
  });

  it("a byte limit and a size bound hold their ceiling and refuse one past it, typed, in both directions", () => {
    const encoding = cbor.MAX_ENCODED_BYTES;
    const rendering = json.MAX_RENDER_BYTES;
    roundTrips(EncodeError, { kind: "TooLarge", limit: encoding });
    roundTrips(RenderError, { kind: "TooLarge", limit: rendering });
    roundTrips(SchemaReason, { kind: "TextLength", actual: 0, lower: encoding, upper: encoding });
    const zero = { kind: "Exact", value: 0n } as const;
    const past = (bits: number, ceiling: number) => ({ kind: "IntegerRange", negative: false, bits, lower: zero, upper: { kind: "Exact", value: BigInt(ceiling) } }) as const;
    const tooLarge = (limit: number): Value => map([["kind", text("TooLarge")], ["limit", int(BigInt(limit))]]);
    expect(EncodeError.decode(tooLarge(encoding + 1)), "an encoding limit").toEqual(refusal(["limit"], past(31, encoding)));
    expect(RenderError.decode(tooLarge(rendering + 1)), "a rendering limit").toEqual(refusal(["limit"], past(29, rendering)));
    const bound = map([["kind", text("ByteLength")], ["actual", int(0n)], ["lower", int(BigInt(encoding + 1))]]);
    expect(DecodeReason.decode(bound), "a lower bound").toEqual(refusal(["lower"], past(31, encoding)));
    expect(EncodeError.encode({ kind: "TooLarge", limit: encoding + 1 }), "an encoding limit, encoded").toStrictEqual(mismatched(past(31, encoding)));
    expect(RenderError.encode({ kind: "TooLarge", limit: rendering + 1 }), "a rendering limit, encoded").toStrictEqual(mismatched(past(29, rendering)));
  });

  it("a size bounded by the rule refuses 2^53, typed, in both directions, and holds 2^53 - 1", () => {
    const H = models.hashErrors.HashError;
    const upper = { kind: "Exact", value: P - 1n } as const;
    roundTrips(H, { kind: "InvalidLength", algorithm: "SHA-256", expected: Number(P - 1n), actual: 1n });
    const decoded = H.decode(map([["kind", text("InvalidLength")], ["algorithm", text("SHA-256")], ["expected", int(P)], ["actual", int(1n)]]));
    expect(decoded, "decoding").toEqual(refusal(["expected"], { kind: "IntegerRange", negative: false, bits: 54, lower: { kind: "Exact", value: 0n }, upper }));
    // 2^53 is past Number.MAX_SAFE_INTEGER: a number holds it, but 2^53 + 1 rounds to the same number, so the codec's
    // safe-integer check (Number.isSafeInteger) refuses it as a whole number
    expect(H.encode({ kind: "InvalidLength", algorithm: "SHA-256", expected: Number(P), actual: 1n }), "encoding").toStrictEqual(
      mismatched({ kind: "ValueType", expected: "wholeNumber" }),
    );
    // an array decoded is held in memory, so its length is bounded; one encoded may hold no memory, so is 64-bit
    const length = map([["kind", text("ArrayLength")], ["actual", int(P)], ["lower", int(0n)]]);
    expect(DecodeReason.decode(length), "a decoded array's length").toEqual(
      refusal(["actual"], { kind: "IntegerRange", negative: false, bits: 54, lower: { kind: "Exact", value: 0n }, upper }),
    );
    expect(DecodeReason.encode({ kind: "ArrayLength", actual: Number(P), lower: 0 }), "encoded").toStrictEqual(
      mismatched({ kind: "ValueType", expected: "wholeNumber" }),
    );
  });
});
