/**
 * The server through an MCP client in memory: the tools it lists, structured refusals of wrong-typed, missing and
 * unknown arguments, each JLVM error's typed reason beside its message, the size and gas caps (by counts, never by
 * time), and the same result for the same call.
 */
import { PassThrough, Writable } from "node:stream";

import { json, models, Preview, type Result, type TypeMismatch } from "@kd5ujc/dilf4s-core";
import { compile, DEFAULT_GAS_LIMIT, evaluate as evaluateProgram, Input, IO_CHARGES_V3, MAX_GAS_LIMIT, messageOf, NOT_A_JLVM_ERROR, parse, parseValue, toWire, type JlvmError } from "@kd5ujc/dilf4s-jlvm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { check, createServer, DEFAULT_GAS_CAP, evaluateCall, EXPONENT_CEILING, GAS_CAP_CEILING, MAX_BINDINGS, MAX_BINDINGS_BYTES, MAX_TEXT_BYTES, measure, toCallToolResult, TOOL_NAMES, TOOLS, type ToolResult } from "../src/index.js";
import { stdioTransport } from "../src/stdio.js";
import { reasonOf } from "../src/tools.js";
import { connected, expectOk, refusalKind, type Called } from "./support.js";

let session: Awaited<ReturnType<typeof connected>>;
beforeAll(async () => {
  session = await connected();
});
afterAll(async () => {
  await session.close();
});

const call = (name: string, args?: unknown): Promise<Called> => session.call(name, args);
const evaluate = (args: unknown): Promise<Called> => call("jlvm_evaluate", args);
const where = (c: Called): unknown => (c.structured["refusal"] as { readonly where: unknown }).where;

const hexId = (text: string): string => Buffer.from(expectOk(expectOk(parse(text), "parses").id(), "an id")).toString("hex");

/** The JLVM error `r` fails with: never a success or a `TypeMismatch`. */
function jlvmError<T>(r: Result<T, JlvmError | TypeMismatch>, what: string): JlvmError {
  if (r.ok || r.error.kind === "TypeMismatch") throw new Error(`${what}: no JLVM error`, { cause: r });
  return r.error;
}

/** The JLVM error evaluating `text` on `data` (null unless given) fails with, each a text read as the server reads it, run by the jlvm package directly. */
const evaluated = (text: string, gasLimit?: number, data = "null"): JlvmError => {
  const o = expectOk(evaluateProgram(expectOk(Input.text(text), text), expectOk(Input.text(data), data), gasLimit === undefined ? {} : { gasLimit }), "evaluates");
  return jlvmError(o.result, text);
};

describe("the tools", { timeout: 60_000 }, () => {
  it("are listed with their argument and result schemas", () => {
    expect(TOOLS.map((t) => t.name)).toEqual([...TOOL_NAMES]);
    for (const t of TOOLS) expect([t.inputSchema["type"], t.outputSchema["type"]], t.name).toEqual(["object", "object"]);
  });

  it("jlvm_check gives a program's identity, canonical form, weight and depth", async () => {
    const r = await call("jlvm_check", { program: '{"+": [1, {"var": "x"}]}' });
    expect(r.isError).toBe(false);
    expect(r.structured).toMatchObject({ ok: true, id: hexId('{"+": [1, {"var": "x"}]}') });
    expect(typeof r.structured["canonical"]).toBe("string");
    expect(r.structured["depth"]).toBeGreaterThan(0);
    // an alias names the same program
    expect((await call("jlvm_check", { program: '{"size": ["abc"]}' })).structured["id"]).toBe(hexId('{"length": ["abc"]}'));
  });

  it("jlvm_check refuses text that is not JSON, with the offset of the error, and a program that does not compile, each with its typed reason", async () => {
    const text = '{"+": [1, }';
    const bad = await call("jlvm_check", { program: text });
    expect(bad.isError, "a refusal is an ordinary result").toBe(false);
    expect(bad.structured).toStrictEqual({
      ok: false,
      refusal: { kind: "Malformed", message: messageOf(jlvmError(parse(text), text)), where: { argument: "program", offset: 10 }, reason: { kind: "Malformed", reason: { kind: "Canonical", cause: { kind: "JsonSyntax", offset: 10, reason: "expectedValue" } } } },
    });
    const unknown = await call("jlvm_check", { program: '{"nope": [1]}' });
    expect(unknown.structured).toStrictEqual({
      ok: false,
      refusal: { kind: "Malformed", message: messageOf(jlvmError(parse('{"nope": [1]}'), "nope")), where: { argument: "program" }, reason: { kind: "Malformed", reason: { kind: "UnknownOperation", name: { head: "nope", length: 4 } } } },
    });
    const twice = '{"let": [[["x", 1], ["x", 2]], {"var": "$x"}]}';
    const uncompiled = await call("jlvm_check", { program: twice });
    expect(uncompiled.structured, "a duplicate binding is refused by compile").toStrictEqual({
      ok: false,
      refusal: { kind: "Malformed", message: messageOf(jlvmError(compile(expectOk(parse(twice), "parses")), twice)), where: { argument: "program" }, reason: { kind: "Malformed", reason: { kind: "DuplicateBinding" } } },
    });
    const deep = `${"[".repeat(300)}${"]".repeat(300)}`;
    expect((await call("jlvm_check", { program: deep })).structured, "nested past the canonical depth").toStrictEqual({
      ok: false,
      refusal: { kind: "Limit", message: messageOf(jlvmError(parse(deep), "deep")), where: { argument: "program" }, reason: { kind: "Limit", reason: { kind: "CanonicalDepth", max: 256 } } },
    });
  });

  it("jlvm_evaluate runs a program on data and bindings: the value, gas, warnings and statement", async () => {
    const r = await evaluate({ program: '{"*": [{"var": "$rate"}, {"var": "amount"}]}', data: '{"amount": 40}', bindings: { rate: "0.5" }, gasLimit: 100_000 });
    expect(r.structured).toMatchObject({ ok: true, outcome: { value: { json: "20", cbor: "14", weight: 1 } }, gasLimit: 100_000, warnings: [] });
    expect(r.structured["gasUsed"]).toBeGreaterThan(0);
    expect((r.structured["statement"] as Record<string, unknown>)["program"]).toBe(hexId('{"*": [{"var": "$rate"}, {"var": "amount"}]}'));
    const bytes = await evaluate({ program: '{"sha256": ["abc"]}' });
    expect(bytes.structured).toMatchObject({ outcome: { value: { json: '"0xba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"' } } });
    const hexText = await evaluate({ program: '{"hex": ["0x01"]}' });
    expect(hexText.structured).toMatchObject({ outcome: { value: { cbor: "6430783031", omitted: { json: "NoSurfaceForm" } } } });
  });

  it("jlvm_evaluate reports an error as the vectors record it, with its typed reason, and running out of gas uses the whole limit", async () => {
    const abs = '{"+": [1, {"abs": "x"}]}';
    const e = await evaluate({ program: abs });
    expect(e.structured["ok"]).toBe(true);
    expect(e.structured["outcome"]).toStrictEqual({
      error: { error: "Type", op: "abs", reason: { kind: "Type", op: "abs", reason: { kind: "Expected", expected: ["int", "rational"], actual: "text", role: { kind: "Argument" } } }, message: messageOf(evaluated(abs)) },
    });
    const merkle = '{"merkle_verify": [{"object": {"root": "0x00", "size": 1}}, 1, "0x"]}';
    expect((await evaluate({ program: merkle })).structured["outcome"], "a family's refusal: the normative cause, and the whole refusal in the reason").toStrictEqual({
      error: {
        error: "Crypto",
        op: "merkle_verify",
        cause: { hash: "InvalidLength" },
        reason: { kind: "Crypto", op: "merkle_verify", reason: { kind: "Refused", role: { kind: "HeadRoot", head: "head" } }, cause: { kind: "Hash", error: { kind: "InvalidLength", algorithm: "SHA-256", expected: 32, actual: 1 } } },
        message: messageOf(evaluated(merkle)),
      },
    });
    const spin = '{"map": [[1, 2, 3, 4, 5, 6, 7, 8], {"+": [1, 2]}]}';
    const o = await evaluate({ program: spin, gasLimit: 50 });
    expect(o.structured).toMatchObject({ ok: true, gasUsed: 50 });
    const out = evaluated(spin, 50);
    if (out.kind !== "OutOfGas") throw new Error(`${spin} runs out of gas at 50`);
    expect(o.structured["outcome"]).toStrictEqual({ error: { error: "OutOfGas", reason: { kind: "OutOfGas", available: 50 }, required: out.required, available: 50 } });
    // data that does not parse is the evaluation's refusal, after the texts' bytes are charged, and has no statement
    const unparsed = await evaluate({ program: "1", data: "{" });
    expect(unparsed.structured).toStrictEqual({
      ok: true,
      outcome: { error: { error: "Malformed", reason: { kind: "Malformed", reason: { kind: "Data", cause: { kind: "JsonSyntax", offset: 1, reason: "expectedMemberName" } } }, message: messageOf(evaluated("1", undefined, "{")) } },
      gasUsed: IO_CHARGES_V3.programByte + IO_CHARGES_V3.dataByte,
      gasLimit: DEFAULT_GAS_CAP,
      warnings: [],
      omitted: { statement: "Unparsed" },
    });
    // a name that is not text (JSON's \ud800 escape writes one) is the evaluation's BindingName, the first in code-point
    // order, with no gas, and has no statement
    const notText = (name: string): JlvmError => ({ kind: "Malformed", reason: { kind: "BindingName", name: Preview.of(name) } });
    const refusedName = (name: string): Readonly<Record<string, unknown>> => ({
      ok: true,
      outcome: { error: { error: "Malformed", ...reasonOf(notText(name)), message: messageOf(notText(name)) } },
      gasUsed: 0,
      gasLimit: DEFAULT_GAS_CAP,
      warnings: [],
      omitted: { statement: "BindingName" },
    });
    expect(reasonOf(notText("\uff00\ud800")), "its wire reason: the name previewed, a lone surrogate as U+FFFD, its WTF-8 length").toStrictEqual({
      reason: { kind: "Malformed", reason: { kind: "BindingName", name: { head: "\uff00\ufffd", length: 6 } } },
    });
    const lone = await evaluate({ program: '{"var": "$a"}', bindings: { a: "1", "\uff00\ud800": "2", "\u{1f600}\ud800": "3" } });
    expect(lone.structured).toStrictEqual(refusedName("\uff00\ud800"));
    // before the program is read: a program that does not parse is not reached
    const first = await evaluate({ program: "{", bindings: { "\ud800": "1" } });
    expect(first.structured).toStrictEqual(refusedName("\ud800"));
    const binding = await evaluate({ program: "1", bindings: { a: "1", b: "[" } });
    expect(binding.structured).toStrictEqual({
      ok: false,
      refusal: { kind: "Malformed", message: messageOf(jlvmError(parseValue("["), "[")), where: { argument: "bindings", binding: "b", offset: 1 }, reason: { kind: "Malformed", reason: { kind: "Canonical", cause: { kind: "JsonSyntax", offset: 1, reason: "expectedValue" } } } },
    });
  });

  it("jlvm_ops lists every operation, or the one an alias names", async () => {
    const all = await call("jlvm_ops", {});
    expect((all.structured["ops"] as readonly unknown[]).length).toBe(94);
    expect(all.structured["gas"]).toMatchObject({ defaultLimit: DEFAULT_GAS_LIMIT, cap: DEFAULT_GAS_CAP, literal: 10 });
    const io = IO_CHARGES_V3;
    expect(all.structured["schedule"]).toBe(3);
    expect(all.structured["gas"], "the schedule's input and result charges").toMatchObject({ programByte: io.programByte, dataByte: io.dataByte, resultNode: io.resultNode, resultByte: io.resultByte, literalExponent: io.literalExponent, inputRationalLimbs2: io.inputRationalLimbs2 });
    const one = await call("jlvm_ops", { op: "size" });
    expect((one.structured["ops"] as readonly { readonly op: string }[]).map((e) => e.op)).toEqual(["length"]);
    expect(refusalKind(await call("jlvm_ops", { op: "noop" }))).toBe("InvalidArguments");
  });

  it("the same call gives the same result", async () => {
    const args = { program: '{"merge": [{"var": "a"}, {"var": "$b"}]}', data: '{"a": {"x": [1, 2.5, "0x00"]}}', bindings: { b: '{"y": true}' } };
    const [a, b] = [await evaluate(args), await evaluate(args)];
    expect(a.text).toBe(b.text);
  });
});

describe("arguments of the wrong type, missing or unknown are structured refusals", { timeout: 60_000 }, () => {
  const misuse = async (name: string, args: unknown, at: Readonly<Record<string, string>>): Promise<void> => {
    const r = await call(name, args);
    expect([refusalKind(r), r.isError], JSON.stringify(args)).toEqual(["InvalidArguments", true]);
    expect(where(r), JSON.stringify(args)).toStrictEqual(at);
    // the server's own refusal: no JLVM error, so no typed reason
    expect(Object.keys(r.structured["refusal"] as object).sort(), JSON.stringify(args)).toEqual(["kind", "message", "where"]);
  };

  it("in each tool", async () => {
    await misuse("jlvm_check", {}, { argument: "program" });
    await misuse("jlvm_check", { program: 1 }, { argument: "program" });
    await misuse("jlvm_check", { program: "1", extra: 1 }, { argument: "arguments" });
    await misuse("jlvm_evaluate", { data: "1" }, { argument: "program" });
    await misuse("jlvm_evaluate", { program: "1", data: null }, { argument: "data" });
    await misuse("jlvm_evaluate", { program: "1", data: 1 }, { argument: "data" });
    await misuse("jlvm_evaluate", { program: "1", bindings: ["1"] }, { argument: "bindings" });
    await misuse("jlvm_evaluate", { program: "1", bindings: { a: 1 } }, { argument: "bindings", binding: "a" });
    await misuse("jlvm_evaluate", { program: "1", gas: 1 }, { argument: "arguments" });
    await misuse("jlvm_ops", { op: 1 }, { argument: "op" });
  });

  it("a revoked Proxy as the arguments or the bindings is refused as no object, never thrown on", () => {
    const revoked = (): object => {
      const r = Proxy.revocable({}, {});
      r.revoke();
      return r.proxy;
    };
    const refusalOf = (t: ToolResult): unknown => {
      const r = t.structured["refusal"] as { readonly kind: string; readonly where: unknown };
      return [t.isError, r.kind, r.where];
    };
    expect(refusalOf(check(revoked())), "check's arguments").toEqual([true, "InvalidArguments", { argument: "arguments" }]);
    expect(refusalOf(evaluateCall(revoked())), "evaluate's arguments").toEqual([true, "InvalidArguments", { argument: "arguments" }]);
    expect(refusalOf(evaluateCall({ program: "1", bindings: revoked() })), "the bindings").toEqual([true, "InvalidArguments", { argument: "bindings" }]);
    // revoked by its own trap while its keys or its fields are read: no field of it is read after, and nothing throws
    const revokedAt = (fields: object, trap: "ownKeys" | "getOwnPropertyDescriptor"): object => {
      const r = Proxy.revocable(fields, {
        [trap]: (t: object, k?: PropertyKey) => {
          r.revoke();
          return trap === "ownKeys" ? Reflect.ownKeys(t) : Reflect.getOwnPropertyDescriptor(t, k ?? "");
        },
      });
      return r.proxy;
    };
    expect(refusalOf(check(revokedAt({ program: "1" }, "ownKeys"))), "check's arguments, revoked listing its keys").toEqual([true, "InvalidArguments", { argument: "arguments" }]);
    expect(refusalOf(evaluateCall(revokedAt({ program: "1", data: "2" }, "getOwnPropertyDescriptor"))), "evaluate's, revoked reading a field").toEqual([true, "InvalidArguments", { argument: "arguments" }]);
    expect(refusalOf(evaluateCall({ program: "1", bindings: revokedAt({ a: "1", b: "2" }, "getOwnPropertyDescriptor") })), "the bindings, revoked reading one").toEqual([true, "InvalidArguments", { argument: "bindings" }]);
    // revoked as its last field is read: every field was read, so the arguments are whole
    expect(check(revokedAt({ program: "1" }, "getOwnPropertyDescriptor")).isError, "read whole before the revocation").toBe(false);
  });

  it("reads an allowed argument from an own data property, enumerable or not, and refuses only an unknown enumerable one", () => {
    const hidden = (fields: object, key: string, value: unknown): object => Object.defineProperty({ ...fields }, key, { value, enumerable: false });
    const given = evaluateCall(hidden({ program: "1" }, "gasLimit", 0));
    expect(given, "the gas limit given, not the default").toStrictEqual(evaluateCall({ program: "1", gasLimit: 0 }));
    expect([given.structured["gasLimit"], given.structured["gasUsed"], given.structured["outcome"]], "run under the limit given: out of gas at once").toStrictEqual([
      0,
      0,
      // the program's byte at its rate: none is read past what the limit pays for
      { error: { error: "OutOfGas", reason: { available: 0, kind: "OutOfGas" }, required: IO_CHARGES_V3.programByte, available: 0 } },
    ]);
    expect(evaluateCall(hidden({ program: "1" }, "extra", 1)), "an unknown field that is not enumerable is no argument").toStrictEqual(evaluateCall({ program: "1" }));
  });

  it("an unknown field is named by its preview only", async () => {
    const r = await call("jlvm_check", { program: "1", ["k".repeat(100_000)]: 1 });
    expect([refusalKind(r), where(r)]).toEqual(["InvalidArguments", { argument: "arguments" }]);
    expect((r.structured["refusal"] as { readonly message: string }).message.length).toBeLessThan(200);
  });

  it("an unknown tool", async () => {
    const r = await call("jlvm_run", { program: "1" });
    expect([refusalKind(r), r.isError]).toEqual(["UnknownTool", true]);
  });
});

describe("the gas cap", { timeout: 60_000 }, () => {
  it("is the default limit, 2^24, and a call above it is refused, never clamped", async () => {
    expect(DEFAULT_GAS_CAP).toBe(2 ** 24);
    expect((await evaluate({ program: "1", gasLimit: DEFAULT_GAS_CAP })).structured).toMatchObject({ ok: true, gasLimit: DEFAULT_GAS_CAP });
    for (const g of [DEFAULT_GAS_CAP + 1, GAS_CAP_CEILING, MAX_GAS_LIMIT]) expect(refusalKind(await evaluate({ program: "1", gasLimit: g })), String(g)).toBe("GasLimitOutOfRange");
  });

  it("refuses a limit that is not a whole number from 0: fractional, negative, past 2^53 (as JSON's 9223372036854775807 arrives, 2^63), or text", async () => {
    for (const g of [1.5, -1, 2 ** 53, 2 ** 63, "10", null]) expect(refusalKind(await evaluate({ program: "1", gasLimit: g })), String(g)).toBe("InvalidArguments");
  });

  it("can be raised to 2^32 and no further, and is never Gas.Max", async () => {
    expect(createServer({ gasCap: GAS_CAP_CEILING }).ok).toBe(true);
    for (const g of [GAS_CAP_CEILING + 1, MAX_GAS_LIMIT, 2 ** 63 - 1, -1, 1.5, Number.NaN]) expect(createServer({ gasCap: g }), String(g)).toStrictEqual({ ok: false, error: { kind: "GasCapRange", max: GAS_CAP_CEILING } });
    // the default only where no cap is given: null is a cap given, and no whole number
    expect(createServer({ gasCap: null } as unknown as Parameters<typeof createServer>[0]), "null").toStrictEqual({ ok: false, error: { kind: "GasCapRange", max: GAS_CAP_CEILING } });
    expect(createServer({ gasCap: undefined }).ok, "undefined, the default").toBe(true);
    // options that are no object, read through core's guard: refused, never thrown on
    const revoked = Proxy.revocable({ gasCap: 1 }, {});
    revoked.revoke();
    for (const [label, o] of [
      ["a revoked Proxy", revoked.proxy],
      ["an object whose prototype is one", Object.create(revoked.proxy) as unknown],
      ["null", null],
      ["a number", 5],
    ] as const) {
      expect(createServer(o as never), label).toStrictEqual({ ok: false, error: { kind: "NotOptions" } });
    }
    const raised = await connected({ gasCap: GAS_CAP_CEILING });
    expect((await raised.call("jlvm_evaluate", { program: "1", gasLimit: GAS_CAP_CEILING })).structured["ok"]).toBe(true);
    expect(refusalKind(await raised.call("jlvm_evaluate", { program: "1", gasLimit: GAS_CAP_CEILING + 1 }))).toBe("GasLimitOutOfRange");
    await raised.close();
  });
});

describe("the size caps", { timeout: 120_000 }, () => {
  const textOf = (bytes: number): string => `"${"a".repeat(bytes - 2)}"`;

  it("a text measuring the cap is read, and one byte more is refused before it is parsed", async () => {
    expect(measure(textOf(MAX_TEXT_BYTES), MAX_TEXT_BYTES)).toBe(MAX_TEXT_BYTES);
    // its bytes, at the data's rate, are past the default cap: a host raises it
    const raised = await connected({ gasCap: GAS_CAP_CEILING });
    const read = await raised.call("jlvm_evaluate", { program: '{"length": [{"var": ""}]}', data: textOf(MAX_TEXT_BYTES), gasLimit: GAS_CAP_CEILING });
    await raised.close();
    expect(read.structured).toMatchObject({ ok: true, outcome: { value: { json: String(MAX_TEXT_BYTES - 2) } } });
    const over = await evaluate({ program: "1", data: textOf(MAX_TEXT_BYTES + 1) });
    expect([refusalKind(over), where(over)]).toEqual(["InputTooLarge", { argument: "data" }]);
    expect(refusalKind(await call("jlvm_check", { program: textOf(MAX_TEXT_BYTES + 1) }))).toBe("InputTooLarge");
    // not JSON at all, yet refused by its length: nothing reads it
    expect(refusalKind(await evaluate({ program: "{".repeat(MAX_TEXT_BYTES + 1) }))).toBe("InputTooLarge");
  });

  it("each number's exponent counts as that many digits, so a few short numbers cannot cost a megabyte's work", async () => {
    const numbers = (n: number): string => `[${Array.from({ length: n }, () => "8e9999").join(",")}]`;
    // n numbers measure 2 + 7n - 1 characters, plus 9999 for each exponent
    const fits = Math.floor((MAX_TEXT_BYTES - 1) / (7 + 9999));
    expect(measure(numbers(fits), MAX_TEXT_BYTES)).toBe(1 + 7 * fits + 9999 * fits);
    expect(measure(numbers(fits + 1), MAX_TEXT_BYTES)).toBeGreaterThan(MAX_TEXT_BYTES);
    expect(numbers(fits + 1).length, "a short text").toBeLessThan(MAX_TEXT_BYTES / 1000);
    expect((await evaluate({ program: '{"length": [{"var": ""}]}', data: numbers(fits) })).structured).toMatchObject({ ok: true, outcome: { value: { json: String(fits) } } });
    expect(refusalKind(await evaluate({ program: "1", data: numbers(fits + 1) }))).toBe("InputTooLarge");
    expect(refusalKind(await call("jlvm_check", { program: `{"literal": ${numbers(fits + 1)}}` }))).toBe("InputTooLarge");
    // an exponent past the largest scale is refused by the parser unconverted, so it counts no more than the ceiling
    expect(measure("1e999999999999", MAX_TEXT_BYTES)).toBe(14 + EXPONENT_CEILING);
    expect((await evaluate({ program: "1", data: "1e999999999999" })).structured, "the evaluation's refusal of the data").toMatchObject({ ok: true, outcome: { error: { error: "Malformed", reason: { reason: { kind: "Data" } } } } });
  });

  it("the bindings are capped in number and in measure together, names included", async () => {
    const many = Object.fromEntries(Array.from({ length: MAX_BINDINGS + 1 }, (_, i) => [`b${i.toString()}`, "1"]));
    expect(refusalKind(await evaluate({ program: "1", bindings: many }))).toBe("InputTooLarge");
    const half = textOf(MAX_BINDINGS_BYTES / 2);
    expect(refusalKind(await evaluate({ program: "1", bindings: { a: half, b: half } })), "two halves and their names").toBe("InputTooLarge");
    expect((await evaluate({ program: "1", bindings: { a: half } })).structured["ok"]).toBe(true);
  });
});

describe("a typed reason the wire cannot hold", () => {
  it("is left out and said to be NotEncodable: a count past its schema's bound, which no wire view holds", () => {
    // no input reaches this: every reason the JLVM gives encodes, as jlvm_v5.json's rows show (conformance.test.ts)
    const e: JlvmError = { kind: "Arity", op: "abs", expected: { kind: "Exactly", count: 1 }, actual: 2 ** 53 };
    expect(models.jlvmErrors.JlvmError.encode({ kind: "Arity", op: "abs", expected: { kind: "Exactly", count: 1 }, actual: 2 ** 53 }), "the codec's refusal").toStrictEqual({
      ok: false,
      error: { kind: "TypeMismatch", reason: { kind: "ValueType", expected: "wholeNumber" } },
    });
    expect(toWire(e), "outside jlvm-errors.cddl: no wire view").toBe(NOT_A_JLVM_ERROR);
    expect(reasonOf(e)).toStrictEqual({ omitted: { reason: "NotEncodable" } });
  });
});

describe("a tool result's JSON text", () => {
  it("is refused, typed, for structured content that has none, never thrown", () => {
    const bigint = toCallToolResult({ structured: { n: 1n }, isError: false });
    expect(bigint.ok, "a bigint has no JSON text").toBe(false);
    const threw = bigint.ok || bigint.error.kind !== "NoJsonText" ? undefined : bigint.error.reason;
    expect(threw?.kind).toBe("Threw");
    const cause = threw?.kind === "Threw" ? threw.cause : undefined;
    expect(cause?.call, "the foreign call that threw").toBe("jsonStringify");
    expect(cause?.thrown, "what it threw, kept whole").toBeInstanceOf(TypeError);
    expect(Object.keys(cause ?? {}), "a tag and what was thrown").toEqual(["call", "thrown"]);
    const known = new RangeError("a toJSON of its own");
    const own = toCallToolResult({
      structured: {
        toJSON: () => {
          throw known;
        },
      },
      isError: false,
    });
    expect(own, "a toJSON's throw, kept as it is").toStrictEqual({ ok: false, error: { kind: "NoJsonText", reason: { kind: "Threw", cause: { call: "jsonStringify", thrown: known } } } });
    expect(!own.ok && own.error.kind === "NoJsonText" && own.error.reason.kind === "Threw" ? own.error.reason.cause.thrown : undefined, "itself").toBe(known);
    expect(toCallToolResult({ structured: { toJSON: () => undefined }, isError: false }), "no text, and nothing thrown").toStrictEqual({ ok: false, error: { kind: "NoJsonText", reason: { kind: "NoText" } } });
    expect(toCallToolResult({ structured: { ok: true }, isError: true }), "a result with its text").toStrictEqual({
      ok: true,
      value: { content: [{ type: "text", text: '{"ok":true}' }], structuredContent: { ok: true }, isError: true },
    });
  });

  it("serializes the structured content once: the text and the content are one snapshot, numbers kept as their digits", () => {
    // a getter inside the structured content, read once by the one serialization
    let reads = 0;
    const inner = Object.defineProperty({}, "n", { enumerable: true, get: () => ++reads });
    const answered = expectOk(toCallToolResult({ structured: { inner }, isError: false }), "a result");
    expect(answered, "the text and the content agree").toStrictEqual({ content: [{ type: "text", text: '{"inner":{"n":1}}' }], structuredContent: { inner: { n: 1 } } });
    expect(reads, "read once").toBe(1);
    expect(JSON.stringify(answered.structuredContent), "and stay so: the content is plain data").toBe('{"inner":{"n":1}}');
    // numbers past a double: kept as their own digits in both
    const rawJson = Reflect.get(JSON, "rawJSON") as (text: string) => unknown;
    const digits = '{"max":9223372036854775807,"min":-9223372036854775808,"u64":[18446744073709551615],"decimal":0.10000000000000001,"n":5,"half":1.5}';
    const exact = expectOk(
      toCallToolResult({ structured: { max: rawJson("9223372036854775807"), min: rawJson("-9223372036854775808"), u64: [rawJson("18446744073709551615")], decimal: rawJson("0.10000000000000001"), n: 5, half: 1.5 }, isError: false }),
      "a result of exact numbers",
    );
    expect(exact.content, "the text").toStrictEqual([{ type: "text", text: digits }]);
    expect(JSON.stringify(exact.structuredContent), "the content writes the same digits").toBe(digits);
    const isRawJson = Reflect.get(JSON, "isRawJSON") as (x: unknown) => boolean;
    const content = exact.structuredContent as Readonly<Record<string, unknown>>;
    expect(
      ["max", "min", "decimal", "n", "half"].map((k) => isRawJson(content[k])),
      "raw where a double would not write the digits, a number where it does",
    ).toEqual([true, true, true, false, false]);
    expect([content["n"], content["half"]]).toEqual([5, 1.5]);
    // a toJSON giving no object: no structured content
    expect(toCallToolResult({ structured: { toJSON: () => [1] }, isError: false }), "an array").toStrictEqual({ ok: false, error: { kind: "NotAToolResult" } });
    expect(toCallToolResult({ structured: { toJSON: () => 5 }, isError: false }), "a number").toStrictEqual({ ok: false, error: { kind: "NotAToolResult" } });
    expect(toCallToolResult({ structured: { toJSON: () => rawJson("9223372036854775807") }, isError: false }), "a number kept as its digits").toStrictEqual({ ok: false, error: { kind: "NotAToolResult" } });
  });

  it("reads each of the result's fields once, before serializing, and builds the answer of what it read", () => {
    let reads = 0;
    const changing = Object.defineProperty({ isError: false }, "structured", { enumerable: true, get: () => ({ n: ++reads }) });
    expect(toCallToolResult(changing as unknown as ToolResult), "the text and the content agree").toStrictEqual({ ok: true, value: { content: [{ type: "text", text: '{"n":1}' }], structuredContent: { n: 1 } } });
    expect(reads, "structured read once").toBe(1);
    // a toJSON that revokes the result as it is serialized: both fields were read before
    const outer = Proxy.revocable(
      {
        structured: {
          toJSON: () => {
            outer.revoke();
            return { n: 2 };
          },
        },
        isError: true,
      },
      {},
    );
    const answered = toCallToolResult(outer.proxy);
    expect(answered, "serialized whole, never thrown on, the content what the toJSON gave").toStrictEqual({ ok: true, value: { content: [{ type: "text", text: '{"n":2}' }], structuredContent: { n: 2 }, isError: true } });
    // no tool result: refused, typed, never thrown
    const revoked = Proxy.revocable({ structured: {}, isError: false }, {});
    revoked.revoke();
    for (const [label, r] of [
      ["a revoked result", revoked.proxy],
      ["no object", 5],
      ["structured that is no object", { structured: "x", isError: false }],
      ["structured that is an array", { structured: [], isError: false }],
      ["isError that is no boolean", { structured: {}, isError: 1 }],
    ] as const) {
      expect(toCallToolResult(r as unknown as ToolResult), label).toStrictEqual({ ok: false, error: { kind: "NotAToolResult" } });
    }
  });
});

describe("a typed reason with an integer past 2^53", () => {
  // a width no input reaches (2^63 - 1, the schema's bound), built by hand: the JLVM's own reasons hold no such number
  const e: JlvmError = { kind: "Crypto", op: "ed25519_verify", reason: { kind: "ByteWidth", role: { kind: "Argument" }, expected: 32, actual: 2n ** 63n - 1n } };
  /** The reason's canonical JSON, exactly: members in code-point order, every integer its own digits. */
  const canonical = '{"kind":"Crypto","op":"ed25519_verify","reason":{"actual":9223372036854775807,"expected":32,"kind":"ByteWidth","role":{"kind":"Argument"}}}';

  it("is built from the typed error, and its JSON is the canonical JSON, the integer's digits exact", () => {
    const wire = toWire(e);
    expect(wire === NOT_A_JLVM_ERROR ? undefined : json.renderWithin(expectOk(models.jlvmErrors.JlvmError.encode(wire), "encodes"), 1 << 20), "core's canonical JSON of the wire form").toStrictEqual({ ok: true, value: canonical });
    const r = reasonOf(e);
    expect(JSON.stringify(r), "the structured reason, as JSON text").toBe(`{"reason":${canonical}}`);
    const actual = "reason" in r ? ((r.reason as { readonly reason: { readonly actual: unknown } }).reason.actual as object) : undefined;
    const isRawJson = Reflect.get(JSON, "isRawJSON") as (x: unknown) => boolean;
    expect(isRawJson(actual), "the integer is a raw JSON number, never a rounded one").toBe(true);
    expect(actual === undefined ? undefined : Reflect.get(actual, "rawJSON"), "its digits").toBe("9223372036854775807");
  });

  it("keeps its digits through the server's text block and the stdio transport's line", async () => {
    const result = expectOk(toCallToolResult({ structured: { ok: true, outcome: { error: reasonOf(e) } }, isError: false }), "a result with JSON text");
    expect((result.content[0] as { readonly text: string }).text).toBe(`{"ok":true,"outcome":{"error":{"reason":${canonical}}}}`);
    const lines: string[] = [];
    const output = new Writable({
      write: (chunk: Buffer, _encoding, done) => {
        lines.push(chunk.toString("utf8"));
        done();
      },
    });
    const transport = stdioTransport(new PassThrough(), output, 1 << 20);
    // the reply as the server sends it: the text block and the structured content, both with the canonical digits
    await transport.send({ jsonrpc: "2.0", id: 1, result } as never);
    const content = `{"ok":true,"outcome":{"error":{"reason":${canonical}}}}`;
    expect(lines).toEqual([`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":${JSON.stringify(content)}}],"structuredContent":${content}}}\n`]);
  });
});
