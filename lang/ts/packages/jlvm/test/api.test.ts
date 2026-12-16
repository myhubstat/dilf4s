/**
 * The public API: typed refusals for arguments of the wrong type (`TypeMismatch`, never a throw), the canonical form
 * and the program's identity, and the surface parser's guarantees (`lang/rust/jlvm/src/surface.rs` tests).
 */
import { cbor, models, Preview, Value, type HostType, type TypeMismatch } from "@kd5ujc/dilf4s-core";
import { describe, expect, it } from "vitest";

import { Bindings, compile, decode, evaluate, fromCanonical, IO_CHARGES_V3, MAX_GAS_LIMIT, parse, parseValue, SCHEDULE_V3, type JlvmError, type Program } from "../src/index.js";
import { Spans, parseProgram } from "../src/surface.js";
import { expectErr, expectOk, hex, wireView } from "./vectors.js";

const program = (text: string): Program => expectOk(parse(text), text.slice(0, 60));
const data = expectOk(parseValue('{"x": 2}'), "data");

/** What reading `p` and `d` as values charges (jlvm.md section 7): their encodings' bytes, neither holding a rational. */
const inputs = (p: Program, d: Value): number =>
  IO_CHARGES_V3.programByte * expectOk(p.encode(), "encodes").length + IO_CHARGES_V3.dataByte * expectOk(cbor.encode(d), "encodes").length;

/** The refusal of the argument at `position` (of its element `element`, when given) that is not `expected`. */
const argument = (expected: HostType, position: number, element?: number): TypeMismatch => ({
  kind: "TypeMismatch",
  reason: element === undefined ? { kind: "ArgumentType", expected, position } : { kind: "ArgumentType", expected, position, element },
});

describe("arguments of the wrong type are TypeMismatch", () => {

  it("for every entry point", () => {
    const anything: unknown[] = [undefined, null, 1, 1n, "x", {}, [], () => 1, Symbol("s"), new Proxy({}, {})];
    for (const x of anything) {
      const v = x as never;
      if (typeof x !== "string") {
        expect(expectErr(parse(v), "parse")).toStrictEqual(argument("text", 0));
        expect(expectErr(parseValue(v), "parseValue")).toStrictEqual(argument("text", 0));
      }
      expect(expectErr(fromCanonical(v), "fromCanonical")).toStrictEqual(argument("value", 0));
      expect(expectErr(decode(v), "decode")).toStrictEqual(argument("bytes", 0));
      expect(expectErr(compile(v), "compile")).toStrictEqual(argument("programSource", 0));
      expect(expectErr(evaluate(v, data), "evaluate's program")).toStrictEqual(argument("givenProgram", 0));
      expect(expectErr(evaluate(program("1"), v), "evaluate's data")).toStrictEqual(argument("givenData", 1));
      if (x !== undefined) expect(expectErr(evaluate(program("1"), data, { env: v }), "evaluate's env")).toStrictEqual(argument("bindings", 2));
    }
  });

  it("for evaluation options: a gas limit not whole, an unpublished schedule, options that are no object", () => {
    const p = program("1");
    // the literal's 10, the inputs' bytes and the one-node, one-byte result's
    const charged = 10 + inputs(p, data) + IO_CHARGES_V3.resultNode + IO_CHARGES_V3.resultByte;
    for (const gasLimit of [1.5, -1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, "5", null, Object(5n)]) {
      expect(expectErr(evaluate(p, data, { gasLimit: gasLimit as never }), `gas limit ${String(gasLimit)}`)).toStrictEqual(argument("wholeNumber", 2));
    }
    expect(expectErr(evaluate(p, data, { schedule: { ...SCHEDULE_V3 } }), "a copied schedule")).toStrictEqual(argument("gasSchedule", 2));
    expect(expectErr(evaluate(p, data, null as never), "null options")).toStrictEqual(argument("options", 2));
    // a revoked Proxy as the options, or options a getter revokes while they are read, are refused, never thrown on
    const revoked = Proxy.revocable({}, {});
    revoked.revoke();
    expect(expectErr(evaluate(p, data, revoked.proxy as never), "revoked options")).toStrictEqual(argument("options", 2));
    const selfRevoking = Proxy.revocable({ gasLimit: 100 }, {
      get: (t, k, r) => {
        if (k === "env") selfRevoking.revoke();
        return Reflect.get(t, k, r) as unknown;
      },
    });
    // the gas limit, read after the getter revoked them, is no number
    expect(expectErr(evaluate(p, data, selfRevoking.proxy), "options revoked by their own getter")).toStrictEqual(argument("wholeNumber", 2));
    // each field is read once
    const reads: PropertyKey[] = [];
    const counting = new Proxy({ gasLimit: 100 }, { get: (t, k, r) => (reads.push(k), Reflect.get(t, k, r) as unknown) });
    expect(expectOk(evaluate(p, data, { gasLimit: charged }), "at its charges").gasUsed).toBe(charged);
    const countedOutcome = expectOk(evaluate(p, data, counting), "counted");
    expect(countedOutcome.result).toMatchObject({ ok: false, error: { kind: "OutOfGas", available: 100 } });
    expect(countedOutcome.gasUsed).toBe(100);
    expect(reads).toEqual(["env", "gasLimit", "schedule"]);
    expect(expectErr(evaluate(p, data, { env: Value.null as never }), "a non-map env")).toStrictEqual(argument("bindings", 2));
    expect(expectOk(evaluate(p, data, { gasLimit: Number.MAX_SAFE_INTEGER }), "the largest limit").gasUsed).toBe(charged);
    expect(expectOk(evaluate(p, data, { gasLimit: 0 }), "no gas").result).toMatchObject({ ok: false, error: { kind: "OutOfGas", available: 0 } });
    // a bigint limit is the same limit as the number of its value
    expect(expectOk(evaluate(p, data, { gasLimit: 100n }), "a bigint limit")).toStrictEqual(expectOk(evaluate(p, data, { gasLimit: 100 }), "a number limit"));
    expect(expectOk(evaluate(p, data, { gasLimit: BigInt(MAX_GAS_LIMIT) }), "the largest limit as a bigint").gasUsed).toBe(charged);
    expect(expectOk(evaluate(p, data, { gasLimit: 0n }), "no gas as a bigint").result).toMatchObject({ ok: false, error: { kind: "OutOfGas", available: 0 } });
  });

  it("a gas limit of 2^53 - 1 is metered like any other; a larger one is Limit with no gas used, before compiling", () => {
    expect(MAX_GAS_LIMIT).toBe(2 ** 53 - 1);
    const sum = program('{"+": [1, 2]}');
    // a negative limit is refused as Limit, with no gas used, as Scala refuses it (Rust's and Go's types cannot hold one)
    for (const negative of [-1, Number.MIN_SAFE_INTEGER, -1n, -(2n ** 64n)]) {
      const refused = expectOk(evaluate(sum, data, { gasLimit: negative }), `a limit of ${negative.toString()}`);
      expect(refused.gasUsed, "no gas used").toBe(0);
      expect(refused.result.ok ? "value" : refused.result.error.kind, "Limit").toBe("Limit");
    }
    const atMax = expectOk(evaluate(sum, data, { gasLimit: MAX_GAS_LIMIT }), "the largest limit");
    expect(atMax.gasUsed).toBe(expectOk(evaluate(sum, data), "the default limit").gasUsed);
    expect(expectOk(evaluate(sum, data, { gasLimit: atMax.gasUsed - 1 }), "one gas short").result).toMatchObject({ ok: false, error: { kind: "OutOfGas" } });
    const twice = program('{"let": [[["x", 1], ["x", 2]], 1]}');
    const compiled = expectOk(compile(sum), "compiles");
    for (const gasLimit of [2 ** 53, 2 ** 63, Number.MAX_VALUE, 2n ** 53n, 2n ** 54n - 1n, 2n ** 63n - 1n]) {
      for (const [what, p] of [["a program", sum], ["a compiled program", compiled], ["a program that does not compile", twice]] as const) {
        const o = expectOk(evaluate(p, data, { gasLimit }), `${what} at ${String(gasLimit)}`);
        expect(o, `${what} at ${String(gasLimit)}`).toMatchObject({ gasUsed: 0, result: { ok: false, error: { kind: "Limit" } }, warnings: [] });
      }
    }
  });

  it("a program's identity refuses an algorithm that is not core's", () => {
    expect(expectErr(program("1").id("MD5" as never), "MD5")).toStrictEqual(argument("hashAlgorithm", 0));
  });
});

describe("host bindings", () => {
  const run = (text: string, env?: Bindings): unknown => {
    const o = expectOk(evaluate(program(text), Value.null, env === undefined ? {} : { env }), text);
    return o.result.ok ? o.result.value : o.result.error.kind;
  };
  const five = expectOk(Value.int(5n), "5");
  const x = expectOk(Bindings.of([["x", Value.null]]), "x bound to null");

  it("bind a name to null, distinct from an unbound name, as Scala and Rust do", () => {
    expect(run('{"var": "$x"}', x)).toBe(Value.null);
    expect(run('{"var": "$x"}')).toBe("Malformed");
    expect(run('{"var": "$x"}', Bindings.none)).toBe("Malformed");
    // a default replaces a null read, bound or not
    expect(run('{"var": ["$x", 5]}', x)).toEqual(five);
    expect(run('{"var": ["$x", 5]}')).toEqual(five);
    expect(run('{"var": "$x.a"}', x)).toBe(Value.null);
  });

  it("refuse what is not a [name, value] entry, a name bound twice, and bindings JavaScript built", () => {
    const malformed: unknown[] = [{ [Symbol.iterator]: null }, { [Symbol.iterator]: () => 5 }, { [Symbol.iterator]: () => ({ next: 1 }) }];
    const cases: readonly (readonly [unknown, unknown])[] = [
      [[["x"]], argument("value", 0, 0)],
      [[[1, Value.null]], argument("text", 0, 0)],
      [[["y", Value.null], ["x", null]], argument("value", 0, 1)],
      [[["x", Value.null], "x"], argument("mapEntry", 0, 1)],
      [[["x", Value.null], ["x", five]], { kind: "DuplicateKey", key: Preview.of("x") }],
      [5, argument("iterable", 0)],
      [null, argument("iterable", 0)],
      ["xy", argument("iterable", 0)],
      ...malformed.map((m) => [m, argument("iterable", 0)] as const),
      [{ [Symbol.iterator]: () => ({ next: () => 5 }) }, argument("iteratorResult", 0)],
      [new Set([["a", Value.null], ["b"]]), argument("value", 0, 1)],
    ];
    for (const [i, [entries, refusal]] of cases.entries()) {
      expect(expectErr(Bindings.of(entries as never), `case ${i.toString()}`), `case ${i.toString()}`).toStrictEqual(refusal);
    }
    // done is read by truthiness, as for...of reads it: a finished result stops the walk and its value is never read
    const steps = (done: unknown): Iterable<readonly [string, Value]> => {
      let i = 0;
      const results = [{ done: false, value: ["a", five] }, { done, value: ["b", five] }, { done: true, value: undefined }];
      return { [Symbol.iterator]: () => ({ next: () => results[i++] }) } as unknown as Iterable<readonly [string, Value]>;
    };
    for (const [n, done] of [1, "yes", {}, [], -1, true].entries()) {
      const b = expectOk(Bindings.of(steps(done)), `truthy done ${n.toString()}`);
      expect(b.size, `truthy done ${n.toString()} finishes`).toBe(1);
      expect(b.get("b"), `truthy done ${n.toString()}: its value is not consumed`).toBeUndefined();
    }
    for (const done of [0, "", null, undefined, Number.NaN, false]) expect(expectOk(Bindings.of(steps(done)), `done ${String(done)}`).size, `done ${String(done)} goes on`).toBe(2);
    // a function is an object to the protocol, as for...of reads it
    const fn = Object.assign(() => 0, { [Symbol.iterator]: () => [["f", five]][Symbol.iterator]() });
    expect(expectOk(Bindings.of(fn as unknown as Iterable<readonly [string, Value]>), "a function iterable").get("f")).toEqual(five);
    // a revoked Proxy, as the entries, as an entry, or revoked by a getter while it is read, is refused, never thrown on
    const revoked = (): object => {
      const r = Proxy.revocable({}, {});
      r.revoke();
      return r.proxy;
    };
    const revokedArray = (): object => {
      const r = Proxy.revocable([], {});
      r.revoke();
      return r.proxy;
    };
    for (const [n, [entries, refusal]] of [
      [revoked(), argument("iterable", 0)],
      [revokedArray(), argument("iterable", 0)],
      [[revokedArray()], argument("mapEntry", 0, 0)],
      [[revoked()], argument("mapEntry", 0, 0)],
      [[Object.setPrototypeOf([], revoked())], argument("mapEntry", 0, 0)],
    ].entries()) {
      expect(expectErr(Bindings.of(entries as never), `revoked ${n.toString()}`)).toStrictEqual(refusal);
    }
    const selfRevoking = Proxy.revocable(["x", Value.null], {
      get: (t, k, r) => {
        if (k === "0") selfRevoking.revoke();
        return Reflect.get(t, k, r) as unknown;
      },
    });
    // its name is read, then its value, after the trap revoked it: no value
    expect(expectErr(Bindings.of([selfRevoking.proxy] as never), "an entry revoked by its own trap")).toStrictEqual(argument("value", 0, 0));
    const B = Bindings as unknown as new (...args: unknown[]) => Bindings;
    expect(expectErr(evaluate(program("1"), data, { env: new B(Symbol("bindings"), [["x", Value.null]]) }), "a fake")).toStrictEqual(argument("bindings", 2));
    expect(x.size).toBe(1);
    expect(x.get("y")).toBeUndefined();
  });

  it("find every name by core's code-point order, a name with an unpaired surrogate too, and refuse such a name bound twice", () => {
    // every name of up to two units over the bounds of the surrogates, in an order no sort gives
    const units = ["a", "\ud7ff", "\ud800", "\udbff", "\udc00", "\udfff", "\ue000", "\uffff"];
    const names = [...units, ...units.flatMap((u) => units.map((v) => u + v))].reverse();
    const values = names.map((_, i) => expectOk(Value.int(BigInt(i)), "an index"));
    const b = expectOk(Bindings.of(names.map((n, i) => [n, values[i] ?? Value.null] as const)), "every name");
    expect(b.size).toBe(names.length);
    for (const [i, n] of names.entries()) expect(b.get(n), JSON.stringify(n)).toBe(values[i]);
    for (const n of ["", "b", "\ud800\ud800\ud800", "\u{10000}\u{10000}"]) expect(b.get(n), `unbound ${JSON.stringify(n)}`).toBeUndefined();
    for (const n of ["\ud800", "\u{10000}", "\udc00\ud800"]) expect(expectErr(Bindings.of([[n, five], ["a", five], [n, five]]), JSON.stringify(n))).toStrictEqual({ kind: "DuplicateKey", key: Preview.of(n) });
  });
});

describe("programs", () => {
  it("evaluate alike whether compiled first or not, and a program that does not compile is refused after its inputs' charges", () => {
    const p = program('{"+": [1, {"var": "x"}]}');
    const a = expectOk(evaluate(p, data), "evaluates");
    const b = expectOk(evaluate(expectOk(compile(p), "compiles"), data), "evaluates compiled");
    expect(a).toEqual(b);
    expect(a.result).toEqual({ ok: true, value: expectOk(Value.int(3n), "3") });
    const uncompilable = program('{"if": [true]}');
    const bad = expectOk(evaluate(uncompilable, data), "evaluates");
    expect(bad).toMatchObject({ gasUsed: inputs(uncompilable, data), result: { ok: false, error: { kind: "Malformed" } } });
  });

  it("round-trip through their canonical form and its encoding, with one identity", () => {
    for (const text of ['{"map": [{"var": "xs"}, {"+": [{"var": "$current"}, 1]}]}', '{"let": [{"b": 1, "a": 2}, {"var": "$a"}]}', '{"+": {"var": "xs"}}', '{"object": {"if": 1}}', '{"var": [["a.b", 0]]}', '[{"literal": "+"}, 1]', "null", '{"var": ["a", {"literal": [1]}]}']) {
      const p = program(text);
      const bytes = expectOk(p.encode(), "encodes");
      const back = expectOk(decode(bytes), "decodes");
      expect(hex(expectOk(back.encode(), "re-encodes")), text).toBe(hex(bytes));
      expect(hex(expectOk(back.id(), "an id")), text).toBe(hex(expectOk(p.id(), "an id")));
      expect(hex(expectOk(expectOk(fromCanonical(p.canonical()), "from its form").encode(), "encodes"))).toBe(hex(bytes));
    }
  });

  it("a canonical form no surface text writes is refused", () => {
    const form = (expr: unknown): Value => expectOk(models.jlvm.JlvmProgram.encode({ jlvm: 1n, expr: expr as models.jlvm.JlvmExpr }), "a form");
    const lit = (v: Value): unknown => ({ lit: v });
    const one = expectOk(Value.int(1n), "1");
    for (const [what, expr] of [
      ["a spread of a non-variadic operation", { spread: "-", arg: { var: "xs" } }],
      ["a spread of an argument list", { spread: "+", arg: { arr: [lit(one)] } }],
      ["a var path with an empty segment", { var: "a..b" }],
      ["an empty binding name", { var: "$" }],
    ] as const) {
      expect(expectErr(fromCanonical(form(expr)), what), what).toMatchObject({ kind: "Malformed" });
    }
    expect(expectErr(decode(Uint8Array.of(0xa0)), "an empty map is no program")).toMatchObject({ kind: "Malformed" });
    expect(expectErr(decode(Uint8Array.of(0xff)), "not CBOR")).toMatchObject({ kind: "Malformed" });
    expect(cbor.decode(Uint8Array.of(0xa0)).ok).toBe(true);
  });
});

describe("the surface parser", () => {
  it("keeps null fields, so a null field cannot turn a map expression into an operation", () => {
    const o = expectOk(evaluate(program('{"+": [1, 2], "x": null}'), data), "evaluates");
    expect(o.result.ok && o.result.value.kind === "map" && o.result.value.size).toBe(1);
  });

  it("refuses numbers past 10,000 digits, as literals and as paths", () => {
    const most = "1".repeat(10_000);
    expect(parse(`{"var": ${most}}`).ok, "a 10,000-digit path is read").toBe(true);
    expect(parse(`{"+": [${"9".repeat(10_000)}, 1]}`).ok, "10,000 nines are past 33219 bits").toBe(false);
    expect(parse(`{"+": [${most}, 1]}`).ok, "a 10,000-digit literal").toBe(true);
    expect(parse(`{"var": ${most}9}`).ok, "a 10,001-digit path is refused").toBe(false);
    expect(parse(`{"+": [${most}9, 1]}`).ok, "and a 10,001-digit literal").toBe(false);
    expect(parse(`{"var": 1e${"1".repeat(10_001)}}`).ok, "and a 10,001-digit exponent").toBe(false);
  });

  it("reads each span back once, not once per level: at most twice the text however deep it nests", () => {
    const texts = [
      `${"[".repeat(100)}1${"]".repeat(100)}`,
      `${'["x", '.repeat(100)}"a"${"]".repeat(100)}`,
      `${'{"var": '.repeat(120)}"a"${"}".repeat(120)}`,
      `${'{"var": ['.repeat(40)}"a"${", 1]}".repeat(40)}`,
    ];
    for (const text of texts) {
      const spans = new Spans(text);
      expect(parseProgram(text, spans).ok, text.slice(0, 40)).toBe(true);
      expect(spans.read, `${spans.read.toString()} units read back for ${text.length.toString()}`).toBeLessThanOrEqual(2 * text.length);
    }
  });

  it("reads 0x-hex strings as bytes, in programs and in data, and other strings as text", () => {
    const v = expectOk(parseValue('["0x00ff", "0x0", "0xAB", "0x", "x"]'), "data");
    expect(v.kind === "array" ? v.items.map((x) => x.kind) : []).toEqual(["bytes", "text", "text", "bytes", "text"]);
    const o = expectOk(evaluate(program('{"length": "0x00ff"}'), data), "evaluates");
    expect(o.result).toEqual({ ok: true, value: expectOk(Value.int(2n), "2") });
  });

  it("names the operation to use for a removed one, and refuses an array headed by a call's name", () => {
    for (const text of ['{"noop": []}', '{"mpt_verify": []}', '["+", 1, 2]', '["var", "a"]', '["noop"]']) expect(expectErr(parse(text), text)).toMatchObject({ kind: "Malformed" });
    expect(parse('[{"literal": "+"}, 1, 2]').ok).toBe(true);
    expect(parse('{"literal": ["+", 1, 2]}').ok).toBe(true);
  });

  it("refuses text too deep for the canonical parser as Limit for a program and Malformed for data", () => {
    const deep = `${"[".repeat(300)}${"]".repeat(300)}`;
    expect(expectErr(parse(deep), "a program")).toMatchObject({ kind: "Limit" });
    expect(expectErr(parseValue(deep), "data")).toMatchObject({ kind: "Malformed" });
  });
});

describe("the vector adapter", () => {
  it("throws on an error with no wire view, keeping it as the cause, itself", async () => {
    const unknown = Object.freeze({ kind: "NoSuchKind" }) as unknown as JlvmError;
    const thrown = await Promise.resolve()
      .then(() => wireView(unknown))
      .then(
        () => undefined,
        (e: unknown) => e,
      );
    expect(thrown).toBeInstanceOf(Error);
    expect(thrown instanceof Error ? thrown.cause : undefined, "the error itself").toBe(unknown);
  });
});
