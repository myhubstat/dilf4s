/**
 * Rendering is exact (jlvm.md section 1): parsing a program's rendered text gives the same program, for every program
 * of the conformance vectors; and what has no surface form is refused.
 */
import { ArrayValue, json, MapValue, models, Value } from "@kd5ujc/dilf4s-core";
import { describe, expect, it } from "vitest";

import { fromCanonical, parse, render } from "../src/index.js";
import { renderValue } from "../src/render.js";
import { expectErr, expectOk, hex, loadVectors, readRepoFile } from "./vectors.js";

const vectors = loadVectors("jlvm_v3.json", models.jlvmVectors.JlvmVectors);

describe("rendering", { timeout: 120_000 }, () => {
  it("reads back as the same program, for every program of the vectors that parses", () => {
    const cases = vectors.cases;
    expect(cases).toHaveLength(3563);
    expect(vectors.aliases).toHaveLength(4);
    const expected = readRepoFile("shared/vectors/jlvm_parse_refusals_v3.tsv").trimEnd().split("\n").map(line => line.split("\t"));
    expect(expected).toHaveLength(77);
    const parsed = cases.map(c => ({ name: c.name, result: parse(c.program) }));
    expect(parsed.flatMap(c => c.result.ok ? [] : [[c.name, c.result.error.kind]])).toEqual(expected);
    const accepted = parsed.flatMap(c => c.result.ok ? [{ name: c.name, program: c.result.value }] : []);
    accepted.push(...vectors.aliases.flatMap(a => [a.program, a.own].map(text => ({ name: a.alias, program: expectOk(parse(text), a.alias) }))));
    let rendered = 0;
    for (const { name, program } of accepted) {
      const surface = expectOk(render(program), `renders ${name}`);
      const back = expectOk(parse(surface), `re-parses ${surface.slice(0, 60)}`);
      expect(hex(expectOk(back.encode(), "encodes")), name).toBe(hex(expectOk(program.encode(), "encodes")));
      // and rendering is a fixed point
      expect(expectOk(render(back), "renders again")).toBe(surface);
      rendered++;
    }
    expect(rendered).toBe(3494);
  });

  it("writes single-key maps as object, quotes data headed by a call's name, and bytes as 0x text", () => {
    const cases: readonly (readonly [string, string])[] = [
      ['{"object": {"if": 1}}', '{"object":{"if":1}}'],
      ['{"_result": 1}', '{"_result":1}'],
      ['[{"literal": "+"}, 1]', '[{"literal":"+"},1]'],
      ['{"literal": [1, {"a": 2}]}', '{"literal":[1,{"a":2}]}'],
      ['"0x00ff"', '"0x00ff"'],
      ['{"var": ["a", {"literal": {"k": 1}}]}', '{"var":["a",{"literal":{"k":1}}]}'],
      ['{"var": {"cat": ["a", "b"]}}', '{"var":{"cat":["a","b"]}}'],
      ['{"var": [["a.b", 0]]}', '{"var":[["a.b",0]]}'],
      ['{"+": {"var": "xs"}}', '{"+":{"var":"xs"}}'],
      ['{"let": [{"b": 1, "a": 2}, {"var": "$a"}]}', '{"let":[{"a":2,"b":1},{"var":"$a"}]}'],
      ["{\"size\": [\"x\"]}", '{"length":["x"]}'],
      ['{"var": {"literal": null}}', '{"var":{"literal":null}}'],
      ['{"var": [{"literal": null}, 1]}', '{"var":[{"literal":null},1]}'],
      ['{"var": [{"literal": "a.b"}, 1]}', '{"var":[{"literal":"a.b"},1]}'],
    ];
    for (const [text, surface] of cases) expect(expectOk(render(expectOk(parse(text), text)), text), text).toBe(surface);
  });

  it("reads no form whose literal has no surface form (0x-hex text, a rational with no JSON decimal), the rendering first", () => {
    const form = (lit: Value): Value => expectOk(models.jlvm.JlvmProgram.encode({ jlvm: 1n, expr: { lit } }), "a form");
    const hexText = expectOk(Value.text("0xab"), "text");
    const oneThird = expectOk(Value.number(1n, 3n), "1/3");
    expect(expectErr(fromCanonical(form(hexText)), "0x text")).toStrictEqual({ kind: "Malformed", reason: { kind: "HexTextSurface" } });
    // core's own refusal of the rational's rendering
    const unrendered = expectErr(json.renderWithin(oneThird, json.MAX_RENDER_BYTES), "1/3 has no JSON");
    expect(unrendered).toStrictEqual({ kind: "Canonical", cause: { kind: "NotJsonRepresentable", what: "non-terminating rational" } });
    expect(expectErr(fromCanonical(form(oneThird)), "1/3")).toStrictEqual({ kind: "Malformed", reason: { kind: "Render", cause: unrendered } });
    // 10,001 decimal places: one past the scale JSON reads
    const fine = expectOk(Value.number(1n, 1n << 10001n), "1/2^10001");
    const overLong = { kind: "Canonical", cause: { kind: "NotJsonRepresentable", what: "over-long number" } };
    expect(expectErr(fromCanonical(form(fine)), "1/2^10001")).toStrictEqual({ kind: "Malformed", reason: { kind: "Render", cause: overLong } });
    // both: the rendering is refused before the hex text is looked for, as the reference orders them
    const both = expectOk(ArrayValue.of([hexText, oneThird]), "both");
    expect(expectErr(fromCanonical(form(both)), "both")).toStrictEqual({ kind: "Malformed", reason: { kind: "Render", cause: unrendered } });
    // a map key is text, never bytes: a 0x key reads and renders
    const keyed = expectOk(fromCanonical(form(expectOk(MapValue.of([["0xab", expectOk(Value.number(1n, 1n), "1")]]), "keyed"))), "a 0x key");
    expect(expectOk(render(keyed), "renders")).toBe('{"literal":{"0xab":1}}');
    expect(expectErr(render({} as never), "not a program")).toStrictEqual({ kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "program", position: 0 } });
  });

  it("checks a literal for a surface form as its rendering refuses it, writing nothing (jlvm.md section 1)", () => {
    // the values of the reference's and the Rust SDK's own tests of the check: numbers at and past the digit and scale
    // bounds, 0x-hex text, and values with several faults, whose first number is the one the rendering writes first (a
    // map's values in code-point order of their keys, which is not their canonical order)
    const form = (lit: Value): Value => expectOk(models.jlvm.JlvmProgram.encode({ jlvm: 1n, expr: { lit } }), "a form");
    const number = (n: bigint, d: bigint): Value => expectOk(Value.number(n, d), `${n.toString()}/${d.toString()}`);
    const text = (s: string): Value => expectOk(Value.text(s), s);
    const arr = (...vs: Value[]): Value => expectOk(ArrayValue.of(vs), "array");
    const map = (...entries: [string, Value][]): Value => expectOk(MapValue.of(entries), "map");
    const third = number(1n, 3n);
    const pastScale = number(1n, 1n << 10001n);
    const hexText = text("0xab");
    const values = [
      third,
      pastScale,
      number(1n, 1n << 10000n),
      // 10,000 significant digits, then 10,001: 5 10^9998 + 1/2, then 10^9999 + 1/2
      number(10n ** 9999n + 1n, 2n),
      number(2n * 10n ** 9999n + 1n, 2n),
      hexText,
      text("0xAB"),
      text("0xabc"),
      expectOk(Value.bytes(new Uint8Array([0xab])), "bytes"),
      number(7n, 1n),
      number(1n << 33218n, 1n),
      arr(hexText, third),
      arr(arr(pastScale), third),
      map(["b", pastScale], ["aa", third]),
      map(["b", third], ["aa", pastScale]),
      map(["0xab", number(1n, 1n)], ["k", hexText]),
    ];
    const outcome = (r: { readonly ok: true } | { readonly ok: false; readonly error: unknown }): unknown => (r.ok ? undefined : r.error);
    for (const v of values) expect(outcome(fromCanonical(form(v))), JSON.stringify(v, (_, x: unknown) => (typeof x === "bigint" ? x.toString() : x))).toStrictEqual(outcome(renderValue(v)));
    expect(values.filter((v) => !renderValue(v).ok).length).toBe(9);
    expect(expectErr(fromCanonical(form(map(["b", pastScale], ["aa", third]))), "code-point order")).toStrictEqual({
      kind: "Malformed",
      reason: { kind: "Render", cause: { kind: "Canonical", cause: { kind: "NotJsonRepresentable", what: "non-terminating rational" } } },
    });
  });

  it("refuses a computed var's path before its default: a program's literals in its text's order (jlvm.md section 1)", () => {
    const hexText = expectOk(Value.text("0xab"), "text");
    const oneThird = expectOk(Value.number(1n, 3n), "1/3");
    const unrendered = { kind: "Canonical", cause: { kind: "NotJsonRepresentable", what: "non-terminating rational" } };
    expect(json.renderWithin(oneThird, json.MAX_RENDER_BYTES)).toStrictEqual({ ok: false, error: unrendered });
    const hexSurface = { kind: "Malformed", reason: { kind: "HexTextSurface" } };
    const rendering = { kind: "Malformed", reason: { kind: "Render", cause: unrendered } };
    const refused = (path: models.jlvm.JlvmExpr, dflt: Value) =>
      expectErr(fromCanonical(expectOk(models.jlvm.JlvmProgram.encode({ jlvm: 1n, expr: { path, default: dflt } }), "a form")), "refused");
    // a literal path
    expect(refused({ lit: hexText }, oneThird)).toStrictEqual(hexSurface);
    expect(refused({ lit: oneThird }, hexText)).toStrictEqual(rendering);
    // an expression's
    expect(refused({ arr: [{ lit: hexText }] }, oneThird)).toStrictEqual(hexSurface);
    expect(refused({ arr: [{ lit: oneThird }] }, hexText)).toStrictEqual(rendering);
  });
});
