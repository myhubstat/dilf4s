/**
 * A host binding's name that is not text (jlvm.md section 4.1): one holding a lone surrogate, which {@link Bindings}
 * can hold and a map cannot, is `Malformed` `BindingName`, the first such name in code-point order (a lone surrogate
 * ranking as its own code point), previewed, with no gas used; after the gas limit, and before the program or the data
 * is charged, read or compiled. As Scala's `HostBindingsSuite`, Java's `JlvmHostBindingsTest` and Python's
 * `test_jlvm_vectors.py` check it; a Rust `str` cannot hold such a name, so Rust has no such case.
 */
import { MapValue, Preview, Value } from "@kd5ujc/dilf4s-core";
import { describe, expect, it } from "vitest";

import { Bindings, compile, evaluate, Input, MAX_GAS_LIMIT, parse, render, type JlvmError, type Outcome, type Program } from "../src/index.js";
import { expectErr, expectOk } from "./vectors.js";

const program = (text: string): Program => expectOk(parse(text), text);
const readA = program('{"var": "$a"}');
// compiles to Malformed(BindingName("a.b")): a let name with '.'
const uncompilable = program('{"let": [[["a.b", 1]], 1]}');
const one = expectOk(Value.int(1n), "1");

const notText = (name: string): JlvmError => ({ kind: "Malformed", reason: { kind: "BindingName", name: Preview.of(name) } });
const refusal = (e: JlvmError): Outcome => ({ gasUsed: 0, result: { ok: false, error: e }, warnings: [] });
const bindings = (names: readonly string[]): Bindings => expectOk(Bindings.of(names.map((n) => [n, n === "a" ? one : Value.null] as const)), "bindings");

/** `p` evaluated directly, once compiled (when it compiles) and as its text, under `gasLimit`. */
function every(p: Program, env: Bindings, gasLimit: number | bigint): readonly (readonly [string, Outcome])[] {
  const text = expectOk(Input.text(expectOk(render(p), "renders")), "text");
  const compiled = compile(p);
  return [
    ["program", expectOk(evaluate(p, Value.null, { env, gasLimit }), "program")],
    ["text", expectOk(evaluate(text, expectOk(Input.text("null"), "data"), { env, gasLimit }), "text")],
    ...(compiled.ok ? [["compiled", expectOk(evaluate(compiled.value, Value.null, { env, gasLimit }), "compiled")] as const] : []),
  ];
}

function refusedBy(what: string, e: JlvmError, outcomes: readonly (readonly [string, Outcome])[]): void {
  for (const [entry, o] of outcomes) expect(o, `${what}, ${entry}`).toStrictEqual(refusal(e));
}

describe("a host binding's name that is not text", () => {
  // U+FF00 orders before U+1F600 by code point, after it by UTF-16 code unit (0xD83D)
  const [bmp, astral] = ["＀\ud800", "\u{1f600}\ud800"];
  const names = ["a", astral, bmp, "\udc00"];

  it("is BindingName, the first such name in code-point order, previewed, with no gas used", () => {
    expect(astral < bmp, "UTF-16 order puts the astral name first").toBe(true);
    refusedBy("one name", notText("\ud800"), every(readA, bindings(["\ud800"]), 1_000_000));
    refusedBy("the first in code-point order", notText("\udc00"), every(readA, bindings(names), 1_000_000));
    refusedBy("of two", notText(bmp), every(readA, bindings(names.slice(0, 3)), 1_000_000));
    refusedBy("in any order given", notText(bmp), every(readA, bindings(names.slice(0, 3).reverse()), 1_000_000));
    refusedBy("a high surrogate at the end", notText("a\ud83d"), every(readA, bindings(["a", "a\ud83d", "b\udc00"]), 1_000_000));
    // a lone surrogate ranks as its own code point, not as U+FFFD (which would put the U+FF00 name first)
    refusedBy("a surrogate its own code point", notText("\udc00x"), every(readA, bindings(["\ue000", bmp, "\udc00x"]), 1_000_000));
    // previewed as every SDK previews it: a lone surrogate as U+FFFD, the length the name's WTF-8 bytes
    expect([Preview.of(bmp).head, Preview.of(bmp).length, Preview.of(bmp).truncated]).toStrictEqual(["\uff00\ufffd", 6, false]);
    expect([Preview.of("\udc00x").head, Preview.of("\udc00x").length]).toStrictEqual(["\ufffdx", 4]);
  });

  it("comes after the gas limit and before the program or the data is charged, read or compiled", () => {
    const env = bindings(names.slice(0, 3));
    refusedBy("after a limit over the maximum", { kind: "Limit", reason: { kind: "GasRange", requested: BigInt(MAX_GAS_LIMIT) + 1n, max: MAX_GAS_LIMIT } }, every(readA, env, BigInt(MAX_GAS_LIMIT) + 1n));
    refusedBy("after a negative limit", { kind: "Limit", reason: { kind: "NegativeGas", requested: -1n } }, every(readA, env, -1));
    // a limit of 0 pays for no byte: the inputs' first charge would be out of gas
    refusedBy("before the inputs' byte charges", notText(bmp), every(readA, env, 0));
    refusedBy("before a program that does not compile", notText(bmp), every(uncompilable, env, 1_000_000));
    const unread = [expectOk(Input.text("{"), "program"), expectOk(Input.text("{"), "data")] as const;
    expect(expectOk(evaluate(unread[0], unread[1], { env }), "texts that do not read"), "before a program that does not read").toStrictEqual(refusal(notText(bmp)));
    const undecoded = expectOk(Input.cbor(new Uint8Array([0xff])), "bytes");
    expect(expectOk(evaluate(undecoded, Value.null, { env }), "bytes that do not decode"), "before an encoding that does not decode").toStrictEqual(refusal(notText(bmp)));
  });

  it("is not refused when every name is text, astral names included; a map cannot hold one", () => {
    const o = expectOk(evaluate(readA, Value.null, { env: bindings(["a", "\u{1f600}", "＀"]) }), "evaluates");
    expect(o.result).toStrictEqual({ ok: true, value: one });
    expect(expectErr(MapValue.of([["\ud800", one]]), "a map")).toStrictEqual({ kind: "UnpairedSurrogate" });
  });
});
