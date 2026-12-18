// A guard on the package's sources, read as TypeScript syntax trees: a failure is built only from a typed reason
// (error.ts), its message is that reason's presentation, rendered in error.ts and read nowhere else, and no reason
// carries free text. A new string-built error fails here. Then each failure's native reason, what it keeps beside it,
// and its wire form (jlvm-errors.cddl), exactly.
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { cbor, DomainTag, json, models, Preview, RationalValue, taggedHash, thrownCause, type Value } from "@kd5ujc/dilf4s-core";
import { MAX_PROOF_WEIGHT } from "@kd5ujc/dilf4s-proofs";
import ts from "typescript";
import { describe, expect, it } from "vitest";

import { Bindings, evaluate, MAX_GAS_LIMIT, MAX_RESULT_WEIGHT, messageOf, NOT_A_JLVM_ERROR, parse, parseValue, PROGRAM_TAG, toWire, type JlvmError, type JlvmOp, type JlvmWireError } from "../src/index.js";
import type { DomainReason, ValueKind } from "../src/error.js";
import { DEFAULT_GAS_LIMIT, GAS_CAP, SCHEDULE_V3 } from "../src/gas.js";
import { run } from "../src/machine.js";
import { compile } from "../src/node.js";
import { built, expectErr, expectOk, hex, loadVectors } from "./vectors.js";

const SRC = fileURLToPath(new URL("../src/", import.meta.url));
const FILES = readdirSync(SRC)
  .filter((f) => f.endsWith(".ts"))
  .sort();
const tree = (f: string): ts.SourceFile => ts.createSourceFile(f, readFileSync(`${SRC}${f}`, "utf8"), ts.ScriptTarget.Latest, true);

/** Every node of `f`'s tree that `test` picks, as `file:line`. */
function nodes(f: string, test: (n: ts.Node) => boolean): readonly string[] {
  const sf = tree(f);
  const found: string[] = [];
  const visit = (n: ts.Node): void => {
    if (test(n)) found.push(`${f}:${(sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1).toString()}`);
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return found;
}

const everywhere = (test: (n: ts.Node) => boolean, except: readonly string[] = []): readonly string[] => FILES.filter((f) => !except.includes(f)).flatMap((f) => nodes(f, test));

/** A property name, as written: an identifier, or a string or numeric literal. */
const nameOf = (n: ts.PropertyName): string | undefined => (ts.isIdentifier(n) || ts.isStringLiteral(n) || ts.isNumericLiteral(n) ? n.text : undefined);

/** An object literal with a property named `name`. */
const hasProperty = (o: ts.ObjectLiteralExpression, name: string): boolean => o.properties.some((p) => p.name !== undefined && nameOf(p.name) === name);

/** A read of `.message`, `["message"]` or a destructured `{ message }`. */
const readsMessage = (n: ts.Node): boolean =>
  (ts.isPropertyAccessExpression(n) && n.name.text === "message") ||
  (ts.isElementAccessExpression(n) && ts.isStringLiteralLike(n.argumentExpression) && n.argumentExpression.text === "message") ||
  (ts.isBindingElement(n) && ts.isObjectBindingPattern(n.parent) && ((n.propertyName !== undefined && nameOf(n.propertyName) === "message") || (n.propertyName === undefined && ts.isIdentifier(n.name) && n.name.text === "message")));

/** The reason types error.ts declares: none may hold a `string` field. */
const REASON_TYPES = ["ArgumentCount", "ArithmeticReason", "CallName", "Construct", "CryptoFault", "CryptoReason", "DomainReason", "LimitReason", "MalformedReason", "PathRefusal", "Role", "TypeReason"];

describe("the JLVM's errors are typed", () => {
  it("reads exactly the package's source files", () => {
    expect(FILES).toEqual(["ast.ts", "bindings.ts", "crypto.ts", "error.ts", "gas.ts", "index.ts", "io-charges.ts", "machine.ts", "node.ts", "op.ts", "ops.ts", "proved.ts", "radix.ts", "ratio.ts", "reading.ts", "render.ts", "surface.ts", "values.ts"]);
  });

  it("never throws", () => {
    expect(everywhere((n) => ts.isThrowStatement(n) || (ts.isNewExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === "Error"))).toEqual([]);
  });

  it("builds no error object with a message, and reads none, outside error.ts", () => {
    expect(everywhere((n) => ts.isObjectLiteralExpression(n) && hasProperty(n, "message"), ["error.ts"])).toEqual([]);
    expect(everywhere(readsMessage, ["error.ts"])).toEqual([]);
  });

  it("passes no text as a reason to an error constructor, cast or not", () => {
    // the argument each constructor takes its reason from: an op site before it may be a literal, as it is typed
    const reasonAt: ReadonlyMap<string, number> = new Map([
      ["malformed", 0],
      ["limit", 0],
      ["typeError", 1],
      ["arithmetic", 1],
      ["domain", 1],
      ["cryptoError", 1],
      ["crypto", 1],
      ["fault", 1],
      ["refusedError", 1],
      ["refusal", 1],
      ["canonicalLimit", 1],
      ["expectedKind", 1],
      ["arity", 1],
    ]);
    const bare = (e: ts.Expression): ts.Expression => (ts.isAsExpression(e) || ts.isParenthesizedExpression(e) || ts.isTypeAssertionExpression(e) || ts.isNonNullExpression(e) || ts.isSatisfiesExpression(e) ? bare(e.expression) : e);
    const text = (e: ts.Expression): boolean => ts.isStringLiteral(e) || ts.isTemplateExpression(e) || ts.isNoSubstitutionTemplateLiteral(e) || ts.isBinaryExpression(e);
    const textual = (f: string): readonly string[] => {
      // a constructor imported under another name (`limit as limitError`) is found by the name it was imported as
      const local = new Map<string, string>();
      nodes(f, (n) => {
        if (ts.isImportSpecifier(n) && n.propertyName !== undefined && ts.isIdentifier(n.propertyName)) local.set(n.name.text, n.propertyName.text);
        return false;
      });
      return nodes(f, (n) => {
        if (!ts.isCallExpression(n) || !ts.isIdentifier(n.expression)) return false;
        const at = reasonAt.get(local.get(n.expression.text) ?? n.expression.text);
        const arg = at === undefined ? undefined : n.arguments[at];
        return arg !== undefined && text(bare(arg));
      });
    };
    expect(FILES.flatMap(textual)).toEqual([]);
  });

  it("declares every reason without a free-text field", () => {
    const declared = nodes("error.ts", (n) => ts.isTypeAliasDeclaration(n) && REASON_TYPES.includes(n.name.text));
    expect(declared).toHaveLength(REASON_TYPES.length);
    const inReason = (n: ts.Node): boolean => {
      const alias = ts.findAncestor(n, ts.isTypeAliasDeclaration);
      return alias !== undefined && REASON_TYPES.includes(alias.name.text);
    };
    expect(nodes("error.ts", (n) => ts.isPropertySignature(n) && n.type?.kind === ts.SyntaxKind.StringKeyword && inReason(n))).toEqual([]);
  });

  it("builds no core TypeMismatch itself, and gives core's constructors no text for a reason", () => {
    // core's `TypeMismatch` carries a typed reason (a schema reason), built by core's constructors alone: no literal
    // `{ kind: "TypeMismatch", ... }` anywhere, cast or not
    const producer = (n: ts.Node): boolean =>
      ts.isObjectLiteralExpression(n) && n.properties.some((p) => ts.isPropertyAssignment(p) && nameOf(p.name) === "kind" && ts.isStringLiteralLike(p.initializer) && p.initializer.text === "TypeMismatch");
    expect(everywhere(producer)).toEqual([]);
    // `typeMismatch(reason)` takes a schema reason: never text, a template or a concatenation
    const bare = (e: ts.Expression): ts.Expression => (ts.isAsExpression(e) || ts.isParenthesizedExpression(e) || ts.isTypeAssertionExpression(e) || ts.isNonNullExpression(e) || ts.isSatisfiesExpression(e) ? bare(e.expression) : e);
    const textual = (n: ts.Node): boolean => {
      if (!ts.isCallExpression(n) || !ts.isIdentifier(n.expression) || n.expression.text !== "typeMismatch") return false;
      const arg = n.arguments[0];
      return arg !== undefined && (ts.isStringLiteralLike(bare(arg)) || ts.isTemplateExpression(bare(arg)) || ts.isBinaryExpression(bare(arg)));
    };
    expect(everywhere(textual)).toEqual([]);
  });
});

const NO_DATA: Value = expectOk(parseValue("{}"), "data");

const VECTORS = loadVectors("jlvm_v4.json", models.jlvmVectors.JlvmVectors);

/** The error the shared vector `name` fails with, run as the conformance suite runs it. */
function vector(name: string): JlvmError {
  const c = VECTORS.cases.find((x) => x.name === name);
  if (c === undefined) return expect.unreachable(`no vector ${name}`);
  const env: [string, Value][] = [...(c.built ?? new Map<string, models.jlvmVectors.BuiltValue>())].map(([k, b]) => [k, built(b)]);
  const bindings = expectOk(Bindings.of(env), "the host bindings");
  const p = expectOk(parse(c.program), name);
  const o = expectOk(evaluate(p, expectOk(parseValue(c.data), "data"), { env: bindings, gasLimit: c.gasLimit ?? VECTORS.gasLimit }), "evaluates");
  return expectErr(o.result, name);
}

/** The error evaluating `text` fails with, at the default gas limit. */
function failure(text: string, gasLimit?: number | bigint): JlvmError {
  const p = expectOk(parse(text), text);
  const o = expectOk(evaluate(p, NO_DATA, gasLimit === undefined ? {} : { gasLimit }), "evaluates");
  return expectErr(o.result, text);
}

describe("each failure carries its typed reason and retained cause, and its wire form is the schema's", () => {
  /** `e`'s wire form, which the generated codec encodes: the schema's type, nothing TypeScript keeps beside it. */
  function wire(e: JlvmError): JlvmWireError {
    const w = toWire(e);
    if (w === NOT_A_JLVM_ERROR) throw new Error(`a ${e.kind} error with no wire view`);
    expectOk(models.jlvmErrors.JlvmError.encode(w), "the wire form encodes");
    return w;
  }

  /** The JLVM error parsing `text` fails with: never a `TypeMismatch`, as the text is a string. */
  function refusal(text: string): JlvmError {
    const e = expectErr(parse(text), text);
    return e.kind === "TypeMismatch" ? expect.unreachable(`${text} is a string`) : e;
  }

  it("a parse failure: the path's refusal, previewed", () => {
    const e = refusal('{"var": "a..b"}');
    const reason = { kind: "VarPath", refusal: { kind: "EmptyPathSegment", path: Preview.of("a..b") } } as const;
    expect(e).toStrictEqual({ kind: "Malformed", reason });
    expect(wire(e)).toStrictEqual({ kind: "Malformed", reason });
    expect(messageOf(e)).toBe('empty segment in var path "a..b" (UTF-8 length 4)');
    expect(expectErr(parse('{"var": "$.a"}'), "an empty name")).toStrictEqual({ kind: "Malformed", reason: { kind: "VarPath", refusal: { kind: "EmptyBindingName", path: Preview.of("$.a") } } });
  });

  it("an unknown operation, and a removed one, by name", () => {
    expect(expectErr(parse('{"nope": 1}'), "unknown")).toStrictEqual({ kind: "Malformed", reason: { kind: "UnknownOperation", name: Preview.of("nope") } });
    expect(expectErr(parse('{"noop": 1}'), "removed")).toStrictEqual({ kind: "Malformed", reason: { kind: "RemovedOperation", op: "noop" } });
    expect(expectErr(parse('["noop", 1]'), "an array call")).toStrictEqual({ kind: "Malformed", reason: { kind: "ArrayCall", call: { kind: "Removed", op: "noop" } } });
    const call = refusal('["+", 1, 2]');
    expect(call).toStrictEqual({ kind: "Malformed", reason: { kind: "ArrayCall", call: { kind: "Operation", op: "+", name: Preview.of("+") } } });
    expect(messageOf(call)).toBe('an array may not start with "+", which reads as a call: write the call as {"+": [...]}; quote data as {"literal": [...]}, or start it with {"literal": "+"}');
  });

  it("text that is not canonical JSON is core's refusal; one nested too deep is Limit, by the bound", () => {
    const duplicate = expectErr(parse('{"a": 1, "a": 2}'), "a repeated key");
    expect(duplicate).toStrictEqual({ kind: "Malformed", reason: { kind: "Canonical", cause: expectErr(json.parse('{"a": 1, "a": 2}'), "core's refusal") } });
    const deep = "[".repeat(257) + "]".repeat(257);
    expect(expectErr(parse(deep), "too deep")).toStrictEqual({ kind: "Limit", reason: { kind: "CanonicalDepth", max: 256 } });
    expect(expectErr(parseValue(deep), "data too deep")).toStrictEqual({ kind: "Malformed", reason: { kind: "Canonical", cause: expectErr(json.parse(deep), "core's refusal") } });
  });

  it("a form's argument count", () => {
    expect(failure('{"reduce": [[1]]}')).toStrictEqual({ kind: "Malformed", reason: { kind: "FormArguments", op: "reduce", expected: { kind: "Between", min: 2, max: 3 }, actual: 1 } });
  });

  it("an operand's kind: the kinds expected, in the reference's order, what was given, and which argument", () => {
    const number = failure('{"+": [1, "a"]}');
    expect(number).toStrictEqual({ kind: "Type", op: "+", reason: { kind: "Expected", expected: ["int", "rational"], actual: "text", role: { kind: "Argument" } } });
    expect(messageOf(number)).toBe("expected an integer or a rational, got a string");
    expect(failure('{"sha256": [1]}')).toStrictEqual({ kind: "Type", op: "sha256", reason: { kind: "Expected", expected: ["bytes", "text"], actual: "int", role: { kind: "Argument" } } });
    expect(failure('{"<": [1, "a"]}')).toStrictEqual({ kind: "Type", op: "<", reason: { kind: "Ordering", left: "int", right: "text" } });
  });

  it("a computed path: its kind (Path), a segment's (Segment), and a spread's argument (Spread)", () => {
    expect(failure('{"var": {"literal": true}}')).toStrictEqual({ kind: "Type", op: "var", reason: { kind: "Expected", expected: ["text", "array"], actual: "bool", role: { kind: "Path" } } });
    expect(failure('{"var": [[true]]}')).toStrictEqual({ kind: "Type", op: "var", reason: { kind: "Expected", expected: ["text", "int"], actual: "bool", role: { kind: "Segment" } } });
    expect(failure('{"var": [[18446744073709551616]]}')).toStrictEqual({ kind: "Domain", op: "var", reason: { kind: "PathSegmentWidth" } });
    expect(failure('{"+": {"literal": {"a": 1}}}')).toStrictEqual({ kind: "Malformed", reason: { kind: "SpreadKind", op: "+", actual: "map" } });
    expect(failure('{"+": {"var": "x"}}')).toStrictEqual({ kind: "Type", op: "+", reason: { kind: "Expected", expected: ["array"], actual: "null", role: { kind: "Spread" } } });
  });

  it("an operation's argument count", () => {
    const e = failure('{"substr": ["a"]}');
    expect(e).toStrictEqual({ kind: "Arity", op: "substr", expected: { kind: "Between", min: 2, max: 3 }, actual: 1 });
    expect(wire(e)).toStrictEqual(e);
    expect(messageOf(e)).toBe("takes 2 to 3 arguments, got 1");
  });

  it("arithmetic and domain refusals", () => {
    expect(failure('{"/": [1, 0]}')).toStrictEqual({ kind: "Arithmetic", op: "/", reason: { kind: "DivisionByZero" } });
    expect(failure('{"int_to_bytes": [256, 1]}')).toStrictEqual({ kind: "Domain", op: "int_to_bytes", reason: { kind: "IntegerDoesNotFit", width: 1 } });
  });

  it("a computed path that does not parse is Domain, with the path's refusal", () => {
    const e = failure('{"var": {"cat": ["a.", ".b"]}}');
    const reason = { kind: "ComputedPath", refusal: { kind: "EmptyPathSegment", path: Preview.of("a..b") } } as const;
    expect(e).toStrictEqual({ kind: "Domain", op: "var", reason });
    expect(wire(e)).toStrictEqual({ kind: "Domain", op: "var", reason });
    expect(messageOf(e)).toBe('empty segment in var path "a..b" (UTF-8 length 4)');
  });

  it("a refusal keeps core's own, which the wire form never carries: a decimal that does not terminate, a negative magnitude", () => {
    // each expected cause is core's refusal of the same value, so the whole payload is compared, not only its tag
    const third = RationalValue.of(1n, 3n) ?? expect.unreachable("1/3 is a rational");
    const nonTerminating = expectErr(json.decimal(third), "1/3 has no decimal");
    const decimal = failure('{"cat": [{"/": [1, 3]}]}');
    expect(decimal).toStrictEqual({ kind: "Arithmetic", op: "cat", reason: { kind: "NonTerminatingDecimal", negative: false, numeratorBits: 1, denominatorBits: 2, cause: nonTerminating } });
    expect(wire(decimal)).toStrictEqual({ kind: "Arithmetic", op: "cat", reason: { kind: "NonTerminatingDecimal", negative: false, numeratorBits: 1, denominatorBits: 2 } });
    const negative = expectErr(cbor.magnitudeBytes(-1n), "-1 has no magnitude");
    const magnitude = failure('{"int_to_bytes": [-1]}');
    expect(magnitude).toStrictEqual({ kind: "Domain", op: "int_to_bytes", reason: { kind: "NegativeInteger", cause: negative } });
    expect(wire(magnitude)).toStrictEqual({ kind: "Domain", op: "int_to_bytes", reason: { kind: "NegativeInteger" } });
  });

  it("claims over the proof weight are the structure's TooLarge, about the argument", () => {
    const limit = Number(MAX_PROOF_WEIGHT);
    const merkle = vector("dilf4s proof weight: merkle_verify, a leaf one over the cap: Crypto");
    const merkleCause = { kind: "Merkle", error: { kind: "TooLarge", limit } } as const;
    expect(merkle).toStrictEqual({ kind: "Crypto", op: "merkle_verify", reason: { kind: "Refused", role: { kind: "Argument" } }, cause: merkleCause });
    expect(wire(merkle)).toStrictEqual(merkle);
    const trie = vector("dilf4s proof weight: trie_verify, a claimed value one over the cap: Crypto");
    expect(trie).toStrictEqual({ kind: "Crypto", op: "trie_verify", reason: { kind: "Refused", role: { kind: "Argument" } }, cause: { kind: "Trie", error: { kind: "TooLarge", limit } } });
  });

  it("pmt_verify's depth refusals are PoseidonMerkle's, about the depth, then about the siblings", () => {
    const depth = vector("dilf4s pmt_verify: depth binding: a 2^100 depth");
    const outside = { kind: "PoseidonMerkle", error: { kind: "Depth", negative: false, depthBits: 101 } } as const;
    expect(depth).toStrictEqual({ kind: "Crypto", op: "pmt_verify", reason: { kind: "Refused", role: { kind: "Depth" } }, cause: outside });
    const longer = vector("dilf4s pmt_verify: depth binding: a path longer than the depth");
    const mismatch = { kind: "PoseidonMerkle", error: { kind: "DepthMismatch", expected: 1, actual: 2n } } as const;
    expect(longer).toStrictEqual({ kind: "Crypto", op: "pmt_verify", reason: { kind: "Refused", role: { kind: "Siblings" } }, cause: mismatch });
  });

  it("pmt_verify refuses the index against the depth (Position, about the index) before any sibling is read", () => {
    for (const [name, negative, positionBits] of [
      ["an index of 4 at depth 2, before a sibling not below r", false, 3],
      ["an index of -1 at depth 2, before a sibling that is not a field element", true, 1],
    ] as const) {
      const e = vector(`dilf4s pmt_verify: depth binding: ${name}`);
      const cause = { kind: "PoseidonMerkle", error: { kind: "Position", negative, positionBits, depth: 2 } } as const;
      expect(e).toStrictEqual({ kind: "Crypto", op: "pmt_verify", reason: { kind: "Refused", role: { kind: "Index" } }, cause });
    }
    // within [0, 2^depth) the index passes, and the sibling is refused by its own fault
    const sibling = vector("dilf4s pmt_verify: depth binding: a sibling not below r");
    const nonCanonical = { kind: "Poseidon", error: { kind: "NonCanonical", negative: false, bits: 254 } } as const;
    expect(sibling).toStrictEqual({ kind: "Crypto", op: "pmt_verify", reason: { kind: "Refused", role: { kind: "Sibling", index: 0 } }, cause: nonCanonical });
  });

  it("map's running result bound is the result's ValueWeight, at map", () => {
    const e = vector("dilf4s map: the body past the result bound is Limit, and no later body runs");
    expect(e).toStrictEqual({ kind: "Limit", reason: { kind: "ValueWeight", construct: { kind: "Operation", op: "map" }, max: Number(MAX_RESULT_WEIGHT) } });
  });

  it("a gas limit out of range: the exact limit given natively, by its exact bit length on the wire", () => {
    const negative = failure("1", -1);
    expect(negative).toStrictEqual({ kind: "Limit", reason: { kind: "NegativeGas", requested: -1n } });
    expect(wire(negative)).toStrictEqual({ kind: "Limit", reason: { kind: "NegativeGas" } });
    expect(failure("1", -(2n ** 70n))).toStrictEqual({ kind: "Limit", reason: { kind: "NegativeGas", requested: -(2n ** 70n) } });
    const over = failure("1", 2 ** 60);
    expect(over).toStrictEqual({ kind: "Limit", reason: { kind: "GasRange", requested: 2n ** 60n, max: MAX_GAS_LIMIT } });
    expect(wire(over)).toStrictEqual({ kind: "Limit", reason: { kind: "GasRange", bits: 61, max: MAX_GAS_LIMIT } });
    // a bigint is never rounded: one below a power of two keeps that power's bits, where its nearest number has one more
    for (const [given, bits] of [[2n ** 53n, 54], [2n ** 54n - 1n, 54], [2n ** 63n - 1n, 63], [2n ** 64n, 65], [2n ** 200n - 1n, 200]] as const) {
      const e = failure("1", given);
      expect(e, `${given.toString()}: natively`).toStrictEqual({ kind: "Limit", reason: { kind: "GasRange", requested: given, max: MAX_GAS_LIMIT } });
      expect(wire(e), `${given.toString()}: on the wire`).toStrictEqual({ kind: "Limit", reason: { kind: "GasRange", bits, max: MAX_GAS_LIMIT } });
    }
    // a number is the integer it holds: 2^54 - 1 is no number, and the nearest, 2^54, has 55 bits
    expect(wire(failure("1", Number(2n ** 54n - 1n)))).toStrictEqual({ kind: "Limit", reason: { kind: "GasRange", bits: 55, max: MAX_GAS_LIMIT } });
  });

  it("running out of gas: the gas needed natively, only the limit on the wire", () => {
    const e = failure('{"+": [1, 2]}', 1);
    expect(e.kind === "OutOfGas" ? e.available : undefined).toBe(1);
    expect(e.kind === "OutOfGas" && e.required > 1).toBe(true);
    expect(wire(e)).toStrictEqual({ kind: "OutOfGas", available: 1 });
  });

  it("a Crypto check of the operation's own has no normative cause", () => {
    const e = failure('{"bn254_pairing": [[["0x00"]]]}');
    expect(e).toStrictEqual({ kind: "Crypto", op: "bn254_pairing", reason: { kind: "PairWidth", index: 0, actual: 1 } });
    expect("cause" in e).toBe(false);
    expect(wire(e)).toStrictEqual(e);
    expect(messageOf(e)).toBe("pair[0]: expected [g1, g2], got 1 elements");
  });

  it("a family's refusal is the normative cause, and the reason says which argument it was about", () => {
    const e = failure('{"merkle_verify": [{"object": {"root": "0x00", "size": 1}}, 1, "0x"]}');
    const cause = { kind: "Hash", error: { kind: "InvalidLength", algorithm: "SHA-256", expected: 32, actual: 1n } } as const;
    expect(e).toStrictEqual({ kind: "Crypto", op: "merkle_verify", reason: { kind: "Refused", role: { kind: "HeadRoot", head: "head" } }, cause });
    expect(wire(e)).toStrictEqual(e);
  });

  it("sigma_verify checks the proof's and the message's kinds before it decodes the proposition (#298)", () => {
    const bad = '{"type": "xor", "children": []}';
    const notBytes = (actual: ValueKind): JlvmError => ({ kind: "Type", op: "sigma_verify", reason: { kind: "Expected", expected: ["bytes"], actual, role: { kind: "Argument" } } });
    expect(failure(`{"sigma_verify": [${bad}, 1, "0x00"]}`)).toStrictEqual(notBytes("int"));
    expect(failure(`{"sigma_verify": [${bad}, "0x00", "m"]}`)).toStrictEqual(notBytes("text"));
    expect(failure(`{"sigma_verify": [${bad}, null, true]}`)).toStrictEqual(notBytes("null"));
    const refused: JlvmError = {
      kind: "Crypto",
      op: "sigma_verify",
      reason: { kind: "Refused", role: { kind: "Argument" } },
      cause: { kind: "Sigma", error: { kind: "InvalidProposition", reason: { kind: "UnknownType" } } },
    };
    const e = failure(`{"sigma_verify": [${bad}, "0x00", "0x00"]}`);
    expect(e).toStrictEqual(refused);
    expect(wire(e)).toStrictEqual(e);
  });

  it("< and <= of three and int_to_bytes refuse in argument order before their work (#298)", () => {
    // both pairs' kinds and widths before either comparison; the integer's kind and sign, the width's kind and range,
    // then the fit from the bit length, before the integer is converted
    const ordering = (op: JlvmOp, left: ValueKind, right: ValueKind): JlvmError => ({ kind: "Type", op, reason: { kind: "Ordering", left, right } });
    const tooWide = (op: JlvmOp): JlvmError => ({ kind: "Limit", reason: { kind: "NumberBits", op, max: 4096 } });
    expect(failure('{"<": ["a", 1, {}]}')).toStrictEqual(ordering("<", "text", "int"));
    expect(failure('{"<": [8e9999, 1, "a"]}')).toStrictEqual(tooWide("<"));
    expect(failure('{"<": [1, 2, "a"]}')).toStrictEqual(ordering("<", "int", "text"));
    expect(failure('{"<=": [1, 2, 8e9999]}')).toStrictEqual(tooWide("<="));
    expect(failure('{"<=": ["b", "a", 1]}')).toStrictEqual(ordering("<=", "text", "int"));
    const domain = (reason: DomainReason): JlvmError => ({ kind: "Domain", op: "int_to_bytes", reason });
    const negative = expectErr(cbor.magnitudeBytes(-1n), "-1 has no magnitude");
    expect(failure('{"int_to_bytes": [-1, "w"]}')).toStrictEqual(domain({ kind: "NegativeInteger", cause: negative }));
    const notInt: JlvmError = { kind: "Type", op: "int_to_bytes", reason: { kind: "Expected", expected: ["int"], actual: "text", role: { kind: "Argument" } } };
    expect(failure('{"int_to_bytes": [256, "w"]}')).toStrictEqual(notInt);
    expect(failure('{"int_to_bytes": [8e9999, 2000]}')).toStrictEqual(tooWide("int_to_bytes"));
    expect(failure('{"int_to_bytes": [256, 2000]}')).toStrictEqual(domain({ kind: "IntegerWidth", max: 1024 }));
    expect(failure('{"int_to_bytes": [256, 1]}')).toStrictEqual(domain({ kind: "IntegerDoesNotFit", width: 1 }));
    expect(failure('{"int_to_bytes": [65536, 2]}')).toStrictEqual(domain({ kind: "IntegerDoesNotFit", width: 2 }));
    const bytesOf = (text: string): number[] => {
      const v = expectOk(expectOk(evaluate(expectOk(parse(text), text), NO_DATA, {}), "evaluates").result, text);
      return v.kind === "bytes" ? [...v.bytes] : expect.unreachable(`${text}: not bytes`);
    };
    expect(bytesOf('{"int_to_bytes": [0, 0]}')).toStrictEqual([]);
    expect(bytesOf('{"int_to_bytes": [0, 2]}')).toStrictEqual([0, 0]);
    expect(bytesOf('{"int_to_bytes": [255, 1]}')).toStrictEqual([0xff]);
    expect(bytesOf('{"int_to_bytes": [65535, 3]}')).toStrictEqual([0, 0xff, 0xff]);
  });

  it("a tree head's shape and size are Crypto with no cause, naming the head", () => {
    expect(failure('{"merkle_verify": [1, 1, "0x"]}')).toStrictEqual({ kind: "Crypto", op: "merkle_verify", reason: { kind: "TreeHead", head: "head" } });
    const root = "0x" + "00".repeat(32);
    expect(failure(`{"merkle_verify": [{"object": {"root": "${root}", "size": -1}}, 1, "0x"]}`)).toStrictEqual({ kind: "Crypto", op: "merkle_verify", reason: { kind: "TreeSize", head: "head" } });
  });

  it("ecrecover's NoRecoveredKey keeps what noble threw for an r that is no x-coordinate, and nothing otherwise", () => {
    const digest = "0x" + "00".repeat(32);
    // x = 5 is no secp256k1 x-coordinate (5^3 + 7 is no square); s = 1; v = 27
    const signature = (r: string): string => `0x${r}${"00".repeat(31)}011b`;
    const notX = failure(`{"ecrecover": ["${digest}", "${signature("00".repeat(31) + "05")}"]}`);
    expect(notX).toStrictEqual({ kind: "Crypto", op: "ecrecover", reason: { kind: "NoRecoveredKey" } });
    expect(thrownCause(notX)?.call, "the decoder's tag").toBe("secp256k1PointFromBytes");
    expect(thrownCause(notX)?.thrown, "what it threw").toBeInstanceOf(Error);
    const zeroR = failure(`{"ecrecover": ["${digest}", "${signature("00".repeat(32))}"]}`);
    expect(zeroR).toStrictEqual({ kind: "Crypto", op: "ecrecover", reason: { kind: "NoRecoveredKey" } });
    expect(thrownCause(zeroR), "r = 0: no throw led to it").toBeUndefined();
  });

  it("a trie key mode the trie refuses is Domain, with the trie's own reason", () => {
    const root = "0x" + "00".repeat(32);
    const fixed = failure(`{"trie_verify": [{"object": {"fixed": 0}}, "${root}", "0x00", 1, []]}`);
    expect(fixed).toStrictEqual({ kind: "Domain", op: "trie_verify", reason: { kind: "TrieMode", reason: { kind: "FixedWidth", maximum: 1024 } } });
    const variable = failure(`{"trie_verify": [{"object": {"variable": 65536}}, "${root}", "0x00", 1, []]}`);
    expect(variable).toStrictEqual({ kind: "Domain", op: "trie_verify", reason: { kind: "TrieMode", reason: { kind: "VariableWidth", maximum: 65535 } } });
    expect(failure(`{"trie_verify": [{"object": {"fixed": 1, "variable": 1}}, "${root}", "0x00", 1, []]}`)).toStrictEqual({ kind: "Domain", op: "trie_verify", reason: { kind: "TrieModeShape" } });
    expect(failure(`{"trie_verify": [1, "${root}", "0x00", 1, []]}`)).toStrictEqual({ kind: "Type", op: "trie_verify", reason: { kind: "Expected", expected: ["map"], actual: "int", role: { kind: "Mode" } } });
  });

  it("a program's identity needs no fallible tag: the tag is a domain tag, and the identity its tagged hash", () => {
    const tag = expectOk(DomainTag.of(PROGRAM_TAG), "the program tag is a domain tag");
    const p = expectOk(parse('{"+": [1, 2]}'), "a program");
    expect(hex(expectOk(p.id(), "an identity"))).toBe(hex(expectOk(taggedHash("SHA-256", tag, expectOk(p.encode(), "encodes")), "the tagged hash")));
    expect(hex(expectOk(p.id("SHA3-256"), "an identity"))).toBe(hex(expectOk(taggedHash("SHA3-256", tag, expectOk(p.encode(), "encodes")), "the tagged hash")));
  });
});

describe("toWire and messageOf are total: what is not a JLVM error is NOT_A_JLVM_ERROR, never a throw", () => {
  const revoked = Proxy.revocable({ kind: "Limit", reason: { kind: "NegativeGas", requested: -1n } }, {});
  revoked.revoke();
  const selfRevoking = Proxy.revocable(
    { kind: "Type", op: "+", reason: { kind: "Operand", position: 0, expected: "int", actual: "text" } },
    {
      get: (t, k, r) => {
        if (k === "op") selfRevoking.revoke();
        return Reflect.get(t, k, r) as unknown;
      },
    },
  );
  // toWire, messageOf or both threw a TypeError on each before (a field of `undefined`, or a revoked Proxy, read)
  const threwBefore: readonly (readonly [string, unknown])[] = [
    ["undefined", undefined],
    ["null", null],
    ["a revoked Proxy", revoked.proxy],
    ["a Proxy revoked as it is read", selfRevoking.proxy],
    ["a Malformed error with no reason", { kind: "Malformed" }],
    ["a Malformed error whose Decode reason has no cause", { kind: "Malformed", reason: { kind: "Decode" } }],
    ["an Arithmetic error with no reason", { kind: "Arithmetic", op: "+" }],
    ["a Domain error with no reason", { kind: "Domain", op: "+" }],
    ["a Crypto error with no reason", { kind: "Crypto", op: "sha256" }],
    ["an Unavailable reason with no fault", { kind: "Crypto", op: "sha256", reason: { kind: "Unavailable" } }],
    ["a cause where the reason is not Refused", { kind: "Crypto", op: "sha256", reason: { kind: "NoRecoveredKey" }, cause: { kind: "Hash", error: { kind: "InvalidLength" } } }],
    ["a Limit error with no reason", { kind: "Limit" }],
    ["a GasRange reason with no limit", { kind: "Limit", reason: { kind: "GasRange", max: MAX_GAS_LIMIT } }],
    ["an OutOfGas error with no gas needed", { kind: "OutOfGas", available: 5 }],
    // no caller code runs: a read of a field the object lacks asks its prototype, which the engine throws for
    ["an object whose prototype is a revoked Proxy", Object.create(revoked.proxy) as unknown],
    ["a reason whose prototype's prototype is a revoked Proxy", { kind: "Limit", reason: Object.create(Object.create(revoked.proxy) as object) as unknown }],
  ];
  // each gave `undefined`, or a wire view outside jlvm-errors.cddl, before
  const outsideBefore: readonly (readonly [string, unknown])[] = [
    ["a number", 5],
    ["a kind alone", "Type"],
    ["an empty object", {}],
    ["an unknown kind", { kind: "Nope" }],
    ["a kind every object inherits", { kind: "toString" }],
    ["a fault of a kind every object inherits", { kind: "Crypto", op: "sha256", reason: { kind: "Unavailable", fault: { kind: "constructor" } } }],
    ["a site that is none", { kind: "Type", op: "getKey", reason: { kind: "Operand", position: 0, expected: "int", actual: "text" } }],
    ["a count past its bound", { kind: "Arity", op: "abs", expected: { kind: "Exactly", count: 1 }, actual: 2 ** 53 }],
    ["a Refused reason with no cause", { kind: "Crypto", op: "pmt_verify", reason: { kind: "Refused" } }],
    ["a negative gas limit that is not negative", { kind: "Limit", reason: { kind: "NegativeGas", requested: 1n } }],
    ["a gas limit within the bound said to be past it", { kind: "Limit", reason: { kind: "GasRange", requested: 1n, max: MAX_GAS_LIMIT } }],
    ["a gas limit past a bound the evaluator does not have", { kind: "Limit", reason: { kind: "GasRange", requested: 2n, max: 1 } }],
    ["gas needed past the meter's saturation", { kind: "OutOfGas", required: 2 ** 53 + 2, available: 5 }],
    ["gas needed that is no more than the gas there is", { kind: "OutOfGas", required: 5, available: 5 }],
  ];

  it.each([...threwBefore, ...outsideBefore])("%s", (_, x) => {
    expect(toWire(x as JlvmError), "its wire view").toBe(NOT_A_JLVM_ERROR);
    expect(messageOf(x as JlvmError), "its message").toBe(NOT_A_JLVM_ERROR);
  });

  it("reads an evaluation the meter stopped at its saturation, 2^53, as the error it is", () => {
    const node = expectOk(compile(expectOk(parse("1"), "parses")), "compiles");
    const saturated = run({ ...SCHEDULE_V3, literal: GAS_CAP }, node, NO_DATA, undefined, DEFAULT_GAS_LIMIT, 0).result;
    expect(saturated).toStrictEqual({ ok: false, error: { kind: "OutOfGas", required: GAS_CAP, available: DEFAULT_GAS_LIMIT } });
    const e = expectErr(saturated, "out of gas");
    expect(toWire(e)).toStrictEqual({ kind: "OutOfGas", available: DEFAULT_GAS_LIMIT });
    expect(messageOf(e)).toBe("out of gas: 9007199254740992 required, 16777216 available");
  });

  it("reads what a caller built into a snapshot: the wire's fields, nothing beside them, and the message of what was read", () => {
    const e = { kind: "Limit", reason: { kind: "GasRange", requested: 2n ** 60n, max: MAX_GAS_LIMIT, extra: 1 }, extra: 2 };
    expect(toWire(e as JlvmError)).toStrictEqual({ kind: "Limit", reason: { kind: "GasRange", bits: 61, max: MAX_GAS_LIMIT } });
    expect(messageOf(e as JlvmError)).toBe(messageOf(failure("1", 2n ** 60n)));
    // a getter runs once per field, and an exception it raises is the caller's own, never caught
    const reads: PropertyKey[] = [];
    const counting = new Proxy({ kind: "OutOfGas", required: 7, available: 5 }, { get: (t, k, r) => (reads.push(k), Reflect.get(t, k, r) as unknown) });
    expect(toWire(counting as JlvmError)).toStrictEqual({ kind: "OutOfGas", available: 5 });
    expect(reads).toEqual(["kind", "required", "available"]);
    // the kind first, then the site, then the rest: each field once, a reason's kind included, which the codec is given
    const read: PropertyKey[] = [];
    const watched = <T extends object>(o: T, name: string): T => new Proxy(o, { get: (t, k, r) => (read.push(`${name}.${String(k)}`), Reflect.get(t, k, r) as unknown) });
    const arity = watched({ kind: "Arity", op: "abs", expected: watched({ kind: "Exactly", count: 1 }, "expected"), actual: 2 }, "e");
    expect(toWire(arity as JlvmError)).toStrictEqual({ kind: "Arity", op: "abs", expected: { kind: "Exactly", count: 1 }, actual: 2 });
    expect(read).toEqual(["e.kind", "e.op", "e.expected", "e.actual", "expected.kind", "expected.count"]);
    read.length = 0;
    const limit = watched({ kind: "Limit", reason: watched({ kind: "ProgramSize", max: 5 }, "reason") }, "e");
    expect(toWire(limit as JlvmError)).toStrictEqual({ kind: "Limit", reason: { kind: "ProgramSize", max: 5 } });
    expect(read).toEqual(["e.kind", "e.reason", "reason.kind", "reason.max"]);
    read.length = 0;
    const crypto = watched({ kind: "Crypto", op: "sha256", reason: watched({ kind: "NoRecoveredKey" }, "reason") }, "e");
    expect(toWire(crypto as JlvmError)).toStrictEqual({ kind: "Crypto", op: "sha256", reason: { kind: "NoRecoveredKey" } });
    expect(read).toEqual(["e.kind", "e.op", "e.reason", "reason.kind", "e.cause"]);
    // a site that is none ends the reading: what comes after it is never read
    const unreadReason = Object.defineProperty({ kind: "Crypto", op: "getKey" }, "reason", {
      get: () => {
        throw new RangeError("read past an invalid site");
      },
    });
    expect(toWire(unreadReason as JlvmError)).toBe(NOT_A_JLVM_ERROR);
    const raising = Object.defineProperty({ kind: "Limit" }, "reason", {
      get: () => {
        throw new RangeError("the caller's own");
      },
    });
    expect(() => toWire(raising as JlvmError)).toThrow(RangeError);
  });

  it("reads a reason as the caller's object is read: a getter's receiver is the object itself, and a revocation within a read is no throw", () => {
    class ProgramSize {
      readonly kind = "ProgramSize";
      readonly #max: number;
      constructor(max: number) {
        this.#max = max;
      }
      get max(): number {
        return this.#max;
      }
    }
    const plain = { kind: "Limit", reason: { kind: "ProgramSize", max: 5 } } as const;
    expect(messageOf(plain), "the message of the plain error").toBe("the program is larger than 5");
    const privately = { kind: "Limit", reason: new ProgramSize(5) };
    expect(toWire(privately as JlvmError), "a getter reading its own private field").toStrictEqual(plain);
    expect(messageOf(privately as JlvmError)).toBe(messageOf(plain));
    // a reason whose trap revokes it as it gives its last field: read whole, and nothing read of it after
    const revokingAtMax = (): object => {
      const r = Proxy.revocable({ kind: "ProgramSize", max: 5 }, {
        get: (t, k) => {
          const v: unknown = Reflect.get(t, k);
          if (k === "max") r.revoke();
          return v;
        },
      });
      return r.proxy;
    };
    expect(toWire({ kind: "Limit", reason: revokingAtMax() } as JlvmError), "revoked as it gives max").toStrictEqual(plain);
    expect(messageOf({ kind: "Limit", reason: revokingAtMax() } as JlvmError)).toBe(messageOf(plain));
    // revoked before a field the codec still reads: refused, never thrown
    const revokingAtKind = Proxy.revocable({ kind: "ProgramSize", max: 5 }, {
      get: (t, k) => {
        const v: unknown = Reflect.get(t, k);
        if (k === "kind") revokingAtKind.revoke();
        return v;
      },
    });
    expect(toWire({ kind: "Limit", reason: revokingAtKind.proxy } as JlvmError), "revoked before max is read").toBe(NOT_A_JLVM_ERROR);
  });

  it("reads a key mode's cause by its one discriminant, read once, through the one codec it chooses", () => {
    const read: PropertyKey[] = [];
    const watched = <T extends object>(o: T, name: string): T => new Proxy(o, { get: (t, k, r) => (read.push(`${name}.${String(k)}`), Reflect.get(t, k, r) as unknown) });
    const typeMismatch = { kind: "TypeMismatch", reason: { kind: "ScaleBound", actual: 3, maximum: 2 } } as const;
    const keyMode = (cause: object): JlvmError => ({ kind: "Crypto", op: "sha256", reason: { kind: "Unavailable", fault: { kind: "KeyMode", cause } } }) as unknown as JlvmError;
    const wire = toWire(keyMode(typeMismatch));
    expect(wire, "a TypeMismatch cause, read").not.toBe(NOT_A_JLVM_ERROR);
    expect(toWire(keyMode(watched({ ...typeMismatch }, "cause"))), "the same through a watched cause").toStrictEqual(wire);
    expect(read, "each of the cause's fields once").toEqual(["cause.kind", "cause.reason"]);
    read.length = 0;
    const trie = { kind: "TooLarge", limit: 64 } as const;
    const trieWire = toWire(keyMode(trie));
    expect(trieWire, "a trie's refusal, read").not.toBe(NOT_A_JLVM_ERROR);
    expect(toWire(keyMode(watched({ ...trie }, "cause")))).toStrictEqual(trieWire);
    expect(read, "the trie refusal's fields once").toEqual(["cause.kind", "cause.limit"]);
    read.length = 0;
    expect(toWire(keyMode(watched({ kind: "Nope" }, "cause"))), "a kind of neither").toBe(NOT_A_JLVM_ERROR);
    expect(read, "its kind once, and the codec it chose refuses it").toEqual(["cause.kind"]);
  });
});
