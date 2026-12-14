import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { ArrayValue, cbor, type codec, describeFailure, fromHex, json, MapValue, models, type Result, toHex, type TypeMismatch, type Value } from "@kd5ujc/dilf4s-core";
import { compareCodePoints } from "@kd5ujc/dilf4s-core/internal";

import { expect } from "vitest";

import { Bindings, evaluate, Input, NOT_A_JLVM_ERROR, parseValue, toWire, type JlvmError, type Outcome } from "../src/index.js";

type Codec<T> = codec.Codec<T>;

/** The repository root, for the shared vectors and the specification. */
export const repoDir = fileURLToPath(new URL("../../../../../", import.meta.url));

export const readRepoFile = (path: string): string => readFileSync(repoDir + path, "utf8");

/** The value of a success; a failure fails the test with its error. */
export function expectOk<T, E>(r: Result<T, E>, what: string): T {
  if (!r.ok) throw new Error(`${what}: ${JSON.stringify(r.error, (_, x: unknown) => (typeof x === "bigint" ? x.toString() : x))}`, { cause: r.error });
  return r.value;
}

/** The error of a failure; a success fails the test. */
export function expectErr<T, E>(r: Result<T, E>, what: string): E {
  if (r.ok) throw new Error(`${what}: expected a failure`);
  return r.error;
}

/** A vector file parsed with core's JSON parser and decoded into its generated type. */
export function loadVectors<T>(file: string, c: Codec<T>): T {
  const value = expectOk(json.parse(readRepoFile(`shared/vectors/${file}`)), `${file} is canonical JSON`);
  const decoded = c.decode(value);
  if (!decoded.ok) throw new Error(`${file} does not fit its schema: ${describeFailure(decoded.error)}`, { cause: decoded.error });
  return decoded.value;
}

export const bytes = (text: string): Uint8Array => expectOk(fromHex(text), "hex");

/** The lowercase hex of bytes a test holds. */
export const hex = (b: Uint8Array): string => expectOk(toHex(b), "bytes");

/** The canonical value of hex CBOR. */
export const valueOf = (hex: string): Value => expectOk(cbor.decode(bytes(hex)), "canonical CBOR");

/** Every text `"$"` in `template` replaced by `inner`, which is shared, never copied. */
function substitute(template: Value, inner: Value): Value {
  switch (template.kind) {
    case "text":
      return template.value === "$" ? inner : template;
    case "array":
      return expectOk(ArrayValue.of(template.items.map((x) => substitute(x, inner))), "a template array");
    case "map":
      return expectOk(MapValue.of(template.entries().map(([k, x]) => [k, substitute(x, inner)] as const)), "a template map");
    case "null":
    case "bool":
    case "int":
    case "rational":
    case "bytes":
      return template;
  }
}

/**
 * A case's bindings read in the order every harness reads them, code-point order of their names (`jlvm-vectors.cddl`
 * `env`), none after the first refusal, which is the result's. The decoded map holds them in canonical key order, the
 * shorter UTF-8 name first, which is not that order.
 */
export function readBindings(c: models.jlvmVectors.JlvmCase): Result<readonly (readonly [string, Value])[], JlvmError | TypeMismatch> {
  const read: (readonly [string, Value])[] = [];
  for (const [k, t] of [...(c.env ?? [])].sort(([a], [b]) => compareCodePoints(a, b))) {
    const v = parseValue(t);
    if (!v.ok) return v;
    read.push([k, v.value]);
  }
  return { ok: true, value: read };
}

/**
 * A `built-value` binding (`jlvm-vectors.cddl`), built with sharing: from `leaf`, each step in order, so a value far
 * heavier than any text could carry is a few objects, and is never encoded or copied whole.
 */
export function built(b: models.jlvmVectors.BuiltValue): Value {
  let v = valueOf(b.leaf);
  for (const step of b.steps ?? []) {
    if ("copies" in step) {
      const n = Number(step.copies);
      v = expectOk(ArrayValue.of(Array.from({ length: n }, () => v)), "copies");
    } else {
      const t = valueOf(step.template);
      for (let i = 0n; i < step.times; i++) v = substitute(t, v);
    }
  }
  return v;
}

/**
 * An outcome as the harnesses compare it: a value, or the whole error's wire view (`jlvm-errors.cddl`), each as its
 * canonical CBOR in hex, which two values share exactly when they are equal. Encoding either must succeed: a view the
 * codec refuses fails the test, never compares.
 */
export interface Compared {
  readonly kind: "value" | "error";
  readonly cbor: string;
}

const canonicalHex = (v: Value): string => hex(expectOk(cbor.encode(v), "canonical CBOR"));

/** An error's wire view, encoded as a canonical value. */
const wireValue = (e: models.jlvmErrors.JlvmError): Value => expectOk(models.jlvmErrors.JlvmError.encode(e), "an error's wire view encodes");

/** A row's outcome, as compared. */
export const expected = (o: models.jlvmVectors.JlvmOutcome): Compared =>
  "cbor" in o ? { kind: "value", cbor: o.cbor } : { kind: "error", cbor: canonicalHex(wireValue(o.error)) };

/** `e`'s wire view ({@link toWire}): an evaluator's error always has one; one without is thrown on, kept as the cause. */
export function wireView(e: JlvmError): models.jlvmErrors.JlvmError {
  const w = toWire(e);
  if (w === NOT_A_JLVM_ERROR) throw new Error("an evaluator's error has no wire view", { cause: e });
  return w;
}

/** A JLVM error, through its wire view ({@link toWire}), as compared. */
export const refused = (e: JlvmError): Compared => ({ kind: "error", cbor: canonicalHex(wireValue(wireView(e))) });

/** A value, as compared. */
export const valued = (v: Value): Compared => ({ kind: "value", cbor: canonicalHex(v) });

/** An evaluation's outcome, as compared. */
export const compared = (o: Outcome): Compared => (o.result.ok ? valued(o.result.value) : refused(o.result.error));

/** Whether two compared outcomes are the same: the same kind and the same canonical encoding. */
export const same = (a: Compared, b: Compared): boolean => a.kind === b.kind && a.cbor === b.cbor;

/** A compared outcome as text, for a failure's message alone: an error as its wire view's canonical JSON. */
export function shown(c: Compared): string {
  if (c.kind === "value") return `value ${c.cbor}`;
  const v = expectOk(cbor.decode(expectOk(fromHex(c.cbor), "hex")), "the wire view decodes");
  return `error ${expectOk(json.renderWithin(v, json.MAX_RENDER_BYTES), "renders")}`;
}

/** A text input's refusal: a JLVM error, never a TypeMismatch (a vector's text is text). */
export const jlvmError = (e: JlvmError | TypeMismatch): JlvmError => (e.kind === "TypeMismatch" ? expect.unreachable("a vector's text is text") : e);

const failed = (e: JlvmError | TypeMismatch): Outcome => ({ gasUsed: 0, result: { ok: false, error: jlvmError(e) }, warnings: [] });

/** A case's program or data as given: its canonical CBOR where the case gives it, else its text. */
function given(text: string, hex: string | undefined, what: string): Input {
  if (hex === undefined) return expectOk(Input.text(text), what);
  return expectOk(Input.cbor(expectOk(fromHex(hex), `${what}: hex`)), what);
}

/**
 * A `jlvm_v3.json` case run as the reference's `JlvmVectors.run` runs it: the first binding's parse failure, in
 * code-point order of their names (`jlvm-vectors.cddl` `env`), is the outcome, with no gas; else the bindings built
 * with shared parts are added and the program and the data, as given (text, or `programCbor` and `dataCbor`), are
 * evaluated with the case's gas limit, or `defaultLimit` when it has none.
 */
export function run(c: models.jlvmVectors.JlvmCase, defaultLimit: bigint): Outcome {
  const read = readBindings(c);
  if (!read.ok) return failed(read.error);
  const env: (readonly [string, Value])[] = [...read.value];
  for (const [k, b] of c.built ?? []) env.push([k, built(b)]);
  const bindings = expectOk(Bindings.of(env), "the host bindings");
  const program = given(c.program, c.programCbor, `${c.name}: program`);
  const data = given(c.data, c.dataCbor, `${c.name}: data`);
  return expectOk(evaluate(program, data, { env: bindings, gasLimit: c.gasLimit ?? defaultLimit }), "evaluates");
}
