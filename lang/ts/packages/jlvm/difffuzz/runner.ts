/**
 * The TypeScript runner of the JLVM differential fuzzing harness (`tools/difffuzz/README.md`), run with node on the
 * built packages: `node --experimental-strip-types packages/jlvm/difffuzz/runner.ts [cases.jsonl]`. It reads cases as
 * JSON lines, from the file or standard input, and writes one record line per case to standard output, so a driver
 * can stream to it. It is not part of the published package.
 *
 * A case is a `jlvm_v3.json` input case, every text as the hex of its UTF-8: `name`; `program` (surface text) or
 * `form` (a canonical form's CBOR, read by `decode`); `data`; `dataCbor`, the data's canonical encoding given in
 * place of its text; `env`, `[name, text]` pairs; `built`, `[name, built-value]` pairs; `gasLimit`. It runs as the
 * reference's `JlvmVectors.run` runs a vector case: each binding in order, the first that fails the outcome, with no
 * gas. Then the bindings built with shared parts are added, and the program and the data as given (text, or `form`
 * and `dataCbor`) are evaluated with the case's limit (2^24 when absent), so the evaluation reads and charges them
 * (jlvm.md section 7).
 *
 * A record holds what the vectors pin, and what is as normative: `name`; `program`, the canonical CBOR of the program,
 * if it reads, whatever the outcome (its identity, jlvm.md section 1), absent when it is refused; `outcome`, the vectors' `jlvm-outcome` through
 * the generated codec: `{"cbor": hex}`, or `{"error": e}` with `e` the whole error's wire form (`jlvm-errors.cddl`);
 * `gasUsed`; and `warnings`, each path preview as `[head, length]`. A line that cannot be read, a recipe that does not
 * build, an argument out of range, or an outcome the generated codec cannot hold is a {@link Fault}, typed: the runner
 * writes its presentation to standard error and exits non-zero.
 */
import { createReadStream } from "node:fs";
import { createInterface } from "node:readline";

import {
  ArrayValue,
  cbor,
  codec,
  decodeUtf8,
  describeFailure,
  describeSchemaReason,
  fromHex,
  json,
  MapValue,
  models,
  toHex,
  type CanonicalError,
  type TooLarge,
  type DecodeFailure,
  type EncodeError,
  type HashErrorOf,
  type RenderError,
  type Result,
  type TypeMismatch,
  Value,
} from "@kd5ujc/dilf4s-core";
import { Bindings, decode, DEFAULT_GAS_LIMIT, evaluate, Input, NOT_A_JLVM_ERROR, parse, parseValue, toWire, type BindingsError, type JlvmError, type Outcome } from "@kd5ujc/dilf4s-jlvm";

type Outcomes = models.jlvmVectors.JlvmOutcome;

/** A record line: the keys the reference's reader (`difffuzz/Wire.scala`) takes, and no other. */
interface Line {
  readonly name: string;
  readonly program?: string;
  readonly outcome: Outcomes;
  readonly gasUsed: bigint;
  readonly warnings: readonly Value[];
}

/** A record line's codec: the outcome through the generated `jlvm-outcome`, so an error is its whole wire form. */
const LINE: codec.Codec<Line> = codec.record<Line>({
  name: codec.required("name", codec.text),
  program: codec.optional("program", codec.text),
  outcome: codec.required("outcome", models.jlvmVectors.JlvmOutcome),
  gasUsed: codec.required("gasUsed", codec.uint),
  warnings: codec.required("warnings", codec.vector(codec.any, 0, null)),
});

interface Case {
  readonly name: string;
  readonly program: { readonly surface: string } | { readonly form: Uint8Array };
  readonly data: string;
  /** The data given as its canonical encoding in place of its text, as a vector row's `dataCbor` gives it. */
  readonly dataCbor: Uint8Array | undefined;
  readonly env: readonly (readonly [string, string])[];
  readonly built: readonly (readonly [string, models.jlvmVectors.BuiltValue])[];
  readonly gasLimit: bigint | undefined;
}

/** A field of a case line. */
type Field = "name" | "program" | "form" | "data" | "dataCbor" | "env" | "built" | "gasLimit";

/** Why hex text is not bytes: core's refusal. */
type HexError = HashErrorOf<"InvalidHex"> | TypeMismatch;

/** Why a `built-value` recipe did not build: a part's CBOR, or a step's value, with core's refusal. */
type BuildFault =
  | { readonly kind: "LeafCbor"; readonly cause: HexError | CanonicalError }
  | { readonly kind: "TemplateCbor"; readonly cause: HexError | CanonicalError }
  | { readonly kind: "Copies"; readonly cause: CanonicalError }
  | { readonly kind: "TemplateArray"; readonly cause: CanonicalError }
  | { readonly kind: "TemplateMap"; readonly cause: CanonicalError };

/**
 * Why the runner could not record a case: a line that is not a case, a recipe that does not build, or an argument out
 * of range. A case's own refusals are outcomes, never faults. Each keeps the refusal that caused it.
 */
type Fault =
  | { readonly kind: "CaseJson"; readonly cause: CanonicalError }
  | { readonly kind: "CaseNotAMap" }
  | { readonly kind: "NotText"; readonly field: Field }
  | { readonly kind: "NotHex"; readonly field: Field; readonly cause: HexError }
  | { readonly kind: "IllFormedUtf8"; readonly field: Field }
  | { readonly kind: "NotAnArray"; readonly field: Field }
  | { readonly kind: "NotAPair"; readonly field: Field }
  | { readonly kind: "ProgramOrForm"; readonly name: string }
  | { readonly kind: "NotABuiltValue"; readonly binding: string; readonly cause: DecodeFailure }
  | { readonly kind: "GasLimitNotAnInteger" }
  | { readonly kind: "NotTextArgument"; readonly cause: TypeMismatch }
  | { readonly kind: "Build"; readonly name: string; readonly binding: string; readonly fault: BuildFault }
  | { readonly kind: "Bindings"; readonly name: string; readonly cause: BindingsError }
  | { readonly kind: "Evaluate"; readonly name: string; readonly cause: TypeMismatch }
  | { readonly kind: "ResultEncoding"; readonly name: string; readonly cause: EncodeError | TypeMismatch }
  | { readonly kind: "NoWireView"; readonly name: string; readonly cause: JlvmError }
  | { readonly kind: "WarningEncoding"; readonly name: string; readonly cause: CanonicalError }
  | { readonly kind: "RecordEncoding"; readonly name: string; readonly cause: CanonicalError | TooLarge }
  | { readonly kind: "RecordRender"; readonly name: string; readonly cause: RenderError };

const failure = <T, E>(error: E): Result<T, E> => ({ ok: false, error });
const ok = <T, E>(value: T): Result<T, E> => ({ ok: true, value });

function text(v: Value | undefined, field: Field): Result<string, Fault> {
  return v?.kind === "text" ? ok(v.value) : failure({ kind: "NotText", field });
}

/** Hex text as bytes. */
function hexBytes(v: Value | undefined, field: Field): Result<Uint8Array, Fault> {
  const hex = text(v, field);
  if (!hex.ok) return hex;
  const bytes = fromHex(hex.value);
  return bytes.ok ? bytes : failure({ kind: "NotHex", field, cause: bytes.error });
}

/** Hex of UTF-8 back to text: ill-formed UTF-8 is refused, never replaced. */
function utf8(v: Value | undefined, field: Field): Result<string, Fault> {
  const bytes = hexBytes(v, field);
  if (!bytes.ok) return bytes;
  const s = decodeUtf8(bytes.value);
  return s === undefined ? failure({ kind: "IllFormedUtf8", field }) : ok(s);
}

/** `[name, x]` pairs, in order. */
function pairs(v: Value | undefined, field: Field): Result<(readonly [string, Value])[], Fault> {
  if (v === undefined) return ok([]);
  if (v.kind !== "array") return failure({ kind: "NotAnArray", field });
  const out: (readonly [string, Value])[] = [];
  for (const p of v.items) {
    const [k, x] = p.kind === "array" && p.items.length === 2 ? p.items : [];
    if (k === undefined || x === undefined) return failure({ kind: "NotAPair", field });
    const name = utf8(k, field);
    if (!name.ok) return name;
    out.push([name.value, x]);
  }
  return ok(out);
}

function read(line: string): Result<Case, Fault> {
  const parsed = json.parse(line);
  if (!parsed.ok) return failure({ kind: "CaseJson", cause: parsed.error });
  if (parsed.value.kind !== "map") return failure({ kind: "CaseNotAMap" });
  const m = parsed.value;
  const name = text(m.get("name"), "name");
  if (!name.ok) return name;
  const [p, f] = [m.get("program"), m.get("form")];
  let program: Case["program"];
  if (p !== undefined && f === undefined) {
    const surface = utf8(p, "program");
    if (!surface.ok) return surface;
    program = { surface: surface.value };
  } else if (p === undefined && f !== undefined) {
    const bytes = hexBytes(f, "form");
    if (!bytes.ok) return bytes;
    program = { form: bytes.value };
  } else return failure({ kind: "ProgramOrForm", name: name.value });
  const data = utf8(m.get("data"), "data");
  if (!data.ok) return data;
  const d = m.get("dataCbor");
  const dataCbor: Result<Uint8Array | undefined, Fault> = d === undefined ? ok(undefined) : hexBytes(d, "dataCbor");
  if (!dataCbor.ok) return dataCbor;
  const envPairs = pairs(m.get("env"), "env");
  if (!envPairs.ok) return envPairs;
  const env: (readonly [string, string])[] = [];
  for (const [k, v] of envPairs.value) {
    const t = utf8(v, "env");
    if (!t.ok) return t;
    env.push([k, t.value]);
  }
  const builtPairs = pairs(m.get("built"), "built");
  if (!builtPairs.ok) return builtPairs;
  const built: (readonly [string, models.jlvmVectors.BuiltValue])[] = [];
  for (const [k, v] of builtPairs.value) {
    const b = models.jlvmVectors.BuiltValue.decode(v);
    if (!b.ok) return failure({ kind: "NotABuiltValue", binding: k, cause: b.error });
    built.push([k, b.value]);
  }
  const g = m.get("gasLimit");
  if (g !== undefined && g.kind !== "int") return failure({ kind: "GasLimitNotAnInteger" });
  return ok({ name: name.value, program, data: data.value, dataCbor: dataCbor.value, env, built, gasLimit: g?.value });
}

/** Every text `"$"` in `template` replaced by `inner`, which is shared, never copied. */
function substitute(template: Value, inner: Value): Result<Value, BuildFault> {
  switch (template.kind) {
    case "text":
      return ok(template.value === "$" ? inner : template);
    case "array": {
      const items: Value[] = [];
      for (const x of template.items) {
        const s = substitute(x, inner);
        if (!s.ok) return s;
        items.push(s.value);
      }
      const a = ArrayValue.of(items);
      return a.ok ? ok(a.value) : failure({ kind: "TemplateArray", cause: a.error });
    }
    case "map": {
      const entries: (readonly [string, Value])[] = [];
      for (const [k, x] of template.entries()) {
        const s = substitute(x, inner);
        if (!s.ok) return s;
        entries.push([k, s.value]);
      }
      const m = MapValue.of(entries);
      return m.ok ? ok(m.value) : failure({ kind: "TemplateMap", cause: m.error });
    }
    case "null":
    case "bool":
    case "int":
    case "rational":
    case "bytes":
      return ok(template);
  }
}

/** Canonical CBOR from its hex: core's refusal of the hex, or of the CBOR. */
function cborValue(hex: string): Result<Value, HexError | CanonicalError> {
  const bytes = fromHex(hex);
  return bytes.ok ? cbor.decode(bytes.value) : bytes;
}

/** A `built-value`, built with sharing, as `test/vectors.ts` builds one. A recipe that does not build is a fault. */
function built(b: models.jlvmVectors.BuiltValue): Result<Value, BuildFault> {
  const leaf = cborValue(b.leaf);
  if (!leaf.ok) return failure({ kind: "LeafCbor", cause: leaf.error });
  let v = leaf.value;
  for (const step of b.steps ?? []) {
    if ("copies" in step) {
      const a = ArrayValue.of(Array.from({ length: Number(step.copies) }, () => v));
      if (!a.ok) return failure({ kind: "Copies", cause: a.error });
      v = a.value;
    } else {
      const t = cborValue(step.template);
      if (!t.ok) return failure({ kind: "TemplateCbor", cause: t.error });
      for (let i = 0n; i < step.times; i++) {
        const s = substitute(t.value, v);
        if (!s.ok) return s;
        v = s.value;
      }
    }
  }
  return ok(v);
}

const failed = (e: JlvmError): Outcome => ({ gasUsed: 0, result: { ok: false, error: e }, warnings: [] });

interface Ran {
  readonly form: string | undefined;
  readonly outcome: Outcome;
}

/** A parse failure as an outcome, with no gas; `TypeMismatch` (an argument that is not text) is the runner's fault. */
const refused = (form: string | undefined, e: JlvmError | TypeMismatch): Result<Ran, Fault> =>
  e.kind === "TypeMismatch" ? failure({ kind: "NotTextArgument", cause: e }) : ok({ form, outcome: failed(e) });

/** The canonical form of the program, if it reads: its identity, whatever the outcome. */
function identity(c: Case): string | undefined {
  const read = "surface" in c.program ? parse(c.program.surface) : decode(c.program.form);
  const encoded = read.ok ? read.value.encode() : undefined;
  const form = encoded?.ok === true ? toHex(encoded.value) : undefined;
  return form?.ok === true ? form.value : undefined;
}

/** The program's identity and the outcome; a fault for a broken recipe, an argument out of range or an input not read. */
function run(c: Case): Result<Ran, Fault> {
  const hex = identity(c);
  const env: (readonly [string, Value])[] = [];
  for (const [k, v] of c.env) {
    const x = parseValue(v);
    if (!x.ok) return refused(hex, x.error);
    env.push([k, x.value]);
  }
  for (const [k, b] of c.built) {
    const v = built(b);
    if (!v.ok) return failure({ kind: "Build", name: c.name, binding: k, fault: v.error });
    env.push([k, v.value]);
  }
  const bindings = Bindings.of(env);
  if (!bindings.ok) return failure({ kind: "Bindings", name: c.name, cause: bindings.error });
  const program = "surface" in c.program ? Input.text(c.program.surface) : Input.cbor(c.program.form);
  if (!program.ok) return failure({ kind: "NotTextArgument", cause: program.error });
  const data = c.dataCbor === undefined ? Input.text(c.data) : Input.cbor(c.dataCbor);
  if (!data.ok) return failure({ kind: "NotTextArgument", cause: data.error });
  const o = evaluate(program.value, data.value, { env: bindings.value, gasLimit: c.gasLimit ?? DEFAULT_GAS_LIMIT });
  return o.ok ? ok({ form: hex, outcome: o.value }) : failure({ kind: "Evaluate", name: c.name, cause: o.error });
}

/** A warning's path preview as `[head, length]`. */
function warning(head: string, length: number): Result<Value, CanonicalError> {
  const [h, n] = [Value.text(head), Value.int(BigInt(length))];
  if (!h.ok) return h;
  if (!n.ok) return n;
  return Value.array([h.value, n.value]);
}

function record(c: Case): Result<string, Fault> {
  const r = run(c);
  if (!r.ok) return r;
  const o = r.value.outcome;
  let outcome: Outcomes;
  if (o.result.ok) {
    const bytes = cbor.encode(o.result.value);
    const hex = bytes.ok ? toHex(bytes.value) : bytes;
    if (!hex.ok) return failure({ kind: "ResultEncoding", name: c.name, cause: hex.error });
    outcome = { cbor: hex.value };
  } else {
    const wire = toWire(o.result.error);
    if (wire === NOT_A_JLVM_ERROR) return failure({ kind: "NoWireView", name: c.name, cause: o.result.error });
    outcome = { error: wire };
  }
  const warnings: Value[] = [];
  for (const w of o.warnings) {
    const v = warning(w.path.head, w.path.length);
    if (!v.ok) return failure({ kind: "WarningEncoding", name: c.name, cause: v.error });
    warnings.push(v.value);
  }
  const line: Line = { name: c.name, ...(r.value.form === undefined ? {} : { program: r.value.form }), outcome, gasUsed: BigInt(o.gasUsed), warnings };
  const encoded = LINE.encode(line);
  if (!encoded.ok) return failure({ kind: "RecordEncoding", name: c.name, cause: encoded.error });
  const rendered = json.renderWithin(encoded.value, json.MAX_RENDER_BYTES);
  return rendered.ok ? rendered : failure({ kind: "RecordRender", name: c.name, cause: rendered.error });
}

// ---- presentation: standard error only, never read back

/** A refusal core names by its kind and, for a codec's type mismatch, its reason. */
const refusalText = (e: HexError | CanonicalError | EncodeError | TypeMismatch): string => (e.kind === "TypeMismatch" ? describeSchemaReason(e.reason) : e.kind);

function buildText(f: BuildFault): string {
  switch (f.kind) {
    case "LeafCbor":
      return `the leaf is not canonical CBOR hex: ${refusalText(f.cause)}`;
    case "TemplateCbor":
      return `a template is not canonical CBOR hex: ${refusalText(f.cause)}`;
    case "Copies":
      return `the copies are no array: ${refusalText(f.cause)}`;
    case "TemplateArray":
      return `a template array is no array: ${refusalText(f.cause)}`;
    case "TemplateMap":
      return `a template map is no map: ${refusalText(f.cause)}`;
  }
}

function faultText(f: Fault): string {
  switch (f.kind) {
    case "CaseJson":
      return `a case is canonical JSON: ${refusalText(f.cause)}`;
    case "CaseNotAMap":
      return "a case is a JSON map";
    case "NotText":
      return `${f.field} is not text`;
    case "NotHex":
      return `${f.field}: not hex: ${refusalText(f.cause)}`;
    case "IllFormedUtf8":
      return `${f.field}: ill-formed UTF-8`;
    case "NotAnArray":
      return `${f.field} is not an array`;
    case "NotAPair":
      return `${f.field}: a pair is an array of two`;
    case "ProgramOrForm":
      return `${f.name}: exactly one of program and form`;
    case "NotABuiltValue":
      return `built ${f.binding}: not a built-value: ${describeFailure(f.cause)}`;
    case "GasLimitNotAnInteger":
      return "gasLimit is not an integer";
    case "NotTextArgument":
      return `not text: ${describeSchemaReason(f.cause.reason)}`;
    case "Build":
      return `${f.name}: binding ${f.binding}: ${buildText(f.fault)}`;
    case "Bindings":
      return `${f.name}: the bindings: ${refusalText(f.cause)}`;
    case "Evaluate":
      return `${f.name}: ${describeSchemaReason(f.cause.reason)}`;
    case "ResultEncoding":
      return `${f.name}: a result with no encoding: ${refusalText(f.cause)}`;
    case "NoWireView":
      return `${f.name}: an error with no wire view (${f.cause.kind})`;
    case "WarningEncoding":
      return `${f.name}: a warning with no encoding: ${refusalText(f.cause)}`;
    case "RecordEncoding":
      return `${f.name}: an outcome the generated codec cannot hold: ${refusalText(f.cause)}`;
    case "RecordRender":
      return `${f.name}: a record with no JSON form: ${f.cause.kind}`;
  }
}

async function main(): Promise<number> {
  const path = process.argv[2];
  const input = path === undefined ? process.stdin : createReadStream(path, "utf8");
  const lines = createInterface({ input, crlfDelay: Infinity });
  for await (const line of lines) {
    if (line === "") continue;
    const c = read(line);
    const r = c.ok ? record(c.value) : c;
    if (!r.ok) {
      process.stderr.write(`runner: ${faultText(r.error)}\n`);
      lines.close();
      return 1;
    }
    process.stdout.write(`${r.value}\n`);
  }
  return 0;
}

process.exitCode = await main();
