/**
 * The tools, as pure functions of their arguments: each returns a structured result, a refusal included, and nothing
 * throws, reads a clock, the environment, a file or the network. The same arguments give the same result.
 *
 * Every argument is read and bounded before any is parsed (`limits.ts`, `measure.ts`), in a fixed order. An evaluation
 * then reads the bindings (in code-point order of their names), the first refusal winning, with no gas; then the
 * program's and the data's texts, read and charged as an evaluation reads text (`docs/specs/jlvm.md` section 7), as
 * the conformance vectors run them.
 */
import { cbor, describeSchemaReason, DomainTag, digest, hashCommitment, json, models, Preview, taggedHash, toHex, Value, type MapValue, type Result } from "@kd5ujc/dilf4s-core";
import { codePointKeys, codePointValues, isArrayGuarded } from "@kd5ujc/dilf4s-core/internal";
import {
  Bindings,
  committedError,
  compile,
  DEFAULT_GAS_LIMIT,
  evaluate,
  Input,
  LATEST_SCHEDULE,
  messageOf,
  NOT_A_JLVM_ERROR,
  opNamed,
  parse,
  parseValue,
  toWire,
  VERSION,
  type JlvmError,
  type Outcome,
  type Program,
  type Warning,
} from "@kd5ujc/dilf4s-jlvm";

import { ownFields, ownProperties } from "./boundary.js";
import { CATALOGUE, type Entry } from "./catalogue.js";
import { DEFAULT_GAS_CAP, MAX_BINDINGS, MAX_BINDINGS_BYTES, MAX_OUTPUT_BYTES, MAX_TEXT_BYTES } from "./limits.js";
import { measure } from "./measure.js";
import { renderSurface } from "./surface.js";

// ------------------------------------------------------------------ results

/** Why a call was refused. `InvalidArguments` and `UnknownTool` are the caller's misuse of the protocol; the others are ordinary outcomes. */
export type RefusalKind = "InvalidArguments" | "UnknownTool" | "InputTooLarge" | "GasLimitOutOfRange" | "Malformed" | "Limit" | "OutputTooLarge";

/** Where a refusal arose: the argument, a binding's name (previewed), and for a JSON error the offset in its text. */
export interface Where {
  readonly argument: string;
  readonly binding?: string;
  readonly offset?: number;
}

/**
 * Why a JLVM error's typed reason is left out of a result: it has no wire form that encodes (a field past its schema's
 * bound, which no error the JLVM gives holds, or an error that is no JLVM error's), or it renders past the output bound.
 */
export type ReasonOmission = "NotEncodable" | "TooLarge";

/** A JLVM error's typed reason ({@link reasonOf}), or why it is left out. */
export type Reasoned = { readonly reason: unknown } | { readonly omitted: { readonly reason: ReasonOmission } };

/**
 * A refusal: its kind, where it arose, and its message, which is presentation only. A JLVM refusal (`Malformed`,
 * `Limit`) also holds the JLVM's typed error as `reason`, its wire form, or says why it is `omitted`.
 */
export type Refusal = {
  readonly kind: RefusalKind;
  readonly message: string;
  readonly where: Where;
} & (Reasoned | { readonly reason?: never; readonly omitted?: never });

export interface Refused {
  readonly ok: false;
  readonly refusal: Refusal;
}

/** A tool's result: its structured content, and whether it is the caller's misuse (MCP's `isError`). */
export interface ToolResult {
  readonly structured: Readonly<Record<string, unknown>>;
  readonly isError: boolean;
}

const refused = (kind: RefusalKind, message: string, where: Where, reasoned?: Reasoned): Refused => ({ ok: false, refusal: { kind, message, where, ...reasoned } });

const MISUSE: ReadonlySet<RefusalKind> = new Set<RefusalKind>(["InvalidArguments", "UnknownTool"]);

const result = (r: Refused | (Readonly<Record<string, unknown>> & { readonly ok: true })): ToolResult =>
  r.ok ? { structured: r, isError: false } : { structured: { ok: false, refusal: r.refusal }, isError: MISUSE.has(r.refusal.kind) };

/** A caller's text, as a refusal may name it: at most a preview, so no refusal echoes unbounded input. */
const named = (s: string): string => {
  const p = Preview.of(s);
  return p.head.length < s.length ? `${p.head}…` : p.head;
};

/** An informative message, bounded: the JLVM's own are, and this keeps every one so. */
const MAX_MESSAGE = 1024;
const bounded = (m: string): string => (m.length > MAX_MESSAGE ? `${m.slice(0, MAX_MESSAGE)}…` : m);

const hex = (b: Uint8Array): string => {
  const h = toHex(b);
  return h.ok ? h.value : "";
};

// ------------------------------------------------------------------ arguments

/** The arguments as read once: each allowed own data property's value, by its name. */
type Args = ReadonlyMap<string, unknown>;

const NO_ARGUMENTS: Args = new Map();

/**
 * The arguments as an object holding only `allowed` enumerable fields: missing is none, any other enumerable field is
 * refused. Its own properties are read once, here (`boundary.ts`), and every later read is of that snapshot, which holds
 * each allowed own data property, enumerable or not: a revoked Proxy, before or while it is read, is no object of
 * arguments.
 */
function argumentsOf(given: unknown, allowed: readonly string[]): Result<Args, Refused> {
  if (given === undefined) return { ok: true, value: NO_ARGUMENTS };
  const properties = typeof given === "object" && given !== null && !isArrayGuarded(given) ? ownProperties(given, Number.POSITIVE_INFINITY) : undefined;
  if (properties?.ok !== true) return { ok: false, error: refused("InvalidArguments", "the arguments are not an object", { argument: "arguments" }) };
  const unknown = properties.value.find((p) => p.enumerable && !allowed.includes(p.key));
  if (unknown !== undefined) return { ok: false, error: refused("InvalidArguments", `no argument is named ${named(unknown.key)}; the arguments are ${allowed.join(", ")}`, { argument: "arguments" }) };
  return { ok: true, value: new Map(properties.value.filter((p) => allowed.includes(p.key)).map((p) => [p.key, p.value])) };
}

/** A field's value, as the arguments' snapshot holds it: never one an object inherits (`__proto__`, `constructor`). */
const field = (args: Args, name: string): unknown => args.get(name);

/** A text argument: required unless `fallback` is given (a null given is wrong-typed, never the fallback). */
function text(args: Args, name: string, fallback?: string): Result<string, Refused> {
  const given = field(args, name);
  const v = given === undefined ? fallback : given;
  if (v === undefined) return { ok: false, error: refused("InvalidArguments", `${name} is required: JSON surface text`, { argument: name }) };
  if (typeof v !== "string") return { ok: false, error: refused("InvalidArguments", `${name} must be a string of JSON surface text`, { argument: name }) };
  return { ok: true, value: v };
}

function sized(name: string, t: string, binding?: string): Refused | undefined {
  const m = measure(t, MAX_TEXT_BYTES);
  if (m <= MAX_TEXT_BYTES) return undefined;
  return refused("InputTooLarge", `${binding === undefined ? name : `the binding ${named(binding)}`} measures more than ${MAX_TEXT_BYTES.toString()} bytes (its UTF-8 length plus its numbers' exponents)`, binding === undefined ? { argument: name } : { argument: name, binding: named(binding) });
}

/** The host bindings: an object of names to surface texts, in code-point order of the names, bounded together. */
function bindingsOf(args: Args): Result<readonly (readonly [string, string])[], Refused> {
  const v = field(args, "bindings");
  if (v === undefined) return { ok: true, value: [] };
  // read once, at most one past the bound: a revoked Proxy, before or while it is read, is no object of bindings
  const fields = typeof v === "object" && v !== null && !isArrayGuarded(v) ? ownFields(v, MAX_BINDINGS) : undefined;
  if (fields === undefined || (!fields.ok && fields.error.kind === "Revoked")) return { ok: false, error: refused("InvalidArguments", "bindings must be an object of names to JSON surface texts", { argument: "bindings" }) };
  if (!fields.ok) return { ok: false, error: refused("InputTooLarge", `at most ${MAX_BINDINGS.toString()} bindings`, { argument: "bindings" }) };
  const entries: (readonly [string, string])[] = [];
  for (const [k, t] of fields.value) {
    if (typeof t !== "string") return { ok: false, error: refused("InvalidArguments", "each binding's value must be a string of JSON surface text", { argument: "bindings", binding: named(k) }) };
    entries.push([k, t]);
  }
  return { ok: true, value: entries.sort(([a], [b]) => byCodePoint(a, b)) };
}

/** Code-point order, which is UTF-8 byte order: what the statement orders the bindings by. */
function byCodePoint(a: string, b: string): number {
  for (let i = 0; i < a.length && i < b.length; ) {
    const [x, y] = [a.codePointAt(i) ?? 0, b.codePointAt(i) ?? 0];
    if (x !== y) return x - y;
    i += x > 0xffff ? 2 : 1;
  }
  return a.length - b.length;
}

/** The bindings' measure, names included: each name's UTF-8 length and each text's measure, until past the cap. */
function bindingsSized(entries: readonly (readonly [string, string])[]): Refused | undefined {
  let total = 0;
  for (const [k, t] of entries) {
    const one = sized("bindings", t, k);
    if (one !== undefined) return one;
    total += measure(k, MAX_BINDINGS_BYTES) + measure(t, MAX_BINDINGS_BYTES);
    if (total > MAX_BINDINGS_BYTES) return refused("InputTooLarge", `the bindings measure more than ${MAX_BINDINGS_BYTES.toString()} bytes together`, { argument: "bindings" });
  }
  return undefined;
}

/** The gas limit: a whole number from 0 to the server's cap, the default limit (or the cap, if lower) unless given. */
function gasLimitOf(args: Args, cap: number): Result<number, Refused> {
  const v = field(args, "gasLimit");
  if (v === undefined) return { ok: true, value: Math.min(DEFAULT_GAS_LIMIT, cap) };
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0) return { ok: false, error: refused("InvalidArguments", "gasLimit must be a whole number from 0", { argument: "gasLimit" }) };
  if (v > cap) return { ok: false, error: refused("GasLimitOutOfRange", `gasLimit is above this server's cap, ${cap.toString()}`, { argument: "gasLimit" }) };
  return { ok: true, value: v };
}

// ------------------------------------------------------------------ parsing

/**
 * `e`'s wire form (`shared/schemas/jlvm-errors.cddl` `jlvm-error`) as its canonical JSON: the typed reason a client
 * reads, beside the message it shows. It is built from the typed error, never from text: the wire view
 * ({@link toWire}), encoded by its generated codec into the canonical data model, and that value as structured content
 * ({@link structured}). One with no wire form that encodes, or whose canonical JSON is past the output bound (measured,
 * not kept), is left out and said to be, as a value's renderings are. Every integer stays exact: one past 2^53 - 1 is
 * written into the JSON text as its own digits, the canonical JSON's. Exported for the server's tests, not by the
 * package.
 */
export function reasonOf(e: JlvmError): Reasoned {
  const wire = toWire(e);
  const encoded = wire === NOT_A_JLVM_ERROR ? undefined : models.jlvmErrors.JlvmError.encode(wire);
  if (encoded?.ok !== true) return { omitted: { reason: "NotEncodable" } };
  // core's own rendering, which refuses what canonical JSON cannot hold and stops at the bound, only measures here
  const measured = json.renderInto(encoded.value, MAX_OUTPUT_BYTES, 0, (n, piece) => n + piece.length);
  if (!measured.ok) return { omitted: { reason: measured.error.kind === "TooLarge" ? "TooLarge" : "NotEncodable" } };
  const reason = structured(encoded.value);
  return reason === NO_JSON ? { omitted: { reason: "NotEncodable" } } : { reason };
}

/** What {@link structured} gives for a value canonical JSON has no form of: bytes, or a rational with no decimal. */
const NO_JSON: unique symbol = Symbol("no JSON form");

/** The engine's `JSON.rawJSON` (Node 21 and later), read once: a value `JSON.stringify` writes as its text. */
const rawJson: unknown = Reflect.get(JSON, "rawJSON");

/** The largest integer a JavaScript number holds exactly. */
const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);

/**
 * A number token of the canonical JSON, kept exact: `JSON.rawJSON(text)`, which `JSON.stringify` writes as `text`
 * itself, so the line the transport writes holds the canonical digits. `text` is an integer's or a decimal's own JSON,
 * so `JSON.rawJSON` takes it. Without the engine's `JSON.rawJSON`, {@link NO_JSON}.
 */
const exactNumber = (text: string): unknown => (typeof rawJson === "function" ? (Reflect.apply(rawJson, JSON, [text]) as unknown) : NO_JSON);

/**
 * `v` as structured content whose JSON text is `v`'s canonical JSON: null, a boolean, a string, an array, an object
 * with its members in code-point order of their names (as `JSON.parse` of that text builds it), and a number. An
 * integer of at most 2^53 - 1 in magnitude is a JavaScript number, which is exact; a larger one, and a rational's
 * decimal, are their canonical JSON's digits ({@link exactNumber}), never a rounded number. {@link NO_JSON} for bytes or
 * a rational with no finite decimal, which {@link reasonOf} has refused first. Recursive: a wire error is shallow.
 */
function structured(v: Value): unknown {
  switch (v.kind) {
    case "null":
      return null;
    case "bool":
    case "text":
      return v.value;
    case "int":
      return v.value <= MAX_SAFE && v.value >= -MAX_SAFE ? Number(v.value) : exactNumber(v.value.toString());
    case "rational": {
      const d = json.decimal(v);
      return d.ok ? exactNumber(d.value) : NO_JSON;
    }
    case "bytes":
      return NO_JSON;
    case "array": {
      const items = v.items.map(structured);
      return items.includes(NO_JSON) ? NO_JSON : items;
    }
    case "map":
      return structuredMap(v);
  }
}

/** A map's members, in code-point order of their names, each defined as its own property (`__proto__` included). */
function structuredMap(m: MapValue): unknown {
  const keys = codePointKeys(m);
  const values = codePointValues(m).map(structured);
  return values.includes(NO_JSON) ? NO_JSON : Object.fromEntries(keys.map((k, i) => [k.value, values[i]]));
}

/** `e`'s message, bounded: presentation only. An error that is no JLVM error's, which the JLVM never gives, says so. */
function messageFor(e: JlvmError): string {
  const m = messageOf(e);
  return m === NOT_A_JLVM_ERROR ? "not a JLVM error" : bounded(m);
}

/**
 * A JLVM parse refusal, with its typed reason, and the offset of the JSON error when the text is not canonical JSON:
 * the offset the strict parser's own refusal holds, read from the error, never by parsing the text again.
 */
function parseRefusal(e: JlvmError, where: Where): Refused {
  const kind: RefusalKind = e.kind === "Limit" ? "Limit" : "Malformed";
  const offset = jsonOffset(e);
  return refused(kind, messageFor(e), offset === undefined ? where : { ...where, offset }, reasonOf(e));
}

/** Where the strict JSON parser refused a text, in UTF-16 code units: a `JsonSyntax`'s, or an `InvalidNumber`'s that holds one. */
function jsonOffset(e: JlvmError): number | undefined {
  if (e.kind !== "Malformed" || (e.reason.kind !== "Canonical" && e.reason.kind !== "Data")) return undefined;
  const cause = e.reason.cause;
  switch (cause.kind) {
    case "JsonSyntax":
      return cause.offset;
    case "InvalidNumber":
      return cause.offset;
    case "UnpairedSurrogate":
    case "DuplicateKey":
    case "RationalTooWide":
    case "IntegerTooWide":
    case "NotJsonRepresentable":
    case "TypeMismatch":
    case "DepthExceeded":
    case "UnexpectedEnd":
    case "TrailingBytes":
    case "NonCanonical":
    case "Unsupported":
    case "InvalidUtf8":
      // none holds where in the text it arose (the last five are a CBOR decoder's, at a byte of the encoding)
      return undefined;
  }
}

function programOf(t: string): Result<Program, Refused> {
  const r = parse(t);
  if (r.ok) return r;
  return { ok: false, error: r.error.kind === "TypeMismatch" ? refused("InvalidArguments", "program must be a string", { argument: "program" }) : parseRefusal(r.error, { argument: "program" }) };
}

function valueOf(t: string, where: Where): Result<Value, Refused> {
  const r = parseValue(t);
  if (r.ok) return r;
  return { ok: false, error: r.error.kind === "TypeMismatch" ? refused("InvalidArguments", "a value must be a string", where) : parseRefusal(r.error, where) };
}

// ------------------------------------------------------------------ outputs

/** A value's renderings, each within {@link MAX_OUTPUT_BYTES}; one longer, or a JSON form the value lacks, is omitted and said to be. */
function rendered(v: Value): Readonly<Record<string, unknown>> {
  const c = cbor.encodeWithin(v, MAX_OUTPUT_BYTES);
  const j = renderSurface(v, MAX_OUTPUT_BYTES);
  const omitted = { ...(c.ok ? {} : { cbor: "TooLarge" }), ...(j.ok ? {} : { json: j.error }) };
  return {
    weight: Number(v.weight),
    ...(c.ok ? { cbor: hex(c.value) } : {}),
    ...(j.ok ? { json: j.value } : {}),
    ...(Object.keys(omitted).length === 0 ? {} : { omitted }),
  };
}

/**
 * A warning as the result shows it: its wire form, `jlvm-warning` of `shared/schemas/jlvm-errors.cddl` (its kind and
 * its path's preview, head and length), as the conformance vectors record it.
 */
function wireWarning(w: Warning): Readonly<Record<string, unknown>> {
  return WIRE_WARNINGS[w.kind](w);
}

/** Each warning kind's wire form: a kind added to the family is one more entry, or this does not compile. */
const WIRE_WARNINGS: { readonly [K in Warning["kind"]]: (w: Extract<Warning, { readonly kind: K }>) => Readonly<Record<string, unknown>> } = {
  AmbiguousPath: (w) => ({ kind: w.kind, path: { head: w.path.head, length: w.path.length } }),
};

/**
 * An error as the result shows it: its normative record (its kind, `op` and cause's family and kind, as the vectors
 * and the statement record it), its typed reason ({@link reasonOf}) or why it is omitted, then its informative fields.
 */
function shownError(e: JlvmError): Readonly<Record<string, unknown>> {
  const committed = committedError(e);
  return {
    ...(committed === NOT_A_JLVM_ERROR ? {} : committed),
    ...reasonOf(e),
    ...(e.kind === "OutOfGas" ? { required: e.required, available: e.available } : { message: messageFor(e) }),
  };
}

// ------------------------------------------------------------------ the statement (docs/specs/zk-jlvm.md section 2)

const SHA = "SHA-256";
const TAGS = { input: "dilf4s/zk/jlvm/input/v1", bindings: "dilf4s/zk/jlvm/bindings/v1", binding: "dilf4s/zk/jlvm/binding/v1", result: "dilf4s/zk/jlvm/result/v1" } as const;

/** `taggedHash_SHA-256(tag, prefix || commit(v))`, the commitment streamed. */
function taggedCommitment(tag: string, v: Value, prefix: readonly Uint8Array[] = []): Uint8Array | undefined {
  const t = digest(SHA, new TextEncoder().encode(tag));
  if (!t.ok) return undefined;
  const h = hashCommitment(SHA, [t.value, t.value, ...prefix], v);
  return h.ok ? h.value : undefined;
}

function bindingsDigest(entries: readonly (readonly [string, Value])[]): Uint8Array | undefined {
  const each: Uint8Array[] = [];
  for (const [k, v] of entries) {
    const name = Value.text(k);
    const encoded = name.ok ? cbor.encode(name.value) : undefined;
    const e = encoded?.ok === true ? taggedCommitment(TAGS.binding, v, [encoded.value]) : undefined;
    if (e === undefined) return undefined;
    each.push(e);
  }
  const all = new Uint8Array(each.length * 32);
  each.forEach((e, i) => {
    all.set(e, i * 32);
  });
  const tag = DomainTag.of(TAGS.bindings);
  const h = tag.ok ? taggedHash(SHA, tag.value, all) : undefined;
  return h?.ok === true ? h.value : undefined;
}

/**
 * The statement a proof of the call commits to (`docs/specs/zk-jlvm.md` section 1): the program and the data as their
 * canonical CBOR, as the guest reads them, so its gas is charged for the encodings, not for the texts the call gave
 * (`docs/specs/jlvm.md` section 7). A program or data whose text does not parse has no canonical form, and a binding's
 * name that is not text (a lone surrogate) no CBOR for the bindings commitment (`zk-jlvm.md` section 2): either way the
 * result says its statement is omitted, and why. `undefined` if a digest could not be taken (or its error is no JLVM
 * error's).
 */
function provedStatement(programText: string, dataText: string, env: readonly (readonly [string, Value])[], bindings: Bindings, gasLimit: number): Readonly<Record<string, unknown>> | undefined {
  // in the evaluation's order: the names, then the program and the data
  if (env.some(([name]) => !Value.text(name).ok)) return { omitted: { statement: "BindingName" } };
  const program = parse(programText);
  const data = parseValue(dataText);
  if (!program.ok || !data.ok) return { omitted: { statement: "Unparsed" } };
  const ran = evaluate(program.value, data.value, { env: bindings, gasLimit });
  return ran.ok ? statementOf(program.value, data.value, env, gasLimit, ran.value) : undefined;
}

/** The statement of an evaluation, in its canonical form and as hex digests, or `undefined` if a digest could not be taken (or its error is no JLVM error's). */
function statementOf(program: Program, data: Value, env: readonly (readonly [string, Value])[], gasLimit: number, o: Outcome): Readonly<Record<string, unknown>> | undefined {
  const id = program.id();
  const input = taggedCommitment(TAGS.input, data);
  const binds = bindingsDigest(env);
  const value = o.result.ok ? taggedCommitment(TAGS.result, o.result.value) : undefined;
  const committed = o.result.ok ? undefined : committedError(o.result.error);
  if (!id.ok || input === undefined || binds === undefined || (o.result.ok && value === undefined) || committed === NOT_A_JLVM_ERROR) return undefined;
  const outcome: models.zkJlvm.ZkJlvmOutcome = committed ?? { result: value ?? new Uint8Array(32) };
  const s: models.zkJlvm.ZkJlvmStatement = {
    version: 1n,
    language: BigInt(VERSION),
    schedule: BigInt(LATEST_SCHEDULE.version),
    program: id.value,
    input,
    bindings: binds,
    gasLimit: BigInt(gasLimit),
    gasUsed: BigInt(o.gasUsed),
    outcome,
  };
  const encoded = models.zkJlvm.ZkJlvmStatement.encode(s);
  const bytes = encoded.ok ? cbor.encode(encoded.value) : undefined;
  if (bytes?.ok !== true) return undefined;
  return {
    statement: {
      version: 1,
      language: VERSION,
      schedule: LATEST_SCHEDULE.version,
      program: hex(id.value),
      input: hex(input),
      bindings: hex(binds),
      gasLimit,
      gasUsed: o.gasUsed,
      outcome: "result" in outcome ? { result: hex(outcome.result) } : outcome,
    },
    statementCbor: hex(bytes.value),
  };
}

// ------------------------------------------------------------------ the tools

/** `jlvm_check`: parse and compile a program; its canonical form, identity, size and depth, or the refusal. */
export function check(given: unknown): ToolResult {
  const args = argumentsOf(given, ["program"]);
  if (!args.ok) return result(args.error);
  const t = text(args.value, "program");
  if (!t.ok) return result(t.error);
  const big = sized("program", t.value);
  if (big !== undefined) return result(big);
  const program = programOf(t.value);
  if (!program.ok) return result(program.error);
  const compiled = compile(program.value);
  if (!compiled.ok) return result(compiled.error.kind === "TypeMismatch" ? refused("InvalidArguments", "not a program", { argument: "program" }) : parseRefusal(compiled.error, { argument: "program" }));
  const id = program.value.id();
  const canonical = program.value.canonical();
  const encoded = cbor.encodeWithin(canonical, MAX_OUTPUT_BYTES);
  if (!id.ok) return result(id.error.kind === "TypeMismatch" ? refused("InvalidArguments", "not a program", { argument: "program" }) : parseRefusal(id.error, { argument: "program" }));
  return result({
    ok: true,
    id: hex(id.value),
    ...(encoded.ok ? { canonical: hex(encoded.value) } : { omitted: { canonical: "TooLarge" } }),
    weight: Number(canonical.weight),
    depth: canonical.depth,
  });
}

/** `jlvm_evaluate`: run a program on data with host bindings and a gas limit; the outcome as the vectors record it, and its statement. */
export function evaluateCall(given: unknown, cap: number = DEFAULT_GAS_CAP): ToolResult {
  const args = argumentsOf(given, ["program", "data", "bindings", "gasLimit"]);
  if (!args.ok) return result(args.error);
  const pt = text(args.value, "program");
  if (!pt.ok) return result(pt.error);
  const dt = text(args.value, "data", "null");
  if (!dt.ok) return result(dt.error);
  const bt = bindingsOf(args.value);
  if (!bt.ok) return result(bt.error);
  const limit = gasLimitOf(args.value, cap);
  if (!limit.ok) return result(limit.error);
  const big = sized("program", pt.value) ?? sized("data", dt.value) ?? bindingsSized(bt.value);
  if (big !== undefined) return result(big);
  // the bindings first, with no gas; then the texts as given, each read and charged by the evaluation
  const env: (readonly [string, Value])[] = [];
  for (const [k, t] of bt.value) {
    const v = valueOf(t, { argument: "bindings", binding: named(k) });
    if (!v.ok) return result(v.error);
    env.push([k, v.value]);
  }
  const bindings = Bindings.of(env);
  if (!bindings.ok) return result(refused("InvalidArguments", "each binding is named once", { argument: "bindings" }));
  const [programInput, dataInput] = [Input.text(pt.value), Input.text(dt.value)];
  if (!programInput.ok || !dataInput.ok) return result(refused("InvalidArguments", "program and data must be strings of JSON surface text", { argument: programInput.ok ? "data" : "program" }));
  const ran = evaluate(programInput.value, dataInput.value, { env: bindings.value, gasLimit: limit.value });
  if (!ran.ok) return result(refused("InvalidArguments", bounded(describeSchemaReason(ran.error.reason)), { argument: "arguments" }));
  const o = ran.value;
  const statement = provedStatement(pt.value, dt.value, env, bindings.value, limit.value);
  if (statement === undefined) return result(refused("OutputTooLarge", "a digest of the call could not be taken", { argument: "arguments" }));
  return result({
    ok: true,
    outcome: o.result.ok ? { value: rendered(o.result.value) } : { error: shownError(o.result.error) },
    gasUsed: o.gasUsed,
    gasLimit: limit.value,
    warnings: o.warnings.map(wireWarning),
    ...statement,
  });
}

/** `jlvm_ops`: the closed list of operations, or the one named, with arities, argument kinds, examples and gas costs. */
export function ops(given: unknown, cap: number = DEFAULT_GAS_CAP): ToolResult {
  const args = argumentsOf(given, ["op"]);
  if (!args.ok) return result(args.error);
  const name = field(args.value, "op");
  if (name !== undefined && typeof name !== "string") return result(refused("InvalidArguments", "op must be a string: an operation's name or alias", { argument: "op" }));
  const wanted = name === undefined ? undefined : opNamed(name);
  if (name !== undefined && wanted === undefined) return result(refused("InvalidArguments", `${named(name)} is no operation of language version ${VERSION.toString()}`, { argument: "op" }));
  const s = LATEST_SCHEDULE;
  const list: readonly Entry[] = wanted === undefined ? CATALOGUE : CATALOGUE.filter((e) => e.op === wanted);
  return result({
    ok: true,
    language: VERSION,
    schedule: s.version,
    gas: {
      literal: s.literal,
      element: s.element,
      varAccess: s.varAccess,
      perPathSegment: s.perPathSegment,
      callbackRun: s.callbackRun,
      rendering: s.rendering,
      ...(s.io === undefined
        ? {}
        : { programByte: s.io.programByte, dataByte: s.io.dataByte, resultNode: s.io.resultNode, resultByte: s.io.resultByte, literalExponent: s.io.literalExponent, inputRationalLimbs2: s.io.inputRationalLimbs2 }),
      defaultLimit: Math.min(DEFAULT_GAS_LIMIT, cap),
      cap,
    },
    ops: list,
  });
}

/** The tools by name. */
export const TOOL_NAMES = ["jlvm_check", "jlvm_evaluate", "jlvm_ops"] as const;
export type ToolName = (typeof TOOL_NAMES)[number];

/** Calls the tool `name` with `given`, under the gas cap `cap`; an unknown tool is a refusal. */
export function callTool(name: string, given: unknown, cap: number = DEFAULT_GAS_CAP): ToolResult {
  switch (name) {
    case "jlvm_check":
      return check(given);
    case "jlvm_evaluate":
      return evaluateCall(given, cap);
    case "jlvm_ops":
      return ops(given, cap);
    default:
      return result(refused("UnknownTool", `no tool is named ${named(name)}; the tools are ${TOOL_NAMES.join(", ")}`, { argument: "name" }));
  }
}
