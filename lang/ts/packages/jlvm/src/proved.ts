/**
 * A proved call's statement (`docs/specs/zk-jlvm.md` sections 2 and 3): what the SP1 guest `dilf4s-zk-jlvm-call`
 * commits for a call, computed here by {@link statement}, and the check a verifier makes after `groth16_verify`,
 * {@link checkStatement}, of a proof's public values against the call it has in mind. A statement holds digests, never
 * the call's bytes: the program's identity, and SHA-256 tagged hashes of the input data's, each binding's and the
 * result's value commitment (`merkle.md` section 2), each within the encoding ceiling.
 */
import { cbor, hashCommitment, isValue, models, Preview, Value, type CanonicalError, type DecodeFailure, type EncodeError, type HostType, type Result, type TooLarge, type TypeMismatch } from "@kd5ujc/dilf4s-core";
import { argumentType, commitmentFitsOf, digestOf, isBytes, isRevokedProxy, magnitudeBitsOf, ownCopy, readGuarded, UNBOUNDED } from "@kd5ujc/dilf4s-core/internal";

import { isProgram, type Program, VERSION } from "./ast.js";
import { bindingEntries, Bindings, isBindings } from "./bindings.js";
import type { JlvmCryptoCause, JlvmError } from "./error.js";
import { LATEST_SCHEDULE } from "./gas.js";
import { evaluate } from "./index.js";

/** The tag of the input data's digest. */
export const INPUT_TAG = "dilf4s/zk/jlvm/input/v1";
/** The tag of one host binding's digest. */
export const BINDING_TAG = "dilf4s/zk/jlvm/binding/v1";
/** The tag of the host bindings' digest. */
export const BINDINGS_TAG = "dilf4s/zk/jlvm/bindings/v1";
/** The tag of a result value's digest. */
export const RESULT_TAG = "dilf4s/zk/jlvm/result/v1";

/** The largest gas limit the guest reads: 2^64 - 1. */
export const MAX_PROVED_GAS_LIMIT = (1n << 64n) - 1n;

/**
 * A proved call (`zk-jlvm.md` section 1): the program, the input data, the host bindings ({@link Bindings.none} unless
 * given) and the gas limit, run under language {@link VERSION} and the latest gas schedule. The gas limit is the one
 * the guest reads, any 64-bit unsigned integer, a whole number or a bigint.
 */
export interface ProvedCall {
  readonly program: Program;
  readonly data: Value;
  readonly env?: Bindings;
  readonly gasLimit: number | bigint;
}

/** A statement, `zk-jlvm-statement` (`shared/schemas/zk-jlvm.cddl`). */
export type Statement = models.zkJlvm.ZkJlvmStatement;

/** Why a call has no statement: a gas limit the guest cannot read, or a digest past the encoding ceiling. */
export type NoStatement =
  /** The gas limit is not a 64-bit unsigned integer: its sign and its magnitude's bit length, never its digits. */
  | { readonly kind: "GasLimit"; readonly negative: boolean; readonly bits: number }
  /** The program's identity: its canonical encoding passes the ceiling (`Limit` `ProgramEncoding`). */
  | { readonly kind: "Program"; readonly cause: JlvmError }
  /** The input data's commitment passes the ceiling. */
  | { readonly kind: "Input"; readonly cause: TooLarge }
  /** A binding's name is not text (it holds a lone surrogate), or its encoding passes the ceiling. */
  | { readonly kind: "BindingName"; readonly name: Preview; readonly cause: CanonicalError | TooLarge }
  /** A binding's value's commitment passes the ceiling. */
  | { readonly kind: "BindingValue"; readonly name: Preview; readonly cause: TooLarge }
  /** The result's commitment passes the ceiling (no JLVM value reaches it: its weight is capped at 2^24). */
  | { readonly kind: "Result"; readonly cause: TooLarge };

/** Why public values are not a statement (`zk-jlvm.md` section 2). */
export type Undecodable =
  /** They are not canonical CBOR. */
  | { readonly kind: "Cbor"; readonly cause: CanonicalError }
  /** They are not a `zk-jlvm-statement`. */
  | { readonly kind: "Statement"; readonly cause: DecodeFailure }
  /** The decoded statement cannot be encoded again. */
  | { readonly kind: "Encode"; readonly cause: CanonicalError | EncodeError }
  /** They are not the decoded statement's canonical encoding. */
  | { readonly kind: "NotCanonical" }
  /**
   * Their outcome is no error's record: `op` is present exactly for the kinds `Type`, `Arity`, `Arithmetic`, `Domain`
   * and `Crypto`, and `cause` for `Crypto` alone (`zk-jlvm.md` section 2).
   */
  | { readonly kind: "ErrorRecord"; readonly record: models.zkJlvm.ZkJlvmError };

/** A field of a statement, by the key the schema gives it; `version` is not one, as another version does not decode. */
export type StatementField = "language" | "schedule" | "program" | "input" | "bindings" | "gasLimit" | "gasUsed" | "outcome";

/** A field whose committed value is not the call's: `expected`, the call's, and `committed`, the public values'. */
export type Mismatch =
  | { readonly field: "language" | "schedule" | "gasLimit" | "gasUsed"; readonly expected: bigint; readonly committed: bigint }
  | { readonly field: "program" | "input" | "bindings"; readonly expected: Uint8Array; readonly committed: Uint8Array }
  | { readonly field: "outcome"; readonly expected: models.zkJlvm.ZkJlvmOutcome; readonly committed: models.zkJlvm.ZkJlvmOutcome };

/** Why public values are not the statement of a call ({@link checkStatement}). */
export type StatementRefusal =
  /** The public values are not a statement. */
  | { readonly kind: "PublicValues"; readonly cause: Undecodable }
  /** The call has no statement. */
  | { readonly kind: "NoStatement"; readonly cause: NoStatement }
  /** A field of the statement is not the call's. */
  | { readonly kind: "Mismatch"; readonly mismatch: Mismatch };

type Out<T, E> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly error: E };
const ok = <T>(value: T): { readonly ok: true; readonly value: T } => ({ ok: true, value });
const notA = (what: HostType, position: number): { readonly ok: false; readonly error: TypeMismatch } => ({ ok: false, error: argumentType(what, position) });

/**
 * `H(tag) || H(tag)`, the prefix of `taggedHash_SHA-256(tag, ·)`: the tags are ASCII constants of the domain-tag grammar,
 * so each character is its byte, as `ast.ts` reads the program's tag.
 */
function prefix(tag: string): readonly Uint8Array[] {
  const t = digestOf("SHA-256", Uint8Array.from(tag, (c) => c.charCodeAt(0)));
  return [t, t];
}
const INPUT = prefix(INPUT_TAG);
const BINDING = prefix(BINDING_TAG);
const BINDINGS = prefix(BINDINGS_TAG);
const RESULT = prefix(RESULT_TAG);

const concat = (parts: readonly Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  parts.reduce((at, p) => (out.set(p, at), at + p.length), 0);
  return out;
};

/** A call read once, each field guarded and of its type. */
interface Typed {
  readonly program: Program;
  readonly data: Value;
  readonly env: Bindings;
  readonly given: number | bigint;
}

/** A call of its type whose gas limit the guest reads. */
interface Read extends Typed {
  readonly gasLimit: bigint;
}

/**
 * The call, argument `position`, each field read once and guarded and checked as it is read, in O(1), so that no
 * field past one not of its type is read: a `TypeMismatch` for what is not of its type.
 */
function typed(call: ProvedCall, position: number): Out<Typed, TypeMismatch> {
  const given: unknown = call;
  if (typeof given !== "object" || given === null || isRevokedProxy(given)) return notA("record", position);
  const program: unknown = readGuarded(given, "program");
  if (!isProgram(program)) return notA("program", position);
  const data: unknown = readGuarded(given, "data");
  if (!isValue(data)) return notA("value", position);
  const env: unknown = readGuarded(given, "env");
  if (env !== undefined && !isBindings(env)) return notA("bindings", position);
  const limit: unknown = readGuarded(given, "gasLimit");
  if (typeof limit !== "bigint" && (typeof limit !== "number" || !Number.isInteger(limit))) return notA("wholeNumber", position);
  return ok({ program, data, env: env ?? Bindings.none, given: limit });
}

/**
 * A call of its type, its gas limit read as the guest reads it: `GasLimit` for a whole number outside 0 to 2^64 - 1,
 * named by its sign and its magnitude's bit length (measured only then).
 */
function limited(c: Typed): Out<Read, NoStatement> {
  const gasLimit = BigInt(c.given);
  if (gasLimit < 0n || gasLimit > MAX_PROVED_GAS_LIMIT) return { ok: false, error: { kind: "GasLimit", negative: gasLimit < 0n, bits: magnitudeBitsOf(gasLimit) } };
  return ok({ ...c, gasLimit });
}

/** The call, argument 0, of its type ({@link typed}) and with a gas limit the guest reads ({@link limited}). */
function read(call: ProvedCall): Out<Read, TypeMismatch | NoStatement> {
  const t = typed(call, 0);
  return t.ok ? limited(t.value) : t;
}

/** `taggedHash_SHA-256(tag, parts || commit(value))`, the commitment streamed into the hash, or the ceiling it passes. */
function committed(tagged: readonly Uint8Array[], parts: readonly Uint8Array[], value: Value): Out<Uint8Array, TooLarge | TypeMismatch> {
  const d = hashCommitment("SHA-256", [...tagged, ...parts], value);
  return d.ok ? d : { ok: false, error: d.error };
}

/** The program's identity, `Program.id()` under SHA-256; a program whose encoding passes the ceiling has none. */
function programDigest(p: Program): Out<Uint8Array, NoStatement | TypeMismatch> {
  const id = p.id("SHA-256");
  if (id.ok) return id;
  return id.error.kind === "TypeMismatch" ? { ok: false, error: id.error } : { ok: false, error: { kind: "Program", cause: id.error } };
}

/** The input data's digest, `taggedHash_SHA-256(INPUT_TAG, commit(data))`. */
function inputDigest(data: Value): Out<Uint8Array, NoStatement | TypeMismatch> {
  const d = committed(INPUT, [], data);
  if (d.ok) return d;
  return d.error.kind === "TypeMismatch" ? { ok: false, error: d.error } : { ok: false, error: { kind: "Input", cause: d.error } };
}

/**
 * The host bindings' digest: `BINDINGS_TAG` over each binding's `BINDING_TAG` digest of `cbor(name) || commit(value)`,
 * in name order (the bindings' code-point order, which is UTF-8 byte order; a lone surrogate ranks as its own code
 * point). Every name is read as text within the ceiling first, in that order, then every binding's commitment checked
 * against the ceiling, before any is hashed; each is then streamed into its digest.
 */
function bindingsDigest(env: Bindings): Out<Uint8Array, NoStatement | TypeMismatch> {
  const entries = bindingEntries(env);
  const names: Uint8Array[] = [];
  for (const [name] of entries) {
    const text = Value.text(name);
    const encoded = text.ok ? cbor.encode(text.value) : text;
    if (!encoded.ok) return { ok: false, error: { kind: "BindingName", name: Preview.of(name), cause: encoded.error } };
    names.push(encoded.value);
  }
  for (const [name, value] of entries) {
    const fits = commitmentFitsOf(value);
    if (!fits.ok) return { ok: false, error: { kind: "BindingValue", name: Preview.of(name), cause: fits.error } };
  }
  const each: Uint8Array[] = [];
  for (const [i, [name, value]] of entries.entries()) {
    const d = committed(BINDING, [names[i] ?? new Uint8Array()], value);
    if (!d.ok) return d.error.kind === "TypeMismatch" ? { ok: false, error: d.error } : { ok: false, error: { kind: "BindingValue", name: Preview.of(name), cause: d.error } };
    each.push(d.value);
  }
  return ok(digestOf("SHA-256", concat([...BINDINGS, ...each])));
}

/** What a statement commits of a `Crypto` error's cause: its family and that family's kind. */
function causeRecord(c: JlvmCryptoCause): models.zkJlvm.ZkJlvmCause {
  switch (c.kind) {
    case "Signing":
      return { signing: c.error.kind };
    case "Sigma":
      return { sigma: c.error.kind };
    case "Zk":
      return { zk: c.error.kind };
    case "Groth16":
      return { groth16: c.error.kind };
    case "Vrf":
      return { vrf: c.error.kind };
    case "Hash":
      return { hash: c.error.kind };
    case "Merkle":
      return { merkle: c.error.kind };
    case "Trie":
      return { trie: c.error.kind };
    case "Poseidon":
      return { poseidon: c.error.kind };
    case "PoseidonMerkle":
      return { poseidonMerkle: c.error.kind };
  }
}

/**
 * What a statement commits of an error `evaluate` gave (`zk-jlvm.md` section 2): its kind, its `op`, and a `Crypto`
 * error's cause by its family and kind; never its reason. `committedError` reads an error a caller passes; this one is
 * the evaluator's own, of its type.
 */
function errorRecord(e: JlvmError): models.zkJlvm.ZkJlvmError {
  switch (e.kind) {
    case "Malformed":
    case "Limit":
    case "OutOfGas":
      return { error: e.kind };
    case "Type":
    case "Arity":
    case "Arithmetic":
    case "Domain":
      return { error: e.kind, op: e.op };
    case "Crypto":
      return e.cause === undefined ? { error: e.kind, op: e.op } : { error: e.kind, op: e.op, cause: causeRecord(e.cause) };
  }
}

/** Runs the call: the gas it used, and its outcome as the statement commits it. */
function run(c: Read): Out<readonly [bigint, models.zkJlvm.ZkJlvmOutcome], NoStatement | TypeMismatch> {
  const o = evaluate(c.program, c.data, { env: c.env, gasLimit: c.given });
  if (!o.ok) return o;
  const used = BigInt(o.value.gasUsed);
  const r = o.value.result;
  if (!r.ok) return ok([used, errorRecord(r.error)]);
  const d = committed(RESULT, [], r.value);
  if (!d.ok) return d.error.kind === "TypeMismatch" ? { ok: false, error: d.error } : { ok: false, error: { kind: "Result", cause: d.error } };
  return ok([used, { result: d.value }]);
}

const LANGUAGE = BigInt(VERSION);
const SCHEDULE = BigInt(LATEST_SCHEDULE.version);

/**
 * The statement of `call` (`zk-jlvm.md` section 2). A call that is not of its type is a `TypeMismatch`, before anything
 * is computed; one with no statement is refused before it runs when its gas limit, program, data or bindings have none,
 * and after it when its result has none.
 */
export function statement(call: ProvedCall): Result<Statement, NoStatement | TypeMismatch> {
  const c = read(call);
  if (!c.ok) return c;
  const program = programDigest(c.value.program);
  if (!program.ok) return program;
  const input = inputDigest(c.value.data);
  if (!input.ok) return input;
  const bindings = bindingsDigest(c.value.env);
  if (!bindings.ok) return bindings;
  const ran = run(c.value);
  if (!ran.ok) return ran;
  const [gasUsed, outcome] = ran.value;
  return ok({ version: 1n, language: LANGUAGE, schedule: SCHEDULE, program: program.value, input: input.value, bindings: bindings.value, gasLimit: c.value.gasLimit, gasUsed, outcome });
}

/** A statement's canonical CBOR: what the guest commits as its public values. */
export function publicValues(s: Statement): Result<Uint8Array, CanonicalError | EncodeError> {
  const v = models.zkJlvm.ZkJlvmStatement.encode(s);
  return v.ok ? cbor.encode(v.value) : v;
}

/** Whether `e` is a record an error has: `op` exactly for the kinds with a site, and `cause` for `Crypto` alone. */
function isErrorRecord(e: models.zkJlvm.ZkJlvmError): boolean {
  switch (e.error) {
    case "Type":
    case "Arity":
    case "Arithmetic":
    case "Domain":
      return e.op !== undefined && e.cause === undefined;
    case "Crypto":
      return e.op !== undefined;
    case "Malformed":
    case "Limit":
    case "OutOfGas":
      return e.op === undefined && e.cause === undefined;
  }
}

/** `bytes`, already the caller's own, decoded as a statement. */
function decodeOwn(bytes: Uint8Array): Out<Statement, Undecodable> {
  const value = cbor.decode(bytes);
  if (!value.ok) return { ok: false, error: { kind: "Cbor", cause: value.error } };
  const s = models.zkJlvm.ZkJlvmStatement.decode(value.value);
  if (!s.ok) return { ok: false, error: { kind: "Statement", cause: s.error } };
  // one encoding per statement: anything the decoder tolerates that the encoder would not write is refused
  const again = publicValues(s.value);
  if (!again.ok) return { ok: false, error: { kind: "Encode", cause: again.error } };
  const same = again.value.length === bytes.length && again.value.every((b, i) => b === bytes[i]);
  if (!same) return { ok: false, error: { kind: "NotCanonical" } };
  const o = s.value.outcome;
  return "result" in o || isErrorRecord(o) ? s : { ok: false, error: { kind: "ErrorRecord", record: o } };
}

/**
 * Public values decoded as a statement: canonical CBOR of exactly one `zk-jlvm-statement`, nothing before or after,
 * that re-encodes to themselves, and whose outcome, if an error's, is a record an error has. What is not a
 * `Uint8Array` is a `TypeMismatch`; the bytes are copied once (decoding and the re-encoding's comparison read that copy).
 */
export function decodeStatement(bytes: Uint8Array): Result<Statement, Undecodable | TypeMismatch> {
  const own = ownCopy(bytes, UNBOUNDED);
  return own instanceof Uint8Array ? decodeOwn(own) : notA("bytes", 0);
}

const equalBytes = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((x, i) => x === b[i]);

/** Two committed causes are one: the same family and the same kind. */
function sameCause(x: models.zkJlvm.ZkJlvmCause, y: models.zkJlvm.ZkJlvmCause): boolean {
  if ("signing" in x) return "signing" in y && x.signing === y.signing;
  if ("sigma" in x) return "sigma" in y && x.sigma === y.sigma;
  if ("zk" in x) return "zk" in y && x.zk === y.zk;
  if ("groth16" in x) return "groth16" in y && x.groth16 === y.groth16;
  if ("vrf" in x) return "vrf" in y && x.vrf === y.vrf;
  if ("hash" in x) return "hash" in y && x.hash === y.hash;
  if ("merkle" in x) return "merkle" in y && x.merkle === y.merkle;
  if ("trie" in x) return "trie" in y && x.trie === y.trie;
  if ("poseidon" in x) return "poseidon" in y && x.poseidon === y.poseidon;
  return "poseidonMerkle" in y && x.poseidonMerkle === y.poseidonMerkle;
}

/** Two committed outcomes are one: the same result digest, or the same error record. */
function sameOutcome(a: models.zkJlvm.ZkJlvmOutcome, b: models.zkJlvm.ZkJlvmOutcome): boolean {
  if ("result" in a || "result" in b) return "result" in a && "result" in b && equalBytes(a.result, b.result);
  const [x, y] = [a.cause, b.cause];
  return a.error === b.error && a.op === b.op && (x === undefined || y === undefined ? x === y : sameCause(x, y));
}

const mismatched = (m: Mismatch): { readonly ok: false; readonly error: StatementRefusal } => ({ ok: false, error: { kind: "Mismatch", mismatch: m } });
const noStatement = <T>(r: Out<T, NoStatement | TypeMismatch>): Out<T, StatementRefusal | TypeMismatch> =>
  r.ok || r.error.kind === "TypeMismatch" ? (r as Out<T, TypeMismatch>) : { ok: false, error: { kind: "NoStatement", cause: r.error } };

/**
 * Checks that `publicValues` are the statement of `call` (`zk-jlvm.md` section 3), after `groth16_verify` has accepted
 * a proof of them under the guest's key: the statement they decode to, or the first refusal, in this order. The
 * arguments' types first (`TypeMismatch`, in O(1)), then the call's gas limit, then the public values copied once and
 * decoded. The fields the
 * call alone gives are compared next, before it runs, the cheapest first: `language`, `schedule`, `gasLimit`, then the
 * digests `program`, `input` and `bindings`. The call then runs, and `gasUsed` and `outcome` are compared. A field that
 * differs is a `Mismatch` with the call's value and the committed one; a call with no statement is `NoStatement`,
 * where its digest is computed.
 */
export function checkStatement(call: ProvedCall, publicValues: Uint8Array): Result<Statement, StatementRefusal | TypeMismatch> {
  const t = typed(call, 0);
  if (!t.ok) return t;
  if (!isBytes(publicValues)) return notA("bytes", 1);
  const c = limited(t.value);
  if (!c.ok) return { ok: false, error: { kind: "NoStatement", cause: c.error } };
  const own = ownCopy(publicValues, UNBOUNDED);
  if (!(own instanceof Uint8Array)) return notA("bytes", 1);
  const s = decodeOwn(own);
  if (!s.ok) return { ok: false, error: { kind: "PublicValues", cause: s.error } };
  const committed = s.value;
  if (committed.language !== LANGUAGE) return mismatched({ field: "language", expected: LANGUAGE, committed: committed.language });
  if (committed.schedule !== SCHEDULE) return mismatched({ field: "schedule", expected: SCHEDULE, committed: committed.schedule });
  if (committed.gasLimit !== c.value.gasLimit) return mismatched({ field: "gasLimit", expected: c.value.gasLimit, committed: committed.gasLimit });
  const program = noStatement(programDigest(c.value.program));
  if (!program.ok) return program;
  if (!equalBytes(program.value, committed.program)) return mismatched({ field: "program", expected: program.value, committed: committed.program });
  const input = noStatement(inputDigest(c.value.data));
  if (!input.ok) return input;
  if (!equalBytes(input.value, committed.input)) return mismatched({ field: "input", expected: input.value, committed: committed.input });
  const bindings = noStatement(bindingsDigest(c.value.env));
  if (!bindings.ok) return bindings;
  if (!equalBytes(bindings.value, committed.bindings)) return mismatched({ field: "bindings", expected: bindings.value, committed: committed.bindings });
  const ran = noStatement(run(c.value));
  if (!ran.ok) return ran;
  const [gasUsed, outcome] = ran.value;
  if (gasUsed !== committed.gasUsed) return mismatched({ field: "gasUsed", expected: gasUsed, committed: committed.gasUsed });
  if (!sameOutcome(outcome, committed.outcome)) return mismatched({ field: "outcome", expected: outcome, committed: committed.outcome });
  return ok(committed);
}
