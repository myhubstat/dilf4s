/**
 * The dilf4s JLVM: a strict, deterministic, gas-metered expression language for ledgers, written in JsonLogic syntax
 * (language version 1, gas schedule version 3). The normative specification is `docs/specs/jlvm.md`; the conformance
 * vectors `shared/vectors/jlvm_v5.json` are part of it, and the Scala implementation (`lang/scala/jlvm/`) is the reference.
 *
 * A result is a function of the program, the input data, the host bindings, the gas limit, the language version and
 * the gas schedule; an evaluation reports the gas it used whether it succeeds or fails.
 * - {@link parse} reads a program's JSON surface into a {@link Program}, bounded in size and depth, with exactly one
 *   canonical form; {@link fromCanonical} and {@link decode} read that form back. {@link compile} checks its special
 *   forms, and reads a program as given ({@link Input}), metered as an evaluation's read of it is.
 * - {@link evaluate} reads a program and data as given and runs the program on an explicit continuation stack,
 *   charging every input byte, literal exponent and rational, every unit of work and the result before each is read,
 *   done or returned.
 * - The cryptographic and proof operations (section 6) run on `@kd5ujc/dilf4s-signing`, `@kd5ujc/dilf4s-proofs` and
 *   core's hashing.
 * - {@link statement} computes a proved call's statement, what the SP1 guest commits for it, and {@link checkStatement}
 *   checks a proof's public values against a call (`docs/specs/zk-jlvm.md`).
 *
 * Library functions never throw: every failure is a typed result, and an argument of the wrong type (from JavaScript,
 * or a cast) is a `TypeMismatch`, checked before it is read.
 */
import { isValue, Preview, type HostType, type MapValue, type Result, type TypeMismatch, type Value } from "@kd5ujc/dilf4s-core";
import { argumentType, encodedLengthUpTo, isRevokedProxy, readGuarded, UNBOUNDED } from "@kd5ujc/dilf4s-core/internal";

import { decodeProgram, fromCanonicalValue, isProgram, Program } from "./ast.js";
import { Bindings, firstNotText, isBindings } from "./bindings.js";
import { committedError, limit as limitError, malformed, messageOf, siteOf, toWire } from "./error.js";
import { ALL_OPS, CRYPTO_OPS, FORM_OPS, isCrypto, isForm, isStrict, isVariadic, opFromWire, opNamed } from "./op.js";
import type { JlvmError, LimitReason } from "./error.js";
import { DEFAULT_GAS_LIMIT, LATEST_SCHEDULE, MAX_GAS_LIMIT, SCHEDULE_V3, type GasSchedule } from "./gas.js";
import { dataCharge, exponentCharge, IO_CHARGES_V3, IO_FREE, programCharge, rationalCharge, rationalUnits, resultCharge } from "./io-charges.js";
import { run, type Warning } from "./machine.js";
import { compile as compileNode, type Checked } from "./node.js";
import { checkStatement, decodeStatement, publicValues, statement } from "./proved.js";
import { data as readData, dataBytes, given, Input, isInput, Meter, program as readProgram, programBytes, rationalUnitsOf, source, type ChargeBasis, type GivenData, type GivenProgram, type Refused } from "./reading.js";
import { renderProgram } from "./render.js";
import { parseData, parseProgram } from "./surface.js";

export { Bindings, isBindings, type BindingsError, type DuplicateName } from "./bindings.js";
export { MAX_CANONICAL_WEIGHT, MAX_PROGRAM_DEPTH, MAX_PROGRAM_SIZE, MAX_SURFACE_DEPTH, PROGRAM_TAG, Program, VERSION } from "./ast.js";
export type {
  ArgumentCount,
  ArithmeticReason,
  CallName,
  Construct,
  CryptoFamily,
  CryptoFault,
  CryptoReason,
  DomainReason,
  Expected,
  FamilyError,
  JlvmCryptoCause,
  JlvmError,
  JlvmErrorKind,
  JlvmSite,
  JlvmWireError,
  LimitReason,
  MalformedReason,
  PathRefusal,
  Refusal,
  RemovedOp,
  Role,
  TreeHead,
  TypeReason,
  ValueKind,
} from "./error.js";
export { committedError, messageOf, NOT_A_JLVM_ERROR, siteOf, toWire } from "./error.js";
export { DEFAULT_GAS_LIMIT, GCD_LIMBS, LATEST_SCHEDULE, MAX_GAS_LIMIT, RENDER_LIMBS, SCHEDULE_V3, type GasSchedule, type Merging, type OpCost, type Rate, type Search, type SizeUnit } from "./gas.js";
export { dataCharge, exponentCharge, IO_CHARGES_V3, programCharge, rationalCharge, rationalUnits, resultCharge, type IoCharges } from "./io-charges.js";
export { MAX_WARNINGS, type Warning } from "./machine.js";
export { Input, type ChargeBasis, type Refused } from "./reading.js";
export { ALL_OPS, CRYPTO_OPS, FORM_OPS, isCrypto, isForm, isStrict, isVariadic, opFromWire, opNamed, type CryptoOp, type FormOp, type JlvmOp, type StrictOp, type VariadicOp } from "./op.js";
export { MAX_EXPONENT, MAX_INT_BYTES } from "./ops.js";
export { MAX_DEDUP_ELEMENTS, MAX_NUMBER_BITS, MAX_RESULT_WEIGHT } from "./values.js";
export {
  BINDING_TAG,
  BINDINGS_TAG,
  checkStatement,
  decodeStatement,
  INPUT_TAG,
  MAX_PROVED_GAS_LIMIT,
  publicValues,
  RESULT_TAG,
  statement,
  type Mismatch,
  type NoStatement,
  type ProvedCall,
  type Statement,
  type StatementField,
  type StatementRefusal,
  type Undecodable,
} from "./proved.js";

/** The refusal of the argument at `position` that is not `what`. */
const notA = (what: HostType, position: number): { readonly ok: false; readonly error: TypeMismatch } => ({ ok: false, error: argumentType(what, position) });

/** Parses a program from its JSON surface text (jlvm.md section 1). Text that is not a string is a `TypeMismatch`. */
export function parse(text: string): Result<Program, JlvmError | TypeMismatch> {
  return typeof (text as unknown) === "string" ? parseProgram(text) : notA("text", 0);
}

/**
 * Parses input data or a host binding from its JSON surface text: canonical JSON, with `0x`-hex strings as bytes. Text
 * that is not a string is a `TypeMismatch`.
 */
export function parseValue(text: string): Result<Value, JlvmError | TypeMismatch> {
  return typeof (text as unknown) === "string" ? parseData(text) : notA("text", 0);
}

/**
 * A program's surface text (jlvm.md section 1): exact, so {@link parse} reads it back as the same program. A literal
 * holding `0x`-hex text, or a non-terminating rational, has no surface form and is `Malformed`. Something that is not
 * a {@link Program} is a `TypeMismatch`.
 */
export function render(program: Program): Result<string, JlvmError | TypeMismatch> {
  return isProgram(program) ? renderProgram(program) : notA("program", 0);
}

/** The program a canonical form (`shared/schemas/jlvm.cddl`) denotes; something that is not a canonical value is a `TypeMismatch`. */
export function fromCanonical(value: Value): Result<Program, JlvmError | TypeMismatch> {
  return isValue(value) ? fromCanonicalValue(value) : notA("value", 0);
}

/** The program a canonical CBOR encoding denotes; bytes that are not a `Uint8Array` are a `TypeMismatch`. */
export function decode(bytes: Uint8Array): Result<Program, JlvmError | TypeMismatch> {
  return decodeProgram(bytes);
}

/** The key {@link Compiled}'s constructor takes, private to this module. */
const COMPILED: unique symbol = Symbol("compiled");

// set once, by Compiled's static block
let makeCompiled!: (p: Program, c: Checked, b: ChargeBasis) => Compiled;
let checkedOf!: (c: Compiled) => Checked;
let isCompiledOf!: (x: object) => boolean;

/**
 * A program checked for evaluation: its special forms are well-formed. It keeps what its read was charged
 * ({@link ChargeBasis}), which every evaluation of it charges again. Made only by {@link compile}.
 */
export class Compiled {
  readonly #program: Program;
  readonly #checked: Checked;
  readonly #basis: ChargeBasis;
  /** Whether {@link compile} made it, with its key: JavaScript can call a private constructor. */
  readonly #made: boolean;
  private constructor(key: symbol, program: Program, checked: Checked, basis: ChargeBasis) {
    this.#made = key === COMPILED;
    this.#program = program;
    this.#checked = checked;
    this.#basis = basis;
    Object.freeze(this);
  }

  static {
    makeCompiled = (p, c, b) => new Compiled(COMPILED, p, c, b);
    checkedOf = (c) => c.#checked;
    isCompiledOf = (x) => #made in x && x.#made;
  }

  /** The program. */
  get program(): Program {
    return this.#program;
  }

  /** What its read was charged, which each evaluation of it charges again. */
  get basis(): ChargeBasis {
    return this.#basis;
  }
}

Object.freeze(Compiled);
Object.freeze(Compiled.prototype);

const isCompiled = (x: unknown): x is Compiled => typeof x === "object" && x !== null && isCompiledOf(x);

/** How to read a program as given: the gas limit and the schedule, as {@link EvaluateOptions} gives them. */
export interface ReadOptions {
  /** The gas limit: a whole number or a bigint, {@link DEFAULT_GAS_LIMIT} unless given; see {@link EvaluateOptions.gasLimit}. */
  readonly gasLimit?: number | bigint;
  /** The gas schedule: one of the published schedules, {@link LATEST_SCHEDULE} unless given. */
  readonly schedule?: GasSchedule;
}

/** What an options object gives: the bindings (an evaluation's), the gas limit and the schedule. */
interface Chosen {
  readonly env: Bindings | MapValue | undefined;
  readonly gasLimit: number | bigint;
  readonly schedule: GasSchedule;
}

/**
 * What `options` gives, each field read once, guarded, and checked in order (the bindings when `withEnv`, then the gas
 * limit, then the schedule); or the refusal of the options at `position`.
 */
function chosen(options: unknown, position: number, withEnv: boolean): Result<Chosen, TypeMismatch> {
  // an object, read once per field, each read guarded: a revoked Proxy (or one a getter revoked meanwhile) is refused
  if (typeof options !== "object" || options === null || isRevokedProxy(options)) return notA("options", position);
  const bindings: unknown = withEnv ? readGuarded(options, "env") : undefined;
  const limit: unknown = readGuarded(options, "gasLimit");
  const schedule: unknown = readGuarded(options, "schedule");
  const gasLimit = limit === undefined ? DEFAULT_GAS_LIMIT : limit;
  let env: Bindings | MapValue | undefined;
  if (bindings === undefined || isBindings(bindings)) env = bindings;
  else if (isValue(bindings) && bindings.kind === "map") env = bindings;
  else return notA("bindings", position);
  if (typeof gasLimit !== "bigint" && (typeof gasLimit !== "number" || !Number.isInteger(gasLimit))) return notA("wholeNumber", position);
  const published = SCHEDULES.find((s) => s === (schedule === undefined ? LATEST_SCHEDULE : schedule));
  if (published === undefined) return notA("gasSchedule", position);
  return { ok: true, value: { env, gasLimit, schedule: published } };
}

/**
 * Checks a program's special forms (`if`, `let`, the callbacks), its `let` names, and its spreads: these are
 * `Malformed`. A {@link Program} given as a value has the basis of its canonical form: that encoding's length, and its
 * non-integer rationals' units, as a read of the encoding would charge them (jlvm.md section 7).
 *
 * An {@link Input} is read first, metered as an evaluation's read of it is: a limit below zero or over
 * {@link MAX_GAS_LIMIT} is `Limit`, with no gas used; then the program's bytes are charged from its length, before any
 * is read (`OutOfGas` past the limit); then each literal's exponent (text) or non-integer rational (an encoding) as the
 * reader reaches it; then the program's checks and its compilation. A refusal keeps the gas the charges before it took
 * ({@link Refused}). The result keeps the units charged, which each evaluation of it charges again.
 *
 * Something that is neither a {@link Program} nor an {@link Input}, or options of the wrong type, is a `TypeMismatch`.
 */
export function compile(program: Program): Result<Compiled, JlvmError | TypeMismatch>;
export function compile(program: Input, options?: ReadOptions): Result<Compiled, Refused | TypeMismatch>;
export function compile(program: Program | Input, options: ReadOptions = {}): Result<Compiled, JlvmError | Refused | TypeMismatch> {
  if (isProgram(program)) {
    const checked = compileNode(program);
    if (!checked.ok) return checked;
    const form = program.canonical();
    const bytes = encodedLengthUpTo(form, UNBOUNDED);
    const basis: ChargeBasis = Object.freeze({ bytes: bytes.ok ? bytes.value : bytes.error, rationalUnits: rationalUnitsOf(form), exponentUnits: 0 });
    return { ok: true, value: makeCompiled(program, checked.value, basis) };
  }
  if (!isInput(program)) return notA("programSource", 0);
  const read = chosen(options, 1, false);
  if (!read.ok) return read;
  const admitted = admit(read.value.gasLimit);
  if (!admitted.ok) return { ok: false, error: { kind: "Refused", error: limitError(admitted.error), gasUsed: 0 } };
  const meter = new Meter(read.value.schedule.io ?? IO_FREE, admitted.value);
  const input = given(program);
  const bytes = programBytes(meter, { t: "source", given: input });
  if (!bytes.ok) return bytes;
  const p = source(meter, input);
  if (!p.ok) return p;
  const checked = compileNode(p.value);
  return checked.ok ? { ok: true, value: makeCompiled(p.value, checked.value, meter.basis(bytes.value)) } : { ok: false, error: meter.refused(checked.error) };
}

/** How to evaluate. */
export interface EvaluateOptions {
  /**
   * The host bindings, read as `$name` (e.g. `$ordinal`); `let` and callback bindings shadow them. {@link Bindings} can
   * bind a name to null, which then reads as null where an unbound name is `Malformed`; a core `MapValue` binds the
   * names it holds, none of them to null. Either way names are compared, never hashed. They are never charged.
   */
  readonly env?: Bindings | MapValue;
  /**
   * The gas limit: a whole number or a bigint, {@link DEFAULT_GAS_LIMIT} unless given. One below zero or over
   * {@link MAX_GAS_LIMIT} is `Limit`, with no gas used, named by the exact integer given: a bigint is never rounded, so
   * a limit past 2^53 - 1 that a number cannot hold exactly is given as a bigint.
   */
  readonly gasLimit?: number | bigint;
  /** The gas schedule: one of the published schedules, {@link LATEST_SCHEDULE} unless given. */
  readonly schedule?: GasSchedule;
}

/** The result of an evaluation: the gas it used, whether it succeeded or failed; the value or the error; and the warnings. Out of gas, the whole limit is used. */
export interface Outcome {
  /** The gas used. */
  readonly gasUsed: number;
  /** The value, or the error. */
  readonly result: Result<Value, JlvmError>;
  /** Lint warnings, distinct, at most {@link MAX_WARNINGS}. */
  readonly warnings: readonly Warning[];
}

const SCHEDULES: readonly GasSchedule[] = [SCHEDULE_V3];

const MAX_GAS_LIMIT_EXACT = BigInt(MAX_GAS_LIMIT);

/**
 * A gas limit within [0, 2^53 - 1], as a number; outside it `Limit`, as in every language, checked before anything is
 * read: a negative one (a host's arithmetic gone below zero), or one over the maximum, named by the exact integer given
 * (a whole number is the integer it holds, a bigint is never rounded), converted to a number only within range.
 */
function admit(limit: number | bigint): Result<number, LimitReason> {
  if (typeof limit === "number") {
    if (limit < 0) return { ok: false, error: { kind: "NegativeGas", requested: BigInt(limit) } };
    return limit > MAX_GAS_LIMIT ? { ok: false, error: { kind: "GasRange", requested: BigInt(limit), max: MAX_GAS_LIMIT } } : { ok: true, value: limit };
  }
  if (limit < 0n) return { ok: false, error: { kind: "NegativeGas", requested: limit } };
  return limit > MAX_GAS_LIMIT_EXACT ? { ok: false, error: { kind: "GasRange", requested: limit, max: MAX_GAS_LIMIT } } : { ok: true, value: Number(limit) };
}

/** An evaluation refused before its run, with the gas the charges before the refusal took. */
const refusedOutcome = (r: Refused): Result<Outcome, TypeMismatch> => ({ ok: true, value: { gasUsed: r.gasUsed, result: { ok: false, error: r.error }, warnings: [] } });

/**
 * Evaluates `program` against `data`, in jlvm.md section 7's order: the limit, then the bindings' names, with no gas used;
 * the program's bytes and then the data's, from their lengths; the program read, then the data, each charge as its reader reaches it; the
 * program compiled; the run; the result's charge. Each refusal keeps the gas taken before it; out of gas, the whole
 * limit is used.
 *
 * Each is charged as given: an {@link Input} as its text or encoding; a {@link Program} or a value as its canonical
 * encoding would be (that length, and its non-integer rationals); a {@link Compiled} program as its
 * {@link ChargeBasis}. An argument of the wrong type (a `program` that is none of these, `data` that is neither a
 * canonical value nor an {@link Input}, options whose `env` is neither {@link Bindings} nor a map, a gas limit that is
 * neither a whole number nor a bigint, an unpublished schedule) is a `TypeMismatch`, before anything is read. A gas
 * limit below zero or over {@link MAX_GAS_LIMIT} is an outcome, `Limit` with no gas used; then a binding's name that is
 * not text (it holds a lone surrogate, which {@link Bindings} can hold and a map cannot) is `Malformed` `BindingName`,
 * the first such name in code-point order, previewed, with no gas used (jlvm.md section 4.1). A name bound twice is
 * refused when the {@link Bindings} are made, as `DuplicateKey`.
 */
export function evaluate(program: Program | Compiled | Input, data: Value | Input, options: EvaluateOptions = {}): Result<Outcome, TypeMismatch> {
  if (!isProgram(program) && !isCompiled(program) && !isInput(program)) return notA("givenProgram", 0);
  if (!isValue(data) && !isInput(data)) return notA("givenData", 1);
  const read = chosen(options, 2, true);
  if (!read.ok) return read;
  const { env: bindings, gasLimit, schedule } = read.value;
  const admitted = admit(gasLimit);
  if (!admitted.ok) return refusedOutcome({ kind: "Refused", error: limitError(admitted.error), gasUsed: 0 });
  // a map's keys are text; bindings' names may not be
  const unbindable = bindings !== undefined && isBindings(bindings) ? firstNotText(bindings) : undefined;
  if (unbindable !== undefined) return refusedOutcome({ kind: "Refused", error: malformed({ kind: "BindingName", name: Preview.of(unbindable) }), gasUsed: 0 });
  const meter = new Meter(schedule.io ?? IO_FREE, admitted.value);
  const givenProgram: GivenProgram = isInput(program)
    ? { t: "source", given: given(program) }
    : isCompiled(program)
      ? { t: "ready", basis: program.basis, checked: checkedOf(program) }
      : { t: "value", program };
  const givenData: GivenData = isInput(data) ? { t: "source", given: given(data) } : { t: "value", value: data };
  const programCharged = programBytes(meter, givenProgram);
  if (!programCharged.ok) return refusedOutcome(programCharged.error);
  const dataCharged = dataBytes(meter, givenData);
  if (!dataCharged.ok) return refusedOutcome(dataCharged.error);
  const p = readProgram(meter, givenProgram);
  if (!p.ok) return refusedOutcome(p.error);
  const value = readData(meter, givenData);
  if (!value.ok) return refusedOutcome(value.error);
  let checked: Checked;
  switch (p.value.t) {
    case "ready":
      checked = p.value.checked;
      break;
    case "read": {
      const compiled = compileNode(p.value.program);
      if (!compiled.ok) return refusedOutcome(meter.refused(compiled.error));
      checked = compiled.value;
      break;
    }
  }
  const ran = run(schedule, checked, value.value, bindings, admitted.value, meter.used);
  return { ok: true, value: { gasUsed: ran.used, result: ran.result, warnings: ran.warnings } };
}

// every export frozen, and everything it holds: its functions, their prototype objects, a class's methods, and the
// lists, tables and schedule (which freeze themselves where they are defined), so no caller can change what another
// evaluation reads, or hang state on the package. An explicit stack; the exports form a small tree of the package's
// own objects, and a core value they hold is frozen already
// every export that is an object or a function, listed here (a test checks that none is missed)
const freezing: unknown[] = [parse, parseValue, render, fromCanonical, decode, compile, evaluate, Compiled, Input, Bindings, isBindings, Program, siteOf, messageOf, toWire, committedError, statement, checkStatement, decodeStatement, publicValues, SCHEDULE_V3, IO_CHARGES_V3, programCharge, dataCharge, rationalCharge, rationalUnits, exponentCharge, resultCharge, ALL_OPS, CRYPTO_OPS, FORM_OPS, isCrypto, isForm, isStrict, isVariadic, opFromWire, opNamed];
const frozenAlready = new WeakSet();
for (let x = freezing.pop(); x !== undefined; x = freezing.pop()) {
  if (typeof x !== "object" && typeof x !== "function") continue;
  if (x === null || frozenAlready.has(x)) continue;
  frozenAlready.add(x);
  Object.freeze(x);
  for (const k of Reflect.ownKeys(x)) {
    const v: unknown = Object.getOwnPropertyDescriptor(x, k)?.value;
    if ((typeof v === "object" && v !== null) || typeof v === "function") freezing.push(v);
  }
}
