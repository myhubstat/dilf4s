/**
 * The input charges of one evaluation or one read, in their normative order (`Reading.scala`, jlvm.md section 7, "The
 * order of an evaluation"): the program's bytes and then the data's, from their lengths before any byte is read; the
 * program read, each literal's exponent (text) or non-integer rational (an encoding) charged as the reader reaches it,
 * then its checks; the data read the same way. A refusal keeps the gas the charges before it took; a charge past the
 * limit is `OutOfGas`, with the whole limit used.
 */
import type { CanonicalError, Result, TypeMismatch, Value } from "@kd5ujc/dilf4s-core";
import { argumentType, decodeMetered, encodedLengthUpTo, ownCopy, parseMetered, rationals, textLengthWithin, UNBOUNDED, type Allowance, type InputCharge, type Stopped } from "@kd5ujc/dilf4s-core/internal";

import { canonicalError, fromCanonicalValue, type Program } from "./ast.js";
import { malformed, type JlvmError } from "./error.js";
import type { Checked } from "./node.js";
import { plus, times, type IoCharges } from "./gas.js";
import { exponentCharge, rationalsCharge, rationalUnits } from "./io-charges.js";
import { fromCanonicalJson, surfaceProgram } from "./surface.js";

/** The key the constructor takes, private to this module: without it, what it builds is no input. */
const KEY: unique symbol = Symbol("input");

/** What an {@link Input} holds: text, or bytes this package owns. */
export type Given = { readonly kind: "text"; readonly text: string } | { readonly kind: "cbor"; readonly bytes: Uint8Array };

// set once, by the static block
let isInputOf!: (x: object) => boolean;
let givenOf!: (i: Input) => Given;

/**
 * A program or data as a host gives it: JSON text ({@link Input.text}), or canonical CBOR ({@link Input.cbor}). An
 * evaluation is charged for it as given (jlvm.md section 7, "Inputs and results"): per byte of its text's UTF-8 or of
 * its encoding, from the length alone before any byte is read, then each literal's exponent as text is parsed, or each
 * non-integer rational as an encoding is decoded. Made only by its two constructors.
 */
export class Input {
  readonly #given: Given;
  /** Whether a constructor made it, with its key: JavaScript can call a private constructor. */
  readonly #made: boolean;
  private constructor(key: symbol, given: Given) {
    this.#made = key === KEY;
    this.#given = this.#made ? given : { kind: "text", text: "" };
    Object.freeze(this);
  }

  static {
    isInputOf = (x) => #made in x && x.#made;
    givenOf = (i) => i.#given;
  }

  /** JSON text, read when an evaluation reaches it. Text that is not a string is a `TypeMismatch`. */
  static text(text: string): Result<Input, TypeMismatch> {
    return typeof (text as unknown) === "string" ? { ok: true, value: new Input(KEY, { kind: "text", text }) } : { ok: false, error: argumentType("text", 0) };
  }

  /**
   * Canonical CBOR, copied once, now, so what an evaluation reads is what was given; decoded when an evaluation reaches
   * it. Bytes that are not a `Uint8Array` are a `TypeMismatch`.
   */
  static cbor(bytes: Uint8Array): Result<Input, TypeMismatch> {
    const owned = ownCopy(bytes, UNBOUNDED);
    return owned instanceof Uint8Array ? { ok: true, value: new Input(KEY, { kind: "cbor", bytes: owned }) } : { ok: false, error: argumentType("bytes", 0) };
  }
}

Object.freeze(Input);
Object.freeze(Input.prototype);

/** Whether `x` is an {@link Input} this package made: its private field, never its prototype. O(1). */
export const isInput = (x: unknown): x is Input => typeof x === "object" && x !== null && isInputOf(x);

/** What an input holds. */
export const given = (i: Input): Given => givenOf(i);

/**
 * What a program's read was charged, in units no schedule prices: its bytes as given, the units of
 * `(GCD_LIMBS + L(n) + L(d))^2` of its non-integer rationals (an encoding's) and the units of its literals' exponents
 * (a text's). Every evaluation of a compiled program charges them again, at once.
 */
export interface ChargeBasis {
  readonly bytes: number;
  readonly rationalUnits: number;
  readonly exponentUnits: number;
}

/** An input refused, or a gas limit, with the gas the charges before the refusal took: the limit when it is `OutOfGas`. */
export interface Refused {
  readonly kind: "Refused";
  readonly error: JlvmError;
  readonly gasUsed: number;
}

/** A charge past the limit: the sum it would reach. */
interface Exhausted {
  readonly required: number;
}

/** `io`'s charges against `limit`, and the units the reads have asked for. */
export class Meter implements Allowance<Exhausted> {
  #used = 0;
  #rationalUnits = 0;
  #exponentUnits = 0;

  constructor(
    readonly io: IoCharges,
    readonly limit: number,
  ) {}

  get used(): number {
    return this.#used;
  }

  /** The basis of a program of `bytes` bytes whose read asked for the units taken. */
  basis(bytes: number): ChargeBasis {
    return Object.freeze({ bytes, rationalUnits: this.#rationalUnits, exponentUnits: this.#exponentUnits });
  }

  take(charge: InputCharge): Result<undefined, Exhausted> {
    switch (charge.kind) {
      case "Rational": {
        const units = rationalUnits(charge.numeratorWidth, charge.denominatorWidth);
        const spent = this.spend(rationalsCharge(this.io, units));
        if (spent.ok) this.#rationalUnits = plus(this.#rationalUnits, units);
        return spent;
      }
      case "Exponent": {
        const spent = this.spend(exponentCharge(this.io, charge.magnitude));
        if (spent.ok) this.#exponentUnits = plus(this.#exponentUnits, charge.magnitude);
        return spent;
      }
    }
  }

  spend(gas: number): Result<undefined, Exhausted> {
    const after = plus(this.#used, gas);
    if (after > this.limit) return { ok: false, error: { required: after } };
    this.#used = after;
    return { ok: true, value: undefined };
  }

  /** A compiled program's units, charged at once, as its read charged them. */
  again(basis: ChargeBasis): Result<undefined, Refused> {
    const spent = this.spend(plus(rationalsCharge(this.io, basis.rationalUnits), exponentCharge(this.io, basis.exponentUnits)));
    if (!spent.ok) return { ok: false, error: this.exhausted(spent.error) };
    this.#rationalUnits = basis.rationalUnits;
    this.#exponentUnits = basis.exponentUnits;
    return spent;
  }

  /** What `rate` pays for with what is left: every length, at a rate of 0. */
  payable(rate: number): number {
    return rate === 0 ? UNBOUNDED : Math.floor((this.limit - this.#used) / rate);
  }

  /** A charge of `rate` per byte of a length measured within what it pays for: `Err` of a length past that. */
  bytes(rate: number, measured: Result<number, number>): Result<number, Refused> {
    if (!measured.ok) return { ok: false, error: this.exhausted({ required: plus(this.#used, times(rate, measured.error)) }) };
    const spent = this.spend(times(rate, measured.value));
    return spent.ok ? { ok: true, value: measured.value } : { ok: false, error: this.exhausted(spent.error) };
  }

  /** An input's bytes, measured within what `rate` pays for, and charged. */
  input(rate: number, input: Given): Result<number, Refused> {
    switch (input.kind) {
      case "text":
        return this.bytes(rate, textLengthWithin(input.text, this.payable(rate)));
      case "cbor": {
        const n = input.bytes.length;
        return this.bytes(rate, n <= this.payable(rate) ? { ok: true, value: n } : { ok: false, error: n });
      }
    }
  }

  exhausted(e: Exhausted): Refused {
    return { kind: "Refused", error: { kind: "OutOfGas", required: e.required, available: this.limit }, gasUsed: this.limit };
  }

  /** `error`, keeping the gas taken before it. */
  refused(error: JlvmError): Refused {
    return { kind: "Refused", error, gasUsed: this.#used };
  }

  /** A metered read's end, as an evaluation's: a refusal keeps the gas taken before it; a charge refused, the limit. */
  settled<T>(read: Result<T, Stopped<Exhausted>>, refusal: (e: CanonicalError) => JlvmError): Result<T, Refused> {
    if (read.ok) return read;
    switch (read.error.kind) {
      case "Refused":
        return { ok: false, error: this.refused(refusal(read.error.error)) };
      case "Exhausted":
        return { ok: false, error: this.exhausted(read.error.stop) };
    }
  }
}

/** A program as given to an evaluation. */
export type GivenProgram =
  | { readonly t: "source"; readonly given: Given }
  | { readonly t: "value"; readonly program: Program }
  | { readonly t: "ready"; readonly basis: ChargeBasis; readonly checked: Checked };

/** What a read of a program ends in before it is compiled: a program, or a compiled one's checked form. */
export type ProgramRead = { readonly t: "read"; readonly program: Program } | { readonly t: "ready"; readonly checked: Checked };

/** Data as given to an evaluation. */
export type GivenData = { readonly t: "source"; readonly given: Given } | { readonly t: "value"; readonly value: Value };

/** A program's bytes as given, measured within what `programByte` pays for, and charged (step 4). */
export function programBytes(meter: Meter, program: GivenProgram): Result<number, Refused> {
  const rate = meter.io.programByte;
  switch (program.t) {
    case "source":
      return meter.input(rate, program.given);
    case "value":
      return meter.bytes(rate, encodedLengthUpTo(program.program.canonical(), meter.payable(rate)));
    case "ready":
      return meter.bytes(rate, { ok: true, value: program.basis.bytes });
  }
}

/** Data's bytes as given, measured within what `dataByte` pays for, and charged (step 4). */
export function dataBytes(meter: Meter, data: GivenData): Result<number, Refused> {
  const rate = meter.io.dataByte;
  switch (data.t) {
    case "source":
      return meter.input(rate, data.given);
    case "value":
      // a value whose encoding no charge pays for is not measured: its weight may count a shared part many times
      if (rate === 0 && meter.io.inputRationalLimbs2 === 0) return { ok: true, value: 0 };
      return meter.bytes(rate, encodedLengthUpTo(data.value, meter.payable(rate)));
  }
}

/** A program's text or encoding read, each charge as its reader reaches it, then its section 1 checks. */
export function source(meter: Meter, input: Given): Result<Program, Refused> {
  switch (input.kind) {
    case "text": {
      const read = meter.settled(parseMetered(input.text, meter), canonicalError);
      if (!read.ok) return read;
      const p = surfaceProgram(input.text);
      return p.ok ? p : { ok: false, error: meter.refused(p.error) };
    }
    case "cbor": {
      const read = meter.settled(decodeMetered(input.bytes, meter), canonicalError);
      if (!read.ok) return read;
      const p = fromCanonicalValue(read.value);
      return p.ok ? p : { ok: false, error: meter.refused(p.error) };
    }
  }
}

/** The program read, each charge as its reader reaches it, then its section 1 checks (step 5): a compiled one's units charged at once. */
export function program(meter: Meter, given: GivenProgram): Result<ProgramRead, Refused> {
  switch (given.t) {
    case "source": {
      const p = source(meter, given.given);
      return p.ok ? { ok: true, value: { t: "read", program: p.value } } : p;
    }
    case "value": {
      const r = rationals(given.program.canonical(), meter);
      return r.ok ? { ok: true, value: { t: "read", program: given.program } } : { ok: false, error: meter.exhausted(r.error) };
    }
    case "ready": {
      const r = meter.again(given.basis);
      return r.ok ? { ok: true, value: { t: "ready", checked: given.checked } } : r;
    }
  }
}

/** Data's refusal: `Malformed` `Data`. */
const dataRefused = (cause: CanonicalError): JlvmError => malformed({ kind: "Data", cause });

/** The data read, each charge as its reader reaches it (step 6): a refusal is `Malformed` `Data`. */
export function data(meter: Meter, given: GivenData): Result<Value, Refused> {
  if (given.t === "value") {
    if (meter.io.inputRationalLimbs2 === 0) return { ok: true, value: given.value };
    const r = rationals(given.value, meter);
    return r.ok ? { ok: true, value: given.value } : { ok: false, error: meter.exhausted(r.error) };
  }
  switch (given.given.kind) {
    case "text": {
      const read = meter.settled(parseMetered(given.given.text, meter), dataRefused);
      if (!read.ok) return read;
      const v = fromCanonicalJson(read.value);
      return v.ok ? v : { ok: false, error: meter.refused(dataRefused(v.error)) };
    }
    case "cbor":
      return meter.settled(decodeMetered(given.given.bytes, meter), dataRefused);
  }
}

/** The units of `(GCD_LIMBS + L(n) + L(d))^2` of the non-integer rationals in `form`, as a read of its encoding would ask for them. */
export function rationalUnitsOf(form: Value): number {
  let units = 0;
  const counting: Allowance<never> = {
    take(charge: InputCharge): Result<undefined, never> {
      if (charge.kind === "Rational") units = plus(units, rationalUnits(charge.numeratorWidth, charge.denominatorWidth));
      return { ok: true, value: undefined };
    },
  };
  rationals(form, counting);
  return units;
}
