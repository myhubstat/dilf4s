/**
 * Metered reading (`Metering.scala`, docs/specs/jlvm.md section 7, "Inputs and results"): the charges a reader asks for,
 * from sizes it knows before the work each pays for, and how a read ends when one is refused. Core prices nothing: the
 * JLVM's allowance does. Internal to this SDK, through `@kd5ujc/dilf4s-core/internal`.
 */
import type { CanonicalError } from "./error.js";
import { err, ok, type Result } from "./result.js";
import { entryCursor, type Value } from "./value.js";

/**
 * A charge a metered reader asks for. `Rational`: a non-integer rational's numerator and denominator, by their encoded
 * widths in bytes (the head argument's 0, 1, 2, 4 or 8 for a part held in its head, a bignum's payload length
 * otherwise), asked once every check of the rational's shape has passed, before the gcd that checks lowest terms.
 * `Exponent`: a JSON number's exponent magnitude, in the units the exponent budget counts (at most the largest scale
 * plus one), asked once the number's text has passed its digit, scale and budget checks, before it is converted; an
 * exponent of 0 asks for none.
 */
export type InputCharge =
  | { readonly kind: "Rational"; readonly numeratorWidth: number; readonly denominatorWidth: number }
  | { readonly kind: "Exponent"; readonly magnitude: number };

/** How a metered read takes a charge, or stops with `S`. */
export interface Allowance<S> {
  take(charge: InputCharge): Result<undefined, S>;
}

/** No bound: every charge is covered. */
export const UNLIMITED: Allowance<never> = Object.freeze({ take: (): Result<undefined, never> => ok(undefined) });

/** Why a metered read did not read its value: the input refused, or a charge the allowance did not cover. */
export type Stopped<S> = { readonly kind: "Refused"; readonly error: CanonicalError } | { readonly kind: "Exhausted"; readonly stop: S };

/** A refusal of the input, as a metered read's. */
export const refusedRead = <S>(error: CanonicalError): Result<never, Stopped<S>> => err({ kind: "Refused", error });

/** A charge refused, as a metered read's. */
export const exhaustedRead = <S>(stop: S): Result<never, Stopped<S>> => err({ kind: "Exhausted", stop });

/** An unlimited read's refusal: no charge stops it. */
export function unlimitedRead<T>(r: Result<T, Stopped<never>>): Result<T, CanonicalError> {
  if (r.ok) return r;
  switch (r.error.kind) {
    case "Refused":
      return err(r.error.error);
    case "Exhausted":
      return r.error.stop;
  }
}

/**
 * The encoded width of a rational's part `n`: a part below 2^64 in magnitude (`n`, or `-1 - n` for a negative one) is
 * held in its head, whose argument takes 0, 1, 2, 4 or 8 bytes; a wider one is a bignum, whose payload is its
 * magnitude's bytes.
 */
export function partWidth(n: bigint): number {
  const m = n < 0n ? -1n - n : n;
  if (m < 24n) return 0;
  if (m < 0x100n) return 1;
  if (m < 0x10000n) return 2;
  if (m < 0x100000000n) return 4;
  if (m < 0x10000000000000000n) return 8;
  return Math.ceil(m.toString(16).length / 2);
}

/**
 * Takes the charge of every non-integer rational `v` holds, as its canonical encoding would state each: the charges a
 * metered decoder takes reading that encoding. The value is walked with an explicit stack, each shared part once per
 * place it occupies, so a caller bounds the walk first (its encoding's length, which is never shorter than the walk).
 */
export function rationals<S>(v: Value, allowance: Allowance<S>): Result<undefined, S> {
  const todo: Value[] = [v];
  for (let next = todo.pop(); next !== undefined; next = todo.pop()) {
    switch (next.kind) {
      case "rational": {
        const t = allowance.take({ kind: "Rational", numeratorWidth: partWidth(next.numerator), denominatorWidth: partWidth(next.denominator) });
        if (!t.ok) return t;
        break;
      }
      case "array":
        for (const item of next.items) todo.push(item);
        break;
      case "map": {
        const cursor = entryCursor(next);
        for (let e = cursor(); e !== undefined; e = cursor()) todo.push(e.value);
        break;
      }
      case "null":
      case "bool":
      case "int":
      case "text":
      case "bytes":
        break;
    }
  }
  return ok(undefined);
}

/**
 * The UTF-8 length of `s` if it is at most `max`, counting each unpaired surrogate as the 3 bytes of its code unit's
 * form (as an encoder charges text before checking it); otherwise `Err` of the length counted when it passed `max`.
 * The walk stops there, so it never reads more than `max` bytes' worth of `s`: every unit is at least a byte, so a
 * text of more units than `max` is refused at once.
 */
export function textLengthWithin(s: string, max: number): Result<number, number> {
  if (s.length > max) return err(s.length);
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const u = s.charCodeAt(i);
    if (u < 0x80) n += 1;
    else if (u < 0x800) n += 2;
    else if (u >= 0xd800 && u <= 0xdbff && i + 1 < s.length && (s.charCodeAt(i + 1) & 0xfc00) === 0xdc00) {
      n += 4;
      i++;
    } else n += 3;
    if (n > max) return err(n);
  }
  return ok(n);
}
