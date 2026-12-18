/**
 * Schedule v3's charges for what an evaluation reads and what it returns (`IoCharges.scala`, jlvm.md section 7,
 * "Inputs and results"). Each is taken before the work it pays for, from a size known before that work. Priced from
 * the hosted-runner calibration campaign of 2026-12-02, the result's from those of 2026-12-05 and
 * `inputRationalLimbs2` from those of 2026-12-10.
 */
import { cbor, type Value } from "@kd5ujc/dilf4s-core";

import { amount, GCD_LIMBS, plus, times, type IoCharges } from "./gas.js";

// the rates are the schedule's data, defined beside it (gas.ts): this module computes the charges from them
export { IO_CHARGES_V3, type IoCharges } from "./gas.js";

/** No charge: a schedule without input and result charges reads and returns for nothing. */
export const IO_FREE: IoCharges = Object.freeze({ programByte: 0, dataByte: 0, inputRationalLimbs2: 0, literalExponent: 0, resultNode: 0, resultByte: 0 });

/** A program of `bytes` bytes, as text or canonical form. */
export const programCharge = (io: IoCharges, bytes: number): number => times(io.programByte, Math.max(0, bytes));

/** Data whose encoding is `bytes` bytes. */
export const dataCharge = (io: IoCharges, bytes: number): number => times(io.dataByte, Math.max(0, bytes));

/**
 * `L`, the limbs a rational's part counts from its encoded width of `bytes` bytes. A part of at most 8 bytes (below 0
 * too) is a value below 2^64 held in its CBOR head, and counts 0: `GCD_LIMBS`' fixed 8 pays for a gcd of such parts.
 * A wider part is a bignum's payload, in whole limbs of 8 rounded up: `8k + 1` to `8k + 8` bytes count `k + 1`, and a
 * canonical bignum has at least 9 bytes, so 2 limbs.
 */
const partLimbs = (bytes: number): number => (bytes <= 8 ? 0 : Math.ceil(bytes / 8));

/** The units of `(GCD_LIMBS + L(n) + L(d))^2` of a non-integer rational whose parts' encoded widths are `numerator` and `denominator` bytes (`IoCharges.rationalUnits`). */
export function rationalUnits(numerator: number, denominator: number): number {
  const limbs = plus(plus(GCD_LIMBS, partLimbs(numerator)), partLimbs(denominator));
  return times(limbs, limbs);
}

/** A non-integer rational whose numerator's and denominator's encoded widths are `numerator` and `denominator` bytes. */
export const rationalCharge = (io: IoCharges, numerator: number, denominator: number): number => rationalsCharge(io, rationalUnits(numerator, denominator));

/** Non-integer rationals of `units` units of `(GCD_LIMBS + L(n) + L(d))^2` in all. */
export const rationalsCharge = (io: IoCharges, units: number): number => times(io.inputRationalLimbs2, Math.max(0, units));

/** Number literals whose exponents' magnitudes total `magnitude`. */
export const exponentCharge = (io: IoCharges, magnitude: number): number => times(io.literalExponent, Math.max(0, magnitude));

/** A result of `nodes` nodes whose canonical encoding is `bytes` bytes. */
export const resultCharge = (io: IoCharges, nodes: number, bytes: number): number => plus(times(io.resultNode, Math.max(0, nodes)), times(io.resultByte, Math.max(0, bytes)));

/** The result charge (`IoCharges.resulted`): within the gas left, or the smallest charge over it. */
export type ResultCharge = { readonly t: "within"; readonly gas: number } | { readonly t: "over"; readonly gas: number };

/**
 * The result charge on `value` with `left` gas left. Its nodes are charged first, from the cached count in O(1): `over`
 * that charge alone when `left` cannot pay it. Then `within` when `value`'s encoding is at most the bytes the rest of
 * `left` pays for, and otherwise `over`, the smallest charge over `left`, one byte more than it pays for. The encoding
 * is measured only that far, so a shared structure that expands past it is not walked, and never past
 * `cbor.MAX_ENCODED_BYTES`: a host binding or data returned through a read is not held to the weight bound of the values
 * an evaluation builds, so a result can be past the ceiling, and its charge is then over `left` whatever the gas.
 */
export function resultedCharge(io: IoCharges, value: Value, left: number): ResultCharge {
  const nodes = times(io.resultNode, amount(value.nodes));
  const rest = Math.max(0, left) - nodes;
  if (rest < 0) return { t: "over", gas: nodes };
  if (io.resultByte === 0) return { t: "within", gas: nodes };
  const payable = Math.floor(rest / io.resultByte);
  const length = cbor.encodedLengthWithin(value, Math.min(payable, cbor.MAX_ENCODED_BYTES));
  if (length.ok) return { t: "within", gas: plus(nodes, times(io.resultByte, length.value)) };
  switch (length.error.kind) {
    case "TooLarge":
      return { t: "over", gas: plus(nodes, times(io.resultByte, payable + 1)) };
    case "TypeMismatch":
      // unreachable: the machine's values are canonical and the limit a whole number; refused as over, never accepted
      return { t: "over", gas: plus(nodes, times(io.resultByte, payable + 1)) };
  }
}
