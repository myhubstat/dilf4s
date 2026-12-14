/**
 * Whether a rational has the decimal JSON writes for it, decided without writing a digit (the reference's
 * `CanonicalJson.rationalWithin`). Internal to the SDK's packages: the JLVM checks that a program's literals have a
 * surface form with it (jlvm.md section 1, "Every program has a surface form").
 */
import { magnitudeBitsOf, twosAndFives } from "./bigint.js";
import type { NotJson } from "./error.js";
import { CANONICAL_MAX_DIGITS, CANONICAL_MAX_SCALE } from "./generated/limits.js";
import type { RationalValue } from "./value.js";

/** `log2(10)` in millionths, rounded down and up: the bits per decimal digit, bracketed. */
const MICRO_BITS_PER_DIGIT_LOW = 3_321_928;
const MICRO_BITS_PER_DIGIT_HIGH = 3_321_929;

/**
 * Whether `a 10^i < b 10^j`, for positive `a` and `b`. `log2(x 10^k)` lies in `[bits(x) - 1 + k log2 10, bits(x) + k
 * log2 10)`, so the bit lengths decide it unless those ranges overlap; then the products are compared. Every bound is
 * an integer under 2^37, exact in a double.
 */
function scaledBelow(a: bigint, i: number, b: bigint, j: number): boolean {
  const low = (x: bigint, k: number): number => (magnitudeBitsOf(x) - 1) * 1_000_000 + k * MICRO_BITS_PER_DIGIT_LOW;
  const high = (x: bigint, k: number): number => magnitudeBitsOf(x) * 1_000_000 + k * MICRO_BITS_PER_DIGIT_HIGH;
  if (high(a, i) <= low(b, j)) return true;
  if (low(a, i) >= high(b, j)) return false;
  return a * 10n ** BigInt(i) < b * 10n ** BigInt(j);
}

/**
 * Why `json.decimal` refuses `r`, or `undefined` when it writes it, decided without writing a digit. The scale comes
 * from the denominator's factors, as there; the decimal of `n/d` at scale `s` has the digits of `|n| 10^s / d`, at most
 * `MAX_DIGITS` exactly when `|n| 10^s < d 10^MAX_DIGITS`, which bit lengths decide unless the two sides are within about
 * two bits of each other, and one product of powers of ten decides otherwise. So a value's numbers can be checked for a
 * JSON form in time that never grows with the digits they would write. `r` is a rational this package made, unchecked.
 */
export function decimalRefusal(r: RationalValue): Extract<NotJson, "non-terminating rational" | "over-long number"> | undefined {
  const [factors] = twosAndFives(r.denominator);
  if (factors === undefined) return "non-terminating rational";
  const scale = Math.max(...factors);
  if (scale > CANONICAL_MAX_SCALE) return "over-long number";
  const common = Math.min(scale, CANONICAL_MAX_DIGITS);
  const n = r.numerator < 0n ? -r.numerator : r.numerator;
  return scaledBelow(n, scale - common, r.denominator, CANONICAL_MAX_DIGITS - common) ? undefined : "over-long number";
}
