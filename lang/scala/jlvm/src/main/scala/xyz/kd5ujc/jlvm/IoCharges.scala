package xyz.kd5ujc.jlvm

import xyz.kd5ujc.core.canonical.{CanonicalValue, Cbor}

/**
 * Schedule v3's charges for what an evaluation reads and what it returns (docs/specs/jlvm.md §7, "Inputs and
 * results"). Each is taken before the work it pays for, and each is computed from sizes known before that work: the
 * bytes of an input as given, a rational's part lengths as its encoding states them, a literal's exponent as written,
 * the result's node count and encoded length. Priced from the hosted-runner calibration campaign of 2026-12-02,
 * `resultByte` from those of 2026-12-05 and `inputRationalLimbs2` from those of 2026-12-10.
 *
 * @param programByte
 *   per byte of the program as given (its text or canonical form): read, then compiled
 * @param dataByte
 *   per byte of the data's encoding as given: read only
 * @param inputRationalLimbs2
 *   per unit of `(GcdLimbs + L(n) + L(d))^2` of each non-integer rational decoded, for its parts' encoded widths `n`
 *   and `d` in bytes, where `L(w)` is 0 for a part of at most 8 bytes and `⌈w/8⌉` for a bignum's payload: checking
 *   that it is in lowest terms takes a gcd, quadratic in its width
 * @param literalExponent
 *   per unit of each number literal's exponent magnitude (the units the JSON exponent budget counts), before it is
 *   converted
 * @param resultNode
 *   per node of the result ([[CanonicalValue.nodes]], cached): its encoding is a walk that visits every node
 * @param resultByte
 *   per byte of the result's canonical encoding, which every host encodes, hashes or stores
 */
final case class IoCharges(
  programByte:         Gas,
  dataByte:            Gas,
  inputRationalLimbs2: Gas,
  literalExponent:     Gas,
  resultNode:          Gas,
  resultByte:          Gas
) {

  /** A program of `bytes` bytes, as text or canonical form. */
  def program(bytes: Long): Gas = programByte * bytes

  /** Data whose encoding is `bytes` bytes. */
  def data(bytes: Long): Gas = dataByte * bytes

  /** A non-integer rational whose numerator's and denominator's payloads are `numerator` and `denominator` bytes. */
  def rational(numerator: Long, denominator: Long): Gas = rationals(IoCharges.rationalUnits(numerator, denominator))

  /** Rationals of `units` units of `(GcdLimbs + L(n) + L(d))^2` in all. */
  def rationals(units: Long): Gas = inputRationalLimbs2 * units

  /** A program's read again: its basis's bytes, rationals and exponents at this schedule's rates. */
  def basis(b: ChargeBasis): Gas = program(b.bytes) + rationals(b.rationalUnits) + exponents(b.exponentUnits)

  /** Number literals whose exponents' magnitudes total `magnitude`. */
  def exponents(magnitude: Long): Gas = literalExponent * magnitude

  /** A result of `nodes` nodes whose canonical encoding is `bytes` bytes. */
  def result(nodes: Long, bytes: Long): Gas = resultNode * nodes + resultByte * bytes

  /**
   * The result charge on `value` with `left` gas left. Its node charge is taken first, from the cached count: over
   * `left`, it is `Left` of that charge alone. Otherwise the charge is `Right` of the whole when `value`'s encoding is at
   * most the bytes the rest pays for, and `Left` of the smallest charge over `left`, the node charge and one byte more
   * than the rest pays for. The encoding is measured only that far ([[Cbor.encodedLengthWithin]]), so a shared
   * structure that expands past it is not walked, and never past [[Cbor.MaxEncodedBytes]]: a host binding or data
   * returned through a read is not held to the weight bound of the values an evaluation builds, so a result can be
   * past the ceiling, and its charge is then over `left` whatever the gas.
   */
  def resulted(value: CanonicalValue, left: Gas): Either[Gas, Gas] = {
    val walked = resultNode * value.nodes
    if (!(walked <= left)) Left(walked)
    else if (resultByte == Gas.Zero) Right(walked)
    else {
      val payable = (left - walked).value / resultByte.value
      Cbor
        .encodedLengthWithin(value, payable.min(Cbor.MaxEncodedBytes))
        .fold(
          _ => Left(walked + resultByte * (Gas(payable) + Gas(1L)).value),
          bytes => Right(walked + resultByte * bytes)
        )
    }
  }
}

object IoCharges {

  /** No charge for inputs or results: a schedule without [[GasSchedule.io]] reads and returns as this one does. */
  val Free: IoCharges = IoCharges(Gas.Zero, Gas.Zero, Gas.Zero, Gas.Zero, Gas.Zero, Gas.Zero)

  /**
   * A rational's units, `(GcdLimbs + L(n) + L(d))^2`, for its parts' encoded widths `n` and `d` in bytes, saturating
   * at `Long.MaxValue` as gas does.
   */
  def rationalUnits(numerator: Long, denominator: Long): Long = {
    val limbs = saturatingAdd(saturatingAdd(GasSchedule.GcdLimbs, partLimbs(numerator)), partLimbs(denominator))
    if (limbs > MaxSquared) Long.MaxValue else limbs * limbs
  }

  /** The largest non-negative long whose square is a long. */
  private val MaxSquared: Long = 3037000499L

  /** `a + b` for non-negative `a` and `b`, saturating at `Long.MaxValue`. */
  private def saturatingAdd(a: Long, b: Long): Long = if (a > Long.MaxValue - b) Long.MaxValue else a + b

  /**
   * `L`, the limbs a rational's part counts from its encoded width of `bytes` bytes. A part of at most 8 bytes (below 0
   * too) is a value below 2^64 held in its CBOR head, and counts 0: `GcdLimbs`' fixed 8 pays for a gcd of such parts.
   * A wider part is a bignum's payload, in whole limbs of 8 rounded up: `8k + 1` to `8k + 8` bytes count `k + 1`, and
   * a canonical bignum has at least 9 bytes, so 2 limbs.
   */
  private def partLimbs(bytes: Long): Long =
    if (bytes <= 8L) 0L else (bytes - 1L) / 8L + 1L

  /**
   * Schedule v3's. Each rate is the highest JVM process's gas per unit in the hosted-runner campaign of 2026-12-02,
   * `resultByte` in those of 2026-12-05 and `inputRationalLimbs2` in those of 2026-12-10 (GasRatios against the
   * anchor, jlvm.md §7 "Calibration"), rounded up: the JVM is the higher backend for each, Rust about 1.7 to 1.8 times
   * lower for exponents, 1.8 to 3.8 for rationals of bignum parts (more for wider ones) and 1.8 to 10 for parts in
   * their heads, and about 3 to 9 times lower per byte.
   *   - `programByte`: 100,000 integer literals parsed and compiled, 207.5 a byte (EPYC 9V74; job median 189);
   *   - `dataByte`: a map of 46,656 short keys parsed as data, 48.8 a byte (decoded data at most 46.3);
   *   - `inputRationalLimbs2`: rationals of consecutive Jacobsthal numbers at the widest parts of their charge
   *     decoded, 4.26 a unit at 72-byte parts (Xeon 6975P-C, run 48648228233), 4.23 without that job, each CPU model's
   *     highest 4.05 to 4.26; on their 64 units, parts in their heads at most 4.12, `-(2^64 - 3)/(2^63 + 3)` (63
   *     binary gcd iterations; run 48667793456, whose bignum parts measure at most 4.21);
   *   - `literalExponent`: `7e-9999` in a program's text, 5.62 a unit (Xeon 6973P-C; other models 3.7 to 4.6); `7e-9`
   *     measures 12.9 a unit, a fixed cost of about 116 gas a literal that its 4 bytes pay at `programByte`;
   *   - `resultNode` and `resultByte` together: 1024 chains of 250 nested arrays, built a level at a time, encoded,
   *     26.2 a byte (Xeon 6975P-C), one node a byte, the highest of 360 JVM processes on seven CPU models in runs
   *     47580313205 and 47583292770; no model above 26.2, EPYC at most 13.9, every other result shape at most 8.2.
   *     Split as 25 a node and 2 a byte: a result of one byte a node pays the 27 of schedule v2, and none pays more.
   *     Run 49695133733 confirms the split for results with payload; `resultNode` stays 25 by the exception the
   *     spec's "Changing a rate", rule 1, names (`docs/specs/jlvm.md`).
   */
  val V3: IoCharges = IoCharges(
    programByte = Gas(208),
    dataByte = Gas(49),
    inputRationalLimbs2 = Gas(5),
    literalExponent = Gas(6),
    resultNode = Gas(25),
    resultByte = Gas(2)
  )
}
