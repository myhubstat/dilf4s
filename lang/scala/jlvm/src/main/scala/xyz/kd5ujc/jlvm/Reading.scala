package xyz.kd5ujc.jlvm

import cats.syntax.all._

import xyz.kd5ujc.core.canonical.{Allowance, CanonicalJson, CanonicalValue, Cbor => CanonicalCbor, InputCharge, Metered}
import xyz.kd5ujc.jlvm.JlvmError.MalformedReason

import scodec.bits.ByteVector

/**
 * A program or data as a host gives it: JSON text, or canonical CBOR. An evaluation is charged for it as given
 * (docs/specs/jlvm.md §7, "Inputs and results"): per byte of its text's UTF-8 or of its encoding, from the length
 * alone before any byte is read, then each literal's exponent as text is parsed, or each non-integer rational as an
 * encoding is decoded.
 */
enum Input {
  case Text(text: String)
  case Cbor(bytes: ByteVector)
}

/**
 * What a program's read was charged, in units no schedule prices: its bytes as given, the units of
 * `(GcdLimbs + L(n) + L(d))^2` of its non-integer rationals (an encoding's) and the units of its literals' exponents (a
 * text's). Every evaluation of a [[Compiled]] program charges them again, at once (jlvm.md §7).
 */
final case class ChargeBasis(bytes: Long, rationalUnits: Long, exponentUnits: Long)

/** An input refused, or a gas limit, with the gas the charges before the refusal took: the limit when it is `OutOfGas`. */
final case class Refused(error: JlvmError, gasUsed: Gas)

/** The input charges of one evaluation or one read, in its normative order (jlvm.md §7, "The order of an evaluation"). */
private[jlvm] object Reading {

  /** The gas an evaluation's inputs have taken, and the units its reads asked for. */
  final case class Taken(used: Gas, rationalUnits: Long, exponentUnits: Long) {
    def basis(bytes: Long): ChargeBasis = ChargeBasis(bytes, rationalUnits, exponentUnits)
  }

  object Taken {
    val Nothing: Taken = Taken(Gas.Zero, 0L, 0L)
  }

  /** A program as given to an evaluation. */
  enum GivenProgram {
    case Source(input: Input)
    case Value(program: Program)
    case Ready(compiled: Compiled)
  }

  /** Data as given to an evaluation. */
  enum GivenData {
    case Source(input: Input)
    case Value(value: CanonicalValue)
  }

  /** A program whose bytes are charged, not yet read: its canonical form already built when it was given as a value. */
  enum Measured {
    case Text(text: String)
    case Cbor(bytes: ByteVector)
    case Value(program: Program, form: CanonicalValue)
    case Ready(compiled: Compiled)
  }

  /** What a read of a program ends in before it is compiled. */
  enum ProgramRead {
    case Read(program: Program)
    case Ready(compiled: Compiled)
  }

  /** `io`'s charges against `limit`: each one past it is `OutOfGas`, its `required` the sum it would reach. */
  final class Meter(val io: IoCharges, val limit: Gas) extends Allowance[Taken, JlvmError.OutOfGas] {

    def take(t: Taken, c: InputCharge): Either[JlvmError.OutOfGas, Taken] =
      c match {
        case InputCharge.Rational(n, d) =>
          val units = IoCharges.rationalUnits(n, d)
          spend(t, io.rationals(units)).map(s => s.copy(rationalUnits = s.rationalUnits + units))
        case InputCharge.Exponent(m) => spend(t, io.exponents(m)).map(s => s.copy(exponentUnits = s.exponentUnits + m))
      }

    def spend(t: Taken, g: Gas): Either[JlvmError.OutOfGas, Taken] = {
      val after = t.used + g
      Either.cond(after <= limit, t.copy(used = after), JlvmError.OutOfGas(after.value, limit.value))
    }

    /** What `rate` pays for with what `t` leaves: every length, at a rate of 0. */
    def payable(t: Taken, rate: Gas): Long = if (rate == Gas.Zero) Long.MaxValue else (limit - t.used).value / rate.value

    /** A charge of `rate` per byte of a length measured within what it pays for: `Left` of a length past that. */
    def bytes(t: Taken, rate: Gas, measured: Either[Long, Long]): Either[Refused, (Taken, Long)] =
      measured match {
        case Left(over) => Left(exhausted(JlvmError.OutOfGas((t.used + rate * over).value, limit.value)))
        case Right(n)   => spend(t, rate * n).bimap(exhausted, (_, n))
      }

    def exhausted(e: JlvmError.OutOfGas): Refused = Refused(e, limit)
  }

  /** A program's bytes as given, measured within what `programByte` pays for, and charged (step 4). */
  def programBytes(meter: Meter, t: Taken, program: GivenProgram): Either[Refused, (Taken, Measured, Long)] = {
    val rate = meter.io.programByte
    program match {
      case GivenProgram.Source(Input.Text(s)) =>
        meter.bytes(t, rate, Metered.textLengthWithin(s, meter.payable(t, rate))).map { case (u, n) => (u, Measured.Text(s), n) }
      case GivenProgram.Source(Input.Cbor(b)) =>
        meter.bytes(t, rate, Right(b.size)).map { case (u, n) => (u, Measured.Cbor(b), n) }
      case GivenProgram.Value(p) =>
        Parser
          .canonical(p)
          .leftMap(Refused(_, t.used))
          .flatMap(form =>
            meter.bytes(t, rate, Metered.encodedLengthWithin(form, meter.payable(t, rate))).map {
              case (u, n) => (u, Measured.Value(p, form), n)
            }
          )
      case GivenProgram.Ready(c) => meter.bytes(t, rate, Right(c.basis.bytes)).map { case (u, n) => (u, Measured.Ready(c), n) }
    }
  }

  /** Data's bytes as given, measured within what `dataByte` pays for, and charged (step 4). */
  def dataBytes(meter: Meter, t: Taken, input: GivenData): Either[Refused, Taken] = {
    val rate = meter.io.dataByte
    input match {
      case GivenData.Source(Input.Text(s)) => meter.bytes(t, rate, Metered.textLengthWithin(s, meter.payable(t, rate))).map(_._1)
      case GivenData.Source(Input.Cbor(b)) => meter.bytes(t, rate, Right(b.size)).map(_._1)
      // a value whose encoding no charge pays for is not measured: its weight may count a shared part many times
      case GivenData.Value(_) if rate == Gas.Zero && meter.io.inputRationalLimbs2 == Gas.Zero => Right(t)
      case GivenData.Value(v) => meter.bytes(t, rate, Metered.encodedLengthWithin(v, meter.payable(t, rate))).map(_._1)
    }
  }

  /** A metered read's end, as an evaluation's: a refusal keeps the gas taken before it; a charge refused, the limit. */
  private def settled[V](
    meter:   Meter,
    m:       Metered[JlvmError.OutOfGas, Taken, V],
    refusal: xyz.kd5ujc.core.canonical.CanonicalError => JlvmError
  ): Either[Refused, (V, Taken)] =
    m match {
      case Metered.Read(v, t)    => Right((v, t))
      case Metered.Refused(e, t) => Left(Refused(refusal(e), t.used))
      case Metered.Exhausted(e)  => Left(meter.exhausted(e))
    }

  /** The program read, each charge as its reader reaches it, then its §1 checks (step 5). */
  def program(meter: Meter, t: Taken, measured: Measured, kernels: Kernels): Either[Refused, (ProgramRead, Taken)] =
    measured match {
      case Measured.Text(s) =>
        settled(meter, SurfaceTree.read(s, kernels.steps.spanned, meter, t), Parser.canonicalError).flatMap {
          case (src, u) => Parser.program(src, kernels).bimap(Refused(_, u.used), p => (ProgramRead.Read(p), u))
        }
      case Measured.Cbor(b) =>
        settled(meter, CanonicalCbor.decodeMetered(b, CanonicalCbor.DefaultMaxDepth, meter, t), Parser.canonicalError).flatMap {
          case (form, u) => Parser.fromCanonical(form).bimap(Refused(_, u.used), p => (ProgramRead.Read(p), u))
        }
      case Measured.Value(p, form) =>
        Metered.rationals(form, meter, t).bimap(meter.exhausted, u => (ProgramRead.Read(p), u))
      case Measured.Ready(c) =>
        val b = c.basis
        meter
          .spend(t, meter.io.rationals(b.rationalUnits) + meter.io.exponents(b.exponentUnits))
          .bimap(meter.exhausted, u => (ProgramRead.Ready(c), u.copy(rationalUnits = b.rationalUnits, exponentUnits = b.exponentUnits)))
    }

  /** The data read, each charge as its reader reaches it (step 6): a refusal is `Malformed` `Data`. */
  def data(meter: Meter, t: Taken, input: GivenData): Either[Refused, (CanonicalValue, Taken)] = {
    def refused(e: xyz.kd5ujc.core.canonical.CanonicalError): JlvmError = JlvmError.Malformed(MalformedReason.Data(e))
    input match {
      case GivenData.Source(Input.Text(s)) =>
        settled(meter, CanonicalJson.parseMetered(s, meter, t), refused).map { case (v, u) => (JsonSurface.fromCanonicalJson(v), u) }
      case GivenData.Source(Input.Cbor(b)) =>
        settled(meter, CanonicalCbor.decodeMetered(b, CanonicalCbor.DefaultMaxDepth, meter, t), refused)
      case GivenData.Value(v) if meter.io.inputRationalLimbs2 == Gas.Zero => Right((v, t))
      case GivenData.Value(v)                                             => Metered.rationals(v, meter, t).bimap(meter.exhausted, (v, _))
    }
  }
}
