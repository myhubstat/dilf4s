package xyz.kd5ujc.core.canonical

import scala.annotation.tailrec

import xyz.kd5ujc.core.canonical.CanonicalValue._

/**
 * A charge a metered reader asks for, from sizes it knows before the work the charge pays for (docs/specs/jlvm.md §7,
 * "Inputs and results"). The reader states the size; whoever meters the read prices it.
 */
enum InputCharge {

  /**
   * A non-integer rational's numerator and denominator, by their encoded widths in bytes: the head argument's (0, 1, 2,
   * 4 or 8) for a part held in its head, a bignum's payload length otherwise. Asked once every check of the rational's
   * shape has passed, before the gcd that checks lowest terms.
   */
  case Rational(numeratorWidth: Long, denominatorWidth: Long)

  /**
   * A JSON number's exponent magnitude, in the units the exponent budget counts (at most [[CanonicalJson.MaxScale]] +
   * 1). Asked once the number's text has passed its digit, scale and budget checks, before it is converted.
   */
  case Exponent(magnitude: Long)
}

/** How a metered read takes a charge from what it may still spend, `A`, or stops with `S`. */
trait Allowance[A, +S] {

  /** `left` less `charge`, or why `left` does not cover it. */
  def take(left: A, charge: InputCharge): Either[S, A]
}

object Allowance {

  /** No bound: every charge is covered, so no read stops for one. */
  val Unlimited: Allowance[Unit, Nothing] = (_, _) => Right(())
}

/** How a metered read ended, with what is left of its allowance (`S`: why a charge was refused). */
enum Metered[+S, +A, +V] {

  /** The value read, every charge it asked for taken. */
  case Read(value: V, left: A)

  /** The input refused, with the charges taken before the refusal. */
  case Refused(error: CanonicalError, left: A)

  /** A charge the allowance did not cover: nothing past it was read. */
  case Exhausted(stop: S)

  def map[W](f: V => W): Metered[S, A, W] = this match {
    case Read(v, l)    => Read(f(v), l)
    case Refused(e, l) => Refused(e, l)
    case Exhausted(s)  => Exhausted(s)
  }
}

object Metered {

  /** A read under [[Allowance.Unlimited]], which no charge stops. */
  def unlimited[V](m: Metered[Nothing, Unit, V]): Either[CanonicalError, V] =
    m match {
      case Read(v, _)    => Right(v)
      case Refused(e, _) => Left(e)
      case Exhausted(s)  => s
    }

  /**
   * The encoded width of a rational's part `n`, as [[InputCharge.Rational]] states it: a part below 2^64 in magnitude
   * (`n`, or `-1 - n` for a negative one) is held in its head, whose argument takes 0, 1, 2, 4 or 8 bytes; a wider one is
   * a bignum, whose payload is its magnitude's bytes.
   */
  def partWidth(n: BigInt): Long = {
    val m = if (n.signum < 0) -1 - n else n
    val bits = m.bitLength.toLong
    if (bits > 64) (bits + 7) / 8
    else if (m < 24) 0L
    else if (bits <= 8) 1L
    else if (bits <= 16) 2L
    else if (bits <= 32) 4L
    else 8L
  }

  /**
   * The UTF-8 length of `s` if it is at most `max`, counting each unpaired surrogate as the 3 bytes of its code unit's
   * form (as an encoder charges text before checking it); otherwise `Left` of the length counted when it passed `max`.
   * The walk stops there, so it never reads more than `max` bytes' worth of `s`.
   */
  def textLengthWithin(s: String, max: Long): Either[Long, Long] = {
    @tailrec
    def go(i: Int, acc: Long): Either[Long, Long] =
      if (acc > max) Left(acc)
      else if (i >= s.length) Right(acc)
      else {
        val c = s.charAt(i)
        if (Character.isHighSurrogate(c) && i + 1 < s.length && Character.isLowSurrogate(s.charAt(i + 1))) go(i + 2, acc + 4)
        else go(i + 1, acc + (if (c < 0x80) 1 else if (c < 0x800) 2 else 3))
      }
    go(0, 0L)
  }

  /**
   * The length of `v`'s canonical encoding if it is at most `max`, measured without encoding it; otherwise `Left` of a
   * length past `max` (its weight, when that already is, which needs no walk). A value's weight is never more than its
   * encoding's length, so the walk, which is linear in the weight, is bounded by `max`. No ceiling applies but `max`'s.
   */
  def encodedLengthWithin(v: CanonicalValue, max: Long): Either[Long, Long] =
    if (v.weight > max) Left(v.weight)
    else {
      val n = Cbor.encodedLength(v)
      Either.cond(n <= max, n, n)
    }

  /**
   * Takes the charge of every non-integer rational `v` holds, as its canonical encoding would state each, from `left`:
   * the charges a metered decoder takes reading that encoding. The value is walked with an explicit stack, each shared
   * part once per place it occupies, so a caller bounds the walk first (its encoding's length, which is never shorter
   * than the walk).
   */
  def rationals[A, S](v: CanonicalValue, allowance: Allowance[A, S], left: A): Either[S, A] = {
    @tailrec
    def go(todo: List[CanonicalValue], left: A): Either[S, A] =
      todo match {
        case Nil => Right(left)
        case (r: CRational) :: rest =>
          allowance.take(left, InputCharge.Rational(partWidth(r.value.numerator), partWidth(r.value.denominator))) match {
            case Right(l) => go(rest, l)
            case Left(s)  => Left(s)
          }
        case (a: CArray) :: rest => go(a.values.toList ++ rest, left)
        case (m: CMap) :: rest   => go(m.entries.iterator.map(_._2).toList ++ rest, left)
        case _ :: rest           => go(rest, left)
      }
    go(List(v), left)
  }
}
