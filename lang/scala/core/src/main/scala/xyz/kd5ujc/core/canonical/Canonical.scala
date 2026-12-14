package xyz.kd5ujc.core.canonical

import cats.syntax.either._

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.numerics.Ratio

import scodec.bits.ByteVector

/**
 * How a type maps into the canonical data model: its value, or why it has none (outside the data model or its schema,
 * or, for a generated model, past the default encoding weight budget, [[Codec.Refusal]]). A circe `Encoder` gives one
 * through `CanonicalCirce.fromEncoder`.
 */
trait Canonical[A] {
  def canonical(a: A): Either[Codec.Refusal, CanonicalValue]
}

object Canonical {

  def apply[A](implicit C: Canonical[A]): Canonical[A] = C

  def instance[A](f: A => Either[Codec.Refusal, CanonicalValue]): Canonical[A] = (a: A) => f(a)

  def total[A](f: A => CanonicalValue): Canonical[A] = (a: A) => f(a).asRight

  implicit val canonicalValue: Canonical[CanonicalValue] = total(identity)
  implicit val canonicalBoolean: Canonical[Boolean] = total(CBool(_))
  implicit val canonicalInt: Canonical[Int] = total(CInt(_))
  implicit val canonicalLong: Canonical[Long] = total(CInt(_))
  implicit val canonicalBigInt: Canonical[BigInt] = instance(CanonicalValue.int)
  implicit val canonicalRatio: Canonical[Ratio] = instance(CanonicalValue.number)
  implicit val canonicalString: Canonical[String] = instance(CanonicalValue.text)
  implicit val canonicalBytes: Canonical[ByteVector] = total(CBytes(_))
}
