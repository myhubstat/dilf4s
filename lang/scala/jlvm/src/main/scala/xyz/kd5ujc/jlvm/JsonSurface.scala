package xyz.kd5ujc.jlvm

import cats.syntax.all._

import scala.annotation.tailrec

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.canonical.{CanonicalError, CanonicalJson, CanonicalValue, TextPattern}
import xyz.kd5ujc.jlvm.JlvmError._

import scodec.bits.ByteVector

/**
 * Values in the JSON surface (program literals, input data, results). JSON has no byte strings, so a string of the
 * form `0x` followed by an even number of lowercase hex digits **is** bytes, and bytes render back to that form. Text
 * that would look like that must therefore not be written as a plain JSON string (docs/specs/jlvm.md).
 */
object JsonSurface {

  /**
   * The bytes a string denotes in the JSON surface, if it has the `0x`-hex form: the profile's `0x([0-9a-f]{2})*`, read
   * once by its validator, never a regular expression, as a text of a program or its input may be of any length.
   */
  def hexBytes(s: String): Option[ByteVector] =
    Option.when(TextPattern.Hex0x.matches(s))(s.substring(2)).flatMap(ByteVector.fromHex(_))

  /**
   * Strings in `0x`-hex form become bytes, everywhere in the value (map keys stay text). Total, and stack-safe at any
   * depth: an explicit stack, each container rebuilt once. O(weight): a part shared in `v` is rebuilt each time it
   * occurs, so this is for values read from text (which share nothing), or bounded by weight first.
   */
  def fromCanonicalJson(v: CanonicalValue): CanonicalValue =
    CanonicalValue.mapScalars(v) {
      case t: CText => hexBytes(t.value).fold[Scalar](t)(CBytes(_))
      case other    => other
    }

  /**
   * Bytes become text in `0x`-hex form, everywhere in the value: what [[render]] writes, as a value. Stack-safe at any
   * depth, as [[fromCanonicalJson]]. A value heavier than `CanonicalJson.MaxRenderBytes` has no rendering, and is
   * refused from its weight before anything is built: converting it would rebuild a shared part each time it occurs.
   */
  def toCanonicalJson(v: CanonicalValue): Either[JlvmError, CanonicalValue] =
    renderable(v).map(CanonicalValue.mapScalars(_) {
      case CBytes(b) => CanonicalValue.hexText(b)
      case other     => other
    })

  /** Input data from JSON text: the strict canonical parser (duplicate keys, depth, exact numbers), then bytes. */
  def parse(text: String): Either[JlvmError, CanonicalValue] =
    CanonicalJson.parse(text).bimap(e => JlvmError.Malformed(MalformedReason.Canonical(e)), fromCanonicalJson)

  /**
   * A value as JSON text that [[parse]] reads back as the same value: bytes are written in `0x`-hex form, and the value
   * is never converted or copied. Its rendering is bounded by `CanonicalJson.MaxRenderBytes`, refused from the weight
   * when the weight is over it; a non-terminating rational has none; and text in `0x`-hex form anywhere in the value (it
   * would read back as bytes) has none either, found by one walk once the rendering, which bounds the walk, is written.
   */
  def render(v: CanonicalValue): Either[JlvmError, String] =
    CanonicalJson
      .renderSurfaceWithin(v, CanonicalJson.MaxRenderBytes)
      .leftMap(e => JlvmError.Malformed(MalformedReason.Render(e)))
      .flatTap(_ => Either.cond(!hasHexText(List(v)), (), JlvmError.Malformed(MalformedReason.HexTextSurface)))

  /**
   * That `v` has a rendering, refused as [[render]] refuses it, without writing it: its weight against the rendering
   * bound, then each number in the order the rendering writes them (a map's values in code-point order of their keys),
   * refused as the first with no decimal within the JSON bounds is ([[CanonicalJson.rationalWithin]], which writes no
   * digit), then its text for the `0x`-hex form. Linear in the weight; a rendering past the bound for its length alone,
   * which a program's size keeps every literal far under, is not looked for.
   */
  def check(v: CanonicalValue): Either[JlvmError, Unit] =
    for {
      _ <- renderable(v)
      _ <- unwritten(List(v)).toLeft(()).leftMap(e => JlvmError.Malformed(MalformedReason.Render(CanonicalJson.RenderError.Canonical(e))))
      _ <- Either.cond(!hasHexText(List(v)), (), JlvmError.Malformed(MalformedReason.HexTextSurface))
    } yield ()

  /** Why the first number in `todo` that has no decimal within the JSON bounds has none, in the order JSON writes them. */
  @tailrec
  private def unwritten(todo: List[CanonicalValue]): Option[CanonicalError] =
    todo match {
      case Nil => None
      case (r: CRational) :: rest =>
        CanonicalJson.rationalWithin(r) match {
          case Left(e)   => Some(e)
          case Right(()) => unwritten(rest)
        }
      case CArray(vs) :: rest    => unwritten(vs.toList ::: rest)
      case CMap(entries) :: rest => unwritten(entries.codePointOrdered.toList.map(_._2) ::: rest)
      case _ :: rest             => unwritten(rest)
    }

  // a value's rendering is never shorter than its weight
  private def renderable(v: CanonicalValue): Either[JlvmError, CanonicalValue] =
    Either.cond(
      v.weight <= CanonicalJson.MaxRenderBytes,
      v,
      JlvmError.Malformed(MalformedReason.Render(CanonicalJson.RenderError.TooLarge(CanonicalJson.MaxRenderBytes)))
    )

  /** Whether a text value (not a map key) in `todo` has the `0x`-hex form, which reads back as bytes. */
  @tailrec
  private def hasHexText(todo: List[CanonicalValue]): Boolean =
    todo match {
      case Nil                => false
      case CText(s) :: rest   => TextPattern.Hex0x.matches(s) || hasHexText(rest)
      case CArray(vs) :: rest => hasHexText(vs.toList ::: rest)
      case (m: CMap) :: rest  => hasHexText(m.entries.valuesIterator.toList ::: rest)
      case _ :: rest          => hasHexText(rest)
    }
}
