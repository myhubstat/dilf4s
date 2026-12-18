package xyz.kd5ujc.crypto

import cats.syntax.all._

import xyz.kd5ujc.core.canonical.{Canonical, CanonicalError, CanonicalJson, Cbor, WireProjection}

import io.circe.{Json, ParsingFailure}

/**
 * A refusal as a vector row holds it (conformance.md section 2): the native error projected onto its generated wire
 * view, written as that view's canonical JSON, so every field of it is normative.
 */
object WireJson {

  /** A wire view that does not encode, render or read back; generation fails with the typed cause. */
  final case class Unwritable(cause: CanonicalError | Cbor.TooLarge | CanonicalJson.RenderError | ParsingFailure) extends RuntimeException {
    override def getMessage: String = cause.toString
  }

  def of[N, W](native: N)(using p: WireProjection[N, W], c: Canonical[W]): Json = view(p.wire(native))

  /** A wire view as canonical JSON. */
  def view[W](w: W)(using c: Canonical[W]): Json =
    c.canonical(w)
      .leftMap(Unwritable(_))
      .flatMap(v => CanonicalJson.render(v).leftMap(Unwritable(_)))
      .flatMap(t => io.circe.parser.parse(t).leftMap(Unwritable(_)))
      .toTry
      .get

  /** A row's refusal: `{"error": <the wire view>}`. */
  def refusal[N, W](native: N)(using WireProjection[N, W], Canonical[W]): Json = Json.obj("error" -> of(native))

  /** A row's refusal given as its wire view, for a refusal no native error of the reference's holds. */
  def viewRefusal[W](w: W)(using Canonical[W]): Json = Json.obj("error" -> view(w))
}
