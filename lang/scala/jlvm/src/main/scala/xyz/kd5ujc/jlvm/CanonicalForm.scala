package xyz.kd5ujc.jlvm

import scala.annotation.tailrec

import xyz.kd5ujc.core.canonical.{CanonicalEntries, CanonicalValue, Codec, DecodeFailure}
import xyz.kd5ujc.models.{jlvm => W}

/**
 * The canonical program form (shared/schemas/jlvm.cddl), read and written by the generated codec, which runs on a
 * stack of its own (`Codec`, `CanonicalDecoder`), and the explicit-stack fold the parser converts a program's tree with.
 */
private[jlvm] object CanonicalForm {

  /**
   * A tree folded on an explicit stack, depth first: `open` reads a node, refusing it or giving what `close` needs and
   * its children in order; `close` makes a node's result from its children's. The first refusal in that order ends the
   * fold. One stack entry per level open, so no tree is too deep for it.
   */
  def fold[N, S, R, E](root: N)(open: N => Either[E, (S, Vector[N])])(close: (S, Vector[R]) => Either[E, R]): Either[E, R] = {
    final case class Opened(state: S, rest: List[N], built: Vector[R])
    @tailrec
    def go(top: Opened, up: List[Opened]): Either[E, R] =
      top.rest match {
        case n :: ns =>
          open(n) match {
            case Left(e)              => Left(e)
            case Right((s, children)) => go(Opened(s, children.toList, Vector.empty), top.copy(rest = ns) :: up)
          }
        case Nil =>
          close(top.state, top.built) match {
            case Left(e) => Left(e)
            case Right(r) =>
              up match {
                case Nil     => Right(r)
                case p :: ps => go(p.copy(built = p.built :+ r), ps)
              }
          }
      }
    open(root).flatMap { case (s, children) => go(Opened(s, children.toList, Vector.empty), Nil) }
  }

  /**
   * A node's sub-expressions, in the order a reader of its canonical form meets them (jlvm.md section 1): an
   * operation's arguments and an array's items in order, a map's fields in the canonical order of their encoded keys.
   */
  def parts(w: W.JlvmExpr): Vector[W.JlvmExpr] =
    w match {
      case W.JlvmVarAt(p, _)                             => Vector(p)
      case W.JlvmApply(_, as)                            => as
      case W.JlvmSpread(_, a)                            => Vector(a)
      case W.JlvmArray(items)                            => items
      case W.JlvmMap(fields)                             => fields.encodedOrdered.map(_._2)
      case W.JlvmNull() | W.JlvmLit(_) | W.JlvmVar(_, _) => Vector.empty
    }

  /** A map node's keys, in [[parts]] order. */
  def keysOf[A](fields: CanonicalEntries[A]): Vector[String] = fields.encodedOrdered.map(_._1)

  /**
   * The canonical form of a program of expression `expr`: the generated codec's, within `budget`, so a form heavier
   * than it is `TooLarge` with the budget, refused before more than it is built.
   */
  def write(expr: W.JlvmExpr, budget: Long): Either[Codec.Refusal, CanonicalValue] =
    W.JlvmProgram.codec.encodeWithin(W.JlvmProgram(1, expr), budget)

  /** The expression tree of a program's canonical form, as the generated decoder reads it, with its refusals. */
  def read(form: CanonicalValue): Either[DecodeFailure, W.JlvmExpr] = W.JlvmProgram.codec.decoder.decode(form).map(_.expr)
}
