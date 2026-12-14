package xyz.kd5ujc.dilf4s.internal

import cats.syntax.all._

import scala.jdk.CollectionConverters._

import xyz.kd5ujc.dilf4s.Result
import xyz.kd5ujc.dilf4s.error.{HostType, SchemaReason}

/**
 * Why a bridge's own read of a caller's list stopped: what the reference refuses (`E`, the family's error), or an
 * element, or a part of one, the caller returns as null on this read, refused as the boundary's null check refuses one:
 * the element's host type, the list's position among the method's parameters, and the element's index. Each list is
 * read here alone, once, so no second read can differ.
 */
private[internal] enum CallerRead[+E] {
  case Refused(error: E)
  case HostNull(element: HostType, position: Int, index: Long)
}

private[internal] object CallerRead {

  /** The reference's refusal, as a read's. */
  def refused[E, A](e: Either[E, A]): Either[CallerRead[E], A] = e.leftMap(Refused(_))

  /**
   * A call's outcome: the reference's refusal as the family's (`family`); a null the caller gave as the family's
   * `TypeMismatch` (`mismatch`) of an `ArgumentType` naming the element's host type, the list's position and the
   * element's index.
   */
  def outcome[E, J, A](e: Either[CallerRead[E], A])(family: E => J, mismatch: SchemaReason.ArgumentType => J): Result[A, J] =
    Values.result(e.left.map {
      case Refused(error) => family(error)
      case HostNull(element, position, index) =>
        mismatch(new SchemaReason.ArgumentType(element, position.toLong, java.util.OptionalLong.of(index)))
    })

  /**
   * Each element of the caller's list, read once, in order, and taken apart by `parts`, which reads each of its parts
   * once: the first element that is null, or of which `parts` finds a part null, is `HostNull` of `element` at
   * `position` and its index, and nothing past it is read. What is read is never read again, so each reference is
   * the one the caller returned. The arrays are the caller's, not copies: the checks and the copies that follow run
   * once every list is read, with none of the caller's code run between them, so an array the caller's code changes
   * while the lists are read (a later element's getter writing an earlier element's array) is taken as it stands then.
   */
  def captured[A, B](as: java.util.List[A], element: HostType, position: Int)(
    parts: A => Option[B]
  ): Either[CallerRead[Nothing], Vector[B]] =
    folded(as, element, position)(Vector.empty[B])((done, a) => parts(a).map(done :+ _))

  /**
   * The caller's list read once, as [[captured]] reads it, each element taken apart by `step` with what the elements
   * before it gave, so a read can settle on an answer and take no more than the null checks from the elements after
   * it. The list is read through one iterator alone: no other method of it runs, so a list whose size or emptiness it
   * finds by reading itself is read once all the same.
   */
  def folded[A, S](as: java.util.List[A], element: HostType, position: Int)(z: S)(
    step: (S, A) => Option[S]
  ): Either[CallerRead[Nothing], S] =
    LazyList
      .from(as.iterator.asScala)
      .zipWithIndex
      .foldLeftM(z) { case (s, (a, i)) => Option(a).flatMap(step(s, _)).toRight(HostNull(element, position, i.toLong)) }
}
