package xyz.kd5ujc.core.canonical

import java.util.Objects

import cats.Eval

import scala.annotation.tailrec
import scala.util.hashing.MurmurHash3

import scodec.bits.ByteVector

/**
 * The walks of a generated model that holds itself, such as a JLVM expression (conformance.md section 4): models-gen
 * gives its case classes an equality and a hash that keep stacks of their own, and a rendering that recurses no deeper
 * than [[Depth]] levels, so a model a caller nests as deep as it likes is compared, hashed and rendered without a frame
 * per level. The generated code says, for the rule every record of the cycle holds (its pivot), what each node holds
 * and how it is hashed and rendered from what it holds; these run it.
 *
 * Each agrees with what Scala derives for a case class wherever that finishes: the equality is the derived one, the
 * hash is the derived hash, and the rendering is the derived one to [[Depth]] levels of the pivot, each deeper one
 * shown as `…`, as Rust's generated `Debug` and [[CanonicalValue.inspect]] show them.
 */
object Walks {

  /** How many levels of a model a rendering shows: [[CanonicalValue.DebugDepth]], as the SDKs' `DEBUG_DEPTH`. */
  val Depth: Int = CanonicalValue.DebugDepth

  /** What a rendering shows for a level past [[Depth]]. */
  val Elided: String = "…"

  /**
   * Whether `a` and `b` are the same model, from a worklist of pairs of nodes: `matched` checks two nodes' own fields
   * and shape, cheap first, and gives the pairs of nodes they hold when they agree but for those, none when they differ.
   * The pairs a node holds are taken one at a time, so a difference ends the walk before any pair after it is built. A
   * pair of one node twice is the same without a look inside it, and a pair of a node and null is not.
   */
  def same[A <: AnyRef](a: A, b: A)(matched: (A, A) => Option[Iterator[(A, A)]]): Boolean = {
    @tailrec
    def go(todo: List[LazyList[(A, A)]]): Boolean =
      todo match {
        case Nil => true
        case pending :: rest =>
          pending.headOption match {
            case None                                   => go(rest)
            case Some((x, y)) if x eq y                 => go(pending.drop(1) :: rest)
            case Some((x, y)) if isNull(x) || isNull(y) => false
            case Some((x, y)) =>
              matched(x, y) match {
                case Some(held) => go(LazyList.from(held) :: pending.drop(1) :: rest)
                case None       => false
              }
          }
      }
    go(List(LazyList(a -> b)))
  }

  /**
   * Whether `x` is null: a caller may leave a field of a case class null, and the walks take it as the derived
   * methods do (it equals only null, hashes as 0 and renders as `null`).
   */
  def isNull(x: Any): Boolean = Objects.isNull(x)

  /**
   * What a walk compares of a field before its contents, as the derived equality tells them apart: a text's length, a
   * byte string's, an array's or a map's size, and -1 for null, which no value has.
   */
  def size(x:    String): Long = if (isNull(x)) -1L else x.length.toLong
  def size(x:    ByteVector): Long = if (isNull(x)) -1L else x.size
  def size(x:    Vector[?]): Long = if (isNull(x)) -1L else x.size.toLong
  def size[A](x: CanonicalEntries[A]): Long = if (isNull(x)) -1L else x.size.toLong

  /** Whether an option is null (-1), empty (0) or defined (1): what a walk compares of it first. */
  def presence(x: Option[?]): Int = if (isNull(x)) -1 else if (x.isDefined) 1 else 0

  /** The pair of what two options hold, if both hold one: none when either is null or empty. */
  def both[A](x: Option[A], y: Option[A]): Iterator[(A, A)] =
    if (isNull(x) || isNull(y)) Iterator.empty else x.iterator.zip(y)

  /** The pairs of the elements of two arrays of one size, in order: none when either is null. */
  def zipped[A](x: Vector[A], y: Vector[A]): Iterator[(A, A)] =
    if (isNull(x) || isNull(y)) Iterator.empty else x.iterator.zip(y)

  /** Whether each key of `x` is a key of `y`, two maps of one size: both null, or neither and the keys the same. */
  def keysIn[A](x: CanonicalEntries[A], y: CanonicalEntries[A]): Boolean =
    if (isNull(x) || isNull(y)) isNull(x) && isNull(y) else x.keysIterator.forall(y.contains)

  /** The pairs of the values of two maps under each key of `x` that `y` has, in `x`'s order: none when either is null. */
  def pairs[A](x: CanonicalEntries[A], y: CanonicalEntries[A]): Iterator[(A, A)] =
    if (isNull(x) || isNull(y)) Iterator.empty else x.iterator.flatMap((k, v) => y.get(k).map(v -> _))

  /** A hash or a rendering still to compute, or a field's: a step of the walk's own stack. */
  type Step[A] = Eval[A]

  /** `a`, computed. */
  def now[A](a: A): Step[A] = Eval.now(a)

  /** `step`, built only when the walk reaches it. */
  def defer[A](step: => Step[A]): Step[A] = Eval.defer(step)

  /** Each of `xs` through `f`, in order, each built only when the walk reaches it. */
  private def each[A, B](xs: Vector[A])(f: A => Step[B]): Step[Vector[B]] = {
    def from(i: Int, done: Vector[B]): Step[Vector[B]] =
      if (i == xs.size) now(done) else f(xs(i)).flatMap(b => from(i + 1, done :+ b))
    defer(from(0, Vector.empty))
  }

  /** Each of `m`'s values through `f`, under its key, in `m`'s order, each built only when the walk reaches it. */
  private def entries[A, B](m: CanonicalEntries[A])(f: A => Step[B]): Step[CanonicalEntries[B]] =
    each(m.toVector)((k, v) => f(v).map(k -> _)).map(CanonicalEntries.insertedLike(m, _))

  /** What a null field stands as in a hash (as `null.##`) and in a rendering. */
  private val NullHash: Int = 0
  private val NullShown: String = "null"

  /**
   * The derived hash of a field that holds nodes, from their hashes (`f`, each a step): an array's, an option's or a
   * map's, as Scala hashes it, each node's hash mixed in as the node itself would be; a null field's is 0.
   */
  def hashOf[A](xs: Vector[A])(f: A => Step[Int]): Step[Int] = if (isNull(xs)) now(NullHash) else each(xs)(f).map(_.##)
  def hashOf[A](x: Option[A])(f: A => Step[Int]): Step[Int] =
    if (isNull(x)) now(NullHash) else x.fold(now(x.##))(a => defer(f(a)).map(Some(_).##))
  def hashOf[A](m: CanonicalEntries[A])(f: A => Step[Int]): Step[Int] = if (isNull(m)) now(NullHash) else entries(m)(f).map(_.##)

  /**
   * The derived rendering of a field that holds nodes, from their renderings (`f`, each a step): an array's, an
   * option's or a map's, as Scala renders it; a null field's is `null`.
   */
  def showOf[A](xs: Vector[A])(f: A => Step[String]): Step[String] = if (isNull(xs)) now(NullShown) else each(xs)(f).map(_.toString)
  def showOf[A](x: Option[A])(f: A => Step[String]): Step[String] =
    if (isNull(x)) now(NullShown) else x.fold(now(x.toString))(a => defer(f(a)).map(Some(_).toString))
  def showOf[A](m: CanonicalEntries[A])(f: A => Step[String]): Step[String] =
    if (isNull(m)) now(NullShown) else entries(m)(f).map(_.toString)

  /** A null node's hash, as `null.##`, and its rendering. */
  def nullHash: Step[Int] = now(NullHash)
  def nullShown: Step[String] = now(NullShown)

  /**
   * The hash Scala derives for a case class named `prefix` whose fields hash as `fields` do: a node the model holds is
   * given as its hash, an array of them as the array of their hashes, so each mixes in as the node itself would.
   */
  def productHash(prefix: String, fields: Any*): Int =
    if (fields.isEmpty) prefix.hashCode
    else
      MurmurHash3.finalizeHash(
        fields.foldLeft(MurmurHash3.mix(MurmurHash3.productSeed, prefix.hashCode))((h, f) => MurmurHash3.mix(h, f.##)),
        fields.size
      )

  /**
   * The rendering Scala derives for a case class named `prefix` whose fields render as `fields` do: a node the model
   * holds is given as its rendering, an array of them as the array of their renderings.
   */
  def rendered(prefix: String, fields: Any*): String = fields.mkString(s"$prefix(", ",", ")")
}
