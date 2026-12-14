package xyz.kd5ujc.core.canonical

import cats.syntax.all._

import xyz.kd5ujc.models.codec_errors.PathSegment
import xyz.kd5ujc.models.jlvm.{JlvmArray, JlvmExpr, JlvmMap, JlvmNull, JlvmVarAt}
import xyz.kd5ujc.models.sigma_vectors.{SigmaProposition, SigmaType}
import xyz.kd5ujc.test.fixture
import xyz.kd5ujc.test.stack.StackProbe

import weaver.SimpleIOSuite

/**
 * A model's encoder checks its level before each descent and refuses at the depth bound (conformance.md section 4), as
 * Rust's and Go's do: a model nested 20,000 deep by a caller, through a record, an array or a map of text keys, is
 * refused with the bound, on half a normal stack, before any of it past the bound is read. Its decoder reads what it
 * holds on a stack of its own too, so a value at the bound decodes on half a normal stack.
 */
object CodecStackSuite extends SimpleIOSuite {

  private val Deep = 20000

  private val refused = Left(CanonicalError.DepthExceeded(CanonicalValue.MaxDepth))

  /**
   * `n` nodes, each holding the one below it, over `bottom` (`{}` unless given); a map's entries can be refused, so its
   * chain is an `Either`.
   */
  private def chain(n: Int, bottom: JlvmExpr = JlvmNull())(
    node: JlvmExpr => Either[CanonicalError, JlvmExpr]
  ): Either[CanonicalError, JlvmExpr] =
    (1 to n).foldLeft(bottom.asRight[CanonicalError])((below, _) => below.flatMap(node))

  private val record: JlvmExpr => Either[CanonicalError, JlvmExpr] = e => JlvmVarAt(e, None).asRight
  private val array: JlvmExpr => Either[CanonicalError, JlvmExpr] = e => JlvmArray(Vector(e)).asRight
  private val map: JlvmExpr => Either[CanonicalError, JlvmExpr] = e => CanonicalEntries.from(List("a" -> e)).map(JlvmMap(_))

  private def encoded(n: Int)(node: JlvmExpr => Either[CanonicalError, JlvmExpr]): Either[Codec.Refusal, Int] =
    chain(n)(node).flatMap(JlvmExpr.codec.encode).map(_.depth)

  /** A record holding another of its kind under `n`, or none. */
  final private case class Nest(n: Option[Nest])

  private object Nest {

    /** Its codec, the field `n` reached through `layers` deferred codecs and one more, which closes the cycle. */
    def codec(layers: Int): Codec[Nest] = {
      lazy val layered: Codec[Nest] = (1 to layers).foldLeft(Codec.defer(nest))((c, _) => Codec.defer(c))
      lazy val nest: Codec[Nest] = Codec.leveled(
        (a, level) => Codec.record(level)(inner => List(Codec.optionalField("n", layered, a.n, inner))),
        CanonicalDecoder.record(List("n"))(_.optional[Nest]("n")(using layered.decoder).map(Nest(_)))
      )
      nest
    }
  }

  test("a model 20,000 deep is refused at the bound: through a record, an array and a map") {
    StackProbe.fits("20,000 deep")(List(record, array, map).map(encoded(Deep)))(rs => expect.same(List.fill(3)(refused), rs))
  }

  test("a model as deep as the bound is encoded, and one a node deeper refused") {
    // a record is a level a node; an array or a map of text keys two, the record holding it and itself
    val bounds =
      List((record, CanonicalValue.MaxDepth - 1), (array, CanonicalValue.MaxDepth / 2 - 1), (map, CanonicalValue.MaxDepth / 2 - 1))
    StackProbe.fits("the bound")(bounds.map { case (node, n) => (encoded(n)(node), encoded(n + 1)(node)) }) { rs =>
      expect.same(
        List(
          (Right(CanonicalValue.MaxDepth), refused),
          (Right(CanonicalValue.MaxDepth - 1), refused),
          (Right(CanonicalValue.MaxDepth - 1), refused)
        ),
        rs
      )
    }
  }

  test("a codec mapped, or deferred, 20,000 times over encodes a step at a time") {
    val mapped = (1 to Deep).foldLeft(Codec.bool)((c, _) => c.imap(identity)(identity))
    val deferred = (1 to Deep).foldLeft(Codec.bool)((c, _) => Codec.defer(c))
    StackProbe.fits("20,000 codecs")((mapped.encode(true), deferred.encode(false))) { rs =>
      expect.same((Right(CanonicalValue.CBool(true)), Right(CanonicalValue.CBool(false))), rs)
    }
  }

  test("a model at the bound, each level reached through 1,000 deferred codecs, encodes on half a normal stack") {
    // 256 levels of 1,002 steps each: a recursive encoder would take a frame a step, past a whole normal stack
    val nest = Nest.codec(1000)
    def chain(n: Int): Nest = (1 until n).foldLeft(Nest(None))((below, _) => Nest(Some(below)))
    StackProbe.fits("1,000 codecs a level")(
      (nest.encode(chain(CanonicalValue.MaxDepth)).map(v => (v.depth, v.weight)), nest.encode(chain(CanonicalValue.MaxDepth + 1)))
    ) {
      case (atBound, past) =>
        // each level's map: its node and its key "n" (2), around the innermost {} (1)
        expect.same(Right((CanonicalValue.MaxDepth, 3L * (CanonicalValue.MaxDepth - 1) + 1L)), atBound).and(expect.same(refused, past))
    }
  }

  test("an array and a map of a million members encode on half a normal stack, each member charged as it is built") {
    val n = 1000000
    val members = Vector.fill(n)(true)
    val entries = CanonicalEntries.from((0 until n).map(i => f"$i%07d" -> true)).fixture
    StackProbe.fits("a million members")(
      (Codec.vector(Codec.bool, 0, None).encode(members).map(_.weight), Codec.textMap(Codec.bool).encode(entries).map(_.weight))
    ) {
      case (array, map) =>
        // an array's node and each member's; a map's node, and each key's (8: its node and 7 digits) and value's
        expect.same(Right(n + 1L), array).and(expect.same(Right(1L + 9L * n), map))
    }
  }

  pureTest("an array is refused at the bound before its length is checked, and for its length a level above") {
    def at(n: Int) = (1 to n).toList.foldM(Codec.Level.Root)((level, _) => Codec.nested(level))
    val none = Codec.vector(Codec.bool, 0, Some(0))
    expect
      .same(refused, at(CanonicalValue.MaxDepth).flatMap(l => Codec.run(l)(none.encodeAt(Vector(true), _))))
      .and(
        expect.same(
          Left(Codec.mismatch(SchemaReason.ArrayLength(1L, 0, Some(0)))),
          at(CanonicalValue.MaxDepth - 1).flatMap(l => Codec.run(l)(none.encodeAt(Vector(true), _)))
        )
      )
      .and(expect.same(refused, at(CanonicalValue.MaxDepth + 1)))
  }

  test("a model at the bound decodes: through a record, an array and a map") {
    // 255 records around a JlvmNull, and 127 arrays around an empty one and maps around an empty one (a record and its
    // array or map are two levels): each the deepest value the encoder writes
    val half = CanonicalValue.MaxDepth / 2 - 1
    val bounds = List(
      (record, CanonicalValue.MaxDepth - 1, JlvmNull()),
      (array, half, JlvmArray(Vector())),
      (map, half, JlvmMap(CanonicalEntries.empty))
    )
    StackProbe.fits("the bound") {
      bounds.map {
        case (node, n, bottom) =>
          chain(n, bottom)(node).flatMap(e => JlvmExpr.codec.encode(e).map(v => (v.depth, JlvmExpr.codec.decoder.decode(v), e)))
      }
    } { rs =>
      expect
        .same(List.fill(3)(Right(CanonicalValue.MaxDepth)), rs.map(_.map(_._1)))
        .and(
          rs.foldMap(
            _.fold(e => failure(s"the model at the bound is encoded: $e"), (_, decoded, model) => expect.same(Right(model), decoded))
          )
        )
    }
  }

  test("a value at the bound refused at its deepest node names the path to it") {
    // a map no alternative of a JlvmExpr takes, held as the path of 255 records
    val bottom = CanonicalValue.map(List("zz" -> CanonicalValue.CInt(1L))).fixture
    val value = (1 to CanonicalValue.MaxDepth - 1).foldLeft[CanonicalValue](bottom)((v, _) => CanonicalValue.map(List("path" -> v)).fixture)
    StackProbe.fits("the bound")(JlvmExpr.codec.decoder.decode(value)) { r =>
      expect.same(
        Left(DecodeFailure(List.fill(CanonicalValue.MaxDepth - 1)(PathSegment.Key(Preview.of("path"))), DecodeReason.NoMapAlternative(1))),
        r
      )
    }
  }

  test("a SigmaProposition at the bound decodes") {
    // a proposition is a map and its children an array: 127 around one of no children are 256 levels
    val empty = SigmaProposition(SigmaType.And, None, None, None, None, None, None, Some(Vector()))
    val deep = (1 to CanonicalValue.MaxDepth / 2 - 1).foldLeft(empty)((p, _) => empty.copy(children = Some(Vector(p))))
    StackProbe.fits("the bound")(SigmaProposition.codec.encode(deep).map(v => (v.depth, SigmaProposition.codec.decoder.decode(v)))) { r =>
      expect.same(Right((CanonicalValue.MaxDepth, Right(deep))), r)
    }
  }

  test("a codec mapped, or deferred, 20,000 times over decodes a step at a time") {
    val mapped = (1 to Deep).foldLeft(Codec.bool)((c, _) => c.imap(identity)(identity))
    val deferred = (1 to Deep).foldLeft(Codec.bool)((c, _) => Codec.defer(c))
    val (yes, no) = (CanonicalValue.CBool(true), CanonicalValue.CBool(false))
    StackProbe.fits("20,000 codecs")(
      (mapped.decoder.decode(yes), deferred.decoder.decode(no), mapped.decoder.decode(CanonicalValue.CNull))
    ) { rs =>
      expect.same(
        (Right(true), Right(false), Left(DecodeFailure(Nil, DecodeReason.ExpectedType(Vector(ValueKind.Bool), ValueKind.Null)))),
        rs
      )
    }
  }
}
