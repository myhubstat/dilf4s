package xyz.kd5ujc.core.canonical

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.Files

import cats.effect.IO

import scala.collection.immutable.TreeMap

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.vectors.CanonicalVectors
import xyz.kd5ujc.test.{fixture, fixtureAt, unexpected}

import org.scalacheck.Gen
import scodec.bits.ByteVector
import weaver.SimpleIOSuite
import weaver.scalacheck.Checkers

/**
 * The node count each value caches beside its weight ([[CanonicalValue.nodes]]): the weight table of
 * docs/specs/jlvm.md section 2 with every payload term removed, checked against that definition walked recursively, on
 * generated values, on values every constructor builds, and on the canonical-encoding vectors' values, decoded and
 * built.
 */
object NodeCountSuite extends SimpleIOSuite with Checkers {

  import NodeCounts.{Max, agree, counted}

  private def t(s: String): CText = CanonicalValue.text(s).fixture

  test("the node count is the definition's, at most the weight, and the weight less it is the payload") {
    forall(CanonicalGens.value(4))(v => counted("generated", v))
  }

  test("a value decoded from CBOR, or parsed from its JSON, has the node count and weight of the value built") {
    forall(Gen.zip(CanonicalGens.value(4), CanonicalGens.jsonValue(4))) {
      case (v, j) =>
        agree("cbor", v, Cbor.decode(CanonicalGens.encoded(v)).fixture)
          .and(agree("json", j, CanonicalJson.parse(CanonicalJson.render(j).fixture).fixture))
    }
  }

  pureTest("each kind's node count and weight, the scalars' payload apart") {
    val two = BigInt(2)
    def rational(n: BigInt, d: BigInt) = CanonicalValue.number(xyz.kd5ujc.numerics.Ratio.of(n, d).fixture).fixture
    val kinds: List[(String, CanonicalValue, Long, Long)] = List(
      ("null", CNull, 1L, 1L),
      ("true", True, 1L, 1L),
      ("2^64", CanonicalGens.int(two.pow(64)), 1L, 2L),
      ("-2^127 - 1", CanonicalGens.int(-two.pow(127) - 1), 1L, 3L),
      ("1/2", rational(1, 2), 2L, 2L),
      ("2^64/3", rational(two.pow(64), 3), 2L, 3L),
      ("text é😀", t("é😀"), 1L, 7L),
      ("bytes of 3", CBytes(ByteVector.fill(3)(1)), 1L, 4L),
      ("[]", EmptyArray, 1L, 1L),
      ("{}", EmptyMap, 1L, 1L),
      ("[null, \"ab\"]", CanonicalValue.array(Vector(CNull, t("ab"))).fixture, 3L, 5L),
      ("{\"é\": null}", CanonicalValue.map(List("é" -> CNull)).fixture, 1L, 1L),
      ("{\"ab\": 1/2}", CanonicalValue.map(List("ab" -> rational(1, 2))).fixture, 4L, 6L)
    )
    kinds.foldLeft(expect.same(13, kinds.size)) {
      case (acc, (name, v, nodes, weight)) =>
        acc.and(expect.same(name -> (nodes, weight), name -> (v.nodes, v.weight))).and(counted(name, v))
    }
  }

  pureTest("a shared part counts every time it occurs, and the count saturates where the weight does") {
    // [x, x] doubles: from "ab" (1 node, weight 3), k doublings have 2^(k+1) - 1 nodes and weight 2^(k+2) - 1
    def doubled(k: Int): CanonicalValue = (1 to k).foldLeft[CanonicalValue](t("ab"))((v, _) => CanonicalValue.array(Vector(v, v)).fixture)
    val two = BigInt(2)
    def sizes(k: Int): (BigInt, BigInt) = {
      val v = doubled(k)
      (BigInt(v.nodes), BigInt(v.weight))
    }
    expect
      .same((two.pow(61) - 1, two.pow(62) - 1), sizes(60))
      .and(expect.same((two.pow(62) - 1, Max), sizes(61)))
      .and(expect.same((Max, Max), sizes(62)))
      .and(expect.same((Max, Max), sizes(80)))
      // weight exact at 61 doublings: the payload, 2 bytes in each of 2^61 texts, is still weight less nodes
      .and(expect.same(two.pow(62), BigInt(doubled(61).weight) - BigInt(doubled(61).nodes)))
  }

  pureTest("a map with a saturated weight recounts its node count exactly when an entry changes") {
    val two = BigInt(2)
    // 2^61 - 1 nodes and weight 2^62 - 1: two of them saturate the map's weight, not its 2^62 + 1 nodes
    val big = (1 to 60).foldLeft[CanonicalValue](t("ab"))((v, _) => CanonicalValue.array(Vector(v, v)).fixture)
    val both = CanonicalValue.map(List("a" -> big, "b" -> big)).fixture
    val one = CanonicalValue.removed(both, t("b"))
    val again = CanonicalValue.updated(one, t("b"), big).fixture
    val replaced = CanonicalValue.updated(both, t("b"), CInt(7)).fixture
    expect
      .same((two.pow(62) + 1, Max), (BigInt(both.nodes), BigInt(both.weight)))
      .and(expect.same((two.pow(61) + 1, two.pow(62) + 2), (BigInt(one.nodes), BigInt(one.weight))))
      .and(expect.same((BigInt(both.nodes), BigInt(both.weight)), (BigInt(again.nodes), BigInt(again.weight))))
      .and(expect.same((two.pow(61) + 3, two.pow(62) + 5), (BigInt(replaced.nodes), BigInt(replaced.weight))))
      .and(expect.same(TreeMap(0 -> 1, 60 -> 1), replaced.childDepths))
  }

  test("updated, removed, merged, textKeyed and mapScalars build the node count the definition gives") {
    // shown as values, which have a Show: a map that is not one is wrapped in one
    val maps: Gen[CanonicalValue] = CanonicalGens.value(3).map {
      case m: CMap => m
      case other   => CanonicalValue.map(List("x" -> other)).fixture
    }
    // a scalar map that changes node counts: a rational becomes one node, null drops its entry
    def flatten(s: Scalar): Scalar = s match {
      case CRational(_) => CInt(1)
      case CBool(_)     => CNull
      case other        => other
    }
    forall(Gen.zip(maps, maps, CanonicalGens.text, CanonicalGens.value(2))) {
      case (m: CMap, n: CMap, k, v) =>
        val key = t(k)
        val keyed = m.entries.toVector.map { case (name, x) => t(name) -> x }
        val updated = CanonicalValue.updated(m, key, v).fixture
        counted("updated", updated)
          .and(counted("removed", CanonicalValue.removed(m, key)))
          .and(counted("merged", CanonicalValue.merged(Vector(m, n))))
          .and(counted("textKeyed", CanonicalValue.textKeyed(keyed).fixture))
          .and(counted("mapScalars", CanonicalValue.mapScalars(m)(flatten)))
          .and(expect.same(CanonicalValue.map(m.entries.updated(k, v).toList).fixture.nodes, updated.nodes))
      case _ => failure("the generator only yields maps")
    }
  }

  test("a chain of updates and removals keeps the node count exact, as a map built afresh has it") {
    val deep = (1 to 6).foldLeft[CanonicalValue](CNull)((v, _) => CanonicalValue.array(Vector(v)).fixture)
    val values = Gen.oneOf(Gen.const(deep), Gen.const(CInt(1)), Gen.const(CNull), CanonicalGens.value(2))
    forall(Gen.listOfN(30, Gen.zip(Gen.oneOf("a", "b", "c", "d"), values))) { steps =>
      steps
        .foldLeft((EmptyMap, success)) {
          case ((m, acc), (k, v)) =>
            val next = CanonicalValue.updated(m, t(k), v).fixture
            val fresh = CanonicalValue.map(next.entries.toList).fixture
            (next, acc.and(expect.same(fresh.nodes, next.nodes)).and(counted("chain", next)))
        }
        ._2
    }
  }

  /** A member of a vector file's object, which the file must have. */
  private def member(v: CanonicalValue, name: String): CanonicalValue = v match {
    case m: CMap => m.entries.get(name).getOrElse(unexpected(v, name))
    case _       => unexpected(v, name)
  }

  private def rows(v: CanonicalValue, name: String): Vector[CanonicalValue] = member(v, name) match {
    case CArray(vs) => vs
    case other      => unexpected(other, name)
  }

  private def text(v: CanonicalValue, name: String): String = member(v, name) match {
    case CText(s) => s
    case other    => unexpected(other, name)
  }

  private def decodedHex(hex: String, name: String): CanonicalValue =
    Cbor.decode(ByteVector.fromHex(hex).getOrElse(unexpected(hex, name))).fixtureAt(name)

  test("every canonical-encoding vector value: decoded, parsed and built, at the definition's node count") {
    IO.blocking(new String(Files.readAllBytes(CanonicalVectors.path), UTF_8)).map { committed =>
      val file = CanonicalJson.parse(committed).fixtureAt(CanonicalVectors.path.toString)
      // JSON rows that encode: the value parsed from the row's JSON, and the one decoded from its CBOR
      val json = rows(file, "json").collect {
        case row: CMap if row.entries.get("cbor").isDefined =>
          val input = text(row, "json")
          (input.take(40), CanonicalJson.parse(input).fixtureAt(input.take(40)), decodedHex(text(row, "cbor"), input.take(40)))
      }
      // model rows: the value the generator builds directly, and the one decoded from its CBOR
      val built = CanonicalVectors.modelInputs.toMap
      val model = rows(file, "model").map { row =>
        val name = text(row, "value")
        (name, built.getOrElse(name, unexpected(row, name)), decodedHex(text(row, "cbor"), name))
      }
      // CBOR limit rows: each leaf decoded and wrapped as the row says; those with shared parts are 2^31 nulls paired,
      // 2^32 - 1 nodes and as much weight, past what the recursive definition can walk, so they are checked by that form
      val limits = rows(file, "limits").collect {
        case row: CMap =>
          val name = text(row, "name")
          val steps = row.entries.get("steps").fold(Vector.empty[(String, BigInt)]) {
            case CArray(ws) =>
              ws.map(w =>
                (member(w, "template"), member(w, "times")) match {
                  case (CText(tpl), CInt(n)) => tpl -> n
                  case other                 => unexpected(other, name)
                }
              )
            case other => unexpected(other, name)
          }
          (name, steps.nonEmpty, BuiltValues.limitValue(text(row, "value"), steps).fixtureAt(name))
      }
      val (shared, walked) = limits.partition(_._2)
      val pairs = (json ++ model).foldLeft(expect.same((71, 11), (json.size, model.size))) {
        case (acc, (name, b, d)) => acc.and(agree(name, b, d)).and(counted(name, b)).and(counted(name, d))
      }
      val wrapped = walked.foldLeft(expect.same((28, 25, 3), (limits.size, walked.size, shared.size))) {
        case (acc, (name, _, v)) => acc.and(counted(name, v))
      }
      shared.foldLeft(pairs.and(wrapped)) {
        case (acc, (name, _, v)) =>
          acc.and(expect.same(name -> ((BigInt(1) << 32) - 1, (BigInt(1) << 32) - 1), name -> (BigInt(v.nodes), BigInt(v.weight))))
      }
    }
  }
}
