package xyz.kd5ujc.jlvm

import cats.effect.{IO, Resource}
import cats.syntax.all._

import xyz.kd5ujc.core.canonical.{CanonicalValue, Cbor, NodeCounts}
import xyz.kd5ujc.test.fixtureAt

import weaver.IOSuite

/**
 * The node count each value caches beside its weight ([[CanonicalValue.nodes]]), on the JLVM vectors' values: every
 * case's data as the evaluation reads it, and every result the evaluator builds, each against the recursive definition
 * ([[NodeCounts]]) and against the same value decoded from its encoding.
 */
object NodeCountVectorsSuite extends IOSuite {

  type Res = (Jlvm, JlvmVectors.Inputs)
  def sharedResource: Resource[IO, Res] = Resource.eval((Jlvm.reference[IO], JlvmVectors.inputs).tupled)

  /** A case's data as the evaluation reads it: its CBOR decoded, or its JSON surface parsed; a refused one has none. */
  private def data(i: JlvmVectors.Input): Option[CanonicalValue] =
    i.dataCbor.fold(JsonSurface.parse(i.data).toOption)(h => FixtureHex.digits(h).flatMap(b => Cbor.decode(b).toOption))

  test("every vector case's data and result, built and decoded, has the definition's node count") {
    case (jlvm, in) =>
      IO {
        val read = in.cases.flatMap(i => data(i).map(s"data: ${i.name}" -> _))
        val results = in.cases.flatMap(i => JlvmVectors.run(jlvm, i).result.toOption.map(s"result: ${i.name}" -> _))
        val values = read ++ results
        values.foldLeft(expect.same((3567, 3552, 1196), (in.cases.size, read.size, results.size))) {
          case (acc, (name, v)) =>
            val decoded = Cbor.decode(Cbor.encode(v).fixtureAt(name)).fixtureAt(name)
            acc.and(NodeCounts.counted(name, v)).and(NodeCounts.agree(name, v, decoded))
        }
      }
  }
}
