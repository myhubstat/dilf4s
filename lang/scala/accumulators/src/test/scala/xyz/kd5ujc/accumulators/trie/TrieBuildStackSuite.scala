package xyz.kd5ujc.accumulators.trie

import cats.effect.IO

import xyz.kd5ujc.core.hash.Sha256
import xyz.kd5ujc.test.stack.StackProbe

import scodec.bits.ByteVector
import weaver.SimpleIOSuite

/**
 * A trie as deep as its keys, a chain of prefixes (each key the one before it and a byte more), built in parallel to its
 * whole depth: each level's effect is built as it runs, so building the effect takes no stack of the trie's depth, and
 * the trie built is the sequential build's.
 */
object TrieBuildStackSuite extends SimpleIOSuite {

  private val T = TrieHashing[Sha256]
  private val Keys = 2000

  test("a chain of prefixes is built in parallel to its whole depth, as the sequential build builds it") {
    val entries = (1 to Keys).toList.map(i => ByteVector.fill(i.toLong)(0) -> T.value(ByteVector.fromInt(i)))
    def counts(t: Trie[Sha256]) = t.storedNodes.view.mapValues(_._2).toMap
    KeyMode
      .variable(Keys)
      .fold(
        e => IO.pure(failure(s"a mode of $Keys bytes: $e")),
        mode =>
          StackProbe.run(Trie.fromEntriesPar[IO, Sha256](mode, entries, parallelDepth = Keys + 1)).flatMap {
            case Left(e) => IO.raiseError(StackProbe.Threw("the parallel build's effect", StackProbe.Bytes, e))
            case Right(built) =>
              built.map { parallel =>
                val sequential = Trie.fromEntries[Sha256](mode, entries)
                expect
                  .same(Right(Keys), parallel.map(_.nodeCount))
                  .and(expect.same(sequential.map(_.root), parallel.map(_.root)))
                  .and(expect.same(sequential.map(counts), parallel.map(counts)))
              }
          }
      )
  }
}
