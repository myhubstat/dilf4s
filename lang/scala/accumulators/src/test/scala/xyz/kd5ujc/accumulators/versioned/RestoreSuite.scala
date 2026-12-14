package xyz.kd5ujc.accumulators.versioned

import java.io.StringWriter
import java.net.URI
import java.nio.charset.StandardCharsets
import java.util.Locale
import javax.tools.{Diagnostic, DiagnosticCollector, JavaCompiler, JavaFileObject, SimpleJavaFileObject, ToolProvider}

import cats.effect.{IO, Resource}
import cats.mtl.Handle
import cats.syntax.all._

import scala.compiletime.testing.{ErrorKind, typeCheckErrors}
import scala.jdk.CollectionConverters._

import xyz.kd5ujc.accumulators.versioned.Harness._
import xyz.kd5ujc.accumulators.versioned.VersionedTrie.Head
import xyz.kd5ujc.core.canonical.{CanonicalError, CanonicalValue, Cbor, SchemaReason}
import xyz.kd5ujc.models.{versioned_trie => W}
import xyz.kd5ujc.storage.{Batch, ByteRange, Generations, RawStore, WatchedRawStore}

import fs2.Stream
import org.scalacheck.Gen
import scodec.bits.ByteVector
import weaver.scalacheck.Checkers
import weaver.{Expectations, SimpleIOSuite}

/**
 * Restore and the snapshot wire format (docs/specs/versioned-trie.md §4, §7). The reference for a restored store is a
 * store that committed the same versions and pruned through the head: the two must hold the same bytes, so that every
 * read, proof and later write behaves the same on both.
 */
object RestoreSuite extends SimpleIOSuite with Checkers {

  private type Store = VersionedTrieStore[IO, Long, H]

  private def ok[A](io: IO[Either[VersionedTrieError, A]])(f: A => Expectations): IO[Expectations] =
    io.map(_.fold(e => failure(s"unexpected $e"), f))

  private def contents(raw: RawStore[IO]): IO[List[(ByteVector, ByteVector)]] = raw.scan(ByteRange.all).compile.toList

  /** Store A commits `steps` and prunes through its head; store B restores A's snapshot. */
  private def pair(steps: List[(Long, Batch[StateKey, CanonicalValue])], chunkEntries: Int)(
    implicit h: Handle[IO, VersionedTrieError]
  ): IO[((RawStore[IO], Store), (RawStore[IO], Store), Head[Long, H])] =
    for {
      a      <- fresh
      heads  <- commitAll(a._2, steps)
      chunks <- a._2.snapshot(chunkEntries).compile.toList
      _      <- a._2.prune(steps.last._1)
      b      <- fresh
      _      <- b._2.restoreFrom(heads.last, SnapshotBudget.Largest, Stream.emits(chunks))
    } yield (a, b, heads.last)

  private final case class VersionObservation(
    head:    Either[VersionedTrieError, Option[Head[Long, H]]],
    version: Either[VersionedTrieError, VersionedTrieProof[Long, H]],
    asOf:    Either[VersionedTrieError, VersionedTrieProof[Long, H]],
    state:   Either[VersionedTrieError, VersionedTrieProof[Long, H]],
    delta:   Either[VersionedTrieError, Delta[Long, H]],
    values:  List[Either[VersionedTrieError, Option[CanonicalValue]]]
  )

  private final case class Observation(
    head:       Option[Head[Long, H]],
    entries:    List[(StateKey, CanonicalValue)],
    headProof:  VersionedTrieProof[Long, H],
    stateProof: VersionedTrieProof[Long, H],
    versions:   List[VersionObservation]
  )

  /** Every read and proof, retaining typed results over every version and the gaps between. */
  private def observe(s: Store, versions: List[Long], keys: List[StateKey])(
    implicit h: Handle[IO, VersionedTrieError]
  ): IO[Observation] = {
    val probes = (0L to versions.max + 2L).toList
    val perVersion = probes.traverse { u =>
      (
        h.attempt(s.headAt(u)),
        h.attempt(s.proveVersion(u)),
        h.attempt(s.proveAsOf(u)),
        h.attempt(s.proveState(StateQuery.keys(keys*), Some(u))),
        h.attempt(s.delta(u)),
        keys.traverse(k => h.attempt(s.get(k, Some(u))))
      ).mapN(VersionObservation.apply)
    }
    (s.head, s.scan().compile.toList, s.proveHead, s.proveState(StateQuery(keys, List(ns("a"), ns("b")), Nil)), perVersion)
      .mapN(Observation.apply)
  }

  private val laterGen: Gen[List[Batch[StateKey, CanonicalValue]]] = Gen.choose(0, 4).flatMap(Gen.listOfN(_, batchGen))

  test("PROPERTY: a store restored from a snapshot holds the same bytes as one that committed and pruned to the same head, and stays so") {
    forall(Gen.zip(stepsGen, laterGen, Gen.choose(1, 4))) {
      case (steps, later, chunkEntries) =>
        val more = later.zipWithIndex.map { case (b, i) => (steps.last._1 + 1L + 3L * i) -> b }
        val keys = (steps ++ more).flatMap(_._2.last.map(_._1)).distinct.take(6)
        ok(attempt { implicit h =>
          for {
            p      <- pair(steps, chunkEntries)
            atBase <- (contents(p._1._1), contents(p._2._1)).tupled
            seen   <- (observe(p._1._2, steps.map(_._1), keys), observe(p._2._2, steps.map(_._1), keys)).tupled
            below  <- steps.init.lastOption.traverse(st => (h.attempt(p._1._2.rollback(st._1)), h.attempt(p._2._2.rollback(st._1))).tupled)
            headsA <- commitAll(p._1._2, more, Some(steps.last._1))
            headsB <- commitAll(p._2._2, more, Some(steps.last._1))
            afterAll <- (contents(p._1._1), contents(p._2._1)).tupled
          } yield (atBase, seen, below, headsA, headsB, afterAll, p._3)
        }) {
          case (atBase, seen, below, headsA, headsB, afterAll, base) =>
            expect(
              Generations.masked(atBase._1) == Generations.masked(atBase._2),
              "identical bytes at the restored head, but for generations"
            )
              .and(expect.same(Generations.of(atBase._1).keySet, Generations.of(atBase._2).keySet))
              .and(expect.same(seen._1, seen._2))
              .and(
                expect.same(
                  steps.init.lastOption.map { st =>
                    val refused = Left(VersionedTrieError.NotRetained(versionHex(vk(st._1))))
                    (refused, refused)
                  },
                  below
                )
              )
              .and(expect.same(headsA, headsB))
              .and(
                expect(
                  Generations.masked(afterAll._1) == Generations.masked(afterAll._2),
                  "identical bytes after further commits, but for generations"
                )
              )
              .and(expect.same(model(steps ++ more).map(_._1).drop(steps.size), headsB))
              .and(expect.same(model(steps).last._1, base))
        }
    }
  }

  test("restore is one compare-and-write; a crash leaves the store empty; a non-empty store is refused") {
    val steps = List(1L -> Batch.put(key("a"), int(1)), 4L -> Batch.put(key("b/c"), int(2)))
    ok(attempt { implicit h =>
      for {
        a        <- fresh
        heads    <- commitAll(a._2, steps)
        snap     <- a._2.snapshot().compile.toList.map(cs => get(assemble(cs)))
        raw      <- RawStore.inMemory[IO].flatMap(WatchedRawStore(_))
        b        <- open(raw)
        _        <- raw.crashNextWrites(true)
        crashed  <- b.restore(heads.last, SnapshotBudget.Largest, snap).attempt
        _        <- raw.crashNextWrites(false)
        empty    <- raw.contents
        w0       <- raw.writes
        restored <- b.restore(heads.last, SnapshotBudget.Largest, snap)
        w1       <- raw.writes
        again    <- h.attempt(b.restore(heads.last, SnapshotBudget.Largest, snap))
        busy     <- h.attempt(a._2.restore(heads.last, SnapshotBudget.Largest, snap))
      } yield (crashed, empty, w1._2 - w0._2, w1._1 - w0._1, restored, again, busy, heads.last)
    }) {
      case (crashed, empty, writeIfs, writes, restored, again, busy, head) =>
        expect(crashed.isLeft, "the write failed")
          .and(expect(empty.isEmpty, "nothing landed"))
          .and(expect.same((1, 0), (writeIfs, writes)))
          .and(expect.same(head, restored))
          .and(expect.same(Left(VersionedTrieError.VersionConflict(None, Some(versionHex(vk(4L))))), again))
          .and(expect.same(Left(VersionedTrieError.VersionConflict(None, Some(versionHex(vk(4L))))), busy))
    }
  }

  test("a snapshot is checked against the trusted head: another head, tampered contents or a truncated history restore nothing") {
    val steps = List(1L -> Batch.put(key("a"), int(1)), 2L -> Batch.put(key("b"), int(2)), 3L -> Batch.delete(key("a")))
    ok(attempt { implicit h =>
      for {
        a      <- fresh
        heads  <- commitAll(a._2, steps)
        chunks <- a._2.snapshot(1).compile.toList
        snap = get(assemble(chunks))
        tries <- List(
          (heads(1), snap),
          (heads.last, snap.copy(entries = snap.entries.map { case (k, _) => k -> int(7) })),
          (heads.last, snap.copy(history = snap.history.init))
        ).traverse {
          case (trusted, s) =>
            fresh.flatMap(b => h.attempt(b._2.restore(trusted, SnapshotBudget.Largest, s)).flatMap(r => contents(b._1).map(r -> _)))
        }
      } yield tries
    }) { tries =>
      tries.foldMap { case (r, c) => expect(r.isLeft, s"$r").and(expect(c.isEmpty, "nothing written")) }
    }
  }

  test("the reader refuses a bad chunk when it arrives: no later chunk is read") {
    val steps = List(
      1L -> (Batch.put(key("a"), int(1)) ++ Batch.put(key("b"), int(2)) ++ Batch.put(key("c"), int(3))),
      2L -> Batch.empty[StateKey, CanonicalValue]
    )
    ok(attempt { implicit h =>
      for {
        a      <- fresh
        heads  <- commitAll(a._2, steps)
        chunks <- a._2.snapshot(1).compile.toList
      } yield (heads, chunks)
    }) {
      case (heads, chunks) =>
        val head = heads.last
        val top = chunks.head
        val states = chunks.collect { case s: SnapshotChunk.State[Long, H] => s: SnapshotChunk[Long, H] }
        val hist = chunks.collect { case s: SnapshotChunk.History[Long, H] => s: SnapshotChunk[Long, H] }
        def readUpTo(cs: List[SnapshotChunk[Long, H]]) = cs.foldM(SnapshotReader.start(head, SnapshotBudget.Largest))(_.feed(_))
        def keyHex(k:    String) = xyz.kd5ujc.core.canonical.Preview.of(key(k).bytes.toHex)
        val bad: List[(SnapshotRefusal, List[SnapshotChunk[Long, H]])] = List(
          SnapshotRefusal.UntrustedHead                            -> List(SnapshotChunk.Top(heads.head)),
          SnapshotRefusal.MissingInitialHead                       -> states.take(1),
          SnapshotRefusal.RepeatedHead                             -> List(top, top),
          SnapshotRefusal.KeysOutOfOrder(keyHex("c"), keyHex("b")) -> (top :: states.reverse),
          SnapshotRefusal.KeysOutOfOrder(keyHex("a"), keyHex("a")) -> (top :: states.head :: states.head :: Nil),
          SnapshotRefusal.StateAfterHistory                        -> (top :: hist.head :: states),
          SnapshotRefusal.NullValue(key("a").preview) -> List(top, SnapshotChunk.State(Vector(key("a") -> CanonicalValue.CNull))),
          SnapshotRefusal.ChunkSize(SnapshotPart.State, 0, VersionedTrie.MaxChunkEntries) -> List(top, SnapshotChunk.State(Vector.empty)),
          SnapshotRefusal.ChunkSize(SnapshotPart.State, VersionedTrie.MaxChunkEntries + 1, VersionedTrie.MaxChunkEntries) -> List(
            top,
            SnapshotChunk.State(Vector.tabulate(VersionedTrie.MaxChunkEntries + 1)(i => key(s"k$i") -> int(i)))
          ),
          SnapshotRefusal
            .ChunkSize(SnapshotPart.History, 0, VersionedTrie.MaxChunkEntries) -> List(top, SnapshotChunk.History(Vector.empty)),
          SnapshotRefusal.VersionAfterHead(vk(3L)) -> (top :: states ++ List(SnapshotChunk.History(Vector(3L -> head.stateRoot)))),
          SnapshotRefusal.WrongHeadStateRoot -> (top :: states ++ List(
            SnapshotChunk.History(Vector(1L -> heads.head.stateRoot, 2L -> T.value(ByteVector(1))))
          )),
          SnapshotRefusal.AfterHeadVersion -> (chunks :+ states.head)
        )
        bad.foldMap { case (reason, cs) => expect.same(Left(VersionedTrieError.Malformed(MalformedReason.Snapshot(reason))), readUpTo(cs)) }
          .and(expect(readUpTo(chunks).flatMap(_.finish).isRight, "the honest snapshot"))
          .and(
            expect.same(
              Left(VersionedTrieError.Malformed(MalformedReason.Snapshot(SnapshotRefusal.IncompleteHistory))),
              readUpTo(chunks.init).flatMap(_.finish)
            )
          )
    }
  }

  test("a restore is accepted exactly at the reader's budget and refused one past it, pulling and writing nothing more") {
    val steps = List(
      1L -> (Batch.put(key("a"), int(1)) ++ Batch.put(key("b"), int(70000))),
      2L -> Batch.put(key("c"), int(3))
    )
    ok(attempt { implicit h =>
      for {
        a      <- fresh
        heads  <- commitAll(a._2, steps)
        chunks <- a._2.snapshot(1).compile.toList
        // the totals the budget counts (§7): a state entry's key and canonical value, a history entry's key and root
        charges = chunks.map {
          case SnapshotChunk.Top(_)      => (0L, 0L)
          case SnapshotChunk.State(es)   => (es.size.toLong, es.foldMap { case (k, v) => k.bytes.size + Cbor.encodedLength(v) })
          case SnapshotChunk.History(vs) => (vs.size.toLong, vs.foldMap { case (u, s) => vk(u).size + s.bytes.size })
        }
        (items, bytes) = charges.combineAll
        firstHistory = chunks.indexWhere { case SnapshotChunk.History(_) => true; case _ => false }
        stateItems = charges.take(firstHistory).foldMap(_._1)
        restore = (budget: SnapshotBudget, tail: Stream[IO, SnapshotChunk[Long, H]]) =>
          fresh.flatMap(b =>
            h.attempt(b._2.restoreFrom(heads.last, budget, Stream.emits(chunks) ++ tail)).flatMap(r => contents(b._1).map(r -> _))
          )
        exact     <- restore(get(SnapshotBudget.of(items, bytes)), Stream.empty)
        overItems <- restore(get(SnapshotBudget.of(items - 1L, bytes)), Stream.empty)
        overBytes <- restore(get(SnapshotBudget.of(items, bytes - 1L)), Stream.empty)
        // the state fills this budget: the first history chunk is refused, and the stream is not pulled past it
        historyOver <- fresh.flatMap { b =>
          h.attempt(
            b._2.restoreFrom(
              heads.last,
              get(SnapshotBudget.of(stateItems, bytes)),
              Stream.emits(chunks.take(firstHistory + 1)) ++ Stream.raiseError[IO](new IllegalStateException("read on"))
            )
          ).flatMap(r => contents(b._1).map(r -> _))
        }
      } yield (heads.last, items, bytes, stateItems, charges(firstHistory)._1, exact, overItems, overBytes, historyOver)
    }) {
      case (head, items, bytes, stateItems, firstHistoryItems, exact, overItems, overBytes, historyOver) =>
        expect
          .same(Right(head), exact._1)
          .and(expect(exact._2.nonEmpty, "the restore at the budget is written"))
          .and(
            expect.same(
              Left(VersionedTrieError.TooLarge(LimitSubject.SnapshotTotal(SnapshotResource.Items, items), items - 1L)),
              overItems._1
            )
          )
          .and(expect.same(Nil, overItems._2))
          .and(
            expect
              .same(Left(VersionedTrieError.TooLarge(LimitSubject.SnapshotTotal(SnapshotResource.Bytes, bytes), bytes - 1L)), overBytes._1)
          )
          .and(expect.same(Nil, overBytes._2))
          .and(
            expect.same(
              Left(
                VersionedTrieError.TooLarge(LimitSubject.SnapshotTotal(SnapshotResource.Items, stateItems + firstHistoryItems), stateItems)
              ),
              historyOver._1
            )
          )
          .and(expect.same(Nil, historyOver._2))
          .and(expect.same("a snapshot's items", LimitSubject.SnapshotTotal(SnapshotResource.Items, 1L).message))
    }
  }

  pureTest("a chunk is checked for its item count, the item total, its other rules, then the byte total") {
    val root = T.empty
    val head = Head[Long, H](1L, root, root)
    val top: SnapshotChunk[Long, H] = SnapshotChunk.Top(head)
    val nul: SnapshotChunk[Long, H] = SnapshotChunk.State(Vector(key("a") -> CanonicalValue.CNull))
    val one: SnapshotChunk[Long, H] = SnapshotChunk.State(Vector(key("a") -> int(1)))
    def feed(budget: SnapshotBudget, c: SnapshotChunk[Long, H]) = SnapshotReader.start(head, budget).feed(top).flatMap(_.feed(c))
    val noItems = get(SnapshotBudget.of(0L, SnapshotBudget.MaxLimit))
    val noBytes = get(SnapshotBudget.of(SnapshotBudget.MaxLimit, 0L))
    expect
      .same(Left(VersionedTrieError.TooLarge(LimitSubject.SnapshotTotal(SnapshotResource.Items, 1L), 0L)), feed(noItems, nul))
      .and(
        expect.same(
          Left(VersionedTrieError.Malformed(MalformedReason.Snapshot(SnapshotRefusal.NullValue(key("a").preview)))),
          feed(noBytes, nul)
        )
      )
      .and(
        expect.same(
          Left(VersionedTrieError.TooLarge(LimitSubject.SnapshotTotal(SnapshotResource.Bytes, key("a").bytes.size + 1L), 0L)),
          feed(noBytes, one)
        )
      )
      .and(expect.same(Left(SnapshotBudget.OutOfRange(SnapshotResource.Items, -1L)), SnapshotBudget.of(-1L, 0L)))
      .and(
        expect.same(
          Left(SnapshotBudget.OutOfRange(SnapshotResource.Bytes, SnapshotBudget.MaxLimit + 1L)),
          SnapshotBudget.of(0L, SnapshotBudget.MaxLimit + 1L)
        )
      )
      .and(expect(SnapshotBudget.of(SnapshotBudget.MaxLimit, SnapshotBudget.MaxLimit).isRight, "the largest budget"))
  }

  pureTest("Scala reaches a budget only through of and Largest: no constructor, apply, copy or Mirror") {
    val rejected = List(
      typeCheckErrors("new SnapshotBudget(-1L, 0L)"),
      typeCheckErrors("SnapshotBudget(-1L, 0L)"),
      typeCheckErrors("SnapshotBudget.Largest.copy(items = -1L)"),
      typeCheckErrors("summon[scala.deriving.Mirror.ProductOf[SnapshotBudget]]")
    )
    expect
      .same(List.empty, typeCheckErrors("SnapshotBudget.of(-1L, 0L)") ++ typeCheckErrors("SnapshotBudget.Largest"))
      .and(expect.same(List.fill(4)(List(ErrorKind.Typer)), rejected.map(_.map(_.kind))))
  }

  /** A Java compilation unit held in memory. */
  private final class JavaSource(name: String, code: String)
      extends SimpleJavaFileObject(URI.create(s"string:///$name.java"), JavaFileObject.Kind.SOURCE) {
    override def getCharContent(ignoreEncodingErrors: Boolean): CharSequence = code
  }

  test("Java reaches a budget only through of and Largest: the constructor is private in the class file") {
    val budget = "xyz.kd5ujc.accumulators.versioned.SnapshotBudget"
    // line 4 is the only one that does not compile
    val probe = List(
      "final class BudgetProbe {",
      s"  static Object checked() { return $budget.of(-1L, 0L); }",
      s"  static Object largest() { return $budget.Largest; }",
      s"  static Object forged() { return new $budget(-1L, 0L); }",
      "}"
    ).mkString("\n")
    def compile(javac: JavaCompiler): IO[(Boolean, List[(Diagnostic.Kind, Long)])] =
      (for {
        diagnostics <- Resource.eval(IO.delay(new DiagnosticCollector[JavaFileObject]))
        files <- Resource.fromAutoCloseable(
          IO.blocking(javac.getStandardFileManager(diagnostics, Locale.ROOT, StandardCharsets.UTF_8))
        )
      } yield diagnostics -> files).use {
        case (diagnostics, files) =>
          IO.blocking(
            javac
              .getTask(
                new StringWriter,
                files,
                diagnostics,
                List("-proc:none", "-classpath", sys.props.getOrElse("java.class.path", "")).asJava,
                List.empty[String].asJava,
                List(new JavaSource("BudgetProbe", probe)).asJava
              )
              .call()
              .booleanValue
          ).map(_ -> diagnostics.getDiagnostics.asScala.toList.map(d => d.getKind -> d.getLineNumber))
      }
    Option(ToolProvider.getSystemJavaCompiler).fold(IO.pure(failure("no system Java compiler: the tests need a JDK"))) { javac =>
      compile(javac).map {
        case (compiled, found) =>
          expect(!compiled, "the probe compiled, so Java can call the constructor")
            .and(expect.same(List(Diagnostic.Kind.ERROR -> 4L), found))
      }
    }
  }

  test("a forged entry is refused when the reader finishes, so no unchecked entry is ever handed out") {
    ok(attempt { implicit h =>
      for {
        a      <- fresh
        heads  <- commitAll(a._2, List(1L -> (Batch.put(key("a"), int(1)) ++ Batch.put(key("b"), int(2)))))
        chunks <- a._2.snapshot(1).compile.toList
        // the state root the forged entries rebuild: a store that committed them
        f      <- fresh
        forged <- commitAll(f._2, List(1L -> (Batch.put(key("a"), int(9)) ++ Batch.put(key("b"), int(2)))))
      } yield (heads.last, chunks, forged.last.stateRoot)
    }) {
      case (head, chunks, forgedRoot) =>
        val forged = chunks.map {
          case SnapshotChunk.State(Vector((k, _))) if k == key("a") => SnapshotChunk.State[Long, H](Vector(k -> int(9)))
          case c                                                    => c
        }
        expect
          .same(
            Left(VersionedTrieError.rootMismatch(VtRootComponent.State, Some(head.stateRoot.bytes), Some(forgedRoot.bytes))),
            Snapshot.read(head, SnapshotBudget.Largest, LazyList.from(forged)).map(_.head)
          )
          .and(expect.same(Right(Some(head)), Snapshot.read(head, SnapshotBudget.Largest, LazyList.from(chunks)).map(_.head)))
          // a whole snapshot whose history ends before the trusted version is incomplete, though its roots rebuild
          .and(
            expect.same(
              Left(VersionedTrieError.Malformed(MalformedReason.Snapshot(SnapshotRefusal.IncompleteHistory))),
              Replica
                .fromSnapshot(
                  head.copy(version = 2L),
                  SnapshotBudget.Largest,
                  Snapshot(head, List(key("a") -> int(1), key("b") -> int(2)), List(1L -> head.stateRoot))
                )
                .map(_.head)
            )
          )
    }
  }

  test("a restore from a stream stops at the first bad chunk without reading on") {
    ok(attempt { implicit h =>
      for {
        a      <- fresh
        heads  <- commitAll(a._2, List(1L -> (Batch.put(key("a"), int(1)) ++ Batch.put(key("b"), int(2)))))
        chunks <- a._2.snapshot(1).compile.toList
        b      <- fresh
        // the second state chunk repeats the first; anything after it would raise a different error
        r <- h.attempt(
          b._2.restoreFrom(
            heads.last,
            SnapshotBudget.Largest,
            Stream.emits(chunks.take(2) :+ chunks(1)) ++ Stream.raiseError[IO](new IllegalStateException("read on"))
          )
        )
      } yield r
    })(r =>
      expect.same(
        Left(
          VersionedTrieError.Malformed(
            MalformedReason.Snapshot(
              SnapshotRefusal.KeysOutOfOrder(
                xyz.kd5ujc.core.canonical.Preview.of(key("a").bytes.toHex),
                xyz.kd5ujc.core.canonical.Preview.of(key("a").bytes.toHex)
              )
            )
          )
        ),
        r
      )
    )
  }

  test("snapshot chunks round-trip through the generated codec; an oversized chunk is refused before decoding") {
    ok(attempt { implicit h =>
      for {
        a <- fresh
        _ <- commitAll(a._2, List(1L -> (Batch.put(key("a"), text("x")) ++ Batch.put(key("b/c"), CanonicalValue.bytes(ByteVector(1, 2))))))
        chunks <- a._2.snapshot(1).compile.toList
      } yield chunks
    }) { chunks =>
      val again = chunks.traverse(c => VersionedTrieWire.encodeChunk(c).flatMap(VersionedTrieWire.decodeChunk[Long, H]))
      val huge = ByteVector.fill(VersionedTrie.MaxChunkBytes + 1L)(0)
      expect
        .same(Right(chunks), again)
        .and(
          expect.same(
            Left(VersionedTrieError.TooLarge(LimitSubject.SnapshotChunk, VersionedTrie.MaxChunkBytes)),
            VersionedTrieWire.decodeChunk[Long, H](huge)
          )
        )
    }
  }

  test("a chunk must be canonical CBOR: reordered map keys or a widened length header are refused") {
    ok(attempt { implicit h =>
      fresh.flatMap(s => commitAll(s._2, List(1L -> Batch.put(key("a"), int(1)))) >> s._2.snapshot().compile.toList)
    }) { chunks =>
      val historyChunk = get(chunks.collectFirst { case c: SnapshotChunk.History[Long, H] => c }.toRight(FixtureIssue.MissingHistoryChunk))
      val bytes = get(VersionedTrieWire.encodeChunk(historyChunk))
      // {"history": [{"s": h'..32..', "v": h'..8..'}]}: keys in canonical order are "s" then "v"
      val entry = bytes.drop(bytes.size - (1L + 2L + 2L + 32L + 2L + 1L + 8L))
      val prefix = bytes.take(bytes.size - entry.size)
      val s = entry.slice(1L, 1L + 2L + 2L + 32L)
      val v = entry.drop(1L + 2L + 2L + 32L)
      val reordered = prefix ++ entry.take(1L) ++ v ++ s
      // the 8-byte version key's header 0x48 widened to 0x58 0x08: the same value, not minimally encoded
      val widened = prefix ++ entry.take(1L) ++ s ++ v.take(2L) ++ ByteVector(0x58, 0x08) ++ v.drop(3L)
      expect
        .same(Right(historyChunk), VersionedTrieWire.decodeChunk[Long, H](bytes))
        .and(expect(VersionedTrieWire.decodeChunk[Long, H](reordered).isLeft, s"reordered keys: ${reordered.toHex}"))
        .and(expect(VersionedTrieWire.decodeChunk[Long, H](widened).isLeft, s"a widened header: ${widened.toHex}"))
        .and(expect.same(bytes.size, reordered.size))
    }
  }

  test("a chunk's count is refused before any of its items is converted, as the generated codec refuses the array") {
    ok(attempt { implicit h =>
      fresh.flatMap(s => commitAll(s._2, List(1L -> Batch.put(key("a"), int(1)))) >> s._2.snapshot().compile.toList)
    }) { chunks =>
      val historyChunk = get(chunks.collectFirst { case c: SnapshotChunk.History[Long, H] => c }.toRight(FixtureIssue.MissingHistoryChunk))
      val root = historyChunk.versions.head._2
      // a version no key holds: refused for itself in a chunk of one, and for the count in a chunk past the bound
      val unkeyed = Vector.fill(VersionedTrie.MaxChunkEntries + 1)(-1L -> root)
      def length(n: Int): CanonicalError =
        CanonicalError.TypeMismatch(SchemaReason.ArrayLength(n.toLong, 1, Some(VersionedTrie.MaxChunkEntries)))
      def count(n: Int): Either[VersionedTrieError, ByteVector] = Left(VersionedTrieError.Malformed(MalformedReason.Canonical(length(n))))
      val wire = W.VersionedTrieSnapshotHistory(Vector.fill(1025)(W.VersionedTrieVersion(ByteVector.low(8), root.bytes)))
      expect
        .same(Left(length(1025)), W.VersionedTrieSnapshotChunk.codec.encode(wire))
        .and(expect.same(count(1025), VersionedTrieWire.encodeChunk(SnapshotChunk.History[Long, H](unkeyed))))
        .and(
          expect.same(
            VersionKey[Long].keyOf(-1L).map(_ => ByteVector.empty),
            VersionedTrieWire.encodeChunk(SnapshotChunk.History[Long, H](unkeyed.take(1))).map(_ => ByteVector.empty)
          )
        )
        .and(expect.same(count(0), VersionedTrieWire.encodeChunk(SnapshotChunk.History[Long, H](Vector.empty))))
        .and(expect.same(count(0), VersionedTrieWire.encodeChunk(SnapshotChunk.State[Long, H](Vector.empty))))
        .and(expect.same(count(1025), VersionedTrieWire.encodeChunk(SnapshotChunk.State[Long, H](Vector.fill(1025)(key("a") -> int(1))))))
    }
  }

  pureTest("Snapshot.chunks groups by bytes as well as count: large valid values never make a chunk the wire refuses") {
    val big = CanonicalValue.bytes(ByteVector.fill(900L * 1024L)(7))
    val entries = (1 to 5).toList.map(i => key(s"k$i") -> big)
    val root = xyz.kd5ujc.core.hash.Hasher[H].digest(ByteVector.empty)
    val head = Head[Long, H](1L, root, root)
    val states = Snapshot.chunks(Snapshot(head, entries, Nil)).collect { case c: SnapshotChunk.State[Long, H] => c }
    expect
      .same(2, states.size)
      .and(expect.same(entries, states.flatMap(_.entries)))
      .and(expect(states.forall(c => VersionedTrieWire.encodeChunk[Long, H](c).isRight), "every chunk encodes within the wire limit"))
  }

  private def nested(depth: Int): CanonicalValue =
    (1 to depth).foldLeft(int(0))((v, _) => get(CanonicalValue.array(Vector(v))))

  test("the deepest accepted value round-trips through snapshot chunks and deltas; one level deeper is refused at commit") {
    val deepest = nested(VersionedTrie.MaxValueDepth)
    ok(attempt { implicit h =>
      for {
        a       <- fresh
        head    <- a._2.commit(None, 1L, Batch.put(key("deep"), deepest))
        chunks  <- a._2.snapshot(1).compile.toList
        delta   <- a._2.delta(1L)
        tooDeep <- h.attempt(a._2.commit(Some(1L), 2L, Batch.put(key("deeper"), nested(VersionedTrie.MaxValueDepth + 1))))
        preview <- h.attempt(a._2.preview(2L, Batch.put(key("deeper"), nested(VersionedTrie.MaxValueDepth + 1))))
        b       <- fresh
        copied <- chunks.traverse(c =>
          IO.fromEither(
            VersionedTrieWire
              .encodeChunk(c)
              .flatMap(VersionedTrieWire.decodeChunk[Long, H])
              .leftMap(FixtureFailure(_))
          )
        )
        _     <- b._2.restoreFrom(head, SnapshotBudget.Largest, Stream.emits(copied))
        value <- b._2.get(key("deep"))
      } yield (copied == chunks, delta, tooDeep, preview, value)
    }) {
      case (sameChunks, delta, tooDeep, preview, value) =>
        val refused = Left(
          VersionedTrieError
            .TooDeep(LimitSubject.StateValue(key("deeper").preview), VersionedTrie.MaxValueDepth + 1, VersionedTrie.MaxValueDepth)
        )
        val overWrapped =
          VersionedTrieWire.encodeChunk[Long, H](SnapshotChunk.State(Vector(key("x") -> nested(VersionedTrie.MaxValueDepth + 1))))
        expect
          .same(253, VersionedTrie.MaxValueDepth)
          .and(expect(overWrapped.isLeft, "one level deeper no longer fits a chunk, so 253 is exactly the limit"))
          .and(expect(sameChunks, "every chunk encodes and decodes"))
          .and(
            expect.same(
              Right(delta),
              VersionedTrieWire
                .encodeDelta(delta)
                .map(xyz.kd5ujc.core.canonical.CanonicalGens.encoded)
                .flatMap(b =>
                  xyz.kd5ujc.core.canonical.Cbor.decode(b).leftMap(e => VersionedTrieError.Malformed(MalformedReason.Canonical(e)))
                )
                .flatMap(VersionedTrieWire.decodeDelta[Long, H])
            )
          )
          .and(expect.same(Some(deepest), value))
          .and(expect.same(refused, tooDeep))
          .and(expect.same(refused, preview))
    }
  }

  test("values over 1 MiB are refused at commit; large values are chunked within the byte limit") {
    val big = (i: Int) => CanonicalValue.bytes(ByteVector.fill(VersionedTrie.MaxValueBytes - 16L)(i.toByte))
    ok(attempt { implicit h =>
      for {
        a    <- fresh
        over <- h.attempt(a._2.commit(None, 1L, Batch.put(key("x"), CanonicalValue.bytes(ByteVector.fill(VersionedTrie.MaxValueBytes)(0)))))
        _    <- a._2.commit(None, 1L, Batch.puts((0 until 9).map(i => key(s"v$i") -> big(i))))
        chunks <- a._2.snapshot().compile.toList
      } yield (over, chunks)
    }) {
      case (over, chunks) =>
        val sizes = chunks.map(c => VersionedTrieWire.encodeChunk(c).map(_.size))
        expect
          .same(Left(VersionedTrieError.TooLarge(LimitSubject.StateValue(key("x").preview), VersionedTrie.MaxValueBytes)), over)
          .and(expect(sizes.forall(_.exists(_ <= VersionedTrie.MaxChunkBytes)), s"$sizes"))
          .and(expect.same(3, chunks.count(_.isInstanceOf[SnapshotChunk.State[?, ?]])))
    }
  }
}
