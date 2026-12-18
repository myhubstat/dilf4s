package xyz.kd5ujc.accumulators.poseidon

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path, Paths}
import java.util.concurrent.atomic.AtomicLong

import cats.effect.{ExitCode, IO, IOApp}
import cats.syntax.all._

import xyz.kd5ujc.accumulators.ProofFixture
import xyz.kd5ujc.core.hash.{Fr, Poseidon, PoseidonError}

import io.circe.Json
import io.circe.syntax._
import org.scalacheck.Gen
import weaver.SimpleIOSuite
import weaver.scalacheck.Checkers

object PoseidonMerkleTreeSuite extends SimpleIOSuite with Checkers {

  // ------------------------------------------------------------------ Merkle tree

  private val depth = 8
  private val tree0 = PoseidonMerkleTree.empty(depth).toOption.get
  private def fr(i: BigInt): Fr = Fr.from(i).toOption.get
  private val entries: Gen[List[(BigInt, Fr)]] =
    Gen.listOfN(6, Gen.zip(Gen.choose(0, 255).map(BigInt(_)), Gen.choose(1L, Long.MaxValue).map(l => fr(BigInt(l)))))
  implicit private val showEntries: cats.Show[List[(BigInt, Fr)]] = cats.Show.fromToString

  pureTest("refused positions and field values are shown by their size, never their digits") {
    val huge = BigInt(1) << 1000000
    // the fields are the bit lengths themselves (positionBits, bits), so a diagnostic holds no digit of the value
    expect
      .same(Left(PoseidonMerkleError.Position(false, 1000001L, 0L)), PoseidonMerkleProof.from(huge, Vector.empty))
      .and(expect.same(Left(PoseidonError.NonCanonical(false, 1000001L)), Fr.from(huge)))
      .and(expect.same(Left(PoseidonMerkleError.Position(true, 1000001L, 0L)), PoseidonMerkleProof.from(-huge, Vector.empty)))
      .and(expect.same(Left(PoseidonMerkleError.Position(true, 1L, 1L)), PoseidonMerkleProof.from(-1, Vector(Fr.Zero))))
      .and(
        expect.same(
          Left("a position of 1000001 bits is outside a tree of depth 0"),
          PoseidonMerkleProof.from(huge, Vector.empty).left.map(_.message)
        )
      )
      // a negative value by its sign and its magnitude's bit length (conformance.md section 8)
      .and(List(-1 -> 1L, -2 -> 2L, -255 -> 8L, -256 -> 9L, -257 -> 9L).foldMap {
        case (v, bits) => expect.same(Left(PoseidonError.NonCanonical(true, bits)), Fr.from(BigInt(v)))
      })
      .and(expect.same(Left(PoseidonMerkleError.Depth(true, 1L)), PoseidonMerkleTree.empty(-1)))
      .and(expect.same(Left(PoseidonMerkleError.Depth(true, 9L)), PoseidonMerkleTree.empty(-256)))
      .and(expect.same(Left(PoseidonMerkleError.Depth(false, 9L)), PoseidonMerkleTree.empty(257)))
  }

  pureTest("zero hashes chain, and the empty root is zero(depth)") {
    val z = PoseidonMerkleTree.zeroHashes(depth)
    expect
      .same(Some(Fr.Zero), z.headOption)
      .and(expect(z.sliding(2).forall { case Vector(a, b) => Poseidon.compress(a, a) == b; case _ => false }))
      .and(expect.same(z.last, tree0.root))
      .and(expect.same(Left(PoseidonMerkleError.Depth(false, 0L)), PoseidonMerkleTree.empty(0)))
  }

  test("inclusion proofs verify, the root is order-independent, and tampering is rejected") {
    forall(entries) { es =>
      val t = tree0.insertAll(es).toOption.get
      val last = es.toMap
      val other = tree0.insertAll(es.reverse.distinctBy(_._1).reverse.reverse).toOption.get
      expect
        .same(t.root, other.root)
        .and(last.toList.foldMap {
          case (p, l) =>
            val pr = t.proof(p).toOption.get
            expect
              .same(Right(true), PoseidonMerkleTree.verifyInclusion(l, pr, t.root, depth))
              .and(expect.same(Right(false), PoseidonMerkleTree.verifyInclusion(Fr.reduce(l.value + 1), pr, t.root, depth)))
              .and(
                expect(
                  PoseidonMerkleProof
                    .from(pr.position, pr.siblings.updated(3, Fr.reduce(pr.siblings(3).value + 1)))
                    .forall(bad => PoseidonMerkleTree.verifyInclusion(l, bad, t.root, depth) == Right(false)),
                  "tampered sibling"
                )
              )
              .and(expect.same(Right(pr), PoseidonMerkleProof.toCanonical(pr).flatMap(PoseidonMerkleProof.fromCanonical)))
              .and(expect.same(Right(false), PoseidonMerkleTree.verifyAbsence(pr, t.root, depth)))
        })
    }
  }

  pureTest("absence proofs: valid for unset positions, refused for set ones, restored by clearing") {
    val t = tree0.insert(5, fr(42)).toOption.get
    val absent = t.absenceProof(6).toOption.get
    val cleared = t.insert(5, Fr.Zero).toOption.get
    expect
      .same(Right(true), PoseidonMerkleTree.verifyAbsence(absent, t.root, depth))
      .and(expect.same(Left(PoseidonMerkleError.OccupiedPosition(3)), t.absenceProof(5)))
      .and(expect.same(Right(false), PoseidonMerkleTree.verifyAbsence(tree0.absenceProof(5).toOption.get, t.root, depth)))
      .and(expect.same(tree0.root, cleared.root))
      .and(expect.same(Left(PoseidonMerkleError.Position(false, 9L, 8L)), t.insert(256, fr(1))))
      .and(expect.same(Left(PoseidonMerkleError.Position(false, 3L, 2L)), PoseidonMerkleProof.from(4, Vector(Fr.Zero, Fr.Zero))))
      .and(expect.same(Left(PoseidonMerkleError.Position(true, 3L, 8L)), t.insert(-4, fr(1))))
  }

  pureTest("a verifier binds the depth: a path of any other length is refused, an inner node is no leaf") {
    // a depth-2 tree holding l at 0 and r at 1: its root is compress(compress(l, r), z1)
    val (l, r) = (fr(5), fr(9))
    val t = PoseidonMerkleTree.empty(2).flatMap(_.insertAll(List(BigInt(0) -> l, BigInt(1) -> r))).toOption.get
    val inner = Poseidon.compress(l, r)
    val z1 = PoseidonMerkleTree.zeroHashes(2)(1)
    val full = t.proof(0).toOption.get
    val short = PoseidonMerkleProof.from(0, Vector(z1)).toOption.get
    val empty = PoseidonMerkleProof.from(0, Vector.empty).toOption.get
    val long = PoseidonMerkleProof.from(0, Fr.Zero +: full.siblings).toOption.get
    expect
      .same(Right(true), PoseidonMerkleTree.verifyInclusion(l, full, t.root, 2))
      // the forgery a length-chosen verifier accepts: the inner node compress(l, r) as a leaf on a one-sibling path
      .and(expect.same(t.root, PoseidonMerkleTree.computeRoot(inner, short)))
      .and(expect.same(Left(PoseidonMerkleError.DepthMismatch(2L, 1L)), PoseidonMerkleTree.verifyInclusion(inner, short, t.root, 2)))
      // and the root as a leaf on the empty path
      .and(expect.same(t.root, PoseidonMerkleTree.computeRoot(t.root, empty)))
      .and(expect.same(Left(PoseidonMerkleError.DepthMismatch(2L, 0L)), PoseidonMerkleTree.verifyInclusion(t.root, empty, t.root, 2)))
      .and(expect.same(Left(PoseidonMerkleError.DepthMismatch(2L, 3L)), PoseidonMerkleTree.verifyInclusion(l, long, t.root, 2)))
      .and(expect.same(Left(PoseidonMerkleError.DepthMismatch(1L, 2L)), PoseidonMerkleTree.verifyInclusion(l, full, t.root, 1)))
      .and(expect.same(Left(PoseidonMerkleError.DepthMismatch(2L, 1L)), PoseidonMerkleTree.verifyAbsence(short, t.root, 2)))
      // the depth's range is checked before the path's length; the refusal names the depth by its sign and bit length
      .and(List((0, false, 0L), (-1, true, 1L), (PoseidonMerkleTree.MaxDepth + 1, false, 9L), (Int.MinValue, true, 32L)).foldMap {
        case (d, negative, bits) =>
          expect.same(Left(PoseidonMerkleError.Depth(negative, bits)), PoseidonMerkleTree.verifyInclusion(l, full, t.root, d))
      })
      .and(
        expect
          .same(Left("1 siblings, where the depth is 2"), PoseidonMerkleTree.verifyInclusion(inner, short, t.root, 2).left.map(_.message))
      )
  }

  /** A compression that counts its calls in `n`; nothing here measures time. */
  private def countingInto(n: AtomicLong): (Fr, Fr) => Fr = (l, r) => { n.incrementAndGet(); Poseidon.compress(l, r) }

  /**
   * A tree of `depth`, and the compressions made since it was built: building it hashed its `depth` empty subtrees,
   * which the count leaves out.
   */
  private def counting(depth: Int): (() => Long, PoseidonMerkleTree) = {
    val n = new AtomicLong
    val t = PoseidonMerkleTree
      .empty(depth, Ordering.BigInt, countingInto(n))
      .fold(e => throw ProofFixture.Failure(e), identity)
    val built = n.get
    (() => n.get - built, t)
  }

  test("insertAll checks every position before it hashes an entry, and hashes each entry's path once they pass") {
    IO {
      val in = (0 until 64).toList.map(i => BigInt(i * 3) -> fr(BigInt(i + 1)))
      val refused = List(
        // the last position outside the tree, above it and below it, then two outside: the first is named
        (in :+ (BigInt(256)         -> fr(1)), PoseidonMerkleError.Position(false, 9L, 8L)),
        (in :+ (BigInt(-1)          -> fr(1)), PoseidonMerkleError.Position(true, 1L, 8L)),
        (in :+ ((BigInt(1) << 4096) -> Fr.Zero), PoseidonMerkleError.Position(false, 4097L, 8L)),
        (((BigInt(300) -> fr(1)) :: in) :+ (BigInt(-7) -> fr(1)), PoseidonMerkleError.Position(false, 9L, 8L))
      )
      val (made, accepted) = counting(depth)
      val root = accepted.insertAll(in).map(_.root)
      refused.foldMap {
        case (es, refusal) =>
          val (n, t) = counting(depth)
          expect
            .same(Left(refusal), t.insertAll(es).map(_.root))
            .and(expect.same(0L, n()))
      }
        // each entry climbs the whole path, a compression per level, and the root is the default tree's
        .and(expect.same(in.size.toLong * depth, made()))
        .and(expect.same(tree0.insertAll(in).map(_.root), root))
    }
  }

  test("fromEntries checks the depth, then every position, before it hashes anything, the empty subtrees included") {
    IO {
      val in = (0 until 64).toList.map(i => BigInt(i * 3) -> fr(BigInt(i + 1)))
      val n = new AtomicLong
      def built(d: Int, es: Iterable[(BigInt, Fr)]): (Either[PoseidonMerkleError, Fr], Long) = {
        val before = n.get
        val root = PoseidonMerkleTree.fromEntries(d, es, countingInto(n)).map(_.root)
        (root, n.get - before)
      }
      // a position refused after 2^20 lazy entries are left unread: none of them is read
      val reads = new AtomicLong
      val unread = (0 until (1 << 20)).view.map { i =>
        reads.incrementAndGet(); BigInt(i) -> fr(1)
      }
      expect
        .same((Left(PoseidonMerkleError.Position(false, 9L, 8L)), 0L), built(depth, in :+ (BigInt(256) -> fr(1))))
        .and(expect.same((Left(PoseidonMerkleError.Depth(false, 9L)), 0L), built(PoseidonMerkleTree.MaxDepth + 1, in)))
        .and(expect.same((Left(PoseidonMerkleError.Position(true, 1L, 8L)), 0L), built(depth, (BigInt(-1) -> fr(1)) +: unread)))
        .and(expect.same(Left(PoseidonMerkleError.Position(true, 1L, 8L)), tree0.insertAll((BigInt(-1) -> fr(1)) +: unread).map(_.root)))
        .and(expect.same(0L, reads.get))
        // the empty subtrees, then each entry's path
        .and(expect.same((tree0.insertAll(in).map(_.root), depth.toLong * (1 + in.size)), built(depth, in)))
        .and(expect.same(PoseidonMerkleTree.empty(depth).map(_.root), built(depth, Nil)._1))
    }
  }

  test("insertAll and fromEntries never answer for part of a list: a null entry, outside the type, is not its end") {
    // as the fold over insert did, a null entry fails rather than ending the list (the Java binding refuses one first)
    val withNull: List[(BigInt, Fr)] = List(BigInt(0) -> fr(1), null, BigInt(2) -> fr(1))
    def failed(answer: Either[Throwable, Either[PoseidonMerkleError, PoseidonMerkleTree]]): Boolean =
      answer.left.exists(_.isInstanceOf[NullPointerException])
    (IO(tree0.insertAll(withNull)).attempt, IO(PoseidonMerkleTree.fromEntries(depth, withNull)).attempt).mapN { (inserted, built) =>
      expect(failed(inserted), s"insertAll: $inserted").and(expect(failed(built), s"fromEntries: $built"))
    }
  }

  test("insertAll and fromEntries answer as inserting each entry in turn did, refusals included") {
    // positions mostly inside the tree, some outside on either side, and leaves of 0 among them
    val position = Gen.frequency(
      8 -> Gen.choose(0, 255).map(BigInt(_)),
      1 -> Gen.choose(256, 1 << 20).map(BigInt(_)),
      1 -> Gen.choose(-(1 << 20), -1).map(BigInt(_))
    )
    val leaf = Gen.frequency(4 -> Gen.choose(1L, Long.MaxValue).map(l => fr(BigInt(l))), 1 -> Gen.const(Fr.Zero))
    val lists = Gen.choose(0, 24).flatMap(Gen.listOfN(_, Gen.zip(position, leaf)))
    forall(lists) { es =>
      val inTurn = es.foldM(tree0) { case (t, (p, l)) => t.insert(p, l) }
      val all = tree0.insertAll(es)
      expect
        .same(inTurn.map(_.root), all.map(_.root))
        .and(expect.same(inTurn.map(t => es.map(e => t.leafAt(e._1))), all.map(t => es.map(e => t.leafAt(e._1)))))
        .and(expect.same(inTurn.map(_.root), PoseidonMerkleTree.fromEntries(depth, es).map(_.root)))
    }
  }

  pureTest("a build applies entries in order: a later entry replaces an earlier one, and a later 0 empties it") {
    import PoseidonVectors.built
    expect
      .same(built(4, List(BigInt(3) -> BigInt(7))), built(4, List(BigInt(3) -> BigInt(5), BigInt(3) -> BigInt(7))))
      .and(
        expect.same(
          built(4, List(BigInt(9) -> BigInt(2))),
          built(4, List(BigInt(3) -> BigInt(5), BigInt(9) -> BigInt(2), BigInt(3) -> BigInt(0)))
        )
      )
      .and(expect.same(PoseidonMerkleTree.zeroHashes(4).last, built(4, Nil)))
  }

  test("committed zk vectors match the reference implementation") {
    IO(new String(Files.readAllBytes(PoseidonVectors.path), UTF_8)).map(c =>
      expect(c == PoseidonVectors.render, s"${PoseidonVectors.path} is stale")
    )
  }
}

/** Conformance vectors for Poseidon and the Poseidon Merkle tree (docs/specs/zk.md). */
object PoseidonVectors {
  val path: Path = Paths.get("shared", "vectors", "poseidon_v1.json")

  def render: String = {
    def fr(i: Int): Fr = Fr.reduce(BigInt(i))
    val hashes = List(List(0), List(1), List(1, 2), List(3, 4, 5), List(1, 2, 3, 4)).map(_.map(fr))
    val tree = PoseidonMerkleTree
      .empty(16)
      .flatMap(_.insertAll(List(BigInt(0) -> fr(1), BigInt(1) -> fr(2), BigInt(4660) -> fr(3))))
      .toOption
      .get
    Json
      .obj(
        "spec"    -> "docs/specs/zk.md".asJson,
        "version" -> 1.asJson,
        "poseidon" -> hashes
          .map(in =>
            Json.obj("inputs" -> in.map(_.value.toString).asJson, "output" -> Poseidon.hash(in).toOption.get.value.toString.asJson)
          )
          .asJson,
        "merkle" -> Json.obj(
          "depth"  -> 16.asJson,
          "leaves" -> Json.obj("0" -> "1".asJson, "1" -> "2".asJson, "4660" -> "3".asJson),
          "root"   -> tree.root.value.toString.asJson,
          "proofs" -> List(BigInt(1), BigInt(4660), BigInt(7)).map { p =>
            Json.obj("position" -> p.toString.asJson, "siblings" -> tree.proof(p).toOption.get.siblings.map(_.value.toString).asJson)
          }.asJson
        ),
        "builds" -> builds.map {
          case (depth, entries) =>
            Json.obj(
              "depth" -> depth.asJson,
              "entries" -> entries.map {
                case (p, l) => Json.obj("position" -> p.toString.asJson, "leaf" -> l.toString.asJson)
              }.asJson,
              "root" -> built(depth, entries).value.toString.asJson
            )
        }.asJson
      )
      .spaces2 + "\n"
  }

  /** Trees built from entries in order: a later entry for a position replaces an earlier one, and a later 0 empties it. */
  val builds: List[(Int, List[(BigInt, BigInt)])] = {
    val far = BigInt(1) << 64
    List(
      4 -> Nil,
      4 -> List(BigInt(3) -> BigInt(5), BigInt(3) -> BigInt(7)),
      4 -> List(BigInt(3) -> BigInt(5), BigInt(9) -> BigInt(2), BigInt(3) -> BigInt(0)),
      4 -> List(BigInt(0) -> BigInt(1), BigInt(1) -> BigInt(2), BigInt(1) -> BigInt(0), BigInt(1) -> BigInt(4), BigInt(15) -> BigInt(6)),
      // positions 2^64 apart, which V8 hashes alike
      66 -> List(far -> BigInt(1), BigInt(0) -> BigInt(2), far * 2 -> BigInt(3), far -> BigInt(4))
    )
  }

  def built(depth: Int, entries: List[(BigInt, BigInt)]): Fr =
    PoseidonMerkleTree.empty(depth).flatMap(_.insertAll(entries.map { case (p, l) => p -> Fr.reduce(l) })).toOption.get.root
}

object PoseidonVectorGen extends IOApp {
  def run(args: List[String]): IO[ExitCode] =
    IO(Files.write(PoseidonVectors.path, PoseidonVectors.render.getBytes(UTF_8))).as(ExitCode.Success)
}
