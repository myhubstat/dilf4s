package xyz.kd5ujc.accumulators.trie

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Paths}
import java.util.concurrent.atomic.AtomicLong

import cats.Eval
import cats.effect.IO
import cats.syntax.all._

import scala.util.hashing.MurmurHash3

import xyz.kd5ujc.accumulators.ProofFixture
import xyz.kd5ujc.core.canonical.{ByteSource, CanonicalJson, Cbor, WireProjection}
import xyz.kd5ujc.core.hash.{Digest, Sha256}
import xyz.kd5ujc.models.proofs_errors.{TrieError => WireTrieError, TrieErrorKind => WireKind}
import xyz.kd5ujc.models.trie_vectors.{TrieFixedMode, TrieMode, TrieVariableMode, TrieVectors => VectorFile}

import org.scalacheck.Gen
import scodec.bits.{BitVector, ByteVector}
import weaver.SimpleIOSuite
import weaver.scalacheck.Checkers

/**
 * Verification checks what the mode decides (trie.md section 4 step 2) over the whole partial trie before it hashes a
 * node, as Rust does. Nothing here measures time: a hashing that counts the leaves and branches it hashes shows that a
 * refused proof hashes none, and the refusals and roots are those of the walk that checked and hashed each node in turn
 * (copied below as the reference), on generated proofs, broken anywhere, and on trie_v3.json. A count is made and read
 * in `IO`, each hashing counting into its own counter.
 */
object TrieStructureFirstSuite extends SimpleIOSuite with Checkers {
  import ProofNode._
  import TrieError.ProofReason._

  private val Base = TrieHashing[Sha256]
  private val fixed2 = ProofFixture.get(KeyMode.fixed(2))
  private val variable4 = ProofFixture.get(KeyMode.variable(4))

  private def value(i: Int): Digest[Sha256] = Base.value(ByteVector.fromInt(i))

  /** The trie's node hashing, counting the leaves and branches it hashes; made, used and read in `IO` ([[counted]]). */
  final private class Counting extends TrieHashing[Sha256] {
    val nodes: AtomicLong = new AtomicLong
    def hasher = Base.hasher
    def empty: Digest[Sha256] = Base.empty
    def valueOf(bytes: ByteSource): Digest[Sha256] = Base.valueOf(bytes)
    def leaf(segment: BitVector, value: Digest[Sha256]): Digest[Sha256] = {
      nodes.incrementAndGet()
      Base.leaf(segment, value)
    }
    def branch(
      segment: BitVector,
      value:   Option[Digest[Sha256]],
      left:    Option[Digest[Sha256]],
      right:   Option[Digest[Sha256]]
    ): Digest[Sha256] = {
      nodes.incrementAndGet()
      Base.branch(segment, value, left, right)
    }
  }

  /** `f`'s answer with a fresh counting hashing, and how many nodes it hashed. */
  private def counted[A](f: TrieHashing[Sha256] => A): IO[(A, Long)] =
    IO(new Counting).flatMap(c => IO(f(c)).flatMap(a => IO(c.nodes.get).map(a -> _)))

  private def endOf(depth: Long, bits: Long): Long = if (bits > Long.MaxValue - depth) Long.MaxValue else depth + bits

  /**
   * The walk verification made before: each node's own rules, then its children, left first, each subtree checked and
   * hashed before the next is checked, so the first node refused in pre-order is the answer.
   */
  private def previous(mode: KeyMode, node: ProofNode[Sha256], depth: Long)(
    implicit T: TrieHashing[Sha256]
  ): Eval[Either[TrieError, Digest[Sha256]]] =
    node match {
      case Stub(h) => Eval.now(h.asRight)
      case PLeaf(segment, v) =>
        val bits = endOf(depth, segment.size)
        val lengthOk = mode match {
          case f: KeyMode.Fixed    => bits == f.maxBits
          case v: KeyMode.Variable => bits <= v.maxBits && bits % 8 == 0
        }
        Eval.now(Either.cond(lengthOk, T.leaf(segment, v), TrieError.InvalidProof(LeafEnd(bits, mode))))
      case PBranch(segment, value, left, right) =>
        val here = endOf(depth, segment.size)
        val children = left.fold(0)(_ => 1) + right.fold(0)(_ => 1)
        if (!Node.validBranch(value, children)) Eval.now(TrieError.InvalidProof(BranchChildren).asLeft)
        else if (value.isDefined && (!mode.allowsBranchValues || here % 8 != 0 || here > mode.maxBits))
          Eval.now(TrieError.InvalidProof(BranchValue(here, mode)).asLeft)
        else if (here >= mode.maxBits) Eval.now(TrieError.InvalidProof(BranchDepth(here, mode)).asLeft)
        else
          (
            left.traverse(c => Eval.defer(previous(mode, c, here + 1))).map(_.sequence),
            right.traverse(c => Eval.defer(previous(mode, c, here + 1))).map(_.sequence)
          ).mapN((l, r) => (l, r).mapN(T.branch(segment, value, _, _)))
    }

  private def previousRoot(mode: KeyMode, proof: TrieProof[Sha256])(implicit T: TrieHashing[Sha256]): Either[TrieError, Digest[Sha256]] =
    proof.top.fold(T.empty.asRight[TrieError])(previous(mode, _, 0L).value)

  /** The nodes a proof hashes when it verifies: its leaves and branches. */
  private def hashedNodes(node: ProofNode[Sha256]): Long = node match {
    case Stub(_)             => 0L
    case PLeaf(_, _)         => 1L
    case PBranch(_, _, l, r) => 1L + l.foldMap(hashedNodes) + r.foldMap(hashedNodes)
  }

  /** The proof with its last node in pre-order (its rightmost path's end) a leaf one bit past the mode's longest key. */
  private def lastBroken(mode: KeyMode, node: ProofNode[Sha256], depth: Long): ProofNode[Sha256] = node match {
    case PBranch(s, v, l, Some(r))    => PBranch(s, v, l, Some(lastBroken(mode, r, depth + s.size + 1)))
    case PBranch(s, v, Some(l), None) => PBranch(s, v, Some(lastBroken(mode, l, depth + s.size + 1)), None)
    case _                            => PLeaf(BitVector.low(mode.maxBits + 1 - depth), value(0))
  }

  /**
   * The proof with nodes changed by `seed`, each by its pre-order index: about half are left as they are, and the rest
   * break a rule or not, by where they then end (a leaf one bit, or a byte, longer or shorter; a branch given a value,
   * losing its left child, or a byte longer).
   */
  private def mutated(seed: Int, node: ProofNode[Sha256], at: Int): (ProofNode[Sha256], Int) = {
    val choice = MurmurHash3.mix(seed, at) & 7
    node match {
      case Stub(_) => (node, at + 1)
      case PLeaf(s, v) =>
        val changed = choice match {
          case 4 => PLeaf(s ++ BitVector.low(1), v)
          case 5 => PLeaf(s.drop(1), v)
          case 6 => PLeaf(s ++ BitVector.low(8), v)
          case 7 => PLeaf(s.drop(8), v)
          case _ => node
        }
        (changed, at + 1)
      case PBranch(s, v, l, r) =>
        val (l1, next) = l.fold((Option.empty[ProofNode[Sha256]], at + 1)) { c =>
          val (c1, n) = mutated(seed, c, at + 1)
          (Some(c1), n)
        }
        val (r1, after) = r.fold((Option.empty[ProofNode[Sha256]], next)) { c =>
          val (c1, n) = mutated(seed, c, next)
          (Some(c1), n)
        }
        val changed = choice match {
          case 4 => PBranch(s, Some(value(7)), l1, r1)
          case 5 => PBranch(s, v, None, r1)
          case 6 => PBranch(s ++ BitVector.low(8), v, l1, r1)
          case _ => PBranch(s, v, l1, r1)
        }
        (changed, after)
    }
  }

  private val byte: Gen[Byte] = Gen.oneOf(0x00.toByte, 0x01.toByte, 0x7f.toByte, 0x80.toByte, 0xff.toByte)
  private def keyGen(mode: KeyMode): Gen[ByteVector] = mode match {
    case f: KeyMode.Fixed    => Gen.listOfN(f.bytes, byte).map(ByteVector(_))
    case v: KeyMode.Variable => Gen.choose(0, v.maxBytes).flatMap(Gen.listOfN(_, byte)).map(ByteVector(_))
  }

  /** A trie of a few keys in either mode, a proof of some of its keys and prefixes, and its root. */
  private val proofs: Gen[(KeyMode, TrieProof[Sha256], Digest[Sha256])] =
    for {
      mode     <- Gen.oneOf(fixed2, variable4)
      keys     <- Gen.choose(1, 12).flatMap(Gen.listOfN(_, keyGen(mode)))
      asked    <- Gen.choose(0, 4).flatMap(Gen.listOfN(_, keyGen(mode)))
      prefixes <- Gen.choose(0, 1).flatMap(Gen.listOfN(_, Gen.choose(0, 1).flatMap(Gen.listOfN(_, byte)).map(ByteVector(_))))
    } yield {
      val trie = ProofFixture.get(Trie.fromEntries[Sha256](mode, keys.zipWithIndex.map { case (k, i) => k -> value(i) }))
      (mode, ProofFixture.get(trie.prove(asked, prefixes)), trie.root)
    }

  implicit private val showProof: cats.Show[(KeyMode, TrieProof[Sha256], Digest[Sha256])] = cats.Show.fromToString
  implicit private val showSeeded: cats.Show[((KeyMode, TrieProof[Sha256], Digest[Sha256]), Int)] = cats.Show.fromToString

  test("a proof whose last node breaks the mode is refused before any node is hashed, where the previous walk hashed") {
    // fixed(2): under the root, two whole keys on the left, and on the right a leaf ending at bit 16, or at bit 17
    val left = PBranch(BitVector.low(7), None, Some(PLeaf(BitVector.low(7), value(1))), Some(PLeaf(BitVector.low(7), value(2))))
    def fixedProof(rightBits: Long) =
      TrieProof[Sha256](Some(PBranch(BitVector.empty, None, Some(left), Some(PLeaf(BitVector.low(rightBits), value(3))))))
    // variable(4): a whole key on the left, and on the right a branch whose value ends at bit 4
    val valued = TrieProof[Sha256](
      Some(
        PBranch(
          BitVector.empty,
          None,
          Some(PLeaf(BitVector.low(7), value(1))),
          Some(PBranch(BitVector.low(3), Some(value(2)), Some(PLeaf(BitVector.low(3), value(3))), None))
        )
      )
    )
    val good = fixedProof(15)
    val root = ProofFixture.get(TrieProofs.computedRoot(fixed2, good))
    val cases = List(
      (fixed2, fixedProof(16), TrieError.InvalidProof(LeafEnd(17L, fixed2)), 3L),
      (variable4, valued, TrieError.InvalidProof(BranchValue(4L, variable4)), 1L)
    )
    (
      counted(TrieProofs.computedRoot(fixed2, good)(using _)),
      cases.traverse {
        case (mode, proof, refusal, previouslyHashed) =>
          (counted(TrieProofs.verify(mode, root, proof)(using _).void), counted(previousRoot(mode, proof)(using _))).mapN { (now, before) =>
            expect.same((Left(refusal), 0L), now).and(expect.same((Left(refusal), previouslyHashed), before))
          }
      }
    ).mapN((accepted, refused) => expect.same((Right(root), 5L), accepted).and(refused.combineAll))
  }

  test("a generated proof whose last node breaks the mode hashes nothing; one that verifies hashes each node once") {
    forall(proofs) {
      case (mode, proof, root) =>
        val broken = TrieProof(proof.top.map(lastBroken(mode, _, 0L)))
        val refusal = TrieError.InvalidProof(LeafEnd(mode.maxBits + 1, mode))
        (counted(TrieProofs.verify(mode, root, broken)(using _).void), counted(TrieProofs.verify(mode, root, proof)(using _).void)).mapN {
          (refused, accepted) =>
            expect
              .same((Left(refusal), 0L), refused)
              .and(expect.same(Left(refusal), previousRoot(mode, broken)))
              .and(expect.same((Right(()), proof.top.foldMap(hashedNodes)), accepted))
        }
    }
  }

  test("a generated proof, broken anywhere, has the previous walk's refusal or root") {
    forall(Gen.zip(proofs, Gen.choose(Int.MinValue, Int.MaxValue))) {
      case ((mode, proof, _), seed) =>
        val changed = TrieProof(proof.top.map(mutated(seed, _, 0)._1))
        expect.same(previousRoot(mode, changed)(using Base), TrieProofs.computedRoot(mode, changed))
    }
  }

  private def keyMode(m: TrieMode): KeyMode = m match {
    case TrieFixedMode(n)    => ProofFixture.get(KeyMode.fixed(n.toInt))
    case TrieVariableMode(n) => ProofFixture.get(KeyMode.variable(n.toInt))
  }

  private def decoded(hex: String): Either[TrieError, TrieProof[Sha256]] =
    ProofFixture.get(Cbor.decode(ByteVector.fromValidHex(hex)).map(TrieProofs.decode[Sha256](_)))

  private def wire(e: TrieError): WireTrieError = WireProjection[TrieError, WireTrieError].wire(e)

  test("trie_v3.json: every proof that decodes has the previous walk's root or refusal, and a refused one hashes nothing") {
    IO.blocking(new String(Files.readAllBytes(Paths.get("shared", "vectors", "trie_v3.json")), UTF_8)).flatMap { text =>
      val file = ProofFixture.get(CanonicalJson.parse(text).flatMap(VectorFile.codec.decoder.decode(_)))
      val fixtures = file.fixtures.toList.map(f => (f.name, keyMode(f.mode), ProofFixture.get(decoded(f.proof.cbor)), f.root))
      val (undecoded, verified) =
        file.malformed.toList.partitionMap(m => decoded(m.cbor).bimap(e => (m.name, wire(e), m.error), p => (m, keyMode(m.mode), p)))
      // the decoder refuses these rows (Encoding) before verification is reached: each is named, and refused as its row
      val decoderRows = List(
        "branch-one-child-no-value",
        "branch-one-child-no-value-fixed",
        "branch-no-children",
        "branch-children-minus-1",
        "branch-children-4",
        "branch-children-minus-4",
        "non-zero-padding",
        "segment-length-mismatch",
        "short-digest",
        "trailing-record",
        "unfinished-branch"
      )
      val modeRows = List(
        "fixed-leaf-too-short",
        "fixed-leaf-too-long",
        "fixed-branch-value",
        "fixed-branch-too-deep",
        "variable-leaf-unaligned",
        "variable-leaf-too-long",
        "variable-branch-value-unaligned"
      )
      val proved = fixtures.traverse {
        case (name, mode, proof, root) =>
          counted(TrieProofs.computedRoot(mode, proof)(using _)).map {
            case (computed, hashed) =>
              expect
                .same(previousRoot(mode, proof)(using Base), computed)
                .and(expect.same(Right(root), computed.map(_.hex)))
                .and(expect(hashed == proof.top.foldMap(hashedNodes), s"$name: each node hashed once, $hashed hashed"))
          }
      }
      // each row the mode refuses: its refusal exactly as the row holds it, the previous walk's, and no node hashed
      val refused = verified.traverse {
        case (m, mode, proof) =>
          counted(TrieProofs.computedRoot(mode, proof)(using _)).map {
            case (computed, hashed) =>
              expect
                .same(previousRoot(mode, proof)(using Base), computed)
                .and(
                  expect.same(
                    Left(m.error),
                    TrieProofs.verify(mode, ProofFixture.get(Digest.fromHex[Sha256](m.root)), proof).void.left.map(wire)
                  )
                )
                .and(expect(computed.left.exists(_.kind == TrieErrorKind.InvalidProof), s"${m.name}: InvalidProof, got $computed"))
                .and(expect(hashed == 0L, s"${m.name}: $hashed nodes hashed before the refusal"))
          }
      }
      (proved, refused).mapN { (fixturesHold, refusalsHold) =>
        expect
          .same(
            List(
              "fixed-2",
              "fixed-2-prefix",
              "variable-3",
              "variable-3-prefix",
              "fixed-2-range",
              "variable-3-range",
              "variable-3-everything",
              "fixed-2-twins"
            ),
            fixtures.map(_._1)
          )
          .and(expect.same(decoderRows, undecoded.map(_._1)))
          .and(undecoded.foldMap { case (_, got, row) => expect.same(row, got).and(expect.same(WireKind.Encoding, got.kind)) })
          .and(expect.same(modeRows, verified.map(_._1.name)))
          .and(fixturesHold.combineAll)
          .and(refusalsHold.combineAll)
      }
    }
  }
}
