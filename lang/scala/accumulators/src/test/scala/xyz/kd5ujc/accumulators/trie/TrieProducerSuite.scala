package xyz.kd5ujc.accumulators.trie

import java.nio.charset.StandardCharsets.UTF_8

import xyz.kd5ujc.accumulators.ProofInput
import xyz.kd5ujc.accumulators.trie.ProofNode.{PBranch, PLeaf, Stub}
import xyz.kd5ujc.core.hash.{Digest, Hasher, Sha256}

import scodec.bits.{BitVector, ByteVector, hex}
import weaver.SimpleIOSuite

/**
 * No producer emits a proof every verifier refuses (docs/specs/conformance.md §5): one heavier than
 * `ProofInput.MaxProofWeight` is `TooLarge` at encoding, and so at `Trie.prove`, which checks through the encoder. A
 * proof expands the nodes its walks reach by position, never by hash (docs/specs/trie.md §4).
 */
object TrieProducerSuite extends SimpleIOSuite {

  private val digest = Hasher[Sha256].digest(ByteVector.empty)

  /** A one-leaf proof whose segment is `bytes` long: its record weighs about that much. */
  private def leafOf(bytes: Long): TrieProof[Sha256] =
    TrieProof(Some(ProofNode.PLeaf(BitVector.low(bytes * 8), digest)))

  pureTest("a proof over MaxProofWeight is refused at encoding; one under it is encoded within the cap") {
    val over = TrieProofs.encode(leafOf(ProofInput.MaxProofWeight))
    val under = TrieProofs.encode(leafOf(1024))
    expect
      .same(Left(TrieError.TooLarge(ProofInput.MaxProofWeight)), over)
      .and(expect(under.exists(_.weight <= ProofInput.MaxProofWeight), s"$under"))
  }

  // ---- expanding by position (trie.md section 4: "every sibling as a stub")

  private val T = TrieHashing[Sha256]
  private def valueOf(s: String): Digest[Sha256] = T.value(ByteVector(s.getBytes(UTF_8)))

  /** trie_v3.json's `fixed-2-twins`: the subtrees under `0` and under `1` are identical, hashes included. */
  private val twins: Either[TrieError, Trie[Sha256]] =
    KeyMode
      .fixed(2)
      .flatMap(mode =>
        Trie.fromEntries[Sha256](
          mode,
          List(
            hex"0000" -> valueOf("twin-0"),
            hex"0001" -> valueOf("twin-1"),
            hex"8000" -> valueOf("twin-0"),
            hex"8001" -> valueOf("twin-1")
          )
        )
      )

  private def node(trie: Trie[Sha256], h: Digest[Sha256]): Option[Node[Sha256]] = trie.storedNodes.get(h).map(_._1)

  /** The hashes of the nodes `proof` expands, read off the trie at the same positions. */
  private def expandedHashes(trie: Trie[Sha256], proof: ProofNode[Sha256], at: Digest[Sha256]): Set[Digest[Sha256]] =
    (proof, node(trie, at)) match {
      case (Stub(_), _) => Set.empty
      case (PBranch(_, _, l, r), Some(b: Node.Branch[Sha256])) =>
        val below = (p: Option[ProofNode[Sha256]], h: Option[Digest[Sha256]]) =>
          p.zip(h).fold(Set.empty[Digest[Sha256]]) { case (pn, ch) => expandedHashes(trie, pn, ch) }
        below(l, b.left) ++ below(r, b.right) + at
      case _ => Set(at)
    }

  /** The proof as the reference assembled it before: every node whose hash is in `hashes` expanded, wherever it lies. */
  private def assembledByHash(trie: Trie[Sha256], hashes: Set[Digest[Sha256]], at: Digest[Sha256]): ProofNode[Sha256] =
    node(trie, at).filter(_ => hashes.contains(at)) match {
      case Some(l: Node.Leaf[Sha256]) => PLeaf(l.segment, l.value)
      case Some(b: Node.Branch[Sha256]) =>
        PBranch(b.segment, b.value, b.left.map(assembledByHash(trie, hashes, _)), b.right.map(assembledByHash(trie, hashes, _)))
      case None => Stub(at)
    }

  private def byHash(trie: Trie[Sha256], proof: TrieProof[Sha256]): TrieProof[Sha256] =
    TrieProof(proof.top.map(top => assembledByHash(trie, expandedHashes(trie, top, trie.root), trie.root)))

  pureTest("a key's and a range's proof expand positions: the twin of a node on a walk stays a stub, and expanding by hash differs") {
    val (v0, v1) = (valueOf("twin-0"), valueOf("twin-1"))
    val zeros = BitVector.low(14)
    val (leaf0, leaf1) = (T.leaf(BitVector.empty, v0), T.leaf(BitVector.empty, v1))
    // 0001's walk expands the root, the branch under 0 and the leaf 0001; [8000, 8001)'s the branch under 1 and 8000
    val expected = TrieProof(
      Some(
        PBranch(
          BitVector.empty,
          None,
          Some(PBranch(zeros, None, Some(Stub(leaf0)), Some(PLeaf(BitVector.empty, v1)))),
          Some(PBranch(zeros, None, Some(PLeaf(BitVector.empty, v0)), Some(Stub(leaf1))))
        )
      )
    )
    val outcome = for {
      trie  <- twins
      proof <- trie.prove(List(hex"0001"), Nil, List(hex"8000" -> Some(hex"8001")))
      whole <- trie.prove(Nil, List(ByteVector.empty))
      old = byHash(trie, proof)
      wire     <- TrieProofs.encode(proof)
      oldWire  <- TrieProofs.encode(old)
      verified <- TrieProofs.verify(trie.mode, trie.root, proof)
      expanded <- TrieProofs.verify(trie.mode, trie.root, old)
    } yield (proof, whole, old, wire, oldWire, verified, expanded)
    outcome.fold(
      e => failure(s"the twins' proof: $e"),
      {
        case (proof, whole, old, wire, oldWire, verified, expanded) =>
          expect
            .same(expected, proof)
            .and(expect.same(whole, old))
            .and(expect(wire != oldWire, "the hash-keyed proof's encoding differs"))
            .and(
              expect.same(
                List(Lookup.Present(v1), Lookup.NotCovered, Lookup.Present(v0), Lookup.NotCovered),
                List(hex"0001", hex"0000", hex"8000", hex"8001").map(k => verified.lookup(k.bits))
              )
            )
            .and(
              expect.same(
                List(Lookup.Present(v1), Lookup.Present(v0), Lookup.Present(v0), Lookup.Present(v1)),
                List(hex"0001", hex"0000", hex"8000", hex"8001").map(k => expanded.lookup(k.bits))
              )
            )
      }
    )
  }

  pureTest("a prefix's proof expands its subtree by position: the identical subtree beside it stays a stub") {
    val (v0, v1) = (valueOf("twin-0"), valueOf("twin-1"))
    val zeros = BitVector.low(14)
    val (leaf0, leaf1) = (T.leaf(BitVector.empty, v0), T.leaf(BitVector.empty, v1))
    val under = PBranch(zeros, None, Some(PLeaf(BitVector.empty, v0)), Some(PLeaf(BitVector.empty, v1)))
    val expected = TrieProof(Some(PBranch(BitVector.empty, None, Some(under), Some(Stub(T.branch(zeros, None, Some(leaf0), Some(leaf1)))))))
    val outcome = for {
      trie  <- twins
      proof <- trie.prove(Nil, List(hex"00"))
      whole <- trie.prove(Nil, List(ByteVector.empty))
    } yield (proof, whole, byHash(trie, proof))
    outcome.fold(
      e => failure(s"the twins' prefix proof: $e"),
      {
        case (proof, whole, old) =>
          expect.same(expected, proof).and(expect.same(whole, old)).and(expect(proof != old, "by hash, the twin opens"))
      }
    )
  }

  pureTest("repeated and overlapping ranges prove as their union does: a range holding a subtree expands it whole") {
    val outcome = for {
      trie      <- twins
      whole     <- trie.prove(Nil, List(ByteVector.empty))
      unbounded <- trie.prove(Nil, Nil, List(hex"0000" -> None))
      union     <- trie.prove(Nil, Nil, List(hex"0001" -> Some(hex"8001")))
      overlapping <- trie.prove(
        Nil,
        Nil,
        List.fill(1000)(hex"0001" -> Some(hex"8001")) ++ List(hex"0001" -> Some(hex"8000"), hex"4000" -> Some(hex"8001"))
      )
      below <- trie.prove(Nil, Nil, List(hex"0000" -> Some(hex"0001")))
    } yield (whole, unbounded, union, overlapping, below)
    outcome.fold(
      e => failure(s"the twins' range proofs: $e"),
      {
        case (whole, unbounded, union, overlapping, below) =>
          val (v0, v1) = (valueOf("twin-0"), valueOf("twin-1"))
          val zeros = BitVector.low(14)
          val leaf1 = T.leaf(BitVector.empty, v1)
          expect
            .same(whole, unbounded)
            .and(expect.same(union, overlapping))
            .and(expect(union != whole, "[0001, 8001) leaves 0000 and 8001 out"))
            .and(
              expect.same(
                TrieProof(
                  Some(
                    PBranch(
                      BitVector.empty,
                      None,
                      Some(PBranch(zeros, None, Some(PLeaf(BitVector.empty, v0)), Some(Stub(leaf1)))),
                      Some(Stub(T.branch(zeros, None, Some(T.leaf(BitVector.empty, v0)), Some(leaf1))))
                    )
                  )
                ),
                below
              )
            )
      }
    )
  }
}
