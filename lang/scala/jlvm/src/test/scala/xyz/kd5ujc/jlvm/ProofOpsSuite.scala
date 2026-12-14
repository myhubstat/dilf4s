package xyz.kd5ujc.jlvm

import cats.effect.{IO, Resource}
import cats.syntax.all._

import xyz.kd5ujc.accumulators.ValueCommitment
import xyz.kd5ujc.accumulators.merkle.{MerkleCodec, MerkleError, MerkleHashing, MerkleTree}
import xyz.kd5ujc.accumulators.trie.{KeyMode, Trie, TrieError, TrieHashing, TrieProofs}
import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.canonical.{CanonicalJson, CanonicalValue, ValueKind, WireProjection}
import xyz.kd5ujc.core.hash.{Digest, HashError, Sha256}
import xyz.kd5ujc.jlvm.JlvmError._
import xyz.kd5ujc.models.merkle_vectors.{MerkleMalformed, MerkleProofKind}
import xyz.kd5ujc.models.trie_vectors.{
  TrieLookup,
  TrieLookupResult,
  TrieMalformed,
  TriePresent,
  TrieRangeEntries,
  TrieRangeListing,
  TrieRangeResult
}
import xyz.kd5ujc.models.{proofs_errors => wire}

import io.circe.Json
import scodec.bits.ByteVector
import weaver.{Expectations, IOSuite}

/** The Merkle and trie proof operations, run over the committed conformance vectors (merkle_v3, trie_v3). */
object ProofOpsSuite extends IOSuite {

  import ProofFixtures._

  final case class Fixtures(jlvm: Jlvm, merkle: Json, trie: Json)
  type Res = Fixtures

  def sharedResource: Resource[IO, Fixtures] =
    Resource.eval((Jlvm.load[IO], vector("merkle_v3.json"), vector("trie_v3.json")).mapN(Fixtures.apply))

  /** `{"<op>": [{"var": "a0"}, ...]}` over the arguments as data, so null arguments stay null. */
  private def call(jlvm: Jlvm, op: Op, args: CanonicalValue*): Either[JlvmError, CanonicalValue] = {
    val names = args.indices.map(i => s"a$i").toVector
    val program =
      get(Program.from(Expr.Apply(op, names.map(n => Expr.Var(VarRef.Data(Vector(n)), scala.None)))))
    val data = get(CanonicalValue.map(names.zip(args)))
    jlvm.evaluate(program, data, Map.empty, Config()).result
  }

  /** A structure's refusal as the `Crypto` error's cause (jlvm.md §3), retained exactly. */
  private def merkleRefused(op: Op, e: MerkleError): Either[JlvmError, CanonicalValue] =
    Left(JlvmError.Crypto(op, CryptoReason.Refused(CryptoCause.Merkle(e))))
  private def trieRefused(op: Op, e: TrieError): Either[JlvmError, CanonicalValue] =
    Left(JlvmError.Crypto(op, CryptoReason.Refused(CryptoCause.Trie(e))))

  /** Not covered is a `Crypto` error (jlvm.md §6) carrying the typed `TrieError.NotCovered` of the query. */
  private def notCovered(op: Op, query: TrieError.Query): Either[JlvmError, CanonicalValue] = trieRefused(op, TrieError.NotCovered(query))

  // ---- Merkle

  test("merkle_verify: every inclusion proof of merkle_v3 verifies against its head; other leaves and sizes do not") { f =>
    IO {
      val leaves = get(f.merkle.hcursor.downField("leaves").as[List[String]]).map(hex)
      val trees = get(f.merkle.hcursor.downField("trees").as[List[Json]])
      expect.same(9, trees.size) |+| trees.foldMap { t =>
        val c = t.hcursor
        val n = get(c.downField("size").as[Long])
        val tree = committedTree(leaves, n)
        val root = tree.root.hex
        get(c.downField("inclusion").as[List[String]]).indices.toList.foldMap { i =>
          val proof = get(tree.inclusionProof(i.toLong).flatMap(MerkleCodec.encodeInclusion(_)))
          locally {
            val other = leaves((i + 1) % leaves.size)
            expect
              .same(Right(True), call(f.jlvm, Op.MerkleVerify, headOf(root, n), CBytes(leaves(i)), proof))
              .and(
                expect(
                  other == leaves(i) || call(f.jlvm, Op.MerkleVerify, headOf(root, n), CBytes(other), proof) == Right(False),
                  s"another leaf, size $n"
                )
              )
              .and(expect.same(Right(False), call(f.jlvm, Op.MerkleVerify, headOf(root, n + 1), CBytes(leaves(i)), proof)))
          }
        }
      }
    }
  }

  test("every malformed proof of merkle_v3 and trie_v3 is a Crypto error caused by the reference's exact refusal") { f =>
    IO {
      val emptyRoot = str(f.trie.hcursor.downField("emptyRoot"))
      val merkleRows = get(f.merkle.hcursor.downField("malformed").as[List[Json]])
      val trieRows = get(f.trie.hcursor.downField("malformed").as[List[Json]])
      // each row holds the reference's refusal whole, which the JLVM carries whole as the Crypto error's cause
      val merkle = merkleRows.foldMap { c =>
        // each row read through the generated codec: its proof kind a closed set, its error the whole typed refusal
        val row = get(MerkleMalformed.codec.decoder.decode(get(CanonicalJson.parse(c.noSpaces))))
        val proof = cbor(row.cbor)
        val (op, reference, r) =
          row.kind match {
            case MerkleProofKind.Inclusion =>
              (
                Op.MerkleVerify,
                MerkleCodec.decodeInclusion[Sha256](proof).map(_ => ()),
                call(f.jlvm, Op.MerkleVerify, headOf(emptyRoot, 3), CBytes(ByteVector(1)), proof)
              )
            case MerkleProofKind.Consistency =>
              (
                Op.MerkleConsistencyVerify,
                MerkleCodec.decodeConsistency[Sha256](proof).map(_ => ()),
                call(f.jlvm, Op.MerkleConsistencyVerify, headOf(emptyRoot, 1), headOf(emptyRoot, 3), proof)
              )
          }
        val refusal = reference.swap.toOption
        expect
          .same(Some(row.error), refusal.map(WireProjection[MerkleError, wire.MerkleError].wire))
          .and(expect.same(refusal.map(merkleRefused(op, _)), Some(r)))
      }
      val trie = trieRows.foldMap { c =>
        // each row read through the generated codec: an error outside the schema stops the test with the codec's typed
        // refusal
        val row = get(TrieMalformed.codec.decoder.decode(get(CanonicalJson.parse(c.noSpaces))))
        val md = get(c.hcursor.downField("mode").as[Json])
        val (root, proof) = (hex(row.root), cbor(row.cbor))
        // a key the mode accepts: all zeros in fixed mode, empty in variable mode
        val key = md.hcursor.get[Int]("fixed").fold(_ => ByteVector.empty, n => ByteVector.low(n.toLong))
        val r = call(f.jlvm, Op.TrieVerify, mode(md), CBytes(root), CBytes(key), CNull, proof)
        val refusal = (for {
          d <- Digest
            .fromBytes[Sha256](root)
            .leftMap(e => TrieError.Encoding(TrieError.EncodingReason.InvalidDigest(TrieError.DigestSubject.Root, e)))
          p <- TrieProofs.decode[Sha256](proof)
          _ <- TrieProofs.verify(keyMode(c), d, p)
        } yield ()).swap.toOption
        expect
          .same(Some(row.error), refusal.map(WireProjection[TrieError, wire.TrieError].wire))
          .and(expect.same(refusal.map(trieRefused(Op.TrieVerify, _)), Some(r)))
      }
      expect
        .same(
          List(
            "index-equals-size",
            "index-above-size",
            "empty-tree",
            "short-digest",
            "negative-index",
            "index-2-63",
            "index-minus-2-64",
            "missing-size",
            "old-above-new",
            "old-above-empty",
            "long-digest",
            "negative-old",
            "extra-field"
          ),
          merkleRows.map(c => str(c.hcursor.downField("name")))
        )
        .and(
          expect.same(
            List(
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
              "unfinished-branch",
              "fixed-leaf-too-short",
              "fixed-leaf-too-long",
              "fixed-branch-value",
              "fixed-branch-too-deep",
              "variable-leaf-unaligned",
              "variable-leaf-too-long",
              "variable-branch-value-unaligned"
            ),
            trieRows.map(c => str(c.hcursor.downField("name")))
          )
        ) |+| merkle |+| trie
    }
  }

  test("merkle_consistency_verify: every consistency proof of merkle_v3, between the heads it names") { f =>
    IO {
      val trees = get(f.merkle.hcursor.downField("trees").as[List[Json]])
      val heads = trees.map(t => (get(t.hcursor.downField("size").as[Long]), str(t.hcursor.downField("root"))))
      expect.same(9, trees.size) |+| trees.foldMap { t =>
        val (n, root) = (get(t.hcursor.downField("size").as[Long]), str(t.hcursor.downField("root")))
        get(t.hcursor.downField("consistency").as[List[String]]).zipWithIndex.foldMap {
          case (proof, old) =>
            val (m0, oldRoot) = heads(old)
            expect
              .same(Right(True), call(f.jlvm, Op.MerkleConsistencyVerify, headOf(oldRoot, m0), headOf(root, n), cbor(proof)))
              .and(
                expect(
                  m0 == n || call(f.jlvm, Op.MerkleConsistencyVerify, headOf(root, m0), headOf(root, n), cbor(proof)) == Right(False),
                  s"wrong old root, $m0 of $n"
                )
              )
        }
      }
    }
  }

  test("merkle_verify: the rfc6962 profile, and malformed input") { f =>
    IO {
      val leaves = get(f.merkle.hcursor.downField("leaves").as[List[String]]).map(hex)
      val rfc = MerkleHashing.rfc6962[Sha256]
      val tree = MerkleTree.fromLeafHashes[Sha256](leaves.map(rfc.leaf))(using rfc)
      val proof = get(tree.inclusionProof(2).flatMap(MerkleCodec.encodeInclusion(_)))
      val head = m("root" -> CBytes(tree.root.bytes), "size" -> CInt(tree.size))
      val outOfRange = m("index" -> CInt(9), "size" -> CInt(8), "path" -> a())
      expect
        .same(Right(True), call(f.jlvm, Op.MerkleVerify, head, CBytes(leaves(2)), proof, CanonicalValue.text("rfc6962").toOption.get))
        .and(expect.same(Right(False), call(f.jlvm, Op.MerkleVerify, head, CBytes(leaves(2)), proof)))
        .and(
          expect.same(
            merkleRefused(Op.MerkleVerify, MerkleError.IndexOutOfRange(9, 8)),
            call(f.jlvm, Op.MerkleVerify, head, CBytes(leaves(2)), outOfRange)
          )
        )
        .and(
          expect.same(
            Left(JlvmError.Crypto(Op.MerkleVerify, CryptoReason.TreeHead(TreeHead.Head))),
            call(f.jlvm, Op.MerkleVerify, m("root" -> CBytes(ByteVector(1))), CBytes(leaves(2)), proof)
          )
        )
    }
  }

  test("merkle_verify commits leaves as MerkleTree.leaf does: bytes as they are, other values as canonical CBOR") { f =>
    IO {
      val leaves =
        List[CanonicalValue](CBytes(ByteVector(1, 2, 3)), m("to" -> CBytes(ByteVector(9)), "amount" -> CInt(5)), CInt(7))
      val tree = get(MerkleTree.fromLeaves[Sha256, CanonicalValue](leaves))
      val head = m("root" -> CBytes(tree.root.bytes), "size" -> CInt(tree.size))
      leaves.zipWithIndex.foldMap {
        case (leaf, i) =>
          expect.same(
            Right(True),
            call(f.jlvm, Op.MerkleVerify, head, leaf, get(tree.inclusionProof(i.toLong).flatMap(MerkleCodec.encodeInclusion(_))))
          )
      }
    }
  }

  test("a proof of the bytes 0x6161 does not verify the text \"a\", whose CBOR is 0x6161, in a Merkle tree or a trie") { f =>
    IO {
      val bytes = CBytes(ByteVector(0x61, 0x61))
      val a = text("a")
      val tree = get(MerkleTree.fromLeaves[Sha256, CanonicalValue](List(bytes, CInt(1))))
      val head = m("root" -> CBytes(tree.root.bytes), "size" -> CInt(tree.size))
      val proof = get(tree.inclusionProof(0L).flatMap(MerkleCodec.encodeInclusion(_)))
      val key = ByteVector(0x00, 0x01)
      val km = get(KeyMode.fixed(2))
      val trie = get(Trie.empty[Sha256](km).putCanonical(key, bytes))
      val trieProof = get(trie.prove(List(key)).flatMap(TrieProofs.encode(_)))
      val md = m("fixed" -> CInt(2))
      def claim(v: CanonicalValue) = call(f.jlvm, Op.TrieVerify, md, CBytes(trie.root.bytes), CBytes(key), v, trieProof)
      expect
        .same(Right(True), call(f.jlvm, Op.MerkleVerify, head, bytes, proof))
        .and(expect.same(Right(False), call(f.jlvm, Op.MerkleVerify, head, a, proof)))
        .and(
          expect.same(
            Left(JlvmError.Type(Op.MerkleVerify, TypeReason.Expected(Vector(ValueKind.Bytes), ValueKind.Text, Role.Rfc6962Leaf))),
            call(f.jlvm, Op.MerkleVerify, head, a, proof, text("rfc6962"))
          )
        )
        // the leaf's kind is an argument's shape: checked before the proof is decoded
        .and(
          expect.same(
            Left(JlvmError.Type(Op.MerkleVerify, TypeReason.Expected(Vector(ValueKind.Bytes), ValueKind.Text, Role.Rfc6962Leaf))),
            call(f.jlvm, Op.MerkleVerify, head, a, junk, text("rfc6962"))
          )
        )
        .and(expect.same(Right(True), claim(bytes)))
        .and(expect.same(Right(False), claim(a)))
        .and(
          expect.same(
            Left(JlvmError.Domain(Op.TrieVerify, DomainReason.TrieModeShape)),
            call(f.jlvm, Op.TrieVerify, m("fixed" -> CInt(2), "raw" -> True), CBytes(trie.root.bytes), CBytes(key), bytes, trieProof)
          )
        )
        // a mode of the right shape but an impossible width is the trie's own key refusal, with the width and its limit
        .and(
          expect.same(
            Left(JlvmError.Domain(Op.TrieVerify, DomainReason.TrieMode(TrieError.KeyReason.FixedWidth(0, 1024)))),
            call(f.jlvm, Op.TrieVerify, m("fixed" -> CInt(0)), CBytes(trie.root.bytes), CBytes(key), bytes, trieProof)
          )
        )
        .and(
          expect.same(
            Left(
              JlvmError.Domain(Op.TrieVerify, DomainReason.TrieMode(TrieError.KeyReason.VariableWidth(65536, 65535)))
            ),
            call(f.jlvm, Op.TrieVerify, m("variable" -> CInt(65536)), CBytes(trie.root.bytes), CBytes(key), bytes, trieProof)
          )
        )
    }
  }

  // ---- tries

  private def fixtures(f: Fixtures): List[Json] = get(f.trie.hcursor.downField("fixtures").as[List[Json]])

  /** A lookup row's outcome, as the pin below names it. */
  private enum Looked { case Present, Absent, NotCovered }

  test("trie_verify: every lookup of trie_v3 (present, absent, not covered)") { f =>
    IO {
      // each row read through the generated codec, so its result is one of the schema's three closed forms
      val rows = fixtures(f).flatMap { fx =>
        val c = fx.hcursor
        val at = (str(c.downField("name")), mode(get(c.downField("mode").as[Json])), rootOf(fx), proofOf(fx), values(fx))
        get(c.downField("proof").downField("lookups").as[List[Json]])
          .map(l => at -> get(TrieLookup.codec.decoder.decode(get(CanonicalJson.parse(l.noSpaces)))))
      }
      val outcomes = rows.map {
        case ((name, _, _, _, _), l) =>
          val looked = l.result match {
            case TriePresent(_)              => Looked.Present
            case TrieLookupResult.Absent     => Looked.Absent
            case TrieLookupResult.NotCovered => Looked.NotCovered
          }
          (name, l.key, looked)
      }
      import Looked.{Absent, NotCovered, Present}
      val pinned = List(
        ("fixed-2", "0001", Present),
        ("fixed-2", "8001", Absent),
        ("fixed-2", "0000", NotCovered),
        ("fixed-2", "ffff", NotCovered),
        ("fixed-2-prefix", "0000", Present),
        ("fixed-2-prefix", "00ff", Present),
        ("fixed-2-prefix", "ffff", NotCovered),
        ("variable-3", "6162", Present),
        ("variable-3", "6163", Absent),
        ("variable-3", "", Present),
        ("variable-3", "61", Present),
        ("variable-3", "ff", NotCovered),
        ("variable-3-prefix", "61", Present),
        ("variable-3-prefix", "6100", Present),
        ("variable-3-prefix", "62", NotCovered),
        ("fixed-2-range", "0001", Present),
        ("fixed-2-range", "7f80", Present),
        ("fixed-2-range", "8000", Present),
        ("variable-3-range", "61", Present),
        ("variable-3-range", "6162", Present),
        ("variable-3-range", "ff", NotCovered),
        ("variable-3-everything", "", Present),
        ("variable-3-everything", "616263", Present),
        ("variable-3-everything", "6164", Absent),
        // the twin of a node on a walk stays a stub: 8001 is not covered, though 0001 is present
        ("fixed-2-twins", "0001", Present),
        ("fixed-2-twins", "8001", NotCovered),
        ("fixed-2-twins", "8000", Present),
        ("fixed-2-twins", "0000", NotCovered),
        ("fixed-2-twins", "4000", Absent)
      )
      expect.same(8, fixtures(f).size).and(expect.same(pinned, outcomes)) |+| rows.foldMap {
        case ((_, md, root, proof, vs), l) =>
          val run = (v: CanonicalValue) => call(f.jlvm, Op.TrieVerify, md, root, CBytes(hex(l.key)), v, proof)
          l.result match {
            case TrieLookupResult.Absent => expect.same(Right(True), run(CNull)).and(expect.same(Right(False), run(CBytes(ByteVector(1)))))
            case TrieLookupResult.NotCovered => expect.same(notCovered(Op.TrieVerify, TrieError.Query.Key), run(CNull))
            case TriePresent(digest)         =>
              // the vector's digest is the raw value's hash (the byte-level trie); the program claims the committed value
              val value = vs.get(l.key)
              expect
                .same(Some(hex(digest)), value.map(v => TrieHashing[Sha256].value(v).bytes))
                .and(value.foldMap(v => expect.same(Right(True), run(CBytes(v)))))
                .and(value.foldMap(v => expect.same(Right(False), run(CBytes(v :+ 0)))))
                .and(expect.same(Right(False), run(CNull)))
          }
      }
    }
  }

  test("trie_prefix_verify: every prefix listing of trie_v3 is complete, and a missing entry is caught") { f =>
    IO {
      fixtures(f).foldMap { fx =>
        val c = fx.hcursor
        val (md, root, proof) = (
          mode(get(c.downField("mode").as[Json])),
          rootOf(fx),
          proofOf(fx)
        )
        val vs = values(fx)
        get(c.downField("proof").downField("prefixListings").as[List[Json]]).foldMap { l =>
          val prefix = CBytes(hex(str(l.hcursor.downField("prefix"))))
          val listed = get(l.hcursor.downField("entries").as[List[Json]]).map(e => str(e.hcursor.downField("key")))
          val entries = (ks: List[String]) => a(ks.map(k => a(CBytes(hex(k)), CBytes(vs(k))))*)
          expect
            .same(Right(True), call(f.jlvm, Op.TriePrefixVerify, md, root, prefix, entries(listed), proof))
            .and(
              expect(
                listed.isEmpty || call(f.jlvm, Op.TriePrefixVerify, md, root, prefix, entries(listed.drop(1)), proof) == Right(False),
                "an omitted entry"
              )
            )
            .and(
              expect(
                listed.size < 2 || call(f.jlvm, Op.TriePrefixVerify, md, root, prefix, entries(listed.reverse), proof) == Right(False),
                "out of key order"
              )
            )
        }
      }
    }
  }

  test("trie_range_verify: every range listing of trie_v3, complete or not covered, and a missing entry is caught") { f =>
    IO {
      val results = fixtures(f).flatMap { fx =>
        get(fx.hcursor.downField("proof").downField("rangeListings").as[List[Json]])
          .map(l => get(TrieRangeListing.codec.decoder.decode(get(CanonicalJson.parse(l.noSpaces)))).result)
      }
      expect.same(18, results.size).and(expect.same(4, results.count(_ == TrieRangeResult.NotCovered))) |+| fixtures(f).foldMap { fx =>
        val c = fx.hcursor
        val (md, root, proof) = (mode(get(c.downField("mode").as[Json])), rootOf(fx), proofOf(fx))
        val vs = values(fx)
        get(c.downField("proof").downField("rangeListings").as[List[Json]]).foldMap { l =>
          // each row read through the generated codec, so its result is one of the schema's two closed forms
          val row = get(TrieRangeListing.codec.decoder.decode(get(CanonicalJson.parse(l.noSpaces))))
          val from = CBytes(hex(row.from))
          val until = row.until.fold[CanonicalValue](CNull)(u => CBytes(hex(u)))
          val entries = (ks: List[String]) => a(ks.map(k => a(CBytes(hex(k)), CBytes(vs(k))))*)
          val run = (ks: List[String]) => call(f.jlvm, Op.TrieRangeVerify, md, root, from, until, entries(ks), proof)
          row.result match {
            case TrieRangeResult.NotCovered => expect.same(notCovered(Op.TrieRangeVerify, TrieError.Query.Range), run(Nil))
            case TrieRangeEntries(listing) =>
              val listed = listing.toList.map(_.key)
              expect
                .same(Right(True), run(listed))
                .and(expect(listed.isEmpty || run(listed.drop(1)) == Right(False), "an omitted entry"))
          }
        }
      }
    }
  }

  test("trie_range_verify: a range proof lists exactly [from, until); a key proof does not cover a range") { f =>
    IO {
      val fx = fixtures(f).find(x => str(x.hcursor.downField("name")) == "fixed-2").get
      val vs = values(fx)
      val km = get(KeyMode.fixed(2))
      val T = TrieHashing[Sha256]
      val trie = get(
        Trie.fromEntries[Sha256](
          km,
          vs.toList.map { case (k, v) => hex(k) -> T.valueOf(get(ValueCommitment.source(CBytes(v)))) }
        )
      )
      val (from, until) = (hex("0001"), Option(hex("8000")))
      val proof = get(trie.prove(Nil, Nil, List(from -> until)).flatMap(TrieProofs.encode(_)))
      val keyProof = get(trie.prove(List(hex("0001"))).flatMap(TrieProofs.encode(_)))
      val inRange = vs.keys.toList.sorted.filter(k => k >= "0001" && k < "8000")
      val entries = (ks: List[String]) => a(ks.map(k => a(CBytes(hex(k)), CBytes(vs(k))))*)
      val md = m("fixed" -> CInt(2))
      val root = CBytes(trie.root.bytes)
      expect
        .same(List("0001", "00ff", "7f80"), inRange)
        .and(expect.same(Right(True), call(f.jlvm, Op.TrieRangeVerify, md, root, CBytes(from), CBytes(until.get), entries(inRange), proof)))
        .and(
          expect.same(
            Right(False),
            call(f.jlvm, Op.TrieRangeVerify, md, root, CBytes(from), CBytes(until.get), entries(inRange.drop(1)), proof)
          )
        )
        .and(
          expect.same(
            notCovered(Op.TrieRangeVerify, TrieError.Query.Range),
            call(f.jlvm, Op.TrieRangeVerify, md, root, CBytes(from), CBytes(until.get), entries(inRange), keyProof)
          )
        )
        .and(
          expect.same(
            trieRefused(Op.TrieVerify, TrieError.InvalidKey(TrieError.KeyReason.FixedLength(2, 3L))),
            call(f.jlvm, Op.TrieVerify, md, root, CBytes(hex("000102")), CNull, keyProof)
          )
        )
    }
  }

  private def fixture(f: Fixtures, name: String): Json =
    get(fixtures(f).find(x => str(x.hcursor.downField("name")) == name).toRight(FixtureIssue.MissingNamed(name)))
  private def text(s: String): CanonicalValue = get(CanonicalValue.text(s))
  private def junk: CanonicalValue = m("nope" -> text("not a proof"))

  /** An undecodable proof is the decoder's own refusal, retained through the operation. */
  private def undecodable(op: Op, proof: CanonicalValue): Option[Either[JlvmError, CanonicalValue]] =
    TrieProofs.decode[Sha256](proof).swap.toOption.map(trieRefused(op, _))

  test("trie_verify: a wrong root is false; an undecodable proof or a short root is a crypto error; a text root a type error") { f =>
    IO {
      val fx = fixture(f, "fixed-2")
      val md = m("fixed" -> CInt(2))
      val key = CBytes(hex("0001"))
      val value = CBytes(values(fx)("0001"))
      val run = (root: CanonicalValue, v: CanonicalValue, proof: CanonicalValue) => call(f.jlvm, Op.TrieVerify, md, root, key, v, proof)
      expect
        .same(Right(True), run(rootOf(fx), value, proofOf(fx)))
        .and(expect.same(Right(False), run(CBytes(ByteVector.fill(32)(0)), value, proofOf(fx))))
        .and(expect.same(Right(False), run(CBytes(ByteVector.fill(32)(0xff)), CNull, proofOf(fx))))
        .and(expect.same(undecodable(Op.TrieVerify, junk), Some(run(rootOf(fx), value, junk))))
        .and(
          expect.same(
            Left(
              JlvmError
                .Crypto(
                  Op.TrieVerify,
                  CryptoReason
                    .Refused(CryptoCause.Hash(HashError.InvalidLength(xyz.kd5ujc.core.hash.HashAlgorithm.Sha256, 32L, 3L)), Role.Root)
                )
            ),
            run(CBytes(ByteVector(1, 2, 3)), value, proofOf(fx))
          )
        )
        .and(
          expect(
            run(text("not-hex"), value, proofOf(fx)) match {
              case Left(JlvmError.Type(_, _)) => true
              case _                          => false
            },
            "a text root is a type error"
          )
        )
    }
  }

  test("trie proof operations check the root's width before the key, the prefix or bounds, the entries and the proof") { f =>
    IO {
      val fx = fixture(f, "fixed-2")
      val md = m("fixed" -> CInt(2))
      val short = CBytes(ByteVector(1, 2, 3))
      val badKey = CBytes(hex("000102"))
      val badEntries = a(a(badKey, CBytes(ByteVector(1))))
      def rootWidth(op: Op) =
        Left(
          JlvmError.Crypto(
            op,
            CryptoReason.Refused(CryptoCause.Hash(HashError.InvalidLength(xyz.kd5ujc.core.hash.HashAlgorithm.Sha256, 32L, 3L)), Role.Root)
          )
        )
      // a key the mode refuses, a prefix or bound that is not bytes, and a proof that does not decode: the root first
      expect
        .same(rootWidth(Op.TrieVerify), call(f.jlvm, Op.TrieVerify, md, short, badKey, CNull, junk))
        .and(expect.same(rootWidth(Op.TriePrefixVerify), call(f.jlvm, Op.TriePrefixVerify, md, short, CNull, badEntries, junk)))
        .and(expect.same(rootWidth(Op.TrieRangeVerify), call(f.jlvm, Op.TrieRangeVerify, md, short, CNull, CNull, badEntries, junk)))
        // with a root of the digest's width, the key before the proof
        .and(
          expect.same(
            trieRefused(Op.TrieVerify, TrieError.InvalidKey(TrieError.KeyReason.FixedLength(2, 3L))),
            call(f.jlvm, Op.TrieVerify, md, rootOf(fx), badKey, CNull, junk)
          )
        )
    }
  }

  test("trie_prefix_verify: altered, swapped or extra entries are false; a partial proof is not covered; junk is malformed") { f =>
    IO {
      // fixed-2-prefix proves prefix 00 (keys 0000, 0001, 00ff); fixed-2 holds the same entries, so the same root, but
      // its key proof leaves 0000 as a stub: under prefix 00 it is not covered
      val full = fixture(f, "fixed-2-prefix")
      val partial = fixture(f, "fixed-2")
      val vs = values(full)
      val md = m("fixed" -> CInt(2))
      val entries = (es: List[(String, ByteVector)]) => a(es.map(e => a(CBytes(hex(e._1)), CBytes(e._2)))*)
      val listed = List("0000", "0001", "00ff").map(k => k -> vs(k))
      val run = (es: List[(String, ByteVector)], proof: CanonicalValue) =>
        call(f.jlvm, Op.TriePrefixVerify, md, rootOf(full), CBytes(hex("00")), entries(es), proof)
      expect
        .same(rootOf(full), rootOf(partial))
        .and(expect(vs("0000") != vs("0001"), "the swap below exchanges different values"))
        .and(expect.same(Right(True), run(listed, proofOf(full))))
        .and(expect.same(Right(False), run(listed.updated(1, "0001" -> (vs("0001") :+ 0)), proofOf(full))))
        .and(expect.same(Right(False), run(List("0000" -> vs("0001"), "0001" -> vs("0000"), "00ff" -> vs("00ff")), proofOf(full))))
        .and(expect.same(Right(False), run(listed.take(2) ++ List("0080" -> ByteVector(9)) ++ listed.drop(2), proofOf(full))))
        .and(expect.same(notCovered(Op.TriePrefixVerify, TrieError.Query.Prefix), run(listed.take(2), proofOf(partial))))
        .and(expect.same(undecodable(Op.TriePrefixVerify, junk), Some(run(listed, junk))))
    }
  }

  test("a revocation gate: denied when the key is proven present, allowed when proven absent, an error when not covered") { f =>
    IO {
      val fx = fixture(f, "fixed-2")
      val program = get(
        Parser.parse(
          """{"if": [{"trie_verify": [{"var": "mode"}, {"var": "root"}, {"var": "key"}, null, {"var": "proof"}]}, "allowed", "denied"]}"""
        )
      )
      def gate(key: String) = {
        val data =
          m("mode" -> m("fixed" -> CInt(2)), "root" -> rootOf(fx), "key" -> CBytes(hex(key)), "proof" -> proofOf(fx))
        f.jlvm.evaluate(program, data, Map.empty, Config()).result
      }
      expect
        .same(Right(text("denied")), gate("0001"))
        .and(expect.same(Right(text("allowed")), gate("8001")))
        .and(expect.same(notCovered(Op.TrieVerify, TrieError.Query.Key), gate("0000")))
    }
  }
}
