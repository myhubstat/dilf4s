package xyz.kd5ujc.accumulators

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path, Paths}

import cats.effect.{ExitCode, IO, IOApp}
import cats.syntax.all._

import xyz.kd5ujc.accumulators.merkle.{InclusionProof, MerkleCodec, MerkleError, MerkleHashing, MerkleHead, MerkleTree, MerkleVerifier}
import xyz.kd5ujc.accumulators.poseidon.{PoseidonMerkleError, PoseidonMerkleProof}
import xyz.kd5ujc.accumulators.trie.{KeyMode, Trie, TrieError, TrieHashing, TrieProofs}
import xyz.kd5ujc.accumulators.versioned.Harness.{attempt, commitAll, fresh, int, key, text}
import xyz.kd5ujc.accumulators.versioned._
import xyz.kd5ujc.core.canonical.BuiltValues.{Built, Pair}
import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.canonical._
import xyz.kd5ujc.core.circe.CanonicalCirce
import xyz.kd5ujc.core.hash.{Digest, Fr, HashError, Sha256}
import xyz.kd5ujc.models.codec_errors.PathSegment
import xyz.kd5ujc.models.refusal_vectors.{MerkleRefusal, PoseidonRefusal, RefusalCheck, RefusalOutcome, TrieRefusal, VtRefusal}
import xyz.kd5ujc.models.{proofs_errors => wire}
import xyz.kd5ujc.storage.Batch

import io.circe.syntax._
import io.circe.{ACursor, Json}
import scodec.bits.ByteVector
import weaver.{Expectations, SimpleIOSuite}

/**
 * Conformance vectors for docs/specs/conformance.md (shared/vectors/refusals_v3.json): calls into the verifiers and the
 * versioned trie, each with its outcome, a whole typed refusal (its family's wire view), or "accepted". A case is written as
 * JSON first, and its outcome is what [[run]] gives on that JSON, so the reference reads the cases exactly as every
 * SDK's loader does. Heavy inputs are recipes (`BuiltValues`), built with sharing and never encoded here.
 */
object RefusalVectors {

  enum ReadError {
    case Json(cause: io.circe.Error)
    case InvalidHex(field: String, input: Preview)
    case Canonical(cause: Codec.Refusal)
    case Built(cause: BuiltValues.ReadError)
    case MissingBuiltValue
    case InvalidMode
    case Trie(cause: TrieError)
    case Key(cause: StateKeyError)
    case UnknownCheck(input: Preview)

    /** `vt-commit`, which commits into a store: [[runIO]] runs it, never [[run]]. */
    case NeedsStore(check: RefusalCheck)

    /** A proof check routed to the versioned-trie checks: [[ProofCheck.of]] sends every one to [[proofResult]]. */
    case Misrouted(check: RefusalCheck)
  }

  final case class Failure(name: String, error: ReadError) extends RuntimeException(s"$name: $error")

  type H = Sha256

  val path: Path = Paths.get("shared", "vectors", "refusals_v3.json")

  // ---------------------------------------------------------------------------------------------------- outcomes

  /**
   * A case's outcome, as the generated model of refusal-vectors.cddl: "accepted", or a refusal by its family, holding
   * the native refusal projected whole onto that family's generated wire view (conformance.md §2).
   */
  type Outcome = RefusalOutcome
  val Accepted: Outcome = RefusalOutcome.Accepted

  /** An outcome as the vector writes it: its generated codec's canonical value, as JSON. */
  def outcomeJson(o: Outcome): Either[ReadError, Json] =
    RefusalOutcome.codec.encode(o).flatMap(CanonicalCirce.toCirce).leftMap(ReadError.Canonical(_))

  def versioned(e: VersionedTrieError): Outcome = VtRefusal(WireProjection[VersionedTrieError, wire.VersionedTrieError].wire(e))

  def merkle(e: MerkleError): Outcome = MerkleRefusal(WireProjection[MerkleError, wire.MerkleError].wire(e))

  def trie(e: TrieError): Outcome = TrieRefusal(WireProjection[TrieError, wire.TrieError].wire(e))

  def poseidon(e: PoseidonMerkleError): Outcome = PoseidonRefusal(WireProjection[PoseidonMerkleError, wire.PoseidonMerkleError].wire(e))

  private def outcome[E, A](r: Either[E, A])(refused: E => Outcome): Outcome = r.fold(refused, _ => Accepted)

  // ---------------------------------------------------------------------------------------------------- reading

  private def field[A: io.circe.Decoder](c: ACursor, name: String): Either[ReadError, A] = c.get[A](name).leftMap(ReadError.Json(_))

  private def bytes(c: ACursor, name: String): Either[ReadError, ByteVector] =
    field[String](c, name).flatMap(s => ByteVector.fromHex(s).toRight(ReadError.InvalidHex(name, Preview.of(s))))

  /** A caller's versioned-trie root, as an SDK parses it: one of the wrong width is `Malformed`, naming the root. */
  private def versionedRoot(b: ByteVector): Either[VersionedTrieError, Digest[H]] =
    Digest.fromBytes[H](b).leftMap(e => VersionedTrieError.Malformed(MalformedReason.Digest(e, DigestSubject.Root)))

  /** A caller's Merkle digest, as an SDK parses it: one of the wrong width is `Encoding`, naming it. */
  private def merkleDigest(subject: MerkleError.DigestSubject)(b: ByteVector): Either[MerkleError, Digest[H]] =
    Digest.fromBytes[H](b).leftMap(e => MerkleError.Encoding(MerkleError.EncodingReason.InvalidDigest(subject, e)))

  /** A `built-value` from its JSON. */
  def built(j: ACursor): Either[ReadError, CanonicalValue] =
    j.focus
      .toRight(ReadError.MissingBuiltValue)
      .flatMap(CanonicalCirce.fromCirce(_).leftMap(ReadError.Canonical(_)))
      .flatMap(BuiltValues.built(_).leftMap(ReadError.Built(_)))

  /** A recipe as the schemas' `built-value`. */
  private def builtJson(b: Built): Json = get(CanonicalCirce.toCirce(BuiltValues.value(b)))

  private def mode(c: ACursor): Either[ReadError, KeyMode] = {
    val m = c.downField("mode")
    m.get[Int]("fixed")
      .toOption
      .map(KeyMode.fixed(_))
      .orElse(m.get[Int]("variable").toOption.map(KeyMode.variable(_)))
      .toRight(ReadError.InvalidMode)
      .flatMap(_.leftMap(ReadError.Trie(_)))
  }

  private val sha256: xyz.kd5ujc.core.hash.HashAlgorithm = xyz.kd5ujc.core.hash.Hasher[Sha256].algorithm

  /** A proof family's own refusal, before the vector projects it onto its family's wire view. */
  enum ProofRefusal {
    case Merkle(error: MerkleError)
    case Trie(error: TrieError)
    case PoseidonMerkle(error: PoseidonMerkleError)

    def outcome: Outcome = this match {
      case Merkle(e)         => merkle(e)
      case Trie(e)           => trie(e)
      case PoseidonMerkle(e) => poseidon(e)
    }
  }

  /** A case's check, parsed once from its wire name; any other name is a typed read refusal. */
  def checkOf(c: ACursor): Either[ReadError, RefusalCheck] =
    field[String](c, "check").flatMap(s => RefusalCheck.fromWire(s).toRight(ReadError.UnknownCheck(Preview.of(s))))

  /** The checks whose refusals are a proof family's, each the one [[RefusalCheck]] it carries. */
  enum ProofCheck(val check: RefusalCheck) {
    case MerkleInclusion extends ProofCheck(RefusalCheck.MerkleInclusion)
    case MerkleConsistency extends ProofCheck(RefusalCheck.MerkleConsistency)
    case TrieLookup extends ProofCheck(RefusalCheck.TrieLookup)
    case PoseidonProof extends ProofCheck(RefusalCheck.PoseidonProof)
    case MerkleVerify extends ProofCheck(RefusalCheck.MerkleVerify)
    case TrieVerify extends ProofCheck(RefusalCheck.TrieVerify)
    case TriePrefixVerify extends ProofCheck(RefusalCheck.TriePrefixVerify)
    case MerkleConsistencyVerify extends ProofCheck(RefusalCheck.MerkleConsistencyVerify)
    case TrieRangeVerify extends ProofCheck(RefusalCheck.TrieRangeVerify)
  }

  object ProofCheck {
    def of(check: RefusalCheck): Option[ProofCheck] = ProofCheck.values.find(_.check == check)
  }

  /** A proof check's success: a proof that verifies or decodes, or a claim check's verdict; the wire records each as accepted. */
  enum ProofSuccess {
    case Verified
    case Holds(verdict: Boolean)
  }

  /** A proof check's native result, as [[run]] reads its case. */
  def proofResult(check: ProofCheck, c: ACursor): Either[ReadError, Either[ProofRefusal, ProofSuccess]] = {
    def input = built(c.downField("input"))
    val M = MerkleHashing.tagged[H]
    val T = TrieHashing[H]
    def merkleOf(r:    Either[MerkleError, Unit]) = r.bimap(ProofRefusal.Merkle(_), _ => ProofSuccess.Verified)
    def merkleHolds(r: Either[MerkleError, Boolean]) = r.bimap(ProofRefusal.Merkle(_), ProofSuccess.Holds(_))
    def trieHolds(r:   Either[TrieError, Boolean]) = r.bimap(ProofRefusal.Trie(_), ProofSuccess.Holds(_))
    def entries = c
      .downField("entries")
      .as[List[Json]]
      .leftMap(ReadError.Json(_))
      .flatMap(_.traverse { e =>
        (bytes(e.hcursor, "key"), built(e.hcursor.downField("value"))).tupled
      })
    check match {
      // the caller's digests are checked before the proof is decoded: one of the wrong width is the family's
      // `Encoding`, naming it (conformance.md, "Decoding order")
      case ProofCheck.MerkleInclusion =>
        (bytes(c, "root"), bytes(c, "leafHash"), input).mapN { (rb, lb, v) =>
          merkleOf(for {
            r <- merkleDigest(MerkleError.DigestSubject.Root)(rb)
            l <- merkleDigest(MerkleError.DigestSubject.LeafHash)(lb)
            p <- MerkleCodec.decodeInclusion[H](v)
            _ <- MerkleVerifier.inclusion(r, l, p)(using M)
          } yield ())
        }
      case ProofCheck.MerkleConsistency =>
        (bytes(c, "oldRoot"), bytes(c, "root"), input).mapN { (ob, rb, v) =>
          merkleOf(for {
            o <- merkleDigest(MerkleError.DigestSubject.OldRoot)(ob)
            r <- merkleDigest(MerkleError.DigestSubject.NewRoot)(rb)
            p <- MerkleCodec.decodeConsistency[H](v)
            _ <- MerkleVerifier.consistency(o, r, p)(using M)
          } yield ())
        }
      case ProofCheck.TrieLookup =>
        (mode(c), bytes(c, "root"), bytes(c, "key"), input).mapN { (m, rb, k, v) =>
          trieHolds(for {
            r        <- TrieProofs.trustedRoot[H](rb)
            p        <- TrieProofs.decode[H](v)
            verified <- TrieProofs.verify(m, r, p)(using T)
            path     <- m.path(k)
            held     <- verified.holds(path, None)
          } yield held)
        }
      case ProofCheck.PoseidonProof =>
        input.map(v => PoseidonMerkleProof.fromCanonical(v).bimap(ProofRefusal.PoseidonMerkle(_), _ => ProofSuccess.Verified))
      case ProofCheck.MerkleVerify =>
        // the trusted head is checked first, its root then its size: a root of the wrong length, or a size outside the
        // tree-index range, is Encoding, naming the head
        (bytes(c, "root"), field[BigInt](c, "size"), built(c.downField("claim")), input).mapN { (rb, n, leaf, v) =>
          merkleHolds(MerkleCodec.verifyLeaf[H](rb, n, leaf, v)(using summon[xyz.kd5ujc.core.hash.Hasher[H]], M))
        }
      case ProofCheck.MerkleConsistencyVerify =>
        // each head whole, the old one first, then the proof
        (bytes(c, "oldRoot"), field[BigInt](c, "oldSize"), bytes(c, "root"), field[BigInt](c, "size"), input).mapN { (ob, on, rb, n, v) =>
          merkleHolds(MerkleCodec.verifyConsistency[H](ob, on, rb, n, v)(using summon[xyz.kd5ujc.core.hash.Hasher[H]], M))
        }
      case ProofCheck.TrieVerify =>
        val claim = c.downField("claim").success.traverse(built(_))
        (mode(c), bytes(c, "root"), bytes(c, "key"), claim, input).mapN { (m, r, k, cl, v) =>
          trieHolds(TrieProofs.verifyClaim[H](m, r, k, cl, v)(using summon[xyz.kd5ujc.core.hash.Hasher[H]], T))
        }
      case ProofCheck.TriePrefixVerify =>
        (mode(c), bytes(c, "root"), bytes(c, "prefix"), entries, input).mapN { (m, r, p, es, v) =>
          trieHolds(TrieProofs.verifyPrefixClaims[H](m, r, p, es, v)(using summon[xyz.kd5ujc.core.hash.Hasher[H]], T))
        }
      case ProofCheck.TrieRangeVerify =>
        // no "until" is unbounded above
        val until = c.downField("until").success.traverse(_ => bytes(c, "until"))
        (mode(c), bytes(c, "root"), bytes(c, "from"), until, entries, input).mapN { (m, r, f, u, es, v) =>
          trieHolds(TrieProofs.verifyRangeClaims[H](m, r, f, u, es, v)(using summon[xyz.kd5ujc.core.hash.Hasher[H]], T))
        }
    }
  }

  /** The versioned-trie checks whose native results the corpus pins: a proof's decoding and a state lookup. */
  enum VersionedCheck(val check: RefusalCheck) {
    case Proof extends VersionedCheck(RefusalCheck.VtProof)
    case State extends VersionedCheck(RefusalCheck.VtState)
  }

  object VersionedCheck {
    def of(check: RefusalCheck): Option[VersionedCheck] = VersionedCheck.values.find(_.check == check)
  }

  /** A pinned versioned-trie check's success: a decoded proof, or a lookup's value hash (`None`: absent). */
  enum VersionedSuccess {
    case Decoded
    case Found(valueHash: Option[ByteVector])
  }

  /** A `vt-proof` or `vt-state` case's native result, as [[run]] reads it. */
  def versionedResult(check: VersionedCheck, c: ACursor): Either[ReadError, Either[VersionedTrieError, VersionedSuccess]] = {
    def input = built(c.downField("input"))
    def proof = input.map(VersionedTrieWire.decodeProof[Long, H](_))
    check match {
      case VersionedCheck.Proof => proof.map(_.map(_ => VersionedSuccess.Decoded))
      case VersionedCheck.State =>
        // the caller's root before the proof is decoded: one of the wrong width is `Malformed`, naming the root
        val stateKey = field[String](c, "stateKey").flatMap(StateKey.parse(_).leftMap(ReadError.Key(_)))
        (bytes(c, "root"), input, stateKey).mapN { (rb, v, k) =>
          versionedRoot(rb)
            .flatMap(r => VersionedTrieWire.decodeProof[Long, H](v).flatMap(VersionedTrieVerifier.verifyState(r, _)))
            .flatMap(_.lookup(k))
            .map(h => VersionedSuccess.Found(h.map(_.bytes)))
        }
    }
  }

  /** The outcome of one case, read from its JSON as an SDK loader reads it (conformance.md §6 defines each check). */
  def run(c: ACursor): Either[ReadError, Outcome] =
    checkOf(c).flatMap { check =>
      ProofCheck.of(check).fold(versionedOutcome(check, c))(p => proofResult(p, c).map(_.fold(_.outcome, _ => Accepted)))
    }

  /** The versioned-trie checks of [[run]]: a proof check never reaches here, and `vt-commit` needs a store ([[runIO]]). */
  private def versionedOutcome(check: RefusalCheck, c: ACursor): Either[ReadError, Outcome] = {
    def input = built(c.downField("input"))
    def stateKey = field[String](c, "stateKey").flatMap(StateKey.parse(_).leftMap(ReadError.Key(_)))
    check match {
      case RefusalCheck.VtValue => (stateKey, input).mapN((k, v) => outcome(VersionedTrie.checkValue(k, v))(versioned))
      case RefusalCheck.VtChunk =>
        val chunk = c.get[Long]("zeros").toOption.fold(bytes(c, "chunk"))(n => ByteVector.fill(n)(0).asRight)
        chunk.map(b => outcome(VersionedTrieWire.decodeChunk[Long, H](b))(versioned))
      case RefusalCheck.VtDelta      => input.map(v => outcome(VersionedTrieWire.decodeDelta[Long, H](v))(versioned))
      case RefusalCheck.VtProof      => versionedResult(VersionedCheck.Proof, c).map(_.fold(versioned, _ => Accepted))
      case RefusalCheck.VtState      => versionedResult(VersionedCheck.State, c).map(_.fold(versioned, _ => Accepted))
      case RefusalCheck.VtHistorical =>
        // the caller's root before the proof is decoded, as vt-state
        (bytes(c, "root"), input, field[Long](c, "at"), stateKey).mapN { (rb, v, u, k) =>
          outcome(
            versionedRoot(rb)
              .flatMap(r => VersionedTrieWire.decodeProof[Long, H](v).flatMap(VersionedTrieVerifier.verifyHistoricalKey(r, _, u)))
              .flatMap(_.lookup(k))
          )(versioned)
        }
      case RefusalCheck.VtReplica =>
        c.downField("inputs").as[List[Json]].leftMap(ReadError.Json(_)).flatMap(_.traverse(j => built(j.hcursor))).map { ds =>
          outcome(
            Replica
              .empty[Long, H]
              .flatMap(r0 => ds.foldLeftM(r0)((r, d) => VersionedTrieWire.decodeDelta[Long, H](d).flatMap(Replica.applyDelta(r, _))))
          )(versioned)
        }
      case RefusalCheck.VtCommit => ReadError.NeedsStore(check).asLeft
      case RefusalCheck.MerkleInclusion | RefusalCheck.MerkleConsistency | RefusalCheck.TrieLookup | RefusalCheck.PoseidonProof |
          RefusalCheck.MerkleVerify | RefusalCheck.TrieVerify | RefusalCheck.TriePrefixVerify | RefusalCheck.MerkleConsistencyVerify |
          RefusalCheck.TrieRangeVerify =>
        ReadError.Misrouted(check).asLeft
    }
  }

  // ---------------------------------------------------------------------------------------------------- cases

  private def hex(b: ByteVector): Json = b.toHex.asJson

  /**
   * A case: its fields; the outcome is computed from them. A proof check's case also holds its exact native result,
   * which the generator checks before projecting it to the wire (`expected`).
   */
  final case class Case(
    name:      String,
    check:     RefusalCheck,
    fields:    List[(String, Json)],
    expected:  Option[Either[ProofRefusal, ProofSuccess]] = None,
    versioned: Option[Either[VersionedTrieError, VersionedSuccess]] = None
  ) {
    def json: Json = Json.fromFields(List("name" -> name.asJson, "check" -> check.wire.asJson) ++ fields)
  }

  private val verified: Option[Either[ProofRefusal, ProofSuccess]] = Some(Right(ProofSuccess.Verified))
  private def holds(verdict: Boolean): Option[Either[ProofRefusal, ProofSuccess]] = Some(Right(ProofSuccess.Holds(verdict)))
  private def refused(r:     ProofRefusal): Option[Either[ProofRefusal, ProofSuccess]] = Some(Left(r))

  private def input(b:   Built): (String, Json) = "input" -> builtJson(b)
  private def literal(v: CanonicalValue): Built = BuiltValues.of(v)

  private def get[E, A](e: Either[E, A]): A = ProofFixture.get(e)
  private def arr(vs:      CanonicalValue*): CanonicalValue = get(CanonicalValue.array(vs.toVector))
  private def obj(es:      (String, CanonicalValue)*): CanonicalValue = get(CanonicalValue.map(es.toList))
  private val Hole = BuiltValues.Hole

  /** `[u64max, u32max]`: weight 4, 15 bytes of CBOR. Doubled 16 times, it weighs 327,679 and encodes in 2^20 - 1. */
  private val dense: Built =
    BuiltValues.of(arr(xyz.kd5ujc.core.canonical.CanonicalGens.int(BigInt(2).pow(64) - 1), CInt((1L << 32) - 1))).wrap(Pair, 16)

  /** Values against `VersionedTrie.MaxValueBytes` (2^20) and `MaxValueDepth` (253). */
  private def valueCases: List[Case] = {
    def c(name: String, b: Built) = Case(s"value: $name", RefusalCheck.VtValue, List("stateKey" -> "a/1".asJson, input(b)))
    List(
      c("exactly 2^20 bytes, measured (weight 327,680)", dense.wrap(arr(Hole))),
      c("2^20 + 1 bytes, measured to the limit (weight 327,681)", dense.wrap(arr(Hole, CBytes(ByteVector.empty)))),
      c("weight 2^21 - 1, refused by weight alone", BuiltValues.of(CNull).wrap(Pair, 20)),
      c("a saturated weight (70 doublings)", BuiltValues.of(CNull).wrap(Pair, 70)),
      c("253 levels deep", BuiltValues.of(CNull).wrap(arr(Hole), VersionedTrie.MaxValueDepth)),
      c("254 levels deep", BuiltValues.of(CNull).wrap(arr(Hole), VersionedTrie.MaxValueDepth + 1))
    )
  }

  /**
   * Byte inputs against `VersionedTrie.MaxChunkBytes` (2^22): the size is checked before anything is decoded. A state
   * key's size (1 to 256 bytes) is the schema's, so an over-long key is refused as the chunk's shape.
   */
  private def chunkCases: List[Case] = List(
    Case("chunk: 2^22 zero bytes pass the size check and do not decode", RefusalCheck.VtChunk, List("zeros" -> (1L << 22).asJson)),
    Case("chunk: 2^22 + 1 zero bytes, refused by size", RefusalCheck.VtChunk, List("zeros" -> ((1L << 22) + 1).asJson)),
    Case(
      "chunk: a state chunk with a 257-byte key, refused by the key's size",
      RefusalCheck.VtChunk,
      List("chunk" -> hex(xyz.kd5ujc.core.canonical.CanonicalGens.encoded(obj("state" -> arr(obj("k" -> text("x" * 257), "v" -> int(1)))))))
    ),
    Case(
      "chunk: a state chunk with a key of an empty segment, refused by the key's pattern",
      RefusalCheck.VtChunk,
      List("chunk" -> hex(xyz.kd5ujc.core.canonical.CanonicalGens.encoded(obj("state" -> arr(obj("k" -> text("a//b"), "v" -> int(1)))))))
    )
  )

  private val head: CanonicalValue =
    obj("v" -> CBytes(ByteVector.fill(8)(0)), "s" -> CBytes(ByteVector.fill(32)(1)), "h" -> CBytes(ByteVector.fill(32)(2)))

  private def delta(k: String, v: CanonicalValue): CanonicalValue =
    obj("head" -> head, "upserts" -> arr(obj("k" -> text(k), "v" -> v)), "removes" -> arr())

  /** A delta (well formed but for its weight) whose upserted value makes it weigh exactly `target`. */
  private def deltaOfWeight(target: Long): Built = {
    val template = delta("a/1", Hole)
    val around = get(BuiltValues.fill(template, False)).weight - 1
    val b = BuiltValues.ofWeight(target - around).wrap(template)
    require(get(BuiltValues.build(b)).weight == target, s"a delta of weight $target")
    b
  }

  /** Verifier inputs against `ProofInput.MaxProofWeight` (2^24), and decoding refusals by kind. */
  private def deltaCases: List[Case] = List(
    Case("delta: weight exactly 2^24 decodes", RefusalCheck.VtDelta, List(input(deltaOfWeight(ProofInput.MaxProofWeight)))),
    Case(
      "delta: weight 2^24 + 1, refused before decoding",
      RefusalCheck.VtDelta,
      List(input(deltaOfWeight(ProofInput.MaxProofWeight + 1)))
    ),
    Case(
      "delta: a saturated weight, refused before decoding",
      RefusalCheck.VtDelta,
      List(input(BuiltValues.of(CNull).wrap(Pair, 70).wrap(delta("a/1", Hole))))
    ),
    Case(
      "delta: a key the schema pattern accepts but the grammar refuses (a 65-byte segment)",
      RefusalCheck.VtDelta,
      List(input(literal(delta("x" * 65, int(1)))))
    ),
    // a key's size, 1 to 256 bytes, is the schema's and is checked before its pattern, which never reads a longer key
    Case(
      "delta: a 256-byte key of 128 segments passes the size, and the grammar refuses it",
      RefusalCheck.VtDelta,
      List(input(literal(delta("a/" * 127 + "aa", int(1)))))
    ),
    Case(
      "delta: a 257-byte key the pattern accepts, refused by its size",
      RefusalCheck.VtDelta,
      List(input(literal(delta("x" * 257, int(1)))))
    ),
    Case(
      "delta: a removed 257-byte key that breaks the pattern at its end: its size first",
      RefusalCheck.VtDelta,
      List(input(literal(obj("head" -> head, "upserts" -> arr(), "removes" -> arr(text("a/" * 128 + "A"))))))
    ),
    Case("delta: an empty key, refused by its size", RefusalCheck.VtDelta, List(input(literal(delta("", int(1)))))),
    Case(
      "delta: a key of an empty segment, refused by its pattern",
      RefusalCheck.VtDelta,
      List(input(literal(delta("a//b", int(1)))))
    )
  )

  /** A store with two commits: its proofs and deltas. */
  private final case class Store(
    root:    Digest[H],
    oldRoot: Digest[H],
    keys:    CanonicalValue,
    absent3: CanonicalValue,
    delta1:  CanonicalValue,
    replay1: CanonicalValue
  )

  private def store: IO[Store] =
    attempt { implicit h =>
      for {
        s <- fresh
        heads <- commitAll(
          s._2,
          List(1L -> (Batch.put(key("a/1"), int(1)) ++ Batch.put(key("a/2"), text("x"))), 2L -> Batch.put(key("a/1"), int(2)))
        )
        keys <- s._2.proveState(StateQuery.keys(key("a/1")))
        v3   <- s._2.proveVersion(3L)
        d1   <- s._2.delta(1L)
      } yield {
        def enc(p: VersionedTrieProof[Long, H]) = get(VersionedTrieWire.encodeProof(p))
        val first = heads.head
        // the first commit again, chaining from itself: its version is not above the replica's head
        val again = Delta[Long, H](Some(first), first, Nil, Nil)
        Store(
          get(VersionedTrie.root(heads.last)),
          get(VersionedTrie.root(first)),
          enc(keys),
          enc(v3),
          get(VersionedTrieWire.encodeDelta(d1)),
          get(VersionedTrieWire.encodeDelta(again))
        )
      }
    }.flatMap(_.leftMap(ProofFixture.Failure(_)).liftTo[IO])

  /** `proof` with its top trie's first record repeated at the end: a trailing record. */
  private def trailingTop(proof: CanonicalValue): CanonicalValue = proof match {
    case CMap(m) =>
      m.get("top") match {
        case Some(CArray(rs)) => obj((m.toList.filterNot(_._1 == "top") :+ ("top" -> arr((rs :+ rs.head)*)))*)
        case _                => proof
      }
    case _ => proof
  }

  /** `proof` with its `at` version replaced by 2^63, which no version key decodes. */
  private def badAt(proof: CanonicalValue): CanonicalValue = proof match {
    case CMap(m) =>
      m.get("at") match {
        case Some(CMap(a)) =>
          val at = obj((a.toList.filterNot(_._1 == "v") :+ ("v" -> CBytes(ByteVector(0x80, 0, 0, 0, 0, 0, 0, 0))))*)
          obj((m.toList.filterNot(_._1 == "at") :+ ("at" -> at))*)
        case _ => proof
      }
    case _ => proof
  }

  /** 2^63 as an 8-byte version key: no version key decodes it. */
  private val badVersionKey: CanonicalValue = CBytes(ByteVector(0x80, 0, 0, 0, 0, 0, 0, 0))

  /** `record` with field `name` replaced by `f` of its value (a record without the field is unchanged). */
  private def edit(record: CanonicalValue, name: String)(f: CanonicalValue => CanonicalValue): CanonicalValue = record match {
    case CMap(m) => m.get(name).fold(record)(v => obj((m.toList.filterNot(_._1 == name) :+ (name -> f(v)))*))
    case _       => record
  }

  /** A trie proof's records with the first repeated at the end: a trailing record. */
  private def trailing(records: CanonicalValue): CanonicalValue = records match {
    case CArray(rs) if rs.nonEmpty => arr((rs :+ rs.head)*)
    case other                     => other
  }

  /**
   * Records with two faults each, of different kinds, so the order a decoder checks them in decides the refusal
   * (versioned-trie.md §5): the first in that order is the one every implementation reports.
   */
  private def precedenceCases(s: Store): List[Case] = {
    def proof(name: String, v: CanonicalValue, refusal: VersionedTrieError) =
      Case(s"proof precedence: $name", RefusalCheck.VtProof, List(input(literal(v))), versioned = Some(Left(refusal)))
    def delta(name: String, v: CanonicalValue) = Case(s"delta precedence: $name", RefusalCheck.VtDelta, List(input(literal(v))))
    val badHeadV = edit(_: CanonicalValue, "head")(edit(_, "v")(_ => badVersionKey))
    val shortS = edit(_: CanonicalValue, "s")(_ => CBytes(ByteVector.fill(31)(0)))
    val withParent = obj("parent" -> head, "head" -> head, "upserts" -> arr(), "removes" -> arr())
    val chunk = obj("history" -> arr(obj("v" -> badVersionKey, "s" -> CBytes(ByteVector.fill(31)(0)))))
    List(
      proof("head version 2^63, and a trailing top record: the head first", withTrailing(s.absent3, "top", badHeadV), version2to63),
      proof("a trailing top record, and an at version 2^63: the top first", edit(badAt(s.absent3), "top")(trailing), trailingRecords),
      proof("an at version 2^63, and a trailing history record: at first", edit(badAt(s.absent3), "history")(trailing), version2to63),
      proof("head version 2^63, and a 31-byte state root in the head: v first", edit(badHeadV(s.absent3), "head")(shortS), version2to63),
      delta("a 31-byte parent root, and head version 2^63: the parent first", badHeadV(edit(withParent, "parent")(shortS))),
      delta(
        "head version 2^63, and an upserted key the grammar refuses: the head first",
        badHeadV(edit(withParent, "upserts")(_ => arr(obj("k" -> text("x" * 65), "v" -> int(1)))))
      ),
      delta(
        "head version 2^63, and a 257-byte upserted key: the key's size first, as shape",
        badHeadV(edit(withParent, "upserts")(_ => arr(obj("k" -> text("x" * 257), "v" -> int(1)))))
      ),
      delta(
        "head version 2^63, and an upserted key of an empty segment: the key's pattern first, as shape",
        badHeadV(edit(withParent, "upserts")(_ => arr(obj("k" -> text("a//b"), "v" -> int(1)))))
      ),
      // shape against meaning: the schema is checked whole first, so a shape fault anywhere answers Malformed
      proof(
        "head version 2^63, and a top that is not an array: the shape first",
        edit(badHeadV(s.absent3), "top")(_ => int(1)),
        VersionedTrieError.Malformed(
          MalformedReason.Decode(
            DecodeFailure(List(PathSegment.Key(Preview.of("top"))), DecodeReason.ExpectedType(Vector(ValueKind.Array), ValueKind.Int))
          )
        )
      ),
      delta("head version 2^63, and upserts that are not an array: the shape first", badHeadV(edit(withParent, "upserts")(_ => int(1)))),
      Case(
        "chunk precedence: a history version 2^63 with a state root that is not bytes: the shape first",
        RefusalCheck.VtChunk,
        List(
          "chunk" -> hex(xyz.kd5ujc.core.canonical.CanonicalGens.encoded(obj("history" -> arr(obj("v" -> badVersionKey, "s" -> int(1))))))
        )
      ),
      Case(
        "chunk precedence: a history version 2^63 with a 31-byte state root: v first",
        RefusalCheck.VtChunk,
        List("chunk" -> hex(xyz.kd5ujc.core.canonical.CanonicalGens.encoded(chunk)))
      )
    )
  }

  private def withTrailing(proof: CanonicalValue, field: String, f: CanonicalValue => CanonicalValue): CanonicalValue =
    f(edit(proof, field)(trailing))

  /** A version key of 2^63: no `Long` version decodes from it. */
  private val version2to63: VersionedTrieError =
    VersionedTrieError.InvalidVersion(VersionRefusal.EncodedRange(ByteVector.fromLong(Long.MinValue), Long.MaxValue))

  private val trailingRecords: VersionedTrieError = VersionedTrieError.Trie(TrieError.Encoding(TrieError.EncodingReason.TrailingRecords))

  private def storeCases(s: Store): List[Case] = precedenceCases(s) ++ List(
    Case(
      "proof: a top trie with a trailing record",
      RefusalCheck.VtProof,
      List(input(literal(trailingTop(s.keys)))),
      versioned = Some(Left(trailingRecords))
    ),
    Case(
      "proof: an at version no version key decodes (2^63)",
      RefusalCheck.VtProof,
      List(input(literal(badAt(s.absent3)))),
      versioned = Some(Left(version2to63))
    ),
    Case(
      "proof: a saturated weight, refused before decoding",
      RefusalCheck.VtProof,
      List(input(BuiltValues.of(CNull).wrap(Pair, 70))),
      versioned = Some(Left(VersionedTrieError.Malformed(MalformedReason.ProofWeight(ProofInput.MaxProofWeight))))
    ),
    Case(
      "state: a/1 at the head",
      RefusalCheck.VtState,
      List("root" -> hex(s.root.bytes), input(literal(s.keys)), "stateKey" -> "a/1".asJson),
      // a/1 was committed as 2 at the head
      versioned = Some(Right(VersionedSuccess.Found(Some(get(VersionedTrie.valueHash[H](int(2))).bytes))))
    ),
    Case(
      "state: against another root",
      RefusalCheck.VtState,
      List("root" -> hex(s.oldRoot.bytes), input(literal(s.keys)), "stateKey" -> "a/1".asJson),
      versioned = Some(Left(VersionedTrieError.RootMismatch(VtRootComponent.Root, Some(s.oldRoot.bytes), Some(s.root.bytes))))
    ),
    // the caller's root before the proof: a 31-byte root answers before a version no version key decodes
    Case(
      "state: precedence: an at version 2^63, against a 31-byte root: the root first",
      RefusalCheck.VtState,
      List("root" -> hex(s.root.bytes.take(31)), input(literal(badAt(s.absent3))), "stateKey" -> "a/1".asJson),
      versioned =
        Some(Left(VersionedTrieError.Malformed(MalformedReason.Digest(HashError.InvalidLength(sha256, 32L, 31L), DigestSubject.Root))))
    ),
    Case(
      "state: a/2, behind a stub of a proof of a/1",
      RefusalCheck.VtState,
      List("root" -> hex(s.root.bytes), input(literal(s.keys)), "stateKey" -> "a/2".asJson),
      versioned = Some(Left(VersionedTrieError.NotCovered(ProofQuery.Key(key("a/2").preview))))
    ),
    Case(
      "historical: version 3 was never committed",
      RefusalCheck.VtHistorical,
      List("root" -> hex(s.root.bytes), input(literal(s.absent3)), "at" -> 3.asJson, "stateKey" -> "a/1".asJson)
    ),
    Case("replica: the first delta", RefusalCheck.VtReplica, List("inputs" -> List(builtJson(literal(s.delta1))).asJson)),
    Case(
      "replica: the first delta, then version 1 again",
      RefusalCheck.VtReplica,
      List("inputs" -> List(builtJson(literal(s.delta1)), builtJson(literal(s.replay1))).asJson)
    )
  )

  /** Merkle proofs over three leaves, under the tagged profile. */
  private def merkleCases: List[Case] = {
    implicit val M: MerkleHashing[H] = MerkleHashing.tagged[H]
    val leaves = List(int(1), text("b"), CBytes(ByteVector(0x61, 0x61))).map(v =>
      M.leafOf(ValueCommitment.source(v).fold(e => throw ProofFixture.Failure(e), identity))
    )
    val tree = MerkleTree.fromLeafHashes[H](leaves)
    val p0 = get(MerkleCodec.encodeInclusion(get(tree.inclusionProof(0L))))
    val c1 = get(MerkleCodec.encodeConsistency(get(tree.consistencyProof(1L))))
    val short = get(MerkleCodec.encodeInclusion(get(InclusionProof.from(0L, 3L, get(tree.inclusionProof(0L)).path.take(1)))))
    val other = MerkleTree.fromLeafHashes[H](leaves.take(2)).root
    // a well-formed proof of index 0 in a tree of one, its path padded with copies of a digest past the weight cap:
    // decoded, the path is too long (false); capped, it is never decoded
    val digestV = CBytes(leaves.head.bytes)
    val around = get(BuiltValues.fill(obj("index" -> int(0), "size" -> int(1), "path" -> Hole), False)).weight - 1
    val copies = ((ProofInput.MaxProofWeight - around) / digestV.weight + 1).toInt
    val padded = BuiltValues.of(digestV).copies(copies).wrap(obj("index" -> int(0), "size" -> int(1), "path" -> Hole))
    require(get(BuiltValues.build(padded)).weight > ProofInput.MaxProofWeight, "the padded proof is over the cap")
    def incBytes(name: String, root: ByteVector, leaf: Digest[H], b: Built, expected: Option[Either[ProofRefusal, ProofSuccess]]) =
      Case(
        s"merkle inclusion: $name",
        RefusalCheck.MerkleInclusion,
        List("root" -> hex(root), "leafHash" -> hex(leaf.bytes), input(b)),
        expected
      )
    def inc(name: String, root: Digest[H], leaf: Digest[H], b: Built, expected: Option[Either[ProofRefusal, ProofSuccess]]) =
      incBytes(name, root.bytes, leaf, b, expected)
    def digestWidth(subject: MerkleError.DigestSubject, actual: Long) = refused(
      ProofRefusal.Merkle(
        MerkleError.Encoding(MerkleError.EncodingReason.InvalidDigest(subject, HashError.InvalidLength(sha256, 32L, actual)))
      )
    )
    val pathShort = refused(
      ProofRefusal.Merkle(MerkleError.InvalidProof(MerkleError.ProofReason.PathTooShort(MerkleError.ProofForm.Inclusion)))
    )
    val proofWeight = refused(ProofRefusal.Merkle(MerkleError.Encoding(MerkleError.EncodingReason.ProofWeight(ProofInput.MaxProofWeight))))
    List(
      inc("leaf 0 of 3", tree.root, leaves.head, literal(p0), verified),
      inc(
        "against another root",
        other,
        leaves.head,
        literal(p0),
        refused(ProofRefusal.Merkle(MerkleError.RootMismatch(other.bytes, tree.root.bytes)))
      ),
      inc("a path one digest short", tree.root, leaves.head, literal(short), pathShort),
      inc("precedence: a path one digest short, against another root: the path first", other, leaves.head, literal(short), pathShort),
      inc(
        "precedence: an index not below the size, and a 31-byte path digest: the path first",
        tree.root,
        leaves.head,
        literal(obj("index" -> int(3), "size" -> int(3), "path" -> arr(CBytes(ByteVector.fill(31)(0))))),
        refused(
          ProofRefusal.Merkle(
            MerkleError.Encoding(
              MerkleError.EncodingReason.InvalidDigest(MerkleError.DigestSubject.Path(0), HashError.InvalidLength(sha256, 32L, 31L))
            )
          )
        )
      ),
      // the caller's root is checked before the proof is decoded: a 31-byte root answers before the short path
      incBytes(
        "precedence: a path one digest short, against a 31-byte root: the root first",
        tree.root.bytes.take(31),
        leaves.head,
        literal(short),
        digestWidth(MerkleError.DigestSubject.Root, 31L)
      ),
      // then the leaf hash, the caller's second digest, still before the proof is decoded: a 31-byte leaf hash answers
      // before a proof whose decoding refuses its index (IndexOutOfRange, were it decoded first)
      Case(
        "merkle inclusion: precedence: an index not below the size, and a 31-byte leaf hash: the leaf hash first",
        RefusalCheck.MerkleInclusion,
        List(
          "root"     -> hex(tree.root.bytes),
          "leafHash" -> hex(leaves.head.bytes.take(31)),
          input(
            literal(obj("index" -> int(3), "size" -> int(3), "path" -> arr(CBytes(ByteVector.fill(32)(0)), CBytes(ByteVector.fill(32)(0)))))
          )
        ),
        digestWidth(MerkleError.DigestSubject.LeafHash, 31L)
      ),
      incBytes(
        "precedence: a proof over the weight cap, against a 33-byte root: the root first",
        tree.root.bytes ++ ByteVector(0x00),
        leaves.head,
        padded,
        digestWidth(MerkleError.DigestSubject.Root, 33L)
      ),
      inc(
        s"a path of $copies digests, over the weight cap",
        MerkleTree.fromLeafHashes[H](leaves.take(1)).root,
        leaves.head,
        padded,
        proofWeight
      ),
      Case(
        "merkle consistency: 1 to 3",
        RefusalCheck.MerkleConsistency,
        List("oldRoot" -> hex(MerkleTree.fromLeafHashes[H](leaves.take(1)).root.bytes), "root" -> hex(tree.root.bytes), input(literal(c1))),
        verified
      ),
      Case(
        "merkle consistency: a saturated weight",
        RefusalCheck.MerkleConsistency,
        List("oldRoot" -> hex(tree.root.bytes), "root" -> hex(tree.root.bytes), input(BuiltValues.of(CNull).wrap(Pair, 70))),
        proofWeight
      ),
      // the caller's roots, in order, before the proof is decoded
      Case(
        "merkle consistency: precedence: a 31-byte old root, and sizes 3 to 1: the old root first",
        RefusalCheck.MerkleConsistency,
        List(
          "oldRoot" -> hex(tree.root.bytes.take(31)),
          "root"    -> hex(tree.root.bytes),
          input(literal(obj("old" -> int(3), "new" -> int(1), "path" -> arr())))
        ),
        digestWidth(MerkleError.DigestSubject.OldRoot, 31L)
      ),
      Case(
        "merkle consistency: precedence: a 31-byte old root, and a 33-byte new root: the old root first",
        RefusalCheck.MerkleConsistency,
        List("oldRoot" -> hex(tree.root.bytes.take(31)), "root" -> hex(tree.root.bytes ++ ByteVector(0x00)), input(literal(c1))),
        digestWidth(MerkleError.DigestSubject.OldRoot, 31L)
      ),
      Case(
        "merkle consistency: precedence: a 33-byte new root, and a saturated weight: the root first",
        RefusalCheck.MerkleConsistency,
        List(
          "oldRoot" -> hex(tree.root.bytes),
          "root"    -> hex(tree.root.bytes ++ ByteVector(0x00)),
          input(BuiltValues.of(CNull).wrap(Pair, 70))
        ),
        digestWidth(MerkleError.DigestSubject.NewRoot, 33L)
      )
    )
  }

  /** A fixed(1) trie of three keys; a proof of key 0x01, whose neighbours are stubs. */
  private def trieCases: List[Case] = {
    val T: TrieHashing[H] = TrieHashing[H]
    val m = get(KeyMode.fixed(1))
    val t = get(Trie.fromEntries[H](m, List(0x01, 0x02, 0x80).map(b => ByteVector(b) -> T.value(ByteVector(b)))))
    val proof = get(TrieProofs.encode(get(t.prove(List(ByteVector(0x01))))))
    def c(name: String, root: Digest[H], k: ByteVector, b: Built, expected: Option[Either[ProofRefusal, ProofSuccess]]) =
      Case(
        s"trie: $name",
        RefusalCheck.TrieLookup,
        List("mode" -> Json.obj("fixed" -> 1.asJson), "root" -> hex(root.bytes), "key" -> hex(k), input(b)),
        expected
      )
    def trieRefused(e: TrieError) = refused(ProofRefusal.Trie(e))
    List(
      // the lookup claims absence: key 0x01 is present, so the verdict is false
      c("key 0x01", t.root, ByteVector(0x01), literal(proof), holds(false)),
      c(
        "against another root",
        T.empty,
        ByteVector(0x01),
        literal(proof),
        trieRefused(TrieError.RootMismatch(T.empty.bytes, t.root.bytes))
      ),
      c("key 0x02, behind a stub", t.root, ByteVector(0x02), literal(proof), trieRefused(TrieError.NotCovered(TrieError.Query.Key))),
      c(
        "a two-byte key in a fixed(1) trie",
        t.root,
        ByteVector(0x01, 0x00),
        literal(proof),
        trieRefused(TrieError.InvalidKey(TrieError.KeyReason.FixedLength(1, 2L)))
      ),
      c(
        "a saturated weight",
        t.root,
        ByteVector(0x01),
        BuiltValues.of(CNull).wrap(Pair, 70),
        trieRefused(TrieError.Encoding(TrieError.EncodingReason.ProofWeight(ProofInput.MaxProofWeight)))
      ),
      // a fixed(1) proof read as fixed(2): its leaf ends at bit 8, not 16; the structure is checked before the root
      Case(
        "trie: precedence: a proof invalid for the mode, against another root: the structure first",
        RefusalCheck.TrieLookup,
        List(
          "mode" -> Json.obj("fixed" -> 2.asJson),
          "root" -> hex(T.empty.bytes),
          "key"  -> hex(ByteVector(0x01, 0x00)),
          input(literal(proof))
        ),
        trieRefused(TrieError.InvalidProof(TrieError.ProofReason.LeafEnd(8L, get(KeyMode.fixed(2)))))
      ),
      // the caller's root is checked before the proof is decoded: a 31-byte root answers before the structure
      Case(
        "trie: precedence: a proof invalid for the mode, against a 31-byte root: the root first",
        RefusalCheck.TrieLookup,
        List(
          "mode" -> Json.obj("fixed" -> 2.asJson),
          "root" -> hex(t.root.bytes.take(31)),
          "key"  -> hex(ByteVector(0x01, 0x00)),
          input(literal(proof))
        ),
        trieRefused(
          TrieError.Encoding(
            TrieError.EncodingReason.InvalidDigest(TrieError.DigestSubject.Root, HashError.InvalidLength(sha256, 32L, 31L))
          )
        )
      ),
      c(
        "precedence: a saturated weight, against a 33-byte root: the root first",
        t.root,
        ByteVector(0x01),
        BuiltValues.of(CNull).wrap(Pair, 70),
        trieRefused(
          TrieError.Encoding(
            TrieError.EncodingReason.InvalidDigest(TrieError.DigestSubject.Root, HashError.InvalidLength(sha256, 32L, 33L))
          )
        )
      ).copy(fields =
        List(
          "mode" -> Json.obj("fixed" -> 1.asJson),
          "root" -> hex(t.root.bytes ++ ByteVector(0x00)),
          "key"  -> hex(ByteVector(0x01)),
          input(BuiltValues.of(CNull).wrap(Pair, 70))
        )
      )
    )
  }

  private def poseidonCases: List[Case] = {
    def proof(position: Int, siblings: Int) = obj("position" -> int(position), "siblings" -> arr(List.fill(siblings)(int(0))*))
    List(
      Case("poseidon: position 3 of depth 2", RefusalCheck.PoseidonProof, List(input(literal(proof(3, 2)))), verified),
      Case(
        "poseidon: position 4 of depth 2",
        RefusalCheck.PoseidonProof,
        List(input(literal(proof(4, 2)))),
        refused(ProofRefusal.PoseidonMerkle(PoseidonMerkleError.Position(false, 3L, 2L)))
      ),
      // 1, by its 1 bit (conformance.md section 8): no siblings, so only position 0 is in range
      Case(
        "poseidon: position 1 of depth 0",
        RefusalCheck.PoseidonProof,
        List(input(literal(proof(1, 0)))),
        refused(ProofRefusal.PoseidonMerkle(PoseidonMerkleError.Position(false, 1L, 0L)))
      ),
      Case(
        "poseidon: precedence: a sibling not below r, and position 4 of depth 2: the siblings first",
        RefusalCheck.PoseidonProof,
        List(
          input(
            literal(
              obj(
                "position" -> int(4),
                "siblings" -> arr(int(0), xyz.kd5ujc.core.canonical.CanonicalGens.int(Fr.Modulus))
              )
            )
          )
        ),
        refused(
          ProofRefusal.PoseidonMerkle(
            PoseidonMerkleError.Encoding(
              PoseidonMerkleError.EncodingReason.Decode(
                DecodeFailure(
                  List(PathSegment.Key(Preview.of("siblings")), PathSegment.Index(1)),
                  DecodeReason.IntegerRange(false, 254, Some(IntegerBound.of(BigInt(0))), Some(IntegerBound.of(Fr.Modulus - 1)))
                )
              )
            )
          )
        )
      ),
      Case(
        "poseidon: a saturated weight",
        RefusalCheck.PoseidonProof,
        List(input(BuiltValues.of(CNull).wrap(Pair, 70))),
        refused(
          ProofRefusal.PoseidonMerkle(
            PoseidonMerkleError.Encoding(PoseidonMerkleError.EncodingReason.ProofWeight(ProofInput.MaxProofWeight))
          )
        )
      )
    )
  }

  /**
   * Claims against `ProofInput.MaxProofWeight`, together, refused before they are hashed: a Merkle leaf, a trie value,
   * and a listing whose values are each under the cap but together over it.
   */
  private def claimCases: List[Case] = {
    implicit val M: MerkleHashing[H] = MerkleHashing.tagged[H]
    val T: TrieHashing[H] = TrieHashing[H]
    val cap = ProofInput.MaxProofWeight
    val one =
      MerkleTree.fromLeafHashes[H](List(M.leafOf(ValueCommitment.source(int(1)).fold(e => throw ProofFixture.Failure(e), identity))))
    val inclusion = get(MerkleCodec.encodeInclusion(get(one.inclusionProof(0L))))
    def leaf(name: String, b: Built, expected: Option[Either[ProofRefusal, ProofSuccess]]) =
      Case(
        s"merkle verify: $name",
        RefusalCheck.MerkleVerify,
        List("root" -> hex(one.root.bytes), "size" -> 1.asJson, "claim" -> builtJson(b), input(literal(inclusion))),
        expected
      )
    val merkleTooLarge = refused(ProofRefusal.Merkle(MerkleError.TooLarge(cap)))
    val trieTooLarge = refused(ProofRefusal.Trie(TrieError.TooLarge(cap)))
    def headWidth(actual: Long) = refused(
      ProofRefusal.Merkle(
        MerkleError.Encoding(
          MerkleError.EncodingReason.InvalidDigest(MerkleError.DigestSubject.Root, HashError.InvalidLength(sha256, 32L, actual))
        )
      )
    )
    def rootWidth(actual: Long) = refused(
      ProofRefusal.Trie(
        TrieError.Encoding(
          TrieError.EncodingReason.InvalidDigest(TrieError.DigestSubject.Root, HashError.InvalidLength(sha256, 32L, actual))
        )
      )
    )
    val m = get(KeyMode.fixed(1))
    val t = get(
      Trie.fromEntries[H](
        m,
        List(0x01, 0x02).map(b =>
          ByteVector(b) -> T.valueOf(ValueCommitment.source(int(b)).fold(e => throw ProofFixture.Failure(e), identity))
        )
      )
    )
    val proof = get(TrieProofs.encode(get(t.prove(Nil, List(ByteVector.empty)))))
    def claim(name: String, b: Option[Built], expected: Option[Either[ProofRefusal, ProofSuccess]]) =
      Case(
        s"trie verify: $name",
        RefusalCheck.TrieVerify,
        List("mode" -> Json.obj("fixed" -> 1.asJson), "root" -> hex(t.root.bytes), "key" -> hex(ByteVector(0x01)), input(literal(proof))) ++
        b.map(x => "claim" -> builtJson(x)),
        expected
      )
    def listing(name: String, w1: Long, w2: Long, expected: Option[Either[ProofRefusal, ProofSuccess]]) =
      Case(
        s"trie prefix verify: $name",
        RefusalCheck.TriePrefixVerify,
        List(
          "mode"   -> Json.obj("fixed" -> 1.asJson),
          "root"   -> hex(t.root.bytes),
          "prefix" -> hex(ByteVector.empty),
          "entries" -> List(0x01 -> w1, 0x02 -> w2).map {
            case (k, w) => Json.obj("key" -> hex(ByteVector(k)), "value" -> builtJson(BuiltValues.ofWeight(w)))
          }.asJson,
          input(literal(proof))
        ),
        expected
      )
    // competing refusals in a listing: an entry's missing value is refused before its key is checked
    val nullEntry = Case(
      "trie prefix verify: an entry with an empty key and a null value: the null is refused first",
      RefusalCheck.TriePrefixVerify,
      List(
        "mode"    -> Json.obj("fixed" -> 1.asJson),
        "root"    -> hex(t.root.bytes),
        "prefix"  -> hex(ByteVector.empty),
        "entries" -> List(Json.obj("key" -> hex(ByteVector.empty), "value" -> builtJson(BuiltValues.of(CNull)))).asJson,
        input(literal(proof))
      ),
      refused(ProofRefusal.Trie(TrieError.Encoding(TrieError.EncodingReason.NullEntryValue)))
    )
    List(
      nullEntry,
      // a leaf the tree does not hold, at the cap: hashed and checked, so the verdict is false
      leaf("a leaf of weight exactly 2^24", BuiltValues.ofWeight(cap), holds(false)),
      leaf("a leaf of weight 2^24 + 1, refused before it is hashed", BuiltValues.ofWeight(cap + 1), merkleTooLarge),
      leaf("a leaf of saturated weight", BuiltValues.of(CNull).wrap(Pair, 70), merkleTooLarge),
      // competing refusals: the trusted head is checked before the claim
      Case(
        "merkle verify: a leaf over the cap with a 31-byte root: the head is checked first",
        RefusalCheck.MerkleVerify,
        List(
          "root"  -> hex(one.root.bytes.take(31)),
          "size"  -> 1.asJson,
          "claim" -> builtJson(BuiltValues.ofWeight(cap + 1)),
          input(literal(inclusion))
        ),
        headWidth(31L)
      ),
      // and a root past the digest's size is checked at the same stage: an SDK that measures caller bytes at a bound
      // refuses nothing there, so the head still answers before the claim
      Case(
        "merkle verify: a leaf over the cap with a 33-byte root: the head is checked first",
        RefusalCheck.MerkleVerify,
        List(
          "root"  -> hex(one.root.bytes ++ ByteVector(0x00)),
          "size"  -> 1.asJson,
          "claim" -> builtJson(BuiltValues.ofWeight(cap + 1)),
          input(literal(inclusion))
        ),
        headWidth(33L)
      ),
      // key 0x01 holds int(1): absence and a value at the cap are checked, and false
      claim("absence claimed", None, holds(false)),
      claim("a value of weight exactly 2^24", Some(BuiltValues.ofWeight(cap)), holds(false)),
      claim("a value of weight 2^24 + 1, refused before it is hashed", Some(BuiltValues.ofWeight(cap + 1)), trieTooLarge),
      // competing refusals: the caller's arguments in order, the root's width before the claim's weight
      Case(
        "trie verify: precedence: a claim over the cap with a 31-byte root: the root first",
        RefusalCheck.TrieVerify,
        List(
          "mode" -> Json.obj("fixed" -> 1.asJson),
          "root" -> hex(t.root.bytes.take(31)),
          "key"  -> hex(ByteVector(0x01)),
          input(literal(proof)),
          "claim" -> builtJson(BuiltValues.ofWeight(cap + 1))
        ),
        rootWidth(31L)
      ),
      claim("a value within the cap with a 31-byte root", None, rootWidth(31L)).copy(
        name = "trie verify: a 31-byte root, with no claim to refuse first",
        fields = List(
          "mode" -> Json.obj("fixed" -> 1.asJson),
          "root" -> hex(t.root.bytes.take(31)),
          "key"  -> hex(ByteVector(0x01)),
          input(literal(proof))
        )
      ),
      // a root past the digest's size is read at the same stage as a short one: it still answers before the claim
      Case(
        "trie verify: precedence: a claim over the cap with a 33-byte root: the root first",
        RefusalCheck.TrieVerify,
        List(
          "mode" -> Json.obj("fixed" -> 1.asJson),
          "root" -> hex(t.root.bytes ++ ByteVector(0x00)),
          "key"  -> hex(ByteVector(0x01)),
          input(literal(proof)),
          "claim" -> builtJson(BuiltValues.ofWeight(cap + 1))
        ),
        rootWidth(33L)
      ),
      claim("a value within the cap with a 33-byte root", None, rootWidth(33L)).copy(
        name = "trie verify: a 33-byte root, with no claim to refuse first",
        fields = List(
          "mode" -> Json.obj("fixed" -> 1.asJson),
          "root" -> hex(t.root.bytes ++ ByteVector(0x00)),
          "key"  -> hex(ByteVector(0x01)),
          input(literal(proof))
        )
      ),
      // the root before the key, and the key before the claim's weight
      Case(
        "trie verify: precedence: a two-byte key in a fixed(1) trie, with a 31-byte root: the root first",
        RefusalCheck.TrieVerify,
        List(
          "mode" -> Json.obj("fixed" -> 1.asJson),
          "root" -> hex(t.root.bytes.take(31)),
          "key"  -> hex(ByteVector(0x01, 0x00)),
          input(literal(proof))
        ),
        rootWidth(31L)
      ),
      Case(
        "trie verify: precedence: a two-byte key in a fixed(1) trie, and a claim over the cap: the key first",
        RefusalCheck.TrieVerify,
        List(
          "mode" -> Json.obj("fixed" -> 1.asJson),
          "root" -> hex(t.root.bytes),
          "key"  -> hex(ByteVector(0x01, 0x00)),
          input(literal(proof)),
          "claim" -> builtJson(BuiltValues.ofWeight(cap + 1))
        ),
        refused(ProofRefusal.Trie(TrieError.InvalidKey(TrieError.KeyReason.FixedLength(1, 2L))))
      ),
      // the root's width before a proof that does not decode
      Case(
        "trie verify: precedence: a saturated weight, against a 31-byte root: the root first",
        RefusalCheck.TrieVerify,
        List(
          "mode" -> Json.obj("fixed" -> 1.asJson),
          "root" -> hex(t.root.bytes.take(31)),
          "key"  -> hex(ByteVector(0x01)),
          input(BuiltValues.of(CNull).wrap(Pair, 70))
        ),
        rootWidth(31L)
      ),
      listing("two values of 2^23, together 2^24", cap / 2, cap / 2, holds(false)),
      listing("values of 2^23 and 2^23 + 1, each under the cap, together over it", cap / 2, cap / 2 + 1, trieTooLarge),
      listing("values of 2^23 and 2^23 + 1, against a 31-byte root", cap / 2, cap / 2 + 1, rootWidth(31L)).copy(
        name = "trie prefix verify: precedence: values together over the cap, against a 31-byte root: the root first",
        fields = List(
          "mode"   -> Json.obj("fixed" -> 1.asJson),
          "root"   -> hex(t.root.bytes.take(31)),
          "prefix" -> hex(ByteVector.empty),
          "entries" -> List(0x01 -> cap / 2, 0x02 -> (cap / 2 + 1)).map {
            case (k, w) => Json.obj("key" -> hex(ByteVector(k)), "value" -> builtJson(BuiltValues.ofWeight(w)))
          }.asJson,
          input(literal(proof))
        )
      ),
      Case(
        "trie prefix verify: precedence: an entry with a null value, against a 33-byte root: the root first",
        RefusalCheck.TriePrefixVerify,
        List(
          "mode"    -> Json.obj("fixed" -> 1.asJson),
          "root"    -> hex(t.root.bytes ++ ByteVector(0x00)),
          "prefix"  -> hex(ByteVector.empty),
          "entries" -> List(Json.obj("key" -> hex(ByteVector(0x01)), "value" -> builtJson(BuiltValues.of(CNull)))).asJson,
          input(literal(proof))
        ),
        rootWidth(33L)
      )
    )
  }

  /**
   * Trusted tree heads (conformance.md, "Decoding order"): `merkle_verify`'s head, and `merkle_consistency_verify`'s two,
   * each checked whole (its root's width, then its size in the tree-index range, 0 to 2^63 - 1) and in argument order,
   * before the claim and before the proof is decoded. A size outside the range is `HeadSize`, by its sign and the bit
   * length of its magnitude (conformance.md §8).
   */
  private def headCases: List[Case] = {
    implicit val M: MerkleHashing[H] = MerkleHashing.tagged[H]
    val cap = ProofInput.MaxProofWeight
    val leaves = List(int(1), text("b"), CBytes(ByteVector(0x61, 0x61))).map(v =>
      M.leafOf(ValueCommitment.source(v).fold(e => throw ProofFixture.Failure(e), identity))
    )
    val tree = MerkleTree.fromLeafHashes[H](leaves)
    val one = MerkleTree.fromLeafHashes[H](leaves.take(1))
    val two = MerkleTree.fromLeafHashes[H](leaves.take(2))
    val c1 = get(MerkleCodec.encodeConsistency(get(tree.consistencyProof(1L))))
    val inclusion = get(MerkleCodec.encodeInclusion(get(one.inclusionProof(0L))))
    val saturated = BuiltValues.of(CNull).wrap(Pair, 70)
    val twoTo63 = BigInt(1) << 63
    val (o, n) = (one.root.bytes, tree.root.bytes)
    def merkleRefused(e: MerkleError) = refused(ProofRefusal.Merkle(e))
    def headSize(head: MerkleHead, negative: Boolean, bits: Long) =
      merkleRefused(MerkleError.Encoding(MerkleError.EncodingReason.HeadSize(head, negative, bits)))
    def digestWidth(subject: MerkleError.DigestSubject, actual: Long) =
      merkleRefused(MerkleError.Encoding(MerkleError.EncodingReason.InvalidDigest(subject, HashError.InvalidLength(sha256, 32L, actual))))
    def leaf(name: String, size: BigInt, b: Built, expected: Option[Either[ProofRefusal, ProofSuccess]]) =
      Case(
        s"merkle verify: $name",
        RefusalCheck.MerkleVerify,
        List("root" -> hex(o), "size" -> size.asJson, "claim" -> builtJson(b), input(literal(inclusion))),
        expected
      )
    def consistency(
      name:     String,
      oldRoot:  ByteVector,
      oldSize:  BigInt,
      root:     ByteVector,
      size:     BigInt,
      b:        Built,
      expected: Option[Either[ProofRefusal, ProofSuccess]]
    ) =
      Case(
        s"merkle consistency verify: $name",
        RefusalCheck.MerkleConsistencyVerify,
        List("oldRoot" -> hex(oldRoot), "oldSize" -> oldSize.asJson, "root" -> hex(root), "size" -> size.asJson, input(b)),
        expected
      )
    List(
      leaf(
        "precedence: a head size of -1, and a leaf over the cap: the head first",
        -1,
        BuiltValues.ofWeight(cap + 1),
        headSize(MerkleHead.Head, true, 1L)
      ),
      leaf("a head size of 2^63", twoTo63, literal(int(1)), headSize(MerkleHead.Head, false, 64L)),
      leaf("a head size of -2^63", -twoTo63, literal(int(1)), headSize(MerkleHead.Head, true, 64L)),
      // the largest size in the range is a size: the proof's own (1) differs, so the verdict is false
      leaf("a head size of 2^63 - 1, not the proof's", twoTo63 - 1, literal(int(1)), holds(false)),
      consistency("1 to 3", o, 1, n, 3, literal(c1), holds(true)),
      consistency("heads of sizes 2 and 3, against a proof from 1: false", two.root.bytes, 2, n, 3, literal(c1), holds(false)),
      consistency("against another new root: false", o, 1, two.root.bytes, 3, literal(c1), holds(false)),
      consistency(
        "a saturated weight",
        o,
        1,
        n,
        3,
        saturated,
        merkleRefused(MerkleError.Encoding(MerkleError.EncodingReason.ProofWeight(cap)))
      ),
      consistency("a new size of -2^64", o, 1, n, -twoTo63 * 2, literal(c1), headSize(MerkleHead.NewHead, true, 65L)),
      consistency("an old size of -2^63", o, -twoTo63, n, 3, literal(c1), headSize(MerkleHead.OldHead, true, 64L)),
      consistency(
        "precedence: an old size of 2^63, and a saturated weight: the head first",
        o,
        twoTo63,
        n,
        3,
        saturated,
        headSize(MerkleHead.OldHead, false, 64L)
      ),
      // each head is checked whole before the next: the old head's size before the new head's root
      consistency(
        "precedence: an old size of 2^63, and a 33-byte new root: the old head first",
        o,
        twoTo63,
        n ++ ByteVector(0x00),
        3,
        literal(c1),
        headSize(MerkleHead.OldHead, false, 64L)
      ),
      consistency(
        "precedence: a 31-byte old root, and an old size of -1: the root first",
        o.take(31),
        -1,
        n,
        3,
        literal(c1),
        digestWidth(MerkleError.DigestSubject.OldRoot, 31L)
      ),
      consistency(
        "precedence: a new size of -1, and a saturated weight: the head first",
        o,
        1,
        n,
        -1,
        saturated,
        headSize(MerkleHead.NewHead, true, 1L)
      ),
      consistency(
        "precedence: a 31-byte new root, and a saturated weight: the root first",
        o,
        1,
        n.take(31),
        3,
        saturated,
        digestWidth(MerkleError.DigestSubject.NewRoot, 31L)
      ),
      // the proof is decoded whole before its sizes are compared with the heads': sizes 3 to 1 are malformed
      consistency(
        "precedence: a proof from 3 to 1, against heads of 3 and 1: the proof first",
        n,
        3,
        o,
        1,
        literal(obj("old" -> int(3), "new" -> int(1), "path" -> arr())),
        merkleRefused(MerkleError.InvalidSizes(3L, 1L))
      )
    )
  }

  /**
   * `trie_range_verify` over a fixed(1) trie of keys 0x01 and 0x02 (conformance.md, "Decoding order"): the root's width,
   * then each entry in order (its null value, then its key), then the values' weight together, then the proof; the
   * bounds are bytes, and nothing refuses them (trie.md §4: they need not be keys).
   */
  private def rangeVerifyCases: List[Case] = {
    val T: TrieHashing[H] = TrieHashing[H]
    val cap = ProofInput.MaxProofWeight
    val m = get(KeyMode.fixed(1))
    def valueHash(v: CanonicalValue) = T.valueOf(ValueCommitment.source(v).fold(e => throw ProofFixture.Failure(e), identity))
    val t = get(Trie.fromEntries[H](m, List(0x01, 0x02).map(b => ByteVector(b) -> valueHash(int(b)))))
    val other = get(Trie.fromEntries[H](m, List(ByteVector(0x01) -> valueHash(int(1)))))
    val all = literal(get(TrieProofs.encode(get(t.prove(Nil, List(ByteVector.empty))))))
    val ofKey = literal(get(TrieProofs.encode(get(t.prove(List(ByteVector(0x01)))))))
    val saturated = BuiltValues.of(CNull).wrap(Pair, 70)
    val (k1, k2, long) = (ByteVector(0x01), ByteVector(0x02), ByteVector(0x01, 0x00))
    def entry(k: ByteVector, b: Built) = Json.obj("key" -> hex(k), "value" -> builtJson(b))
    val (e1, e2) = (entry(k1, literal(int(1))), entry(k2, literal(int(2))))
    val heavy = List(entry(k1, BuiltValues.ofWeight(cap / 2)), entry(k2, BuiltValues.ofWeight(cap / 2 + 1)))
    val r = t.root.bytes
    def range(
      name:     String,
      root:     ByteVector,
      from:     ByteVector,
      until:    Option[ByteVector],
      es:       List[Json],
      proof:    Built,
      expected: Option[Either[ProofRefusal, ProofSuccess]]
    ) =
      Case(
        s"trie range verify: $name",
        RefusalCheck.TrieRangeVerify,
        List("mode" -> Json.obj("fixed" -> 1.asJson), "root" -> hex(root), "from" -> hex(from)) ++ until.map(u => "until" -> hex(u)) ++
        List("entries" -> es.asJson, input(proof)),
        expected
      )
    def trieRefused(e: TrieError) = refused(ProofRefusal.Trie(e))
    val tooLarge = trieRefused(TrieError.TooLarge(cap))
    val nullValue = trieRefused(TrieError.Encoding(TrieError.EncodingReason.NullEntryValue))
    val longKey = trieRefused(TrieError.InvalidKey(TrieError.KeyReason.FixedLength(1, 2L)))
    def rootWidth(actual: Long) = trieRefused(
      TrieError.Encoding(TrieError.EncodingReason.InvalidDigest(TrieError.DigestSubject.Root, HashError.InvalidLength(sha256, 32L, actual)))
    )
    List(
      range("[0x01, 0x02) lists key 0x01", r, k1, Some(k2), List(e1), all, holds(true)),
      range("[0x01, unbounded) lists both keys", r, k1, None, List(e1, e2), all, holds(true)),
      range("[0x01, 0x02) claimed empty: false", r, k1, Some(k2), Nil, all, holds(false)),
      range("against another root: false", other.root.bytes, k1, Some(k2), List(e1), all, holds(false)),
      range("[0x02, 0x01), an empty range, listed by no entries", r, k2, Some(k1), Nil, all, holds(true)),
      // a bound need not be a key: key 0x01, a proper prefix of 0x0100, sorts before it
      range("[0x0100, unbounded), a bound longer than a key: key 0x01 sorts before it", r, long, None, List(e2), all, holds(true)),
      range(
        "[0x00, unbounded), against a proof of key 0x01 whose sibling is a stub",
        r,
        ByteVector(0x00),
        None,
        List(e1, e2),
        ofKey,
        trieRefused(TrieError.NotCovered(TrieError.Query.Range))
      ),
      range(
        "two values of 2^23, together 2^24",
        r,
        k1,
        None,
        List(entry(k1, BuiltValues.ofWeight(cap / 2)), entry(k2, BuiltValues.ofWeight(cap / 2))),
        all,
        holds(false)
      ),
      range("values of 2^23 and 2^23 + 1, each under the cap, together over it", r, k1, None, heavy, all, tooLarge),
      // the claims before the proof
      range("precedence: values together over the cap, and a saturated weight: the claims first", r, k1, None, heavy, saturated, tooLarge),
      range(
        "precedence: an entry with a null value, and a saturated weight: the entry first",
        r,
        k1,
        None,
        List(entry(k1, literal(CNull))),
        saturated,
        nullValue
      ),
      // each entry, in order, before the values' weight together
      range(
        "precedence: a two-byte key in a fixed(1) trie, and values together over the cap: the key first",
        r,
        k1,
        None,
        List(entry(long, BuiltValues.ofWeight(cap / 2)), entry(k2, BuiltValues.ofWeight(cap / 2 + 1))),
        all,
        longKey
      ),
      range(
        "precedence: an entry with a null value and a two-byte key: the null first",
        r,
        k1,
        None,
        List(entry(long, literal(CNull))),
        all,
        nullValue
      ),
      range(
        "precedence: a first entry's two-byte key, and a second entry's null value: in order",
        r,
        k1,
        None,
        List(entry(long, literal(int(1))), entry(k2, literal(CNull))),
        all,
        longKey
      ),
      // the root before the entries
      range(
        "precedence: values together over the cap, against a 31-byte root: the root first",
        r.take(31),
        k1,
        None,
        heavy,
        all,
        rootWidth(31L)
      ),
      range(
        "precedence: an entry with a null value, against a 33-byte root: the root first",
        r ++ ByteVector(0x00),
        k1,
        None,
        List(entry(k1, literal(CNull))),
        all,
        rootWidth(33L)
      ),
      range(
        "a saturated weight",
        r,
        k1,
        None,
        List(e1, e2),
        saturated,
        trieRefused(TrieError.Encoding(TrieError.EncodingReason.ProofWeight(cap)))
      )
    )
  }

  /**
   * The per-commit delta bound (versioned-trie.md §4): fifteen values of 2^20 bytes and a pad, so that the delta the
   * commit would serve weighs exactly `ProofInput.MaxProofWeight` (accepted) or one more (`TooLarge`, before anything is
   * written). Each value passes `checkValue`: `BuiltValues.ofWeight` encodes in exactly its weight.
   */
  private def commitCases: List[Case] = {
    val cap = ProofInput.MaxProofWeight
    val full = BuiltValues.ofWeight(VersionedTrie.MaxValueBytes)
    val keys = (1 to 15).map(i => s"wide/$i").toList
    val root = TrieHashing[H].empty
    def deltaWeight(pad: CanonicalValue): Long = {
      val upserts = keys.map(k => key(k) -> get(BuiltValues.build(full))) :+ (key("pad") -> pad)
      get(VersionedTrieWire.encodeDelta(Delta[Long, H](None, VersionedTrie.Head(1L, root, root), upserts, Nil))).weight
    }
    val around = deltaWeight(False) - 1
    def batch(target: Long) = {
      val pad = BuiltValues.ofWeight(target - around)
      // weights add, so the pad sets the delta's weight; within the cap the encoder confirms it
      require(target > cap || deltaWeight(get(BuiltValues.build(pad))) == target, s"a delta of weight $target")
      "batch" -> (keys.map(k => Json.obj("stateKey" -> k.asJson, "value" -> builtJson(full))) :+
      Json.obj("stateKey" -> "pad".asJson, "value" -> builtJson(pad))).asJson
    }
    List(
      Case("commit: a batch whose delta weighs exactly 2^24", RefusalCheck.VtCommit, List(batch(cap))),
      Case(
        "commit: a batch whose delta would weigh 2^24 + 1, refused before anything is written",
        RefusalCheck.VtCommit,
        List(batch(cap + 1))
      )
    )
  }

  def cases: IO[List[Case]] =
    store.map(s =>
      valueCases ++ chunkCases ++ deltaCases ++ storeCases(s) ++ merkleCases ++ trieCases ++ poseidonCases ++ claimCases ++ headCases ++
      rangeVerifyCases ++ commitCases
    )

  /**
   * `vt-commit`: the batch committed at version 1 into an empty store, the reference for the per-commit delta bound
   * (versioned-trie.md §4); every other check is [[run]].
   */
  def runIO(c: ACursor): IO[Either[ReadError, Outcome]] =
    checkOf(c).flatTraverse {
      case RefusalCheck.VtCommit =>
        c.downField("batch")
          .as[List[Json]]
          .leftMap(ReadError.Json(_))
          .flatMap(_.traverse { u =>
            (
              field[String](u.hcursor, "stateKey").flatMap(StateKey.parse(_).leftMap(ReadError.Key(_))),
              built(u.hcursor.downField("value"))
            ).tupled
          })
          .traverse { upserts =>
            val batch = upserts.foldLeft(Batch.empty[StateKey, CanonicalValue]) { case (b, (k, v)) => b ++ Batch.put(k, v) }
            attempt(implicit h => fresh.flatMap(_._2.commit(None, 1L, batch))).map(outcome(_)(versioned))
          }
      case _ => IO.pure(run(c))
    }

  /** A proof case whose reference result is not exactly the one it holds. */
  final case class Mismatch[E, A](name: String, expected: Option[Either[E, A]], actual: Either[ReadError, Either[E, A]])
      extends RuntimeException(s"$name: expected $expected, got $actual")

  /** The checks whose accepted call answers a verdict (`trie-lookup`'s answer is the lookup, not one). */
  val BooleanChecks: Set[RefusalCheck] = Set(
    RefusalCheck.MerkleVerify,
    RefusalCheck.MerkleConsistencyVerify,
    RefusalCheck.TrieVerify,
    RefusalCheck.TriePrefixVerify,
    RefusalCheck.TrieRangeVerify
  )

  /** A Boolean check's verdict on an accepted case (the row's "holds"): the native result the case holds. */
  def verdictOf(c: Case): Option[Boolean] =
    c.expected.filter(_ => BooleanChecks(c.check)).collect { case Right(ProofSuccess.Holds(verdict)) => verdict }

  /** A proof, `vt-proof` or `vt-state` case's reference result, which must be exactly the one it holds. */
  private def checked(c: Case): Either[Mismatch[?, ?], Unit] =
    ProofCheck.of(c.check).traverse_ { p =>
      val actual = proofResult(p, c.json.hcursor)
      Either.cond(c.expected.map(Right(_)) == Some(actual), (), Mismatch(c.name, c.expected, actual))
    } >> VersionedCheck.of(c.check).traverse_ { v =>
      val actual = versionedResult(v, c.json.hcursor)
      Either.cond(c.versioned.map(Right(_)) == Some(actual), (), Mismatch(c.name, c.versioned, actual))
    }

  def build: IO[Json] =
    cases
      .flatMap(_.traverse { c =>
        IO.fromEither(checked(c)) >> runIO(c.json.hcursor).flatMap(
          _.flatMap(outcomeJson)
            .map(o => c.json.deepMerge(Json.fromFields(verdictOf(c).map("holds" -> _.asJson).toList :+ ("outcome" -> o))))
            .leftMap(Failure(c.name, _))
            .liftTo[IO]
        )
      })
      .map { cs =>
        Json.obj("spec" -> "docs/specs/conformance.md".asJson, "version" -> 3.asJson, "hash" -> "SHA-256".asJson, "cases" -> cs.asJson)
      }

  def render: IO[String] = build.map(_.spaces2 + "\n")
}

object RefusalVectorGen extends IOApp {
  def run(args: List[String]): IO[ExitCode] =
    RefusalVectors.render.flatMap(r => IO.blocking(Files.write(RefusalVectors.path, r.getBytes(UTF_8)))).as(ExitCode.Success)
}

object RefusalVectorsSuite extends SimpleIOSuite {

  test("committed refusal vectors match the reference implementation") {
    (IO.blocking(new String(Files.readAllBytes(RefusalVectors.path), UTF_8)), RefusalVectors.render).mapN { (committed, rendered) =>
      expect(
        committed == rendered,
        s"${RefusalVectors.path} is stale; regenerate with: tools/sbt \"accumulators/Test/runMain xyz.kd5ujc.accumulators.RefusalVectorGen\""
      )
    }
  }

  test("every proof, vt-proof and vt-state case of the committed corpus gives exactly the native result its generator holds") {
    val proofCases = List(
      "merkle inclusion: leaf 0 of 3",
      "merkle inclusion: against another root",
      "merkle inclusion: a path one digest short",
      "merkle inclusion: precedence: a path one digest short, against another root: the path first",
      "merkle inclusion: precedence: an index not below the size, and a 31-byte path digest: the path first",
      "merkle inclusion: precedence: a path one digest short, against a 31-byte root: the root first",
      "merkle inclusion: precedence: an index not below the size, and a 31-byte leaf hash: the leaf hash first",
      "merkle inclusion: precedence: a proof over the weight cap, against a 33-byte root: the root first",
      "merkle inclusion: a path of 508400 digests, over the weight cap",
      "merkle consistency: 1 to 3",
      "merkle consistency: a saturated weight",
      "merkle consistency: precedence: a 31-byte old root, and sizes 3 to 1: the old root first",
      "merkle consistency: precedence: a 31-byte old root, and a 33-byte new root: the old root first",
      "merkle consistency: precedence: a 33-byte new root, and a saturated weight: the root first",
      "trie: key 0x01",
      "trie: against another root",
      "trie: key 0x02, behind a stub",
      "trie: a two-byte key in a fixed(1) trie",
      "trie: a saturated weight",
      "trie: precedence: a proof invalid for the mode, against another root: the structure first",
      "trie: precedence: a proof invalid for the mode, against a 31-byte root: the root first",
      "trie: precedence: a saturated weight, against a 33-byte root: the root first",
      "poseidon: position 3 of depth 2",
      "poseidon: position 4 of depth 2",
      "poseidon: position 1 of depth 0",
      "poseidon: precedence: a sibling not below r, and position 4 of depth 2: the siblings first",
      "poseidon: a saturated weight",
      "trie prefix verify: an entry with an empty key and a null value: the null is refused first",
      "merkle verify: a leaf of weight exactly 2^24",
      "merkle verify: a leaf of weight 2^24 + 1, refused before it is hashed",
      "merkle verify: a leaf of saturated weight",
      "merkle verify: a leaf over the cap with a 31-byte root: the head is checked first",
      "merkle verify: a leaf over the cap with a 33-byte root: the head is checked first",
      "trie verify: absence claimed",
      "trie verify: a value of weight exactly 2^24",
      "trie verify: a value of weight 2^24 + 1, refused before it is hashed",
      "trie verify: precedence: a claim over the cap with a 31-byte root: the root first",
      "trie verify: a 31-byte root, with no claim to refuse first",
      "trie verify: precedence: a claim over the cap with a 33-byte root: the root first",
      "trie verify: a 33-byte root, with no claim to refuse first",
      "trie verify: precedence: a two-byte key in a fixed(1) trie, with a 31-byte root: the root first",
      "trie verify: precedence: a two-byte key in a fixed(1) trie, and a claim over the cap: the key first",
      "trie verify: precedence: a saturated weight, against a 31-byte root: the root first",
      "trie prefix verify: two values of 2^23, together 2^24",
      "trie prefix verify: values of 2^23 and 2^23 + 1, each under the cap, together over it",
      "trie prefix verify: precedence: values together over the cap, against a 31-byte root: the root first",
      "trie prefix verify: precedence: an entry with a null value, against a 33-byte root: the root first",
      "merkle verify: precedence: a head size of -1, and a leaf over the cap: the head first",
      "merkle verify: a head size of 2^63",
      "merkle verify: a head size of -2^63",
      "merkle verify: a head size of 2^63 - 1, not the proof's",
      "merkle consistency verify: 1 to 3",
      "merkle consistency verify: heads of sizes 2 and 3, against a proof from 1: false",
      "merkle consistency verify: against another new root: false",
      "merkle consistency verify: a saturated weight",
      "merkle consistency verify: a new size of -2^64",
      "merkle consistency verify: an old size of -2^63",
      "merkle consistency verify: precedence: an old size of 2^63, and a saturated weight: the head first",
      "merkle consistency verify: precedence: an old size of 2^63, and a 33-byte new root: the old head first",
      "merkle consistency verify: precedence: a 31-byte old root, and an old size of -1: the root first",
      "merkle consistency verify: precedence: a new size of -1, and a saturated weight: the head first",
      "merkle consistency verify: precedence: a 31-byte new root, and a saturated weight: the root first",
      "merkle consistency verify: precedence: a proof from 3 to 1, against heads of 3 and 1: the proof first",
      "trie range verify: [0x01, 0x02) lists key 0x01",
      "trie range verify: [0x01, unbounded) lists both keys",
      "trie range verify: [0x01, 0x02) claimed empty: false",
      "trie range verify: against another root: false",
      "trie range verify: [0x02, 0x01), an empty range, listed by no entries",
      "trie range verify: [0x0100, unbounded), a bound longer than a key: key 0x01 sorts before it",
      "trie range verify: [0x00, unbounded), against a proof of key 0x01 whose sibling is a stub",
      "trie range verify: two values of 2^23, together 2^24",
      "trie range verify: values of 2^23 and 2^23 + 1, each under the cap, together over it",
      "trie range verify: precedence: values together over the cap, and a saturated weight: the claims first",
      "trie range verify: precedence: an entry with a null value, and a saturated weight: the entry first",
      "trie range verify: precedence: a two-byte key in a fixed(1) trie, and values together over the cap: the key first",
      "trie range verify: precedence: an entry with a null value and a two-byte key: the null first",
      "trie range verify: precedence: a first entry's two-byte key, and a second entry's null value: in order",
      "trie range verify: precedence: values together over the cap, against a 31-byte root: the root first",
      "trie range verify: precedence: an entry with a null value, against a 33-byte root: the root first",
      "trie range verify: a saturated weight"
    )
    // the committed rows, each by its name, read with typed refusals: a row that does not read stops the test with its cause
    val rows: IO[List[(String, Json)]] =
      IO.blocking(new String(Files.readAllBytes(RefusalVectors.path), UTF_8)).flatMap { text =>
        io.circe.parser
          .parse(text)
          .flatMap(_.hcursor.downField("cases").as[List[Json]])
          .flatMap(_.traverse(j => j.hcursor.get[String]("name").map(_ -> j)))
          .leftMap(e => RefusalVectors.Failure(RefusalVectors.path.toString, RefusalVectors.ReadError.Json(e)))
          .liftTo[IO]
      }
    // the corpus replayed against what each generated case holds, looked up by name only once the names are known
    // to be the generated ones, once each
    def replay(committed: Map[String, Json], generated: List[RefusalVectors.Case]): Expectations = {
      val proofs = generated.filter(c => RefusalVectors.ProofCheck.of(c.check).isDefined)
      expect.same(proofCases, proofs.map(_.name)) |+| proofs.foldMap { c =>
        val replayed = committed.get(c.name).map(j => RefusalVectors.ProofCheck.of(c.check).map(RefusalVectors.proofResult(_, j.hcursor)))
        expect(c.expected.isDefined, s"${c.name} holds its native result")
          .and(expect.same(Some(c.expected.map(Right(_))), replayed))
      }
      |+| {
        val versionedCases = List(
          "proof precedence: head version 2^63, and a trailing top record: the head first",
          "proof precedence: a trailing top record, and an at version 2^63: the top first",
          "proof precedence: an at version 2^63, and a trailing history record: at first",
          "proof precedence: head version 2^63, and a 31-byte state root in the head: v first",
          "proof precedence: head version 2^63, and a top that is not an array: the shape first",
          "proof: a top trie with a trailing record",
          "proof: an at version no version key decodes (2^63)",
          "proof: a saturated weight, refused before decoding",
          "state: a/1 at the head",
          "state: against another root",
          "state: precedence: an at version 2^63, against a 31-byte root: the root first",
          "state: a/2, behind a stub of a proof of a/1"
        )
        val pinned = generated.filter(c => RefusalVectors.VersionedCheck.of(c.check).isDefined)
        expect.same(versionedCases, pinned.map(_.name)) |+| pinned.foldMap { c =>
          val replayed =
            committed.get(c.name).map(j => RefusalVectors.VersionedCheck.of(c.check).map(RefusalVectors.versionedResult(_, j.hcursor)))
          expect(c.versioned.isDefined, s"${c.name} holds its native result")
            .and(expect.same(Some(c.versioned.map(Right(_))), replayed))
        }
      }
    }
    (rows, RefusalVectors.cases).mapN { (named, generated) =>
      val names = generated.map(_.name)
      // every committed row is a generated one, once and in order, and no name repeats; only then is a row looked up by
      // its name, so a repeated name cannot replace a row before it is replayed
      val gate = expect.same(names, named.map(_._1)).and(expect.same(names.distinct, names))
      if (names != named.map(_._1) || names.distinct != names) gate
      else gate |+| replay(named.toMap, generated)
    }
  }

  test("each accepted case of a Boolean check records its verdict, exactly as the reference gives it, and no other case does") {
    RefusalVectors.cases.map { generated =>
      val accepted = generated.filter(c => RefusalVectors.BooleanChecks(c.check) && c.expected.exists(_.isRight))
      expect.same(15, accepted.size) |+|
      expect.same(
        List(
          "merkle verify: a leaf of weight exactly 2^24"                                                -> false,
          "trie verify: absence claimed"                                                                -> false,
          "trie verify: a value of weight exactly 2^24"                                                 -> false,
          "trie prefix verify: two values of 2^23, together 2^24"                                       -> false,
          "merkle verify: a head size of 2^63 - 1, not the proof's"                                     -> false,
          "merkle consistency verify: 1 to 3"                                                           -> true,
          "merkle consistency verify: heads of sizes 2 and 3, against a proof from 1: false"            -> false,
          "merkle consistency verify: against another new root: false"                                  -> false,
          "trie range verify: [0x01, 0x02) lists key 0x01"                                              -> true,
          "trie range verify: [0x01, unbounded) lists both keys"                                        -> true,
          "trie range verify: [0x01, 0x02) claimed empty: false"                                        -> false,
          "trie range verify: against another root: false"                                              -> false,
          "trie range verify: [0x02, 0x01), an empty range, listed by no entries"                       -> true,
          "trie range verify: [0x0100, unbounded), a bound longer than a key: key 0x01 sorts before it" -> true,
          "trie range verify: two values of 2^23, together 2^24"                                        -> false
        ),
        accepted.flatMap(c => RefusalVectors.verdictOf(c).map(c.name -> _))
      ) |+|
      expect.same(Nil, generated.filterNot(accepted.contains).flatMap(c => RefusalVectors.verdictOf(c).map(c.name -> _)))
    }
  }

}
