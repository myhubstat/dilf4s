package xyz.kd5ujc.jlvm.difffuzz

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Paths}

import cats.effect.IO
import cats.syntax.all._

import xyz.kd5ujc.jlvm.{EthKeys, JlvmVectors, Op}
import xyz.kd5ujc.models.sigma_vectors.SigmaType
import xyz.kd5ujc.test.{absent, fixtureAt, unexpected}

import io.circe.{ACursor, Json}
import scodec.bits.ByteVector

/**
 * A cryptographic operation's arguments from a vector row, each as surface JSON (byte strings as `0x` text, maps as
 * maps): what the crypto generator places and mutates, so true, false and refusal paths are all reached.
 */
final case class CryptoSeed(op: Op, args: Vector[Sj], from: String)

/**
 * What the generator draws on: every `jlvm_v3.json` input case (to mutate), split into the light ones and the heavy
 * ones (built bindings, a raised gas limit, or long text), which are drawn rarely; and the cryptographic arguments of
 * the vector rows (`signing_v3.json`, `sigma_v1.json`, `zk_v2.json`, `vrf_v2.json`, and the JLVM cases' own).
 */
final case class Corpus(light: Vector[FuzzCase], heavy: Vector[FuzzCase], crypto: Map[Op, Vector[CryptoSeed]]) {
  def all: Vector[FuzzCase] = light ++ heavy
}

object Corpus {

  private def vector(file: String): IO[Json] =
    IO.blocking(new String(Files.readAllBytes(Paths.get("shared", "vectors", file)), UTF_8)).flatMap(io.circe.parser.parse(_).liftTo[IO])

  /** A text field every row of its section has (each vector schema requires it): a row without it is a broken fixture. */
  private def str(c: ACursor, field: String): String = c.downField(field).as[String].fixtureAt(field)

  /** A signing scheme of `signing_v3.json`, by its wire name, and the JLVM operation that verifies it, if one does. */
  private enum Scheme(val wire: String, val op: Option[Op]) {
    case Ed25519 extends Scheme("Ed25519", Some(Op.Ed25519Verify))
    case Ed25519Strict extends Scheme("Ed25519-strict", Some(Op.Ed25519VerifyStrict))
    case Ed25519Libsodium extends Scheme("Ed25519-libsodium", None)
    case P256 extends Scheme("P-256-ECDSA", None)
    case Secp256k1 extends Scheme("secp256k1-ECDSA", Some(Op.Secp256k1Verify))
    case Bip340 extends Scheme("BIP-340", Some(Op.Bip340Verify))
    case TaggedSchnorr extends Scheme("secp256k1-tagged-Schnorr", None)
    case Ristretto255 extends Scheme("ristretto255-Schnorr", None)
    case BlsPop extends Scheme("BLS12-381-PoP", Some(Op.BlsVerify))
  }

  private def scheme(c: ACursor): Scheme = {
    val wire = str(c, "scheme")
    Scheme.values.find(_.wire == wire).getOrElse(unexpected(wire, "a signing scheme of signing_v3.json"))
  }

  /** A VRF suite of `vrf_v2.json`, by its wire name: the JLVM's `ecvrf_verify` is TAI's. */
  private enum Suite(val wire: String) {
    case Tai extends Suite("ECVRF-EDWARDS25519-SHA512-TAI")
    case Ell2 extends Suite("ECVRF-EDWARDS25519-SHA512-ELL2")
    case Draft03 extends Suite("ECVRF-ED25519-SHA512-Elligator2 (draft-03)")
  }

  private def suite(c: ACursor): Suite = {
    val wire = str(c, "suite")
    Suite.values.find(_.wire == wire).getOrElse(unexpected(wire, "a VRF suite of vrf_v2.json"))
  }

  private def bytes(hex: String): Sj = Sj.Str("0x" + hex.stripPrefix("0x").toLowerCase(java.util.Locale.ROOT))

  /** A section every vector file of its kind has: an array, or the file is a broken fixture. */
  private def rows(j: Json, field: String): Vector[ACursor] =
    j.hcursor.downField(field).as[Vector[Json]].fixtureAt(field).map(_.hcursor)

  /**
   * A vector case as the generator's case: the program and the data as the row gives them (text, or `programCbor` and
   * `dataCbor`), and the bindings in the order they are read, code-point order of their names.
   */
  private def fuzzCase(i: JlvmVectors.Input): FuzzCase =
    FuzzCase(
      i.name,
      i.programCbor.fold[FuzzCase.Source](FuzzCase.Source.Surface(i.program))(h => FuzzCase.Source.Form(hexBytes(i.name, h))),
      i.data,
      JlvmVectors.bindingOrder(i.env),
      i.built.getOrElse(Map.empty).toVector.sortBy(_._1),
      i.gasLimit,
      i.dataCbor.map(hexBytes(i.name, _))
    )

  /** A row's hex: hex that does not read is a broken vector file. */
  private def hexBytes(name: String, hex: String): ByteVector = WireError.bytes(hex).fixtureAt(s"$name: hex")

  /** The vector cases, as the generator's cases. */
  val cases: IO[Vector[FuzzCase]] = JlvmVectors.inputs.map(_.cases.toVector.map(fuzzCase))

  private def heavy(c: FuzzCase): Boolean =
    c.built.nonEmpty || c.gasLimit.exists(_ > (1L << 24)) || (c.source match {
      case FuzzCase.Source.Surface(t) => t.length > 20000
      case FuzzCase.Source.Form(b)    => b.size > 20000
    }) || c.data.length > 200000 || c.dataCbor.exists(_.size > 200000) || c.env.exists(_._2.length > 200000)

  /**
   * A case whose root calls a cryptographic operation, its arguments read from the data or written inline. A row of the
   * operation sweep (its `sweep` field) probes argument counts and kinds and holds no cryptographic input, so it gives
   * none.
   */
  private def fromCase(i: JlvmVectors.Input): Option[CryptoSeed] =
    i.sweep.fold(fromRoot(fuzzCase(i)))(_ => None)

  private def fromRoot(c: FuzzCase): Option[CryptoSeed] =
    (c.source match {
      // a program or data text that is not JSON (a parse-refusal case) has no root to read
      case FuzzCase.Source.Surface(t) => Sj.readJson(t)
      case FuzzCase.Source.Form(_)    => None
    }).zip(Sj.readJson(c.data)).flatMap {
      case (program, data) =>
        program.asObject.filter(_.size == 1).flatMap(_.toList.headOption).flatMap {
          case (name, args) =>
            Op.fromWire(name).filter(crypto.contains).flatMap { op =>
              args.asArray
                .flatMap(
                  _.traverse(a =>
                    argument(a) match {
                      case Argument.Inline(v)  => Some(Sj.fromCirce(v))
                      case Argument.Data(k)    => data.hcursor.downField(k).focus.map(Sj.fromCirce)
                      case Argument.Unresolved => None
                    }
                  )
                )
                .map(as => CryptoSeed(op, as, c.name))
            }
        }
    }

  /** How a cryptographic call writes an argument. */
  private enum Argument {

    /** A literal value. */
    case Inline(value: Json)

    /** A `var` of the data, by its key. */
    case Data(key: String)

    /** A `var` the seed cannot resolve from the data alone: a host binding (`$name`), or one with a default or path list. */
    case Unresolved
  }

  private def argument(a: Json): Argument =
    a.asObject.flatMap(_("var")) match {
      case None => Argument.Inline(a)
      // a var of "$name" reads a binding, not the data (jlvm.md §4.1)
      case Some(v) => v.asString.filterNot(_.startsWith("$")).fold(Argument.Unresolved)(Argument.Data(_))
    }

  val crypto: Set[Op] = Set(
    Op.Ed25519Verify,
    Op.Ed25519VerifyStrict,
    Op.Secp256k1Verify,
    Op.Bip340Verify,
    Op.Ecrecover,
    Op.BlsVerify,
    Op.BlsAggregateVerify,
    Op.Poseidon,
    Op.PmtVerify,
    Op.Groth16Verify,
    Op.EcvrfVerify,
    Op.Bn254Add,
    Op.Bn254Mul,
    Op.Bn254Pairing,
    Op.SchnorrVerify,
    Op.SigmaVerify,
    Op.MerkleVerify,
    Op.MerkleConsistencyVerify,
    Op.TrieVerify,
    Op.TriePrefixVerify,
    Op.TrieRangeVerify
  )

  private def signing(j: Json): Vector[CryptoSeed] = {
    // a scheme the JLVM has no operation for seeds nothing
    val verification = rows(j, "verification").flatMap { r =>
      scheme(r).op.map { op =>
        val (k, m, s) = (str(r, "verifyingKey"), str(r, "message"), str(r, "signature"))
        CryptoSeed(op, Vector(bytes(k), bytes(m), bytes(s)), s"signing_v3 verification ${str(r, "name")}")
      }
    }
    val signatures = rows(j, "signing").flatMap { s =>
      scheme(s).op.toVector.flatMap { op =>
        rows(s.focus.getOrElse(absent("a vector row")), "keys").flatMap { k =>
          val vk = str(k, "verifyingKey")
          rows(k.focus.getOrElse(absent("a vector row")), "signatures").map { sig =>
            CryptoSeed(op, Vector(bytes(vk), bytes(str(sig, "message")), bytes(str(sig, "signature"))), "signing_v3 signing")
          }
        }
      }
    }
    verification ++ signatures
  }

  private def sigma(j: Json): Vector[CryptoSeed] =
    rows(j, "cases").flatMap { r =>
      val (prop, proof, msg) = (r.downField("proposition").as[Json].fixtureAt("proposition"), str(r, "proof"), str(r, "message"))
      val name = s"sigma_v1 ${str(r, "name")} ${str(r, "kind")}"
      val kind = str(prop.hcursor, "type")
      // a one-leaf dlog proposition's proof is also a Schnorr proof of its key
      val schnorr = SigmaType.fromWire(kind).getOrElse(unexpected(kind, "a sigma proposition's type")) match {
        case SigmaType.Dlog =>
          Vector(CryptoSeed(Op.SchnorrVerify, Vector(Sj.Str(str(prop.hcursor, "pk")), Sj.Str(msg), Sj.Str(proof)), name))
        case SigmaType.Dhtuple | SigmaType.And | SigmaType.Or | SigmaType.Threshold => Vector.empty
      }
      CryptoSeed(Op.SigmaVerify, Vector(Sj.fromCirce(prop), Sj.Str(proof), Sj.Str(msg)), name) +: schnorr
    }

  private def zk(j: Json): Vector[CryptoSeed] =
    rows(j, "add").map(r => CryptoSeed(Op.Bn254Add, Vector(bytes(str(r, "a")), bytes(str(r, "b"))), "zk_v2 add")) ++
    rows(j, "mul").map(r => CryptoSeed(Op.Bn254Mul, Vector(bytes(str(r, "point")), bytes(str(r, "scalar"))), "zk_v2 mul")) ++
    rows(j, "pairing").map { r =>
      val pairs =
        rows(r.focus.getOrElse(absent("a vector row")), "pairs").map(p => Sj.Arr(Vector(bytes(str(p, "g1")), bytes(str(p, "g2")))))
      CryptoSeed(Op.Bn254Pairing, pairs, "zk_v2 pairing")
    } ++
    rows(j, "sp1Groth16").map(r =>
      CryptoSeed(
        Op.Groth16Verify,
        Vector(bytes(str(r, "programVKey")), bytes(str(r, "publicValues")), bytes(str(r, "proofBytes"))),
        s"zk_v2 groth16 ${str(r, "name")}"
      )
    )

  private def vrf(j: Json): Vector[CryptoSeed] =
    rows(j, "suites").filter(s => suite(s) == Suite.Tai).flatMap { s =>
      rows(s.focus.getOrElse(absent("a vector row")), "keys").flatMap { k =>
        val vk = str(k, "verifyingKey")
        rows(k.focus.getOrElse(absent("a vector row")), "proofs")
          .map(p => CryptoSeed(Op.EcvrfVerify, Vector(bytes(vk), bytes(str(p, "alpha")), bytes(str(p, "pi"))), "vrf_v2 proof"))
      }
    } ++ rows(j, "rejections").filter(r => suite(r) == Suite.Tai).map { r =>
      CryptoSeed(
        Op.EcvrfVerify,
        Vector(bytes(str(r, "verifyingKey")), bytes(str(r, "alpha")), bytes(str(r, "pi"))),
        s"vrf_v2 rejection ${str(r, "name")}"
      )
    }

  /** A field element, decimal in the vectors, as the JLVM's 32 big-endian bytes. */
  private def element(decimal: String): Sj = {
    val n = Either.catchNonFatal(BigInt(decimal)).fixtureAt("poseidon_v1.json: a decimal field element")
    if (n.signum < 0) unexpected(n, "poseidon_v1.json: a non-negative field element")
    else bytes(scodec.bits.ByteVector(n.toByteArray).takeRight(32).padLeft(32).toHex)
  }

  private def poseidon(j: Json): Vector[CryptoSeed] =
    rows(j, "poseidon").map(r =>
      CryptoSeed(Op.Poseidon, r.downField("inputs").as[Vector[String]].fixtureAt("poseidon_v1.json inputs").map(element), "poseidon_v1")
    )

  /** Ethereum signatures, which no vector file holds: deterministic (RFC 6979), so the corpus is the same every run. */
  private val ecrecover: Vector[CryptoSeed] =
    for {
      key <- Vector(BigInt(1), BigInt(7), BigInt("deadbeef", 16), BigInt(2).pow(255) - 19)
      msg <- Vector("transfer 10 to bob", "", "a".repeat(100))
    } yield {
      val digest = EthKeys.keccak(msg)
      CryptoSeed(Op.Ecrecover, Vector(bytes(digest.toHex), bytes(EthKeys.sign(key, digest).toHex)), "EthKeys")
    }

  val load: IO[Corpus] =
    (
      JlvmVectors.inputs,
      vector("signing_v3.json"),
      vector("sigma_v1.json"),
      vector("zk_v2.json"),
      vector("vrf_v2.json"),
      vector("poseidon_v1.json")
    ).mapN { (in, sg, sm, z, v, p) =>
      val all = in.cases.toVector.map(fuzzCase)
      val seeds = in.cases.toVector.flatMap(fromCase) ++ signing(sg) ++ sigma(sm) ++ zk(z) ++ vrf(v) ++ poseidon(p) ++ ecrecover
      val (h, l) = all.partition(heavy)
      Corpus(l, h, seeds.groupBy(_.op))
    }
}
