package xyz.kd5ujc.crypto.vrf

import java.nio.charset.StandardCharsets.US_ASCII

import cats.syntax.all._

import scala.annotation.tailrec

import xyz.kd5ujc.core.hash.{Hasher, Sha512}
import xyz.kd5ujc.crypto.curve25519.Point
import xyz.kd5ujc.crypto.signing.{KeyPair, PublicKeyOf, SigningKey, VerifyingKey}

import cafe.cryptography.curve25519.{CompressedEdwardsY, Constants, EdwardsPoint, Scalar}
import org.bouncycastle.crypto.digests.SHA512Digest
import scodec.bits.ByteVector

/** ECVRF-EDWARDS25519-SHA512-TAI (RFC 9381, suite 0x03). */
sealed trait EcVrfTai

/** ECVRF-EDWARDS25519-SHA512-ELL2 (RFC 9381, suite 0x04). */
sealed trait EcVrfEll2

/**
 * ECVRF-ED25519-SHA512-Elligator2 of draft-irtf-cfrg-vrf-03, as implemented by the Cardano fork of libsodium
 * (`crypto_vrf_ietfdraft03`): Cardano Praos VRF. It shares RFC 9381 ELL2's suite byte and sizes but not its hashing,
 * so the types keep the two apart.
 */
sealed trait EcVrfDraft03

/** An 80-byte proof `Gamma || c (16) || s (32)`; its fields are checked only by verification. */
final case class VrfProof[S] private[crypto] (bytes: ByteVector)

/** The 64-byte VRF output `beta`. It is only ever produced by proving or by a successful verification. */
final case class VrfOutput[S] private[crypto] (bytes: ByteVector)

/** Proving and verification for one suite. Proof-to-hash is never exposed for an unverified proof. */
trait Vrf[S] {
  def name: String
  def signingKey(bytes:   ByteVector): Either[VrfError, SigningKey[S]]
  def verifyingKey(bytes: ByteVector): Either[VrfError, VerifyingKey[S]]
  def proof(bytes:        ByteVector): Either[VrfError, VrfProof[S]]
  def publicKey(key:      SigningKey[S]): VerifyingKey[S]
  def prove(key:          SigningKey[S], alpha:   ByteVector): Either[VrfError, (VrfProof[S], VrfOutput[S])]
  def verify(key:         VerifyingKey[S], alpha: ByteVector, proof: VrfProof[S]): Either[VrfError, VrfOutput[S]]

  /** Verification over raw encodings: length errors are [[VrfError.Malformed]], everything else a typed rejection. */
  def verifyBytes(key: ByteVector, alpha: ByteVector, proof: ByteVector): Either[VrfError, VrfOutput[S]]
}

object Vrf {

  def apply[S](implicit V: Vrf[S]): Vrf[S] = V

  val ProofLength: Long = 80
  val OutputLength: Long = 64

  /** The suites, by the names their specifications give them. */
  enum Suite(val label: String) {
    case Tai extends Suite("ECVRF-EDWARDS25519-SHA512-TAI")
    case Ell2 extends Suite("ECVRF-EDWARDS25519-SHA512-ELL2")
    case Draft03 extends Suite("ECVRF-ED25519-SHA512-Elligator2 (draft-03)")
  }

  private val sha512 = Hasher[Sha512]
  private def hash(parts: ByteVector*): ByteVector = sha512.digest(parts.foldLeft(ByteVector.empty)(_ ++ _)).bytes

  /** The per-suite differences; everything else is shared. */
  private[crypto] trait Profile {
    def id: Suite
    def suite: Int
    def decode(b:       ByteVector): Option[Point]
    def hashToCurve(pk: ByteVector, alpha: ByteVector): Either[VrfError, Point]
    def challenge(pk:   ByteVector, h:     ByteVector, gamma: ByteVector, u: ByteVector, v: ByteVector): ByteVector

    /**
     * `U = s B - c Y` and `V = s H - c Gamma`, as the suite's reference evaluates them, with `c` and `s` the exact
     * integers (variable time: verification sees public data only).
     */
    def equation(p: Point, q: Point, c: Scalar, s: Scalar): Point

    /** [[equation]] with `q = B`, on the fixed basepoint table. */
    def equationBase(p: Point, c: Scalar, s: Scalar): Point
    def outputSuffix: ByteVector
  }

  /** RFC 9381 §5: strict RFC 8032 decoding, `Y` in the challenge, trailing zero octets, literal `s B - c Y`. */
  private abstract class Rfc9381Profile extends Profile {
    def decode(b: ByteVector): Option[Point] = Curve25519Maps.decodeStrict(b)
    def challenge(pk: ByteVector, h: ByteVector, gamma: ByteVector, u: ByteVector, v: ByteVector): ByteVector =
      hash(ByteVector(suite, 0x02), pk, h, gamma, u, v, ByteVector(0x00)).take(16)
    // c (below 2^128) times -p, exactly: not (L - c) p, which differs on mixed-order points
    def equation(p:     Point, q: Point, c:  Scalar, s: Scalar): Point = Point.doubleScalarMultiply(s, q, c, p.negate)
    def equationBase(p: Point, c: Scalar, s: Scalar): Point = Point.doubleScalarMultiplyBasepoint(c, p.negate, s)
    val outputSuffix: ByteVector = ByteVector(0x00)
  }

  private object TaiProfile extends Rfc9381Profile {
    val id: Suite = Suite.Tai
    val suite: Int = 0x03

    /**
     * The counters' hashes share the prefix `suite || 01 || pk || alpha`, which is hashed once: each counter finishes a
     * copy of that state. A caller can choose an alpha whose first counters fail, which must not make it hashed again
     * for each of them. The digests are local to this call and never escape it.
     */
    private def counterHashes(pk: ByteVector, alpha: ByteVector): Int => ByteVector = {
      val prefix = new SHA512Digest()
      val head = (ByteVector(suite, 0x01) ++ pk ++ alpha).toArray
      prefix.update(head, 0, head.length)
      ctr => {
        val d = new SHA512Digest(prefix)
        val out = new Array[Byte](64)
        d.update(ctr.toByte)
        d.update(0.toByte)
        d.doFinal(out, 0)
        ByteVector.view(out)
      }
    }

    /** §5.4.1.1: the first counter whose hash decodes to a point; the point times the cofactor. */
    def hashToCurve(pk: ByteVector, alpha: ByteVector): Either[VrfError, Point] = {
      val hashed = counterHashes(pk, alpha)
      @tailrec def loop(ctr: Int): Either[VrfError, Point] =
        if (ctr > 255) VrfError.HashToCurveFailed(VrfError.HashToCurveReason.CountersExhausted).asLeft
        else
          Curve25519Maps.decodeStrict(hashed(ctr).take(32)) match {
            case Some(pt) => pt.multiplyByCofactor().asRight
            case None     => loop(ctr + 1)
          }
      loop(0)
    }
  }

  private object Ell2Profile extends Rfc9381Profile {
    val id: Suite = Suite.Ell2
    val suite: Int = 0x04
    private val dst = ByteVector("ECVRF_edwards25519_XMD:SHA-512_ELL2_NU_".getBytes(US_ASCII)) ++ ByteVector(suite)

    /** §5.4.1.2: `encode_to_curve(PK || alpha)` with DST `"ECVRF_" || h2c_suite_ID_string || suite_string`. */
    def hashToCurve(pk: ByteVector, alpha: ByteVector): Either[VrfError, Point] =
      Curve25519Maps.encodeToCurveEll2(pk ++ alpha, dst).toRight(VrfError.HashToCurveFailed(VrfError.HashToCurveReason.Elligator2NoPoint))
  }

  /**
   * draft-03 as libsodium: canonical-`y` decoding that admits negative zero, no `Y` in the challenge, no trailing
   * zero octets, and `U = (-c mod L) Y + s B` (which differs from `s B - c Y` on mixed-order points).
   */
  private[crypto] object Draft03Profile extends Profile {
    val id: Suite = Suite.Draft03
    val suite: Int = 0x04
    def decode(b: ByteVector): Option[Point] = Curve25519Maps.decodeDraft03(b)
    def hashToCurve(pk: ByteVector, alpha: ByteVector): Either[VrfError, Point] =
      Curve25519Maps.hashToCurveDraft03(pk, alpha).toRight(VrfError.HashToCurveFailed(VrfError.HashToCurveReason.Elligator2NoPoint))
    def challenge(pk: ByteVector, h: ByteVector, gamma: ByteVector, u: ByteVector, v: ByteVector): ByteVector =
      hash(ByteVector(suite, 0x02), h, gamma, u, v).take(16)
    def equation(p: Point, q: Point, c: Scalar, s: Scalar): Point =
      Point.doubleScalarMultiply(Scalar.ZERO.subtract(c), p, s, q)
    def equationBase(p: Point, c: Scalar, s: Scalar): Point =
      Point.doubleScalarMultiplyBasepoint(Scalar.ZERO.subtract(c), p, s)
    val outputSuffix: ByteVector = ByteVector.empty
  }

  private[crypto] def scalar16(c: ByteVector): Scalar = Scalar.fromBytesModOrder(c.padRight(32).toArray)

  /** RFC 8032 key expansion: the clamped secret scalar and the nonce prefix. */
  private def expand(seed: ByteVector): (Scalar, ByteVector) = {
    val h = hash(seed)
    val a = h.take(32)
    (Scalar.fromBytesModOrder(a.update(0, (a(0) & 0xf8).toByte).update(31, ((a(31) & 0x7f) | 0x40).toByte).toArray), h.drop(32))
  }

  /** elisabeth's decoding of a point's encoding, which throws on bytes that are not one. */
  private[vrf] type Decoder = ByteVector => EdwardsPoint

  /** The hash a prover reduces its nonce from, of `prefix || H`: SHA-512, or, in a test, one that gives zero. */
  private[vrf] type NonceHash = ByteVector => Array[Byte]

  private val sha512Nonce: NonceHash = in => hash(in).toArray

  private val elisabeth: Decoder = b => new CompressedEdwardsY(b.toArray).decompress()

  private def encoded(pt: EdwardsPoint): ByteVector = ByteVector.view(pt.compress().toByteArray)

  private def publicFromSeed(seed: ByteVector): ByteVector = encoded(Constants.ED25519_BASEPOINT_TABLE.multiply(expand(seed)._1))

  private class Impl[S](
    profile:              Profile,
    seedOf:               SigningKey[S] => ByteVector,
    val signingKeyLength: Long,
    decoder:              Decoder,
    nonceHash:            NonceHash
  ) extends Vrf[S] {
    val name: String = profile.id.label

    /** The hashed point, carried to elisabeth through its encoding; a decoder failure is retained as the cause. */
    private def decompress(encoding: ByteVector): Either[VrfError, EdwardsPoint] =
      Either
        .catchNonFatal(decoder(encoding))
        .leftMap(e => VrfError.HashToCurveFailed(VrfError.HashToCurveReason.PointDecode(e)))

    def signingKey(bytes: ByteVector): Either[VrfError, SigningKey[S]] =
      Either
        .cond(
          bytes.size == signingKeyLength,
          bytes,
          VrfError.Malformed(VrfError.Subject.SigningKey(profile.id), signingKeyLength, bytes.size)
        )
        .flatMap { b =>
          // draft-03 keys are libsodium's `seed || pk`: the stored public key must be the seed's
          Either.cond(b.size == 32L || publicFromSeed(b.take(32)) == b.drop(32), new SigningKey[S](b), VrfError.KeyMismatch)
        }

    private def decodeKey(bytes: ByteVector): Either[VrfError, Point] =
      for {
        _  <- publicKeyLength(bytes)
        pt <- profile.decode(bytes).toRight(VrfError.InvalidPublicKey)
        _  <- Either.cond(!Curve25519Maps.isSmallOrder(pt), (), VrfError.SmallOrderPublicKey)
      } yield pt

    private def publicKeyLength(bytes: ByteVector): Either[VrfError, Unit] =
      Either.cond(bytes.size == 32L, (), VrfError.Malformed(VrfError.Subject.PublicKey(profile.id), 32L, bytes.size))

    def verifyingKey(bytes: ByteVector): Either[VrfError, VerifyingKey[S]] = decodeKey(bytes).as(VerifyingKey[S](bytes))

    def proof(bytes: ByteVector): Either[VrfError, VrfProof[S]] =
      Either.cond(
        bytes.size == ProofLength,
        VrfProof[S](bytes),
        VrfError.Malformed(VrfError.Subject.Proof(profile.id), ProofLength, bytes.size)
      )

    def publicKey(key: SigningKey[S]): VerifyingKey[S] = VerifyingKey[S](publicFromSeed(seedOf(key)))

    /** `beta` from the encoding of `[8]Gamma`. */
    private def output(gamma8: ByteVector): VrfOutput[S] = VrfOutput[S](hash(ByteVector(profile.suite, 0x03), gamma8, profile.outputSuffix))

    /**
     * Secret scalars meet only elisabeth's constant-time multiplications; hash-to-curve sees public inputs only, and its
     * point is carried to elisabeth through its encoding. A nonce `k` of zero is refused ([[VrfError.ZeroNonce]]) right
     * after its reduction, before `Gamma`, `k B` or `k H` is computed: its proof's `s` would be `c x`, and `c` is in the
     * proof, so it would give the secret scalar away. No input is known to reach it.
     */
    def prove(key: SigningKey[S], alpha: ByteVector): Either[VrfError, (VrfProof[S], VrfOutput[S])] = {
      val (x, prefix) = expand(seedOf(key))
      val pk = publicFromSeed(seedOf(key))
      for {
        point <- profile.hashToCurve(pk, alpha)
        hb = Curve25519Maps.bytes(point)
        h <- decompress(hb)
        k = Scalar.fromBytesModOrderWide(nonceHash(prefix ++ hb))
        _ <- Either.cond(!k.equals(Scalar.ZERO), (), VrfError.ZeroNonce)
      } yield {
        val gamma = h.multiply(x)
        val gb = encoded(gamma)
        val c = profile.challenge(pk, hb, gb, encoded(Constants.ED25519_BASEPOINT_TABLE.multiply(k)), encoded(h.multiply(k)))
        val s = scalar16(c).multiplyAndAdd(x, k)
        (VrfProof[S](gb ++ c ++ ByteVector.view(s.toByteArray)), output(encoded(gamma.multiplyByCofactor())))
      }
    }

    def verify(key: VerifyingKey[S], alpha: ByteVector, proof: VrfProof[S]): Either[VrfError, VrfOutput[S]] =
      verifyBytes(key.bytes, alpha, proof.bytes)

    def verifyBytes(key: ByteVector, alpha: ByteVector, proof: ByteVector): Either[VrfError, VrfOutput[S]] =
      for {
        _ <- this.proof(proof)
        _ <- publicKeyLength(key)
        y <- decodeKey(key)
        gb = proof.take(32)
        gamma <- profile.decode(gb).toRight(VrfError.InvalidGamma)
        c = proof.slice(32, 48)
        sb = proof.drop(48)
        _ <- Either.cond(Curve25519Maps.le(sb) < Curve25519Maps.L, (), VrfError.NonCanonicalScalar)
        s = Scalar.fromBytesModOrder(sb.toArray)
        // a decoded key's canonical `y` is its own: the only `x = 0` points (negative zero) are small-order, refused
        h <- profile.hashToCurve(key, alpha)
        u = profile.equationBase(y, scalar16(c), s)
        v = profile.equation(gamma, h, scalar16(c), s)
        (hb, ub, vb, gamma8) = Point.compressBatch(h, u, v, gamma.multiplyByCofactor())
        _ <- Either.cond(profile.challenge(key, hb, gb, ub, vb) == c, (), VrfError.ChallengeMismatch)
      } yield output(gamma8)
  }

  implicit val tai: Vrf[EcVrfTai] = taiNonce(sha512Nonce)
  implicit val ell2: Vrf[EcVrfEll2] = ell2Nonce(sha512Nonce)

  /** TAI over another point decoder: the prover's handling of a decoder failure, under test. */
  private[vrf] def taiWith(decoder: Decoder): Vrf[EcVrfTai] = new Impl[EcVrfTai](TaiProfile, _.bytes, 32, decoder, sha512Nonce)

  /** Cardano keys: 64-byte `seed || pk` (the `vrf.skey` payload). */
  implicit val draft03: Vrf[EcVrfDraft03] = draft03Nonce(sha512Nonce)

  /** Each suite with `nonceHash` in SHA-512's place for the nonce: SHA-512 in every prover, the seam a test makes give zero. */
  private[vrf] def taiNonce(nonceHash:  NonceHash): Vrf[EcVrfTai] = new Impl[EcVrfTai](TaiProfile, _.bytes, 32, elisabeth, nonceHash)
  private[vrf] def ell2Nonce(nonceHash: NonceHash): Vrf[EcVrfEll2] = new Impl[EcVrfEll2](Ell2Profile, _.bytes, 32, elisabeth, nonceHash)
  private[vrf] def draft03Nonce(nonceHash: NonceHash): Vrf[EcVrfDraft03] =
    new Impl[EcVrfDraft03](Draft03Profile, _.bytes.take(32), 64, elisabeth, nonceHash)

  implicit def publicKeyOf[S](implicit V: Vrf[S]): PublicKeyOf[S] = (key: SigningKey[S]) => V.publicKey(key)

  /** Key pair from a 32-byte seed (draft-03 keys become `seed || pk`). */
  def fromSeed[S](seed: ByteVector)(implicit V: Vrf[S]): Either[VrfError, KeyPair[S]] =
    Either
      .cond(seed.size == 32L, seed, VrfError.Malformed(VrfError.Subject.Seed, 32L, seed.size))
      .flatMap(s => V.signingKey(s).orElse(V.signingKey(s ++ publicFromSeed(s))))
      .map(sk => KeyPair(sk, V.publicKey(sk)))
}
