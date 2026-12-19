package xyz.kd5ujc.crypto

import java.nio.charset.StandardCharsets.UTF_8

import cats.syntax.all._

import xyz.kd5ujc.crypto.bls.{Bls12381, BlsPop}
import xyz.kd5ujc.crypto.keys.{Ed25519Bip32, Secret}
import xyz.kd5ujc.crypto.signing._
import xyz.kd5ujc.crypto.vrf._

import cafe.cryptography.curve25519.{CompressedEdwardsY, Constants, Scalar}
import io.circe.Json
import io.circe.syntax._
import scodec.bits.{ByteVector, hex}

/**
 * Verification verdicts for docs/specs/signing.md and vrf.md, for every SDK to reproduce: well-formed signatures that
 * verify or not, and malformed keys, messages and signatures, which are typed errors rather than `false`. A call with
 * several faults is refused for the first in conformance.md section 5's order (`SchemeCodec.verifyBytes`), which the
 * rows with two faults pin for every scheme.
 */
object SigningRejections {
  import xyz.kd5ujc.models.crypto_errors.CryptoErrorKind
  import xyz.kd5ujc.models.signing_vectors.VerificationPart
  import xyz.kd5ujc.crypto.keys.KeyError
  import xyz.kd5ujc.crypto.signing.CryptoError.Subject
  import VerificationVerdict.{Invalid, MalformedKey, MalformedMessage, MalformedSignature, Valid}

  private def get[A](e: Either[CryptoError | KeyError | xyz.kd5ujc.crypto.vrf.VrfError, A]): A =
    e.leftMap(CryptoFixtureFailure(_)).toTry.get

  /**
   * The part a raw verification's refusal names, by its typed subject (an `InvalidKey` is always the key's); a refusal
   * that names no part of the call is the fixture's own failure.
   */
  private def refused(e: CryptoError): (VerificationVerdict, VerificationPart) = e match {
    case CryptoError.InvalidKey(_) => MalformedKey -> VerificationPart.VerifyingKey
    case CryptoError.InvalidEncoding(subject, _) =>
      subject match {
        case Subject.VerifyingKey(_) => MalformedKey       -> VerificationPart.VerifyingKey
        case Subject.Bip340Message   => MalformedMessage   -> VerificationPart.Message
        case Subject.Signature(_)    => MalformedSignature -> VerificationPart.Signature
        case Subject.SigningKey(_) | Subject.Bip340AuxiliaryRandomness | Subject.NonceRandomness | Subject.RistrettoSeed |
            Subject.BlsAggregate | Subject.HashToCurveDst | Subject.EcrecoverDigest | Subject.EcrecoverSignature =>
          get(e.asLeft)
      }
    case CryptoError.BackendFailure(_, _) => get(e.asLeft)
  }

  /**
   * The verdict of raw verification: `valid` or `invalid`, or the part the refusal names (`malformedKey`,
   * `malformedMessage`, `malformedSignature`) with the whole [[CryptoError]], as its view.
   */
  private def verdict(verified: Either[CryptoError, Boolean]): (VerificationVerdict, Json) =
    verified.fold(
      e => {
        val (result, part) = refused(e)
        result -> Json.obj("part" -> part.wire.asJson, "error" -> WireJson.of(e))
      },
      valid => if (valid) Valid -> "valid".asJson else Invalid -> "invalid".asJson
    )

  /** A row of a scheme whose messages have any length, verified by [[SchemeCodec.verifyAnyBytes]]. */
  private def row[S](scheme: String, name: String, vk: ByteVector, m: ByteVector, sig: ByteVector, expected: VerificationVerdict)(
    implicit C: SchemeCodec[S],
    V:          Verifier[S]
  ): Json = rowOf(scheme, name, vk, m, sig, expected)(SchemeCodec.verifyAnyBytes(C, V))

  private def rowOf(scheme: String, name: String, vk: ByteVector, m: ByteVector, sig: ByteVector, expected: VerificationVerdict)(
    verify: (ByteVector, ByteVector, ByteVector) => Either[CryptoError, Boolean]
  ): Json = {
    val (result, recorded) = verdict(verify(vk, m, sig))
    FixtureViolation.ensure(expected == result, FixtureInvariant.Verification(expected, result))
    Json.obj(
      "scheme"       -> scheme.asJson,
      "name"         -> name.asJson,
      "verifyingKey" -> vk.toHex.asJson,
      "message"      -> m.toHex.asJson,
      "signature"    -> sig.toHex.asJson,
      "result"       -> recorded
    )
  }

  private def be32(i:  BigInt): ByteVector = ByteVector.view(i.toByteArray).takeRight(32).padLeft(32)
  private def le32(i:  BigInt): ByteVector = be32(i).reverse
  private def leInt(b: ByteVector): BigInt = BigInt(1, b.reverse.toArray)
  private def beInt(b: ByteVector): BigInt = BigInt(1, b.toArray)

  val L: BigInt = BigInt(2).pow(252) + BigInt("27742317777372353535851937790883648493")
  val p25519: BigInt = BigInt(2).pow(255) - 19
  val nP256: BigInt = BigInt("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
  val nSecp256k1: BigInt = BigInt("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)

  /**
   * The ZIP-215 test set: the 8 small-order points of edwards25519 in canonical form, then 6 non-canonical encodings
   * of them (`y >= p`, or the sign bit on `x = 0`). Every `(A, R)` pair with `S = 0` verifies under ZIP-215, since
   * `[8]([0]B - R - [k]A) = 0`, whatever `k` is; libsodium rejects them all.
   */
  val smallOrder: List[ByteVector] = List(
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
  ).map(ByteVector.fromValidHex(_))

  private def edwards(b: ByteVector) = Either.catchNonFatal(new CompressedEdwardsY(b.toArray).decompress())

  /** The smallest `y` whose 32-byte encoding decodes to no point. */
  private val notAPoint: ByteVector =
    LazyList
      .from(2)
      .map(y => le32(BigInt(y)))
      .find(edwards(_).isLeft)
      .toRight(FixtureViolation(FixtureInvariant.MissingEdwardsPoint))
      .toTry
      .get

  /** The smallest `x >= 1` whose `size`-byte encoding `prefix || x` the scheme's codec rejects: no point has it. */
  private def offCurve(codec: ByteVector => Either[?, ?], prefix: ByteVector, size: Long): ByteVector =
    LazyList
      .from(1)
      .map(x => prefix ++ ByteVector.view(BigInt(x).toByteArray).dropWhile(_ == 0).padLeft(size - prefix.size))
      .find(codec(_).isLeft)
      .toRight(FixtureViolation(FixtureInvariant.MissingOffCurvePoint))
      .toTry
      .get

  private val zcash: ByteVector = ByteVector("Zcash".getBytes(UTF_8))
  private val abc: ByteVector = ByteVector("abc".getBytes(UTF_8))
  private val abd: ByteVector = ByteVector("abd".getBytes(UTF_8))

  private def ed25519(seed: ByteVector): List[Json] = {
    implicit val codec: SchemeCodec[Ed25519] = Ed25519.codec
    val libsodium: Verifier[Ed25519] = Ed25519.libsodiumVerifier
    val kp = get(Ed25519.seedDerivation.fromSeed(seed))
    val vk = kp.verifying.bytes
    val sig = get(Ed25519.signer.sign(kp.signing, abc)).bytes
    val highS = sig.take(32) ++ le32(leInt(sig.drop(32)) + L)
    val badR = notAPoint ++ sig.drop(32)
    // a decoder's failure is rethrown as it is; a decoded point of another order is the fixture's own violation
    smallOrder.foreach(e => FixtureViolation.ensure(edwards(e).toTry.get.multiplyByCofactor().isIdentity, FixtureInvariant.NotSmallOrder))
    val zero = ByteVector.low(32)
    val zip215 = for {
      (a, i) <- smallOrder.zipWithIndex
      (r, j) <- smallOrder.zipWithIndex
    } yield (s"small-order-a$i-r$j", a, r ++ zero)
    // A non-zero S beside a non-canonical encoding of the identity (y = p + 1). As R, under the seed's key: [S]B = [k]A
    // with S = k·a, so the verdict depends on the challenge hashing R as given. As A, under an honest R = [r]B: S = r.
    // A large-order A with a non-canonical encoding has no known discrete logarithm, so only a small-order A can be signed for.
    val sha512 = (b: ByteVector) => xyz.kd5ujc.core.hash.Hasher[xyz.kd5ujc.core.hash.Sha512].digest(b).bytes
    val expanded = sha512(seed)
    val clamped = expanded.take(32).update(0, (expanded(0) & 0xf8).toByte).update(31, ((expanded(31) & 0x7f) | 0x40).toByte)
    val identity = le32(p25519 + 1)
    FixtureViolation.ensure(edwards(identity).toTry.get.isIdentity, FixtureInvariant.NotTheIdentity)
    val challenge = Scalar.fromBytesModOrderWide(sha512(identity ++ vk ++ abc).toArray)
    val nonCanonicalR = identity ++ ByteVector.view(challenge.multiply(Scalar.fromBytesModOrder(clamped.toArray)).toByteArray)
    val nonce = Scalar.fromBytesModOrderWide(sha512(expanded.drop(32) ++ abc).toArray)
    val nonCanonicalA = ByteVector.view(Constants.ED25519_BASEPOINT_TABLE.multiply(nonce).compress().toByteArray) ++
      ByteVector.view(nonce.toByteArray)
    List(nonCanonicalR, nonCanonicalA).foreach(s => FixtureViolation.ensure(s.drop(32) != zero, FixtureInvariant.ZeroScalar))
    // An order-8 point T added to an honest R (or A) gives a mixed-order point: a canonical encoding, not of small order.
    // The cofactored check (ZIP-215 and strict) clears T; libsodium's cofactorless check does not.
    val torsion = edwards(smallOrder(4)).toTry.get
    val secret = Scalar.fromBytesModOrder(clamped.toArray)
    val mixedR = Constants.ED25519_BASEPOINT_TABLE.multiply(nonce).add(torsion).compress().toByteArray
    val mixedRChallenge = Scalar.fromBytesModOrderWide(sha512(ByteVector.view(mixedR) ++ vk ++ abc).toArray)
    val mixedOrderR = ByteVector.view(mixedR) ++ ByteVector.view(mixedRChallenge.multiplyAndAdd(secret, nonce).toByteArray)
    val mixedA = ByteVector.view(Constants.ED25519_BASEPOINT_TABLE.multiply(secret).add(torsion).compress().toByteArray)
    val honestR = ByteVector.view(Constants.ED25519_BASEPOINT_TABLE.multiply(nonce).compress().toByteArray)
    val mixedAChallenge = Scalar.fromBytesModOrderWide(sha512(honestR ++ mixedA ++ abc).toArray)
    val mixedOrderA = honestR ++ ByteVector.view(mixedAChallenge.multiplyAndAdd(secret, nonce).toByteArray)
    // A canonical small-order point in one role only: as A beside an honest R = [r]B with S = r, or as R under the seed's
    // key with S = k·a. ZIP-215 clears the torsion; strict verification refuses the small-order point by itself.
    val orderEight = smallOrder(4)
    val smallOrderA = honestR ++ ByteVector.view(nonce.toByteArray)
    val smallRChallenge = Scalar.fromBytesModOrderWide(sha512(orderEight ++ vk ++ abc).toArray)
    val smallOrderR = orderEight ++ ByteVector.view(smallRChallenge.multiply(secret).toByteArray)
    def rules(
      name:   String,
      k:      ByteVector,
      m:      ByteVector,
      s:      ByteVector,
      zip:    VerificationVerdict,
      sodium: VerificationVerdict,
      strict: VerificationVerdict
    ): List[Json] =
      List(
        row[Ed25519]("Ed25519", name, k, m, s, zip)(using codec, Ed25519.verifier),
        row[Ed25519]("Ed25519-libsodium", name, k, m, s, sodium)(using codec, libsodium),
        row[Ed25519]("Ed25519-strict", name, k, m, s, strict)(using codec, Ed25519.strictVerifier)
      )
    rules("valid", vk, abc, sig, Valid, Valid, Valid) ++
    rules("wrong-message", vk, abd, sig, Invalid, Invalid, Invalid) ++
    rules("s-plus-l", vk, abc, highS, Invalid, Invalid, Invalid) ++
    rules("r-not-a-point", vk, abc, badR, Invalid, Invalid, Invalid) ++
    rules("key-not-a-point", notAPoint, abc, sig, MalformedKey, MalformedKey, MalformedKey) ++
    rules("short-key", vk.take(31), abc, sig, MalformedKey, MalformedKey, MalformedKey) ++
    rules("short-signature", vk, abc, sig.take(63), MalformedSignature, MalformedSignature, MalformedSignature) ++
    // two faults: every width in argument order, then the key's point (conformance.md section 5)
    rules("short-key-short-signature", vk.take(31), abc, sig.take(63), MalformedKey, MalformedKey, MalformedKey) ++
    rules("key-not-a-point-short-signature", notAPoint, abc, sig.take(63), MalformedSignature, MalformedSignature, MalformedSignature) ++
    zip215.flatMap { case (name, a, s) => rules(name, a, zcash, s, Valid, Invalid, Invalid) } ++
    rules("non-canonical-r-nonzero-s", vk, abc, nonCanonicalR, Valid, Invalid, Invalid) ++
    rules("non-canonical-a-nonzero-s", identity, abc, nonCanonicalA, Valid, Invalid, Invalid) ++
    rules("mixed-order-r", vk, abc, mixedOrderR, Valid, Invalid, Valid) ++
    rules("mixed-order-a", mixedA, abc, mixedOrderA, Valid, Invalid, Valid) ++
    rules("small-order-a-only", orderEight, abc, smallOrderA, Valid, Invalid, Invalid) ++
    rules("small-order-r-only", vk, abc, smallOrderR, Valid, Invalid, Invalid)
  }

  private def ecdsa[S](scheme: String, n: BigInt, kp: KeyPair[S], sig: ByteVector)(
    implicit C: SchemeCodec[S],
    V:          Verifier[S]
  ): List[Json] = {
    val (r, s) = (beInt(sig.take(32)), beInt(sig.drop(32)))
    val vk = kp.verifying.bytes
    List(
      row[S](scheme, "valid", vk, abc, sig, Valid),
      row[S](scheme, "wrong-message", vk, abd, sig, Invalid),
      row[S](scheme, "high-s", vk, abc, be32(r) ++ be32(n - s), MalformedSignature),
      row[S](scheme, "r-zero", vk, abc, be32(0) ++ be32(s), MalformedSignature),
      row[S](scheme, "s-zero", vk, abc, be32(r) ++ be32(0), MalformedSignature),
      row[S](scheme, "r-is-n", vk, abc, be32(n) ++ be32(s), MalformedSignature),
      row[S](scheme, "key-off-curve", offCurve(C.verifyingKey, ByteVector(0x02), 33), abc, sig, MalformedKey),
      row[S](scheme, "key-bad-prefix", ByteVector(0x05) ++ vk.drop(1), abc, sig, MalformedKey),
      row[S](scheme, "uncompressed-length-key", vk ++ vk.drop(1), abc, sig, MalformedKey),
      row[S](scheme, "short-signature", vk, abc, sig.take(63), MalformedSignature),
      // two faults: every width in argument order, then the key's rules, then the signature's
      row[S](scheme, "uncompressed-length-key-short-signature", vk ++ vk.drop(1), abc, sig.take(63), MalformedKey),
      row[S](
        scheme,
        "key-off-curve-short-signature",
        offCurve(C.verifyingKey, ByteVector(0x02), 33),
        abc,
        sig.take(63),
        MalformedSignature
      ),
      row[S](scheme, "key-bad-prefix-high-s", ByteVector(0x05) ++ vk.drop(1), abc, be32(r) ++ be32(n - s), MalformedKey),
      row[S](scheme, "key-off-curve-high-s", offCurve(C.verifyingKey, ByteVector(0x02), 33), abc, be32(r) ++ be32(n - s), MalformedKey)
    )
  }

  def signing(secp: Secp256k1, bls: Bls12381): List[Json] = {
    val instances = new Secp256k1.Instances(secp)
    import instances._
    val seed = CryptoVectors.seeds.head

    val p256 = get(P256Ecdsa.seedDerivation.fromSeed(seed))
    val k1 = get(ecdsaSeedDerivation.fromSeed(seed))

    val bip = get(bip340SeedDerivation.fromSeed(seed))
    val tagged = get(taggedSchnorrSeedDerivation.fromSeed(seed))
    val m32 = xyz.kd5ujc.core.hash.Hasher[xyz.kd5ujc.core.hash.Sha256].digest(abc).bytes
    val bipSig = get(Message32.from(m32).flatMap(secp.bip340SignWithAux(bip.signing, _, CryptoVectors.randomness))).bytes
    val taggedSig = get(secp.taggedSchnorrSignWithAux(tagged.signing, abc, CryptoVectors.randomness)).bytes
    val schnorrTag =
      xyz.kd5ujc.core.hash.TaggedHash[xyz.kd5ujc.core.hash.Sha256](xyz.kd5ujc.core.hash.DomainTag.literal(Secp256k1.SchnorrTag))
    val taggedDigest = schnorrTag(abc).bytes
    val bipCases = {
      val vk = bip.verifying.bytes
      val bipRow = (name: String, k: ByteVector, m: ByteVector, s: ByteVector, expected: VerificationVerdict) =>
        rowOf("BIP-340", name, k, m, s, expected)(secp.bip340VerifyBytes)
      val offCurveKey = offCurve(bip340Codec.verifyingKey, ByteVector.empty, 32)
      List(
        bipRow("valid", vk, m32, bipSig, Valid),
        bipRow("wrong-message", vk, m32.update(0, (m32(0) ^ 1).toByte), bipSig, Invalid),
        bipRow("tagged-signature", vk, m32, taggedSig, Invalid),
        // a tagged signature is the BIP-340 signature of the tagged digest, so BIP-340 accepts it over that digest
        bipRow("tagged-signature-of-tagged-digest", vk, taggedDigest, taggedSig, Valid),
        bipRow("s-not-below-n", vk, m32, bipSig.take(32) ++ be32(beInt(bipSig.drop(32)) + nSecp256k1), Invalid),
        bipRow("key-off-curve", offCurveKey, m32, bipSig, MalformedKey),
        bipRow("short-signature", vk, m32, bipSig.take(63), MalformedSignature),
        // the message is exactly 32 bytes (signing.md section 1.4): any other width is refused, never `false`
        bipRow("short-message", vk, m32.take(31), bipSig, MalformedMessage),
        bipRow("long-message", vk, m32 ++ ByteVector(0), bipSig, MalformedMessage),
        // two faults: the key's, the message's and the signature's widths in argument order, then the key's point
        bipRow("short-key-short-message", vk.take(31), m32.take(31), bipSig, MalformedKey),
        bipRow("short-message-short-signature", vk, m32.take(31), bipSig.take(63), MalformedMessage),
        bipRow("key-off-curve-short-message", offCurveKey, m32.take(31), bipSig, MalformedMessage),
        bipRow("key-off-curve-short-signature", offCurveKey, m32, bipSig.take(63), MalformedSignature)
      )
    }
    val taggedCases = {
      val vk = tagged.verifying.bytes
      val scheme = "secp256k1-tagged-Schnorr"
      val offCurveKey = offCurve(taggedSchnorrCodec.verifyingKey, ByteVector.empty, 32)
      List(
        row[Secp256k1TaggedSchnorr](scheme, "valid", vk, abc, taggedSig, Valid),
        row[Secp256k1TaggedSchnorr](scheme, "wrong-message", vk, abd, taggedSig, Invalid),
        // the BIP-340 signature of SHA-256("abc"), verified as a tagged signature of "abc" and of SHA-256("abc"): it signs
        // neither tagged digest, so both are invalid
        row[Secp256k1TaggedSchnorr](scheme, "bip340-signature", vk, abc, bipSig, Invalid),
        row[Secp256k1TaggedSchnorr](scheme, "bip340-signature-of-digest", vk, m32, bipSig, Invalid),
        row[Secp256k1TaggedSchnorr](scheme, "key-off-curve", offCurveKey, abc, taggedSig, MalformedKey),
        row[Secp256k1TaggedSchnorr](scheme, "short-signature", vk, abc, taggedSig.take(63), MalformedSignature),
        // two faults: every width in argument order, then the key's point
        row[Secp256k1TaggedSchnorr](scheme, "short-key-short-signature", vk.take(31), abc, taggedSig.take(63), MalformedKey),
        row[Secp256k1TaggedSchnorr](scheme, "key-off-curve-short-signature", offCurveKey, abc, taggedSig.take(63), MalformedSignature)
      )
    }

    val ristretto = {
      val kp = get(Ristretto255Schnorr.seedDerivation.fromSeed(seed))
      val vk = kp.verifying.bytes
      val hedged = get(Ristretto255Schnorr.signWithRandomness(kp.signing, abc, CryptoVectors.randomness)).bytes
      // signed under the earlier nonce, `SHA-512(ctx || "nonce" || a || sk) mod L` (`signing.md` 1.5), pinned so the
      // mutated rows keep their bytes and an old signature keeps verifying
      val sig =
        hex"748e4eab887b5db916991ac66139be09d4b1807bb0fb0354316e6a4d6101965bd8aa6260a9695f884979222f66cc4f4293180e58f46697e2c9755ea715c7f40a"
      val scheme = "ristretto255-Schnorr"
      List(
        row[Ristretto255Schnorr](scheme, "valid", vk, abc, hedged, Valid),
        row[Ristretto255Schnorr](scheme, "legacy-nonce", vk, abc, sig, Valid),
        row[Ristretto255Schnorr](scheme, "wrong-message", vk, abd, sig, Invalid),
        row[Ristretto255Schnorr](scheme, "identity-key", ByteVector.low(32), abc, sig, MalformedKey),
        row[Ristretto255Schnorr](scheme, "non-canonical-key", ByteVector(1) ++ ByteVector.low(31), abc, sig, MalformedKey),
        row[Ristretto255Schnorr](scheme, "identity-r", vk, abc, ByteVector.low(32) ++ sig.drop(32), MalformedSignature),
        row[Ristretto255Schnorr](scheme, "z-plus-l", vk, abc, sig.take(32) ++ le32(leInt(sig.drop(32)) + L), MalformedSignature),
        row[Ristretto255Schnorr](scheme, "short-signature", vk, abc, sig.take(63), MalformedSignature),
        // two faults: every width in argument order, then the key's point, then the signature's rules
        row[Ristretto255Schnorr](scheme, "short-key-short-signature", vk.take(31), abc, sig.take(63), MalformedKey),
        row[Ristretto255Schnorr](scheme, "identity-key-short-signature", ByteVector.low(32), abc, sig.take(63), MalformedSignature),
        row[Ristretto255Schnorr](
          scheme,
          "identity-key-identity-r",
          ByteVector.low(32),
          abc,
          ByteVector.low(32) ++ sig.drop(32),
          MalformedKey
        )
      )
    }

    val blsCases = {
      import bls._
      val kp = get(bls.seedDerivation.fromSeed(seed))
      val other = get(bls.seedDerivation.fromSeed(CryptoVectors.seeds(1)))
      val vk = kp.verifying.bytes
      val sig = get(bls.sign(kp.signing, abc)).bytes
      val scheme = "BLS12-381-PoP"
      val identityKey = ByteVector(0xc0) ++ ByteVector.low(47)
      val identitySig = ByteVector(0xc0) ++ ByteVector.low(95)
      // on the curves but outside the order-r subgroups (ethereum/bls12-381-tests' not_in_G1, not_in_G2)
      val keyNotInG1 = BlsOffSubgroup.g1
      val sigNotInG2 = BlsOffSubgroup.g2
      List(
        row[BlsPop](scheme, "valid", vk, abc, sig, Valid),
        row[BlsPop](scheme, "wrong-message", vk, abd, sig, Invalid),
        row[BlsPop](scheme, "other-key", other.verifying.bytes, abc, sig, Invalid),
        row[BlsPop](scheme, "pop-as-signature", vk, vk, get(bls.popProve(kp.signing)).bytes, Invalid),
        row[BlsPop](scheme, "identity-signature", vk, abc, identitySig, Invalid),
        row[BlsPop](scheme, "identity-key", identityKey, abc, sig, MalformedKey),
        row[BlsPop](scheme, "uncompressed-flag-key", vk.update(0, (vk(0) & 0x7f).toByte), abc, sig, MalformedKey),
        row[BlsPop](scheme, "uncompressed-flag-signature", vk, abc, sig.update(0, (sig(0) & 0x7f).toByte), MalformedSignature),
        row[BlsPop](scheme, "key-off-curve", offCurve(bls.codec.verifyingKey, ByteVector(0x80), 48), abc, sig, MalformedKey),
        row[BlsPop](scheme, "short-signature", vk, abc, sig.take(95), MalformedSignature),
        row[BlsPop](scheme, "key-not-in-G1", keyNotInG1, abc, sig, MalformedKey),
        row[BlsPop](scheme, "signature-not-in-G2", vk, abc, sigNotInG2, MalformedSignature),
        // two faults: every width in argument order, then the key's point, then the signature's rules
        row[BlsPop](scheme, "short-key-short-signature", vk.take(47), abc, sig.take(95), MalformedKey),
        row[BlsPop](scheme, "identity-key-short-signature", identityKey, abc, sig.take(95), MalformedSignature),
        row[BlsPop](scheme, "key-not-in-G1-signature-not-in-G2", keyNotInG1, abc, sigNotInG2, MalformedKey)
      )
    }

    ed25519(seed) ++
    ecdsa[P256Ecdsa]("P-256-ECDSA", nP256, p256, get(P256Ecdsa.signer.sign(p256.signing, abc)).bytes) ++
    ecdsa[Secp256k1Ecdsa]("secp256k1-ECDSA", nSecp256k1, k1, get(ecdsaSigner.sign(k1.signing, abc)).bytes) ++
    bipCases ++ taggedCases ++ ristretto ++ blsCases
  }

  // ---- key decoding: which typed error each decoder gives

  /**
   * A decoder's row: `"accepted"`, or the whole [[CryptoError]] as its view; `expected` checks the kind the case is
   * for.
   */
  private def keyRow(scheme: String, name: String, part: String, bytes: ByteVector, expected: Option[CryptoErrorKind])(
    decode: ByteVector => Either[CryptoError, ?]
  ): Json = {
    val refusal = decode(bytes).left.toOption
    val result = refusal.map(_.kind)
    FixtureViolation.ensure(expected == result, FixtureInvariant.KeyDecode(expected, result))
    Json.obj(
      "scheme" -> scheme.asJson,
      "name"   -> name.asJson,
      "part"   -> part.asJson,
      "bytes"  -> bytes.toHex.asJson,
      "result" -> refusal.fold("accepted".asJson)(e => Json.obj("error" -> WireJson.of(e)))
    )
  }

  /** Signing-key rows: a wrong length is `InvalidEncoding`; well-sized bytes that are no key are `InvalidKey`. */
  private def signingKeys[S](scheme: String, valid: ByteVector, invalid: List[(String, ByteVector)])(
    implicit C: SchemeCodec[S]
  ): List[Json] = {
    val row = (name: String, b: ByteVector, expected: Option[CryptoErrorKind]) =>
      keyRow(scheme, name, "signingKey", b, expected)(C.signingKey)
    List(
      row("valid", valid, None),
      row("short", valid.dropRight(1), Some(CryptoErrorKind.InvalidEncoding)),
      row("long", valid :+ 0.toByte, Some(CryptoErrorKind.InvalidEncoding)),
      row("empty", ByteVector.empty, Some(CryptoErrorKind.InvalidEncoding))
    ) ++ invalid.map { case (name, b) => row(name, b, Some(CryptoErrorKind.InvalidKey)) }
  }

  /** Verifying-key rows, as [[signingKeys]]. */
  private def verifyingKeys[S](scheme: String, valid: ByteVector, invalid: List[(String, ByteVector)])(
    implicit C: SchemeCodec[S]
  ): List[Json] = {
    val row = (name: String, b: ByteVector, expected: Option[CryptoErrorKind]) =>
      keyRow(scheme, name, "verifyingKey", b, expected)(C.verifyingKey)
    List(
      row("valid", valid, None),
      row("short", valid.dropRight(1), Some(CryptoErrorKind.InvalidEncoding)),
      row("long", valid :+ 0.toByte, Some(CryptoErrorKind.InvalidEncoding))
    ) ++ invalid.map { case (name, b) => row(name, b, Some(CryptoErrorKind.InvalidKey)) }
  }

  /** 33-byte keys over a valid key's x with a tag other than 02 or 03: SEC1 parsers take some of these tags. */
  private def badTags(vk: ByteVector): List[(String, ByteVector)] =
    List(0x00, 0x01, 0x04, 0x05, 0x06, 0x07, 0x82, 0xff).map(t => f"tag-$t%02x" -> (ByteVector(t.toByte) ++ vk.drop(1)))

  private val pSecp256k1: BigInt = BigInt("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", 16)
  private val pP256: BigInt = BigInt("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
  private val rBls: BigInt = BigInt("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", 16)

  /** The 65-byte SEC1 uncompressed form (`04 || x || y`) of a compressed key. */
  private def uncompressed(curveName: String, compressed: ByteVector): ByteVector = {
    val curve = org.bouncycastle.crypto.ec.CustomNamedCurves.getByName(curveName)
    ByteVector.view(curve.getCurve.decodePoint(compressed.toArray).getEncoded(false))
  }

  private def ecdsaKeys[S](scheme: String, curveName: String, n: BigInt, p: BigInt, kp: KeyPair[S])(
    implicit C: SchemeCodec[S]
  ): List[Json] =
    signingKeys[S](scheme, kp.signing.bytes, List("zero" -> ByteVector.low(32), "n" -> be32(n), "above-n" -> be32(n + 1))) ++
    verifyingKeys[S](
      scheme,
      kp.verifying.bytes,
      List("off-curve" -> offCurve(C.verifyingKey, ByteVector(0x02), 33), "x-is-p" -> (ByteVector(0x02) ++ be32(p))) ++
      badTags(kp.verifying.bytes)
    ) :+
    keyRow(scheme, "uncompressed", "verifyingKey", uncompressed(curveName, kp.verifying.bytes), Some(CryptoErrorKind.InvalidEncoding))(
      C.verifyingKey
    )

  private def schnorrKeys[S](scheme: String, kp: KeyPair[?])(implicit C: SchemeCodec[S]): List[Json] =
    signingKeys[S](scheme, kp.signing.bytes, List("zero" -> ByteVector.low(32), "n" -> be32(nSecp256k1))) ++
    verifyingKeys[S](
      scheme,
      kp.verifying.bytes,
      List("off-curve" -> offCurve(C.verifyingKey, ByteVector.empty, 32), "x-is-p" -> be32(pSecp256k1))
    )

  /** How every scheme's decoders classify signing and verifying keys (signing.md §4). */
  def keyDecoding(secp: Secp256k1, bls: Bls12381): List[Json] = {
    val instances = new Secp256k1.Instances(secp)
    import instances._
    val seed = CryptoVectors.seeds.head
    val ed = get(Ed25519.seedDerivation.fromSeed(seed))
    val icarus = get(Ed25519Bip32.icarus(Secret(seed.take(16)))).key.bytes
    val rist = get(Ristretto255Schnorr.seedDerivation.fromSeed(seed))
    val blsKp = get(bls.seedDerivation.fromSeed(seed))
    val bip = get(bip340SeedDerivation.fromSeed(seed))
    signingKeys[Ed25519]("Ed25519", ed.signing.bytes, Nil)(using Ed25519.codec) ++
    verifyingKeys[Ed25519]("Ed25519", ed.verifying.bytes, List("not-a-point" -> notAPoint))(using Ed25519.codec) ++
    signingKeys[Ed25519Bip32](
      "Ed25519-BIP32",
      icarus,
      List(
        "kl-not-multiple-of-8" -> icarus.update(0, (icarus(0) | 0x01).toByte),
        "kl-top-bit"           -> icarus.update(31, (icarus(31) | 0x80).toByte)
      )
    )(using Ed25519Bip32.codec) ++
    ecdsaKeys[P256Ecdsa]("P-256-ECDSA", "secp256r1", nP256, pP256, get(P256Ecdsa.seedDerivation.fromSeed(seed)))(using P256Ecdsa.codec) ++
    // P-256 has points at x = 0 (b is a square); secp256k1 has none (7 is not)
    List("x-zero" -> 0x02, "x-zero-odd" -> 0x03).map {
      case (name, tag) =>
        keyRow("P-256-ECDSA", name, "verifyingKey", ByteVector(tag.toByte) ++ ByteVector.low(32), None)(P256Ecdsa.codec.verifyingKey)
    } ++
    ecdsaKeys[Secp256k1Ecdsa]("secp256k1-ECDSA", "secp256k1", nSecp256k1, pSecp256k1, get(ecdsaSeedDerivation.fromSeed(seed))) ++
    schnorrKeys[Bip340]("BIP-340", bip) ++
    schnorrKeys[Secp256k1TaggedSchnorr]("secp256k1-tagged-Schnorr", bip) ++
    signingKeys[Ristretto255Schnorr]("ristretto255-Schnorr", rist.signing.bytes, List("zero" -> ByteVector.low(32), "l" -> le32(L)))(
      using Ristretto255Schnorr.codec
    ) ++
    verifyingKeys[Ristretto255Schnorr](
      "ristretto255-Schnorr",
      rist.verifying.bytes,
      List("identity" -> ByteVector.low(32), "non-canonical" -> (ByteVector(1) ++ ByteVector.low(31)))
    )(using Ristretto255Schnorr.codec) ++
    signingKeys[BlsPop]("BLS12-381-PoP", blsKp.signing.bytes, List("zero" -> ByteVector.low(32), "r" -> be32(rBls)))(using bls.codec) ++
    verifyingKeys[BlsPop](
      "BLS12-381-PoP",
      blsKp.verifying.bytes,
      List(
        "identity"          -> (ByteVector(0xc0) ++ ByteVector.low(47)),
        "uncompressed-flag" -> blsKp.verifying.bytes.update(0, (blsKp.verifying.bytes(0) & 0x7f).toByte),
        "off-curve"         -> offCurve(bls.codec.verifyingKey, ByteVector(0x80), 48),
        "not-in-G1"         -> BlsOffSubgroup.g1,
        // (0, 2): on the curve, of order 3
        "x-zero" -> (ByteVector(0x80) ++ ByteVector.low(47))
      )
    )(using bls.codec)
  }

  /** Proofs of possession for the shared seeds. */
  def blsPop(bls: Bls12381): List[Json] =
    CryptoVectors.seeds.map { seed =>
      val kp = get(bls.seedDerivation.fromSeed(seed))
      val proof = get(bls.popProve(kp.signing))
      FixtureViolation.ensure(bls.popVerify(kp.verifying, proof), FixtureInvariant.PopRejected)
      Json.obj(
        "signingKey"   -> kp.signing.bytes.toHex.asJson,
        "verifyingKey" -> kp.verifying.bytes.toHex.asJson,
        "proof"        -> proof.bytes.toHex.asJson
      )
    }

  // ---- VRF

  /** The whole refusal is checked, and the vectors pin it whole: its wire view. */
  private def vrfRow[S](name: String, vk: ByteVector, alpha: ByteVector, pi: ByteVector, expected: Option[VrfError])(
    implicit V: Vrf[S]
  ): Json = {
    val refusal = V.verifyBytes(vk, alpha, pi).left.toOption
    FixtureViolation.ensure(refusal == expected, FixtureInvariant.Vrf(expected, refusal))
    Json.obj(
      "suite"        -> V.name.asJson,
      "name"         -> name.asJson,
      "verifyingKey" -> vk.toHex.asJson,
      "alpha"        -> alpha.toHex.asJson,
      "pi"           -> pi.toHex.asJson,
      "result"       -> refusal.fold("valid".asJson)(WireJson.refusal(_))
    )
  }

  /** A non-canonical encoding (`y + p`) of a point of large order. */
  private val nonCanonicalPoint: ByteVector =
    (2 until 19)
      .map(y => (le32(BigInt(y)), le32(BigInt(y) + p25519)))
      .find { case (canonical, _) => edwards(canonical).exists(pt => !pt.multiplyByCofactor().isIdentity) }
      .map(_._2)
      .toRight(FixtureViolation(FixtureInvariant.MissingNonCanonicalPoint))
      .toTry
      .get

  private def vrfSuite[S](suite: Vrf.Suite)(implicit V: Vrf[S]): List[Json] = {
    val kp = get(Vrf.fromSeed[S](CryptoVectors.seeds.head))
    val vk = kp.verifying.bytes
    val pi = get(V.prove(kp.signing, abc))._1.bytes
    val (gamma, c, s) = (pi.take(32), pi.slice(32, 48), pi.drop(48))
    List(
      vrfRow[S]("valid", vk, abc, pi, None),
      vrfRow[S]("wrong-alpha", vk, abd, pi, Some(VrfError.ChallengeMismatch)),
      vrfRow[S]("flipped-challenge", vk, abc, gamma ++ c.update(0, (c(0) ^ 1).toByte) ++ s, Some(VrfError.ChallengeMismatch)),
      vrfRow[S]("s-plus-l", vk, abc, gamma ++ c ++ le32(leInt(s) + L), Some(VrfError.NonCanonicalScalar)),
      vrfRow[S]("gamma-not-a-point", vk, abc, notAPoint ++ c ++ s, Some(VrfError.InvalidGamma)),
      vrfRow[S]("key-not-a-point", notAPoint, abc, pi, Some(VrfError.InvalidPublicKey)),
      vrfRow[S]("key-non-canonical", nonCanonicalPoint, abc, pi, Some(VrfError.InvalidPublicKey)),
      vrfRow[S]("key-identity", smallOrder.head, abc, pi, Some(VrfError.SmallOrderPublicKey)),
      vrfRow[S]("key-order-8", smallOrder(4), abc, pi, Some(VrfError.SmallOrderPublicKey)),
      vrfRow[S]("short-key", vk.take(31), abc, pi, Some(VrfError.Malformed(VrfError.Subject.PublicKey(suite), 32, 31))),
      vrfRow[S]("short-proof", vk, abc, pi.take(79), Some(VrfError.Malformed(VrfError.Subject.Proof(suite), 80, 79))),
      // the proof's width is measured before the key's (vrf.md §3)
      vrfRow[S]("short-key-and-proof", vk.take(31), abc, pi.take(79), Some(VrfError.Malformed(VrfError.Subject.Proof(suite), 80, 79)))
    )
  }

  def vrf: List[Json] =
    vrfSuite[EcVrfTai](Vrf.Suite.Tai) ++ vrfSuite[EcVrfEll2](Vrf.Suite.Ell2) ++ vrfSuite[EcVrfDraft03](Vrf.Suite.Draft03)

  private def vrfKeyRow[S](name: String, bytes: ByteVector, expected: Option[VrfError])(implicit V: Vrf[S]): Json = {
    val refusal = V.signingKey(bytes).left.toOption
    FixtureViolation.ensure(refusal == expected, FixtureInvariant.Vrf(expected, refusal))
    Json.obj(
      "suite"  -> V.name.asJson,
      "name"   -> name.asJson,
      "bytes"  -> bytes.toHex.asJson,
      "result" -> refusal.fold("accepted".asJson)(WireJson.refusal(_))
    )
  }

  private def vrfKeys[S](suite: Vrf.Suite)(implicit V: Vrf[S]): List[Json] = {
    val sk = get(Vrf.fromSeed[S](CryptoVectors.seeds.head)).signing.bytes
    def width(actual: Long) = Some(VrfError.Malformed(VrfError.Subject.SigningKey(suite), sk.size, actual))
    List(
      vrfKeyRow[S]("valid", sk, None),
      vrfKeyRow[S]("short", sk.dropRight(1), width(sk.size - 1)),
      vrfKeyRow[S]("long", sk :+ 0.toByte, width(sk.size + 1)),
      vrfKeyRow[S]("empty", ByteVector.empty, width(0))
    )
  }

  /** How every suite decodes signing keys; a draft-03 key whose stored public key is another seed's is `KeyMismatch`. */
  def vrfKeyDecoding: List[Json] = {
    val other = get(Vrf.fromSeed[EcVrfDraft03](CryptoVectors.seeds(1))).signing.bytes
    val sk = get(Vrf.fromSeed[EcVrfDraft03](CryptoVectors.seeds.head)).signing.bytes
    vrfKeys[EcVrfTai](Vrf.Suite.Tai) ++ vrfKeys[EcVrfEll2](Vrf.Suite.Ell2) ++ vrfKeys[EcVrfDraft03](Vrf.Suite.Draft03) :+
    vrfKeyRow[EcVrfDraft03]("other-public-key", sk.take(32) ++ other.drop(32), Some(VrfError.KeyMismatch))
  }
}

/**
 * BLS12-381 points on the curves but outside the order-r subgroups, from ethereum/bls12-381-tests v0.1.2
 * (`deserialization_fails_not_in_G1`, `deserialization_fails_not_in_G2`): each SDK's decoder refuses them as it refuses a
 * non-point (`NotInGroup`).
 */
private[crypto] object BlsOffSubgroup {
  val g1: ByteVector = hex"8123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  val g2: ByteVector =
    hex"8123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
