package xyz.kd5ujc.crypto

import cats.syntax.all._

import xyz.kd5ujc.core.hash.{Hasher, Keccak256, Sha256}
import xyz.kd5ujc.crypto.signing._
import xyz.kd5ujc.models.crypto_errors.{EcrecoverError => Refusal, EcrecoverKeyFault => Fault}
import xyz.kd5ujc.models.{crypto_errors => wire}

import io.circe.Json
import io.circe.syntax._
import org.bouncycastle.crypto.ec.CustomNamedCurves
import scodec.bits.{ByteVector, hex}

/**
 * What an ecrecover row's call gives: an address, no key, or the whole refusal's wire view (its subject, its reason
 * and the reason's payload). Each row is written for one, found apart from the reference, and checked against what
 * the reference gives.
 */
private[crypto] enum EcrecoverOutcome {
  case Recovers(address: ByteVector)
  case NoKey
  case Refused(error: wire.CryptoError)
}

/**
 * The `ecrecover` section of signing_v3.json (jlvm.md section 6): recoveries from the secp256k1-ECDSA signatures of
 * [[CryptoVectors.seeds]], go-ethereum's precompile example, the signatures that recover no key, and each malformed
 * length and recovery ID; then public keys' addresses and each key fault. Every row's outcome is the reference's, and
 * each is checked against the outcome the row is written for: an address computed here with BouncyCastle's curve
 * arithmetic and Keccak-256 (`r^-1 (s R - e G)`, then the last 20 bytes of the key's hash), or the exact refusal.
 */
object EcrecoverVectors {
  import EcrecoverOutcome._

  private val curve = CustomNamedCurves.getByName("secp256k1")
  private val n: BigInt = Secp256k1.Order
  private val p: BigInt = curve.getCurve.getField.getCharacteristic

  private def be32(i:      BigInt): ByteVector = ByteVector(i.toByteArray).takeRight(32).padLeft(32)
  private def signature(r: BigInt, s: BigInt, v: Int): ByteVector = be32(r) ++ be32(s) :+ v.toByte

  private def get[A](e: Either[CryptoError, A]): A = e.leftMap(CryptoFixtureFailure(_)).toTry.get

  private def outcome(e: Ecrecover.Error): EcrecoverOutcome = Refused(CryptoError.view(e.toCryptoError))

  /** A refusal of the digest, of the signature, or of a public key, as the row must record it. */
  private def ofDigest(r: Refusal): EcrecoverOutcome =
    Refused(wire.CryptoError.InvalidEncoding(wire.CryptoSubject.EcrecoverDigest, wire.CryptoEncodingReason.Recovery(r)))

  private def ofSignature(r: Refusal): EcrecoverOutcome =
    Refused(wire.CryptoError.InvalidEncoding(wire.CryptoSubject.EcrecoverSignature, wire.CryptoEncodingReason.Recovery(r)))

  private def ofKey(fault: Fault): EcrecoverOutcome =
    Refused(wire.CryptoError.InvalidKey(wire.CryptoKeyReason.Recovery(Refusal.InvalidPublicKey(fault))))

  /** The address of an uncompressed key (`04 ‖ x ‖ y`): Keccak-256 of `x ‖ y`, its last 20 bytes. */
  private def keyAddress(uncompressed: ByteVector): ByteVector =
    Hasher[Keccak256].digest(uncompressed.drop(1)).bytes.takeRight(20)

  /** The address `r^-1 (s R - e G)` recovers, `R` the point of x-coordinate `r` and y parity `parity`, `e` reduced. */
  private def recovered(e: BigInt, r: BigInt, s: BigInt, parity: Int): ByteVector = {
    val big = curve.getCurve.decodePoint((ByteVector(0x02 + parity) ++ be32(r)).toArray)
    val rInv = r.modInverse(n)
    val q = big.multiply((s * rInv).mod(n).bigInteger).subtract(curve.getG.multiply((e * rInv).mod(n).bigInteger))
    keyAddress(ByteVector.view(q.normalize().getEncoded(false)))
  }

  private def digestScalar(digest: ByteVector): BigInt = BigInt(1, digest.toArray).mod(n)

  private def checked(name: String, expected: EcrecoverOutcome, actual: EcrecoverOutcome): Unit =
    FixtureViolation.ensure(expected == actual, FixtureInvariant.Ecrecover(name, expected, actual))

  private def refusal(e: Ecrecover.Error): Json = Json.obj("error" -> WireJson.of(e.toCryptoError))

  private def address(a: ByteVector): Json = Json.obj("address" -> a.toHex.asJson)

  /** A recovery row: the reference's result, which must be the outcome the row is written for. */
  def recovery(name: String, digest: ByteVector, sig: ByteVector, expected: EcrecoverOutcome): Json = {
    val result = Ecrecover.recover(digest, sig)
    checked(name, expected, result.fold(outcome, _.fold(NoKey)(Recovers(_))))
    Json.obj(
      "name"      -> name.asJson,
      "digest"    -> digest.toHex.asJson,
      "signature" -> sig.toHex.asJson,
      "result"    -> result.fold(refusal, _.fold("noKey".asJson)(address))
    )
  }

  /** A public-key row: the reference's address of the key, or its refusal. */
  def publicKey(name: String, key: ByteVector, expected: EcrecoverOutcome): Json = {
    val result = Ecrecover.address(key)
    checked(name, expected, result.fold(outcome, Recovers(_)))
    Json.obj("name" -> name.asJson, "publicKey" -> key.toHex.asJson, "result" -> result.fold(refusal, address))
  }

  /** The uncompressed form of a compressed key. */
  private def uncompressed(key: ByteVector): ByteVector = ByteVector.view(curve.getCurve.decodePoint(key.toArray).getEncoded(false))

  def build(secp: Secp256k1): Json = {
    val keys = CryptoVectors.seeds.map(seed => get(secp.ecdsaSeedDerivation.fromSeed(seed)))
    val message = hex"616263"
    val digest = Hasher[Sha256].digest(message).bytes

    // each key's signature over SHA-256("abc"), at both parities, as v = 27 and 28 and as v = 0 and 1: one parity
    // recovers the signer, and each v recovers what its parity's point gives
    val signed = keys.zipWithIndex.flatMap {
      case (kp, i) =>
        val rs = get(secp.ecdsaSigner.sign(kp.signing, message)).bytes
        val (r, s) = (BigInt(1, rs.take(32).toArray), BigInt(1, rs.drop(32).toArray))
        val byParity = List(0, 1).map(recovered(digestScalar(digest), r, s, _))
        val signer = keyAddress(uncompressed(kp.verifying.bytes))
        FixtureViolation.ensure(byParity.count(_ == signer) == 1, FixtureInvariant.EcrecoverSigner(i))
        List(27, 28, 0, 1).map(v => recovery(s"seed $i, v = $v", digest, rs :+ v.toByte, Recovers(byParity(v % 27))))
    }

    // go-ethereum core/vm/testdata/precompiles/ecRecover.json "ValidKey": its s is high, so it recovers nothing here;
    // its low-s twin (n - s, the other parity) recovers its address
    val gethDigest = hex"18c547e4f7b0f325ad1e56f57e26c745b09a3e503d86e00e5255ff7f715d3d1c"
    val gethR = BigInt("73b1693892219d736caba55bdb67216e485557ea6b6af75f37096c9aa6a5a75f", 16)
    val gethS = BigInt("eeb940b1d03b21e36b0e47e79769f095fe2ab855bd91e3a38756b7d75a9c4549", 16)
    val gethAddress = hex"a94f5374fce5edbc8e2a8697c15331677e6ebf0b"
    val one = be32(1)
    val gx = BigInt(curve.getG.normalize().getAffineXCoord.toBigInteger)
    val gethLow = recovered(digestScalar(gethDigest), gethR, n - gethS, 0)
    FixtureViolation.ensure(gethLow == gethAddress, FixtureInvariant.EcrecoverPrecompile)
    // r = Gx and s = 1 over e = 1: R = G (even y) recovers r^-1 (G - G), the identity, and R = -G (odd y) recovers
    // r^-1 (-G - G); a digest of n + 1 is e = 1 too
    val oddR = recovered(1, gx, 1, 1)
    val noPoint = BigInt(5)
    // x = 5 is no point's x-coordinate: 5^3 + 7 is a quadratic nonresidue mod p (Euler's criterion)
    FixtureViolation.ensure((noPoint.pow(3) + 7).modPow((p - 1) / 2, p) == p - 1, FixtureInvariant.MissingOffCurvePoint)
    val wellFormed = List(
      recovery("go-ethereum ValidKey, low-s twin", gethDigest, signature(gethR, n - gethS, 27), Recovers(gethAddress)),
      recovery("go-ethereum ValidKey, high s", gethDigest, signature(gethR, gethS, 28), NoKey),
      recovery("s = n / 2", gethDigest, signature(gethR, n / 2, 27), Recovers(recovered(digestScalar(gethDigest), gethR, n / 2, 0))),
      recovery("s = n / 2 + 1", gethDigest, signature(gethR, n / 2 + 1, 27), NoKey),
      recovery("r = 0", gethDigest, signature(0, n - gethS, 27), NoKey),
      recovery("s = 0", gethDigest, signature(gethR, 0, 27), NoKey),
      recovery("r = n", gethDigest, signature(n, n - gethS, 27), NoKey),
      recovery("s = n", gethDigest, signature(gethR, n, 27), NoKey),
      recovery("r = p - 1", gethDigest, signature(p - 1, n - gethS, 27), NoKey),
      recovery("r is no point's x", gethDigest, signature(noPoint, n - gethS, 28), NoKey),
      // R = G, s = 1, e = 1: s R - e G is the identity
      recovery("recovers the identity", one, signature(gx, 1, 27), NoKey),
      // the digest is reduced mod n: n + 1 recovers what 1 does
      recovery("digest n + 1", be32(n + 1), signature(gx, 1, 28), Recovers(oddR)),
      recovery("digest 1", one, signature(gx, 1, 28), Recovers(oddR))
    )

    val low = signature(gethR, n - gethS, 27)
    val malformed = List(
      recovery("empty digest", ByteVector.empty, low, ofDigest(Refusal.DigestLength(0))),
      recovery("31-byte digest", gethDigest.drop(1), low, ofDigest(Refusal.DigestLength(31))),
      recovery("33-byte digest", gethDigest :+ 0.toByte, low, ofDigest(Refusal.DigestLength(33))),
      recovery("empty signature", gethDigest, ByteVector.empty, ofSignature(Refusal.SignatureLength(0))),
      recovery("64-byte signature", gethDigest, low.dropRight(1), ofSignature(Refusal.SignatureLength(64))),
      recovery("66-byte signature", gethDigest, low :+ 27.toByte, ofSignature(Refusal.SignatureLength(66))),
      recovery("v = 2", gethDigest, low.dropRight(1) :+ 2.toByte, ofSignature(Refusal.InvalidRecoveryId(2))),
      recovery("v = 26", gethDigest, low.dropRight(1) :+ 26.toByte, ofSignature(Refusal.InvalidRecoveryId(26))),
      recovery("v = 29", gethDigest, low.dropRight(1) :+ 29.toByte, ofSignature(Refusal.InvalidRecoveryId(29))),
      recovery("v = 255", gethDigest, low.dropRight(1) :+ 0xff.toByte, ofSignature(Refusal.InvalidRecoveryId(255))),
      // several faults: the digest's length, then the signature's, then v
      recovery("31-byte digest and 64-byte signature", gethDigest.drop(1), low.dropRight(1), ofDigest(Refusal.DigestLength(31))),
      recovery("31-byte digest and v = 29", gethDigest.drop(1), low.dropRight(1) :+ 29.toByte, ofDigest(Refusal.DigestLength(31))),
      // v = 29 at byte 64 and at the end: the length is refused first, wherever a reader takes v from
      recovery(
        "66-byte signature with v = 29 at byte 64 and at its end",
        gethDigest,
        low.dropRight(1) ++ ByteVector(29, 29),
        ofSignature(Refusal.SignatureLength(66))
      )
    )

    val compressed = keys.map(_.verifying.bytes)
    val g = ByteVector.view(curve.getG.getEncoded(true))
    val gFull = ByteVector.view(curve.getG.getEncoded(false))
    val offCurve = gFull.dropRight(32) ++ be32(BigInt(1, gFull.takeRight(32).toArray) + 1)
    // the address of the key whose secret is 1, as Ethereum's tooling gives it
    val gAddress = hex"7e5f4552091a69125d5dfcb7b8c2659029395bdf"
    FixtureViolation.ensure(keyAddress(gFull) == gAddress, FixtureInvariant.EcrecoverGeneratorAddress)
    // coordinates of p or more that reduce mod p to a point: (1, sqrt 8), and (x, 1) with x a cube root of 1 - 7
    // (p = 7 mod 9, so a^((p + 2) / 9) is a cube root of any cubic residue a); a decoder that reduces them accepts them
    val sqrt8 = BigInt(8).modPow((p + 1) / 4, p)
    val cubeRoot = (BigInt(1) - 7).mod(p).modPow((p + 2) / 9, p)
    FixtureViolation.ensure(
      sqrt8.pow(2).mod(p) == 8 && (cubeRoot.pow(3) + 7).mod(p) == 1 && p + 1 < BigInt(2).pow(256),
      FixtureInvariant.EcrecoverReducedPoint
    )
    val publicKeys =
      (g :: compressed).zipWithIndex.flatMap {
        case (k, i) =>
          val name = if (i == 0) "G" else s"seed ${i - 1}"
          val expected = Recovers(keyAddress(uncompressed(k)))
          List(publicKey(s"$name, compressed", k, expected), publicKey(s"$name, uncompressed", uncompressed(k), expected))
      } ++ List(
        publicKey("empty", ByteVector.empty, ofKey(Fault.Length(0))),
        publicKey("SEC1 identity 00", hex"00", ofKey(Fault.Length(1))),
        publicKey("32 bytes", g.drop(1), ofKey(Fault.Length(32))),
        publicKey("34 bytes", g :+ 0.toByte, ofKey(Fault.Length(34))),
        publicKey("64 bytes", gFull.drop(1), ofKey(Fault.Length(64))),
        publicKey("66 bytes", gFull :+ 0.toByte, ofKey(Fault.Length(66)))
      ) ++ List(0x00, 0x01, 0x04, 0x05, 0x06, 0x07).map { tag =>
        publicKey(f"33 bytes tagged $tag%02x", ByteVector(tag.toByte) ++ g.drop(1), ofKey(Fault.Prefix(tag, 33)))
      } ++ List(0x00, 0x02, 0x03, 0x05, 0x06, 0x07).map { tag =>
        publicKey(f"65 bytes tagged $tag%02x", ByteVector(tag.toByte) ++ gFull.drop(1), ofKey(Fault.Prefix(tag, 65)))
      } ++ List(
        publicKey("compressed, x of no point", hex"02" ++ be32(noPoint), ofKey(Fault.NotOnCurve)),
        publicKey("compressed, x = p", hex"03" ++ be32(p), ofKey(Fault.NotOnCurve)),
        publicKey("uncompressed, G with y + 1", offCurve, ofKey(Fault.NotOnCurve)),
        publicKey("uncompressed, (0, 0)", hex"04" ++ ByteVector.low(64), ofKey(Fault.NotOnCurve)),
        publicKey("uncompressed, x = p", hex"04" ++ be32(p) ++ gFull.takeRight(32), ofKey(Fault.NotOnCurve)),
        publicKey("compressed, x = p + 1, which reduces to a point's x", hex"02" ++ be32(p + 1), ofKey(Fault.NotOnCurve)),
        publicKey("uncompressed, x = p + 1, which reduces to a point", hex"04" ++ be32(p + 1) ++ be32(sqrt8), ofKey(Fault.NotOnCurve)),
        publicKey("uncompressed, y = p + 1, which reduces to a point", hex"04" ++ be32(cubeRoot) ++ be32(p + 1), ofKey(Fault.NotOnCurve))
      )

    Json.obj("recoveries" -> (signed ++ wellFormed ++ malformed).asJson, "publicKeys" -> publicKeys.asJson)
  }
}
