package xyz.kd5ujc.crypto.signing

import cats.syntax.all._

import xyz.kd5ujc.core.canonical.WireProjection
import xyz.kd5ujc.core.hash.{Hasher, Keccak256}
import xyz.kd5ujc.crypto.signing.CryptoError.{EncodingReason, KeyReason, Subject}
import xyz.kd5ujc.models.{crypto_errors => wire}

import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.math.ec.{ECAlgorithms, ECPoint}
import scodec.bits.ByteVector

/**
 * Ethereum's signer recovery (`ecrecover`, yellow paper Appendix F) over secp256k1, in BouncyCastle: the address whose
 * key made an ECDSA signature over a 32-byte digest. Verification only: every input is public.
 *
 * Stricter than the EVM precompile, as OpenZeppelin's `ECDSA.recover` is: a high-`s` signature (EIP-2) recovers
 * nothing, so a signature cannot be re-encoded into a second valid one. Wallets sign with low `s`.
 */
object Ecrecover {

  /**
   * Why bytes are not a public key. A key is SEC1's compressed form (`02` or `03`, then x: 33 bytes) or its uncompressed
   * form (`04`, then x and y: 65 bytes). SEC1's identity (`00`), X9.62's hybrid forms (`06`, `07`) and the compact form
   * of RustCrypto's `sec1` crate (`05`, then x) are not keys.
   */
  enum KeyFault {

    /** Neither 33 nor 65 bytes. */
    case Length(actual: Long)

    /** A first byte that is not the tag of the form of that length. */
    case Prefix(actual: Int, length: Long)

    /** A well-formed encoding of no point of the curve, with the decoder's refusal. */
    case NotOnCurve(cause: Throwable)
  }

  object KeyFault {

    /** The fault as the schema writes it: the decoder's refusal stays native. */
    given WireProjection[KeyFault, wire.EcrecoverKeyFault] = {
      case Length(actual)         => wire.EcrecoverKeyFault.Length(actual)
      case Prefix(actual, length) => wire.EcrecoverKeyFault.Prefix(actual, length)
      case NotOnCurve(_)          => wire.EcrecoverKeyFault.NotOnCurve
    }
  }

  enum Error {
    case DigestLength(actual: Long)
    case SignatureLength(actual: Long)
    case InvalidRecoveryId(actual: Int)
    case InvalidPublicKey(fault: KeyFault)

    def message: String = this match {
      case DigestLength(actual)      => s"the digest is $DigestSize bytes, got $actual"
      case SignatureLength(actual)   => s"a signature is $SignatureSize bytes (r ‖ s ‖ v), got $actual"
      case InvalidRecoveryId(actual) => s"v is 27 or 28 (or 0 or 1), got $actual"
      case InvalidPublicKey(_)       => "not a secp256k1 public key"
    }

    def toCryptoError: CryptoError = this match {
      case DigestLength(_) => CryptoError.InvalidEncoding(Subject.EcrecoverDigest, EncodingReason.Recovery(this))
      case SignatureLength(_) | InvalidRecoveryId(_) =>
        CryptoError.InvalidEncoding(Subject.EcrecoverSignature, EncodingReason.Recovery(this))
      case InvalidPublicKey(_) => CryptoError.InvalidKey(KeyReason.Recovery(this))
    }
  }

  object Error {

    /** The refusal as the schema writes it (`ecrecover-error`). */
    given WireProjection[Error, wire.EcrecoverError] = {
      case DigestLength(actual)      => wire.EcrecoverError.DigestLength(actual)
      case SignatureLength(actual)   => wire.EcrecoverError.SignatureLength(actual)
      case InvalidRecoveryId(actual) => wire.EcrecoverError.InvalidRecoveryId(actual)
      case InvalidPublicKey(fault)   => wire.EcrecoverError.InvalidPublicKey(WireProjection[KeyFault, wire.EcrecoverKeyFault].wire(fault))
    }

    /** `e`'s wire view. */
    def view(e: Error): wire.EcrecoverError = WireProjection[Error, wire.EcrecoverError].wire(e)
  }

  val DigestSize: Int = 32
  val SignatureSize: Int = 65
  val AddressSize: Int = 20
  val CompressedKeySize: Long = 33
  val UncompressedKeySize: Long = 65

  private val params = CustomNamedCurves.getByName("secp256k1")
  private val curve = params.getCurve
  private val N: BigInt = Secp256k1.Order
  private val HalfN: BigInt = N / 2

  /**
   * `signature` is `r ‖ s ‖ v` (65 bytes), `v` in {27, 28} or {0, 1}. Wrong sizes or another `v` are malformed (`Left`).
   * A well-formed signature that recovers no key is `Right(None)`: `r` or `s` zero or not below the order, a high `s`,
   * or an `r` that is no point's x-coordinate.
   */
  def recover(digest: ByteVector, signature: ByteVector): Either[Error, Option[ByteVector]] =
    for {
      _ <- widths(digest.size, signature.size)
      v = signature(64) & 0xff
      parity <- v match {
        case 0 | 27 => 0.asRight
        case 1 | 28 => 1.asRight
        case other  => Error.InvalidRecoveryId(other).asLeft
      }
    } yield {
      val r = BigInt(1, signature.take(32).toArray)
      val s = BigInt(1, signature.slice(32, 64).toArray)
      Option
        .when(r > 0 && r < N && s > 0 && s <= HalfN)(())
        .flatMap(_ => point(r, parity))
        .map { big =>
          val e = BigInt(1, digest.toArray).mod(N)
          val rInv = r.modInverse(N)
          // Q = r^-1 (s·R - e·G)
          ECAlgorithms
            .sumOfTwoMultiplies(big, (s * rInv).mod(N).bigInteger, params.getG, (-e * rInv).mod(N).bigInteger)
            .normalize()
        }
        .filterNot(_.isInfinity)
        .map(addressOf)
    }

  /**
   * [[recover]]'s width checks, on the lengths alone: the digest's, then the signature's. A binding that takes a
   * caller's buffers measures them with this before it copies either, so a call refused for a width copies nothing.
   */
  def widths(digest: Long, signature: Long): Either[Error, Unit] =
    Either.cond(digest == DigestSize.toLong, (), Error.DigestLength(digest)) >>
    Either.cond(signature == SignatureSize.toLong, (), Error.SignatureLength(signature))

  /**
   * [[address]]'s first check, on the length alone: 33 or 65 bytes. A binding that takes a caller's buffer measures it
   * with this before it copies it, so a key refused for its length is never copied.
   */
  def keyLength(length: Long): Either[Error, Unit] =
    Either.cond(length == CompressedKeySize || length == UncompressedKeySize, (), Error.InvalidPublicKey(KeyFault.Length(length)))

  /** The point with x-coordinate `r` and the given y parity, if there is one. */
  private def point(r: BigInt, parity: Int): Option[ECPoint] =
    Either
      .catchNonFatal(curve.decodePoint((ByteVector(0x02 + parity) ++ ByteVector(r.toByteArray).takeRight(32).padLeft(32)).toArray))
      .toOption

  /** An Ethereum address: the last 20 bytes of Keccak-256 over the uncompressed key's `x ‖ y`. */
  private def addressOf(key: ECPoint): ByteVector =
    Hasher[Keccak256].digest(ByteVector.view(key.normalize().getEncoded(false)).drop(1)).bytes.takeRight(AddressSize.toLong)

  /**
   * The address of a public key: SEC1's compressed form (33 bytes, `02` or `03`) or its uncompressed form (65 bytes,
   * `04`) of a point of the curve. BouncyCastle's decoder also reads SEC1's identity (`00`) and X9.62's hybrid forms
   * (`06`, `07`), which are not keys, so the form is checked before it runs; a point it then decodes is never the
   * identity.
   */
  def address(key: ByteVector): Either[Error, ByteVector] =
    keyForm(key)
      .flatMap(_ => Either.catchNonFatal(curve.decodePoint(key.toArray)).leftMap(KeyFault.NotOnCurve(_)))
      .bimap(Error.InvalidPublicKey(_), addressOf)

  private def keyForm(key: ByteVector): Either[KeyFault, Unit] =
    (key.size, key.headOption.map(_ & 0xff)) match {
      case (CompressedKeySize, Some(0x02 | 0x03)) | (UncompressedKeySize, Some(0x04)) => ().asRight
      case (CompressedKeySize | UncompressedKeySize, Some(prefix))                    => KeyFault.Prefix(prefix, key.size).asLeft
      case (length, _)                                                                => KeyFault.Length(length).asLeft
    }
}
