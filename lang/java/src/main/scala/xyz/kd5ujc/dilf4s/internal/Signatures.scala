package xyz.kd5ujc.dilf4s.internal

import cats.syntax.all._

import scala.jdk.CollectionConverters._

import xyz.kd5ujc.core.canonical.CanonicalValue
import xyz.kd5ujc.core.hash.Hasher
import xyz.kd5ujc.crypto.bls.{Bls12381, BlsPop}
import xyz.kd5ujc.crypto.kes.{CardanoSumKes, KesProduct, KesSum}
import xyz.kd5ujc.crypto.keys._
import xyz.kd5ujc.crypto.sigma.{Secp256k1Group, Sigma, SigmaError, SigmaProp}
import xyz.kd5ujc.crypto.signing._
import xyz.kd5ujc.crypto.vrf.Vrf
import xyz.kd5ujc.dilf4s.error.{
  CryptoError => JCryptoError,
  HostType,
  KesError => JKesError,
  KeyError => JKeyError,
  SigmaError => JSigmaError,
  VrfError => JVrfError
}
import xyz.kd5ujc.dilf4s.{Result, Signing}

import scodec.bits.ByteVector

/**
 * Signatures, key derivation, VRFs, KES and sigma verification for the Java API. secp256k1 and BLS12-381 take the
 * backend the caller loaded (`Secp256k1.load[F]`, `Bls12381.load[F]`): given it, each call is pure. Byte arrays in are
 * copied (a signature verification measures them first, uncopied); arrays out are fresh.
 */
object Signatures {

  private def bv(a: Array[Byte]): ByteVector = ByteVector(a)

  /** The caller's array uncopied, for measuring alone: a Java array's length never changes. */
  private def size(a: Array[Byte]): ByteVector = ByteVector.view(a)

  private def crypto[A](e: Either[CryptoError, A]): Result[A, JCryptoError] = Values.result(e.left.map(Errors.cryptoError))
  private def keys[A](e:   Either[KeyError, A]): Result[A, JKeyError] = Values.result(e.left.map(Errors.keyError))

  private def pair[S](p: KeyPair[S]): Signing.KeyPair = new Signing.KeyPair(p.signing.bytes.toArray, p.verifying.bytes.toArray)

  private def verifyWith[S](codec: SchemeCodec[S], verifier: Verifier[S])(
    key:       Array[Byte],
    message:   Array[Byte],
    signature: Array[Byte]
  ): Result[java.lang.Boolean, JCryptoError] =
    crypto(
      // every width first, measured uncopied, so a malformed call copies nothing
      SchemeCodec.measureAny(codec)(size(key), size(message), size(signature)) >>
      SchemeCodec.verifyAnyBytes(codec, verifier)(bv(key), bv(message), bv(signature)).map(java.lang.Boolean.valueOf)
    )

  private def signWith[S](codec: SchemeCodec[S], signer: Signer[S])(
    key:     Array[Byte],
    message: Array[Byte]
  ): Result[Array[Byte], JCryptoError] =
    crypto(codec.signingKey(bv(key)).flatMap(k => signer.sign(k, bv(message))).map(_.bytes.toArray))

  private def publicKeyWith[S](codec: SchemeCodec[S], p: PublicKeyOf[S])(key: Array[Byte]): Result[Array[Byte], JCryptoError] =
    crypto(codec.signingKey(bv(key)).map(k => p.verifyingKey(k).bytes.toArray))

  private def checkKey[S](codec: SchemeCodec[S])(key: Array[Byte]): Result[Array[Byte], JCryptoError] =
    crypto(codec.verifyingKey(bv(key)).map(_.bytes.toArray))

  // ---- Ed25519 (RFC 8032 keys; ZIP-215, RFC 8032 strict and libsodium verification)

  def ed25519Verify(k: Array[Byte], m: Array[Byte], s: Array[Byte]): Result[java.lang.Boolean, JCryptoError] =
    verifyWith(Ed25519.codec, Ed25519.verifier)(k, m, s)
  def ed25519VerifyStrict(k: Array[Byte], m: Array[Byte], s: Array[Byte]): Result[java.lang.Boolean, JCryptoError] =
    verifyWith(Ed25519.codec, Ed25519.strictVerifier)(k, m, s)
  def ed25519VerifyLibsodium(k: Array[Byte], m: Array[Byte], s: Array[Byte]): Result[java.lang.Boolean, JCryptoError] =
    verifyWith(Ed25519.codec, Ed25519.libsodiumVerifier)(k, m, s)
  def ed25519Sign(k:      Array[Byte], m: Array[Byte]): Result[Array[Byte], JCryptoError] = signWith(Ed25519.codec, Ed25519.signer)(k, m)
  def ed25519PublicKey(k: Array[Byte]): Result[Array[Byte], JCryptoError] = publicKeyWith(Ed25519.codec, Ed25519.publicKeyOf)(k)
  def ed25519FromSeed(seed: Array[Byte]): Result[Signing.KeyPair, JCryptoError] = crypto(
    Ed25519.seedDerivation.fromSeed(bv(seed)).map(pair)
  )
  def ed25519CheckKey(k: Array[Byte]): Result[Array[Byte], JCryptoError] = checkKey(Ed25519.codec)(k)

  // ---- P-256 ECDSA over SHA-256, RFC 6979 nonces, low S

  def p256Verify(k: Array[Byte], m: Array[Byte], s: Array[Byte]): Result[java.lang.Boolean, JCryptoError] =
    verifyWith(P256Ecdsa.codec, P256Ecdsa.verifier)(k, m, s)
  def p256Sign(k:        Array[Byte], m: Array[Byte]): Result[Array[Byte], JCryptoError] = signWith(P256Ecdsa.codec, P256Ecdsa.signer)(k, m)
  def p256PublicKey(k:   Array[Byte]): Result[Array[Byte], JCryptoError] = publicKeyWith(P256Ecdsa.codec, P256Ecdsa.publicKeyOf)(k)
  def p256FromSeed(seed: Array[Byte]): Result[Signing.KeyPair, JCryptoError] = crypto(P256Ecdsa.seedDerivation.fromSeed(bv(seed)).map(pair))
  def p256CheckKey(k:    Array[Byte]): Result[Array[Byte], JCryptoError] = checkKey(P256Ecdsa.codec)(k)

  // ---- ristretto255 Schnorr (signing takes the caller's 32 bytes of nonce randomness)

  def ristrettoVerify(k: Array[Byte], m: Array[Byte], s: Array[Byte]): Result[java.lang.Boolean, JCryptoError] =
    verifyWith(Ristretto255Schnorr.codec, Ristretto255Schnorr.verifier)(k, m, s)
  def ristrettoSign(k: Array[Byte], m: Array[Byte], randomness: Array[Byte]): Result[Array[Byte], JCryptoError] =
    crypto(
      Ristretto255Schnorr.codec
        .signingKey(bv(k))
        .flatMap(Ristretto255Schnorr.signWithRandomness(_, bv(m), bv(randomness)))
        .map(_.bytes.toArray)
    )
  def ristrettoPublicKey(k: Array[Byte]): Result[Array[Byte], JCryptoError] =
    publicKeyWith(Ristretto255Schnorr.codec, Ristretto255Schnorr.publicKeyOf)(k)
  def ristrettoFromSeed(seed: Array[Byte]): Result[Signing.KeyPair, JCryptoError] =
    crypto(Ristretto255Schnorr.seedDerivation.fromSeed(bv(seed)).map(pair))
  def ristrettoCheckKey(k: Array[Byte]): Result[Array[Byte], JCryptoError] = checkKey(Ristretto255Schnorr.codec)(k)
  val RistrettoRandomnessLength: Int = Ristretto255Schnorr.RandomnessLength

  // ---- Ed25519-BIP32 (Icarus, Cardano's extended keys)

  def icarusVerify(k: Array[Byte], m: Array[Byte], s: Array[Byte]): Result[java.lang.Boolean, JCryptoError] =
    verifyWith(Ed25519Bip32.codec, Ed25519Bip32.verifier)(k, m, s)
  def icarusSign(k: Array[Byte], m: Array[Byte]): Result[Array[Byte], JCryptoError] =
    signWith(Ed25519Bip32.codec, Ed25519Bip32.signer)(k, m)
  def icarusPublicKey(k: Array[Byte]): Result[Array[Byte], JCryptoError] = publicKeyWith(Ed25519Bip32.codec, Ed25519Bip32.publicKeyOf)(k)

  private def extended[S](e: ExtendedKey[S]): Signing.ExtendedKey = new Signing.ExtendedKey(e.key.bytes.toArray, e.chainCode.toArray)

  private def icarusKey(k: Signing.ExtendedKey): Either[KeyError, ExtendedKey[Ed25519Bip32]] =
    Ed25519Bip32.codec
      .signingKey(bv(k.key()))
      .leftMap(e => KeyError.InvalidDerivation(KeyError.DerivationReason.Crypto(e)))
      .flatMap(ExtendedKey.from(_, bv(k.chainCode())))

  private def index(i: Signing.ChildIndex): Either[KeyError, ChildIndex] =
    if (i.hardened()) ChildIndex.hardened(i.value()) else ChildIndex.soft(i.value())

  /** A key call's outcome ([[CallerRead.outcome]]): a null the caller gave as the family's `TypeMismatch`. */
  private def keyRead[A](e: Either[CallerRead[KeyError], A]): Result[A, JKeyError] =
    CallerRead.outcome(e)(Errors.keyError, new JKeyError.TypeMismatch(_))

  /** The caller's path, the list at `position`, read once ([[CallerRead.captured]]): each index as it was read. */
  private def indices(p: java.util.List[Signing.ChildIndex], position: Int): Either[CallerRead[Nothing], Vector[Signing.ChildIndex]] =
    CallerRead.captured(p, HostType.CHILD_INDEX, position)(Some(_))

  private def path(is: Vector[Signing.ChildIndex]): Either[KeyError, List[ChildIndex]] = is.toList.traverse(index)

  /** The root from its 96-byte secret (`Ed25519Bip32.root`), clamped. */
  def icarusRoot(secret: Array[Byte]): Result[Signing.ExtendedKey, JKeyError] = keys(Ed25519Bip32.root(Secret(bv(secret))).map(extended))

  /** The root from BIP-39 entropy and a passphrase (`Ed25519Bip32.icarus`): the 96-byte secret by PBKDF2, then the root. */
  def icarusFromEntropy(entropy: Array[Byte], passphrase: String): Result[Signing.ExtendedKey, JKeyError] =
    keys(Ed25519Bip32.icarus(Secret(bv(entropy)), passphrase).map(extended))

  /** The path, the list at argument 1, read once ([[indices]]); then the root's key, then each index, then the derivation. */
  def icarusDerive(root: Signing.ExtendedKey, p: java.util.List[Signing.ChildIndex]): Result[Signing.ExtendedKey, JKeyError] =
    keyRead(
      indices(p, 1).flatMap(is =>
        CallerRead.refused((icarusKey(root), path(is)).tupled.flatMap { case (r, cs) => Ed25519Bip32.derive(r, cs) }.map(extended))
      )
    )

  // ---- SLIP-10 Ed25519 and derivation paths

  /** The path, the list at argument 1, read once ([[indices]]), then derived from the seed. */
  def slip10Derive(seed: Array[Byte], p: java.util.List[Signing.ChildIndex]): Result[Signing.ExtendedKey, JKeyError] =
    keyRead(indices(p, 1).flatMap(is => CallerRead.refused(path(is).flatMap(Slip10Ed25519.derive(Secret(bv(seed)), _)).map(extended))))

  def parsePath(p: String): Result[java.util.List[Signing.ChildIndex], JKeyError] =
    keys(ChildIndex.path(p).map(_.map(i => new Signing.ChildIndex(i.value, i.hardened)).asJava))

  // ---- BIP-39

  def language(l: xyz.kd5ujc.dilf4s.Bip39.Language): Bip39.Language =
    l match {
      case xyz.kd5ujc.dilf4s.Bip39.Language.ENGLISH             => Bip39.Language.English
      case xyz.kd5ujc.dilf4s.Bip39.Language.JAPANESE            => Bip39.Language.Japanese
      case xyz.kd5ujc.dilf4s.Bip39.Language.KOREAN              => Bip39.Language.Korean
      case xyz.kd5ujc.dilf4s.Bip39.Language.SPANISH             => Bip39.Language.Spanish
      case xyz.kd5ujc.dilf4s.Bip39.Language.CHINESE_SIMPLIFIED  => Bip39.Language.ChineseSimplified
      case xyz.kd5ujc.dilf4s.Bip39.Language.CHINESE_TRADITIONAL => Bip39.Language.ChineseTraditional
      case xyz.kd5ujc.dilf4s.Bip39.Language.FRENCH              => Bip39.Language.French
      case xyz.kd5ujc.dilf4s.Bip39.Language.ITALIAN             => Bip39.Language.Italian
      case xyz.kd5ujc.dilf4s.Bip39.Language.CZECH               => Bip39.Language.Czech
      case xyz.kd5ujc.dilf4s.Bip39.Language.PORTUGUESE          => Bip39.Language.Portuguese
    }

  /** `WordList`'s count check, on the list's size alone: before a word is read or normalised. */
  def wordListCountFits(l: xyz.kd5ujc.dilf4s.Bip39.Language, count: Int): Result[java.lang.Boolean, JKeyError] =
    keys(Either.cond(count == 2048, java.lang.Boolean.TRUE, KeyError.InvalidWordList(language(l), KeyError.WordListReason.Count(count))))

  /** The words, the list at argument 1, read once ([[CallerRead.captured]]); then the list's checks, on the words read. */
  def wordList(l: xyz.kd5ujc.dilf4s.Bip39.Language, words: java.util.List[String]): Result[WordList, JKeyError] =
    keyRead(CallerRead.captured(words, HostType.TEXT, 1)(Some(_)).flatMap(ws => CallerRead.refused(WordList(language(l), ws))))

  def toMnemonic(entropy: Array[Byte], words: WordList): Result[Mnemonic, JKeyError] = keys(Bip39.toMnemonic(Secret(bv(entropy)), words))

  def toEntropy(phrase: String, words: WordList): Result[java.util.Map.Entry[Mnemonic, Array[Byte]], JKeyError] =
    keys(Bip39.toEntropy(phrase, words).map { case (m, s) => java.util.Map.entry(m, s.bytes.toArray) })

  def seed(m: Mnemonic, passphrase: String): Result[Array[Byte], JKeyError] = keys(Bip39.seed(m, passphrase).map(_.bytes.toArray))

  def mnemonicWords(m:  Mnemonic): java.util.List[String] = m.words.asJava
  def mnemonicPhrase(m: Mnemonic): String = m.phrase
  def sameMnemonic(a:   Mnemonic, b: Mnemonic): Boolean = a == b

  // ---- secp256k1 (libsecp256k1, loaded by the caller): ECDSA, BIP-340, dilf4s's tagged Schnorr and BIP-32

  def ecdsaVerify(b: Secp256k1, k: Array[Byte], m: Array[Byte], s: Array[Byte]): Result[java.lang.Boolean, JCryptoError] =
    verifyWith(b.ecdsaCodec, b.ecdsaVerifier)(k, m, s)
  def ecdsaSign(b: Secp256k1, k: Array[Byte], m: Array[Byte]): Result[Array[Byte], JCryptoError] =
    signWith(b.ecdsaCodec, b.ecdsaSigner)(k, m)
  def ecdsaPublicKey(b: Secp256k1, k: Array[Byte]): Result[Array[Byte], JCryptoError] = publicKeyWith(b.ecdsaCodec, b.ecdsaPublicKeyOf)(k)
  def ecdsaFromSeed(b: Secp256k1, seed: Array[Byte]): Result[Signing.KeyPair, JCryptoError] = crypto(
    b.ecdsaSeedDerivation.fromSeed(bv(seed)).map(pair)
  )
  def ecdsaCheckKey(b: Secp256k1, k: Array[Byte]): Result[Array[Byte], JCryptoError] = checkKey(b.ecdsaCodec)(k)

  /** Standard BIP-340: the message is exactly 32 bytes, as `bip340_verify` reads it. */
  def bip340Verify(b: Secp256k1, k: Array[Byte], m: Array[Byte], s: Array[Byte]): Result[java.lang.Boolean, JCryptoError] =
    crypto(
      SchemeCodec.measure(b.bip340Codec, Message32.from)(size(k), size(m), size(s)) >>
      b.bip340VerifyBytes(bv(k), bv(m), bv(s)).map(java.lang.Boolean.valueOf)
    )
  def bip340Sign(b: Secp256k1, k: Array[Byte], m: Array[Byte], aux: Array[Byte]): Result[Array[Byte], JCryptoError] =
    crypto(
      (b.bip340Codec.signingKey(bv(k)), Message32.from(bv(m))).tupled.flatMap { case (key, msg) => b.bip340SignWithAux(key, msg, bv(aux)) }
        .map(_.bytes.toArray)
    )
  def bip340PublicKey(b: Secp256k1, k: Array[Byte]): Result[Array[Byte], JCryptoError] =
    publicKeyWith(b.bip340Codec, b.bip340PublicKeyOf)(k)
  def bip340FromSeed(b: Secp256k1, seed: Array[Byte]): Result[Signing.KeyPair, JCryptoError] = crypto(
    b.bip340SeedDerivation.fromSeed(bv(seed)).map(pair)
  )
  def bip340CheckKey(b: Secp256k1, k: Array[Byte]): Result[Array[Byte], JCryptoError] = checkKey(b.bip340Codec)(k)

  def taggedVerify(b: Secp256k1, k: Array[Byte], m: Array[Byte], s: Array[Byte]): Result[java.lang.Boolean, JCryptoError] =
    verifyWith(b.taggedSchnorrCodec, b.taggedSchnorrVerifier)(k, m, s)
  def taggedSign(b: Secp256k1, k: Array[Byte], m: Array[Byte], aux: Array[Byte]): Result[Array[Byte], JCryptoError] =
    crypto(b.taggedSchnorrCodec.signingKey(bv(k)).flatMap(b.taggedSchnorrSignWithAux(_, bv(m), bv(aux))).map(_.bytes.toArray))
  def taggedPublicKey(b: Secp256k1, k: Array[Byte]): Result[Array[Byte], JCryptoError] =
    publicKeyWith(b.taggedSchnorrCodec, b.taggedSchnorrPublicKeyOf)(k)
  def taggedFromSeed(b: Secp256k1, seed: Array[Byte]): Result[Signing.KeyPair, JCryptoError] =
    crypto(b.taggedSchnorrSeedDerivation.fromSeed(bv(seed)).map(pair))

  /** The path, the list at argument 2, read once ([[indices]]), then derived from the seed. */
  def bip32Derive(b: Secp256k1, seed: Array[Byte], p: java.util.List[Signing.ChildIndex]): Result[Signing.ExtendedKey, JKeyError] =
    keyRead(
      indices(p, 2).flatMap(is => CallerRead.refused(path(is).flatMap(new Bip32Secp256k1(b).derive(Secret(bv(seed)), _)).map(extended)))
    )

  def bip32PublicChild(
    b:         Secp256k1,
    key:       Array[Byte],
    chainCode: Array[Byte],
    i:         Signing.ChildIndex
  ): Result[Signing.PublicChild, JKeyError] = {
    val crypto = (e: CryptoError) => KeyError.InvalidDerivation(KeyError.DerivationReason.Crypto(e)): KeyError
    val subject = CryptoError.Subject.VerifyingKey(CryptoError.Scheme.Secp256k1Ecdsa)
    // in argument order (conformance.md section 5): the key's width, the chain code's (both from the arrays' lengths,
    // which never change), the index's range and hardening; then one copy of each array, and only then the key's point
    keys(
      for {
        _ <- Either.cond(
          key.length == 33,
          (),
          crypto(CryptoError.InvalidEncoding(subject, CryptoError.EncodingReason.Length(33, key.length.toLong)))
        )
        _ <- Either.cond(
          chainCode.length == 32,
          (),
          KeyError.InvalidDerivation(KeyError.DerivationReason.ChainCodeLength(chainCode.length.toLong)): KeyError
        )
        idx <- index(i)
        _   <- Either.cond(!idx.hardened, (), KeyError.InvalidDerivation(KeyError.DerivationReason.PrivateKeyRequired): KeyError)
        k = bv(key)
        cc = bv(chainCode)
        vk  <- b.ecdsaCodec.verifyingKey(k).leftMap(crypto)
        out <- new Bip32Secp256k1(b).publicChild(vk, cc, idx)
      } yield new Signing.PublicChild(out._1.bytes.toArray, out._2.toArray)
    )
  }

  // ---- BLS12-381, Ethereum's proof-of-possession profile (blst, loaded by the caller)

  def blsVerify(b: Bls12381, k: Array[Byte], m: Array[Byte], s: Array[Byte]): Result[java.lang.Boolean, JCryptoError] =
    verifyWith(b.codec, b.verifier)(k, m, s)
  def blsSign(b: Bls12381, k: Array[Byte], m: Array[Byte]): Result[Array[Byte], JCryptoError] =
    crypto(b.codec.signingKey(bv(k)).flatMap(b.sign(_, bv(m))).map(_.bytes.toArray))
  def blsPublicKey(b: Bls12381, k: Array[Byte]): Result[Array[Byte], JCryptoError] = crypto(
    b.codec.signingKey(bv(k)).flatMap(b.publicKey).map(_.bytes.toArray)
  )
  def blsFromSeed(b: Bls12381, seed: Array[Byte]): Result[Signing.KeyPair, JCryptoError] = crypto(
    b.seedDerivation.fromSeed(bv(seed)).map(pair)
  )
  def blsCheckKey(b: Bls12381, k: Array[Byte]): Result[Array[Byte], JCryptoError] = checkKey(b.codec)(k)

  /** A BLS call's outcome ([[CallerRead.outcome]]): a null element as the family's `TypeMismatch`. */
  private def blsRead[A](e: Either[CallerRead[CryptoError], A]): Result[A, JCryptoError] =
    CallerRead.outcome(e)(Errors.cryptoError, new JCryptoError.TypeMismatch(_))

  private def blsRefused[A](e: Either[CryptoError, A]): Either[CallerRead[CryptoError], A] = CallerRead.refused(e)

  /** Each signature, read once, then decoded in order: its width, then its point. */
  private def blsSignatures(b: Bls12381, ss: java.util.List[Array[Byte]]): Either[CallerRead[CryptoError], Vector[Signature[BlsPop]]] =
    CallerRead.captured(ss, HostType.BYTES, 1)(Option(_)).flatMap(_.traverse(s => blsRefused(b.codec.signature(bv(s)))))

  /** BLS's order (`signing.md` section 1): every key's width, then the signature's, measured uncopied; then each key. */
  private def blsKeys(b: Bls12381, ks: Vector[Array[Byte]], s: Array[Byte]): Either[CryptoError, Vector[VerifyingKey[BlsPop]]] =
    ks.traverse_(k => b.codec.verifyingKeyWidth(size(k))) >> b.codec.signatureWidth(size(s)) >>
    ks.traverse(k => b.codec.verifyingKey(bv(k)))

  /** The signatures, the list at argument 1, read once ([[captured]]), aggregated. */
  def blsAggregate(b: Bls12381, signatures: java.util.List[Array[Byte]]): Result[Array[Byte], JCryptoError] =
    blsRead(blsSignatures(b, signatures).flatMap(ss => blsRefused(b.aggregate(ss.toList))).map(_.bytes.toArray))

  /**
   * One message signed by every key: the keys must carry proofs of possession, checked by whoever admitted them. The
   * keys, the list at argument 1, read once; every key's width and the signature's, then each key's point, then the
   * signature's rules.
   */
  def blsFastAggregateVerify(
    b:    Bls12381,
    keys: java.util.List[Array[Byte]],
    m:    Array[Byte],
    s:    Array[Byte]
  ): Result[java.lang.Boolean, JCryptoError] =
    blsRead(for {
      read <- CallerRead.captured(keys, HostType.BYTES, 1)(Option(_))
      ks   <- blsRefused(blsKeys(b, read, s))
      sig  <- blsRefused(b.codec.signature(bv(s)))
    } yield java.lang.Boolean.valueOf(b.fastAggregateVerify(ks.toList, bv(m), sig)))

  /**
   * Each `(key, message)` pair signed, the signatures aggregated. The pairs, the list at argument 1, read once: each
   * entry, then its key, then its message; then every key's width and the signature's, then each key's point, then the
   * signature's rules.
   */
  def blsAggregateVerify(
    b:     Bls12381,
    pairs: java.util.List[java.util.Map.Entry[Array[Byte], Array[Byte]]],
    s:     Array[Byte]
  ): Result[java.lang.Boolean, JCryptoError] =
    blsRead(for {
      read <- CallerRead.captured(pairs, HostType.MAP_ENTRY, 1)(e => Option(e.getKey).flatMap(k => Option(e.getValue).map(k -> _)))
      ks   <- blsRefused(blsKeys(b, read.map(_._1), s))
      sig  <- blsRefused(b.codec.signature(bv(s)))
    } yield java.lang.Boolean.valueOf(b.aggregateVerify(ks.toList.zip(read.map(p => bv(p._2))), sig)))

  def blsPopProve(b: Bls12381, k: Array[Byte]): Result[Array[Byte], JCryptoError] =
    crypto(b.codec.signingKey(bv(k)).flatMap(b.popProve).map(_.bytes.toArray))

  /** The key's width and the proof's, then the key's point, then the proof's rules. */
  def blsPopVerify(b: Bls12381, k: Array[Byte], proof: Array[Byte]): Result[java.lang.Boolean, JCryptoError] =
    crypto(for {
      _   <- b.codec.verifyingKeyWidth(size(k)) >> b.codec.signatureWidth(size(proof))
      key <- b.codec.verifyingKey(bv(k))
      p   <- b.codec.signature(bv(proof))
    } yield java.lang.Boolean.valueOf(b.popVerify(key, p)))

  def blsEip2333Master(b: Bls12381, seed: Array[Byte]): Result[Array[Byte], JCryptoError] = crypto(
    b.eip2333Master(bv(seed)).map(_.bytes.toArray)
  )

  /** The caller's arguments by their shape first (conformance.md section 5): the parent's width, the index, then the key. */
  def blsEip2333Child(b: Bls12381, parent: Array[Byte], i: Long): Result[Array[Byte], JCryptoError] =
    crypto(for {
      _     <- b.signingKeyWidth(size(parent)) >> b.eip2333Index(i)
      key   <- b.codec.signingKey(bv(parent))
      child <- b.eip2333Child(key, i)
    } yield child.bytes.toArray)

  // ---- ecrecover (Ethereum)

  /** Both widths, measured uncopied, before either array is copied; then the recovery over the copies. */
  def ecrecover(digest: Array[Byte], signature: Array[Byte]): Result[java.util.Optional[Array[Byte]], JCryptoError] =
    crypto(
      (Ecrecover.widths(digest.length.toLong, signature.length.toLong) >> Ecrecover.recover(bv(digest), bv(signature)))
        .leftMap(_.toCryptoError)
        .map(_.fold(java.util.Optional.empty[Array[Byte]]())(a => java.util.Optional.of(a.toArray)))
    )

  /** The key's length, measured uncopied, before the array is copied; then its form and point over the copy. */
  def ethereumAddress(key: Array[Byte]): Result[Array[Byte], JCryptoError] =
    crypto((Ecrecover.keyLength(key.length.toLong) >> Ecrecover.address(bv(key))).leftMap(_.toCryptoError).map(_.toArray))

  // ---- ECVRF

  private def vrfOf[R](s: xyz.kd5ujc.dilf4s.Vrf.Suite)(f: [S] => Vrf[S] => R): R =
    s match {
      case xyz.kd5ujc.dilf4s.Vrf.Suite.TAI     => f(Vrf.tai)
      case xyz.kd5ujc.dilf4s.Vrf.Suite.ELL2    => f(Vrf.ell2)
      case xyz.kd5ujc.dilf4s.Vrf.Suite.DRAFT03 => f(Vrf.draft03)
    }

  private def vrf[A](e: Either[xyz.kd5ujc.crypto.vrf.VrfError, A]): Result[A, JVrfError] = Values.result(e.left.map(Errors.vrfError))

  def vrfName(s: xyz.kd5ujc.dilf4s.Vrf.Suite): String = vrfOf(s)([S] => (v: Vrf[S]) => v.name)

  def vrfVerify(s: xyz.kd5ujc.dilf4s.Vrf.Suite, key: Array[Byte], alpha: Array[Byte], proof: Array[Byte]): Result[Array[Byte], JVrfError] =
    vrfOf(s)([S] => (v: Vrf[S]) => vrf(v.verifyBytes(bv(key), bv(alpha), bv(proof)).map(_.bytes.toArray)))

  def vrfProve(s: xyz.kd5ujc.dilf4s.Vrf.Suite, key: Array[Byte], alpha: Array[Byte]): Result[xyz.kd5ujc.dilf4s.Vrf.Proof, JVrfError] =
    vrfOf(s)(
      [S] =>
        (v: Vrf[S]) =>
          vrf(v.signingKey(bv(key)).flatMap(v.prove(_, bv(alpha))).map {
            case (pi, beta) => new xyz.kd5ujc.dilf4s.Vrf.Proof(pi.bytes.toArray, beta.bytes.toArray)
          })
    )

  def vrfPublicKey(s: xyz.kd5ujc.dilf4s.Vrf.Suite, key: Array[Byte]): Result[Array[Byte], JVrfError] =
    vrfOf(s)([S] => (v: Vrf[S]) => vrf(v.signingKey(bv(key)).map(v.publicKey(_).bytes.toArray)))

  def vrfFromSeed(s: xyz.kd5ujc.dilf4s.Vrf.Suite, seed: Array[Byte]): Result[Signing.KeyPair, JVrfError] =
    vrfOf(s)([S] => (v: Vrf[S]) => vrf(Vrf.fromSeed[S](bv(seed))(using v).map(pair)))

  def vrfCheckKey(s: xyz.kd5ujc.dilf4s.Vrf.Suite, key: Array[Byte]): Result[Array[Byte], JVrfError] =
    vrfOf(s)([S] => (v: Vrf[S]) => vrf(v.verifyingKey(bv(key)).map(_.bytes.toArray)))

  // ---- KES (docs/specs/kes.md): dilf4s's sum and product compositions over any hash, and Cardano's sum. Keys cross the
  // boundary as their bytes and period, so no key is tied to a scheme instance outside this object.

  private def kes[A](e: Either[KesRefusal, A]): Result[A, JKesError] = Values.result(e.left.map(Errors.kesRefusal))

  /**
   * One KES construction, its key type closed over. An operation that signs with a leaf (a signature, a product's key
   * certified by its super leaf) may be refused as the leaf's signer refuses ([[KesRefusal]]).
   */
  final private case class Kes(
    total:     Long,
    keyLength: Long,
    sigLength: Long,
    verify:    (ByteVector, Long, ByteVector, ByteVector) => Either[KesErr, Boolean],
    generate:  ByteVector => Either[KesRefusal, (ByteVector, Long, ByteVector)],
    sign:      (ByteVector, Long, ByteVector) => Either[KesRefusal, ByteVector],
    evolve:    (ByteVector, Long) => Either[KesRefusal, (ByteVector, Long, ByteVector)],
    load:      (ByteVector, Long) => Either[KesErr, (ByteVector, Long, ByteVector)]
  )

  private type KesErr = xyz.kd5ujc.crypto.kes.KesError
  private type KesRefusal = xyz.kd5ujc.crypto.kes.KesRefusal

  private def sum[H](h: Hasher[H], height: Int): Either[KesErr, Kes] =
    KesSum[H](height)(using h).map { k =>
      def out(key: k.Key) = (key.bytes, key.period, k.verifyingKey(key))
      Kes(
        k.totalPeriods,
        k.keyLength,
        k.signatureLength,
        k.verify,
        seed => k.generate(seed).map(out),
        (raw, period, m) => k.load(raw, period).flatMap(k.sign(_, m)),
        (raw, period) => k.load(raw, period).flatMap(k.evolve).map(out),
        (raw, period) => k.load(raw, period).map(out)
      )
    }

  private def product[H](h: Hasher[H], superHeight: Int, subHeight: Int): Either[KesErr, Kes] =
    KesProduct[H](superHeight, subHeight)(using h).map { k =>
      def out(key: k.Key) = (key.bytes, key.period, k.verifyingKey(key))
      Kes(
        k.totalPeriods,
        k.keyLength,
        k.signatureLength,
        k.verify,
        seed => k.generate(seed).map(out),
        (raw, period, m) => k.load(raw, period).flatMap(k.sign(_, m)),
        (raw, period) => k.load(raw, period).flatMap(k.evolve).map(out),
        (raw, period) => k.load(raw, period).map(out)
      )
    }

  private def cardanoSum(depth: Int): Either[KesErr, Kes] =
    CardanoSumKes(depth).map { k =>
      def out(key: k.Key) = (key.bytes, key.period, k.verifyingKey(key))
      Kes(
        k.totalPeriods,
        k.signingKeyLength,
        k.signatureLength,
        k.verify,
        seed => k.generate(seed).map(out),
        (raw, period, m) => k.load(raw, period).flatMap(k.sign(_, m)),
        (raw, period) => k.load(raw, period).flatMap(k.evolve).map(out),
        (raw, period) => k.load(raw, period).map(out)
      )
    }

  private def construction(c: xyz.kd5ujc.dilf4s.Kes.Construction): Either[KesErr, Kes] =
    c match {
      case s: xyz.kd5ujc.dilf4s.Kes.Construction.Sum        => sum(Hashes.hasher(s.hash), s.height)
      case p: xyz.kd5ujc.dilf4s.Kes.Construction.Product    => product(Hashes.hasher(p.hash), p.superHeight, p.subHeight)
      case d: xyz.kd5ujc.dilf4s.Kes.Construction.CardanoSum => cardanoSum(d.depth)
    }

  private def key(r: (ByteVector, Long, ByteVector)): xyz.kd5ujc.dilf4s.Kes.Key =
    new xyz.kd5ujc.dilf4s.Kes.Key(r._1.toArray, r._2, r._3.toArray)

  def kesShape(c: xyz.kd5ujc.dilf4s.Kes.Construction): Result[Array[Long], JKesError] =
    kes(construction(c).map(k => Array(k.total, k.keyLength, k.sigLength)))

  def kesVerify(
    c:         xyz.kd5ujc.dilf4s.Kes.Construction,
    vk:        Array[Byte],
    period:    Long,
    message:   Array[Byte],
    signature: Array[Byte]
  ): Result[java.lang.Boolean, JKesError] =
    kes(construction(c).flatMap(_.verify(bv(vk), period, bv(message), bv(signature))).map(java.lang.Boolean.valueOf))

  def kesGenerate(c: xyz.kd5ujc.dilf4s.Kes.Construction, seed: Array[Byte]): Result[xyz.kd5ujc.dilf4s.Kes.Key, JKesError] =
    kes(construction(c).flatMap(_.generate(bv(seed))).map(key))

  def kesSign(c: xyz.kd5ujc.dilf4s.Kes.Construction, raw: Array[Byte], period: Long, message: Array[Byte]): Result[Array[Byte], JKesError] =
    kes(construction(c).flatMap(_.sign(bv(raw), period, bv(message))).map(_.toArray))

  def kesEvolve(c: xyz.kd5ujc.dilf4s.Kes.Construction, raw: Array[Byte], period: Long): Result[xyz.kd5ujc.dilf4s.Kes.Key, JKesError] =
    kes(construction(c).flatMap(_.evolve(bv(raw), period)).map(key))

  def kesLoad(c: xyz.kd5ujc.dilf4s.Kes.Construction, raw: Array[Byte], period: Long): Result[xyz.kd5ujc.dilf4s.Kes.Key, JKesError] =
    kes(construction(c).flatMap(_.load(bv(raw), period)).map(key))

  // ---- sigma protocols over secp256k1 (docs/specs/sigma.md)

  private def sigma[A](e: Either[SigmaError, A]): Result[A, JSigmaError] = Values.result(e.left.map(Errors.sigmaError))

  /** `[proposition, proof, message]`: the proposition in its tagged-map form, as `sigma_verify` reads it. */
  def sigmaVerify(proposition: CanonicalValue, proof: Array[Byte], message: Array[Byte]): Result[java.lang.Boolean, JSigmaError] =
    sigma(SigmaProp.decode(proposition).flatMap(Sigma.check(_, bv(proof), bv(message))).map(java.lang.Boolean.valueOf))

  /** A single-key sigma proof (Ergo's P2PK signature), as `schnorr_verify` reads it. */
  def schnorrVerify(key: Array[Byte], message: Array[Byte], proof: Array[Byte]): Result[java.lang.Boolean, JSigmaError] =
    sigma(
      Secp256k1Group
        .decode(bv(key))
        .leftMap(reason => SigmaError.InvalidPoint(SigmaError.PointRole.PublicKey, reason): SigmaError)
        .flatMap(SigmaProp.dlog(_).flatMap(Sigma.check(_, bv(proof), bv(message))))
        .map(java.lang.Boolean.valueOf)
    )

  def sigmaProofLength(proposition: CanonicalValue): Result[java.lang.Long, JSigmaError] =
    sigma(SigmaProp.decode(proposition).map(p => java.lang.Long.valueOf(Sigma.proofLength(p))))
}
