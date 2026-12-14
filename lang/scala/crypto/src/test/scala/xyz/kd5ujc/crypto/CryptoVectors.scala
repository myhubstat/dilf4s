package xyz.kd5ujc.crypto

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path, Paths}

import cats.effect.{ExitCode, IO, IOApp}
import cats.syntax.all._

import xyz.kd5ujc.crypto.keys._
import xyz.kd5ujc.crypto.signing._

import io.circe.Json
import io.circe.syntax._
import scodec.bits.{ByteVector, hex}
import weaver.SimpleIOSuite

/** Conformance vectors for docs/specs/signing.md: every scheme and derivation, from fixed inputs. */
object CryptoVectors {

  val path: Path = Paths.get("shared", "vectors", "signing_v3.json")

  val seeds: List[ByteVector] = List(
    ByteVector((0 until 32).map(_.toByte)),
    ByteVector.fill(32)(0x7f),
    hex"c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"
  )

  val messages: List[ByteVector] = List(hex"", hex"616263", ByteVector((0 until 255).map(_.toByte)))

  /** Fixed nonce / auxiliary randomness for the randomised schemes. */
  val randomness: ByteVector = ByteVector.fill(32)(0x42)

  private def get[A](e: Either[CryptoError | KeyError | xyz.kd5ujc.crypto.vrf.VrfError, A]): A =
    e.leftMap(CryptoFixtureFailure(_)).toTry.get

  /** Standard BIP-340 signs exact 32-byte messages: the SHA-256 digests of [[messages]]. */
  val messages32: List[ByteVector] = messages.map(m => xyz.kd5ujc.core.hash.Hasher[xyz.kd5ujc.core.hash.Sha256].digest(m).bytes)

  private def scheme[S](name: String, sign: (SigningKey[S], ByteVector) => Signature[S], messages: List[ByteVector] = messages)(
    implicit D: SeedDerivation[S]
  ): Json =
    Json.obj(
      "scheme" -> name.asJson,
      "keys" -> seeds.map { seed =>
        val kp = get(D.fromSeed(seed))
        Json.obj(
          "seed"         -> seed.toHex.asJson,
          "signingKey"   -> kp.signing.bytes.toHex.asJson,
          "verifyingKey" -> kp.verifying.bytes.toHex.asJson,
          "signatures" -> messages
            .map(m => Json.obj("message" -> m.toHex.asJson, "signature" -> sign(kp.signing, m).bytes.toHex.asJson))
            .asJson
        )
      }.asJson
    )

  /**
   * Path strictness (signing.md §3): nothing is trimmed, a segment is `0` or ASCII digits with no leading zero and an
   * optional `'` or `h`, and a path has at most 255 segments.
   */
  val pathCases: List[String] = List(
    "m",
    "m/0",
    "m/44'/0'/0'/0/7",
    "m/0h/1'",
    "m/2147483647'",
    "m/007",
    "m/00000000000000000000001'",
    "m/2147483648",
    "m/4294967296",
    "m/99999999999999999999",
    "m/0H",
    "M/0",
    "",
    "m/",
    "m//1",
    "m/1/",
    " m/1",
    "m/1 ",
    "m/ 1",
    "m/1\n",
    "m/+5",
    "m/-0",
    "m/-1",
    "m/\u0661",
    "m/\uff11",
    "m/'",
    "m/h",
    "m/1''",
    "m/1h'",
    "m/0x1",
    "m/1e3",
    "m/1.0",
    "m/1_0",
    "44'/0",
    "/m/0",
    "m\\0",
    // no leading zero, at most ten digits, then below 2^31
    "m/2147483647",
    "m/1000000000'",
    "m/10/0'",
    "m/02147483647'",
    "m/00",
    "m/000'",
    "m/1/01h",
    "m/4294967295",
    "m/9999999999",
    "m/10000000000",
    "m/0/12345678901'",
    // 4096 digits: past every native integer and f64's range; the cost of a longer segment is the timing tests' job
    s"m/${"0" * 4096}1'",
    s"m/${"0" * 4096}12345678901",
    s"m/1/${"9" * 4096}",
    // at most 255 segments; a 256th is refused whatever it holds
    s"m${"/0" * 255}",
    s"m${"/1'" * 255}",
    s"m${"/0" * 256}",
    s"m${"/0" * 255}/x"
  )

  def paths: List[Json] =
    pathCases.map { p =>
      Json.obj(
        "path" -> p.asJson,
        "result" -> ChildIndex
          .path(p)
          .fold(e => Json.obj("error" -> WireJson.of(e)), is => Json.obj("indices" -> is.map(_.serialized).asJson))
      )
    }

  private def extended[S](k: ExtendedKey[S]): Json = Json.obj("key" -> k.key.bytes.toHex.asJson, "chainCode" -> k.chainCode.toHex.asJson)

  /**
   * Key-derivation calls the reference refuses, one or more per [[KeyError]] kind but `InvalidPath` (the `paths` rows):
   * each row's error is the reference's, whole, as its view, and `expected` checks it is of the kind the case is for.
   */
  def keyRefusals(english: WordList, bip32: Bip32Secp256k1, secp: Secp256k1, hdSeed: Secret): List[Json] = {
    def row(name: String, check: String, fields: List[(String, Json)], expected: xyz.kd5ujc.models.crypto_errors.KeyErrorKind)(
      r: Either[KeyError, ?]
    ): Json = {
      val refusal = r.left.toOption
      val kind = refusal.map(_.kind)
      FixtureViolation.ensure(kind.contains(expected), FixtureInvariant.Derivation(expected, kind))
      val error = refusal.fold(Json.Null)(e => WireJson.of(e))
      Json.obj((List("name" -> name.asJson, "check" -> check.asJson) ++ fields :+ ("error" -> error))*)
    }
    def entropy(name: String, e: ByteVector) =
      row(name, "bip39-entropy", List("entropy" -> e.toHex.asJson), xyz.kd5ujc.models.crypto_errors.KeyErrorKind.InvalidEntropy)(
        Bip39.toMnemonic(Secret(e), english)
      )
    def phrase(name: String, p: String) =
      row(name, "bip39-phrase", List("phrase" -> p.asJson), xyz.kd5ujc.models.crypto_errors.KeyErrorKind.InvalidMnemonic)(
        Bip39.toEntropy(p, english)
      )
    def derived(name: String, check: String, seed: ByteVector, p: String)(derive: (Secret, List[ChildIndex]) => Either[KeyError, ?]) =
      row(
        name,
        check,
        List("seed" -> seed.toHex.asJson, "path" -> p.asJson),
        xyz.kd5ujc.models.crypto_errors.KeyErrorKind.InvalidDerivation
      )(
        ChildIndex.path(p).flatMap(derive(Secret(seed), _))
      )
    def public(name: String, check: String, vk: ByteVector, cc: ByteVector, p: String)(child: ChildIndex => Either[KeyError, ?]) =
      row(
        name,
        check,
        List("verifyingKey" -> vk.toHex.asJson, "chainCode" -> cc.toHex.asJson, "path" -> p.asJson),
        xyz.kd5ujc.models.crypto_errors.KeyErrorKind.InvalidDerivation
      )(
        ChildIndex.path(p).flatMap(_.traverse(child))
      )
    val abandon = List.fill(11)("abandon")
    // a code point Unicode 16.0 assigns (OUTLINED LATIN CAPITAL LETTER A, NFKD "A" from 16.0 on) and a noncharacter:
    // neither is assigned in 15.0, so each is refused before anything is normalised (signing.md section 2.1)
    val unicode16 = Character.toString(0x1ccd6)
    val noncharacter = "\ufdd0"
    val valid = (abandon :+ "about").mkString(" ")
    def seeded(name: String, passphrase: String) =
      row(
        name,
        "bip39-seed",
        List("phrase" -> valid.asJson, "passphrase" -> passphrase.asJson),
        xyz.kd5ujc.models.crypto_errors.KeyErrorKind.InvalidPassphrase
      )(
        Bip39.toEntropy(valid, english).flatMap { case (m, _) => Bip39.seed(m, passphrase) }
      )
    val account = get(ChildIndex.path("m/44'/0'/0'").flatMap(bip32.derive(hdSeed, _)))
    val accountVk = secp.ecdsaPublicKeyOf.verifyingKey(account.key)
    val icarusAccount =
      get(ChildIndex.path("m/1852'/1815'/0'").flatMap(Ed25519Bip32.derive(get(Ed25519Bip32.icarus(Secret(seeds.head.take(16)))), _)))
    val icarusVk = Ed25519Bip32.publicKeyOf.verifyingKey(icarusAccount.key)
    List(
      entropy("empty", ByteVector.empty),
      entropy("15-bytes", seeds.head.take(15)),
      entropy("17-bytes", seeds.head.take(17)),
      entropy("36-bytes", seeds.head ++ seeds.head.take(4)),
      phrase("11-words", abandon.mkString(" ")),
      phrase("checksum", (abandon :+ "abandon").mkString(" ")),
      phrase("unknown-word", (abandon :+ "dilf4s").mkString(" ")),
      phrase("empty", ""),
      phrase("unassigned-code-point", s"$valid $unicode16"),
      phrase("noncharacter", valid + noncharacter),
      // NUL is no separator: at either end it joins the word next to it
      phrase("leading-nul", "\u0000" + valid),
      phrase("trailing-nul", valid + "\u0000"),
      seeded("unassigned-code-point", s"dilf4s$unicode16"),
      seeded("noncharacter", s"dilf4s$noncharacter"),
      row(
        "two-words",
        "word-list",
        List("words" -> List("abandon", "ability").asJson),
        xyz.kd5ujc.models.crypto_errors.KeyErrorKind.InvalidWordList
      )(
        WordList(Bip39.Language.English, Vector("abandon", "ability"))
      ), {
        val words = english.words.updated(0, s"abandon$unicode16")
        row(
          "unassigned-code-point",
          "word-list",
          List("words" -> words.asJson),
          xyz.kd5ujc.models.crypto_errors.KeyErrorKind.InvalidWordList
        )(WordList(Bip39.Language.English, words))
      },
      derived("soft-index", "slip10", hdSeed.bytes, "m/0")(Slip10Ed25519.derive),
      derived("15-byte-seed", "slip10", seeds.head.take(15), "m")(Slip10Ed25519.derive),
      derived("65-byte-seed", "slip10", hdSeed.bytes :+ 0.toByte, "m")(Slip10Ed25519.derive),
      derived("15-byte-seed", "bip32", seeds.head.take(15), "m")(bip32.derive),
      derived("65-byte-seed", "bip32", hdSeed.bytes :+ 0.toByte, "m")(bip32.derive),
      public("hardened", "bip32-public", accountVk.bytes, account.chainCode, "m/0'")(bip32.publicChild(accountVk, account.chainCode, _)),
      public("hardened", "icarus-public", icarusVk.bytes, icarusAccount.chainCode, "m/0'")(
        Ed25519Bip32.publicChild(icarusVk, icarusAccount.chainCode, _)
      )
    )
  }

  def build(secp: Secp256k1, english: WordList, bls: xyz.kd5ujc.crypto.bls.Bls12381): Json = {
    val instances = new Secp256k1.Instances(secp)
    import instances._

    def bip39Row(entropy: ByteVector, passphrase: String): Json = {
      val mnemonic = get(Bip39.toMnemonic(Secret(entropy), english))
      Json.obj(
        "entropy"    -> entropy.toHex.asJson,
        "mnemonic"   -> mnemonic.phrase.asJson,
        "passphrase" -> passphrase.asJson,
        "seed"       -> get(Bip39.seed(mnemonic, passphrase)).bytes.toHex.asJson
      )
    }
    // NFKD as of Unicode 15.0 (signing.md section 2.1): U+1E030 is new in 15.0 and NFKD maps it to U+0430, so an SDK
    // normalising with an older version fails this row; U+1D400 and U+FB01 map to "A" and "fi"; U+E000 (private use)
    // and U+1F6DC (new in 15.0) map to themselves
    val unicode15 = List(0x1e030, 0x1d400, 0xfb01, 0xe000, 0x1f6dc).map(Character.toString).mkString + " dilf4s"
    val bip39 = seeds.flatMap(s => List(s.take(16), s)).map(bip39Row(_, "dilf4s")) :+ bip39Row(seeds.head.take(16), unicode15)

    val hdSeed = get(Bip39.seed(get(Bip39.toMnemonic(Secret(seeds.head), english)), ""))
    val slip10Path = "m/44'/501'/0'/0'"
    val bip32Path = "m/44'/0'/0'/0/7"
    val bip32 = new Bip32Secp256k1(secp)
    val bip32Key = get(ChildIndex.path(bip32Path).flatMap(bip32.derive(Secret(hdSeed.bytes), _)))
    // CKDpub from the account key reproduces the soft tail of bip32Path
    val bip32AccountPath = "m/44'/0'/0'"
    val bip32Account = get(ChildIndex.path(bip32AccountPath).flatMap(bip32.derive(Secret(hdSeed.bytes), _)))
    val bip32AccountVk = secp.ecdsaPublicKeyOf.verifyingKey(bip32Account.key)
    val (bip32PublicVk, bip32PublicCc) = get(
      ChildIndex
        .path("m/0/7")
        .flatMap(_.foldM((bip32AccountVk, bip32Account.chainCode)) {
          case ((vk, cc), i) => bip32.publicChild(vk, cc, i)
        })
    )
    FixtureViolation.ensure(
      bip32PublicVk == secp.ecdsaPublicKeyOf.verifyingKey(bip32Key.key) && bip32PublicCc == bip32Key.chainCode,
      FixtureInvariant.DerivationMismatch
    )

    val icarusRoot = get(Ed25519Bip32.icarus(Secret(seeds.head.take(16))))
    val accountPath = "m/1852'/1815'/0'"
    val account = get(ChildIndex.path(accountPath).flatMap(Ed25519Bip32.derive(icarusRoot, _)))
    val address = get(ChildIndex.path("m/0/0").flatMap(Ed25519Bip32.derive(account, _)))
    val icarusSign = (k: SigningKey[Ed25519Bip32], m: ByteVector) => get(Ed25519Bip32.signer.sign(k, m))

    Json.obj(
      "spec"       -> "docs/specs/signing.md".asJson,
      "version"    -> 3.asJson,
      "randomness" -> randomness.toHex.asJson,
      "signing" -> List(
        scheme[Ed25519]("Ed25519", (k, m) => get(Ed25519.signer.sign(k, m))),
        scheme[P256Ecdsa]("P-256-ECDSA", (k, m) => get(P256Ecdsa.signer.sign(k, m))),
        scheme[Secp256k1Ecdsa]("secp256k1-ECDSA", (k, m) => get(secp.ecdsaSigner.sign(k, m))),
        scheme[Bip340]("BIP-340", (k, m) => get(Message32.from(m).flatMap(secp.bip340SignWithAux(k, _, randomness))), messages32),
        scheme[Secp256k1TaggedSchnorr]("secp256k1-tagged-Schnorr", (k, m) => get(secp.taggedSchnorrSignWithAux(k, m, randomness))),
        scheme[Ristretto255Schnorr]("ristretto255-Schnorr", (k, m) => get(Ristretto255Schnorr.signWithRandomness(k, m, randomness))),
        scheme[xyz.kd5ujc.crypto.bls.BlsPop]("BLS12-381-PoP", (k, m) => get(bls.sign(k, m)))(using bls.seedDerivation)
      ).asJson,
      "bip39" -> bip39.asJson,
      "slip10Ed25519" -> Json.obj(
        "seed"   -> hdSeed.bytes.toHex.asJson,
        "path"   -> slip10Path.asJson,
        "master" -> extended(get(Slip10Ed25519.master(hdSeed))),
        "child"  -> extended(get(ChildIndex.path(slip10Path).flatMap(Slip10Ed25519.derive(hdSeed, _))))
      ),
      "bip32Secp256k1" -> Json.obj(
        "seed"         -> hdSeed.bytes.toHex.asJson,
        "path"         -> bip32Path.asJson,
        "master"       -> extended(get(bip32.master(hdSeed))),
        "child"        -> extended(bip32Key),
        "verifyingKey" -> secp.ecdsaPublicKeyOf.verifyingKey(bip32Key.key).bytes.toHex.asJson,
        "publicDerivation" -> Json.obj(
          "parentPath"         -> bip32AccountPath.asJson,
          "parentVerifyingKey" -> bip32AccountVk.bytes.toHex.asJson,
          "parentChainCode"    -> bip32Account.chainCode.toHex.asJson,
          "path"               -> "m/0/7".asJson,
          "verifyingKey"       -> bip32PublicVk.bytes.toHex.asJson,
          "chainCode"          -> bip32PublicCc.toHex.asJson
        )
      ),
      "ed25519Bip32" -> Json.obj(
        "entropy"             -> seeds.head.take(16).toHex.asJson,
        "passphrase"          -> "".asJson,
        "root"                -> extended(icarusRoot),
        "accountPath"         -> accountPath.asJson,
        "account"             -> extended(account),
        "accountVerifyingKey" -> Ed25519Bip32.publicKeyOf.verifyingKey(account.key).bytes.toHex.asJson,
        "addressPath"         -> "m/0/0".asJson,
        "address"             -> extended(address),
        "addressVerifyingKey" -> Ed25519Bip32.publicKeyOf.verifyingKey(address.key).bytes.toHex.asJson,
        "signatures" -> messages
          .map(m => Json.obj("message" -> m.toHex.asJson, "signature" -> icarusSign(address.key, m).bytes.toHex.asJson))
          .asJson
      ),
      "blsPop"       -> SigningRejections.blsPop(bls).asJson,
      "verification" -> SigningRejections.signing(secp, bls).asJson,
      "keyDecoding"  -> SigningRejections.keyDecoding(secp, bls).asJson,
      "paths"        -> paths.asJson,
      "keyRefusals"  -> keyRefusals(english, bip32, secp, Secret(hdSeed.bytes)).asJson,
      "ecrecover"    -> EcrecoverVectors.build(secp),
      "eip2333"      -> Eip2333Vectors.build(bls, english)
    )
  }

  val render: IO[String] =
    (
      Secp256k1.load[IO],
      WordList.load[IO](Bip39.Language.English).flatMap(_.leftMap(CryptoFixtureFailure(_)).liftTo[IO]),
      xyz.kd5ujc.crypto.bls.Bls12381.load[IO]
    )
      .mapN(build)
      .map(_.spaces2 + "\n")
}

object CryptoVectorGen extends IOApp {
  def run(args: List[String]): IO[ExitCode] =
    CryptoVectors.render.flatMap(r => IO(Files.write(CryptoVectors.path, r.getBytes(UTF_8)))).as(ExitCode.Success)
}

object CryptoVectorsSuite extends SimpleIOSuite {

  test("committed signing vectors match the reference implementation") {
    (IO(new String(Files.readAllBytes(CryptoVectors.path), UTF_8)), CryptoVectors.render).mapN { (committed, rendered) =>
      expect(
        committed == rendered,
        s"${CryptoVectors.path} is stale; regenerate with: tools/sbt \"crypto/Test/runMain xyz.kd5ujc.crypto.CryptoVectorGen\""
      )
    }
  }

  test("ristretto255 nonces are bound to the message: one key and one randomness give a distinct R per message") {
    CryptoVectors.seeds.traverse { seed =>
      (for {
        kp <- Ristretto255Schnorr.seedDerivation.fromSeed(seed)
        rs <- CryptoVectors.messages.traverse(m =>
          Ristretto255Schnorr.signWithRandomness(kp.signing, m, CryptoVectors.randomness).map(_.bytes.take(32))
        )
      } yield rs).leftMap(CryptoFixtureFailure(_)).liftTo[IO]
    }
      .map(_.foldMap(rs => expect.same(CryptoVectors.messages.size, rs.distinct.size)))
  }

  test("every committed signature verifies, and public derivation reproduces the address key") {
    Secp256k1.load[IO].map { secp =>
      val instances = new Secp256k1.Instances(secp)
      import instances._
      def check[S](sign: (SigningKey[S], ByteVector) => Signature[S])(implicit D: SeedDerivation[S], V: Verifier[S]) =
        CryptoVectors.seeds.foldMap { seed =>
          val kp = D.fromSeed(seed).toOption.get
          CryptoVectors.messages.foldMap(m => expect(V.verify(kp.verifying, m, sign(kp.signing, m))))
        }
      val root = Ed25519Bip32.icarus(Secret(CryptoVectors.seeds.head.take(16))).toOption.get
      val account = ChildIndex.path("m/1852'/1815'/0'").flatMap(Ed25519Bip32.derive(root, _)).toOption.get
      val address = ChildIndex.path("m/0/0").flatMap(Ed25519Bip32.derive(account, _)).toOption.get
      val viaPublic = ChildIndex.path("m/0/0").toOption.get.foldM((Ed25519Bip32.publicKeyOf.verifyingKey(account.key), account.chainCode)) {
        case ((vk, cc), i) => Ed25519Bip32.publicChild(vk, cc, i)
      }
      check[Secp256k1TaggedSchnorr]((k, m) => secp.taggedSchnorrSignWithAux(k, m, CryptoVectors.randomness).toOption.get)
        .and(check[Ristretto255Schnorr]((k, m) => Ristretto255Schnorr.signWithRandomness(k, m, CryptoVectors.randomness).toOption.get))
        .and(expect.same(Right((Ed25519Bip32.publicKeyOf.verifyingKey(address.key), address.chainCode)), viaPublic))
    }
  }
}
