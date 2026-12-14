package xyz.kd5ujc.crypto

import cats.syntax.all._

import xyz.kd5ujc.crypto.bls.Bls12381
import xyz.kd5ujc.crypto.keys.{Bip39, WordList}
import xyz.kd5ujc.crypto.signing.CryptoError
import xyz.kd5ujc.crypto.signing.CryptoError.KeyReason

import io.circe.Json
import io.circe.syntax._
import scodec.bits.{ByteVector, hex}

/**
 * The `eip2333` section of signing_v3.json (signing.md section 1.6): EIP-2333's published test cases, each checked
 * against the EIP's own decimal keys, and the derivations the spec refuses.
 */
object Eip2333Vectors {

  /** EIP-2333's test case: the seed, its master key, a child index and the child key, as the EIP prints them. */
  final case class TestCase(seed: ByteVector, master: BigInt, index: Long, child: BigInt)

  /** https://eips.ethereum.org/EIPS/eip-2333, "Test Cases" 0 to 3. */
  val published: List[TestCase] = List(
    TestCase(
      hex"c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
      BigInt("6083874454709270928345386274498605044986640685124978867557563392430687146096"),
      0L,
      BigInt("20397789859736650942317412262472558107875392172444076792671091975210932703118")
    ),
    TestCase(
      hex"3141592653589793238462643383279502884197169399375105820974944592",
      BigInt("29757020647961307431480504535336562678282505419141012933316116377660817309383"),
      3141592653L,
      BigInt("25457201688850691947727629385191704516744796114925897962676248250929345014287")
    ),
    TestCase(
      hex"0099FF991111002299DD7744EE3355BBDD8844115566CC55663355668888CC00",
      BigInt("27580842291869792442942448775674722299803720648445448686099262467207037398656"),
      4294967295L,
      BigInt("29358610794459428860402234341874281240803786294062035874021252734817515685787")
    ),
    TestCase(
      hex"d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3",
      BigInt("19022158461524446591288038168518313374041767046816487870552872741050760015818"),
      42L,
      BigInt("31372231650479070279774297061823572166496564838472787488249775572789064611981")
    )
  )

  private def get[A](e: Either[CryptoError, A]): A = e.leftMap(CryptoFixtureFailure(_)).toTry.get

  /** A key as the EIP prints it: its 32 bytes, read as an unsigned integer, are exactly `expected`. */
  private def is(expected: BigInt, key: ByteVector): Boolean = key.size == 32 && BigInt(1, key.toArray) == expected

  /** A refused derivation's row: the reference's refusal, which must be `expected`. */
  private def refused(name: String, fields: List[(String, Json)], expected: CryptoError, r: Either[CryptoError, ?]): Json = {
    FixtureViolation.ensure(r.swap.toOption.contains(expected), FixtureInvariant.Eip2333Refusal(expected, r.swap.toOption))
    Json.obj(((("name" -> name.asJson) :: fields) :+ ("error" -> WireJson.of(expected)))*)
  }

  def build(bls: Bls12381, english: WordList): Json = {
    // the EIP extends test case 0 to BIP-39: its seed is that of the phrase below under the passphrase "TREZOR"
    val trezor = Bip39
      .toEntropy((List.fill(11)("abandon") :+ "about").mkString(" "), english)
      .flatMap { case (m, _) => Bip39.seed(m, "TREZOR") }
      .leftMap(CryptoFixtureFailure(_))
      .toTry
      .get
    FixtureViolation.ensure(trezor.bytes == published.head.seed, FixtureInvariant.Eip2333Bip39Seed)

    val cases = published.zipWithIndex.map {
      case (c, i) =>
        val master = get(bls.eip2333Master(c.seed))
        val child = get(bls.eip2333Child(master, c.index))
        FixtureViolation.ensure(is(c.master, master.bytes), FixtureInvariant.Eip2333(i, c.master, master.bytes))
        FixtureViolation.ensure(is(c.child, child.bytes), FixtureInvariant.Eip2333(i, c.child, child.bytes))
        Json.obj(
          "seed"       -> c.seed.toHex.asJson,
          "masterKey"  -> master.bytes.toHex.asJson,
          "childIndex" -> c.index.asJson,
          "childKey"   -> child.bytes.toHex.asJson
        )
    }

    val masterRefusals = List(
      "empty"    -> ByteVector.empty,
      "31 bytes" -> published(1).seed.dropRight(1)
    ).map {
      case (name, seed) =>
        refused(
          name,
          List("seed" -> seed.toHex.asJson),
          CryptoError.InvalidKey(KeyReason.Eip2333SeedLength(seed.size)),
          bls.eip2333Master(seed)
        )
    }

    val parent = get(bls.eip2333Master(published.head.seed))
    // either side of [0, 2^32): -1, 2^32, and 2^53 - 1, the greatest integer every SDK's index type holds exactly
    // (TypeScript's is a number)
    val childRefusals = List("-1" -> -1L, "2^32" -> (1L << 32), "2^53 - 1" -> ((1L << 53) - 1)).map {
      case (name, index) =>
        refused(
          name,
          List("parentKey" -> parent.bytes.toHex.asJson, "childIndex" -> index.asJson),
          CryptoError.InvalidKey(KeyReason.Eip2333Index(index)),
          bls.eip2333Child(parent, index)
        )
    }

    Json.obj("cases" -> cases.asJson, "masterRefusals" -> masterRefusals.asJson, "childRefusals" -> childRefusals.asJson)
  }
}
