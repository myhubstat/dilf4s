package xyz.kd5ujc.jlvm

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path, Paths}

import cats.effect.{ExitCode, IO, IOApp}
import cats.syntax.all._

import xyz.kd5ujc.accumulators.merkle.{MerkleCodec, MerkleTree}
import xyz.kd5ujc.core.canonical.CanonicalValue.{CBytes, CInt}
import xyz.kd5ujc.core.canonical.{CanonicalValue, Cbor}
import xyz.kd5ujc.core.hash.{Blake2b256, Hasher, Sha256}
import xyz.kd5ujc.crypto.sigma.{FixedSeedProver, Secp256k1Group, SigmaProp, SigmaProver}
import xyz.kd5ujc.test.fixture

import io.circe.Json
import io.circe.syntax._
import scodec.bits.ByteVector

import ContractHarness._

/**
 * Writes `vectors/jlvm_contract_cases.json`: calls on the example contracts (successes, rejections and errors) and gas
 * limit boundaries, as vector inputs. Each Sigma proof is made under a fixed seed named for it ([[seed]]), so the file
 * regenerates identically (`GeneratedInputsSuite` checks it):
 * `tools/sbt "jlvm/Test/runMain xyz.kd5ujc.jlvm.ContractVectorCases"`, then `JlvmVectorGen`.
 */
object ContractVectorCases extends IOApp {

  val path: Path = Paths.get("lang", "scala", "jlvm", "src", "test", "resources", "vectors", "jlvm_contract_cases.json")

  /** `encoded`: the row gives the evaluation the program's and the data's canonical encodings, not their text. */
  final case class Case(
    name:     String,
    program:  String,
    state:    CanonicalValue,
    call:     String,
    env:      List[(String, CanonicalValue)],
    gasLimit: Option[Long] = None,
    inputs:   List[(String, CanonicalValue)] = Nil,
    encoded:  Boolean = false
  )

  private def programEncoding(text: String): ByteVector = Parser.parse(text).flatMap(Parser.encode).fixture
  private def dataEncoding(v:       CanonicalValue): ByteVector = Cbor.encode(v).fixture

  private def programText(name: String): IO[String] =
    IO.blocking(
      new String(Files.readAllBytes(Paths.get("lang", "scala", "jlvm", "src", "test", "resources", "programs", s"$name.json")), UTF_8)
    ).flatMap(t => io.circe.parser.parse(t).map(_.noSpaces).liftTo[IO])

  private def h(b:    ByteVector): String = "\"0x" + b.toHex + "\""
  private def pk(w:   BigInt): ByteVector = Secp256k1Group.base(w).bytes
  private def dlog(w: BigInt): SigmaProp = SigmaProp.dlog(Secp256k1Group.base(w)).fixture
  private def be(i:   BigInt, n: Int): ByteVector = ByteVector(i.toByteArray).takeRight(n.toLong).padLeft(n.toLong)
  private def s(v:    String) = "sender" -> text(v)
  private def t(n:    Long) = "ordinal"  -> CInt(n)
  private val tx = ByteVector.fill(32)(0x51)
  private val txb = "txHash" -> CBytes(tx)

  /** A proof's seed: fixed, and named for the proof, so a regeneration makes the same proof. */
  private def seed(label: String): ByteVector = ByteVector.view(s"dilf4s contract vector: $label".getBytes(UTF_8))

  private def prove(label: String, prop: SigmaProp, secrets: Vector[BigInt], message: ByteVector): IO[ByteVector] =
    FixedSeedProver.prove(prop, secrets, message, seed(label)).leftMap(SigmaProver.Failure(_)).liftTo[IO]

  private val pool = value("""{"reserve0": 1000000, "reserve1": 4000000, "totalSupply": 1000000, "lp": {"lp1": 1000000}}""")
  private val swap = """{"method": "swap", "zeroForOne": true, "amountIn": 10000, "minOut": 0}"""

  /** The exact gas a call uses, run as its row runs it (the program's and the data's text), suffices; one less does not. */
  private def boundary(jlvm: Jlvm): IO[List[Case]] =
    programText("uniswap_v2").map { p =>
      val used = jlvm.evaluate(Input.Text(p), Input.Text(render(data(pool, swap, Nil))), Map(s("trader")), Config()).gasUsed.value
      List(
        Case("swap with exactly the gas it uses", "uniswap_v2", pool, swap, List(s("trader")), Some(used)),
        Case("swap with one gas too few", "uniswap_v2", pool, swap, List(s("trader")), Some(used - 1))
      )
    }

  private def cases(jlvm: Jlvm): IO[List[Case]] =
    for {
      // ---- Ethereum
      erc721Text <- programText("erc721")
      erc721 <- IO.pure {
        val nft0 = value("""{"minter": "mint", "owners": {}, "approvals": {}, "operators": {}, "balances": {}}""")
        val s1 =
          value("""{"minter": "mint", "owners": {"7": "alice"}, "approvals": {"7": "bob"}, "operators": {}, "balances": {"alice": 1}}""")
        List(
          Case("mint", "erc721", nft0, """{"method": "mint", "tokenId": "7", "to": "alice"}""", List(s("mint"))),
          Case("mint by a stranger is rejected", "erc721", nft0, """{"method": "mint", "tokenId": "7", "to": "eve"}""", List(s("eve"))),
          Case(
            "transfer by the approved address",
            "erc721",
            s1,
            """{"method": "transferFrom", "from": "alice", "to": "carol", "tokenId": "7"}""",
            List(s("bob"))
          ),
          Case(
            "transfer from a non-owner is rejected",
            "erc721",
            s1,
            """{"method": "transferFrom", "from": "bob", "to": "carol", "tokenId": "7"}""",
            List(s("bob"))
          ),
          // given as encodings, as a proved call is charged for it (zk-jlvm.md section 1), 500 gas into its run past their
          // input charges: where it ran out before inputs were charged, here and as a proved call
          {
            val mint = """{"method": "mint", "tokenId": "7", "to": "alice"}"""
            val charges = InputChargesOf(Input.Cbor(programEncoding(erc721Text)), Input.Cbor(dataEncoding(data(nft0, mint, Nil))))
            Case("mint with too little gas", "erc721", nft0, mint, List(s("mint")), Some(500L + charges.value), encoded = true)
          }
        )
      }
      wallet <- IO.pure {
        val keys = List(BigInt(101), BigInt(202), BigInt(303), BigInt(404))
        val wallet = ByteVector.fill(20)(0x77)
        val to = ByteVector.fill(20)(0x0b)
        val state = value(
          s"""{"wallet": ${h(wallet)}, "owners": [${keys
              .take(3)
              .map(k => h(EthKeys.address(k)))
              .mkString(", ")}], "threshold": 2, "nonce": 0}"""
        )
        val digest = ExampleMessages.multisigExecute(wallet, 0, to, 5, ByteVector.empty).fixture
        def call(to: ByteVector, value: BigInt, data: ByteVector, sigs: List[ByteVector]) =
          s"""{"method": "execute", "to": ${h(to)}, "value": $value, "data": ${h(data)}, "signatures": [${sigs
              .map(h)
              .mkString(", ")}]}"""
        def exec(sigs: List[ByteVector]) = call(to, 5, ByteVector.empty, sigs)
        // red team R8: the old payload, wallet ‖ nonce ‖ to ‖ value ‖ data, read these two calls as the same bytes
        val signed = be(1000000, 32) ++ ByteVector(0xde, 0xad, 0xbe, 0xef)
        val signedSigs = keys.take(2).map(EthKeys.sign(_, ExampleMessages.multisigExecute(wallet, 0, to, 5, signed).fixture))
        List(
          Case("2 of 3 owners sign", "multisig_wallet", state, exec(keys.take(2).map(EthKeys.sign(_, digest))), Nil),
          Case("one owner twice is rejected", "multisig_wallet", state, exec(List.fill(2)(EthKeys.sign(keys(0), digest))), Nil),
          Case("a non-owner does not count", "multisig_wallet", state, exec(List(keys(0), keys(3)).map(EthKeys.sign(_, digest))), Nil),
          Case(
            "an unrecoverable signature is an error",
            "multisig_wallet",
            state,
            exec(List(ByteVector.fill(32)(0) ++ ByteVector.fill(32)(0x11) :+ 27.toByte)),
            Nil
          ),
          Case(
            "signatures over one call do not authorise another call with the same bytes",
            "multisig_wallet",
            state,
            call(to ++ be(5, 32), 1000000, signed.drop(32), signedSigs),
            Nil
          ),
          Case(
            "signatures over one call do not authorise other call data",
            "multisig_wallet",
            state,
            call(to, 5, signed.drop(32), signedSigs),
            Nil
          )
        )
      }
      amm <- IO.pure {
        List(
          Case("swap 0 for 1", "uniswap_v2", pool, swap, List(s("trader"))),
          Case(
            "swap below minOut is rejected",
            "uniswap_v2",
            pool,
            """{"method": "swap", "zeroForOne": true, "amountIn": 10000, "minOut": 40000}""",
            List(s("trader"))
          ),
          Case("add liquidity", "uniswap_v2", pool, """{"method": "addLiquidity", "amount0": 1000, "amount1": 4000}""", List(s("lp2"))),
          Case("remove liquidity", "uniswap_v2", pool, """{"method": "removeLiquidity", "liquidity": 250000}""", List(s("lp1")))
        )
      }
      vesting <- IO.pure {
        val grant = value("""{"beneficiary": "ann", "start": 1000, "cliff": 1250, "duration": 1000, "total": 3000, "released": 0}""")
        List(1249L, 1333L, 5000L).map(at => Case(s"release at $at", "vesting", grant, """{"method": "release"}""", List(t(at))))
      }
      airdrop <- IO.pure {
        val entries = (0 until 5).toList.map(i => value(s"""[$i, "acct$i", ${(i + 1) * 100}]"""))
        val tree = MerkleTree.fromLeaves[Sha256, CanonicalValue](entries).fixture
        val proof = render(tree.inclusionProof(3L).flatMap(MerkleCodec.encodeInclusion(_)).fixture)
        val state = value(s"""{"head": {"root": ${h(tree.root.bytes)}, "size": ${tree.size}}, "claimed": {}}""")
        List(
          Case(
            "a listed claim",
            "merkle_airdrop",
            state,
            s"""{"method": "claim", "index": 3, "account": "acct3", "amount": 400, "proof": $proof}""",
            Nil
          ),
          Case(
            "another amount is rejected",
            "merkle_airdrop",
            state,
            s"""{"method": "claim", "index": 3, "account": "acct3", "amount": 4000, "proof": $proof}""",
            Nil
          )
        )
      }
      auction <- IO.pure {
        val salt = ByteVector.fill(32)(1)
        val commitment = EthKeys.keccak(be(70, 32) ++ salt)
        val committed = value(
          s"""{"seller": "sam", "item": "lot-1", "commitEnd": 100, "revealEnd": 200, "commits": {"ann": ${h(commitment)}},
                        | "highestBid": 0, "highestBidder": "", "settled": false}""".stripMargin
        )
        List(
          Case(
            "reveal a committed bid",
            "sealed_bid_auction",
            committed,
            s"""{"method": "reveal", "amount": 70, "salt": ${h(salt)}}""",
            List(s("ann"), t(150))
          ),
          Case(
            "a bid that does not match is rejected",
            "sealed_bid_auction",
            committed,
            s"""{"method": "reveal", "amount": 80, "salt": ${h(salt)}}""",
            List(s("ann"), t(150))
          )
        )
      }
      dao <- IO.pure {
        val voted = value(
          """{"weights": {"a": 40, "b": 35, "c": 25}, "quorum": 50, "nextId": 1, "proposals": {"0": {"action": {"kind": "call", "target": "treasury"},
                   | "deadline": 100, "for": 40, "against": 25, "voters": {"a": true, "c": true}, "executed": false}}}""".stripMargin
        )
        List(
          Case("execute a passed proposal", "dao", voted, """{"method": "execute", "id": 0}""", List(s("x"), t(100))),
          Case("execute before the deadline is rejected", "dao", voted, """{"method": "execute", "id": 0}""", List(s("x"), t(99))),
          Case("vote twice is rejected", "dao", voted, """{"method": "vote", "id": 0, "support": true}""", List(s("a"), t(10)))
        )
      }
      // ---- Ergo
      crowd <- (
        prove("crowdfunding: the project", dlog(11), Vector(BigInt(11)), tx),
        prove("crowdfunding: a backer", dlog(21), Vector(BigInt(21)), tx)
      ).mapN { (pp, p1) =>
        val funded = value(
          s"""{"project": ${h(pk(11))}, "goal": 100, "deadline": 50, "pledges": {${h(pk(21))}: 60, ${h(pk(22))}: 50}, "claimed": false}"""
        )
        val short = value(s"""{"project": ${h(pk(11))}, "goal": 100, "deadline": 50, "pledges": {${h(pk(21))}: 60}, "claimed": false}""")
        List(
          Case(
            "the project claims a funded campaign",
            "crowdfunding",
            funded,
            s"""{"method": "claim", "proof": ${h(pp)}}""",
            List(t(30), txb)
          ),
          Case("a backer cannot claim", "crowdfunding", funded, s"""{"method": "claim", "proof": ${h(p1)}}""", List(t(30), txb)),
          Case(
            "a backer refunds a missed goal",
            "crowdfunding",
            short,
            s"""{"method": "refund", "backer": ${h(pk(21))}, "proof": ${h(p1)}}""",
            List(t(60), txb)
          )
        )
      }
      oracle <- {
        val oracles = Vector(31, 32, 33, 34).map(BigInt(_))
        val pool = ByteVector.fill(32)(0x0a)
        val otherPool = ByteVector.fill(32)(0x0b)
        def points(pool: ByteVector) = List(31 -> 100, 32 -> 102, 33 -> 98, 34 -> 105).traverse {
          case (w, v) =>
            prove(
              s"oracle_pool: oracle $w, pool ${pool.toHex}",
              dlog(w),
              Vector(BigInt(w)),
              ExampleMessages.oracleDatapoint(pool, 1, v).fixture
            )
              .map(p => s"""{"oracle": ${h(pk(w))}, "value": $v, "proof": ${h(p)}}""")
        }
        (points(pool), points(otherPool)).mapN { (ps, others) =>
          val state = value(
            s"""{"pool": ${h(pool)}, "oracles": [${oracles
                .map(w => h(pk(w)))
                .mkString(", ")}], "minDatapoints": 3, "epoch": 0, "rate": 0, "epochLength": 60, "lastUpdate": 0}"""
          )
          List(
            Case(
              "update to the median",
              "oracle_pool",
              state,
              s"""{"method": "update", "datapoints": [${ps.mkString(", ")}]}""",
              List(t(60))
            ),
            Case(
              "one datapoint per oracle",
              "oracle_pool",
              state,
              s"""{"method": "update", "datapoints": [${(ps.take(2) :+ ps.head).mkString(", ")}]}""",
              List(t(60))
            ),
            Case(
              "datapoints signed for another pool are invalid",
              "oracle_pool",
              state,
              s"""{"method": "update", "datapoints": [${others.mkString(", ")}]}""",
              List(t(60))
            )
          )
        }
      }
      bank <- IO.pure {
        val oracle = List("oracle" -> value("""{"rate": 2000000}"""))
        def b(r: Long, s0: Long, rc: Long) =
          value(s"""{"reserve": $r, "stable": $s0, "reserveCoins": $rc, "feePercent": 2, "defaultReservePrice": 1000000}""")
        List(
          Case("mint reservecoins", "sigmausd_bank", b(0, 0, 0), """{"method": "mintReserve", "amount": 1000}""", Nil, inputs = oracle),
          Case(
            "mint stablecoins",
            "sigmausd_bank",
            b(1020000000L, 0, 1000),
            """{"method": "mintStable", "amount": 100}""",
            Nil,
            inputs = oracle
          ),
          Case(
            "mint stablecoins below 400% is rejected",
            "sigmausd_bank",
            b(1346400000L, 160, 1000),
            """{"method": "mintStable", "amount": 20}""",
            Nil,
            inputs = oracle
          ),
          Case(
            "redeem reservecoins",
            "sigmausd_bank",
            b(1346400000L, 160, 1000),
            """{"method": "redeemReserve", "amount": 10}""",
            Nil,
            inputs = oracle
          )
        )
      }
      stealth <- {
        val y = BigInt(777)
        val g = Secp256k1Group.Generator
        val u = Secp256k1Group.base(BigInt(555))
        val r = BigInt(1001)
        val bg = g * r
        val bh = u * r
        val bu = g * (y * r)
        val bv = u * (y * r)
        prove("stealth_address: the receiver", SigmaProp.dhTuple(bg, bh, bu, bv).fixture, Vector(y), tx).map { p =>
          val call = s"""{"method": "spend", "box": {"g": ${h(bg.bytes)}, "h": ${h(bh.bytes)}, "u": ${h(bu.bytes)}, "v": ${h(
              bv.bytes
            )}}, "proof": ${h(p)}}"""
          List(
            Case("the receiver spends", "stealth_address", value("{}"), call, List(txb)),
            Case(
              "the proof does not spend another transaction",
              "stealth_address",
              value("{}"),
              call,
              List("txHash" -> CBytes(ByteVector.fill(32)(0x52)))
            )
          )
        }
      }
      house <- prove("auction_house: a bid", dlog(42), Vector(BigInt(42)), tx).map { pa =>
        val start = value(
          s"""{"seller": ${h(
              pk(41)
            )}, "item": "lot-9", "reserve": 100, "minStepPercent": 5, "end": 1000, "extendWindow": 60, "extendBy": 120,
                      | "bid": 0, "bidder": "", "settled": false}""".stripMargin
        )
        List(
          Case(
            "a first bid at the reserve",
            "auction_house",
            start,
            s"""{"method": "bid", "bidder": ${h(pk(42))}, "amount": 100, "proof": ${h(pa)}}""",
            List(t(100), txb)
          ),
          Case(
            "a late bid extends the end",
            "auction_house",
            start,
            s"""{"method": "bid", "bidder": ${h(pk(42))}, "amount": 100, "proof": ${h(pa)}}""",
            List(t(950), txb)
          ),
          Case("settle with no bids returns the item", "auction_house", start, """{"method": "settle"}""", List(t(1000), txb))
        )
      }
      treasury <- {
        val ws = Vector(51, 52, 53).map(BigInt(_))
        val treasury = ByteVector.fill(8)(0x7e)
        val to = ByteVector.fill(20)(0x0c)
        val msg = Hasher[Blake2b256].digest(treasury ++ be(0, 8) ++ to ++ be(40, 32)).bytes
        prove("threshold_treasury: 2 of 3", SigmaProp.threshold(2, ws.map(dlog)).fixture, ws.take(2), msg).map { p =>
          def state(n: Int) =
            value(s"""{"treasury": ${h(treasury)}, "signers": [${ws.map(w => h(pk(w))).mkString(", ")}], "k": 2, "nonce": $n}""")
          List(
            Case(
              "2 of 3 sign",
              "threshold_treasury",
              state(0),
              s"""{"method": "spend", "to": ${h(to)}, "amount": 40, "proof": ${h(p)}}""",
              Nil
            ),
            Case(
              "no replay at the next nonce",
              "threshold_treasury",
              state(1),
              s"""{"method": "spend", "to": ${h(to)}, "amount": 40, "proof": ${h(p)}}""",
              Nil
            )
          )
        }
      }
      edges <- boundary(jlvm)
    } yield
      erc721 ++ wallet ++ amm ++ vesting ++ airdrop ++ auction ++ dao ++ crowd ++ oracle ++ bank ++ stealth ++ house ++ treasury ++ edges

  /** The file's exact bytes, as this generator writes them. */
  def rendered(jlvm: Jlvm): IO[String] =
    cases(jlvm).flatMap { cs =>
      cs.traverse { c =>
        programText(c.program).map { program =>
          val value = ContractHarness.data(c.state, c.call, c.inputs)
          val env = c.env.map { case (k, v) => k -> render(v) }
          Json.fromFields(
            List("name" -> s"contract ${c.program}: ${c.name}".asJson, "program" -> program.asJson, "data" -> render(value).asJson) ++
            Option.when(env.nonEmpty)("env" -> Json.fromFields(env.map { case (k, v) => k -> v.asJson })) ++
            c.gasLimit.map(l => "gasLimit" -> l.asJson) ++
            Option.when(c.encoded)("programCbor" -> programEncoding(program).toHex.asJson) ++
            Option.when(c.encoded)("dataCbor" -> dataEncoding(value).toHex.asJson)
          )
        }
      }.map { rows =>
        Json
          .obj(
            "source" -> "dilf4s example contracts (lang/scala/jlvm/src/test/resources/programs), generated by ContractVectorCases".asJson,
            "cases"  -> rows.asJson
          )
          .spaces2 + "\n"
      }
    }

  def run(args: List[String]): IO[ExitCode] =
    Jlvm
      .load[IO]
      .flatMap(rendered)
      .flatMap(text => IO.blocking(Files.write(path, text.getBytes(UTF_8))))
      .as(ExitCode.Success)
}
