package xyz.kd5ujc.jlvm

import cats.syntax.all._

import xyz.kd5ujc.accumulators.poseidon.{PoseidonMerkleError, PoseidonMerkleProof, PoseidonMerkleTree}
import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.canonical.{CanonicalValue, ValueKind}
import xyz.kd5ujc.core.hash.{Fr, Poseidon => PoseidonHash}
import xyz.kd5ujc.crypto.vrf.{EcVrfTai, Vrf, VrfError}
import xyz.kd5ujc.crypto.zk.{Bn254, Bn254Engine, Groth16Error, Sp1Groth16, ZkError}
import xyz.kd5ujc.jlvm.JlvmError._

import scodec.bits.ByteVector

/**
 * The zero-knowledge and curve operations (docs/specs/jlvm.md §6), over the dilf4s backends. Arguments and results follow
 * metakit's `CryptoOps`, with its `0x`-hex strings read as byte strings: field elements and scalars are 32 bytes
 * big-endian, a G1 point is 64 bytes `x || y`, a G2 point is 128 bytes in EIP-197 order (imaginary part first), and the
 * all-zero encoding is the point at infinity.
 *
 * A value of the wrong kind is a [[JlvmError.Type]]; a wrong argument count an [[JlvmError.Arity]]; bytes that do not
 * encode the expected object (wrong width, a non-canonical field element, a point off the curve or outside the subgroup)
 * a [[JlvmError.Crypto]]. A well-formed proof that does not verify is `false`, never an error.
 */
final class ZkOps(engine: Bn254Engine) {

  import ZkOps._

  type Result = Either[JlvmError, CanonicalValue]

  /** None for operations this object does not implement. */
  def apply(op: Op, args: Vector[CanonicalValue]): Option[Result] =
    op match {
      case Op.Poseidon      => Option(poseidon(op, args))
      case Op.PmtVerify     => Option(pmtVerify(op, args))
      case Op.Groth16Verify => Option(groth16Verify(op, args))
      case Op.EcvrfVerify   => Option(ecvrfVerify(op, args))
      case Op.Bn254Add      => Option(bn254Add(op, args))
      case Op.Bn254Mul      => Option(bn254Mul(op, args))
      case Op.Bn254Pairing  => Option(bn254Pairing(op, args))
      case _                => Option.empty
    }

  // ---- poseidon [x1, .., xn] or [[x1, .., xn]], 1 <= n <= 4 -> 32 bytes

  private def poseidon(op: Op, args: Vector[CanonicalValue]): Result = {
    val inputs = args match {
      case Vector(CArray(vs)) if vs.nonEmpty => vs
      case _                                 => args
    }
    for {
      _ <- Either.cond(
        inputs.nonEmpty && inputs.size <= PoseidonHash.MaxInputs,
        (),
        JlvmError.Arity(op, ArgumentCount.Between(1, PoseidonHash.MaxInputs), inputs.size)
      )
      xs     <- inputs.zipWithIndex.traverse { case (v, i) => fr(op, Role.Input(i), v) }
      digest <- PoseidonHash.hash(xs).leftMap(e => JlvmError.Crypto(op, CryptoReason.Refused(CryptoCause.Poseidon(e))))
      out    <- Values.bytesValue(op, FlatBytes(Bn254.be32(digest.value)))
    } yield out
  }

  // ---- pmt_verify [root, leaf, index, [siblings, root-first], depth] -> bool

  /**
   * The depth is the verifier's (zk.md §4): its range is checked before the path's length, then the index against it, and
   * all three before a sibling is read (conformance.md's decoding order: an argument's O(1) checks first). A path of any
   * other length is refused, so no inner node passes as a leaf.
   */
  private def pmtVerify(op: Op, args: Vector[CanonicalValue]): Result =
    args match {
      case Vector(rootV, leafV, indexV, siblingsV, depthV) =>
        for {
          root  <- fr(op, Role.Root, rootV)
          leaf  <- fr(op, Role.Leaf, leafV)
          index <- integer(op, Role.Index, indexV)
          raw   <- array(op, Role.Siblings, siblingsV)
          depth <- integer(op, Role.Depth, depthV)
          d <- Either.cond(
            depth >= 1 && depth <= MaxSiblings,
            depth.toInt,
            poseidonMerkle(op, Role.Depth, PoseidonMerkleError.depth(depth))
          )
          _ <- Either.cond(
            raw.size == d,
            (),
            poseidonMerkle(op, Role.Siblings, PoseidonMerkleError.DepthMismatch(d.toLong, raw.size.toLong))
          )
          // the index is charged as one element, whatever its size: the error never renders it
          _ <- Either.cond(
            index >= 0 && index < (BigInt(1) << d),
            (),
            poseidonMerkle(op, Role.Index, PoseidonMerkleError.position(index, d.toLong))
          )
          sibs  <- raw.zipWithIndex.traverse { case (v, i) => fr(op, Role.Sibling(i), v) }
          proof <- PoseidonMerkleProof.from(index, sibs).leftMap(poseidonMerkle(op, Role.Index, _))
        } yield Values.bool(PoseidonMerkleTree.computeRoot(leaf, proof) == root)
      case _ => JlvmError.Arity(op, ArgumentCount.Exactly(5), args.size).asLeft
    }

  private def poseidonMerkle(op: Op, role: Role, e: PoseidonMerkleError): JlvmError =
    JlvmError.Crypto(op, CryptoReason.Refused(CryptoCause.PoseidonMerkle(e), role))

  // ---- groth16_verify [programVKey (32), publicValues, proof (SP1 Groth16 v6.1.0)] -> bool

  private def groth16Verify(op: Op, args: Vector[CanonicalValue]): Result =
    args match {
      case Vector(vkeyV, publicV, proofV) =>
        for {
          vkey    <- sized(op, Role.Vkey, vkeyV, FieldBytes)
          pubVals <- bytes(op, Role.PublicValues, publicV)
          proof   <- bytes(op, Role.Proof, proofV)
          valid <- Sp1Groth16.verify(engine)(vkey, pubVals, proof) match {
            case Right(())                           => true.asRight
            case Left(e @ Groth16Error.Malformed(_)) => JlvmError.Crypto(op, CryptoReason.Refused(CryptoCause.Groth16(e))).asLeft
            case Left(Groth16Error.InvalidProof(_) | Groth16Error.PairingCheckFailed | Groth16Error.Rejected(_)) => false.asRight
          }
        } yield Values.bool(valid)
      case _ => JlvmError.Arity(op, ArgumentCount.Exactly(3), args.size).asLeft
    }

  // ---- ecvrf_verify [pk (32), alpha, proof (80)] -> {valid: true, beta: 64 bytes} | {valid: false}

  private def ecvrfVerify(op: Op, args: Vector[CanonicalValue]): Result =
    args match {
      case Vector(pkV, alphaV, proofV) =>
        for {
          pk    <- sized(op, Role.PublicKey, pkV, VrfKeyBytes)
          alpha <- bytes(op, Role.Alpha, alphaV)
          proof <- sized(op, Role.Proof, proofV, Vrf.ProofLength)
          out <- Vrf[EcVrfTai].verifyBytes(pk, alpha, proof) match {
            case Right(beta) => Values.map(op, List("valid" -> True, "beta" -> Values.bytes(FlatBytes(beta.bytes))))
            case Left(e @ VrfError.Malformed(_, _, _)) => JlvmError.Crypto(op, CryptoReason.Refused(CryptoCause.Vrf(e))).asLeft
            case Left(
                  VrfError.InvalidPublicKey | VrfError.SmallOrderPublicKey | VrfError.InvalidGamma | VrfError.NonCanonicalScalar |
                  VrfError.ChallengeMismatch | VrfError.KeyMismatch | VrfError.HashToCurveFailed(_) | VrfError.ZeroNonce
                ) =>
              Values.map(op, List("valid" -> False))
          }
        } yield out
      case _ => JlvmError.Arity(op, ArgumentCount.Exactly(3), args.size).asLeft
    }

  // ---- bn254_add [a (64), b (64)] -> 64; bn254_mul [p (64), scalar (32)] -> 64 (EIP-196)

  private def bn254Add(op: Op, args: Vector[CanonicalValue]): Result =
    args match {
      case Vector(aV, bV) =>
        for {
          a   <- sized(op, Role.A, aV, G1Bytes)
          b   <- sized(op, Role.B, bV, G1Bytes)
          sum <- engine.add(a, b).leftMap(zkError(op, Role.Sum))
          out <- Values.bytesValue(op, FlatBytes(sum))
        } yield out
      case _ => JlvmError.Arity(op, ArgumentCount.Exactly(2), args.size).asLeft
    }

  /** Any 256-bit scalar; G1 has prime order r, so reducing it mod r first gives the same point. */
  private def bn254Mul(op: Op, args: Vector[CanonicalValue]): Result =
    args match {
      case Vector(pV, sV) =>
        for {
          p   <- sized(op, Role.Point, pV, G1Bytes)
          s   <- sized(op, Role.Scalar, sV, FieldBytes)
          q   <- engine.mul(p, s).leftMap(zkError(op, Role.Point))
          out <- Values.bytesValue(op, FlatBytes(q))
        } yield out
      case _ => JlvmError.Arity(op, ArgumentCount.Exactly(2), args.size).asLeft
    }

  // ---- bn254_pairing [[g1, g2], ..] or [[[g1, g2], ..]] -> bool (EIP-197; no pairs is true)

  /** A single argument whose elements are all arrays is the list of pairs (a pair holds bytes, never arrays). */
  private def bn254Pairing(op: Op, args: Vector[CanonicalValue]): Result = {
    val pairs = args match {
      case Vector(CArray(vs)) if vs.forall(isArray) => vs
      case _                                        => args
    }
    for {
      _  <- Either.cond(pairs.size <= MaxPairs, (), crypto(op, CryptoReason.PairCount(MaxPairs, pairs.size)))
      ps <- pairs.zipWithIndex.traverse { case (v, i) => pair(op, i, v) }
      ok <- engine.pairing(ps).leftMap(zkError(op, Role.Pairing))
    } yield Values.bool(ok)
  }

  private def pair(op: Op, i: Int, v: CanonicalValue): Either[JlvmError, (FlatBytes, FlatBytes)] =
    v match {
      case CArray(Vector(a, b)) => (sized(op, Role.PairG1(i), a, G1Bytes), sized(op, Role.PairG2(i), b, G2Bytes)).tupled
      case CArray(vs)           => crypto(op, CryptoReason.PairWidth(i, vs.size)).asLeft
      case other => JlvmError.Type(op, TypeReason.Expected(Vector(ValueKind.Array), ValueKind.of(other), Role.Pair(i))).asLeft
    }

  // ---- argument decoding

  private def crypto(op: Op, reason: CryptoReason): JlvmError = JlvmError.Crypto(op, reason)

  private def isArray(v: CanonicalValue): Boolean = v match {
    case CArray(_) => true
    case _         => false
  }

  private def raw(op: Op, role: Role, v: CanonicalValue): Either[JlvmError, ByteVector] =
    v match {
      case CBytes(b) => b.asRight
      case other     => JlvmError.Type(op, TypeReason.Expected(Vector(ValueKind.Bytes), ValueKind.of(other), role)).asLeft
    }

  /** Bytes charged by weight (`groth16_verify`'s, `ecvrf_verify`'s alpha), flattened: the charge pays for the copy. */
  private def bytes(op: Op, role: Role, v: CanonicalValue): Either[JlvmError, FlatBytes] = raw(op, role, v).map(FlatBytes(_))

  /** Bytes of a fixed width, checked from the size alone before they are flattened: the copy is bounded by the width. */
  private def sized(op: Op, role: Role, v: CanonicalValue, width: Long): Either[JlvmError, FlatBytes] =
    raw(op, role, v).flatMap(b => Either.cond(b.size == width, FlatBytes(b), crypto(op, CryptoReason.ByteWidth(role, width, b.size))))

  private def integer(op: Op, role: Role, v: CanonicalValue): Either[JlvmError, BigInt] =
    v match {
      case CInt(i) => i.asRight
      case other   => JlvmError.Type(op, TypeReason.Expected(Vector(ValueKind.Int), ValueKind.of(other), role)).asLeft
    }

  private def array(op: Op, role: Role, v: CanonicalValue): Either[JlvmError, Vector[CanonicalValue]] =
    v match {
      case CArray(vs) => vs.asRight
      case other      => JlvmError.Type(op, TypeReason.Expected(Vector(ValueKind.Array), ValueKind.of(other), role)).asLeft
    }

  /** 32 bytes, big-endian, below the BN254 scalar field modulus r. */
  private def fr(op: Op, role: Role, v: CanonicalValue): Either[JlvmError, Fr] =
    sized(op, role, v, FieldBytes).flatMap(b =>
      Fr.from(BigInt(1, b.toArray))
        .leftMap(e => JlvmError.Crypto(op, CryptoReason.Refused(CryptoCause.Poseidon(e), role)))
    )

  /** For the curve operations a point off the curve or outside the subgroup is malformed input, as in metakit. */
  private def zkError(op: Op, role: Role)(e: ZkError): JlvmError = JlvmError.Crypto(op, CryptoReason.Refused(CryptoCause.Zk(e), role))
}

object ZkOps {

  /** The most pairs `bn254_pairing` accepts (metakit has no bound; gas already grows with the count). */
  val MaxPairs: Int = xyz.kd5ujc.models.limits.JlvmMaxPairs

  /** The deepest tree `pmt_verify` verifies, and so the most siblings it accepts. */
  val MaxSiblings: Int = PoseidonMerkleTree.MaxDepth

  private val FieldBytes: Long = 32L
  private val VrfKeyBytes: Long = 32L
  private val G1Bytes: Long = 64L
  private val G2Bytes: Long = 128L

  /** On the pure-Scala engine: the reference, for tests. */
  val reference: ZkOps = new ZkOps(Bn254Engine.reference)
}
