package xyz.kd5ujc.crypto.sigma

import scala.deriving.Mirror

import xyz.kd5ujc.test.stack.StackProbe

import scodec.bits.ByteVector
import weaver.{Expectations, SimpleIOSuite}

/**
 * A proposition nested 20,000 deep, built around the smart constructors (Scala 3 product mirrors), as a caller can:
 * what it measures of its tree (depth, leaves, proof length) is read without a walk, its equality, hash and rendering
 * walk it with worklists, and the smart constructors and the verifier refuse it at the depth bound (sigma.md section 3),
 * all on half a normal stack.
 */
object SigmaStackSuite extends SimpleIOSuite {

  private val Deep = 20000

  private val mirrorAnd = summon[Mirror.ProductOf[SigmaProp.And]]
  private val mirrorOr = summon[Mirror.ProductOf[SigmaProp.Or]]
  private val mirrorThreshold = summon[Mirror.ProductOf[SigmaProp.Threshold]]

  private def leafOr(f: SigmaProp => Expectations): Expectations =
    SigmaProp.dlog(Secp256k1Group.Generator).fold(e => failure(s"the generator is a statement: $e"), f)

  /** `n` connectives, each holding the one below it, over `bottom`. */
  private def nest(n: Int, bottom: SigmaProp)(node: SigmaProp => SigmaProp): SigmaProp =
    (1 to n).foldLeft(bottom)((c, _) => node(c))

  private val tooDeep: SigmaError = SigmaError.InvalidProposition(SigmaError.PropositionReason.Depth(SigmaProp.MaxDepth))

  test("a proposition 20,000 deep is measured, compared, hashed and rendered without a walk of the stack") {
    StackProbe.fits("20,000 deep") {
      SigmaProp.dlog(Secp256k1Group.Generator).map { leaf =>
        val and = nest(Deep, leaf)(c => mirrorAnd.fromProduct(Tuple1(Vector(c))))
        val again = nest(Deep, leaf)(c => mirrorAnd.fromProduct(Tuple1(Vector(c))))
        val or = nest(Deep, leaf)(c => mirrorOr.fromProduct(Tuple1(Vector(c, leaf))))
        val threshold = nest(Deep, leaf)(c => mirrorThreshold.fromProduct((1, Vector(c, leaf, leaf))))
        val other = nest(Deep, mirrorOr.fromProduct(Tuple1(Vector(leaf))))(c => mirrorAnd.fromProduct(Tuple1(Vector(c))))
        val rendered = and.toString == "And(Vector(" * Deep + leaf.toString + "))" * Deep
        (
          (and.depth, and.leaves, Sigma.proofLength(and)),
          (or.depth, or.leaves, Sigma.proofLength(or)),
          (threshold.depth, threshold.leaves, Sigma.proofLength(threshold)),
          (and == again, and.hashCode == again.hashCode, and == other, and == or),
          rendered
        )
      }
    } {
      case Left(e) => failure(s"the generator is a statement: $e")
      case Right((and, or, threshold, (same, sameHash, otherBottom, otherKind), rendered)) =>
        val (challenge, response) = (Sigma.ChallengeSize.toLong, Secp256k1Group.ScalarSize.toLong)
        expect
          .same((Deep + 1, 1, challenge + response), and)
          .and(expect.same((Deep + 1, Deep + 1, challenge + (Deep + 1) * response + Deep * challenge), or))
          // a 1-of-3 holds 2 challenges' worth of coefficients
          .and(expect.same((Deep + 1, 2 * Deep + 1, challenge + (2 * Deep + 1) * response + 2 * Deep * challenge), threshold))
          .and(expect(same, "two trees built alike are equal"))
          .and(expect(sameHash, "and hash alike"))
          .and(expect(!otherBottom, "a tree whose deepest node differs is not equal"))
          .and(expect(!otherKind, "nor is a tree of another connective"))
          .and(expect(rendered, "the rendering is the derived one, each node around the one below it, to the leaf"))
    }
  }

  test("a proposition 20,000 deep is refused at the depth bound by the smart constructors, the verifier and the prover") {
    StackProbe.fits("refused") {
      SigmaProp.dlog(Secp256k1Group.Generator).map { leaf =>
        val deep = nest(Deep, leaf)(c => mirrorAnd.fromProduct(Tuple1(Vector(c))))
        (
          SigmaProp.and(Vector(deep)),
          SigmaProp.validate(deep),
          Sigma.check(deep, ByteVector.fill(Sigma.proofLength(deep))(1), ByteVector.empty),
          SigmaProver.proveWith(deep, Vector(BigInt(1)), ByteVector.empty, ByteVector(1)).left.map {
            case SigmaProver.Error.InvalidProposition(cause) => Some(cause)
            case _                                           => None
          }
        )
      }
    } {
      case Left(e) => failure(s"the generator is a statement: $e")
      case Right((and, validated, checked, proved)) =>
        expect
          .same(Left(tooDeep), and)
          .and(expect.same(Left(tooDeep), validated))
          .and(expect.same(Left(tooDeep), checked))
          .and(expect.same(Left(Some(tooDeep)), proved))
    }
  }

  pureTest("a tree that shares its child at every level counts it once per use, saturating its leaves and proof length") {
    leafOr { leaf =>
      def shared(n: Int) = nest(n, leaf)(c => mirrorAnd.fromProduct(Tuple1(Vector(c, c))))
      val (below, at) = (shared(57), shared(58))
      // 2^57 leaves, each a response: 2^62 bytes and a challenge; 2^58 leaves' responses are 2^63 bytes, past a Long
      expect
        .same(
          (58, Int.MaxValue, Sigma.ChallengeSize.toLong + (1L << 57) * Secp256k1Group.ScalarSize),
          (below.depth, below.leaves, Sigma.proofLength(below))
        )
        .and(expect.same((59, Int.MaxValue, Long.MaxValue), (at.depth, at.leaves, Sigma.proofLength(at))))
    }
  }

  pureTest("a shallow proposition renders as the derived rendering would") {
    leafOr { leaf =>
      val or = mirrorOr.fromProduct(Tuple1(Vector(leaf, leaf)))
      val inner = mirrorThreshold.fromProduct((2, Vector(leaf, leaf)))
      val tree = mirrorThreshold.fromProduct((1, Vector(mirrorAnd.fromProduct(Tuple1(Vector(leaf, or))), inner)))
      // the outer node as Scala's case-class renderer writes it, from its children's renderings
      expect
        .same(s"Threshold(1,Vector(And(Vector($leaf, Or(Vector($leaf, $leaf)))), Threshold(2,Vector($leaf, $leaf))))", tree.toString)
        .and(expect.same(scala.runtime.ScalaRunTime._toString(tree), tree.toString))
    }
  }
}
