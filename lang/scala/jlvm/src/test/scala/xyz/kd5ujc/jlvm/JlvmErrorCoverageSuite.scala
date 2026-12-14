package xyz.kd5ujc.jlvm

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.Files

import cats.effect.IO
import cats.syntax.all._

import scala.compiletime.constValueTuple
import scala.deriving.Mirror

import xyz.kd5ujc.core.canonical.{CanonicalError, CanonicalJson, DecodeFailure}
import xyz.kd5ujc.jlvm.JlvmError._
import xyz.kd5ujc.models.{jlvm_errors => views, jlvm_vectors => model}

import weaver.SimpleIOSuite

/**
 * The coverage gate of docs/specs/conformance.md §6 for the JLVM's errors: every case of `JlvmError` has a row of
 * `jlvm_v3.json` pinning it whole, both kinds of `Site` (an operation, and the `var` read of a computed path) have a
 * row pinning an error's `op` (jlvm.md §3), and the reasons, roles, constructs, path refusals, call names and counts
 * no row pins are exactly the listed unreachable ones. The cases come
 * from the compiler (`Mirror.SumOf`) and the generated kinds, so a new kind, site or reason fails this suite until a
 * generator gives it a row or it is listed; the pinned errors come from the committed vector file.
 */
object JlvmErrorCoverageSuite extends SimpleIOSuite {

  /** The case names of a sealed type, in declaration order. */
  inline def kinds[T](using m: Mirror.SumOf[T]): List[String] =
    constValueTuple[m.MirroredElemLabels].productIterator.map(_.toString).toList

  def uncovered[A](kinds: List[A], pinned: Set[A]): List[A] = kinds.filterNot(pinned)

  final case class ReadFailure(cause: CanonicalError | DecodeFailure) extends RuntimeException(cause.toString)

  private val errors: IO[List[views.JlvmError]] =
    IO.blocking(new String(Files.readAllBytes(JlvmVectors.path), UTF_8))
      .flatMap { text =>
        CanonicalJson.parse(text).flatMap(model.JlvmVectors.codec.decoder.decode(_)).leftMap(ReadFailure(_)).liftTo[IO]
      }
      .map(v =>
        (v.cases.map(_.outcome) ++ v.decodings.map(_.outcome)).toList.flatMap {
          case e: model.JlvmError => Some(e.error)
          case _: model.JlvmValue => None
        }
      )

  /** An error's `op`: present exactly for the kinds that carry a site. */
  def site(e: views.JlvmError): Option[Site] = e match {
    case views.JlvmError.Type(op, _)       => Some(op)
    case views.JlvmError.Arity(op, _, _)   => Some(op)
    case views.JlvmError.Arithmetic(op, _) => Some(op)
    case views.JlvmError.Domain(op, _)     => Some(op)
    case views.JlvmError.Crypto(op, _, _)  => Some(op)
    case _: views.JlvmError.Malformed      => None
    case _: views.JlvmError.Limit          => None
    case _: views.JlvmError.OutOfGas       => None
  }

  def cause(e: views.JlvmError): Option[views.JlvmCryptoCause] = e match {
    case views.JlvmError.Crypto(_, _, c) => c
    case _                               => None
  }

  test("exactly 116 Crypto refusals record the expected cause families") {
    errors.map { es =>
      val caused = es.filter(cause(_).isDefined)
      val expected = Set(
        CryptoCauseKind.Signing,
        CryptoCauseKind.Sigma,
        CryptoCauseKind.Zk,
        CryptoCauseKind.Groth16,
        CryptoCauseKind.Merkle,
        CryptoCauseKind.Trie,
        CryptoCauseKind.Poseidon,
        CryptoCauseKind.PoseidonMerkle
      )
      expect
        .same(Set(JlvmErrorKind.Crypto), caused.map(_.kind).toSet)
        .and(expect.same(116, caused.size))
        .and(expect.same(expected, caused.flatMap(cause).map(_.kind).toSet))
    }
  }

  test("a Crypto row holds a cause exactly when its reason is Refused (conformance.md section 3)") {
    def refusal(r: views.JlvmCryptoReason): Boolean = r match {
      case _: views.JlvmCryptoReason.Refused => true
      case _                                 => false
    }
    errors.map { es =>
      val crypto = es.collect { case e: views.JlvmError.Crypto => e }
      expect
        .same(Vector.empty, crypto.filter(e => refusal(e.reason) != e.cause.isDefined))
        .and(expect.same(116, crypto.count(e => refusal(e.reason))))
    }
  }

  enum SiteKind { case Operation, Variable }

  def category(s: Site): SiteKind = s match {
    case _: Op                                      => SiteKind.Operation
    case xyz.kd5ujc.models.jlvm_errors.JlvmSite.Var => SiteKind.Variable
  }

  pureTest("native crypto cause families exactly match generated protocol kinds") {
    expect.same(kinds[CryptoCause], CryptoCauseKind.values.toList.map(_.wire))
  }

  test("every JLVM error kind has a vector row") {
    errors.map { es =>
      val all = JlvmErrorKind.values.toList
      expect
        .same(all.toSet, es.map(_.kind).toSet)
        .and(expect.same(kinds[JlvmError], all.map(_.wire)))
    }
  }

  test("both site categories have rows, and every recorded op decodes as a site") {
    errors.map(es => expect.same(SiteKind.values.toSet, es.flatMap(site).map(category).toSet))
  }

  pureTest("an op is recorded exactly for the kinds whose errors carry a site, in the native error and its view") {
    val withSite = Set(JlvmErrorKind.Type, JlvmErrorKind.Arity, JlvmErrorKind.Arithmetic, JlvmErrorKind.Domain, JlvmErrorKind.Crypto)
    val sample: List[JlvmError] = List(
      JlvmError.Malformed(MalformedReason.NotJson),
      JlvmError
        .Type(Op.Add, TypeReason.Expected(Vector(xyz.kd5ujc.core.canonical.ValueKind.Int), xyz.kd5ujc.core.canonical.ValueKind.Null)),
      JlvmError.Arity(Op.Add, ArgumentCount.Exactly(2), 0),
      JlvmError.Arithmetic(Op.Add, ArithmeticReason.DivisionByZero),
      JlvmError.Domain(Site.Var, DomainReason.PathSegmentWidth),
      JlvmError.Crypto(Op.Add, CryptoReason.Unavailable),
      JlvmError.Limit(LimitReason.ProgramSize(Program.MaxSize)),
      JlvmError.OutOfGas(1, 0)
    )
    val wire = sample.map(JlvmVectors.view)
    expect
      .same(kinds[JlvmError], sample.map(_.kind.wire))
      .and(expect.same(sample.map(e => withSite(e.kind)), sample.map(_.site.isDefined)))
      .and(expect.same(sample.map(_.site), wire.map(site)))
  }

  /** A kind an error's view pins: its reason's, or that of a role, construct, path refusal, call name or count in it. */
  enum Pin {
    case Malformed(kind: views.JlvmMalformedReasonKind)
    case Type(kind: views.JlvmTypeReasonKind)
    case Arithmetic(kind: views.JlvmArithmeticReasonKind)
    case Domain(kind: views.JlvmDomainReasonKind)
    case Crypto(kind: views.JlvmCryptoReasonKind)
    case Limit(kind: views.JlvmLimitReasonKind)
    case Role(kind: views.JlvmRoleKind)
    case Construct(kind: views.JlvmConstructKind)
    case Refusal(kind: views.JlvmPathRefusalKind)
    case Call(kind: views.JlvmCallNameKind)
    case Count(kind: views.JlvmArgumentCountKind)
  }

  /** Every kind a pin can name, from the generated kinds: a kind added to the schema is here without listing it. */
  val everyPin: List[Pin] =
    views.JlvmMalformedReasonKind.values.toList.map(Pin.Malformed(_)) ++
    views.JlvmTypeReasonKind.values.toList.map(Pin.Type(_)) ++
    views.JlvmArithmeticReasonKind.values.toList.map(Pin.Arithmetic(_)) ++
    views.JlvmDomainReasonKind.values.toList.map(Pin.Domain(_)) ++
    views.JlvmCryptoReasonKind.values.toList.map(Pin.Crypto(_)) ++
    views.JlvmLimitReasonKind.values.toList.map(Pin.Limit(_)) ++
    views.JlvmRoleKind.values.toList.map(Pin.Role(_)) ++
    views.JlvmConstructKind.values.toList.map(Pin.Construct(_)) ++
    views.JlvmPathRefusalKind.values.toList.map(Pin.Refusal(_)) ++
    views.JlvmCallNameKind.values.toList.map(Pin.Call(_)) ++
    views.JlvmArgumentCountKind.values.toList.map(Pin.Count(_))

  /** The kinds one error pins. */
  def pins(e: views.JlvmError): List[Pin] = e match {
    case views.JlvmError.Malformed(r) =>
      Pin.Malformed(r.kind) :: (r match {
        case views.JlvmMalformedReason.VarPath(refusal)           => List(Pin.Refusal(refusal.kind))
        case views.JlvmMalformedReason.FormArguments(_, count, _) => List(Pin.Count(count.kind))
        case views.JlvmMalformedReason.ArrayCall(call)            => List(Pin.Call(call.kind))
        case _                                                    => Nil
      })
    case views.JlvmError.Type(_, r) =>
      Pin.Type(r.kind) :: (r match {
        case views.JlvmTypeReason.Expected(_, _, role) => List(Pin.Role(role.kind))
        case _                                         => Nil
      })
    case views.JlvmError.Arity(_, count, _) => List(Pin.Count(count.kind))
    case views.JlvmError.Arithmetic(_, r)   => List(Pin.Arithmetic(r.kind))
    case views.JlvmError.Domain(_, r) =>
      Pin.Domain(r.kind) :: (r match {
        case views.JlvmDomainReason.ComputedPath(refusal) => List(Pin.Refusal(refusal.kind))
        case _                                            => Nil
      })
    case views.JlvmError.Crypto(_, r, _) =>
      Pin.Crypto(r.kind) :: (r match {
        case views.JlvmCryptoReason.Refused(role)         => List(Pin.Role(role.kind))
        case views.JlvmCryptoReason.ByteWidth(role, _, _) => List(Pin.Role(role.kind))
        case _                                            => Nil
      })
    case views.JlvmError.Limit(r) =>
      Pin.Limit(r.kind) :: (r match {
        case views.JlvmLimitReason.ValueWeight(construct, _) => List(Pin.Construct(construct.kind))
        case views.JlvmLimitReason.Canonical(construct, _)   => List(Pin.Construct(construct.kind))
        case _                                               => Nil
      })
    case views.JlvmError.OutOfGas(_) => Nil
  }

  /** The kinds no input reaches, so no row pins them; every other kind has a row (conformance.md §6). */
  val unreachable: Set[Pin] = Set(
    // an evaluator's own fault, never an input's
    Pin.Malformed(views.JlvmMalformedReasonKind.NotJson),
    Pin.Malformed(views.JlvmMalformedReasonKind.MissingSubexpression),
    Pin.Malformed(views.JlvmMalformedReasonKind.UnsupportedOperation),
    Pin.Malformed(views.JlvmMalformedReasonKind.IndexFault),
    Pin.Crypto(views.JlvmCryptoReasonKind.Unavailable),
    // a program built through the API: neither the surface nor the canonical form reads as one
    Pin.Malformed(views.JlvmMalformedReasonKind.UnspellablePath),
    Pin.Malformed(views.JlvmMalformedReasonKind.NullDefault),
    Pin.Malformed(views.JlvmMalformedReasonKind.ObjectKey),
    Pin.Limit(views.JlvmLimitReasonKind.ProgramDepth),
    Pin.Limit(views.JlvmLimitReasonKind.ProgramEncoding),
    // a text result built only from well-formed text
    Pin.Type(views.JlvmTypeReasonKind.ResultText),
    // a binding's caller: a vector's gas limit is unsigned
    Pin.Limit(views.JlvmLimitReasonKind.NegativeGas)
  )

  test("every reason, role, construct, path refusal, call name and count a vector input can reach has a row") {
    errors.map { es =>
      val pinned = es.flatMap(pins).toSet
      expect
        .same(unreachable.toList.sortBy(everyPin.indexOf), uncovered(everyPin, pinned))
        .and(expect.same(Set.empty[Pin], unreachable -- everyPin))
    }
  }

  sealed trait Probe
  object Probe {
    case object Pinned extends Probe
    case object Unpinned extends Probe
  }

  pureTest("the gate finds a case with no row: the cases come from the compiler, not from a list") {
    expect.same(List(Probe.Unpinned), uncovered[Probe](List(Probe.Pinned, Probe.Unpinned), Set(Probe.Pinned)))
  }
}
