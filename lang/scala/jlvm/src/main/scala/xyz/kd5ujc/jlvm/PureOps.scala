package xyz.kd5ujc.jlvm

import java.nio.charset.StandardCharsets.UTF_8

import cats.syntax.all._

import scala.annotation.tailrec

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.canonical.{CanonicalEntries, CanonicalValue, MagnitudeBits, ValueKind}
import xyz.kd5ujc.core.hash.{Blake2b256 => B2b, Hasher, Keccak256 => K256, Sha256 => S256, Sha3_256 => S3}
import xyz.kd5ujc.jlvm.JlvmError._
import xyz.kd5ujc.numerics.Ratio

import scodec.bits.ByteVector

/**
 * Operations on already-evaluated values: everything except the lazy and binding forms (`if`, `and`, `or`, `default`,
 * `let`), the callback forms (`map`, `filter`, `reduce`, `all`, `some`, `none`, `find`, and `count` with a callback),
 * the data lookups (`missing`, `missing_some`) and the cryptographic verifiers, which the evaluator owns.
 *
 * Typing is strict (docs/specs/jlvm.md): a value of the wrong kind is a [[JlvmError.Type]], never coerced. The one
 * deliberate exception is metakit's handling of an **absent** value (null) in `in`, `intersect`, `startsWith`,
 * `endsWith`, `keys`, `values`, `entries`, `cat` and `join`, kept because programs read optional fields through them.
 */
object PureOps {

  import Values._

  type Result = Either[JlvmError, CanonicalValue]

  /** The largest exponent magnitude `pow` accepts (metakit's bound). */
  val MaxExponent: Int = xyz.kd5ujc.models.limits.JlvmMaxExponent

  /** The largest `int_to_bytes` width. */
  val MaxIntBytes: Int = xyz.kd5ujc.models.limits.JlvmMaxIntBytes

  /**
   * `None` for operations the evaluator owns; otherwise the result of applying `op` to `args`. `kernels` orders the
   * values `unique` and `intersect` compare.
   */
  private[jlvm] def apply(op: Op, args: Vector[CanonicalValue], kernels: Kernels): Option[Result] = {
    import Op.{Map => MapOp, None => NoneOp, Set => SetOp, Some => SomeOp, _}
    op match {
      case If | And | Or | Default | Let | MapOp | Filter | Reduce | All | SomeOp | NoneOp | Find | Missing | MissingSome | Ed25519Verify |
          Ed25519VerifyStrict | Secp256k1Verify | Bip340Verify | Ecrecover | BlsVerify | BlsAggregateVerify | Poseidon | PmtVerify |
          Groth16Verify | EcvrfVerify | Bn254Add | Bn254Mul | Bn254Pairing | SchnorrVerify | SigmaVerify | MerkleVerify |
          MerkleConsistencyVerify | TrieVerify | TriePrefixVerify | TrieRangeVerify =>
        Option.empty

      case Not    => Option(unary(op, args)(v => bool(!truthy(v)).asRight))
      case Truthy => Option(unary(op, args)(v => bool(truthy(v)).asRight))

      case Eq | StrictEq => Option(binary(op, args)((a, b) => bool(equal(a, b)).asRight))
      case Ne | StrictNe => Option(binary(op, args)((a, b) => bool(!equal(a, b)).asRight))
      case Lt            => Option(ordering(op, args, _ < 0, between = true))
      case Le            => Option(ordering(op, args, _ <= 0, between = true))
      case Gt            => Option(ordering(op, args, _ > 0, between = false))
      case Ge            => Option(ordering(op, args, _ >= 0, between = false))

      case Add         => Option(total(op, args, Ratio.Zero)(_ + _))
      case Mul         => Option(total(op, args, Ratio.One)(_ * _))
      case Min         => Option(fold(op, args)(_.min(_)))
      case Max         => Option(fold(op, args)(_.max(_)))
      case Sub         => Option(subtract(op, args))
      case Div         => Option(numBinary(op, args)((a, b) => (a / b).leftMap(_ => divisionByZero(op))))
      case Mod         => Option(numBinary(op, args)((a, b) => a.rem(b).leftMap(_ => divisionByZero(op))))
      case Pow         => Option(numBinary(op, args)(power(op)))
      case Abs         => Option(numUnary(op, args)(_.abs))
      case Round       => Option(numUnary(op, args)(r => Ratio.integer(r.roundHalfEven)))
      case RoundHalfUp => Option(numUnary(op, args)(r => Ratio.integer(r.roundHalfUp)))
      case Floor       => Option(numUnary(op, args)(r => Ratio.integer(r.floor)))
      case Ceil        => Option(numUnary(op, args)(r => Ratio.integer(r.ceil)))

      case Cat                   => Option(cat(op, args))
      case Substr                => Option(substr(op, args))
      case Lower                 => Option(unary(op, args)(v => str(op, v).flatMap(s => text(op, lower(s)))))
      case Upper                 => Option(unary(op, args)(v => str(op, v).flatMap(s => text(op, upper(s)))))
      case Trim                  => Option(unary(op, args)(v => key(op, v).flatMap(t => checked(op, trim(t)))))
      case StartsWith | EndsWith => Option(affix(op, args))
      case Join                  => Option(join(args))
      case Split                 => Option(split(op, args))
      case Length                => Option(unary(op, args)(length(op)))

      case Merge     => Option(merge(op, args))
      case In        => Option(binary(op, args)(contains(op)))
      case Intersect => Option(binary(op, args)(subset(op, kernels)))
      case Unique =>
        Option(unary(op, args)(v => arr(op, v).flatMap(dedupBounded(op, _)).flatMap(distinct(op, _, kernels)).flatMap(array(op, _))))
      case Reverse => Option(unary(op, args)(v => arr(op, v).flatMap(vs => array(op, vs.reverse))))
      case Flatten => Option(unary(op, args)(v => arr(op, v).flatMap(vs => array(op, vs.flatMap(spread)))))
      case Slice   => Option(slice(op, args))
      case Count   => Option(unary(op, args)(v => arr(op, v).map(vs => count(vs.size.toLong))))

      case Keys | Values | Entries => Option(listing(op, args))
      case Get                     => Option(get(op, args))
      case Has                     => Option(has(op, args))
      case SetOp                   => Option(set(op, args))
      case Unset                   => Option(unset(op, args))

      case Exists => Option(bool(!args.contains(CNull)).asRight)
      case TypeOf => Option(unary(op, args)(v => text(op, kind(v))))

      case Hex        => Option(unary(op, args)(v => rawBytes(op, v).flatMap(hex(op, _))))
      case Unhex      => Option(unary(op, args)(v => hexBytes(op, v).flatMap(bytesValue(op, _))))
      case HexToInt   => Option(unary(op, args)(v => hexBytes(op, v).flatMap(unsignedInt(op))))
      case BytesToInt => Option(unary(op, args)(v => rawBytes(op, v).flatMap(unsignedInt(op))))
      case IntToBytes => Option(intToBytes(op, args))
      case Sha256     => Option(unary(op, args)(digest[S256](op)))
      case Sha3_256   => Option(unary(op, args)(digest[S3](op)))
      case Keccak256  => Option(unary(op, args)(digest[K256](op)))
      case Blake2b256 => Option(unary(op, args)(digest[B2b](op)))
    }
  }

  // ---- argument shapes

  private def unary(op: Op, args: Vector[CanonicalValue])(f: CanonicalValue => Result): Result =
    args match {
      case Vector(a) => f(a)
      case _         => arity(op, ArgumentCount.Exactly(1), args.size)
    }

  private def binary(op: Op, args: Vector[CanonicalValue])(f: (CanonicalValue, CanonicalValue) => Result): Result =
    args match {
      case Vector(a, b) => f(a, b)
      case _            => arity(op, ArgumentCount.Exactly(2), args.size)
    }

  private def numUnary(op: Op, args: Vector[CanonicalValue])(f: Ratio => Ratio): Result =
    unary(op, args)(v => numeric(op, v).flatMap(r => num(op, f(r))))

  private def numBinary(op: Op, args: Vector[CanonicalValue])(f: (Ratio, Ratio) => Either[JlvmError, Ratio]): Result =
    binary(op, args)((a, b) => (numeric(op, a), numeric(op, b)).tupled.flatMap(f.tupled).flatMap(num(op, _)))

  // ---- kinds

  private def tpe[A](op:    Op, reason:   TypeReason): Either[JlvmError, A] = JlvmError.Type(op, reason).asLeft
  private def arity[A](op:  Op, expected: ArgumentCount, actual: Int): Either[JlvmError, A] = JlvmError.Arity(op, expected, actual).asLeft
  private def domain[A](op: Op, reason:   DomainReason): Either[JlvmError, A] = JlvmError.Domain(op, reason).asLeft
  private def divisionByZero(op: Op): JlvmError = JlvmError.Arithmetic(op, ArithmeticReason.DivisionByZero)

  private def str(op: Op, v: CanonicalValue): Either[JlvmError, String] =
    v match {
      case CText(s) => s.asRight
      case other    => tpe(op, TypeReason.Expected(Vector(ValueKind.Text), ValueKind.of(other)))
    }

  private def arr(op: Op, v: CanonicalValue): Either[JlvmError, Vector[CanonicalValue]] =
    v match {
      case CArray(vs) => vs.asRight
      case other      => tpe(op, TypeReason.Expected(Vector(ValueKind.Array), ValueKind.of(other)))
    }

  private def obj(op: Op, v: CanonicalValue): Either[JlvmError, CanonicalEntries[CanonicalValue]] =
    record(op, v).map(_.entries)

  private def record(op: Op, v: CanonicalValue): Either[JlvmError, CMap] =
    v match {
      case m: CMap => m.asRight
      case other   => tpe(op, TypeReason.Expected(Vector(ValueKind.Map), ValueKind.of(other)))
    }

  private def key(op: Op, v: CanonicalValue): Either[JlvmError, CText] =
    v match {
      case t: CText => t.asRight
      case other    => tpe(op, TypeReason.Expected(Vector(ValueKind.Text), ValueKind.of(other)))
    }

  /** Bytes, flat: every caller charges them by weight, which pays for flattening one that is not ([[FlatBytes]]). */
  private def rawBytes(op: Op, v: CanonicalValue): Either[JlvmError, FlatBytes] =
    v match {
      case CBytes(b) => FlatBytes(b).asRight
      case other     => tpe(op, TypeReason.Expected(Vector(ValueKind.Bytes), ValueKind.of(other)))
    }

  /** An integer index; out-of-range values saturate, since every use clamps to a collection size anyway. */
  private def index(op: Op, v: CanonicalValue): Either[JlvmError, Long] =
    v match {
      case CInt(i) => (if (i.isValidLong) i.toLong else if (i.signum < 0) Long.MinValue else Long.MaxValue).asRight
      case other   => tpe(op, TypeReason.Expected(Vector(ValueKind.Int), ValueKind.of(other)))
    }

  private def spread(v: CanonicalValue): Vector[CanonicalValue] =
    v match {
      case CArray(vs) => vs
      case other      => Vector(other)
    }

  private def isArray(v: CanonicalValue): Boolean = v match {
    case CArray(_) => true
    case _         => false
  }

  private def isBytes(v: CanonicalValue): Boolean = v match {
    case CBytes(_) => true
    case _         => false
  }

  private def isObject(v: CanonicalValue): Boolean = v match {
    case CMap(_) => true
    case _       => false
  }

  /** JavaScript `slice` bounds: a negative index counts from the end; the result is clamped to `[0, n]`. */
  private def bound(i: Long, n: Int): Int =
    if (i < 0) math.max(0L, n.toLong + i).toInt else math.min(i, n.toLong).toInt

  // ---- comparison and arithmetic

  /** `<` and `<=` also take three arguments, meaning "between" (`a < b < c`). */
  private def ordering(op: Op, args: Vector[CanonicalValue], holds: Int => Boolean, between: Boolean): Result =
    args match {
      case Vector(a, b)               => compare(op, a, b).map(c => bool(holds(c)))
      case Vector(a, b, c) if between =>
        // cheap checks first: both pairs' kinds and widths before either comparison
        comparable(op, a, b)
          .flatMap(_ => comparable(op, b, c))
          .flatMap(_ => (compare(op, a, b), compare(op, b, c)).mapN((x, y) => bool(holds(x) && holds(y))))
      case _ => arity(op, if (between) ArgumentCount.Between(2, 3) else ArgumentCount.Exactly(2), args.size)
    }

  private def fold(op: Op, args: Vector[CanonicalValue])(f: (Ratio, Ratio) => Ratio): Result =
    args
      .traverse(numeric(op, _))
      .flatMap(_.reduceLeftOption(f).toRight(JlvmError.Arity(op, ArgumentCount.AtLeast(1), 0)))
      .flatMap(num(op, _))

  /** `+` and `*` of no arguments are their identities, so a spread over an empty array is 0 or 1. */
  private def total(op: Op, args: Vector[CanonicalValue], identity: Ratio)(f: (Ratio, Ratio) => Ratio): Result =
    operands(op, args).flatMap(_.foldLeftM(identity)(combine(op, _, _)(f))).flatMap(num(op, _))

  /** The operands of `+` or `*`, each within the number bound. */
  def operands(op: Op, args: Vector[CanonicalValue]): Either[JlvmError, Vector[Ratio]] = args.traverse(numeric(op, _))

  /** `+` or `*` of no operands. */
  def identity(op: Op): CanonicalValue = if (op == Op.Mul) CInt(1) else CInt(0)

  /** One step of `+` or `*`: every intermediate is checked, so a fold never builds a number past the bound. */
  def combine(op: Op, acc: Ratio, x: Ratio): Either[JlvmError, Ratio] = combine(op, acc, x)(if (op == Op.Mul) _ * _ else _ + _)

  private def combine(op: Op, acc: Ratio, x: Ratio)(f: (Ratio, Ratio) => Ratio): Either[JlvmError, Ratio] = {
    val r = f(acc, x)
    num(op, r).as(r)
  }

  private def subtract(op: Op, args: Vector[CanonicalValue]): Result =
    args.traverse(numeric(op, _)).flatMap {
      case Vector(a)    => num(op, -a)
      case Vector(a, b) => num(op, a - b)
      case rs           => arity(op, ArgumentCount.Between(1, 2), rs.size)
    }

  /**
   * An integer exponent in `-999..999`. The result's size is checked **before** computing it: a few chained `pow` calls
   * could otherwise build a number of gigabytes while each step's input still looks small to the gas schedule.
   */
  private def power(op: Op)(base: Ratio, exponent: Ratio): Either[JlvmError, Ratio] =
    exponent.toBigIntExact.filter(_.abs <= MaxExponent) match {
      case scala.None =>
        JlvmError.Arithmetic(op, ArithmeticReason.ExponentRange(MaxExponent)).asLeft
      case scala.Some(e) =>
        val bits = math.max(base.numerator.bitLength, base.denominator.bitLength).toLong * e.abs.toLong
        if (bits > MaxNumberBits) JlvmError.Limit(LimitReason.NumberBits(op, MaxNumberBits)).asLeft
        else base.pow(e.toInt).leftMap(_ => divisionByZero(op))
    }

  // ---- text

  /** Exact decimal text of a number; a non-terminating rational has none, and is named by its size, never its digits. */
  private def render(op: Op, r: Ratio): Either[JlvmError, String] =
    r.toDecimalString.toRight(
      JlvmError.Arithmetic(
        op,
        ArithmeticReason.NonTerminatingDecimal(r.numerator.signum < 0, MagnitudeBits.of(r.numerator), r.denominator.bitLength)
      )
    )

  /**
   * A piece's kind and, when it is a number, its bound: checked for every piece of `cat` or `join` before any is
   * rendered (cheap checks first, conformance.md section 5), so a later piece's kind or size is refused before an
   * earlier number's decimal is written.
   */
  private def renderable(op: Op, v: CanonicalValue): Either[JlvmError, Unit] =
    v match {
      case CText(_) | CNull | CBool(_) => Renderable
      case CInt(_)                     => integer(op, v).void
      case other =>
        number(other).fold(tpe[Unit](op, TypeReason.TextRendering(ValueKind.of(other))))(_ => numeric(op, other).void)
    }

  /**
   * A piece of `cat` or `join`, as text: a string is its own piece, a number its exact decimal and a boolean its name;
   * null (absent) is empty. Every piece is [[renderable]] first.
   */
  private def piece(op: Op, v: CanonicalValue): Either[JlvmError, CText] =
    v match {
      case t: CText => t.asRight
      case CNull    => CanonicalValue.EmptyText.asRight
      case CBool(b) => writtenText(op, b.toString)
      case CInt(_)  => integer(op, v).flatMap(i => writtenText(op, if (i.isValidLong) i.toLong.toString else i.toString))
      case other =>
        number(other).fold(tpe[CText](op, TypeReason.TextRendering(ValueKind.of(other))))(_ =>
          numeric(op, other).flatMap(render(op, _)).flatMap(writtenText(op, _))
        )
    }

  /** Text `cat` or `join` writes itself (a decimal, `true`, `false`): checked as every text result is. */
  private def writtenText(op: Op, s: String): Either[JlvmError, CText] =
    CanonicalValue.text(s).leftMap(e => JlvmError.Type(op, TypeReason.ResultText(e)))

  /**
   * Every piece of `cat` or `join`, in order: each argument [[renderable]] first, so a later piece's kind or size is
   * refused before an earlier number's decimal is written, then each written as its [[piece]], up to the first refusal.
   * Read in passes over the arguments, not traversed through a monad: a text is its own piece, and costs a few steps.
   */
  private def pieces(op: Op, vs: Vector[CanonicalValue]): Either[JlvmError, Vector[CText]] =
    refusal(vs.iterator.map(renderable(op, _))).toLeft(()).flatMap(_ => written(op, vs))

  /** [[pieces]] once every argument is [[renderable]]: each written in order, up to the first refusal. */
  private def written(op: Op, vs: Vector[CanonicalValue]): Either[JlvmError, Vector[CText]] = {
    // the pieces so far, local to this call until the result is made from them
    val out = new Array[CText](vs.size)
    @tailrec
    def write(rest: Iterator[CanonicalValue], i: Int): Option[JlvmError] =
      if (!rest.hasNext) scala.None
      else
        rest.next() match {
          case t: CText =>
            out(i) = t
            write(rest, i + 1)
          case v =>
            piece(op, v) match {
              case Left(e) => Option(e)
              case Right(t) =>
                out(i) = t
                write(rest, i + 1)
            }
        }
    write(vs.iterator, 0).toLeft(out.toVector)
  }

  /** The first refusal of `results`, read in order and no further. */
  @tailrec
  private def refusal[A](results: Iterator[Either[JlvmError, A]]): Option[JlvmError] =
    if (!results.hasNext) scala.None
    else
      results.next() match {
        case Left(e)  => Option(e)
        case Right(_) => refusal(results)
      }

  private val Renderable: Either[JlvmError, Unit] = ().asRight

  /** Saturating, so a projected size can only exceed the bound, never wrap around below it. */
  private def plus(a: Long, b: Long): Long = if (a > Long.MaxValue - b) Long.MaxValue else a + b

  private def times(a: Long, n: Long): Long = if (n <= 0 || a == 0) 0L else if (a > Long.MaxValue / n) Long.MaxValue else a * n

  /** The weight of the text `pieces` make with `separators` more bytes, saturating. */
  private def projected(pieces: Vector[CText], separators: Long): Long =
    plus(pieces.foldLeft(1L)((n, p) => plus(n, p.weight - 1)), separators)

  /** A text result's weight, checked **before** the text is built. */
  private def fits(op: Op, weight: Long): Either[JlvmError, Unit] =
    Either.cond(weight <= MaxWeight, (), JlvmError.Limit(LimitReason.ValueWeight(Construct.Operation(op), MaxWeight)))

  /** The values `cat` or `join` renders as decimal text: their numbers, priced before rendering. */
  def rendered(op: Op, args: Vector[CanonicalValue]): Vector[CanonicalValue] = {
    def numbers(vs: Vector[CanonicalValue]) = vs.filter {
      case CInt(_) | CRational(_) => true
      case _                      => false
    }
    (op, args) match {
      case (Op.Cat, _) if args.nonEmpty && (args.forall(isArray) || args.forall(isBytes)) => Vector.empty
      case (Op.Cat, _)                                                                    => numbers(args)
      case (Op.Join, Vector(CArray(vs), _))                                               => numbers(vs)
      case _                                                                              => Vector.empty
    }
  }

  /**
   * Concatenates text; when every argument is an array, or every one is bytes, concatenates those instead. Bytes are
   * copied once into a flat result ([[FlatBytes]]), never chained into a rope: the size charge, 1 per unit of each
   * argument's weight, already pays for every byte copied, and the result's weight is checked before the copy.
   */
  private def cat(op: Op, args: Vector[CanonicalValue]): Result = {
    val bytes = args.collect { case CBytes(b) => b }
    if (args.nonEmpty && args.forall(isArray)) array(op, args.flatMap(spread))
    else if (args.nonEmpty && bytes.size == args.size)
      fits(op, bytes.foldLeft(1L)((n, b) => plus(n, b.size))).flatMap(_ => Values.bytesValue(op, FlatBytes.concat(bytes)))
    else
      pieces(op, args).flatMap(ps =>
        fits(op, projected(ps, 0L)).flatMap(_ => bounded(op, CanonicalValue.joinedText(ps, CanonicalValue.EmptyText)))
      )
  }

  /** `[text, start]` or `[text, start, length]`, counted in code points; a negative length drops from the end. */
  private def substr(op: Op, args: Vector[CanonicalValue]): Result =
    args match {
      case Vector(s, start, rest*) if rest.sizeIs <= 1 =>
        (str(op, s), index(op, start), rest.headOption.traverse(index(op, _))).tupled.flatMap {
          case (t, i, len) =>
            val n = t.codePointCount(0, t.length)
            val from = bound(i, n)
            val to = len.fold(n) { l =>
              if (l < 0) bound(l, n) else from + math.min(l, (n - from).toLong).toInt
            }
            val begin = t.offsetByCodePoints(0, from)
            text(op, t.substring(begin, t.offsetByCodePoints(begin, math.max(from, to) - from)))
        }
      case _ => arity(op, ArgumentCount.Between(2, 3), args.size)
    }

  /** Null on either side means "not present" and gives `false`, as in metakit. */
  private def affix(op: Op, args: Vector[CanonicalValue]): Result =
    args match {
      case Vector(CNull, _) | Vector(CText(_), CNull) => bool(false).asRight
      case Vector(s, p) =>
        (str(op, s), str(op, p)).mapN((a, b) => bool(if (op == Op.StartsWith) a.startsWith(b) else a.endsWith(b)))
      case _ => arity(op, ArgumentCount.Exactly(2), args.size)
    }

  /** A `join` whose pieces are rendered and whose result fits: what remains is to pay for the separators and build it. */
  final case class Joining(pieces: Vector[CText], separator: CText) {

    /** The separator bytes the result will copy. */
    def separatorBytes: Long = times(separator.weight - 1, pieces.size.toLong - 1)
  }

  /** Validates and renders a `join`'s pieces, and rejects a result past the weight bound, without building it. */
  def joining(args: Vector[CanonicalValue]): Either[JlvmError, Joining] =
    args match {
      case Vector(a, sep) =>
        val separator = sep match {
          case t: CText => t.asRight
          case other    => tpe[CText](Op.Join, TypeReason.Expected(Vector(ValueKind.Text), ValueKind.of(other)))
        }
        (arr(Op.Join, a), separator).tupled.flatMap {
          case (vs, s) =>
            pieces(Op.Join, vs).map(Joining(_, s)).flatMap(j => fits(Op.Join, projected(j.pieces, j.separatorBytes)).as(j))
        }
      case _ => arity(Op.Join, ArgumentCount.Exactly(2), args.size)
    }

  /** Builds a checked `join`: its pieces and separators, each copied once, and their weights summed. */
  def joined(j: Joining): Result = bounded(Op.Join, CanonicalValue.joinedText(j.pieces, j.separator))

  private def join(args: Vector[CanonicalValue]): Result = joining(args).flatMap(joined)

  private def split(op: Op, args: Vector[CanonicalValue]): Result =
    binary(op, args) { (a, b) =>
      (str(op, a), str(op, b)).tupled.flatMap {
        case (_, "") => domain(op, DomainReason.EmptySeparator)
        case (t, s)  => pieces(t, s, 0, Vector.empty).traverse(text(op, _)).flatMap(array(op, _))
      }
    }

  /** Every piece between separators, empty ones included (JavaScript `split`). */
  @tailrec
  private def pieces(t: String, sep: String, from: Int, acc: Vector[String]): Vector[String] =
    indexOf(t, sep, from) match {
      case -1 => acc :+ t.substring(from)
      case at => pieces(t, sep, at + sep.length, acc :+ t.substring(from, at))
    }

  /** Code points of a string, elements of an array, bytes of a byte string, entries of an object. */
  private def length(op: Op)(v: CanonicalValue): Result =
    v match {
      case CText(s)   => count(s.codePointCount(0, s.length).toLong).asRight
      case CArray(vs) => count(vs.size.toLong).asRight
      case CBytes(b)  => count(b.size).asRight
      case CMap(m)    => count(m.size.toLong).asRight
      case other      => tpe(op, TypeReason.Length(ValueKind.of(other)))
    }

  // ---- collections

  /** Objects merge left to right (last wins); otherwise arrays are concatenated and other values appended. */
  private def merge(op: Op, args: Vector[CanonicalValue]): Result =
    if (args.forall(isObject))
      args.traverse(record(op, _)).flatMap(ms => bounded(op, CanonicalValue.merged(ms)))
    else array(op, args.flatMap(spread))

  /** Substring, byte substring, or array membership; a null needle is never present (metakit). */
  private def contains(op: Op)(needle: CanonicalValue, haystack: CanonicalValue): Result =
    (needle, haystack) match {
      case (CNull, _)             => bool(false).asRight
      case (CText(n), CText(h))   => bool(indexOf(h, n, 0) >= 0).asRight
      case (CBytes(n), CBytes(h)) => bool(indexOf(FlatBytes(h), FlatBytes(n)) >= 0).asRight
      case (n, CArray(vs))        => bool(vs.exists(equal(_, n))).asRight
      case (n, h)                 => tpe(op, TypeReason.Membership(ValueKind.of(n), ValueKind.of(h)))
    }

  /** Whether every element of the first array is in the second; null is the empty set (metakit). */
  private def subset(op: Op, kernels: Kernels)(sub: CanonicalValue, sup: CanonicalValue): Result =
    (sub, sup) match {
      case (CNull, _)         => bool(true).asRight
      case (CArray(_), CNull) => bool(false).asRight
      case (a, b) =>
        (arr(op, a), arr(op, b)).tupled.flatMap((xs, ys) => (dedupBounded(op, xs), dedupBounded(op, ys)).tupled).flatMap { (xs, ys) =>
          ys.traverse(keyOf(op, kernels))
            .flatMap(kernels.dedup.subset(xs, keyOf(op, kernels), _))
            .map { case (found, _) => bool(found) }
        }
    }

  /**
   * `vs`, if it has at most [[Values.MaxDedupElements]] elements, read from its size alone: checked after the arguments'
   * kinds and before any element is keyed. A longer array is a [[JlvmError.Limit]].
   */
  private def dedupBounded(op: Op, vs: Vector[CanonicalValue]): Either[JlvmError, Vector[CanonicalValue]] =
    Either.cond(vs.sizeIs <= Values.MaxDedupElements, vs, JlvmError.Limit(LimitReason.DedupElements(op, Values.MaxDedupElements)))

  /** `vs` without repeats, keeping each value's first occurrence, in order, indexed by typed byte keys. */
  private def distinct(op: Op, vs: Vector[CanonicalValue], kernels: Kernels): Either[JlvmError, Vector[CanonicalValue]] =
    vs.traverse(keyOf(op, kernels)).map(keys => kernels.dedup.distinct(keys)._1.map(_.value))

  /** A value's sort key; an encoding past the JVM's largest array is a [[JlvmError.Limit]] (`Values.sortKey`). */
  private def keyOf(op: Op, kernels: Kernels)(v: CanonicalValue): Either[JlvmError, Values.SortKey] =
    kernels.key(v).leftMap(e => JlvmError.Limit(LimitReason.ValueEncoding(op, e)))

  /** `[array, start]` or `[array, start, end]`, with JavaScript bounds. */
  private def slice(op: Op, args: Vector[CanonicalValue]): Result =
    args match {
      case Vector(a, s, rest*) if rest.sizeIs <= 1 =>
        (arr(op, a), index(op, s), rest.headOption.traverse(index(op, _))).tupled.flatMap {
          case (vs, from, to) =>
            val i = bound(from, vs.size)
            array(op, vs.slice(i, math.max(i, to.fold(vs.size)(bound(_, vs.size)))))
        }
      case _ => arity(op, ArgumentCount.Between(2, 3), args.size)
    }

  // ---- objects

  /**
   * Keys, values or `[key, value]` pairs in code-point key order; null (absent) gives null, as in metakit. The entries
   * are put in that order in time linear in the map's weight (`CanonicalEntries.codePointOrdered`), each with its
   * value: no key is looked up again.
   */
  private def listing(op: Op, args: Vector[CanonicalValue]): Result =
    unary(op, args) {
      case CNull => CNull.asRight
      case v =>
        obj(op, v).flatMap { m =>
          val entries = m.codePointOrdered
          op match {
            case Op.Keys   => entries.traverse((k, _) => text(op, k)).flatMap(array(op, _))
            case Op.Values => array(op, entries.map(_._2))
            case _         => entries.traverse((k, x) => text(op, k).flatMap(t => array(op, Vector(t, x)))).flatMap(array(op, _))
          }
        }
    }

  private def get(op: Op, args: Vector[CanonicalValue]): Result =
    args match {
      case Vector(m, k, rest*) if rest.sizeIs <= 1 =>
        (obj(op, m), str(op, k)).mapN((o, key) => o.getOrElse(key, rest.headOption.getOrElse(CNull)))
      case _ => arity(op, ArgumentCount.Between(2, 3), args.size)
    }

  private def has(op: Op, args: Vector[CanonicalValue]): Result =
    binary(op, args)((m, k) => (obj(op, m), str(op, k)).mapN((o, key) => bool(o.contains(key))))

  /** Setting a key to null removes it: canonical maps never hold nulls. */
  private def set(op: Op, args: Vector[CanonicalValue]): Result =
    args match {
      case Vector(m, k, v) =>
        (record(op, m), key(op, k)).tupled.flatMap {
          case (o, kt) =>
            CanonicalValue
              .updated(o, kt, v)
              .leftMap(e => JlvmError.Limit(LimitReason.Canonical(Construct.Operation(op), e)))
              .flatMap(bounded(op, _))
        }
      case _ => arity(op, ArgumentCount.Exactly(3), args.size)
    }

  private def unset(op: Op, args: Vector[CanonicalValue]): Result =
    // the map it builds is a result, bounded as set's is (jlvm.md section 2)
    binary(op, args)((m, k) => (record(op, m), key(op, k)).mapN(CanonicalValue.removed).flatMap(bounded(op, _)))

  // ---- bytes

  /** Bytes, or text of the form `0x` + lowercase hex (metakit's hex syntax), e.g. text built at runtime by `cat`. */
  private def hexBytes(op: Op, v: CanonicalValue): Either[JlvmError, FlatBytes] =
    v match {
      case CBytes(b) => FlatBytes(b).asRight
      case CText(s) =>
        JsonSurface
          .hexBytes(s)
          .map(FlatBytes(_))
          .toRight(JlvmError.Domain(op, DomainReason.InvalidHex))
      case other => tpe(op, TypeReason.Expected(Vector(ValueKind.Bytes, ValueKind.Text), ValueKind.of(other)))
    }

  /** `0x` and the lowercase hex of `b`: its weight, 3 and 2 a byte, is checked before it is written. */
  private def hex(op: Op, b: FlatBytes): Result =
    fits(op, plus(3L, times(b.size, 2L))).map(_ => CanonicalValue.hexText(b))

  /** Hashes bytes, or the UTF-8 encoding of a string. */
  private def digest[H: Hasher](op: Op)(v: CanonicalValue): Result =
    v match {
      case CBytes(b) => bytes(FlatBytes(Hasher[H].digest(FlatBytes(b)).bytes)).asRight
      case CText(s)  => bytes(FlatBytes(Hasher[H].digest(ByteVector(s.getBytes(UTF_8))).bytes)).asRight
      case other     => tpe(op, TypeReason.Expected(Vector(ValueKind.Bytes, ValueKind.Text), ValueKind.of(other)))
    }

  /** A big-endian unsigned integer, within the number bound. */
  private def unsignedInt(op: Op)(b: FlatBytes): Result =
    Either
      .cond(b.dropWhile(_ == 0).size * 8 <= MaxNumberBits.toLong, b, JlvmError.Limit(LimitReason.NumberBits(op, MaxNumberBits)))
      .flatMap(bs => int(op, BigInt(1, bs.toArray)))

  /** Big-endian and unsigned: minimal (`0` is empty), or left-padded to a fixed width. */
  private def intToBytes(op: Op, args: Vector[CanonicalValue]): Result = {
    def unsigned(v: CanonicalValue): Either[JlvmError, BigInt] =
      integer(op, v).flatMap(i => Either.cond(i.signum >= 0, i, JlvmError.Domain(op, DomainReason.NegativeInteger)))
    def magnitude(i: BigInt): ByteVector = ByteVector(i.toByteArray).dropWhile(_ == 0)
    def width(v: CanonicalValue): Either[JlvmError, Long] =
      integer(op, v).flatMap(n =>
        Either.cond(n >= 0 && n <= MaxIntBytes, n.toLong, JlvmError.Domain(op, DomainReason.IntegerWidth(MaxIntBytes)))
      )
    args match {
      case Vector(i)    => unsigned(i).map(x => bytes(FlatBytes(magnitude(x))))
      case Vector(i, n) =>
        // cheap checks first: the integer's kind and sign, the width's kind and range, and the fit (from the bit
        // length) before the integer is converted
        unsigned(i).flatMap { x =>
          width(n).flatMap { w =>
            val size = (x.bitLength + 7L) / 8L
            Either.cond(
              size <= w,
              bytes(FlatBytes.concat(Vector(ByteVector.low(w - size), magnitude(x)))),
              JlvmError.Domain(op, DomainReason.IntegerDoesNotFit(w))
            )
          }
        }
      case _ => arity(op, ArgumentCount.Between(1, 2), args.size)
    }
  }
}
